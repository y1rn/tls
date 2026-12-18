// Copyright 2018 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tls

import (
	"bytes"
	"context"
	"crypto"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rsa"
	"crypto/subtle"
	"errors"
	"fmt"
	"hash"
	"slices"
	"time"

	"gitlab.com/go-extension/tls/extensions"
	"gitlab.com/go-extension/tls/internal/tls13"
)

type clientHandshakeStateTLS13 struct {
	c            *Conn
	ctx          context.Context
	serverHello  *serverHelloMsg
	hello        *clientHelloMsg
	keyShareKeys []*keySharePrivateKeys

	session     *SessionState
	earlySecret *tls13.EarlySecret
	binderKey   []byte

	parameters      *encryptedExtensionsMsg
	certReq         *certificateRequestMsgTLS13
	usingALPS       bool
	usingPSK        bool
	earlyData       bool
	sentDummyCCS    bool
	suite           *cipherSuiteTLS13
	transcript      hash.Hash
	masterSecret    *tls13.MasterSecret
	handshakeSecret []byte // client_handshake_traffic_secret_0
	trafficSecret   []byte // client_application_traffic_secret_0

	maxRecvLimit uint16
	maxSentLimit uint16

	echContext *echClientContext

	extensions []Extension
}

// handshake requires hs.c, hs.hello, hs.serverHello, hs.keyShareKeys, and,
// optionally, hs.session, hs.earlySecret and hs.binderKey to be set.
func (hs *clientHandshakeStateTLS13) handshake() error {
	c := hs.c

	// The server must not select TLS 1.3 in a renegotiation. See RFC 8446,
	// sections 4.1.2 and 4.1.3.
	if c.handshakes > 0 {
		c.sendAlert(alertProtocolVersion)
		return errors.New("tls: server selected TLS 1.3 in a renegotiation")
	}

	// Consistency check on the presence of a keyShare and its parameters.
	if len(hs.keyShareKeys) == 0 ||
		len(hs.keyShareKeys) != len(hs.hello.keyShares) ||
		slices.ContainsFunc(hs.keyShareKeys, func(keyShareKeys *keySharePrivateKeys) bool {
			return keyShareKeys == nil
		}) {
		return c.sendAlert(alertInternalError)
	}

	if err := hs.checkServerHelloOrHRR(); err != nil {
		return err
	}

	hs.transcript = hs.suite.hash.New()

	if err := transcriptMsg(hs.hello, hs.transcript); err != nil {
		return err
	}

	if hs.echContext != nil {
		hs.echContext.innerTranscript = hs.suite.hash.New()
		if err := transcriptMsg(hs.echContext.innerHello, hs.echContext.innerTranscript); err != nil {
			return err
		}
	}

	if bytes.Equal(hs.serverHello.random, helloRetryRequestRandom) {
		if err := hs.sendDummyChangeCipherSpec(); err != nil {
			return err
		}
		if err := hs.processHelloRetryRequest(); err != nil {
			return err
		}
	}

	if err := hs.processECHConfirmation(); err != nil {
		return err
	}

	if err := transcriptMsg(hs.serverHello, hs.transcript); err != nil {
		return err
	}

	c.buffering = true
	if err := hs.processServerHello(); err != nil {
		return err
	}
	if err := hs.sendDummyChangeCipherSpec(); err != nil {
		return err
	}
	if err := hs.establishHandshakeKeys(); err != nil {
		return err
	}
	if err := hs.readServerParameters(); err != nil {
		return err
	}
	switch hs.earlyData {
	case false:
		if err := hs.doFullHandshake(); err != nil {
			return err
		}
	default:
		if err := hs.doEarlyHandshake(); err != nil {
			return err
		}
	}
	if err := hs.sendClientFinished(); err != nil {
		return err
	}
	if _, err := c.flush(); err != nil {
		return err
	}

	if hs.echContext != nil && hs.echContext.echRejected {
		c.sendAlert(alertECHRequired)
		return &ECHRejectionError{hs.echContext.retryConfigs}
	}

	if err := c.setup(); err != nil {
		return err
	}
	c.isHandshakeComplete.Store(true)

	return nil
}

func (hs *clientHandshakeStateTLS13) doFullHandshake() error {
	if err := hs.readServerCertificate(); err != nil {
		return err
	}
	if err := hs.readServerFinished(); err != nil {
		return err
	}
	if err := hs.sendClientParameters(); err != nil {
		return err
	}
	if err := hs.sendClientCertificate(); err != nil {
		return err
	}

	return nil
}

func (hs *clientHandshakeStateTLS13) doEarlyHandshake() error {
	if err := hs.readServerCertificate(); err != nil {
		return err
	}
	if err := hs.readServerFinished(); err != nil {
		return err
	}
	if err := hs.sendClientEndOfEarly(); err != nil {
		return err
	}

	// Switch to the handshake traffic secret for Finished.
	hs.c.setWriteTrafficSecret(hs.suite, QUICEncryptionLevelHandshake, hs.handshakeSecret, hs.maxSentLimit)

	return nil
}

// checkServerHelloOrHRR does validity checks that apply to both ServerHello and
// HelloRetryRequest messages. It sets hs.suite.
func (hs *clientHandshakeStateTLS13) checkServerHelloOrHRR() error {
	c := hs.c

	if hs.serverHello.supportedVersion == 0 {
		c.sendAlert(alertMissingExtension)
		return errors.New("tls: server selected TLS 1.3 using the legacy version field")
	}

	if hs.serverHello.supportedVersion != VersionTLS13 {
		c.sendAlert(alertIllegalParameter)
		return errors.New("tls: server selected an invalid version after a HelloRetryRequest")
	}

	if hs.serverHello.vers != VersionTLS12 {
		c.sendAlert(alertIllegalParameter)
		return errors.New("tls: server sent an incorrect legacy version")
	}

	if hs.serverHello.serverNameAck ||
		hs.serverHello.ocspStapling ||
		hs.serverHello.ticketSupported ||
		hs.serverHello.extendedMasterSecret ||
		hs.serverHello.secureRenegotiationSupported ||
		hs.serverHello.encryptThenMAC ||
		hs.serverHello.limitSupported ||
		len(hs.serverHello.secureRenegotiation) != 0 ||
		len(hs.serverHello.alpnProtocol) != 0 ||
		len(hs.serverHello.scts) != 0 ||
		len(hs.serverHello.supportedPoints) != 0 {
		c.sendAlert(alertUnsupportedExtension)
		return errors.New("tls: server sent a ServerHello extension forbidden in TLS 1.3")
	}

	if !bytes.Equal(hs.hello.sessionId, hs.serverHello.sessionId) {
		c.sendAlert(alertIllegalParameter)
		return errors.New("tls: server did not echo the legacy session ID")
	}

	if hs.serverHello.compressionMethod != compressionNone {
		c.sendAlert(alertDecodeError)
		return errors.New("tls: server sent non-zero legacy TLS compression method")
	}

	selectedSuite := mutualCipherSuiteTLS13(hs.hello.cipherSuites, hs.serverHello.cipherSuite)
	if hs.suite != nil && selectedSuite != hs.suite {
		c.sendAlert(alertIllegalParameter)
		return errors.New("tls: server changed cipher suite after a HelloRetryRequest")
	}
	if selectedSuite == nil {
		c.sendAlert(alertIllegalParameter)
		return errors.New("tls: server chose an unconfigured cipher suite")
	}
	hs.suite = selectedSuite
	c.cipherSuite = hs.suite.id

	return nil
}

// sendDummyChangeCipherSpec sends a ChangeCipherSpec record for compatibility
// with middleboxes that didn't implement TLS correctly. See RFC 8446, Appendix D.4.
func (hs *clientHandshakeStateTLS13) sendDummyChangeCipherSpec() error {
	if hs.c.quic != nil {
		return nil
	}
	if hs.sentDummyCCS {
		return nil
	}
	hs.sentDummyCCS = true

	return hs.c.writeChangeCipherRecord()
}

// processHelloRetryRequest handles the HRR in hs.serverHello, modifies and
// resends hs.hello, and reads the new ServerHello into hs.serverHello.
func (hs *clientHandshakeStateTLS13) processHelloRetryRequest() error {
	c := hs.c

	// The first ClientHello gets double-hashed into the transcript upon a
	// HelloRetryRequest. (The idea is that the server might offload transcript
	// storage to the client in the cookie.) See RFC 8446, Section 4.4.1.
	chHash := hs.transcript.Sum(nil)
	hs.transcript.Reset()
	hs.transcript.Write([]byte{typeMessageHash, 0, 0, uint8(len(chHash))})
	hs.transcript.Write(chHash)
	if err := transcriptMsg(hs.serverHello, hs.transcript); err != nil {
		return err
	}

	if hs.hello.earlyData {
		hs.hello.earlyData = false
		c.rejectedEarlyData()
		c.out.cipher = nil
	}

	hello := hs.hello
	switch {
	case hs.echContext != nil:
		if hs.serverHello.encryptedClientHello == nil {
			hs.echContext.echRejected = true
			break
		}

		if len(hs.serverHello.encryptedClientHello) != 8 {
			hs.c.sendAlert(alertDecodeError)
			return errors.New("tls: malformed encrypted client hello extension")
		}

		chHash = hs.echContext.innerTranscript.Sum(nil)
		hs.echContext.innerTranscript.Reset()
		hs.echContext.innerTranscript.Write([]byte{typeMessageHash, 0, 0, uint8(len(chHash))})
		hs.echContext.innerTranscript.Write(chHash)

		confTranscript := cloneHash(hs.echContext.innerTranscript, hs.suite.hash)
		hrrHello := make([]byte, len(hs.serverHello.original))
		copy(hrrHello, hs.serverHello.original)
		hrrHello = bytes.Replace(hrrHello, hs.serverHello.encryptedClientHello, make([]byte, 8), 1)
		confTranscript.Write(hrrHello)
		h := hs.suite.hash.New
		prk, err := hkdf.Extract(h, hs.echContext.innerHello.random, nil)
		if err != nil {
			c.sendAlert(alertInternalError)
			return err
		}

		acceptConfirmation := tls13.ExpandLabel(h, prk, hrrECHAcceptConfirmationLabel, confTranscript.Sum(nil), 8)
		if subtle.ConstantTimeCompare(acceptConfirmation, hs.serverHello.encryptedClientHello) != 1 {
			hs.echContext.echRejected = true
			break
		}

		hello = hs.echContext.innerHello
		c.serverName = c.config.ServerName
		c.echAccepted = true
		hs.extensions = hs.echContext.innerHello.exts

		if err := transcriptMsg(hs.serverHello, hs.echContext.innerTranscript); err != nil {
			return err
		}
	case hs.serverHello.encryptedClientHello != nil:
		// Unsolicited ECH extension should be rejected
		if len(hs.hello.encryptedClientHello) == 0 {
			c.sendAlert(alertUnsupportedExtension)
			return errors.New("tls: server sent an unsolicited encrypted_client_hello extension")
		}

		// RFC 9849, Section 6.2: when GREASE was sent, the client MUST
		// syntactically validate any ECH extension in HelloRetryRequest and
		// abort with decode_error if invalid; otherwise it ignores it.
		if len(hs.serverHello.encryptedClientHello) != 8 {
			c.sendAlert(alertDecodeError)
			return errors.New("tls: malformed encrypted client hello extension")
		}
	}

	// The only HelloRetryRequest extensions we support are key_share and
	// cookie, and clients must abort the handshake if the HRR would not result
	// in any change in the ClientHello.
	if hs.serverHello.selectedGroup == 0 && hs.serverHello.cookie == nil {
		c.sendAlert(alertIllegalParameter)
		return errors.New("tls: server sent an unnecessary HelloRetryRequest message")
	}

	if hs.serverHello.cookie != nil {
		hello.cookie = hs.serverHello.cookie
	}

	if hs.serverHello.serverShare.group != 0 {
		c.sendAlert(alertDecodeError)
		return errors.New("tls: received malformed key_share extension")
	}

	// If the server sent a key_share extension selecting a group, ensure it's
	// a group we advertised but did not send a key share for, and send a key
	// share for it this time.
	if curveID := hs.serverHello.selectedGroup; curveID != 0 {
		if !slices.Contains(hello.supportedCurves, curveID) {
			c.sendAlert(alertIllegalParameter)
			return errors.New("tls: server selected unsupported group")
		}
		if isGREASE(curveID) {
			c.sendAlert(alertIllegalParameter)
			return errors.New("tls: server selected greased group")
		}
		if slices.ContainsFunc(hs.hello.keyShares, func(ks keyShare) bool {
			return ks.group == curveID
		}) {
			c.sendAlert(alertIllegalParameter)
			return errors.New("tls: server sent an unnecessary HelloRetryRequest key_share")
		}
		ke, err := keyExchangeForCurveID(curveID)
		if err != nil {
			c.sendAlert(alertInternalError)
			return errors.New("tls: CurvePreferences includes unsupported curve")
		}
		priv, ks, err := ke.keyShare(c.config.rand())
		if err != nil {
			c.sendAlert(alertInternalError)
			return err
		}
		hs.keyShareKeys = []*keySharePrivateKeys{priv}
		hello.keyShares = []keyShare{ks}
	}

	c.didHRR = true
	if err := c.dispatchExtensions(typeServerHello, hs.extensions, hs.serverHello.exts); err != nil {
		return err
	}

	if hs.session != nil {
		pskSuite := cipherSuiteTLS13ByID(hs.session.cipherSuite)
		if pskSuite == nil {
			return c.sendAlert(alertInternalError)
		}

		if pskSuite.hash != hs.suite.hash {
			// Server selected a cipher suite incompatible with the PSK.
			hello.pskIdentities = nil
			hello.pskBinders = nil
			goto setup_hello
		}

		// Update binders and obfuscated_ticket_age.
		ticketAge := c.config.time().Sub(time.Unix(int64(hs.session.createdAt), 0))
		hello.pskIdentities[0].obfuscatedTicketAge = uint32(ticketAge/time.Millisecond) + hs.session.ageAdd

		transcript := hs.suite.hash.New()
		transcript.Write([]byte{typeMessageHash, 0, 0, uint8(len(chHash))})
		transcript.Write(chHash)
		if err := transcriptMsg(hs.serverHello, transcript); err != nil {
			return err
		}

		if err := c.config.setupClientHello(hs.hello, hello, true); err != nil {
			return err
		}

		if err := computeAndUpdatePSK(hello, hs.binderKey, transcript, hs.suite.finishedHash); err != nil {
			return err
		}
		goto setup_ech
	}

setup_hello:
	if err := c.config.setupClientHello(hs.hello, hello, true); err != nil {
		return err
	}

setup_ech:
	switch c.echAccepted {
	case true:
		hs.echContext.innerHello = hello
		if err := transcriptMsg(hs.echContext.innerHello, hs.echContext.innerTranscript); err != nil {
			return err
		}

		if err := c.config.computeAndUpdateOuterECHExtension(hs.hello, hs.echContext.innerHello, hs.echContext, false); err != nil {
			return err
		}
	default:
		hs.hello = hello
	}

	if _, err := hs.c.writeHandshakeRecord(hs.hello, hs.transcript); err != nil {
		return err
	}

	// serverHelloMsg is not included in the transcript
	msg, err := c.readHandshake(nil)
	if err != nil {
		return err
	}

	serverHello, ok := msg.(*serverHelloMsg)
	if !ok {
		c.sendAlert(alertUnexpectedMessage)
		return unexpectedMessageError(serverHello, msg)
	}
	hs.serverHello = serverHello

	return hs.checkServerHelloOrHRR()
}

func (hs *clientHandshakeStateTLS13) processECHConfirmation() error {
	if hs.echContext == nil {
		return nil
	}

	// A HelloRetryRequest that does not confirm ECH rejects ECH for the
	// remainder of the handshake. In particular, a final ServerHello cannot
	// accept ECH after an unconfirmed retry.
	if hs.echContext.echRejected {
		return nil
	}

	c := hs.c

	confTranscript := cloneHash(hs.echContext.innerTranscript, hs.suite.hash)
	confTranscript.Write(hs.serverHello.original[:30])
	confTranscript.Write(make([]byte, 8))
	confTranscript.Write(hs.serverHello.original[38:])
	h := hs.suite.hash.New
	prk, err := hkdf.Extract(h, hs.echContext.innerHello.random, nil)
	if err != nil {
		c.sendAlert(alertInternalError)
		return err
	}

	acceptConfirmation := tls13.ExpandLabel(h, prk, echAcceptConfirmationLabel, confTranscript.Sum(nil), 8)
	if subtle.ConstantTimeCompare(acceptConfirmation, hs.serverHello.random[24:]) == 1 {
		hs.hello = hs.echContext.innerHello
		hs.transcript = hs.echContext.innerTranscript
		hs.extensions = hs.echContext.innerHello.exts
		c.serverName = c.config.ServerName
		c.echAccepted = true
		return nil
	}

	// If the server rejected ECH after accepting it in a HelloRetryRequest, the client must abort the handshake.
	if c.echAccepted {
		c.sendAlert(alertIllegalParameter)
		return errors.New("tls: server rejected ECH after accepting it in HelloRetryRequest")
	}

	hs.echContext.echRejected = true
	return nil
}

func (hs *clientHandshakeStateTLS13) processServerHello() error {
	c := hs.c

	if bytes.Equal(hs.serverHello.random, helloRetryRequestRandom) {
		c.sendAlert(alertUnexpectedMessage)
		return errors.New("tls: server sent two HelloRetryRequest messages")
	}

	if len(hs.serverHello.cookie) != 0 {
		c.sendAlert(alertUnsupportedExtension)
		return errors.New("tls: server sent a cookie in a normal ServerHello")
	}

	if hs.serverHello.selectedGroup != 0 {
		c.sendAlert(alertDecodeError)
		return errors.New("tls: malformed key_share extension")
	}

	// RFC 9849 permits this extension in HelloRetryRequest. A final
	// ServerHello signals ECH acceptance in its random field.
	if hs.serverHello.encryptedClientHello != nil {
		if len(hs.hello.encryptedClientHello) == 0 {
			c.sendAlert(alertUnsupportedExtension)
			return errors.New("tls: server sent an unsolicited encrypted_client_hello extension")
		}

		c.sendAlert(alertIllegalParameter)
		return errors.New("tls: server sent encrypted_client_hello extension in ServerHello")
	}

	if hs.serverHello.serverShare.group == 0 {
		c.sendAlert(alertIllegalParameter)
		return errors.New("tls: server did not send a key share")
	}
	if !slices.ContainsFunc(hs.keyShareKeys, func(keyShareKeys *keySharePrivateKeys) bool {
		if keyShareKeys.curveID != hs.serverHello.serverShare.group {
			return false
		}

		hs.keyShareKeys = []*keySharePrivateKeys{keyShareKeys}
		return true
	}) {
		c.sendAlert(alertIllegalParameter)
		return errors.New("tls: server selected unsupported group")
	}

	if err := c.dispatchExtensions(typeServerHello, hs.extensions, hs.serverHello.exts); err != nil {
		return err
	}

	if !hs.serverHello.selectedIdentityPresent {
		return nil
	}

	if int(hs.serverHello.selectedIdentity) >= len(hs.hello.pskIdentities) || (hs.echContext != nil && hs.echContext.echRejected) {
		c.sendAlert(alertIllegalParameter)
		return errors.New("tls: server selected an invalid PSK")
	}

	if len(hs.hello.pskIdentities) != 1 || hs.session == nil {
		return c.sendAlert(alertInternalError)
	}
	pskSuite := cipherSuiteTLS13ByID(hs.session.cipherSuite)
	if pskSuite == nil {
		return c.sendAlert(alertInternalError)
	}
	if pskSuite.hash != hs.suite.hash {
		c.sendAlert(alertIllegalParameter)
		return errors.New("tls: server selected an invalid PSK and cipher suite pair")
	}

	hs.usingPSK = true
	c.didResume = true
	c.peerCertificates = hs.session.peerCertificates
	c.verifiedChains = hs.session.verifiedChains
	c.verifiedDC = hs.session.verifiedDC
	c.ocspResponse = hs.session.ocspResponse
	c.scts = hs.session.scts
	return nil
}

func (hs *clientHandshakeStateTLS13) establishHandshakeKeys() error {
	c := hs.c

	serverShare := hs.serverHello.serverShare
	ke, err := keyExchangeForCurveID(serverShare.group)
	if err != nil {
		c.sendAlert(alertInternalError)
		return err
	}
	sharedKey, err := ke.clientSharedSecret(hs.keyShareKeys[0], serverShare.data)
	if err != nil {
		c.sendAlert(alertIllegalParameter)
		return errors.New("tls: invalid server key share")
	}
	c.curveID = serverShare.group

	earlySecret := hs.earlySecret
	if !hs.usingPSK {
		earlySecret = tls13.NewEarlySecret(hs.suite.hash.New, nil)
	}

	handshakeSecret := earlySecret.HandshakeSecret(sharedKey)

	clientSecret := handshakeSecret.ClientHandshakeTrafficSecret(hs.transcript)
	hs.handshakeSecret = clientSecret
	if !hs.hello.earlyData {
		// Ensure we have a handshake secret if we not offer Early Data.
		c.setWriteTrafficSecret(hs.suite, QUICEncryptionLevelHandshake, hs.handshakeSecret, maxPlaintextTLS13)
	}
	serverSecret := handshakeSecret.ServerHandshakeTrafficSecret(hs.transcript)
	if err := c.setReadTrafficSecret(hs.suite, QUICEncryptionLevelHandshake, serverSecret, maxPlaintextTLS13, false); err != nil {
		return err
	}

	err = c.config.writeKeyLog(keyLogLabelClientHandshake, hs.hello.random, clientSecret)
	if err != nil {
		c.sendAlert(alertInternalError)
		return err
	}

	err = c.config.writeKeyLog(keyLogLabelServerHandshake, hs.hello.random, serverSecret)
	if err != nil {
		c.sendAlert(alertInternalError)
		return err
	}

	hs.masterSecret = handshakeSecret.MasterSecret()

	return nil
}

func (hs *clientHandshakeStateTLS13) readServerParameters() error {
	c := hs.c

	msg, err := c.readHandshake(hs.transcript)
	if err != nil {
		return err
	}

	encryptedExtensions, ok := msg.(*encryptedExtensionsMsg)
	if !ok {
		c.sendAlert(alertUnexpectedMessage)
		return unexpectedMessageError(encryptedExtensions, msg)
	}

	if hs.hello.serverName == "" && encryptedExtensions.serverNameAck {
		c.sendAlert(alertUnsupportedExtension)
		return errors.New("tls: server sent an unexpected server_name extension")
	}

	if err := checkALPN(hs.hello.alpnProtocols, encryptedExtensions.alpnProtocol, c.quic != nil); err != nil {
		// RFC 8446 specifies that no_application_protocol is sent by servers, but
		// does not specify how clients handle the selection of an incompatible protocol.
		// RFC 9001 Section 8.1 specifies that QUIC clients send no_application_protocol
		// in this case. Always sending no_application_protocol seems reasonable.
		c.sendAlert(alertNoApplicationProtocol)
		return err
	}
	c.clientProtocol = encryptedExtensions.alpnProtocol

	if c.quic != nil {
		if encryptedExtensions.quicTransportParameters == nil {
			// RFC 9001 Section 8.2.
			c.sendAlert(alertMissingExtension)
			return errors.New("tls: server did not send a quic_transport_parameters extension")
		}
		c.quicSetTransportParameters(encryptedExtensions.quicTransportParameters)
	} else {
		if encryptedExtensions.quicTransportParameters != nil {
			c.sendAlert(alertUnsupportedExtension)
			return errors.New("tls: server sent an unexpected quic_transport_parameters extension")
		}
	}

	hs.maxRecvLimit = maxPlaintextTLS13
	hs.maxSentLimit = maxPlaintextTLS13
	if encryptedExtensions.limitSupported {
		if !hs.hello.limitSupported {
			c.sendAlert(alertIllegalParameter)
			return errors.New("tls: server sent unexpected record_size_limit")
		}

		if encryptedExtensions.recordSizeLimit < 64 || encryptedExtensions.recordSizeLimit > maxPlaintextTLS13 {
			c.sendAlert(alertIllegalParameter)
			return errors.New("tls: server sent an invalid record_size_limit")
		}

		hs.maxRecvLimit = hs.hello.recordSizeLimit
		hs.maxSentLimit = encryptedExtensions.recordSizeLimit

		c.out.limit = hs.maxSentLimit
	}

	switch {
	case encryptedExtensions.earlyData:
		if !hs.hello.earlyData {
			c.sendAlert(alertIllegalParameter)
			return errors.New("tls: server sent an unexpected early_data extension")
		}

		if hs.session.cipherSuite != c.cipherSuite {
			c.sendAlert(alertHandshakeFailure)
			return errors.New("tls: server accepted 0-RTT with the wrong cipher suite")
		}
		if hs.session.alpnProtocol != c.clientProtocol {
			c.sendAlert(alertHandshakeFailure)
			return errors.New("tls: server accepted 0-RTT with the wrong ALPN")
		}
		c.acceptedEarlyData()
		c.clientProtocolSetting = hs.session.alpnClientSetting
		c.serverProtocolSetting = hs.session.alpnServerSetting
		hs.earlyData = true
	case hs.hello.earlyData:
		c.rejectedEarlyData()
		c.setWriteTrafficSecret(hs.suite, QUICEncryptionLevelHandshake, hs.handshakeSecret, hs.maxSentLimit)
	}

	switch {
	case encryptedExtensions.alpnSettingLegacy:
		if !hasExtension[*extensions.LegacyALPS](hs.hello.exts) {
			c.sendAlert(alertUnsupportedExtension)
			return errors.New("tls: server sent application settings but client did not offer it")
		}

		if encryptedExtensions.alpnSettingPresent {
			c.sendAlert(alertIllegalParameter)
			return errors.New("tls: server sent multiple application settings")
		}

		hs.usingALPS = true
	case encryptedExtensions.alpnSettingPresent:
		if !hasExtension[*extensions.ALPS](hs.hello.exts) {
			c.sendAlert(alertUnsupportedExtension)
			return errors.New("tls: server sent application settings but client did not offer it")
		}

		if encryptedExtensions.alpnSettingLegacy {
			c.sendAlert(alertIllegalParameter)
			return errors.New("tls: server sent multiple application settings")
		}

		hs.usingALPS = true
	}
	if hs.usingALPS {
		if hs.earlyData {
			c.sendAlert(alertIllegalParameter)
			return errors.New("tls: server sent application settings in early handshake")
		}

		if encryptedExtensions.alpnProtocol == "" {
			c.sendAlert(alertIllegalParameter)
			return errors.New("tls: server sent application settings without ALPN")
		}

		if !slices.Contains(hs.hello.alpsProtocols, encryptedExtensions.alpnProtocol) {
			c.sendAlert(alertIllegalParameter)
			return errors.New("tls: server sent application settings for unsupported ALPN")
		}

		c.serverProtocolSetting = encryptedExtensions.alpnSetting
	}
	if encryptedExtensions.echRetryConfigs != nil {
		switch {
		case hs.echContext != nil:
			if c.echAccepted {
				c.sendAlert(alertUnsupportedExtension)
				return errors.New("tls: server sent encrypted client hello retry configs after accepting encrypted client hello")
			}

			hs.echContext.retryConfigs = encryptedExtensions.echRetryConfigs
		case len(hs.hello.encryptedClientHello) != 0:
			// RFC 9849, Section 6.2: when GREASE was sent, the client MUST
			// syntactically validate retry_configs and abort with decode_error
			// if invalid; otherwise it ignores them and MUST NOT save them.
			if _, err := parseECHConfigList(encryptedExtensions.echRetryConfigs); err != nil {
				c.sendAlert(alertDecodeError)
				return err
			}
		default:
			c.sendAlert(alertUnsupportedExtension)
			return errors.New("tls: server sent unsolicited encrypted client hello retry configs")
		}
	}

	if err := c.dispatchExtensions(typeEncryptedExtensions, hs.extensions, encryptedExtensions.exts); err != nil {
		return err
	}

	hs.parameters = encryptedExtensions
	return nil
}

func (hs *clientHandshakeStateTLS13) verifyServerDelegatedCredential(delegatedCredential *DelegatedCredential) error {
	c := hs.c

	cert := c.peerCertificates[0]
	if !isValidForDelegation(cert) {
		c.sendAlert(alertIllegalParameter)
		return errors.New("tls: server certificate not authorized for delegation")
	}

	now := c.config.time()
	notAfter := cert.NotBefore.Add(delegatedCredential.Credential.ValidTime)
	if notAfter.After(cert.NotAfter) {
		c.sendAlert(alertIllegalParameter)
		return fmt.Errorf("tls: invalid server delegated credential, credential time %s is after %s", notAfter.Format(time.RFC3339), cert.NotAfter.Format(time.RFC3339))
	}
	if now.After(notAfter) {
		c.sendAlert(alertIllegalParameter)
		return fmt.Errorf("tls: server delegated credential is expired, current time %s is after %s", now.Format(time.RFC3339), notAfter.Format(time.RFC3339))
	}

	lifetime := notAfter.Sub(now)
	if lifetime > maxDelegatetdCredentialLifetime {
		c.sendAlert(alertIllegalParameter)
		return fmt.Errorf("tls: invalid server delegated credential lifetime, current time %s is more than 7-day before %s", now.Format(time.RFC3339), notAfter.Format(time.RFC3339))
	}

	sigType, sigHash, err := typeAndHashFromSignatureScheme(delegatedCredential.Algorithm)
	if err != nil {
		return c.sendAlert(alertInternalError)
	}
	if sigType == signaturePKCS1v15 || sigHash == crypto.SHA1 {
		return c.sendAlert(alertInternalError)
	}
	credential, err := delegatedCredential.marshalWithoutSignature()
	if err != nil {
		c.sendAlert(alertInternalError)
		return err
	}
	signed := signedCredential(serverCredentialSignatureContext, cert.Raw, credential)
	if err := verifyHandshakeSignature(sigType, cert.PublicKey,
		sigHash, signed, delegatedCredential.Signature); err != nil {
		c.sendAlert(alertDecryptError)
		return errors.New("tls: invalid delegated credential signature by the server certificate: " + err.Error())
	}

	c.verifiedDC = delegatedCredential
	return nil
}

func (hs *clientHandshakeStateTLS13) readServerCertificate() error {
	c := hs.c

	// Either a PSK or a certificate is always used, but not both.
	// See RFC 8446, Section 4.1.1.
	if hs.usingPSK {
		// Make sure the connection is still being verified whether or not this
		// is a resumption. Resumptions currently don't reverify certificates so
		// they don't call verifyServerCertificate. See Issue 31641.
		if c.config.VerifyConnection != nil {
			if err := c.config.VerifyConnection(c.connectionStateLocked()); err != nil {
				c.sendAlert(alertBadCertificate)
				return err
			}
		}
		return nil
	}

	msg, err := c.readHandshake(hs.transcript)
	if err != nil {
		return err
	}

	certReq, ok := msg.(*certificateRequestMsgTLS13)
	if ok {
		hs.certReq = certReq

		if err := c.dispatchExtensions(typeCertificateRequest, hs.extensions, certReq.exts); err != nil {
			return err
		}

		msg, err = c.readHandshake(hs.transcript)
		if err != nil {
			return err
		}
	}

	var certMsg *certificateMsgTLS13
	switch msg := msg.(type) {
	case *certificateMsgTLS13:
		certMsg = msg
	case *compressedCertificateMsg:
		if len(hs.hello.supportedCompressionAlgorithmsCert) == 0 {
			c.sendAlert(alertUnexpectedMessage)
			return errors.New("tls: server sent a compressed certificate message, but we did not offer")
		}

		if !isSupportedCertificateCompressionAlgorithms(msg.algorithm, hs.hello.supportedCompressionAlgorithmsCert) {
			c.sendAlert(alertIllegalParameter)
			return errors.New("tls: server selected unsupported algorithm")
		}

		certMsg, err = msg.decompress()
		if err != nil {
			c.sendAlert(alertBadCertificate)
			return err
		}
	default:
		c.sendAlert(alertUnexpectedMessage)
		return unexpectedMessageError(msg, msg)
	}

	if len(certMsg.certificate.Certificate) == 0 {
		c.sendAlert(alertDecodeError)
		return errors.New("tls: received empty certificates message")
	}

	if !hs.hello.ocspStapling && certMsg.certificate.OCSPStaple != nil {
		c.sendAlert(alertUnsupportedExtension)
		return errors.New("tls: server sent unexpected OCSP staple")
	}

	if !hs.hello.scts && certMsg.certificate.SignedCertificateTimestamps != nil {
		c.sendAlert(alertUnsupportedExtension)
		return errors.New("tls: server sent unexpected SCTs")
	}

	if err := c.dispatchExtensions(typeCertificate, hs.extensions, certMsg.exts); err != nil {
		return err
	}

	c.scts = certMsg.certificate.SignedCertificateTimestamps
	c.ocspResponse = certMsg.certificate.OCSPStaple

	if err := c.verifyServerCertificate(certMsg.certificate.Certificate); err != nil {
		return err
	}

	publicKey := c.peerCertificates[0].PublicKey
	supportedSignatureAlgorithms := slices.DeleteFunc(slices.Clone(hs.hello.supportedSignatureAlgorithms), func(s SignatureScheme) bool { return isDisabledSignatureAlgorithm(VersionTLS13, s, false) })
	publicKeySignatureAlgorithms := signatureSchemesForPublicKey(c.vers, publicKey)
	if len(certMsg.delegatedCredential) != 0 {
		if len(hs.hello.supportedSignatureAlgorithmsDC) == 0 {
			c.sendAlert(alertUnexpectedMessage)
			return errors.New("tls: server sent an unexpected delegated credential extension")
		}

		delegatedCredential, err := parseDelegatedCredential(certMsg.delegatedCredential)
		if err != nil {
			c.sendAlert(alertDecodeError)
			return err
		}

		if !isSupportedSignatureAlgorithm(delegatedCredential.Algorithm, supportedSignatureAlgorithms) ||
			!isSupportedSignatureAlgorithm(delegatedCredential.Algorithm, publicKeySignatureAlgorithms) {
			c.sendAlert(alertIllegalParameter)
			return errors.New("tls: certificate used with invalid signature algorithm")
		}

		if !isSupportedSignatureAlgorithm(delegatedCredential.Credential.CertVerifyAlgorithm, signatureSchemesForPublicKeyDC(delegatedCredential.Credential.PublicKey)) {
			c.sendAlert(alertIllegalParameter)
			return errors.New("tls: delegated credential used with invalid signature algorithm")
		}

		if err := hs.verifyServerDelegatedCredential(&delegatedCredential); err != nil {
			return err
		}

		publicKey = c.verifiedDC.Credential.PublicKey
		supportedSignatureAlgorithms = slices.DeleteFunc(slices.Clone(hs.hello.supportedSignatureAlgorithmsDC), func(s SignatureScheme) bool { return isDisabledSignatureAlgorithm(VersionTLS13, s, false) })
		publicKeySignatureAlgorithms = []SignatureScheme{c.verifiedDC.Credential.CertVerifyAlgorithm}
	}

	// certificateVerifyMsg is included in the transcript, but not until
	// after we verify the handshake signature, since the state before
	// this message was sent is used.
	msg, err = c.readHandshake(nil)
	if err != nil {
		return err
	}

	certVerify, ok := msg.(*certificateVerifyMsg)
	if !ok {
		c.sendAlert(alertUnexpectedMessage)
		return unexpectedMessageError(certVerify, msg)
	}

	// See RFC 8446, Section 4.4.3.
	if !isSupportedSignatureAlgorithm(certVerify.signatureAlgorithm, supportedSignatureAlgorithms) ||
		!isSupportedSignatureAlgorithm(certVerify.signatureAlgorithm, publicKeySignatureAlgorithms) {
		c.sendAlert(alertIllegalParameter)
		return errors.New("tls: certificate or delegated credential used with invalid signature algorithm")
	}
	sigType, sigHash, err := typeAndHashFromSignatureScheme(certVerify.signatureAlgorithm)
	if err != nil {
		return c.sendAlert(alertInternalError)
	}
	if sigType == signaturePKCS1v15 || sigHash == crypto.SHA1 {
		return c.sendAlert(alertInternalError)
	}
	signed := signedMessage(serverSignatureContext, hs.transcript)
	if err := verifyHandshakeSignature(sigType, publicKey,
		sigHash, signed, certVerify.signature); err != nil {
		c.sendAlert(alertDecryptError)
		return errors.New("tls: invalid signature by the server certificate: " + err.Error())
	}
	c.peerSigAlg = certVerify.signatureAlgorithm

	if err := transcriptMsg(certVerify, hs.transcript); err != nil {
		return err
	}

	return nil
}

func (hs *clientHandshakeStateTLS13) readServerFinished() error {
	c := hs.c

	// finishedMsg is included in the transcript, but not until after we
	// check the client version, since the state before this message was
	// sent is used during verification.
	msg, err := c.readHandshake(nil)
	if err != nil {
		return err
	}

	finished, ok := msg.(*finishedMsg)
	if !ok {
		c.sendAlert(alertUnexpectedMessage)
		return unexpectedMessageError(finished, msg)
	}

	expectedMAC := hs.suite.finishedHash(c.in.trafficSecret, hs.transcript)
	if !hmac.Equal(expectedMAC, finished.verifyData) {
		c.sendAlert(alertDecryptError)
		return errors.New("tls: invalid server finished hash")
	}

	if err := transcriptMsg(finished, hs.transcript); err != nil {
		return err
	}

	// Derive secrets that take context through the server Finished.

	hs.trafficSecret = hs.masterSecret.ClientApplicationTrafficSecret(hs.transcript)
	serverSecret := hs.masterSecret.ServerApplicationTrafficSecret(hs.transcript)
	if err := c.setReadTrafficSecret(hs.suite, QUICEncryptionLevelApplication, serverSecret, hs.maxRecvLimit, false); err != nil {
		return err
	}

	err = c.config.writeKeyLog(keyLogLabelClientTraffic, hs.hello.random, hs.trafficSecret)
	if err != nil {
		c.sendAlert(alertInternalError)
		return err
	}
	err = c.config.writeKeyLog(keyLogLabelServerTraffic, hs.hello.random, serverSecret)
	if err != nil {
		c.sendAlert(alertInternalError)
		return err
	}

	c.ekm = hs.suite.exportKeyingMaterial(hs.masterSecret, hs.transcript)

	return nil
}

func (hs *clientHandshakeStateTLS13) sendClientParameters() error {
	c := hs.c

	if !hs.usingALPS {
		return nil
	}

	if hs.echContext != nil && hs.echContext.echRejected {
		encryptedExtensions := new(encryptedExtensionsMsg)
		encryptedExtensions.alpnSettingLegacy = hs.parameters.alpnSettingLegacy
		encryptedExtensions.alpnSettingPresent = hs.parameters.alpnSettingPresent
		encryptedExtensions.alpnSetting = nil
		encryptedExtensions.exts = hs.extensions

		if _, err := hs.c.writeHandshakeRecord(encryptedExtensions, hs.transcript); err != nil {
			return err
		}

		c.clientProtocolSetting = nil
		return nil
	}

	var clientProtocolSetting []byte
	var ok bool
	if c.config.GetProtoSetting != nil {
		clientProtocolSetting, ok = c.config.GetProtoSetting(c.clientProtocol, c.serverProtocolSetting)
	} else {
		clientProtocolSetting, ok = c.config.NextProtoSettings[c.clientProtocol]
	}
	if !ok {
		c.sendAlert(alertIllegalParameter)
		return errors.New("tls: server selected ALPN doesn't match a client ALPS")
	}

	encryptedExtensions := new(encryptedExtensionsMsg)
	encryptedExtensions.alpnSettingLegacy = hs.parameters.alpnSettingLegacy
	encryptedExtensions.alpnSettingPresent = hs.parameters.alpnSettingPresent
	encryptedExtensions.alpnSetting = clientProtocolSetting
	encryptedExtensions.exts = hs.extensions

	if _, err := hs.c.writeHandshakeRecord(encryptedExtensions, hs.transcript); err != nil {
		return err
	}

	c.clientProtocolSetting = clientProtocolSetting
	return nil
}

func (hs *clientHandshakeStateTLS13) pickDelegatedCredential(cert *Certificate) *DelegatedCredential {
	if len(cert.Certificate) == 0 {
		return nil
	}

	if len(hs.certReq.supportedSignatureAlgorithmsDC) == 0 {
		return nil
	}

	if !hasExtension[*extensions.DelegatedCredentials](hs.extensions) {
		return nil
	}

	for _, delegatedCredential := range cert.DelegatedCredentials {
		if !isSupportedSignatureAlgorithm(delegatedCredential.Algorithm, hs.certReq.supportedSignatureAlgorithms) {
			continue
		}

		if !isSupportedSignatureAlgorithm(delegatedCredential.Credential.CertVerifyAlgorithm, hs.certReq.supportedSignatureAlgorithmsDC) {
			continue
		}

		_, ok := delegatedCredential.PrivateKey.(crypto.Signer)
		if !ok {
			continue
		}

		return &delegatedCredential
	}

	return nil
}

func (hs *clientHandshakeStateTLS13) sendClientCertificate() error {
	c := hs.c

	if hs.certReq == nil {
		return nil
	}

	if hs.echContext != nil && hs.echContext.echRejected {
		if _, err := hs.c.writeHandshakeRecord(&certificateMsgTLS13{}, hs.transcript); err != nil {
			return err
		}
		return nil
	}

	cert, err := c.getClientCertificate(&CertificateRequestInfo{
		AcceptableCAs:      hs.certReq.certificateAuthorities,
		SignatureSchemes:   hs.certReq.supportedSignatureAlgorithms,
		SignatureSchemesDC: hs.certReq.supportedSignatureAlgorithmsDC,
		Version:            c.vers,
		ctx:                hs.ctx,
	})
	if err != nil {
		return err
	}
	hs.c.localCertificate = cert.Certificate

	var certificateCompressionAlgorithm CertificateCompressionAlgorithm
	for _, algorithm := range c.config.certificateCompressionPreferences() {
		if isGREASE(algorithm) {
			continue
		}

		if slices.Contains(hs.certReq.supportedCompressionAlgorithmsCert, algorithm) {
			certificateCompressionAlgorithm = algorithm
			break
		}
	}

	var delegatedCredential []byte
	dc := hs.pickDelegatedCredential(cert)
	if dc != nil {
		delegatedCredential, err = dc.marshal()
		if err != nil {
			c.sendAlert(alertInternalError)
			return err
		}
	}

	certMsg := new(certificateMsgTLS13)

	certMsg.certificate = cert
	certMsg.scts = hs.certReq.scts && len(cert.SignedCertificateTimestamps) > 0
	certMsg.ocspStapling = hs.certReq.ocspStapling && len(cert.OCSPStaple) > 0
	certMsg.delegatedCredential = delegatedCredential
	certMsg.exts = hs.extensions

	var msg handshakeMessage = certMsg
	if certificateCompressionAlgorithm != 0 {
		var err error
		msg, err = certMsg.compress(certificateCompressionAlgorithm)
		if err != nil {
			c.sendAlert(alertInternalError)
			return err
		}
	}

	if _, err := hs.c.writeHandshakeRecord(msg, hs.transcript); err != nil {
		return err
	}

	// If we sent an empty certificate message, skip the CertificateVerify.
	if len(cert.Certificate) == 0 {
		return nil
	}

	certVerifyMsg := new(certificateVerifyMsg)
	certVerifyMsg.hasSignatureAlgorithm = true

	var privateKey crypto.PrivateKey
	if dc != nil {
		certVerifyMsg.signatureAlgorithm = dc.Credential.CertVerifyAlgorithm
		privateKey = dc.PrivateKey
	} else {
		certVerifyMsg.signatureAlgorithm, err = selectSignatureScheme(c.vers, cert, hs.certReq.supportedSignatureAlgorithms)
		if err != nil {
			// getClientCertificate returned a certificate incompatible with the
			// CertificateRequestInfo supported signature algorithms.
			c.sendAlert(alertHandshakeFailure)
			return err
		}
		privateKey = cert.PrivateKey
	}

	sigType, sigHash, err := typeAndHashFromSignatureScheme(certVerifyMsg.signatureAlgorithm)
	if err != nil {
		return c.sendAlert(alertInternalError)
	}

	signed := signedMessage(clientSignatureContext, hs.transcript)
	signOpts := crypto.SignerOpts(sigHash)
	if sigType == signatureRSAPSS {
		signOpts = &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: sigHash}
	}
	sig, err := crypto.SignMessage(privateKey.(crypto.Signer), c.config.rand(), signed, signOpts)
	if err != nil {
		c.sendAlert(alertInternalError)
		return errors.New("tls: failed to sign handshake: " + err.Error())
	}
	certVerifyMsg.signature = sig

	if _, err := hs.c.writeHandshakeRecord(certVerifyMsg, hs.transcript); err != nil {
		return err
	}

	return nil
}

func (hs *clientHandshakeStateTLS13) sendClientEndOfEarly() error {
	c := hs.c

	if c.quic != nil {
		return nil
	}

	if _, err := hs.c.writeHandshakeRecord(new(endOfEarlyDataMsg), hs.transcript); err != nil {
		return err
	}

	return nil
}

func (hs *clientHandshakeStateTLS13) sendClientFinished() error {
	c := hs.c

	finished := &finishedMsg{
		verifyData: hs.suite.finishedHash(c.out.trafficSecret, hs.transcript),
	}

	if _, err := hs.c.writeHandshakeRecord(finished, hs.transcript); err != nil {
		return err
	}

	c.setWriteTrafficSecret(hs.suite, QUICEncryptionLevelApplication, hs.trafficSecret, hs.maxSentLimit)

	if !c.config.SessionTicketsDisabled && c.config.ClientSessionCache != nil {
		c.resumptionSecret = hs.masterSecret.ResumptionMasterSecret(hs.transcript)
	}
	return nil
}

func (c *Conn) handleNewSessionTicket(msg *newSessionTicketMsgTLS13) error {
	if !c.isClient {
		c.sendAlert(alertUnexpectedMessage)
		return errors.New("tls: received new session ticket from a client")
	}

	if c.config.SessionTicketsDisabled || c.config.ClientSessionCache == nil {
		return nil
	}

	// See RFC 8446, Section 4.6.1.
	if msg.lifetime == 0 {
		return nil
	}
	lifetime := time.Duration(msg.lifetime) * time.Second
	if lifetime > maxSessionTicketLifetime {
		c.sendAlert(alertIllegalParameter)
		return errors.New("tls: received a session ticket with invalid lifetime")
	}

	if len(msg.label) == 0 {
		c.sendAlert(alertDecodeError)
		return errors.New("tls: received a session ticket with empty opaque ticket label")
	}

	// RFC 9001, Section 4.6.1
	if c.quic != nil && msg.earlyData && msg.maxEarlyData != quicMaxEarlyData {
		c.sendAlert(alertIllegalParameter)
		return errors.New("tls: invalid early data for QUIC connection")
	}

	cipherSuite := cipherSuiteTLS13ByID(c.cipherSuite)
	if cipherSuite == nil || c.resumptionSecret == nil {
		return c.sendAlert(alertInternalError)
	}

	psk := tls13.ExpandLabel(cipherSuite.hash.New, c.resumptionSecret, "resumption",
		msg.nonce, cipherSuite.hash.Size())

	session := c.sessionState()
	session.secret = psk
	session.useBy = uint64(c.config.time().Add(lifetime).Unix())
	session.ageAdd = msg.ageAdd
	session.EarlyData = msg.maxEarlyData > 0
	session.maxEarlyData = msg.maxEarlyData
	session.ticket = msg.label
	if c.quic != nil && c.quic.enableSessionEvents {
		c.quicStoreSession(session)
		return nil
	}
	cs := &ClientSessionState{session: session}
	if cacheKey := c.clientSessionCacheKey(); cacheKey != "" {
		c.config.ClientSessionCache.Put(cacheKey, cs)
	}

	return nil
}
