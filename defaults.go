// Copyright 2024 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tls

import (
	"crypto"
	"slices"

	"gitlab.com/go-extension/tls/extensions"
)

// Defaults are collected in this file to allow distributions to more easily patch
// them to apply local policies.

// defaultCurvePreferences is the default set of supported key exchanges, as
// well as the preference order.
func defaultCurvePreferences() []CurveID {
	return []CurveID{
		X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024,
		CurveP384, CurveP521, X25519, CurveP256,
	}
}

func defaultCipherSuites(aesGCMPreferred bool) []uint16 {
	cipherSuites := supportedCipherSuites(aesGCMPreferred)
	return slices.DeleteFunc(cipherSuites, func(c uint16) bool {
		return disabledCipherSuites[c] || extendedCipherSuites[c]
	})
}

var defaultCipherSuitesTLS13 = []uint16{
	TLS_AES_128_GCM_SHA256,
	TLS_AES_256_GCM_SHA384,
	TLS_AES_128_CCM_SHA256,
	TLS_AES_128_CCM_8_SHA256,
	TLS_CHACHA20_POLY1305_SHA256,
	TLS_SM4_GCM_SM3,
	TLS_SM4_CCM_SM3,
}

var defaultCipherSuitesTLS13NoAES = []uint16{
	TLS_CHACHA20_POLY1305_SHA256,
	TLS_AES_128_GCM_SHA256,
	TLS_AES_256_GCM_SHA384,
	TLS_AES_128_CCM_SHA256,
	TLS_AES_128_CCM_8_SHA256,
	TLS_SM4_GCM_SM3,
	TLS_SM4_CCM_SM3,
}

// defaultCertificateCompressionAlgorithms returns the supported certificate compression algorithms for
// the given range of TLS versions, to advertise in CertificateRequest messages. An algorithm is included if it is enabled at any
// version in the range.
func defaultCertificateCompressionAlgorithms(maxVersion uint16) []CertificateCompressionAlgorithm {
	if maxVersion < VersionTLS13 {
		return nil
	}
	return supportedCertificateCompressionAlgorithms()
}

// defaultSignatureAlgorithms returns the supported signature algorithms for
// the given range of TLS versions, to advertise in ClientHello and
// CertificateRequest messages. An algorithm is included if it is enabled at any
// version in the range.
func defaultSignatureAlgorithms(minVers, maxVers uint16) []SignatureScheme {
	sigAlgs := supportedSignatureAlgorithms()
	return slices.DeleteFunc(sigAlgs, func(s SignatureScheme) bool {
		// We don't advertise SHA-1 signatures in the signature_algorithms extension by default
		// We don't use tlssha1 GODEBUG to control them, use SignatureSchemePrefer.
		_, sigHash, _ := typeAndHashFromSignatureScheme(s)
		if sigHash == crypto.SHA1 {
			return true
		}

		for v := minVers; v <= maxVers; v++ {
			if !isDisabledSignatureAlgorithm(v, s, sigAlgHandshake) {
				return false
			}
		}
		return true
	})
}

// defaultSignatureAlgorithmsCert returns the algorithms to advertise for
// signatures in certificates.
func defaultSignatureAlgorithmsCert(minVers, maxVers uint16) []SignatureScheme {
	sigAlgs := supportedSignatureAlgorithms()
	return slices.DeleteFunc(sigAlgs, func(s SignatureScheme) bool {
		// Omit ML-DSA from signature_algorithms_cert to work around
		// non-compliant middleboxes. See go.dev/issue/81199.
		switch s {
		case MLDSA44, MLDSA65, MLDSA87:
			return true
		}

		for v := minVers; v <= maxVers; v++ {
			if !isDisabledSignatureAlgorithm(v, s, sigAlgCertificate) {
				return false
			}
		}
		return true
	})
}

// defaultSignatureAlgorithmsDC returns the algorithms to advertise for
// signatures in delegated credentials.
func defaultSignatureAlgorithmsDC(minVers, maxVers uint16) []SignatureScheme {
	sigAlgs := supportedSignatureAlgorithms()
	return slices.DeleteFunc(sigAlgs, func(s SignatureScheme) bool {
		for v := minVers; v <= maxVers; v++ {
			if !isDisabledSignatureAlgorithm(v, s, sigAlgDelegatedCredential) {
				return false
			}
		}
		return true
	})
}

var defaultBehavior = &Behavior{
	MaxUselessRecords: maxUselessRecords,
}

func defaultInnerExtensions() []Extension {
	return []Extension{
		&extensions.ServerNameIndication{},
		&extensions.SCT{},
		&extensions.EarlyData{},
		&extensions.QUICTransportParameters{},
		&extensions.EncryptedClientHello{},

		&extensions.ECHOuter{},

		&extensions.PreSharedKey{},
	}
}

func defaultOuterExtensions() []Extension {
	return []Extension{
		&extensions.ServerNameIndication{},
		&extensions.SCT{},
		&extensions.EarlyData{},
		&extensions.QUICTransportParameters{},
		&extensions.EncryptedClientHello{},

		&extensions.StatusRequest{},
		&extensions.SupportedGroups{},
		&extensions.SignatureAlgorithms{},
		&extensions.SignatureAlgorithmsCert{},
		&extensions.CertificateAuthorities{},
		&extensions.ALPN{},
		&extensions.SupportedVersions{},
		&extensions.Cookie{},
		&extensions.KeyShare{},
		&extensions.PSKModes{},

		&extensions.PreSharedKey{},
	}
}

func defaultCompressedExtensions() []Extension {
	return []Extension{
		&extensions.StatusRequest{},
		&extensions.SupportedGroups{},
		&extensions.SignatureAlgorithms{},
		&extensions.SignatureAlgorithmsCert{},
		&extensions.CertificateAuthorities{},
		&extensions.ALPN{},
		&extensions.SupportedVersions{},
		&extensions.Cookie{},
		&extensions.KeyShare{},
		&extensions.PSKModes{},
	}
}

func defaultExtensions(isClient bool) []Extension {
	if isClient {
		return defaultClientExtensions()
	}

	return defaultServerExtensions()
}

func defaultClientExtensions() []Extension {
	return []Extension{
		&extensions.ServerNameIndication{},
		&extensions.SupportedPoints{},
		&extensions.SessionTicket{},
		&extensions.RenegotiationInfo{},
		&extensions.ExtendedMasterSecret{},
		&extensions.SCT{},
		&extensions.EarlyData{},
		&extensions.QUICTransportParameters{},
		&extensions.EncryptedClientHello{},

		&extensions.StatusRequest{},
		&extensions.SupportedGroups{},
		&extensions.SignatureAlgorithms{},
		&extensions.SignatureAlgorithmsCert{},
		&extensions.CertificateAuthorities{},
		&extensions.ALPN{},
		&extensions.SupportedVersions{},
		&extensions.Cookie{},
		&extensions.KeyShare{},
		&extensions.PSKModes{},

		&extensions.PreSharedKey{},
	}
}

func defaultServerExtensions() []Extension {
	return []Extension{
		&extensions.StatusRequest{},
		&extensions.SessionTicket{},
		&extensions.RenegotiationInfo{},
		&extensions.ExtendedMasterSecret{},
		&extensions.ALPN{},
		&extensions.QUICTransportParameters{},
		&extensions.EarlyData{},
		&extensions.SCT{},
		&extensions.SignatureAlgorithms{},
		&extensions.SignatureAlgorithmsCert{},
		&extensions.CertificateAuthorities{},
		&extensions.SupportedVersions{},
		&extensions.KeyShare{},
		&extensions.PreSharedKey{},
		&extensions.Cookie{},
		&extensions.SupportedPoints{},
		&extensions.EncryptedClientHello{},
		&extensions.ServerNameIndication{},
	}
}

var emptyECHConfig ECHConfig

func defaultEncryptedClientHelloConfig() *ECHConfig {
	return &emptyECHConfig
}
