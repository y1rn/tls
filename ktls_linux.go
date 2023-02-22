// Copyright 2010 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tls

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
	"unsafe"

	"github.com/blang/semver/v4"
	"golang.org/x/sys/unix"
)

const (
	TCP_ULP = 31
	SOL_TLS = 282

	TLS_TX               = 1
	TLS_RX               = 2
	TLS_TX_ZEROCOPY_RO   = 3 // TX zerocopy (only sendfile now)
	TLS_RX_EXPECT_NO_PAD = 4 // Attempt opportunistic zero-copy, TLS 1.3 only

	TLS_SET_RECORD_TYPE = 1
	TLS_GET_RECORD_TYPE = 2

	kTLSOverhead = 16
)

var (
	kTLSSupport bool

	// kTLSSupportTX is true when kTLSSupport is true
	kTLSSupportTX bool
	kTLSSupportRX bool

	// kTLSSupportAESGCM128 is true when kTLSSupport is true
	kTLSSupportAESGCM128        bool
	kTLSSupportAESGCM256        bool
	kTLSSupportAESCCM128        bool
	kTLSSupportCHACHA20POLY1305 bool

	kTLSSupportTLS13TX bool
	// TLS1.3 RX is buggy in kernel 5.15, got weird package lost
	// TODO: test it on kernel 5.19 or 6+
	kTLSSupportTLS13RX bool

	// available in kernel >= 5.19 or 6+
	kTLSSupportZEROCOPY bool

	// available in kernel 6+
	kTLSSupportNOPAD bool
)

func init() {
	if !kTLSEnabled {
		return
	}

	// when kernel tls module enabled, /sys/module/tls is available
	_, err := os.Stat("/sys/module/tls")
	if err != nil {
		Debugln("kTLS: kernel tls module not enabled")
		return
	}
	kTLSSupport = true
	Debugf("kTLS Enabled Status: %v", kTLSSupport)
	// no need to check further, as KTLS is disabled
	if !kTLSSupport {
		return
	}

	var uname unix.Utsname
	if err := unix.Uname(&uname); err != nil {
		Debugf("kTLS: call uname failed %v", err)
		return
	}

	kernelVersion, err := semver.Parse(strings.Trim(string(uname.Release[:]), "\x00"))
	if err != nil {
		Debugf("kTLS: parse release failed %v", err)
		return
	}

	Debugf("Kernel Version: %s", kernelVersion.String())

	if kernelVersion.GTE(semver.MustParse("4.13")) {
		kTLSSupportTX = true
		kTLSSupportAESGCM128 = true
	}

	if kernelVersion.GTE(semver.MustParse("4.17")) {
		kTLSSupportRX = true
	}

	if kernelVersion.GTE(semver.MustParse("5.1")) {
		kTLSSupportAESGCM256 = true
		kTLSSupportTLS13TX = true
	}

	if kernelVersion.GTE(semver.MustParse("5.2")) {
		kTLSSupportAESCCM128 = true
	}

	if kernelVersion.GTE(semver.MustParse("5.11")) {
		kTLSSupportCHACHA20POLY1305 = true
	}

	if kernelVersion.GTE(semver.MustParse("5.16")) {
		// SM4_GCM, SM4_CCM (not supported)
	}

	if kernelVersion.GTE(semver.MustParse("5.19")) {
		kTLSSupportZEROCOPY = true
		kTLSSupportTLS13RX = true
	}

	if kernelVersion.Major > 5 {
		kTLSSupportNOPAD = true
	}

	if kernelVersion.GTE(semver.MustParse("6.1")) {
		// ARIA_128_GCM, ARIA_256_GCM
	}

	Debugln("======Supported Features======")
	Debugf("kTLS TX: %v", kTLSSupportTX)
	Debugf("kTLS RX: %v", kTLSSupportRX)
	Debugf("kTLS TLS 1.3 TX: %v", kTLSSupportTLS13TX)
	Debugf("kTLS TLS 1.3 RX: %v", kTLSSupportTLS13RX)
	Debugf("kTLS TX ZeroCopy: %v", kTLSSupportZEROCOPY)
	Debugf("kTLS RX Expected No Pad: %v", kTLSSupportNOPAD)

	Debugln("=========CipherSuites=========")
	Debugf("kTLS AES-GCM-128: %v", kTLSSupportAESGCM128)
	Debugf("kTLS AES-GCM-256: %v", kTLSSupportAESGCM256)
	Debugf("kTLS AES-CCM-128: %v", kTLSSupportAESCCM128)
	Debugf("kTLS CHACHA20POLY1305: %v", kTLSSupportCHACHA20POLY1305)
}

func (c *Conn) setupKernelTLS(cipherSuiteID uint16) error {
	if !kTLSSupport {
		return nil
	}

	switch cipherSuiteID {
	// Kernel TLS 1.2
	case TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, TLS_RSA_WITH_AES_128_GCM_SHA256:
		if !kTLSSupportAESGCM128 {
			return nil
		}
		Debugln("try to enable kernel tls AES_128_GCM for tls 1.2")
		return ktlsEnableAES(c, VersionTLS12, ktlsEnableAES128GCM, 16, c.in.key, c.out.key, c.in.iv, c.out.iv)
	case TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, TLS_RSA_WITH_AES_256_GCM_SHA384:
		if !kTLSSupportAESGCM256 {
			return nil
		}
		Debugln("try to enable kernel tls AES_256_GCM for tls 1.2")
		return ktlsEnableAES(c, VersionTLS12, ktlsEnableAES256GCM, 32, c.in.key, c.out.key, c.in.iv, c.out.iv)
	case TLS_ECDHE_ECDSA_WITH_AES_128_CCM_SHA256, TLS_RSA_WITH_AES_128_CCM_SHA256:
		if !kTLSSupportAESCCM128 {
			return nil
		}
		Debugln("try to enable kernel tls AES_128_CCM for tls 1.2")
		return ktlsEnableAES(c, VersionTLS12, ktlsEnableAES128CCM, 16, c.in.key, c.out.key, c.in.iv, c.out.iv)

	case TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256, TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256:
		if !kTLSSupportCHACHA20POLY1305 {
			return nil
		}
		Debugln("try to enable kernel tls CHACHA20_POLY1305 for tls 1.2")
		return ktlsEnableCHACHA20(c, VersionTLS12, c.in.key, c.out.key, c.in.iv, c.out.iv)

	// Kernel TLS 1.3
	case TLS_AES_128_GCM_SHA256:
		if !kTLSSupportAESGCM128 || !kTLSSupportTLS13TX {
			return nil
		}
		Debugln("try to enable kernel tls AES_128_GCM for tls 1.3")
		return ktlsEnableAES(c, VersionTLS13, ktlsEnableAES128GCM, 16, c.in.key, c.out.key, c.in.iv, c.out.iv)
	case TLS_AES_256_GCM_SHA384:
		if !kTLSSupportAESGCM256 || !kTLSSupportTLS13TX {
			return nil
		}
		Debugln("try to enable kernel tls AES_256_GCM tls 1.3")
		return ktlsEnableAES(c, VersionTLS13, ktlsEnableAES256GCM, 32, c.in.key, c.out.key, c.in.iv, c.out.iv)
	case TLS_AES_128_CCM_SHA256:
		if !kTLSSupportAESCCM128 {
			return nil
		}
		Debugln("try to enable kernel tls AES_128_CCM for tls 1.3")
		return ktlsEnableAES(c, VersionTLS13, ktlsEnableAES128CCM, 16, c.in.key, c.out.key, c.in.iv, c.out.iv)

	case TLS_CHACHA20_POLY1305_SHA256:
		if !kTLSSupportCHACHA20POLY1305 || !kTLSSupportTLS13TX {
			return nil
		}
		Debugln("try to enable kernel tls CHACHA20_POLY1305 for tls 1.3")
		return ktlsEnableCHACHA20(c, VersionTLS13, c.in.key, c.out.key, c.in.iv, c.out.iv)
	}
	return nil
}

func (c *Conn) readKernelRecord(handshakeState uint32) (typ recordType, data []byte, err error) {
	/*
		if handshakeState != handshakeCompleted {
			c.sendAlertLocked(alertInternalError)
			err = c.in.setErrorLocked(errors.New("tls: internal error: set kTLSCipher before handshake completed"))
			return
		}
	*/

	var rwc syscall.RawConn
	{
		conn, ok := c.conn.(syscall.Conn)
		if !ok {
			err = errors.New("unsupported conn types")
			return
		}

		rwc, err = conn.SyscallConn()
		if err != nil {
			return
		}
	}

	if c.rawInput.Len() < maxPlaintext {
		c.rawInput.Grow(maxPlaintext - c.rawInput.Len())
	}

	var n int
	data = c.rawInput.Bytes()[:maxPlaintext]

	// cmsg for record type
	buffer := make([]byte, unix.CmsgSpace(1))
	cmsg := (*unix.Cmsghdr)(unsafe.Pointer(&buffer[0]))
	cmsg.SetLen(unix.CmsgLen(1))

	var iov unix.Iovec
	iov.Base = &data[0]
	iov.SetLen(len(data))

	var msg unix.Msghdr
	msg.Control = &buffer[0]
	msg.Controllen = cmsg.Len
	msg.Iov = &iov
	msg.Iovlen = 1

	er := rwc.Read(func(fd uintptr) bool {
		flags := 0
		n, err = recvmsg(fd, &msg, flags)
		if err == unix.EAGAIN {
			// data is not ready, goroutine will be parked
			return false
		}
		// n should not be zero when err == nil
		if err == nil && n == 0 {
			err = io.EOF
		}
		return true
	})
	if er != nil {
		err = er
	}

	if err != nil {
		Debugln("kTLS: recvmsg failed:", err)
		return
	}

	if n < 0 {
		n = 0
		err = fmt.Errorf("unknown size received: %d", n)
	}

	if n == 0 {
		data = data[:0]
		return
	}

	if cmsg.Level != SOL_TLS {
		Debugf("kTLS: unsupported cmsg level: %d", cmsg.Level)
		err = fmt.Errorf("unsupported cmsg level: %d", cmsg.Level)
		return
	}

	if cmsg.Type != TLS_GET_RECORD_TYPE {
		Debugf("kTLS: unsupported cmsg type: %d", cmsg.Type)
		err = fmt.Errorf("unsupported cmsg type: %d", cmsg.Type)
		return
	}

	typ = recordType(buffer[unix.SizeofCmsghdr])
	data = data[:n]

	Debugf("kTLS: recvmsg, type: %d, payload len: %d", typ, n)
	// TODO: process the data here instead of goto processMessage
	// && try to use ktlsReadRecord to write data directly into input
	// rather than copy it later.
	return
}

func (c *Conn) writeKernelRecord(typ recordType, data []byte) (n int, err error) {
	if typ == recordTypeApplicationData {
		return c.write(data)
	}

	var rwc syscall.RawConn
	{
		conn, ok := c.conn.(syscall.Conn)
		if !ok {
			err = errors.New("unsupported conn types")
			return
		}

		rwc, err = conn.SyscallConn()
		if err != nil {
			return
		}
	}

	// cmsg for record type
	buffer := make([]byte, unix.CmsgSpace(1))
	cmsg := (*unix.Cmsghdr)(unsafe.Pointer(&buffer[0]))
	cmsg.SetLen(unix.CmsgLen(1))
	buffer[unix.SizeofCmsghdr] = byte(typ)
	cmsg.Level = SOL_TLS
	cmsg.Type = TLS_SET_RECORD_TYPE

	var iov unix.Iovec
	iov.Base = &data[0]
	iov.SetLen(len(data))

	var msg unix.Msghdr
	msg.Control = &buffer[0]
	msg.Controllen = cmsg.Len
	msg.Iov = &iov
	msg.Iovlen = 1

	ew := rwc.Write(func(fd uintptr) bool {
		flags := 0
		n, err = sendmsg(fd, &msg, flags)
		if err == unix.EAGAIN {
			// data is not ready, goroutine will be parked
			return false
		}
		if err != nil {
			Debugln("kTLS: sendmsg failed:", err)
		}
		return true
	})
	if ew != nil {
		err = ew
	}

	Debugf("kTLS: sendmsg, type: %d, payload len: %d", typ, len(data))
	return
}

func (c *Conn) ReadFrom(r io.Reader) (n int64, err error) {
	if err := c.Handshake(); err != nil {
		return 0, err
	}

	if !c.in.usingKernel() {
		return io.Copy(c, &warppedConn{c})
	}

	return io.Copy(c.conn, r)
}

func (c *Conn) WriteTo(w io.Writer) (n int64, err error) {
	if err := c.Handshake(); err != nil {
		return 0, err
	}

	if !c.out.usingKernel() {
		return io.Copy(w, &warppedConn{c})
	}

	// FIXME read at least one record for io.EOF and so on ?
	//if conn, ok := w.(*net.TCPConn); ok {
	//	buf := make([]byte, 16*1024)
	//	n, err := ktlsReadRecord(conn, buf)
	//	if err != nil {
	//		wn, _ := w.Write(buf[:n])
	//		return int64(wn), err
	//	}
	//	wn, err := w.Write(buf[:n])
	//	if err != nil {
	//		return int64(wn), err
	//	}
	//}
	return io.Copy(w, c.conn)
}

func recvmsg(fd uintptr, msg *unix.Msghdr, flags int) (n int, err error) {
	r0, _, e1 := unix.Syscall(unix.SYS_RECVMSG, fd, uintptr(unsafe.Pointer(msg)), uintptr(flags))
	n = int(r0)
	if e1 != 0 {
		err = errnoErr(e1)
	}
	return
}

func sendmsg(fd uintptr, msg *unix.Msghdr, flags int) (n int, err error) {
	r0, _, e1 := unix.Syscall(unix.SYS_SENDMSG, fd, uintptr(unsafe.Pointer(msg)), uintptr(flags))
	n = int(r0)
	if e1 != 0 {
		err = errnoErr(e1)
	}
	return
}

// errnoErr returns common boxed Errno values, to prevent
// allocations at runtime.
func errnoErr(e unix.Errno) error {
	switch e {
	case 0:
		return nil
	case unix.EAGAIN:
		return unix.EAGAIN
	case unix.EINVAL:
		return unix.EINVAL
	case unix.ENOENT:
		return unix.ENOENT
	}
	return e
}
