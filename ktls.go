// Copyright 2010 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tls

import (
	"io"
	"os"
	"strings"
)

var kTLSEnabled bool

func init() {
	kTLSEnabled = strings.ToLower(os.Getenv("GOKTLS")) == "true" ||
		strings.ToLower(os.Getenv("GOKTLS")) == "on" ||
		os.Getenv("GOKTLS") == "1"
}

// kTLSCipher is a placeholder to tell the record layer to skip wrapping.
type kTLSCipher struct{}

type warppedConn struct {
	io.ReadWriter
}
