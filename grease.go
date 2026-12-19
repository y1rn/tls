// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tls

import (
	"io"
	"slices"

	"gitlab.com/go-extension/tls/internal/byteorder"
)

// based on spec's GreaseStyle, GREASE_PLACEHOLDER may be replaced by another GREASE value
// https://tools.ietf.org/html/draft-ietf-tls-grease-01
const GREASE_PLACEHOLDER = 0x0a0a

func (c *Config) GREASE[T ~uint16]() T {
	grease_bytes := make([]byte, 2)
	// GREASE value is back from deterministic to random.

	_, err := io.ReadFull(c.rand(), grease_bytes)
	if err != nil {
		return GREASE_PLACEHOLDER
	}

	ret := byteorder.LEUint16(grease_bytes)
	/* This generates a random value of the form 0x?A?A, where ? can be any hex digit */
	ret = (ret & 0xf0) | 0x0a
	ret |= ret << 8
	return T(ret)
}

func isGREASE[T ~uint16](v T) bool {
	// GREASE (Generate Random Extensions And Sustain Extensibility) is a mechanism used by
	// browsers like Chrome to ensure TLS implementations correctly ignore unknown values.
	// GREASE values follow a specific pattern: 0x?A?A, where ? can be any hex digit.
	// These values should be ignored when processing supported TLS versions.
	return v&0x0F0F == 0x0A0A && v&0xff == v>>8
}

func GREASE[T ~uint16](v T) bool {
	return isGREASE(v)
}

func (c *Config) setupGREASE[T ~uint16](s []T) []T {
	s = slices.Clone(s)
	for i := range s {
		if !isGREASE(s[i]) {
			continue
		}

		s[i] = c.GREASE[T]()
	}
	return s
}
