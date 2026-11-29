// Copyright 2026 The CladeDB Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build !goexperiment.billetruntime

package dli

import (
	"bytes"
	"testing"
)

func TestDec128StdTextMarshalingAndMethods(t *testing.T) {
	orig := MustParseDec128("42195.875")
	txt, err := orig.MarshalText()
	if err != nil || string(txt) != "42195.875" {
		t.Fatalf("MarshalText = (%q, %v)", txt, err)
	}
	var decoded Dec128
	if err := decoded.UnmarshalText(txt); err != nil {
		t.Fatalf("UnmarshalText: %v", err)
	}
	if decoded.Cmp(orig) != 0 || decoded.ToBID128Bytes() != orig.ToBID128Bytes() {
		t.Fatalf("UnmarshalText round-trip mismatch: got=%s want=%s", decoded, orig)
	}

	// Method-form FromBID128Bytes on stock Go Dec128.
	raw := orig.ToBID128Bytes()
	var helper Dec128
	fromMethod := helper.FromBID128Bytes(raw)
	if fromMethod.ToBID128Bytes() != raw {
		t.Fatalf("FromBID128Bytes method mismatch")
	}

	// Direct struct construction of BitString{Bits, NBits}: top 2 bits of byte 1 are preserved, bottom 6 masked.
	bs := BitString{Bits: []byte{0xB3, 0xFF}, NBits: 10}
	if bs.Len() != 10 || !bytes.Equal(bs.Bytes(), []byte{0xB3, 0xC0}) {
		t.Fatalf("direct BitString normalization failed: len=%d bytes=%x", bs.Len(), bs.Bytes())
	}
	bs.Set(2, true)
	if !bs.Get(2) {
		t.Fatalf("BitString.Set(2, true) did not set bit")
	}
	bs.Toggle(2)
	if bs.Get(2) {
		t.Fatalf("BitString.Toggle(2) did not clear bit")
	}
}
