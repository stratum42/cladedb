// Copyright 2026 The CladeDB Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package dli

import (
	"bytes"
	"encoding/hex"
	"math"
	"testing"
)

func TestDec128CanonicalBID128AndArithmetic(t *testing.T) {
	// Zero value must be canonical +0E0 (biased exp = 6176 = 0x1820, shifted left 49 = 0x3040000000000000).
	var z Dec128
	if !z.IsZero() || z.String() != "0" {
		t.Fatalf("zero value Dec128 mismatch: isZero=%v str=%q", z.IsZero(), z.String())
	}
	wantZeroHex := "00000000000000000000000000004030"
	zBytes := Dec128ToBID128Bytes(z)
	if got := hex.EncodeToString(zBytes[:]); got != wantZeroHex {
		t.Fatalf("Dec128Zero BID128 = %s, want %s", got, wantZeroHex)
	}

	// Golden IEEE 754-2008 BID128 little-endian byte vectors (identical across billet and stock Go).
	vectors := []struct {
		input   string
		wantStr string
		wantHex string
	}{
		{"0", "0", "00000000000000000000000000004030"},
		{"0.00", "0.00", "00000000000000000000000000003c30"},
		{"-0.00", "-0.00", "00000000000000000000000000003cb0"},
		{"1", "1", "01000000000000000000000000004030"},
		{"-1", "-1", "010000000000000000000000000040b0"},
		{"100.00", "100.00", "10270000000000000000000000003c30"},
		{"123456.78901234", "123456.78901234", "f22fce733a0b00000000000000003030"},
		{"-9876543210.12345", "-9876543210.12345", "79fef6304482030000000000000036b0"},
		{"9999999999999999999999999999999999", "9999999999999999999999999999999999", "ffffffff638e8d37c087adbe09ed4130"},
		{"NaN", "NaN", "0000000000000000000000000000007c"},
		{"Infinity", "Infinity", "00000000000000000000000000000078"},
		{"-Infinity", "-Infinity", "000000000000000000000000000000f8"},
	}

	for _, tc := range vectors {
		d, err := ParseDec128(tc.input)
		if err != nil {
			t.Fatalf("ParseDec128(%q): %v", tc.input, err)
		}
		if d.String() != tc.wantStr {
			t.Errorf("ParseDec128(%q).String() = %q, want %q", tc.input, d.String(), tc.wantStr)
		}
		raw := Dec128ToBID128Bytes(d)
		gotHex := hex.EncodeToString(raw[:])
		if gotHex != tc.wantHex {
			t.Errorf("BID128(%q) = %s, want %s", tc.input, gotHex, tc.wantHex)
		}
		rt := Dec128FromBID128Bytes(raw)
		if rt.String() != tc.wantStr {
			t.Errorf("FromBID128Bytes(%s).String() = %q, want %q", gotHex, rt.String(), tc.wantStr)
		}
		rtSlice, err := Dec128FromBID128Slice(raw[:])
		if err != nil || Dec128ToBID128Bytes(rtSlice) != raw {
			t.Errorf("FromBID128Slice(%s) failed: err=%v", gotHex, err)
		}
	}

	// Exact decimal arithmetic (0.1 + 0.2 == 0.3 with zero binary float error).
	a := MustParseDec128("0.1")
	b := MustParseDec128("0.2")
	sum := a.Add(b)
	want := MustParseDec128("0.3")
	if sum.Cmp(want) != 0 || sum.String() != "0.3" {
		t.Fatalf("0.1 + 0.2 = %q, want 0.3", sum.String())
	}
	diff := MustParseDec128("1500.75").Sub(MustParseDec128("250.25"))
	if diff.Cmp(MustParseDec128("1250.50")) != 0 || diff.String() != "1250.50" {
		t.Fatalf("1500.75 - 250.25 = %q, want 1250.50", diff.String())
	}
	if !MustParseDec128("100.00").Sub(MustParseDec128("100")).IsZero() {
		t.Fatalf("100.00 - 100 must be zero")
	}

	// Numeric constructors and conversions.
	if Dec128FromInt64(-42).String() != "-42" {
		t.Fatalf("FromInt64(-42) = %q", Dec128FromInt64(-42).String())
	}
	if Dec128FromUint64(18446744073709551615).String() != "18446744073709551615" {
		t.Fatalf("FromUint64(max) = %q", Dec128FromUint64(18446744073709551615).String())
	}
	if !Dec128NaN().IsNaN() || !math.IsNaN(Dec128NaN().Float64()) {
		t.Fatalf("Dec128NaN mismatch")
	}
	if !Dec128Inf(1).IsInf(1) || !Dec128Inf(-1).IsInf(-1) {
		t.Fatalf("Dec128Inf mismatch")
	}
	if _, err := ParseDec128("not-a-number"); err == nil {
		t.Fatalf("expected error parsing invalid Dec128")
	}
	if _, err := Dec128FromBID128Slice([]byte{1, 2, 3}); err == nil {
		t.Fatalf("expected error on short BID128 slice")
	}
}

func TestBitStringCanonicalWireBytes(t *testing.T) {
	bs, err := ParseBitString("1011001110")
	if err != nil {
		t.Fatalf("ParseBitString: %v", err)
	}
	if bs.Len() != 10 {
		t.Fatalf("Len() = %d, want 10", bs.Len())
	}
	// Bit 0 is MSB of byte 0: 1011_0011 = 0xB3, 10_000000 = 0x80.
	wantBytes := []byte{0xB3, 0x80}
	if !bytes.Equal(bs.Bytes(), wantBytes) {
		t.Fatalf("Bytes() = %x, want %x", bs.Bytes(), wantBytes)
	}
	if bs.String() != "1011001110" {
		t.Fatalf("String() = %q, want 1011001110", bs.String())
	}

	// Trailing garbage bits in input slice must be masked out.
	bs2 := BitStringFromBytes([]byte{0xB3, 0xBF}, 10)
	if !bs2.Equal(bs) || !bytes.Equal(bs2.Bytes(), wantBytes) {
		t.Fatalf("BitStringFromBytes did not mask trailing bits: %x", bs2.Bytes())
	}

	// structured literal syntax "'1101_0001'B"
	pli, err := ParseBitString("'1101_0001'B")
	if err != nil || pli.Len() != 8 || !bytes.Equal(pli.Bytes(), []byte{0xD1}) {
		t.Fatalf("structured ParseBitString failed: %v %x", err, pli.Bytes())
	}

	if _, err := ParseBitString("10201"); err == nil {
		t.Fatalf("expected error on invalid bit string")
	}
}
