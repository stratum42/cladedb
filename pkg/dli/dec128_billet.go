// Copyright 2026 The CladeDB Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build goexperiment.billetruntime

package dli

import (
	"billet/bitfield"
	"billet/decimal"
	"billet/mathcr"
)

// Dec128 is an exact alias for Billet's IEEE 754-2008 16-byte BID128 decimal type.
// Under standard upstream Go (!billetruntime), pkg/dli provides a pure-Go BID128
// Dec128 struct that encodes and decodes bit-identically on the wire.
type Dec128 = decimal.Dec128

// Dec128Zero is canonical positive zero (+0E0).
var Dec128Zero = decimal.Zero

// ParseDec128 parses a decimal string into a Dec128 using IEEE 754 RoundHalfEven.
func ParseDec128(s string) (Dec128, error) {
	return decimal.Parse(s)
}

// MustParseDec128 parses a decimal string into a Dec128 and panics on error.
func MustParseDec128(s string) Dec128 {
	return decimal.MustParse(s)
}

// Dec128FromBID128Bytes decodes canonical 16-byte little-endian IEEE 754-2008 BID128 bytes.
func Dec128FromBID128Bytes(b [16]byte) Dec128 {
	return decimal.FromBID128Bytes(b)
}

// Dec128FromBID128Slice decodes a 16-byte little-endian BID128 slice.
func Dec128FromBID128Slice(b []byte) (Dec128, error) {
	return decimal.FromBID128Slice(b)
}

// Dec128ToBID128Bytes serializes d into canonical 16-byte little-endian IEEE 754-2008 BID128 bytes.
func Dec128ToBID128Bytes(d Dec128) [16]byte {
	return d.ToBID128Bytes()
}

// Dec128FromInt64 converts an int64 into an exact Dec128 (exponent 0).
func Dec128FromInt64(v int64) Dec128 {
	return decimal.FromInt64(v)
}

// Dec128FromUint64 converts a uint64 into an exact Dec128 (exponent 0).
func Dec128FromUint64(v uint64) Dec128 {
	return decimal.FromUint64(v)
}

// Dec128FromFloat64 converts a binary64 float into a Dec128 using RoundHalfEven.
func Dec128FromFloat64(f float64) Dec128 {
	return decimal.FromFloat64(f)
}

// Dec128NaN returns a canonical quiet NaN Dec128.
func Dec128NaN() Dec128 {
	return decimal.NaN()
}

// Dec128Inf returns +Infinity if sign >= 0, or -Infinity if sign < 0.
func Dec128Inf(sign int) Dec128 {
	return decimal.Inf(sign)
}

// BitString is an exact alias for Billet's BIT(n) bit string type.
// Under standard upstream Go (!billetruntime), pkg/dli provides a portable
// BitString struct that encodes bit-identically on the wire.
type BitString = bitfield.BitString

// NewBitString creates a zero-initialized BitString of length nbits.
func NewBitString(nbits int) BitString {
	return bitfield.New(nbits)
}

// ParseBitString parses a binary bit string literal such as "10110010",
// "1011_0010", or "'10110010'B".
func ParseBitString(s string) (BitString, error) {
	return bitfield.Parse(s)
}

// BitStringFromBytes constructs a BitString of length nbits from packed bytes
// where bit 0 is the MSB of data[0].
func BitStringFromBytes(data []byte, nbits int) BitString {
	return bitfield.FromBytes(data, nbits)
}

func formatFloatShortest(x float64) string {
	return mathcr.FormatShortest(x)
}
