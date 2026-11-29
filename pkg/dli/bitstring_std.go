// Copyright 2026 The CladeDB Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build !goexperiment.billetruntime

package dli

import (
	"errors"
	"math/bits"
	"strings"
)

var (
	errBitOutOfBounds = errors.New("dli: bit index out of bounds")
	errInvalidBitStr  = errors.New("dli: invalid bit string literal")
)

// BitString is a portable packed BIT(n) bit string used when compiling
// with standard upstream Go (!billetruntime). Bits are stored in canonical
// big-endian MSB-0 order (bit 0 is bit 7 / 0x80 of Bits[0]), producing
// bit-identical wire frames with Billet's billet/bitfield.BitString.
type BitString struct {
	Bits  []byte
	NBits int
}

// NewBitString creates a zero-initialized BitString of length nbits.
func NewBitString(nbits int) BitString {
	if nbits <= 0 {
		return BitString{}
	}
	return BitString{
		Bits:  make([]byte, (nbits+7)/8),
		NBits: nbits,
	}
}

// BitStringFromBytes creates a BitString of length nbits from packed bytes
// where bit 0 is the MSB of data[0]. Unused trailing bits are masked to zero.
func BitStringFromBytes(data []byte, nbits int) BitString {
	if nbits <= 0 {
		return BitString{}
	}
	need := (nbits + 7) / 8
	out := make([]byte, need)
	n := len(data)
	if n > need {
		n = need
	}
	copy(out[:n], data[:n])
	maskTrailingBits(out, nbits)
	return BitString{Bits: out, NBits: nbits}
}

// ParseBitString parses a binary string like "10110010", "1011_0010", or structured "'10110010'B"
// where the leftmost character is bit 0.
func ParseBitString(s string) (BitString, error) {
	s = strings.TrimSpace(s)
	if len(s) >= 3 && s[0] == '\'' && (strings.HasSuffix(s, "'B") || strings.HasSuffix(s, "'b")) {
		s = s[1 : len(s)-2]
	}
	count := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '0', '1':
			count++
		case '_', ' ':
		default:
			return BitString{}, errInvalidBitStr
		}
	}
	b := NewBitString(count)
	idx := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '1':
			b.Bits[idx>>3] |= 0x80 >> uint(idx&7)
			idx++
		case '0':
			idx++
		}
	}
	return b, nil
}

func maskTrailingBits(buf []byte, nbits int) {
	if nbits <= 0 || len(buf) == 0 {
		return
	}
	if rem := uint(nbits & 7); rem != 0 {
		mask := byte(0xFF) << (8 - rem)
		buf[len(buf)-1] &= mask
	}
}

// Len returns the number of bits in b.
func (b BitString) Len() int {
	if b.NBits <= 0 {
		return 0
	}
	return b.NBits
}

// Bytes packs b into canonical big-endian bit-stream bytes (bit 0 = MSB of out[0]).
func (b BitString) Bytes() []byte {
	if b.NBits <= 0 {
		return nil
	}
	need := (b.NBits + 7) / 8
	out := make([]byte, need)
	n := len(b.Bits)
	if n > need {
		n = need
	}
	copy(out[:n], b.Bits[:n])
	maskTrailingBits(out, b.NBits)
	return out
}

// Clone returns an independent deep copy of b.
func (b BitString) Clone() BitString {
	if b.NBits <= 0 {
		return BitString{}
	}
	return BitString{Bits: b.Bytes(), NBits: b.NBits}
}

// Get returns the boolean value of bit i (panics if out of bounds).
func (b BitString) Get(i int) bool {
	if i < 0 || i >= b.NBits {
		panic(errBitOutOfBounds)
	}
	byteIdx := i >> 3
	if byteIdx >= len(b.Bits) {
		return false
	}
	return b.Bits[byteIdx]&(0x80>>uint(i&7)) != 0
}

// Set sets bit i to v (panics if out of bounds).
func (b *BitString) Set(i int, v bool) {
	if i < 0 || i >= b.NBits {
		panic(errBitOutOfBounds)
	}
	need := (b.NBits + 7) / 8
	if len(b.Bits) < need {
		nb := make([]byte, need)
		copy(nb, b.Bits)
		b.Bits = nb
	}
	mask := byte(0x80) >> uint(i&7)
	if v {
		b.Bits[i>>3] |= mask
	} else {
		b.Bits[i>>3] &^= mask
	}
}

// Toggle flips bit i.
func (b *BitString) Toggle(i int) {
	b.Set(i, !b.Get(i))
}

// Equal reports whether b and o have identical length and bit values.
func (b BitString) Equal(o BitString) bool {
	if b.Len() != o.Len() {
		return false
	}
	if b.Len() == 0 {
		return true
	}
	ab := b.Bytes()
	ob := o.Bytes()
	for i := range ab {
		if ab[i] != ob[i] {
			return false
		}
	}
	return true
}

// PopCount returns the number of 1-bits in b.
func (b BitString) PopCount() int {
	total := 0
	for _, x := range b.Bytes() {
		total += bits.OnesCount8(x)
	}
	return total
}

// Any reports whether at least one bit is 1.
func (b BitString) Any() bool {
	for _, x := range b.Bytes() {
		if x != 0 {
			return true
		}
	}
	return false
}

// None reports whether all bits are 0.
func (b BitString) None() bool { return !b.Any() }

// All reports whether every bit in b is 1.
func (b BitString) All() bool {
	if b.NBits <= 0 {
		return true
	}
	return b.PopCount() == b.NBits
}

// String renders b as an ASCII '0'/'1' bit string (bit 0 leftmost).
func (b BitString) String() string {
	if b.NBits <= 0 {
		return ""
	}
	raw := b.Bytes()
	buf := make([]byte, b.NBits)
	for i := 0; i < b.NBits; i++ {
		if raw[i>>3]&(0x80>>uint(i&7)) != 0 {
			buf[i] = '1'
		} else {
			buf[i] = '0'
		}
	}
	return string(buf)
}
