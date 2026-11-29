// Copyright 2026 The CladeDB Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build !goexperiment.billetruntime

package dli

import (
	"encoding/binary"
	"errors"
	"math"
	"strconv"
)

// IEEE 754-2008 decimal128 format parameters matching Billet billet/decimal.
const (
	dec128Precision = 34
	dec128EMin      = -6143
	dec128EMax      = 6144
	dec128ETiny     = -6176 // EMin - (Precision - 1)
	dec128EMaxQ     = 6111  // EMax - (Precision - 1)
	dec128Bias      = 6176

	dec128SpecialFinite uint8 = 0
	dec128SpecialInf    uint8 = 1
	dec128SpecialNaN    uint8 = 2

	bidSignBit     uint64 = 1 << 63
	bidInfMask     uint64 = 0x7C00000000000000
	bidInfBits     uint64 = 0x7800000000000000
	bidQNaNBits    uint64 = 0x7C00000000000000
	bidLargeSigTag uint64 = 0x6000000000000000
	bidSigHiMask   uint64 = 0x0001FFFFFFFFFFFF

	// zeroBiasHi is the BID128 Hi word for +0 with exponent 0 (biased exp = 6176).
	// Storing hi XORed with zeroBiasHi makes Go's zero value Dec128{} equal to
	// canonical +0E0, bit-for-bit identical to billet/decimal.Dec128.
	zeroBiasHi uint64 = uint64(dec128Bias) << 49

	// 10^34 - 1 = 9999999999999999999999999999999999
	maxSigHi uint64 = 0x0001ed09bead87c0
	maxSigLo uint64 = 0x378d8e63ffffffff

	canonicalQNaNBits uint64 = 0x7ff8000000000000
)

var (
	errInvalidDec128Syntax = errors.New("dli: invalid Dec128 syntax")
	errInvalidBID128Len    = errors.New("dli: invalid BID128 byte slice length")
)

// Dec128 is a pure-Go IEEE 754-2008 34-digit decimal128 floating-point value
// backed by canonical 16-byte BID128 layout. Its Go zero value is canonical +0E0,
// and its wire serialization is bit-for-bit identical to Billet billet/decimal.Dec128.
type Dec128 struct {
	lo uint64
	hi uint64
}

// Dec128Zero is canonical positive zero (+0E0).
var Dec128Zero = Dec128{}

func encodeFiniteDec128(neg bool, hi, lo uint64, exp int32) Dec128 {
	if exp < dec128ETiny {
		exp = dec128ETiny
	}
	if exp > dec128EMaxQ {
		exp = dec128EMaxQ
	}
	biased := uint64(exp+dec128Bias) & 0x3FFF
	rawHi := (biased << 49) | (hi & bidSigHiMask)
	if neg {
		rawHi |= bidSignBit
	}
	return Dec128{lo: lo, hi: rawHi ^ zeroBiasHi}
}

func dec128ZeroWith(neg bool, exp int32) Dec128 {
	return encodeFiniteDec128(neg, 0, 0, exp)
}

func sigExceedsMax(hi, lo uint64) bool {
	if hi > maxSigHi {
		return true
	}
	if hi == maxSigHi && lo > maxSigLo {
		return true
	}
	return false
}

// Dec128NaN returns a canonical quiet NaN Dec128.
func Dec128NaN() Dec128 {
	return Dec128{lo: 0, hi: bidQNaNBits ^ zeroBiasHi}
}

// Dec128Inf returns +Infinity if sign >= 0, or -Infinity if sign < 0.
func Dec128Inf(sign int) Dec128 {
	rawHi := bidInfBits
	if sign < 0 {
		rawHi |= bidSignBit
	}
	return Dec128{lo: 0, hi: rawHi ^ zeroBiasHi}
}

// Parts decomposes d into its sign bit, 113-bit unsigned integer significand
// (hi*2^64 + lo), base-10 exponent, and special classification (0=finite, 1=Inf, 2=NaN).
func (d Dec128) Parts() (neg bool, hi, lo uint64, exp int32, special uint8) {
	rawHi := d.hi ^ zeroBiasHi
	rawLo := d.lo
	neg = (rawHi & bidSignBit) != 0

	if (rawHi & bidInfMask) == bidQNaNBits {
		return false, 0, 0, 0, dec128SpecialNaN
	}
	if (rawHi & bidInfMask) == bidInfBits {
		return neg, 0, 0, 0, dec128SpecialInf
	}
	if (rawHi & bidLargeSigTag) == bidLargeSigTag {
		biased := int32((rawHi >> 47) & 0x3FFF)
		return neg, 0, 0, biased - dec128Bias, dec128SpecialFinite
	}
	biased := int32((rawHi >> 49) & 0x3FFF)
	hi = rawHi & bidSigHiMask
	lo = rawLo
	if sigExceedsMax(hi, lo) {
		hi, lo = 0, 0
	}
	return neg, hi, lo, biased - dec128Bias, dec128SpecialFinite
}

// ToBID128Bytes serializes d into canonical 16-byte little-endian IEEE 754-2008
// BID128 wire format (Lo in [0:8], Hi in [8:16]).
func (d Dec128) ToBID128Bytes() [16]byte {
	var out [16]byte
	rawHi := d.hi ^ zeroBiasHi
	binary.LittleEndian.PutUint64(out[0:8], d.lo)
	binary.LittleEndian.PutUint64(out[8:16], rawHi)
	return out
}

// FromBID128Bytes decodes canonical 16-byte little-endian IEEE 754-2008 BID128 bytes.
func (Dec128) FromBID128Bytes(b [16]byte) Dec128 {
	return Dec128FromBID128Bytes(b)
}

// Dec128FromBID128Bytes decodes canonical 16-byte little-endian IEEE 754-2008
// BID128 bytes, canonicalizing non-canonical encodings per IEEE 754-2008 §3.5.2.
func Dec128FromBID128Bytes(b [16]byte) Dec128 {
	rawLo := binary.LittleEndian.Uint64(b[0:8])
	rawHi := binary.LittleEndian.Uint64(b[8:16])
	d := Dec128{lo: rawLo, hi: rawHi ^ zeroBiasHi}
	neg, hi, lo, exp, spec := d.Parts()
	switch spec {
	case dec128SpecialNaN:
		return Dec128NaN()
	case dec128SpecialInf:
		if neg {
			return Dec128Inf(-1)
		}
		return Dec128Inf(1)
	default:
		return encodeFiniteDec128(neg, hi, lo, exp)
	}
}

// Dec128FromBID128Slice decodes a 16-byte little-endian BID128 byte slice.
func Dec128FromBID128Slice(b []byte) (Dec128, error) {
	if len(b) != 16 {
		return Dec128Zero, errInvalidBID128Len
	}
	var arr [16]byte
	copy(arr[:], b)
	return Dec128FromBID128Bytes(arr), nil
}

// Dec128ToBID128Bytes serializes d into canonical 16-byte little-endian BID128 bytes.
func Dec128ToBID128Bytes(d Dec128) [16]byte {
	return d.ToBID128Bytes()
}

// Dec128FromInt64 converts a signed 64-bit integer to an exact Dec128 (exp 0).
func Dec128FromInt64(v int64) Dec128 {
	if v < 0 {
		mag := uint64(-(v + 1)) + 1
		return encodeFiniteDec128(true, 0, mag, 0)
	}
	return encodeFiniteDec128(false, 0, uint64(v), 0)
}

// Dec128FromUint64 converts an unsigned 64-bit integer to an exact Dec128 (exp 0).
func Dec128FromUint64(v uint64) Dec128 {
	return encodeFiniteDec128(false, 0, v, 0)
}

// Dec128FromFloat64 converts a binary64 float to Dec128 using RoundHalfEven.
func Dec128FromFloat64(f float64) Dec128 {
	if math.IsNaN(f) {
		return Dec128NaN()
	}
	if math.IsInf(f, 0) {
		if f < 0 {
			return Dec128Inf(-1)
		}
		return Dec128Inf(1)
	}
	if f == 0 {
		return dec128ZeroWith(math.Signbit(f), 0)
	}
	var buf [32]byte
	s := strconv.AppendFloat(buf[:0], f, 'g', -1, 64)
	d, err := ParseDec128(string(s))
	if err != nil {
		return Dec128NaN()
	}
	return d
}

// ParseDec128 parses a decimal string into Dec128 using IEEE 754 RoundHalfEven.
func ParseDec128(s string) (Dec128, error) {
	start, end := 0, len(s)
	for start < end && isASCIISpace(s[start]) {
		start++
	}
	for end > start && isASCIISpace(s[end-1]) {
		end--
	}
	if start == end {
		return Dec128Zero, errInvalidDec128Syntax
	}
	s = s[start:end]

	neg := false
	if s[0] == '-' {
		neg = true
		s = s[1:]
	} else if s[0] == '+' {
		s = s[1:]
	}
	if len(s) == 0 {
		return Dec128Zero, errInvalidDec128Syntax
	}

	if eqFoldASCII(s, "nan") || eqFoldASCII(s, "snan") || eqFoldASCII(s, "qnan") {
		return Dec128NaN(), nil
	}
	if eqFoldASCII(s, "inf") || eqFoldASCII(s, "infinity") {
		if neg {
			return Dec128Inf(-1), nil
		}
		return Dec128Inf(1), nil
	}

	var digits [80]byte
	nd := 0
	seenDigit := false
	seenDot := false
	sticky := false
	var exp int64

	i := 0
	for i < len(s) {
		c := s[i]
		if c >= '0' && c <= '9' {
			seenDigit = true
			d := c - '0'
			if nd == 0 && d == 0 {
				if seenDot {
					exp--
				}
			} else if nd < 72 {
				digits[nd] = d
				nd++
				if seenDot {
					exp--
				}
			} else {
				if d != 0 {
					sticky = true
				}
				if !seenDot {
					exp++
				}
			}
			i++
		} else if c == '.' && !seenDot {
			seenDot = true
			i++
		} else if c == '_' {
			i++
		} else {
			break
		}
	}

	if !seenDigit {
		return Dec128Zero, errInvalidDec128Syntax
	}

	if i < len(s) && (s[i] == 'e' || s[i] == 'E') {
		i++
		eneg := false
		if i < len(s) && (s[i] == '-' || s[i] == '+') {
			eneg = s[i] == '-'
			i++
		}
		if i == len(s) || s[i] < '0' || s[i] > '9' {
			return Dec128Zero, errInvalidDec128Syntax
		}
		var e int64
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			if e < 1_000_000_000 {
				e = e*10 + int64(s[i]-'0')
			}
			i++
		}
		if eneg {
			exp -= e
		} else {
			exp += e
		}
	}

	if i != len(s) {
		return Dec128Zero, errInvalidDec128Syntax
	}

	if nd == 0 {
		return dec128ZeroWith(neg, clampExp64(exp)), nil
	}
	return decFinalize64(neg, digits[:nd], exp, sticky), nil
}

// MustParseDec128 parses s into a Dec128 and panics on invalid syntax.
func MustParseDec128(s string) Dec128 {
	d, err := ParseDec128(s)
	if err != nil {
		panic(err)
	}
	return d
}

// MarshalText implements encoding.TextMarshaler.
func (d Dec128) MarshalText() ([]byte, error) {
	return []byte(d.String()), nil
}

// UnmarshalText implements encoding.TextUnmarshaler.
func (d *Dec128) UnmarshalText(text []byte) error {
	parsed, err := ParseDec128(string(text))
	if err != nil {
		return err
	}
	*d = parsed
	return nil
}

// IsNaN reports whether d is NaN.
func (d Dec128) IsNaN() bool {
	_, _, _, _, spec := d.Parts()
	return spec == dec128SpecialNaN
}

// IsInf reports whether d is infinity matching sign (>0: +Inf, <0: -Inf, 0: either).
func (d Dec128) IsInf(sign int) bool {
	neg, _, _, _, spec := d.Parts()
	if spec != dec128SpecialInf {
		return false
	}
	if sign > 0 {
		return !neg
	}
	if sign < 0 {
		return neg
	}
	return true
}

// IsFinite reports whether d is neither NaN nor infinite.
func (d Dec128) IsFinite() bool {
	_, _, _, _, spec := d.Parts()
	return spec == dec128SpecialFinite
}

// IsZero reports whether d is finite zero (+0 or -0).
func (d Dec128) IsZero() bool {
	_, hi, lo, _, spec := d.Parts()
	return spec == dec128SpecialFinite && hi == 0 && lo == 0
}

// IsNeg reports whether d is non-NaN and has its negative sign bit set.
func (d Dec128) IsNeg() bool {
	neg, _, _, _, spec := d.Parts()
	return spec != dec128SpecialNaN && neg
}

// Sign returns -1 if d < 0, 0 if d == 0 or NaN, and +1 if d > 0.
func (d Dec128) Sign() int {
	neg, hi, lo, _, spec := d.Parts()
	if spec == dec128SpecialNaN {
		return 0
	}
	if spec == dec128SpecialFinite && hi == 0 && lo == 0 {
		return 0
	}
	if neg {
		return -1
	}
	return 1
}

// Neg returns -d (preserving NaN as canonical NaN).
func (d Dec128) Neg() Dec128 {
	neg, hi, lo, exp, spec := d.Parts()
	if spec == dec128SpecialNaN {
		return Dec128NaN()
	}
	if spec == dec128SpecialInf {
		if !neg {
			return Dec128Inf(-1)
		}
		return Dec128Inf(1)
	}
	return encodeFiniteDec128(!neg, hi, lo, exp)
}

// Abs returns |d| (preserving NaN as canonical NaN).
func (d Dec128) Abs() Dec128 {
	_, hi, lo, exp, spec := d.Parts()
	if spec == dec128SpecialNaN {
		return Dec128NaN()
	}
	if spec == dec128SpecialInf {
		return Dec128Inf(1)
	}
	return encodeFiniteDec128(false, hi, lo, exp)
}

// Compare compares d and b numerically. If either operand is NaN, returns (0, false).
func (d Dec128) Compare(b Dec128) (int, bool) {
	aneg, ahi, alo, aexp, aspec := d.Parts()
	bneg, bhi, blo, bexp, bspec := b.Parts()

	if aspec == dec128SpecialNaN || bspec == dec128SpecialNaN {
		return 0, false
	}
	if aspec == dec128SpecialInf || bspec == dec128SpecialInf {
		if aspec == dec128SpecialInf && bspec == dec128SpecialInf {
			if aneg == bneg {
				return 0, true
			}
			if aneg {
				return -1, true
			}
			return 1, true
		}
		if aspec == dec128SpecialInf {
			if aneg {
				return -1, true
			}
			return 1, true
		}
		if bneg {
			return 1, true
		}
		return -1, true
	}

	za := ahi == 0 && alo == 0
	zb := bhi == 0 && blo == 0
	if za && zb {
		return 0, true
	}
	if za {
		if bneg {
			return 1, true
		}
		return -1, true
	}
	if zb {
		if aneg {
			return -1, true
		}
		return 1, true
	}
	if aneg != bneg {
		if aneg {
			return -1, true
		}
		return 1, true
	}

	var da, db [40]byte
	la := unpackDigits(ahi, alo, &da)
	lb := unpackDigits(bhi, blo, &db)
	mag := cmpMag(da[:la], int64(aexp), db[:lb], int64(bexp))
	if aneg {
		return -mag, true
	}
	return mag, true
}

// Cmp provides a total ordering (-1, 0, +1) matching billet/decimal.Dec128.Cmp.
func (d Dec128) Cmp(b Dec128) int {
	c, ok := d.Compare(b)
	if ok {
		return c
	}
	an := d.IsNaN()
	bn := b.IsNaN()
	if an && bn {
		return 0
	}
	if an {
		return -1
	}
	return 1
}

// Equal reports whether d and b are numerically equal per IEEE 754-2008.
func (d Dec128) Equal(b Dec128) bool {
	c, ok := d.Compare(b)
	return ok && c == 0
}

// Less reports whether d < b per IEEE 754-2008.
func (d Dec128) Less(b Dec128) bool {
	c, ok := d.Compare(b)
	return ok && c < 0
}

// LessOrEqual reports whether d <= b per IEEE 754-2008.
func (d Dec128) LessOrEqual(b Dec128) bool {
	c, ok := d.Compare(b)
	return ok && c <= 0
}

// Add returns d + b rounded with IEEE 754 RoundHalfEven.
func (d Dec128) Add(b Dec128) Dec128 {
	aneg, ahi, alo, aexp, aspec := d.Parts()
	bneg, bhi, blo, bexp, bspec := b.Parts()

	if aspec == dec128SpecialNaN || bspec == dec128SpecialNaN {
		return Dec128NaN()
	}
	if aspec == dec128SpecialInf || bspec == dec128SpecialInf {
		if aspec == dec128SpecialInf && bspec == dec128SpecialInf {
			if aneg != bneg {
				return Dec128NaN()
			}
			return d
		}
		if aspec == dec128SpecialInf {
			return d
		}
		return b
	}

	za := ahi == 0 && alo == 0
	zb := bhi == 0 && blo == 0
	minExp := aexp
	if bexp < minExp {
		minExp = bexp
	}
	if za && zb {
		return dec128ZeroWith(aneg && bneg, minExp)
	}
	if za {
		return shiftLosslessToward(bneg, bhi, blo, bexp, int64(minExp))
	}
	if zb {
		return shiftLosslessToward(aneg, ahi, alo, aexp, int64(minExp))
	}

	var da, db [40]byte
	la := unpackDigits(ahi, alo, &da)
	lb := unpackDigits(bhi, blo, &db)

	if cmpMag(da[:la], int64(aexp), db[:lb], int64(bexp)) < 0 {
		aneg, bneg = bneg, aneg
		aexp, bexp = bexp, aexp
		da, db = db, da
		la, lb = lb, la
	}

	return addUnpacked(aneg, da[:la], int64(aexp), bneg, db[:lb], int64(bexp))
}

// Sub returns d - b rounded with IEEE 754 RoundHalfEven.
func (d Dec128) Sub(b Dec128) Dec128 {
	if !b.IsNaN() {
		b = b.Neg()
	}
	return d.Add(b)
}

// Mul returns d * b rounded with IEEE 754 RoundHalfEven.
func (d Dec128) Mul(b Dec128) Dec128 {
	aneg, ahi, alo, aexp, aspec := d.Parts()
	bneg, bhi, blo, bexp, bspec := b.Parts()

	if aspec == dec128SpecialNaN || bspec == dec128SpecialNaN {
		return Dec128NaN()
	}
	neg := aneg != bneg
	za := aspec == dec128SpecialFinite && ahi == 0 && alo == 0
	zb := bspec == dec128SpecialFinite && bhi == 0 && blo == 0

	if aspec == dec128SpecialInf || bspec == dec128SpecialInf {
		if za || zb {
			return Dec128NaN()
		}
		if neg {
			return Dec128Inf(-1)
		}
		return Dec128Inf(1)
	}
	if za || zb {
		return dec128ZeroWith(neg, clampExp64(int64(aexp)+int64(bexp)))
	}

	var da, db [40]byte
	la := unpackDigits(ahi, alo, &da)
	lb := unpackDigits(bhi, blo, &db)

	var prod [80]byte
	n := la + lb
	for i := la - 1; i >= 0; i-- {
		var carry int
		ai := int(da[i])
		for j := lb - 1; j >= 0; j-- {
			s := int(prod[i+j+1]) + ai*int(db[j]) + carry
			prod[i+j+1] = byte(s % 10)
			carry = s / 10
		}
		prod[i] += byte(carry)
	}
	return decFinalize64(neg, prod[:n], int64(aexp)+int64(bexp), false)
}

// Scale multiplies d by 10^exp using IEEE 754 RoundHalfEven.
func (d Dec128) Scale(exp int32) Dec128 {
	neg, hi, lo, dexp, spec := d.Parts()
	if spec == dec128SpecialNaN {
		return Dec128NaN()
	}
	if spec == dec128SpecialInf {
		return d
	}
	newExp := int64(dexp) + int64(exp)
	if hi == 0 && lo == 0 {
		return dec128ZeroWith(neg, clampExp64(newExp))
	}
	var da [40]byte
	la := unpackDigits(hi, lo, &da)
	return decFinalize64(neg, da[:la], newExp, false)
}

// Append appends the IEEE 754-2008 to-scientific-string representation of d to dst.
func (d Dec128) Append(dst []byte) []byte {
	neg, hi, lo, exp, spec := d.Parts()
	if spec == dec128SpecialNaN {
		return append(dst, "NaN"...)
	}
	if spec == dec128SpecialInf {
		if neg {
			return append(dst, "-Infinity"...)
		}
		return append(dst, "Infinity"...)
	}

	var digits [40]byte
	nd := unpackDigits(hi, lo, &digits)
	if nd == 0 {
		digits[0] = 0
		nd = 1
	}

	if neg {
		dst = append(dst, '-')
	}

	adjExp := exp + int32(nd) - 1
	if exp <= 0 && adjExp >= -6 {
		if exp == 0 {
			for i := 0; i < nd; i++ {
				dst = append(dst, '0'+digits[i])
			}
		} else if adjExp >= 0 {
			ip := int(adjExp) + 1
			for i := 0; i < ip; i++ {
				dst = append(dst, '0'+digits[i])
			}
			dst = append(dst, '.')
			for i := ip; i < nd; i++ {
				dst = append(dst, '0'+digits[i])
			}
		} else {
			dst = append(dst, '0', '.')
			for i := 0; i < int(-adjExp-1); i++ {
				dst = append(dst, '0')
			}
			for i := 0; i < nd; i++ {
				dst = append(dst, '0'+digits[i])
			}
		}
		return dst
	}

	dst = append(dst, '0'+digits[0])
	if nd > 1 {
		dst = append(dst, '.')
		for i := 1; i < nd; i++ {
			dst = append(dst, '0'+digits[i])
		}
	}
	dst = append(dst, 'E')
	ae := int64(adjExp)
	if ae < 0 {
		dst = append(dst, '-')
		ae = -ae
	} else {
		dst = append(dst, '+')
	}
	return strconv.AppendInt(dst, ae, 10)
}

// String returns the canonical IEEE 754-2008 decimal string representation of d.
func (d Dec128) String() string {
	var buf [64]byte
	return string(d.Append(buf[:0]))
}

// Float64 converts d to the nearest IEEE 754 binary64 float64.
func (d Dec128) Float64() float64 {
	neg, _, _, _, spec := d.Parts()
	if spec == dec128SpecialNaN {
		return math.Float64frombits(canonicalQNaNBits)
	}
	if spec == dec128SpecialInf {
		if neg {
			return math.Inf(-1)
		}
		return math.Inf(1)
	}
	var buf [64]byte
	s := d.Append(buf[:0])
	f, _ := strconv.ParseFloat(string(s), 64)
	return f
}

// Int64 converts d to an int64 truncated toward zero.
func (d Dec128) Int64() (int64, bool) {
	neg, hi, lo, exp, spec := d.Parts()
	if spec != dec128SpecialFinite {
		return 0, false
	}
	if hi == 0 && lo == 0 {
		return 0, true
	}

	var da [40]byte
	la := unpackDigits(hi, lo, &da)
	adj := int64(exp) + int64(la) - 1
	if adj < 0 || adj > 18 {
		return 0, false
	}

	intLen := int(adj) + 1
	var mag uint64
	for i := 0; i < intLen; i++ {
		var dig byte
		if i < la {
			dig = da[i]
		}
		mag = mag*10 + uint64(dig)
	}

	exact := true
	for i := intLen; i < la; i++ {
		if da[i] != 0 {
			exact = false
			break
		}
	}

	if !neg {
		if mag > math.MaxInt64 {
			return 0, false
		}
		return int64(mag), exact
	}
	const minInt64Mag uint64 = 1 << 63
	if mag > minInt64Mag {
		return 0, false
	}
	if mag == minInt64Mag {
		return math.MinInt64, exact
	}
	return -int64(mag), exact
}

func isASCIISpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v'
}

func eqFoldASCII(s, target string) bool {
	if len(s) != len(target) {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != target[i] {
			return false
		}
	}
	return true
}

func u128MulAddU32(hi, lo *uint64, mul, add uint32) {
	m := uint64(mul)
	loLo := (*lo&0xFFFFFFFF)*m + uint64(add)
	loHi := (*lo>>32)*m + (loLo >> 32)
	*lo = (loLo & 0xFFFFFFFF) | (loHi << 32)
	carry := loHi >> 32
	*hi = (*hi)*m + carry
}

func u128DivModU32(hi, lo *uint64, div uint32) uint32 {
	d := uint64(div)
	h := *hi
	qh := h / d
	rem := h % d
	lHi := (rem << 32) | (*lo >> 32)
	qlHi := lHi / d
	rem = lHi % d
	lLo := (rem << 32) | (*lo & 0xFFFFFFFF)
	qlLo := lLo / d
	rem = lLo % d
	*hi = qh
	*lo = (qlHi << 32) | qlLo
	return uint32(rem)
}

func unpackDigits(hi, lo uint64, dst *[40]byte) int {
	var rev [40]byte
	n := 0
	for hi != 0 || lo != 0 {
		rev[n] = byte(u128DivModU32(&hi, &lo, 10))
		n++
	}
	for i := 0; i < n; i++ {
		dst[i] = rev[n-1-i]
	}
	return n
}

func packDigits(neg bool, digits []byte, exp int32) Dec128 {
	start := 0
	for start < len(digits) && digits[start] == 0 {
		start++
	}
	if start == len(digits) {
		return dec128ZeroWith(neg, exp)
	}
	var hi, lo uint64
	for i := start; i < len(digits); i++ {
		u128MulAddU32(&hi, &lo, 10, uint32(digits[i]))
	}
	return encodeFiniteDec128(neg, hi, lo, exp)
}

func clampExp64(e int64) int32 {
	if e < dec128ETiny {
		return dec128ETiny
	}
	if e > dec128EMaxQ {
		return dec128EMaxQ
	}
	return int32(e)
}

func shouldRoundUpHalfEven(lastKept, firstDropped byte, sticky bool) bool {
	if firstDropped == 0 && !sticky {
		return false
	}
	if firstDropped > 5 {
		return true
	}
	if firstDropped < 5 {
		return false
	}
	if sticky {
		return true
	}
	return (lastKept & 1) != 0
}

func roundIncrement(kept *[40]byte, klen int, exp int64) (int, int64) {
	if klen == 0 {
		kept[0] = 1
		return 1, exp
	}
	carry := byte(1)
	for i := klen - 1; i >= 0 && carry != 0; i-- {
		s := kept[i] + carry
		if s == 10 {
			kept[i] = 0
			carry = 1
		} else {
			kept[i] = s
			carry = 0
		}
	}
	if carry != 0 {
		if klen < dec128Precision {
			copy(kept[1:klen+1], kept[:klen])
			kept[0] = 1
			klen++
		} else {
			kept[0] = 1
			for i := 1; i < dec128Precision; i++ {
				kept[i] = 0
			}
			klen = dec128Precision
			exp++
		}
	}
	return klen, exp
}

func decFinalize64(neg bool, digitsIn []byte, exp int64, extraSticky bool) Dec128 {
	start := 0
	for start < len(digitsIn) && digitsIn[start] == 0 {
		start++
	}
	if start == len(digitsIn) {
		if extraSticky {
			return dec128ZeroWith(neg, dec128ETiny)
		}
		return dec128ZeroWith(neg, clampExp64(exp))
	}

	d := digitsIn[start:]
	n := len(d)

	var padded [40]byte
	if extraSticky && n < dec128Precision && exp > dec128ETiny {
		add := int64(dec128Precision - n)
		if exp-add < dec128ETiny {
			add = exp - dec128ETiny
		}
		copy(padded[:n], d)
		for i := 0; i < int(add); i++ {
			padded[n+i] = 0
		}
		n += int(add)
		exp -= add
		d = padded[:n]
	}

	var drop int64
	if n > dec128Precision {
		drop = int64(n - dec128Precision)
	}
	if exp+drop < dec128ETiny {
		drop = dec128ETiny - exp
	}

	var kept [40]byte
	var klen int
	var firstDropped byte
	sticky := extraSticky

	if drop > 0 {
		if drop > int64(n) {
			if drop == int64(n)+1 {
				firstDropped = d[0]
				for i := 1; i < n; i++ {
					if d[i] != 0 {
						sticky = true
						break
					}
				}
			} else {
				firstDropped = 0
				sticky = true
			}
			klen = 0
			exp += drop
		} else {
			klen = n - int(drop)
			copy(kept[:klen], d[:klen])
			firstDropped = d[klen]
			for i := klen + 1; i < n; i++ {
				if d[i] != 0 {
					sticky = true
					break
				}
			}
			exp += drop
		}

		var lastKept byte
		if klen > 0 {
			lastKept = kept[klen-1]
		}
		if shouldRoundUpHalfEven(lastKept, firstDropped, sticky) {
			klen, exp = roundIncrement(&kept, klen, exp)
		}
	} else {
		klen = n
		copy(kept[:klen], d[:klen])
		if sticky {
			var lastKept byte
			if klen > 0 {
				lastKept = kept[klen-1]
			}
			if shouldRoundUpHalfEven(lastKept, 0, true) {
				klen, exp = roundIncrement(&kept, klen, exp)
			}
		}
	}

	if klen > 0 && exp+int64(klen)-1 > dec128EMax {
		if neg {
			return Dec128Inf(-1)
		}
		return Dec128Inf(1)
	}

	if klen > 0 && exp > dec128EMaxQ {
		shift := int(exp - dec128EMaxQ)
		if klen+shift <= dec128Precision {
			for i := 0; i < shift; i++ {
				kept[klen+i] = 0
			}
			klen += shift
			exp = dec128EMaxQ
		}
	}

	return packDigits(neg, kept[:klen], clampExp64(exp))
}

func cmpMag(da []byte, aexp int64, db []byte, bexp int64) int {
	ea := aexp + int64(len(da)) - 1
	eb := bexp + int64(len(db)) - 1
	if ea != eb {
		if ea < eb {
			return -1
		}
		return 1
	}
	m := len(da)
	if len(db) > m {
		m = len(db)
	}
	for i := 0; i < m; i++ {
		var va, vb byte
		if i < len(da) {
			va = da[i]
		}
		if i < len(db) {
			vb = db[i]
		}
		if va != vb {
			if va < vb {
				return -1
			}
			return 1
		}
	}
	return 0
}

func shiftLosslessToward(neg bool, hi, lo uint64, exp int32, targetExp int64) Dec128 {
	if int64(exp) <= targetExp {
		return encodeFiniteDec128(neg, hi, lo, exp)
	}
	var da [40]byte
	la := unpackDigits(hi, lo, &da)
	shift := int64(exp) - targetExp
	maxAdd := int64(dec128Precision - la)
	if shift > maxAdd {
		shift = maxAdd
	}
	if int64(exp)-shift < dec128ETiny {
		shift = int64(exp) - dec128ETiny
	}
	if shift <= 0 {
		return encodeFiniteDec128(neg, hi, lo, exp)
	}
	for i := 0; i < int(shift); i++ {
		da[la+i] = 0
	}
	return packDigits(neg, da[:la+int(shift)], int32(int64(exp)-shift))
}

func addUnpacked(aneg bool, da []byte, aexp int64, bneg bool, db []byte, bexp int64) Dec128 {
	la := len(da)
	lb := len(db)
	aTop := aexp + int64(la) - 1
	bTop := bexp + int64(lb) - 1

	gapLimit := int64(dec128Precision + 2)
	if int64(la)+2 > gapLimit {
		gapLimit = int64(la) + 2
	}
	if aTop-bTop > gapLimit {
		if aneg == bneg {
			return decFinalize64(aneg, da, aexp, true)
		}
		var buf [80]byte
		copy(buf[:la], da)
		ext := dec128Precision + 2
		shift := 0
		if ext > la {
			shift = ext - la
		}
		total := la + shift
		resExp := aexp - int64(shift)
		borrow := byte(1)
		for i := total - 1; i >= 0 && borrow != 0; i-- {
			if buf[i] > 0 {
				buf[i]--
				borrow = 0
			} else {
				buf[i] = 9
			}
		}
		return decFinalize64(aneg, buf[:total], resExp, true)
	}

	cexp := aexp
	if bexp < cexp {
		cexp = bexp
	}
	top := aTop
	if bTop > top {
		top = bTop
	}
	width64 := top - cexp + 1
	extraSticky := false
	const maxWidth = 152
	if width64 > maxWidth {
		newCexp := top - (maxWidth - 1)
		bDrop := newCexp - bexp
		if bDrop > 0 {
			for i := lb - 1; i >= 0 && int64(lb-1-i) < bDrop; i-- {
				if db[i] != 0 {
					extraSticky = true
					break
				}
			}
		}
		aDrop := newCexp - aexp
		if aDrop > 0 && !extraSticky {
			for i := la - 1; i >= 0 && int64(la-1-i) < aDrop; i-- {
				if da[i] != 0 {
					extraSticky = true
					break
				}
			}
		}
		cexp = newCexp
		width64 = maxWidth
	}
	width := int(width64)

	var va, vb, res [160]byte
	for i := 0; i < la; i++ {
		pos := width - 1 - int((aexp-cexp)+int64(la-1-i))
		if pos >= 0 && pos < width {
			va[pos] = da[i]
		}
	}
	for i := 0; i < lb; i++ {
		pos := width - 1 - int((bexp-cexp)+int64(lb-1-i))
		if pos >= 0 && pos < width {
			vb[pos] = db[i]
		}
	}

	if aneg == bneg {
		var carry byte
		for i := width - 1; i >= 0; i-- {
			s := va[i] + vb[i] + carry
			if s >= 10 {
				res[i+1] = s - 10
				carry = 1
			} else {
				res[i+1] = s
				carry = 0
			}
		}
		res[0] = carry
		return decFinalize64(aneg, res[:width+1], cexp, extraSticky)
	}

	borrow := 0
	if extraSticky {
		borrow = 1
	}
	allZero := true
	for i := width - 1; i >= 0; i-- {
		diff := int(va[i]) - int(vb[i]) - borrow
		if diff < 0 {
			diff += 10
			borrow = 1
		} else {
			borrow = 0
		}
		res[i] = byte(diff)
		if diff != 0 {
			allZero = false
		}
	}
	if allZero && !extraSticky {
		minExp := aexp
		if bexp < minExp {
			minExp = bexp
		}
		return dec128ZeroWith(false, clampExp64(minExp))
	}
	return decFinalize64(aneg, res[:width], cexp, extraSticky)
}

func formatFloatShortest(x float64) string {
	return strconv.FormatFloat(x, 'g', -1, 64)
}
