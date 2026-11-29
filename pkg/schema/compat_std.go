// Copyright 2026 The CladeDB Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build !goexperiment.billetruntime

package schema

import (
	"errors"
	"fmt"
	"strconv"

	"github.com/stratum42/cladedb/pkg/dli"
)

func validateFloat64Literal(raw string) error {
	_, err := strconv.ParseFloat(raw, 64)
	return err
}

func validateDec128Literal(raw string) error {
	_, err := dli.ParseDec128(raw)
	return err
}

// --- Pure-Go structured & COBOL PICTURE syntax validator matching Billet billet/picture ---

const (
	picMaxExpandedLen = 256
	picMaxDigits      = 34
)

type picTokKind uint8

const (
	picTokDigit9 picTokKind = iota + 1
	picTokDigitZ
	picTokDigitStar
	picTokDrift
	picTokFixedDollar
	picTokFixedSign
	picTokCR
	picTokDB
	picTokImpliedDot
	picTokDot
	picTokComma
	picTokSlash
	picTokBlank
	picTokCharX
	picTokCharA
)

type picTok struct {
	kind    picTokKind
	ch      byte
	outPos  int
	outLen  int
	isDigit bool
	isFrac  bool
	digIdx  int
}

type picSpec struct {
	pattern     string
	tokens      []picTok
	width       int
	isChar      bool
	dataWidth   int
	intDigits   int
	fracDigits  int
	hasZeroSupp bool
	hasSign     bool
	hasDollar   bool
}

type picRawItem struct {
	ch   byte
	isCR bool
	isDB bool
}

func isPicRepeatable(ch byte) bool {
	switch ch {
	case '9', 'Z', '*', '$', '+', '-', 'S', 'X', 'A', 'B':
		return true
	default:
		return false
	}
}

func picUpperASCII(c byte) byte {
	if c >= 'a' && c <= 'z' {
		return c - ('a' - 'A')
	}
	return c
}

func expandPicPattern(pattern string) ([]picRawItem, error) {
	if len(pattern) == 0 {
		return nil, errors.New("picture: empty pattern")
	}

	var out []picRawItem
	i := 0
	canPostfix := false

	parseRep := func(pos int) (int, int, error) {
		j := pos + 1
		if j >= len(pattern) {
			return 0, 0, errors.New("picture: unterminated repetition count")
		}
		n := 0
		seen := false
		for j < len(pattern) && pattern[j] >= '0' && pattern[j] <= '9' {
			seen = true
			n = n*10 + int(pattern[j]-'0')
			if n > picMaxExpandedLen {
				return 0, 0, fmt.Errorf("picture: repetition count exceeds %d", picMaxExpandedLen)
			}
			j++
		}
		if !seen || n == 0 || j >= len(pattern) || pattern[j] != ')' {
			return 0, 0, errors.New("picture: invalid repetition count")
		}
		return n, j + 1, nil
	}

	for i < len(pattern) {
		c := pattern[i]
		if c == '(' {
			rep, nextIdx, err := parseRep(i)
			if err != nil {
				return nil, err
			}
			if canPostfix && len(out) > 0 {
				prev := out[len(out)-1]
				if len(out)+rep-1 > picMaxExpandedLen {
					return nil, fmt.Errorf("picture: expanded picture exceeds %d symbols", picMaxExpandedLen)
				}
				for k := 1; k < rep; k++ {
					out = append(out, prev)
				}
				i = nextIdx
				canPostfix = false
				continue
			}
			if nextIdx >= len(pattern) {
				return nil, errors.New("picture: trailing repetition count without symbol")
			}
			nc := picUpperASCII(pattern[nextIdx])
			if !isPicRepeatable(nc) {
				return nil, fmt.Errorf("picture: character %q cannot be repeated", rune(pattern[nextIdx]))
			}
			if len(out)+rep > picMaxExpandedLen {
				return nil, fmt.Errorf("picture: expanded picture exceeds %d symbols", picMaxExpandedLen)
			}
			for k := 0; k < rep; k++ {
				out = append(out, picRawItem{ch: nc})
			}
			i = nextIdx + 1
			canPostfix = false
			continue
		}

		uc := picUpperASCII(c)
		if uc == 'C' && i+1 < len(pattern) && picUpperASCII(pattern[i+1]) == 'R' {
			out = append(out, picRawItem{ch: 'C', isCR: true})
			i += 2
			canPostfix = false
			continue
		}
		if uc == 'D' && i+1 < len(pattern) && picUpperASCII(pattern[i+1]) == 'B' {
			out = append(out, picRawItem{ch: 'D', isDB: true})
			i += 2
			canPostfix = false
			continue
		}

		switch uc {
		case '9', 'Z', '*', '$', '+', '-', 'S', 'V', '.', ',', 'B', '/', 'X', 'A':
			if len(out)+1 > picMaxExpandedLen {
				return nil, fmt.Errorf("picture: expanded picture exceeds %d symbols", picMaxExpandedLen)
			}
			out = append(out, picRawItem{ch: uc})
			canPostfix = isPicRepeatable(uc)
			i++
		default:
			return nil, fmt.Errorf("picture: unsupported picture symbol %q", rune(c))
		}
	}

	if len(out) == 0 {
		return nil, errors.New("picture: empty picture")
	}
	return out, nil
}

func compilePicSpec(pattern string) (*picSpec, error) {
	items, err := expandPicPattern(pattern)
	if err != nil {
		return nil, err
	}

	hasChar := false
	for _, it := range items {
		if it.ch == 'A' || it.ch == 'X' {
			hasChar = true
			break
		}
	}
	if hasChar {
		return compileCharPic(pattern, items)
	}
	return compileNumericPic(pattern, items)
}

func compileCharPic(pattern string, items []picRawItem) (*picSpec, error) {
	s := &picSpec{pattern: pattern, isChar: true}
	tokens := make([]picTok, 0, len(items))
	outPos, dataIdx := 0, 0
	for _, it := range items {
		if it.isCR || it.isDB {
			return nil, errors.New("picture: CR/DB invalid in character picture")
		}
		switch it.ch {
		case 'X':
			tokens = append(tokens, picTok{kind: picTokCharX, ch: 'X', outPos: outPos, outLen: 1, isDigit: true, digIdx: dataIdx})
			outPos++
			dataIdx++
		case 'A':
			tokens = append(tokens, picTok{kind: picTokCharA, ch: 'A', outPos: outPos, outLen: 1, isDigit: true, digIdx: dataIdx})
			outPos++
			dataIdx++
		case '9':
			tokens = append(tokens, picTok{kind: picTokDigit9, ch: '9', outPos: outPos, outLen: 1, isDigit: true, digIdx: dataIdx})
			outPos++
			dataIdx++
		case 'B':
			tokens = append(tokens, picTok{kind: picTokBlank, ch: ' ', outPos: outPos, outLen: 1})
			outPos++
		case '/':
			tokens = append(tokens, picTok{kind: picTokSlash, ch: '/', outPos: outPos, outLen: 1})
			outPos++
		default:
			return nil, fmt.Errorf("picture: symbol %q invalid in character picture", rune(it.ch))
		}
	}
	s.tokens = tokens
	s.width = outPos
	s.dataWidth = dataIdx
	return s, nil
}

func compileNumericPic(pattern string, items []picRawItem) (*picSpec, error) {
	var (
		countDollar, countS, countPlus, countMinus int
		countV, countDot                           int
		countZ, countStar, count9                  int
		countCR, countDB                           int
	)
	for idx, it := range items {
		if it.isCR {
			countCR++
			if idx != len(items)-1 {
				return nil, errors.New("picture: CR must appear at end of picture")
			}
			continue
		}
		if it.isDB {
			countDB++
			if idx != len(items)-1 {
				return nil, errors.New("picture: DB must appear at end of picture")
			}
			continue
		}
		switch it.ch {
		case '$':
			countDollar++
		case 'S':
			countS++
		case '+':
			countPlus++
		case '-':
			countMinus++
		case 'V':
			countV++
		case '.':
			countDot++
		case 'Z':
			countZ++
		case '*':
			countStar++
		case '9':
			count9++
		}
	}

	if countV > 1 {
		return nil, errors.New("picture: multiple V implied decimal points")
	}
	if countZ > 0 && countStar > 0 {
		return nil, errors.New("picture: cannot mix Z and * zero-suppression")
	}

	signTypes := 0
	if countS > 0 {
		signTypes++
	}
	if countPlus > 0 {
		signTypes++
	}
	if countMinus > 0 {
		signTypes++
	}
	if countCR > 0 {
		signTypes++
	}
	if countDB > 0 {
		signTypes++
	}
	if signTypes > 1 {
		return nil, errors.New("picture: multiple conflicting sign specifications")
	}

	var driftChar byte
	driftCount := 0
	if countDollar >= 2 {
		driftChar = '$'
		driftCount++
	}
	if countS >= 2 {
		driftChar = 'S'
		driftCount++
	}
	if countPlus >= 2 {
		driftChar = '+'
		driftCount++
	}
	if countMinus >= 2 {
		driftChar = '-'
		driftCount++
	}
	if driftCount > 1 {
		return nil, errors.New("picture: multiple drifting characters")
	}
	if driftChar != 0 && (countZ > 0 || countStar > 0) {
		return nil, fmt.Errorf("picture: cannot combine drifting %q with Z or *", rune(driftChar))
	}

	driftFirst, driftLast := -1, -1
	if driftChar != 0 {
		for idx, it := range items {
			if !it.isCR && !it.isDB && it.ch == driftChar {
				if driftFirst == -1 {
					driftFirst = idx
				}
				driftLast = idx
			}
		}
		for idx := driftFirst; idx <= driftLast; idx++ {
			it := items[idx]
			if it.isCR || it.isDB {
				return nil, fmt.Errorf("picture: unexpected %q inside drifting field", rune(it.ch))
			}
			switch it.ch {
			case driftChar, ',', '.', '/', 'B', 'V':
			default:
				return nil, fmt.Errorf("picture: symbol %q cannot interrupt drifting %q", rune(it.ch), rune(driftChar))
			}
		}
	}

	decItemIdx := -1
	if countV == 1 {
		for idx, it := range items {
			if !it.isCR && !it.isDB && it.ch == 'V' {
				decItemIdx = idx
				break
			}
		}
	} else if countDot == 1 {
		for idx, it := range items {
			if !it.isCR && !it.isDB && it.ch == '.' {
				decItemIdx = idx
				break
			}
		}
	}

	s := &picSpec{
		pattern:     pattern,
		isChar:      false,
		hasZeroSupp: countZ > 0 || countStar > 0 || driftChar != 0,
		hasSign:     signTypes > 0,
		hasDollar:   countDollar > 0,
	}

	tokens := make([]picTok, 0, len(items))
	outPos := 0
	seen9 := false
	seenFirstDrift := false
	intIdx, fracIdx := 0, 0

	for idx, it := range items {
		isFrac := decItemIdx >= 0 && idx > decItemIdx
		if it.isCR {
			tokens = append(tokens, picTok{kind: picTokCR, ch: 'C', outPos: outPos, outLen: 2})
			outPos += 2
			continue
		}
		if it.isDB {
			tokens = append(tokens, picTok{kind: picTokDB, ch: 'D', outPos: outPos, outLen: 2})
			outPos += 2
			continue
		}
		switch it.ch {
		case '9':
			seen9 = true
			t := picTok{kind: picTokDigit9, ch: '9', outPos: outPos, outLen: 1, isDigit: true, isFrac: isFrac}
			if isFrac {
				t.digIdx = fracIdx
				fracIdx++
			} else {
				t.digIdx = intIdx
				intIdx++
			}
			tokens = append(tokens, t)
			outPos++
		case 'Z':
			if seen9 {
				return nil, errors.New("picture: Z cannot follow 9")
			}
			t := picTok{kind: picTokDigitZ, ch: 'Z', outPos: outPos, outLen: 1, isDigit: true, isFrac: isFrac}
			if isFrac {
				t.digIdx = fracIdx
				fracIdx++
			} else {
				t.digIdx = intIdx
				intIdx++
			}
			tokens = append(tokens, t)
			outPos++
		case '*':
			if seen9 {
				return nil, errors.New("picture: * cannot follow 9")
			}
			t := picTok{kind: picTokDigitStar, ch: '*', outPos: outPos, outLen: 1, isDigit: true, isFrac: isFrac}
			if isFrac {
				t.digIdx = fracIdx
				fracIdx++
			} else {
				t.digIdx = intIdx
				intIdx++
			}
			tokens = append(tokens, t)
			outPos++
		case '$', 'S', '+', '-':
			if it.ch == driftChar {
				if seen9 {
					return nil, fmt.Errorf("picture: drifting %q cannot follow 9", rune(driftChar))
				}
				t := picTok{kind: picTokDrift, ch: it.ch, outPos: outPos, outLen: 1, isFrac: isFrac}
				if !seenFirstDrift {
					seenFirstDrift = true
				} else {
					t.isDigit = true
					if isFrac {
						t.digIdx = fracIdx
						fracIdx++
					} else {
						t.digIdx = intIdx
						intIdx++
					}
				}
				tokens = append(tokens, t)
				outPos++
			} else {
				if it.ch == '$' {
					tokens = append(tokens, picTok{kind: picTokFixedDollar, ch: '$', outPos: outPos, outLen: 1})
				} else {
					tokens = append(tokens, picTok{kind: picTokFixedSign, ch: it.ch, outPos: outPos, outLen: 1})
				}
				outPos++
			}
		case 'V':
			tokens = append(tokens, picTok{kind: picTokImpliedDot, ch: 'V', outPos: outPos, outLen: 0})
		case '.':
			tokens = append(tokens, picTok{kind: picTokDot, ch: '.', outPos: outPos, outLen: 1})
			outPos++
		case ',':
			tokens = append(tokens, picTok{kind: picTokComma, ch: ',', outPos: outPos, outLen: 1})
			outPos++
		case '/':
			tokens = append(tokens, picTok{kind: picTokSlash, ch: '/', outPos: outPos, outLen: 1})
			outPos++
		case 'B':
			tokens = append(tokens, picTok{kind: picTokBlank, ch: ' ', outPos: outPos, outLen: 1})
			outPos++
		}
	}

	totalDigits := intIdx + fracIdx
	if totalDigits == 0 {
		return nil, errors.New("picture: numeric picture has no digit positions")
	}
	if totalDigits > picMaxDigits {
		return nil, fmt.Errorf("picture: numeric picture has %d digits (max %d)", totalDigits, picMaxDigits)
	}
	s.tokens = tokens
	s.width = outPos
	s.intDigits = intIdx
	s.fracDigits = fracIdx
	return s, nil
}

func (s *picSpec) isPureDigitTemplate() bool {
	if s.isChar || s.fracDigits > 0 || s.hasSign || s.hasDollar || s.hasZeroSupp {
		return false
	}
	for _, tok := range s.tokens {
		switch tok.kind {
		case picTokDigit9, picTokSlash, picTokBlank:
		default:
			return false
		}
	}
	return true
}

func isPicAlphaOrSpace(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == ' '
}

func (s *picSpec) validateCharString(str string) error {
	// Raw character data (length <= dataWidth, right-padded with spaces for A/X).
	if len(str) <= s.dataWidth {
		ok := true
		for _, tok := range s.tokens {
			switch tok.kind {
			case picTokCharA:
				var c byte = ' '
				if tok.digIdx < len(str) {
					c = str[tok.digIdx]
				}
				if !isPicAlphaOrSpace(c) {
					ok = false
				}
			case picTokDigit9:
				if tok.digIdx >= len(str) || str[tok.digIdx] < '0' || str[tok.digIdx] > '9' {
					ok = false
				}
			}
		}
		if ok {
			return nil
		}
	}
	// Already-formatted character string matching exact fixed width including insertions.
	if len(str) == s.width {
		for _, tok := range s.tokens {
			c := str[tok.outPos]
			switch tok.kind {
			case picTokBlank:
				if c != ' ' {
					return errors.New("picture: invalid blank insertion")
				}
			case picTokSlash:
				if c != '/' {
					return errors.New("picture: invalid slash insertion")
				}
			case picTokCharA:
				if !isPicAlphaOrSpace(c) {
					return errors.New("picture: expected alphabetic character")
				}
			case picTokDigit9:
				if c < '0' || c > '9' {
					return errors.New("picture: expected digit")
				}
			}
		}
		return nil
	}
	return errors.New("picture: value does not match character picture")
}

func (s *picSpec) validateNumericDec128(d dli.Dec128) error {
	if !d.IsFinite() {
		return errors.New("picture: non-finite decimal value")
	}
	neg, hi, lo, exp, _ := d.Parts()
	if neg && !s.hasSign && !(hi == 0 && lo == 0) {
		return errors.New("picture: negative value requires signed picture")
	}
	if hi == 0 && lo == 0 {
		return nil
	}
	// Check integer digit capacity: value magnitude must be < 10^intDigits.
	str := d.Abs().String()
	// Count integer digits via scientific/plain form or compare with 10^intDigits.
	limitStr := "1"
	for i := 0; i < s.intDigits; i++ {
		limitStr += "0"
	}
	limit, err := dli.ParseDec128(limitStr)
	if err == nil && d.Abs().Cmp(limit) >= 0 {
		return fmt.Errorf("picture: value %s overflows %d integer digits", str, s.intDigits)
	}
	_ = exp
	return nil
}

func validatePicPattern(pattern string) error {
	_, err := compilePicSpec(pattern)
	return err
}

func validatePicDefault(treeName, segName string, f *FieldDef) error {
	lit := f.Default
	spec, err := compilePicSpec(f.Pattern)
	if err != nil {
		return err
	}
	switch lit.Kind {
	case LitString:
		if spec.isChar {
			if err := spec.validateCharString(lit.StrVal); err != nil {
				return fmt.Errorf("schema: field %s.%s.%s invalid PIC DEFAULT %q: %w", treeName, segName, f.Name, lit.StrVal, err)
			}
			return nil
		}
		if spec.isPureDigitTemplate() {
			// Accept either exact formatted width or exact digit-count string.
			if len(lit.StrVal) == spec.width {
				ok := true
				for _, tok := range spec.tokens {
					c := lit.StrVal[tok.outPos]
					switch tok.kind {
					case picTokDigit9:
						if c < '0' || c > '9' {
							ok = false
						}
					case picTokSlash:
						if c != '/' {
							ok = false
						}
					case picTokBlank:
						if c != ' ' {
							ok = false
						}
					}
				}
				if ok {
					return nil
				}
			}
			if len(lit.StrVal) == spec.intDigits {
				allDig := true
				for i := 0; i < len(lit.StrVal); i++ {
					if lit.StrVal[i] < '0' || lit.StrVal[i] > '9' {
						allDig = false
						break
					}
				}
				if allDig {
					return nil
				}
			}
		}
		d, err := dli.ParseDec128(lit.StrVal)
		if err != nil {
			return fmt.Errorf("schema: field %s.%s.%s invalid PIC DEFAULT %q: %w", treeName, segName, f.Name, lit.StrVal, err)
		}
		if err := spec.validateNumericDec128(d); err != nil {
			return fmt.Errorf("schema: field %s.%s.%s invalid PIC DEFAULT %q: %w", treeName, segName, f.Name, lit.StrVal, err)
		}
	case LitInt:
		if spec.isChar {
			return fmt.Errorf("schema: field %s.%s.%s invalid PIC DEFAULT %d: character picture requires string", treeName, segName, f.Name, lit.IntVal)
		}
		if err := spec.validateNumericDec128(dli.Dec128FromInt64(lit.IntVal)); err != nil {
			return fmt.Errorf("schema: field %s.%s.%s invalid PIC DEFAULT %d: %w", treeName, segName, f.Name, lit.IntVal, err)
		}
	case LitDecimal:
		if spec.isChar {
			return fmt.Errorf("schema: field %s.%s.%s invalid PIC DEFAULT %q: character picture requires string", treeName, segName, f.Name, lit.Raw)
		}
		d, err := dli.ParseDec128(lit.Raw)
		if err != nil {
			return err
		}
		if err := spec.validateNumericDec128(d); err != nil {
			return fmt.Errorf("schema: field %s.%s.%s invalid PIC DEFAULT %q: %w", treeName, segName, f.Name, lit.Raw, err)
		}
	default:
		return fmt.Errorf("schema: field %s.%s.%s (PIC) unsupported DEFAULT literal", treeName, segName, f.Name)
	}
	return nil
}
