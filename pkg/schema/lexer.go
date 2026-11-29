// Copyright 2026 The CladeDB Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package schema

import (
	"fmt"
	"strings"
)

type tokenKind uint8

const (
	tokEOF tokenKind = iota
	tokIdent
	tokString
	tokNumber
	tokQuant // number immediately followed by unit letters, e.g. 8K, 4G, 30s, 500ms
	tokLBrace
	tokRBrace
	tokLParen
	tokRParen
	tokComma
	tokSemi
	tokDot
)

type token struct {
	kind tokenKind
	lit  string
	pos  Pos
}

type lexer struct {
	src  string
	pos  int
	line int
	col  int
}

func newLexer(src string) *lexer {
	return &lexer{
		src:  src,
		pos:  0,
		line: 1,
		col:  1,
	}
}

func (l *lexer) eof() bool {
	return l.pos >= len(l.src)
}

func (l *lexer) peek() byte {
	return l.src[l.pos]
}

func (l *lexer) peekAt(offset int) byte {
	if l.pos+offset >= len(l.src) {
		return 0
	}
	return l.src[l.pos+offset]
}

func (l *lexer) advance() byte {
	c := l.src[l.pos]
	l.pos++
	if c == '\n' {
		l.line++
		l.col = 1
	} else {
		l.col++
	}
	return c
}

func (l *lexer) skipWhitespaceAndComments() error {
	for !l.eof() {
		c := l.peek()
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			l.advance()
			continue
		}
		// Line comment: -- or //
		if (c == '-' && l.peekAt(1) == '-') || (c == '/' && l.peekAt(1) == '/') {
			l.advance()
			l.advance()
			for !l.eof() && l.peek() != '\n' {
				l.advance()
			}
			continue
		}
		// Block comment: /* ... */
		if c == '/' && l.peekAt(1) == '*' {
			startPos := Pos{Line: l.line, Col: l.col}
			l.advance()
			l.advance()
			closed := false
			for !l.eof() {
				if l.peek() == '*' && l.peekAt(1) == '/' {
					l.advance()
					l.advance()
					closed = true
					break
				}
				l.advance()
			}
			if !closed {
				return fmt.Errorf("schema: unterminated block comment at %d:%d", startPos.Line, startPos.Col)
			}
			continue
		}
		break
	}
	return nil
}

func (l *lexer) tokenize() ([]token, error) {
	var toks []token
	for {
		if err := l.skipWhitespaceAndComments(); err != nil {
			return nil, err
		}
		p := Pos{Line: l.line, Col: l.col}
		if l.eof() {
			toks = append(toks, token{kind: tokEOF, pos: p})
			return toks, nil
		}
		c := l.peek()
		switch c {
		case '{':
			l.advance()
			toks = append(toks, token{kind: tokLBrace, lit: "{", pos: p})
		case '}':
			l.advance()
			toks = append(toks, token{kind: tokRBrace, lit: "}", pos: p})
		case '(':
			l.advance()
			toks = append(toks, token{kind: tokLParen, lit: "(", pos: p})
		case ')':
			l.advance()
			toks = append(toks, token{kind: tokRParen, lit: ")", pos: p})
		case ',':
			l.advance()
			toks = append(toks, token{kind: tokComma, lit: ",", pos: p})
		case ';':
			l.advance()
			toks = append(toks, token{kind: tokSemi, lit: ";", pos: p})
		case '.':
			l.advance()
			toks = append(toks, token{kind: tokDot, lit: ".", pos: p})
		case '\'', '"':
			s, err := l.scanString(c, p)
			if err != nil {
				return nil, err
			}
			toks = append(toks, token{kind: tokString, lit: s, pos: p})
		default:
			if isIdentStartByte(c) {
				toks = append(toks, l.scanIdent(p))
			} else if isDigitByte(c) || ((c == '-' || c == '+') && isDigitByte(l.peekAt(1))) {
				tok, err := l.scanNumberOrQuant(p)
				if err != nil {
					return nil, err
				}
				toks = append(toks, tok)
			} else {
				return nil, fmt.Errorf("schema: unexpected character %q at %d:%d", c, p.Line, p.Col)
			}
		}
	}
}

func isIdentStartByte(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
}

func isIdentPartByte(c byte) bool {
	return isIdentStartByte(c) || isDigitByte(c)
}

func isDigitByte(c byte) bool {
	return c >= '0' && c <= '9'
}

func isLetterByte(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func (l *lexer) scanIdent(p Pos) token {
	start := l.pos
	l.advance()
	for !l.eof() && isIdentPartByte(l.peek()) {
		l.advance()
	}
	return token{kind: tokIdent, lit: l.src[start:l.pos], pos: p}
}

func (l *lexer) scanString(quote byte, p Pos) (string, error) {
	l.advance() // consume opening quote
	var b strings.Builder
	for !l.eof() {
		c := l.advance()
		if c == quote {
			// Doubled quote escape
			if !l.eof() && l.peek() == quote {
				l.advance()
				b.WriteByte(quote)
				continue
			}
			return b.String(), nil
		}
		if c == '\\' && !l.eof() {
			esc := l.advance()
			switch esc {
			case 'n':
				b.WriteByte('\n')
			case 'r':
				b.WriteByte('\r')
			case 't':
				b.WriteByte('\t')
			case '\\', '\'', '"':
				b.WriteByte(esc)
			default:
				b.WriteByte(esc)
			}
			continue
		}
		b.WriteByte(c)
	}
	return "", fmt.Errorf("schema: unterminated string literal at %d:%d", p.Line, p.Col)
}

func (l *lexer) scanNumberOrQuant(p Pos) (token, error) {
	start := l.pos
	if l.peek() == '+' || l.peek() == '-' {
		l.advance()
	}
	for !l.eof() && isDigitByte(l.peek()) {
		l.advance()
	}
	if !l.eof() && l.peek() == '.' && isDigitByte(l.peekAt(1)) {
		l.advance()
		for !l.eof() && isDigitByte(l.peek()) {
			l.advance()
		}
	}
	// Scientific notation: e/E followed by optional sign and digit.
	if !l.eof() && (l.peek() == 'e' || l.peek() == 'E') {
		next1 := l.peekAt(1)
		next2 := l.peekAt(2)
		if isDigitByte(next1) || ((next1 == '+' || next1 == '-') && isDigitByte(next2)) {
			l.advance()
			if l.peek() == '+' || l.peek() == '-' {
				l.advance()
			}
			for !l.eof() && isDigitByte(l.peek()) {
				l.advance()
			}
			return token{kind: tokNumber, lit: l.src[start:l.pos], pos: p}, nil
		}
	}
	// Unit suffix for sizes or durations (e.g. 8K, 64K, 4G, 500ms, 30s, 5m, 1h).
	if !l.eof() && isLetterByte(l.peek()) {
		for !l.eof() && isLetterByte(l.peek()) {
			l.advance()
		}
		return token{kind: tokQuant, lit: l.src[start:l.pos], pos: p}, nil
	}
	return token{kind: tokNumber, lit: l.src[start:l.pos], pos: p}, nil
}
