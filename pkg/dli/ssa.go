// Copyright 2026 The CladeDB Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package dli

import (
	"bytes"
	"fmt"
	"math"
	"strconv"
	"strings"
	"unicode"
)

// CompareOp is a relational predicate operator inside an SSA qualification.
type CompareOp string

const (
	OpEq    CompareOp = "="
	OpNe    CompareOp = "!="
	OpLt    CompareOp = "<"
	OpLe    CompareOp = "<="
	OpGt    CompareOp = ">"
	OpGe    CompareOp = ">="
	OpIn    CompareOp = "IN"
	OpMatch CompareOp = "MATCH"
)

// LogicOp connects two child QualExpr nodes.
type LogicOp string

const (
	LogicNone LogicOp = ""
	LogicAnd  LogicOp = "AND"
	LogicOr   LogicOp = "OR"
)

// Pred is a leaf predicate comparing Field against Value using Op.
type Pred struct {
	Field string
	Op    CompareOp
	Value any
}

// QualExpr is a recursive boolean qualification tree (AND/OR or leaf Pred).
type QualExpr struct {
	Op    LogicOp
	Left  *QualExpr
	Right *QualExpr
	Pred  *Pred
}

// PredExpr constructs a leaf QualExpr.
func PredExpr(field string, op CompareOp, value any) *QualExpr {
	return &QualExpr{
		Op:   LogicNone,
		Pred: &Pred{Field: field, Op: op, Value: value},
	}
}

// And constructs a conjunction of two qualification expressions.
func And(left, right *QualExpr) *QualExpr {
	return &QualExpr{Op: LogicAnd, Left: left, Right: right}
}

// Or constructs a disjunction of two qualification expressions.
func Or(left, right *QualExpr) *QualExpr {
	return &QualExpr{Op: LogicOr, Left: left, Right: right}
}

// IsLeaf reports whether q is a leaf predicate node.
func (q *QualExpr) IsLeaf() bool {
	return q != nil && q.Op == LogicNone && q.Pred != nil
}

// SSA is a Segment Search Argument identifying a target segment, optional
// secondary index hint, command codes, and optional boolean qualification.
type SSA struct {
	Segment   string
	Cmds      CmdCode
	IndexName string
	Qual      *QualExpr
}

// String formats an SSA into canonical parseable form, e.g.:
//
//	Account*D(acct_id = 'A1' AND balance >= 100.00)
//	Account@idx_email*F(email = 'a@b.com')
func (s SSA) String() string {
	var b strings.Builder
	b.WriteString(s.Segment)
	if s.IndexName != "" {
		b.WriteByte('@')
		b.WriteString(s.IndexName)
	}
	if s.Cmds != CmdNone {
		b.WriteString(s.Cmds.String())
	}
	if s.Qual != nil {
		b.WriteByte('(')
		b.WriteString(s.Qual.String())
		b.WriteByte(')')
	}
	return b.String()
}

// String formats a QualExpr using minimal parenthesization for precedence.
func (q *QualExpr) String() string {
	if q == nil {
		return ""
	}
	if q.Op == LogicNone {
		if q.Pred == nil {
			return ""
		}
		return q.Pred.String()
	}
	var b strings.Builder
	writeChild := func(child *QualExpr, parentOp LogicOp) {
		if child == nil {
			return
		}
		needParen := parentOp == LogicAnd && child.Op == LogicOr
		if needParen {
			b.WriteByte('(')
		}
		b.WriteString(child.String())
		if needParen {
			b.WriteByte(')')
		}
	}
	writeChild(q.Left, q.Op)
	b.WriteByte(' ')
	b.WriteString(string(q.Op))
	b.WriteByte(' ')
	writeChild(q.Right, q.Op)
	return b.String()
}

// String formats a leaf predicate in canonical SSA syntax.
func (p Pred) String() string {
	var b strings.Builder
	b.WriteString(p.Field)
	b.WriteByte(' ')
	b.WriteString(string(p.Op))
	b.WriteByte(' ')
	if p.Op == OpIn {
		b.WriteByte('(')
		switch vals := p.Value.(type) {
		case []any:
			for i, v := range vals {
				if i > 0 {
					b.WriteString(", ")
				}
				formatLiteral(&b, v)
			}
		case []string:
			for i, v := range vals {
				if i > 0 {
					b.WriteString(", ")
				}
				formatLiteral(&b, v)
			}
		case []int64:
			for i, v := range vals {
				if i > 0 {
					b.WriteString(", ")
				}
				formatLiteral(&b, v)
			}
		default:
			formatLiteral(&b, p.Value)
		}
		b.WriteByte(')')
		return b.String()
	}
	formatLiteral(&b, p.Value)
	return b.String()
}

func formatLiteral(b *strings.Builder, v any) {
	switch x := v.(type) {
	case nil:
		b.WriteString("NULL")
	case string:
		b.WriteByte('\'')
		for i := 0; i < len(x); i++ {
			if x[i] == '\'' {
				b.WriteString("''")
			} else {
				b.WriteByte(x[i])
			}
		}
		b.WriteByte('\'')
	case []byte:
		b.WriteByte('\'')
		for i := 0; i < len(x); i++ {
			if x[i] == '\'' {
				b.WriteString("''")
			} else {
				b.WriteByte(x[i])
			}
		}
		b.WriteByte('\'')
	case bool:
		if x {
			b.WriteString("TRUE")
		} else {
			b.WriteString("FALSE")
		}
	case int:
		b.WriteString(strconv.FormatInt(int64(x), 10))
	case int64:
		b.WriteString(strconv.FormatInt(x, 10))
	case uint64:
		b.WriteString(strconv.FormatUint(x, 10))
	case float64:
		b.WriteString(formatFloatShortest(x))
	case Dec128:
		b.WriteString(x.String())
	default:
		b.WriteString(fmt.Sprint(x))
	}
}

// ParseSSA parses a single Segment Search Argument string such as:
//
//	Account
//	Account*D
//	Account*D(acct_id = 'A1' AND balance >= 100.00)
//	Account@idx_status*FL(status IN ('OPEN', 'PENDING') OR tier = 'VIP')
func ParseSSA(input string) (SSA, error) {
	p := &ssaParser{src: input}
	p.skipSpace()
	if p.eof() {
		return SSA{}, fmt.Errorf("dli: empty SSA")
	}
	seg, err := p.readIdent()
	if err != nil {
		return SSA{}, fmt.Errorf("dli: invalid SSA segment name: %w", err)
	}
	ssa := SSA{Segment: seg}

	p.skipSpace()
	// Optional @IndexName
	if !p.eof() && p.peek() == '@' {
		p.pos++
		idx, err := p.readIdent()
		if err != nil {
			return SSA{}, fmt.Errorf("dli: invalid SSA index name after '@': %w", err)
		}
		ssa.IndexName = idx
		p.skipSpace()
	}

	// Optional *CmdCodes
	if !p.eof() && p.peek() == '*' {
		p.pos++
		start := p.pos
		for !p.eof() && unicode.IsLetter(rune(p.peek())) {
			p.pos++
		}
		cmds, err := ParseCmdCodes(p.src[start:p.pos])
		if err != nil {
			return SSA{}, err
		}
		ssa.Cmds = cmds
		p.skipSpace()
	}

	// Optional (QualExpr)
	if !p.eof() && p.peek() == '(' {
		p.pos++
		qual, err := p.parseOr()
		if err != nil {
			return SSA{}, err
		}
		p.skipSpace()
		if p.eof() || p.peek() != ')' {
			return SSA{}, fmt.Errorf("dli: expected ')' at offset %d in SSA %q", p.pos, input)
		}
		p.pos++
		ssa.Qual = qual
	}

	p.skipSpace()
	if !p.eof() {
		return SSA{}, fmt.Errorf("dli: unexpected trailing token %q at offset %d in SSA %q", p.src[p.pos:], p.pos, input)
	}
	return ssa, nil
}

// ParseQual parses a standalone boolean qualification expression without an
// outer segment header, e.g. "acct_id = 'A1' AND balance >= 100.00".
func ParseQual(input string) (*QualExpr, error) {
	p := &ssaParser{src: input}
	p.skipSpace()
	if p.eof() {
		return nil, fmt.Errorf("dli: empty qualification expression")
	}
	q, err := p.parseOr()
	if err != nil {
		return nil, err
	}
	p.skipSpace()
	if !p.eof() {
		return nil, fmt.Errorf("dli: unexpected trailing token %q at offset %d", p.src[p.pos:], p.pos)
	}
	return q, nil
}

type ssaParser struct {
	src string
	pos int
}

func (p *ssaParser) eof() bool {
	return p.pos >= len(p.src)
}

func (p *ssaParser) peek() byte {
	return p.src[p.pos]
}

func (p *ssaParser) skipSpace() {
	for p.pos < len(p.src) && (p.src[p.pos] == ' ' || p.src[p.pos] == '\t' || p.src[p.pos] == '\n' || p.src[p.pos] == '\r') {
		p.pos++
	}
}

func isIdentStart(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
}

func isIdentPart(c byte) bool {
	return isIdentStart(c) || (c >= '0' && c <= '9')
}

func (p *ssaParser) readIdent() (string, error) {
	p.skipSpace()
	if p.eof() || !isIdentStart(p.peek()) {
		return "", fmt.Errorf("expected identifier at offset %d", p.pos)
	}
	start := p.pos
	p.pos++
	for !p.eof() && isIdentPart(p.peek()) {
		p.pos++
	}
	return p.src[start:p.pos], nil
}

func (p *ssaParser) matchKeyword(kw string) bool {
	p.skipSpace()
	n := len(kw)
	if p.pos+n > len(p.src) {
		return false
	}
	if !strings.EqualFold(p.src[p.pos:p.pos+n], kw) {
		return false
	}
	if p.pos+n < len(p.src) && isIdentPart(p.src[p.pos+n]) {
		return false
	}
	p.pos += n
	return true
}

func (p *ssaParser) parseOr() (*QualExpr, error) {
	left, err := p.parseAnd()
	if err != nil {
		return nil, err
	}
	for {
		p.skipSpace()
		if p.matchKeyword("OR") {
			right, err := p.parseAnd()
			if err != nil {
				return nil, err
			}
			left = Or(left, right)
			continue
		}
		if p.pos+1 < len(p.src) && p.src[p.pos] == '|' && p.src[p.pos+1] == '|' {
			p.pos += 2
			right, err := p.parseAnd()
			if err != nil {
				return nil, err
			}
			left = Or(left, right)
			continue
		}
		break
	}
	return left, nil
}

func (p *ssaParser) parseAnd() (*QualExpr, error) {
	left, err := p.parsePrimary()
	if err != nil {
		return nil, err
	}
	for {
		p.skipSpace()
		if p.matchKeyword("AND") {
			right, err := p.parsePrimary()
			if err != nil {
				return nil, err
			}
			left = And(left, right)
			continue
		}
		if p.pos+1 < len(p.src) && p.src[p.pos] == '&' && p.src[p.pos+1] == '&' {
			p.pos += 2
			right, err := p.parsePrimary()
			if err != nil {
				return nil, err
			}
			left = And(left, right)
			continue
		}
		break
	}
	return left, nil
}

func (p *ssaParser) parsePrimary() (*QualExpr, error) {
	p.skipSpace()
	if p.eof() {
		return nil, fmt.Errorf("dli: unexpected end of qualification at offset %d", p.pos)
	}
	if p.peek() == '(' {
		p.pos++
		expr, err := p.parseOr()
		if err != nil {
			return nil, err
		}
		p.skipSpace()
		if p.eof() || p.peek() != ')' {
			return nil, fmt.Errorf("dli: expected ')' at offset %d", p.pos)
		}
		p.pos++
		return expr, nil
	}
	return p.parsePred()
}

func (p *ssaParser) parsePred() (*QualExpr, error) {
	field, err := p.readIdent()
	if err != nil {
		return nil, fmt.Errorf("dli: expected field name: %w", err)
	}
	op, err := p.readCompareOp()
	if err != nil {
		return nil, err
	}
	if op == OpIn {
		vals, err := p.parseLiteralList()
		if err != nil {
			return nil, err
		}
		return PredExpr(field, op, vals), nil
	}
	val, err := p.parseLiteral()
	if err != nil {
		return nil, err
	}
	return PredExpr(field, op, val), nil
}

func (p *ssaParser) readCompareOp() (CompareOp, error) {
	p.skipSpace()
	if p.eof() {
		return "", fmt.Errorf("dli: expected comparison operator at offset %d", p.pos)
	}
	if p.matchKeyword("IN") {
		return OpIn, nil
	}
	if p.matchKeyword("MATCH") {
		return OpMatch, nil
	}
	if p.pos+1 < len(p.src) {
		two := p.src[p.pos : p.pos+2]
		switch two {
		case "!=", "<>":
			p.pos += 2
			return OpNe, nil
		case "<=":
			p.pos += 2
			return OpLe, nil
		case ">=":
			p.pos += 2
			return OpGe, nil
		case "==":
			p.pos += 2
			return OpEq, nil
		}
	}
	switch p.peek() {
	case '=':
		p.pos++
		return OpEq, nil
	case '<':
		p.pos++
		return OpLt, nil
	case '>':
		p.pos++
		return OpGt, nil
	default:
		return "", fmt.Errorf("dli: unexpected comparison operator near %q at offset %d", p.src[p.pos:], p.pos)
	}
}

func (p *ssaParser) parseLiteralList() ([]any, error) {
	p.skipSpace()
	if p.eof() || p.peek() != '(' {
		return nil, fmt.Errorf("dli: expected '(' after IN at offset %d", p.pos)
	}
	p.pos++
	var vals []any
	p.skipSpace()
	if !p.eof() && p.peek() == ')' {
		p.pos++
		return vals, nil
	}
	for {
		v, err := p.parseLiteral()
		if err != nil {
			return nil, err
		}
		vals = append(vals, v)
		p.skipSpace()
		if !p.eof() && p.peek() == ',' {
			p.pos++
			continue
		}
		if !p.eof() && p.peek() == ')' {
			p.pos++
			return vals, nil
		}
		return nil, fmt.Errorf("dli: expected ',' or ')' in IN list at offset %d", p.pos)
	}
}

func (p *ssaParser) parseLiteral() (any, error) {
	p.skipSpace()
	if p.eof() {
		return nil, fmt.Errorf("dli: expected literal at offset %d", p.pos)
	}
	c := p.peek()
	if c == '\'' || c == '"' {
		return p.parseQuotedString(c)
	}
	if p.matchKeyword("TRUE") {
		return true, nil
	}
	if p.matchKeyword("FALSE") {
		return false, nil
	}
	if p.matchKeyword("NULL") {
		return nil, nil
	}
	if c == '-' || c == '+' || (c >= '0' && c <= '9') {
		return p.parseNumber()
	}
	return nil, fmt.Errorf("dli: invalid literal starting with %q at offset %d", c, p.pos)
}

func (p *ssaParser) parseQuotedString(quote byte) (string, error) {
	p.pos++ // skip opening quote
	var b strings.Builder
	for !p.eof() {
		c := p.peek()
		if c == quote {
			p.pos++
			// Doubled quote escape ('')
			if !p.eof() && p.peek() == quote {
				b.WriteByte(quote)
				p.pos++
				continue
			}
			return b.String(), nil
		}
		if c == '\\' && p.pos+1 < len(p.src) {
			p.pos++
			esc := p.peek()
			p.pos++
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
		p.pos++
	}
	return "", fmt.Errorf("dli: unterminated string literal")
}

func (p *ssaParser) parseNumber() (any, error) {
	start := p.pos
	if p.peek() == '+' || p.peek() == '-' {
		p.pos++
	}
	digits := 0
	for !p.eof() && p.peek() >= '0' && p.peek() <= '9' {
		p.pos++
		digits++
	}
	isDec := false
	if !p.eof() && p.peek() == '.' {
		isDec = true
		p.pos++
		for !p.eof() && p.peek() >= '0' && p.peek() <= '9' {
			p.pos++
			digits++
		}
	}
	if digits == 0 {
		return nil, fmt.Errorf("dli: invalid numeric literal at offset %d", start)
	}
	if !p.eof() && (p.peek() == 'e' || p.peek() == 'E') {
		isDec = true
		p.pos++
		if !p.eof() && (p.peek() == '+' || p.peek() == '-') {
			p.pos++
		}
		expDigits := 0
		for !p.eof() && p.peek() >= '0' && p.peek() <= '9' {
			p.pos++
			expDigits++
		}
		if expDigits == 0 {
			return nil, fmt.Errorf("dli: invalid exponent in numeric literal at offset %d", start)
		}
	}
	raw := p.src[start:p.pos]
	if !isDec {
		if iv, err := strconv.ParseInt(raw, 10, 64); err == nil {
			return iv, nil
		}
		if uv, err := strconv.ParseUint(raw, 10, 64); err == nil {
			return uv, nil
		}
	}
	d, err := ParseDec128(raw)
	if err != nil {
		return nil, fmt.Errorf("dli: invalid decimal literal %q: %w", raw, err)
	}
	return d, nil
}

// EvalQual evaluates q against a field-value lookup function.
// A nil QualExpr evaluates to true (unqualified SSA).
func EvalQual(q *QualExpr, lookup func(field string) (any, bool)) (bool, error) {
	if q == nil {
		return true, nil
	}
	switch q.Op {
	case LogicAnd:
		l, err := EvalQual(q.Left, lookup)
		if err != nil || !l {
			return false, err
		}
		return EvalQual(q.Right, lookup)
	case LogicOr:
		l, err := EvalQual(q.Left, lookup)
		if err != nil || l {
			return l, err
		}
		return EvalQual(q.Right, lookup)
	case LogicNone:
		if q.Pred == nil {
			return true, nil
		}
		v, ok := lookup(q.Pred.Field)
		if !ok {
			v = nil
		}
		return EvalPred(*q.Pred, v)
	default:
		return false, fmt.Errorf("dli: unsupported logic op %q", q.Op)
	}
}

// EvalPred evaluates a single predicate against a concrete field value.
func EvalPred(p Pred, val any) (bool, error) {
	if p.Op == OpIn {
		var items []any
		switch s := p.Value.(type) {
		case []any:
			items = s
		case []string:
			items = make([]any, len(s))
			for i, x := range s {
				items[i] = x
			}
		case []int64:
			items = make([]any, len(s))
			for i, x := range s {
				items[i] = x
			}
		default:
			items = []any{p.Value}
		}
		for _, item := range items {
			cmp, err := CompareValues(val, item)
			if err == nil && cmp == 0 {
				return true, nil
			}
		}
		return false, nil
	}

	if p.Op == OpMatch {
		if val == nil || p.Value == nil {
			return false, nil
		}
		pat, ok := p.Value.(string)
		if !ok {
			return false, fmt.Errorf("dli: MATCH pattern must be string, got %T", p.Value)
		}
		var target string
		switch v := val.(type) {
		case string:
			target = v
		case []byte:
			target = string(v)
		default:
			target = fmt.Sprint(v)
		}
		return MatchPattern(pat, target), nil
	}

	// NULL equality handling.
	if val == nil || p.Value == nil {
		switch p.Op {
		case OpEq:
			return val == nil && p.Value == nil, nil
		case OpNe:
			return (val == nil) != (p.Value == nil), nil
		default:
			return false, nil
		}
	}

	cmp, err := CompareValues(val, p.Value)
	if err != nil {
		return false, err
	}
	switch p.Op {
	case OpEq:
		return cmp == 0, nil
	case OpNe:
		return cmp != 0, nil
	case OpLt:
		return cmp < 0, nil
	case OpLe:
		return cmp <= 0, nil
	case OpGt:
		return cmp > 0, nil
	case OpGe:
		return cmp >= 0, nil
	default:
		return false, fmt.Errorf("dli: unsupported comparison op %q", p.Op)
	}
}

// CompareValues compares two scalar values across compatible Go and Billet types
// (int64, uint64, float64, decimal.Dec128, string, []byte, bool).
func CompareValues(a, b any) (int, error) {
	if a == nil && b == nil {
		return 0, nil
	}
	if a == nil {
		return -1, nil
	}
	if b == nil {
		return 1, nil
	}

	// Exact same fast paths.
	switch x := a.(type) {
	case string:
		switch y := b.(type) {
		case string:
			return strings.Compare(x, y), nil
		case []byte:
			return strings.Compare(x, string(y)), nil
		}
	case []byte:
		switch y := b.(type) {
		case []byte:
			return bytes.Compare(x, y), nil
		case string:
			return bytes.Compare(x, []byte(y)), nil
		}
	case bool:
		if y, ok := b.(bool); ok {
			if x == y {
				return 0, nil
			}
			if !x && y {
				return -1, nil
			}
			return 1, nil
		}
	}

	// Numeric promotion: exact Dec128 when Dec128 or mixed int/uint/Dec128,
	// float64 when either operand is float64.
	if isNumeric(a) && isNumeric(b) {
		if _, isFA := a.(float64); isFA {
			fa := toFloat64(a)
			fb := toFloat64(b)
			return compareFloat64(fa, fb), nil
		}
		if _, isFB := b.(float64); isFB {
			fa := toFloat64(a)
			fb := toFloat64(b)
			return compareFloat64(fa, fb), nil
		}
		da := toDec128(a)
		db := toDec128(b)
		return da.Cmp(db), nil
	}

	return 0, fmt.Errorf("dli: incompatible comparison types %T and %T", a, b)
}

func isNumeric(v any) bool {
	switch v.(type) {
	case int, int64, uint64, float64, Dec128:
		return true
	default:
		return false
	}
}

func toFloat64(v any) float64 {
	switch x := v.(type) {
	case float64:
		return x
	case int:
		return float64(x)
	case int64:
		return float64(x)
	case uint64:
		return float64(x)
	case Dec128:
		return x.Float64()
	default:
		return math.NaN()
	}
}

func toDec128(v any) Dec128 {
	switch x := v.(type) {
	case Dec128:
		return x
	case int:
		return Dec128FromInt64(int64(x))
	case int64:
		return Dec128FromInt64(x)
	case uint64:
		return Dec128FromUint64(x)
	case float64:
		return Dec128FromFloat64(x)
	default:
		return Dec128NaN()
	}
}

func compareFloat64(a, b float64) int {
	aNaN, bNaN := math.IsNaN(a), math.IsNaN(b)
	if aNaN && bNaN {
		return 0
	}
	if aNaN {
		return 1
	}
	if bNaN {
		return -1
	}
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}

// MatchPattern matches s against a wildcard pattern supporting '*' / '%'
// (any sequence of bytes) and '?' / '_' (any single byte).
func MatchPattern(pattern, s string) bool {
	pi, si := 0, 0
	starIdx, matchIdx := -1, 0
	for si < len(s) {
		if pi < len(pattern) && (pattern[pi] == '?' || pattern[pi] == '_' || pattern[pi] == s[si]) {
			pi++
			si++
		} else if pi < len(pattern) && (pattern[pi] == '*' || pattern[pi] == '%') {
			starIdx = pi
			matchIdx = si
			pi++
		} else if starIdx != -1 {
			pi = starIdx + 1
			matchIdx++
			si = matchIdx
		} else {
			return false
		}
	}
	for pi < len(pattern) && (pattern[pi] == '*' || pattern[pi] == '%') {
		pi++
	}
	return pi == len(pattern)
}
