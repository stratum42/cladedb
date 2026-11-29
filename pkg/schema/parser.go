// Copyright 2026 The CladeDB Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package schema

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Parse lexes and parses a CladeDB DDL script into an AST without running
// cross-statement semantic validation. Use ParseAndValidate for both.
func Parse(src string) (*Script, error) {
	lx := newLexer(src)
	toks, err := lx.tokenize()
	if err != nil {
		return nil, err
	}
	p := &parser{toks: toks}
	return p.parseScript()
}

// ParseAndValidate parses src and validates it as a self-contained DDL script.
func ParseAndValidate(src string) (*Script, error) {
	script, err := Parse(src)
	if err != nil {
		return nil, err
	}
	if err := ValidateScript(script); err != nil {
		return nil, err
	}
	return script, nil
}

type parser struct {
	toks []token
	pos  int
}

func (p *parser) cur() token {
	if p.pos >= len(p.toks) {
		return token{kind: tokEOF}
	}
	return p.toks[p.pos]
}

func (p *parser) peek(offset int) token {
	idx := p.pos + offset
	if idx >= len(p.toks) || idx < 0 {
		return token{kind: tokEOF}
	}
	return p.toks[idx]
}

func (p *parser) next() token {
	t := p.cur()
	if p.pos < len(p.toks) {
		p.pos++
	}
	return t
}

func (p *parser) isKW(kw string) bool {
	t := p.cur()
	return t.kind == tokIdent && strings.EqualFold(t.lit, kw)
}

func (p *parser) matchKW(kw string) bool {
	if p.isKW(kw) {
		p.next()
		return true
	}
	return false
}

func (p *parser) expectKW(kw string) error {
	if !p.matchKW(kw) {
		t := p.cur()
		return fmt.Errorf("schema: expected keyword %s, got %q at %d:%d", kw, t.lit, t.pos.Line, t.pos.Col)
	}
	return nil
}

func (p *parser) expect(kind tokenKind, desc string) (token, error) {
	t := p.cur()
	if t.kind != kind {
		return token{}, fmt.Errorf("schema: expected %s, got %q at %d:%d", desc, t.lit, t.pos.Line, t.pos.Col)
	}
	p.next()
	return t, nil
}

func (p *parser) expectIdent(desc string) (string, Pos, error) {
	t := p.cur()
	if t.kind != tokIdent {
		return "", t.pos, fmt.Errorf("schema: expected %s identifier, got %q at %d:%d", desc, t.lit, t.pos.Line, t.pos.Col)
	}
	p.next()
	return t.lit, t.pos, nil
}

func (p *parser) parseScript() (*Script, error) {
	s := &Script{}
	for p.cur().kind != tokEOF {
		// Allow stray empty semicolons.
		if p.cur().kind == tokSemi {
			p.next()
			continue
		}
		stmt, err := p.parseStmt()
		if err != nil {
			return nil, err
		}
		s.Stmts = append(s.Stmts, stmt)
	}
	return s, nil
}

func (p *parser) parseStmt() (Stmt, error) {
	// Optional CREATE prefix before SPACE, TREE, VIEW, BLADE.
	p.matchKW("CREATE")

	t := p.cur()
	if t.kind != tokIdent {
		return nil, fmt.Errorf("schema: expected statement keyword, got %q at %d:%d", t.lit, t.pos.Line, t.pos.Col)
	}
	switch strings.ToUpper(t.lit) {
	case "SPACE":
		return p.parseSpace()
	case "TREE":
		return p.parseTree()
	case "VIEW":
		return p.parseView()
	case "BLADE":
		return p.parseBlade()
	case "ALTER":
		return p.parseAlter()
	default:
		return nil, fmt.Errorf("schema: unexpected statement %q at %d:%d", t.lit, t.pos.Line, t.pos.Col)
	}
}

func (p *parser) parseSpace() (*SpaceDef, error) {
	kw := p.next() // SPACE
	name, _, err := p.expectIdent("space name")
	if err != nil {
		return nil, err
	}
	sp := &SpaceDef{
		Name:     name,
		Position: kw.pos,
	}

	for p.cur().kind != tokSemi && p.cur().kind != tokEOF {
		switch {
		case p.matchKW("TYPE"):
			raw, pos, err := p.expectIdent("space type")
			if err != nil {
				return nil, err
			}
			st := SpaceType(strings.ToLower(raw))
			switch st {
			case SpaceDB, SpaceSB, SpacePLog, SpaceLLog, SpaceTemp, SpaceMem:
				sp.Type = st
			default:
				return nil, fmt.Errorf("schema: invalid space type %q at %d:%d", raw, pos.Line, pos.Col)
			}
		case p.matchKW("PAGE"):
			sz, err := p.parseSizeToken("page size")
			if err != nil {
				return nil, err
			}
			if sz != 8192 && sz != 16384 && sz != 65536 {
				return nil, fmt.Errorf("schema: invalid PAGE size %d (must be 8K, 16K, or 64K) at %d:%d", sz, p.cur().pos.Line, p.cur().pos.Col)
			}
			sp.PageSize = uint32(sz)
		case p.matchKW("LOGGED"):
			sp.Logged = true
			sp.LoggedSet = true
		case p.matchKW("NOLOG"):
			sp.Logged = false
			sp.LoggedSet = true
		case p.matchKW("DEDUP"):
			if p.matchKW("ON") {
				sp.Dedup = true
				sp.DedupSet = true
			} else if p.matchKW("OFF") {
				sp.Dedup = false
				sp.DedupSet = true
			} else {
				t := p.cur()
				return nil, fmt.Errorf("schema: expected ON or OFF after DEDUP, got %q at %d:%d", t.lit, t.pos.Line, t.pos.Col)
			}
		case p.matchKW("SIZE"):
			sz, err := p.parseSizeToken("space size")
			if err != nil {
				return nil, err
			}
			sp.SizeBytes = sz
		case p.matchKW("PROFILE"):
			raw, _, err := p.expectIdent("storage profile")
			if err != nil {
				return nil, err
			}
			sp.Profile = strings.ToLower(raw)
		case p.matchKW("COMPRESS"):
			raw, _, err := p.expectIdent("compression codec")
			if err != nil {
				return nil, err
			}
			sp.Compress = strings.ToLower(raw)
		case p.matchKW("L2CACHE"):
			sz, err := p.parseSizeToken("L2 cache size")
			if err != nil {
				return nil, err
			}
			sp.L2CacheBytes = sz
		default:
			t := p.cur()
			return nil, fmt.Errorf("schema: unexpected token %q in SPACE %s at %d:%d", t.lit, name, t.pos.Line, t.pos.Col)
		}
	}
	if _, err := p.expect(tokSemi, "';'"); err != nil {
		return nil, err
	}
	if sp.Type == "" {
		return nil, fmt.Errorf("schema: SPACE %s missing required TYPE clause at %d:%d", name, sp.Position.Line, sp.Position.Col)
	}
	if !sp.LoggedSet {
		sp.Logged = sp.Type != SpaceTemp && sp.Type != SpaceMem
	}
	if sp.PageSize == 0 {
		sp.PageSize = 8192
	}
	return sp, nil
}

func (p *parser) parseTree() (*TreeDef, error) {
	kw := p.next() // TREE
	name, _, err := p.expectIdent("tree name")
	if err != nil {
		return nil, err
	}
	tr := &TreeDef{
		Name:     name,
		Areas:    1,
		Position: kw.pos,
	}

	for p.cur().kind != tokLBrace && p.cur().kind != tokEOF {
		switch {
		case p.matchKW("ORG"):
			raw, pos, err := p.expectIdent("tree org")
			if err != nil {
				return nil, err
			}
			org := TreeOrg(strings.ToLower(raw))
			switch org {
			case OrgHDAM, OrgHIDAM, OrgDEDB:
				tr.Org = org
			default:
				return nil, fmt.Errorf("schema: invalid TREE ORG %q at %d:%d", raw, pos.Line, pos.Col)
			}
		case p.matchKW("IN"):
			sp, _, err := p.expectIdent("space name")
			if err != nil {
				return nil, err
			}
			tr.Space = sp
		case p.matchKW("AREAS"):
			tok, err := p.expect(tokNumber, "area count")
			if err != nil {
				return nil, err
			}
			n, err := strconv.ParseUint(tok.lit, 10, 16)
			if err != nil || n == 0 {
				return nil, fmt.Errorf("schema: invalid AREAS count %q at %d:%d", tok.lit, tok.pos.Line, tok.pos.Col)
			}
			tr.Areas = uint16(n)
		case p.matchKW("RANDOMIZER"):
			t := p.cur()
			if t.kind == tokIdent || t.kind == tokString {
				p.next()
				tr.Randomizer = t.lit
			} else {
				return nil, fmt.Errorf("schema: expected randomizer name, got %q at %d:%d", t.lit, t.pos.Line, t.pos.Col)
			}
		default:
			t := p.cur()
			return nil, fmt.Errorf("schema: unexpected token %q in TREE %s header at %d:%d", t.lit, name, t.pos.Line, t.pos.Col)
		}
	}

	if tr.Org == "" {
		return nil, fmt.Errorf("schema: TREE %s missing required ORG clause at %d:%d", name, tr.Position.Line, tr.Position.Col)
	}
	if tr.Space == "" {
		return nil, fmt.Errorf("schema: TREE %s missing required IN <space> clause at %d:%d", name, tr.Position.Line, tr.Position.Col)
	}

	if _, err := p.expect(tokLBrace, "'{'"); err != nil {
		return nil, err
	}

	for p.cur().kind != tokRBrace && p.cur().kind != tokEOF {
		if p.cur().kind == tokSemi {
			p.next()
			continue
		}
		switch {
		case p.isKW("SEGMENT"):
			seg, err := p.parseSegment()
			if err != nil {
				return nil, err
			}
			tr.Segments = append(tr.Segments, seg)
		case p.isKW("INDEX") || (p.isKW("UNIQUE") && p.peek(1).kind == tokIdent && strings.EqualFold(p.peek(1).lit, "INDEX")):
			idx, err := p.parseIndex()
			if err != nil {
				return nil, err
			}
			tr.Indexes = append(tr.Indexes, idx)
		default:
			t := p.cur()
			return nil, fmt.Errorf("schema: unexpected token %q inside TREE %s at %d:%d", t.lit, name, t.pos.Line, t.pos.Col)
		}
	}

	if _, err := p.expect(tokRBrace, "'}'"); err != nil {
		return nil, err
	}
	if p.cur().kind == tokSemi {
		p.next()
	}
	return tr, nil
}

func (p *parser) parseSegment() (*SegmentDef, error) {
	kw := p.next() // SEGMENT
	name, _, err := p.expectIdent("segment name")
	if err != nil {
		return nil, err
	}
	seg := &SegmentDef{
		Name:      name,
		KeyUnique: true,
		Position:  kw.pos,
	}

	for p.cur().kind != tokLBrace && p.cur().kind != tokEOF {
		switch {
		case p.matchKW("PARENT"):
			parent, _, err := p.expectIdent("parent segment name")
			if err != nil {
				return nil, err
			}
			seg.Parent = parent
		case p.matchKW("KEY"):
			fields, err := p.parseIdentList()
			if err != nil {
				return nil, err
			}
			if len(fields) == 0 {
				return nil, fmt.Errorf("schema: empty KEY() list on SEGMENT %s at %d:%d", name, seg.Position.Line, seg.Position.Col)
			}
			seg.KeyFields = fields
			if p.matchKW("UNIQUE") {
				seg.KeyUnique = true
				seg.KeyUniqueSet = true
			} else if p.matchKW("NONUNIQUE") {
				seg.KeyUnique = false
				seg.KeyUniqueSet = true
			}
		case p.matchKW("STORAGE"):
			raw, pos, err := p.expectIdent("storage kind")
			if err != nil {
				return nil, err
			}
			sk := StorageKind(strings.ToLower(raw))
			switch sk {
			case StorageDDEP, StorageSDEP:
				seg.Storage = sk
			default:
				return nil, fmt.Errorf("schema: invalid STORAGE %q (expected ddep or sdep) at %d:%d", raw, pos.Line, pos.Col)
			}
		default:
			t := p.cur()
			return nil, fmt.Errorf("schema: unexpected token %q in SEGMENT %s header at %d:%d", t.lit, name, t.pos.Line, t.pos.Col)
		}
	}

	if _, err := p.expect(tokLBrace, "'{'"); err != nil {
		return nil, err
	}

	for p.cur().kind != tokRBrace && p.cur().kind != tokEOF {
		if p.cur().kind == tokSemi || p.cur().kind == tokComma {
			p.next()
			continue
		}
		if p.isLinkDecl() {
			lnk, err := p.parseLink()
			if err != nil {
				return nil, err
			}
			seg.Links = append(seg.Links, lnk)
		} else {
			f, err := p.parseField(false)
			if err != nil {
				return nil, err
			}
			seg.Fields = append(seg.Fields, f)
			if p.cur().kind == tokSemi || p.cur().kind == tokComma {
				p.next()
			} else if p.cur().kind != tokRBrace {
				t := p.cur()
				return nil, fmt.Errorf("schema: expected ';', ',', or '}' after field %s, got %q at %d:%d", f.Name, t.lit, t.pos.Line, t.pos.Col)
			}
		}
	}

	if _, err := p.expect(tokRBrace, "'}'"); err != nil {
		return nil, err
	}
	if p.cur().kind == tokSemi {
		p.next()
	}
	return seg, nil
}

func (p *parser) isLinkDecl() bool {
	if !p.isKW("LINK") {
		return false
	}
	// Distinguish `LINK <name> TO ...` from a field named `link <Type>`.
	nxt := p.peek(1)
	if nxt.kind != tokIdent {
		return false
	}
	if isFieldTypeKeyword(nxt.lit) {
		return false
	}
	return true
}

func isFieldTypeKeyword(lit string) bool {
	switch strings.ToUpper(lit) {
	case "INT64", "UINT64", "FLOAT64", "BOOL", "DEC128",
		"FIXED", "VARCHAR", "VARBYTES", "BITFIELD", "PIC",
		"TIMESTAMP", "UUID", "SBLOB":
		return true
	default:
		return false
	}
}

func (p *parser) parseField(stopAtTo bool) (*FieldDef, error) {
	name, pos, err := p.expectIdent("field name")
	if err != nil {
		return nil, err
	}
	return p.parseFieldAfterName(name, pos, stopAtTo)
}

func (p *parser) parseFieldAfterName(name string, pos Pos, stopAtTo bool) (*FieldDef, error) {
	typeTok, typePos, err := p.expectIdent("field type")
	if err != nil {
		return nil, err
	}
	f := &FieldDef{
		Name:     name,
		Type:     FieldType(strings.ToUpper(typeTok)),
		Position: pos,
	}

	switch f.Type {
	case TypeInt64, TypeUint64, TypeFloat64, TypeBool, TypeDec128, TypeTimestamp, TypeUUID:
		// No type parameter.
	case TypeFixed, TypeVarchar, TypeVarbytes, TypeBitfield:
		if _, err := p.expect(tokLParen, "'('"); err != nil {
			return nil, err
		}
		numTok, err := p.expect(tokNumber, "length")
		if err != nil {
			return nil, err
		}
		n, err := strconv.Atoi(numTok.lit)
		if err != nil || n <= 0 {
			return nil, fmt.Errorf("schema: invalid length %q for %s at %d:%d", numTok.lit, f.Type, numTok.pos.Line, numTok.pos.Col)
		}
		f.Length = n
		if _, err := p.expect(tokRParen, "')'"); err != nil {
			return nil, err
		}
	case TypePic:
		if _, err := p.expect(tokLParen, "'('"); err != nil {
			return nil, err
		}
		patTok, err := p.expect(tokString, "picture pattern string")
		if err != nil {
			return nil, err
		}
		f.Pattern = patTok.lit
		if _, err := p.expect(tokRParen, "')'"); err != nil {
			return nil, err
		}
	case TypeSBlob:
		if p.matchKW("IN") {
			sp, _, err := p.expectIdent("sbspace name")
			if err != nil {
				return nil, err
			}
			f.Space = sp
		}
	default:
		return nil, fmt.Errorf("schema: unknown field type %q at %d:%d", typeTok, typePos.Line, typePos.Col)
	}

	// Parse optional field modifiers (NOT NULL, NULL, DEFAULT <lit>).
	for {
		if stopAtTo && p.isKW("TO") {
			break
		}
		switch {
		case p.matchKW("NOT"):
			if err := p.expectKW("NULL"); err != nil {
				return nil, err
			}
			f.NotNull = true
		case p.matchKW("NULL"):
			f.NotNull = false
		case p.matchKW("DEFAULT"):
			lit, err := p.parseLiteral()
			if err != nil {
				return nil, err
			}
			f.Default = lit
		default:
			return f, nil
		}
	}
	return f, nil
}

func (p *parser) parseLink() (*LinkDef, error) {
	kw := p.next() // LINK
	name, _, err := p.expectIdent("link name")
	if err != nil {
		return nil, err
	}
	if err := p.expectKW("TO"); err != nil {
		return nil, err
	}
	targetTree, _, err := p.expectIdent("target tree name")
	if err != nil {
		return nil, err
	}
	if _, err := p.expect(tokDot, "'.'"); err != nil {
		return nil, err
	}
	targetSeg, _, err := p.expectIdent("target segment name")
	if err != nil {
		return nil, err
	}
	lnk := &LinkDef{
		Name:          name,
		TargetTree:    targetTree,
		TargetSegment: targetSeg,
		Direction:     LinkUnidirectional,
		OnDelete:      OnDeleteRestrict,
		Position:      kw.pos,
	}

	for p.cur().kind != tokSemi && p.cur().kind != tokRBrace && p.cur().kind != tokEOF {
		switch {
		case p.matchKW("BY"):
			fields, err := p.parseIdentList()
			if err != nil {
				return nil, err
			}
			lnk.ByFields = fields
		case p.matchKW("UNIDIRECTIONAL"):
			lnk.Direction = LinkUnidirectional
		case p.matchKW("BIDIRECTIONAL"):
			lnk.Direction = LinkBidirectional
		case p.matchKW("ON"):
			if err := p.expectKW("DELETE"); err != nil {
				return nil, err
			}
			if p.matchKW("RESTRICT") {
				lnk.OnDelete = OnDeleteRestrict
			} else if p.matchKW("CASCADE") {
				lnk.OnDelete = OnDeleteCascade
			} else {
				t := p.cur()
				return nil, fmt.Errorf("schema: expected RESTRICT or CASCADE after ON DELETE, got %q at %d:%d", t.lit, t.pos.Line, t.pos.Col)
			}
		default:
			t := p.cur()
			return nil, fmt.Errorf("schema: unexpected token %q in LINK %s at %d:%d", t.lit, name, t.pos.Line, t.pos.Col)
		}
	}
	if p.cur().kind == tokSemi {
		p.next()
	}
	if len(lnk.ByFields) == 0 {
		return nil, fmt.Errorf("schema: LINK %s missing required BY(...) clause at %d:%d", name, lnk.Position.Line, lnk.Position.Col)
	}
	return lnk, nil
}

func (p *parser) parseIndex() (*IndexDef, error) {
	unique := p.matchKW("UNIQUE")
	kw := p.next() // INDEX
	name, _, err := p.expectIdent("index name")
	if err != nil {
		return nil, err
	}
	if err := p.expectKW("ON"); err != nil {
		return nil, err
	}
	segName, _, err := p.expectIdent("segment name")
	if err != nil {
		return nil, err
	}
	fields, err := p.parseIdentList()
	if err != nil {
		return nil, err
	}
	if len(fields) == 0 {
		return nil, fmt.Errorf("schema: INDEX %s requires at least one field at %d:%d", name, kw.pos.Line, kw.pos.Col)
	}
	idx := &IndexDef{
		Name:          name,
		Segment:       segName,
		Fields:        fields,
		TargetSegment: segName,
		Unique:        unique,
		Position:      kw.pos,
	}

	for p.cur().kind != tokSemi && p.cur().kind != tokRBrace && p.cur().kind != tokEOF {
		switch {
		case p.matchKW("TARGET"):
			tgt, _, err := p.expectIdent("target segment name")
			if err != nil {
				return nil, err
			}
			idx.TargetSegment = tgt
		case p.matchKW("USING"):
			methodRaw, mpos, err := p.expectIdent("index method")
			if err != nil {
				return nil, err
			}
			switch strings.ToLower(methodRaw) {
			case "btree":
				idx.Method = IndexBTree
			case "hash":
				idx.Method = IndexHash
			case "blade":
				idx.Method = IndexBlade
				if _, err := p.expect(tokLParen, "'('"); err != nil {
					return nil, err
				}
				bTok, err := p.expect(tokString, "blade name string")
				if err != nil {
					return nil, err
				}
				idx.BladeName = bTok.lit
				if _, err := p.expect(tokRParen, "')'"); err != nil {
					return nil, err
				}
			default:
				return nil, fmt.Errorf("schema: unknown index method %q at %d:%d", methodRaw, mpos.Line, mpos.Col)
			}
		default:
			t := p.cur()
			return nil, fmt.Errorf("schema: unexpected token %q in INDEX %s at %d:%d", t.lit, name, t.pos.Line, t.pos.Col)
		}
	}
	if p.cur().kind == tokSemi {
		p.next()
	}
	if idx.Method == "" {
		return nil, fmt.Errorf("schema: INDEX %s missing required USING clause at %d:%d", name, idx.Position.Line, idx.Position.Col)
	}
	return idx, nil
}

func (p *parser) parseView() (*ViewDef, error) {
	kw := p.next() // VIEW
	name, _, err := p.expectIdent("view name")
	if err != nil {
		return nil, err
	}
	if err := p.expectKW("ON"); err != nil {
		return nil, err
	}
	treeName, _, err := p.expectIdent("tree name")
	if err != nil {
		return nil, err
	}
	v := &ViewDef{
		Name:      name,
		Tree:      treeName,
		Isolation: IsoCommittedRead,
		Position:  kw.pos,
	}

	for p.cur().kind != tokLBrace && p.cur().kind != tokEOF {
		switch {
		case p.matchKW("ISOLATION"):
			raw, pos, err := p.expectIdent("isolation level")
			if err != nil {
				return nil, err
			}
			iso := IsolationLevel(strings.ToLower(raw))
			switch iso {
			case IsoCommittedRead, IsoSnapshot, IsoRepeatableRead:
				v.Isolation = iso
			default:
				return nil, fmt.Errorf("schema: invalid ISOLATION level %q at %d:%d", raw, pos.Line, pos.Col)
			}
		case p.matchKW("HOLD_TTL"):
			d, err := p.parseDurationToken()
			if err != nil {
				return nil, err
			}
			v.HoldTTL = d
		default:
			t := p.cur()
			return nil, fmt.Errorf("schema: unexpected token %q in VIEW %s header at %d:%d", t.lit, name, t.pos.Line, t.pos.Col)
		}
	}

	if _, err := p.expect(tokLBrace, "'{'"); err != nil {
		return nil, err
	}

	for p.cur().kind != tokRBrace && p.cur().kind != tokEOF {
		if p.cur().kind == tokSemi {
			p.next()
			continue
		}
		if err := p.expectKW("SENSEG"); err != nil {
			return nil, err
		}
		ss, err := p.parseSenSeg()
		if err != nil {
			return nil, err
		}
		v.SenSegs = append(v.SenSegs, ss)
	}

	if _, err := p.expect(tokRBrace, "'}'"); err != nil {
		return nil, err
	}
	if p.cur().kind == tokSemi {
		p.next()
	}
	return v, nil
}

func (p *parser) parseSenSeg() (*SenSegDef, error) {
	first, pos, err := p.expectIdent("segment name")
	if err != nil {
		return nil, err
	}
	ss := &SenSegDef{
		Segment:  first,
		Position: pos,
	}
	if p.cur().kind == tokDot {
		p.next()
		seg, _, err := p.expectIdent("segment name")
		if err != nil {
			return nil, err
		}
		ss.Tree = first
		ss.Segment = seg
	}

	for p.cur().kind != tokSemi && p.cur().kind != tokRBrace && p.cur().kind != tokEOF {
		switch {
		case p.matchKW("PARENT"):
			parent, _, err := p.expectIdent("parent segment name")
			if err != nil {
				return nil, err
			}
			ss.Parent = parent
		case p.matchKW("PROCOPT"):
			po, err := p.parseProcOptList()
			if err != nil {
				return nil, err
			}
			ss.ProcOpt = po
		case p.matchKW("FIELDS"):
			fields, err := p.parseIdentList()
			if err != nil {
				return nil, err
			}
			ss.Fields = fields
		case p.matchKW("FOLLOW"):
			if err := p.expectKW("LINK"); err != nil {
				return nil, err
			}
			lnk, _, err := p.expectIdent("link name")
			if err != nil {
				return nil, err
			}
			ss.FollowLinks = append(ss.FollowLinks, lnk)
			for p.cur().kind == tokComma {
				p.next()
				lnk2, _, err := p.expectIdent("link name")
				if err != nil {
					return nil, err
				}
				ss.FollowLinks = append(ss.FollowLinks, lnk2)
			}
		default:
			t := p.cur()
			return nil, fmt.Errorf("schema: unexpected token %q in SENSEG %s at %d:%d", t.lit, ss.Segment, t.pos.Line, t.pos.Col)
		}
	}
	if p.cur().kind == tokSemi {
		p.next()
	}
	if ss.ProcOpt == ProcNone {
		return nil, fmt.Errorf("schema: SENSEG %s missing required PROCOPT(...) at %d:%d", ss.Segment, ss.Position.Line, ss.Position.Col)
	}
	return ss, nil
}

func (p *parser) parseProcOptList() (ProcOpt, error) {
	if _, err := p.expect(tokLParen, "'('"); err != nil {
		return ProcNone, err
	}
	var po ProcOpt
	count := 0
	for p.cur().kind != tokRParen && p.cur().kind != tokEOF {
		raw, pos, err := p.expectIdent("procopt letter")
		if err != nil {
			return ProcNone, err
		}
		for i := 0; i < len(raw); i++ {
			switch raw[i] {
			case 'G', 'g':
				po |= ProcGet
			case 'I', 'i':
				po |= ProcInsert
			case 'R', 'r':
				po |= ProcReplace
			case 'D', 'd':
				po |= ProcDelete
			case 'A', 'a':
				po |= ProcAll
			default:
				return ProcNone, fmt.Errorf("schema: invalid PROCOPT %q at %d:%d", raw[i], pos.Line, pos.Col)
			}
			count++
		}
		if p.cur().kind == tokComma {
			p.next()
		}
	}
	if _, err := p.expect(tokRParen, "')'"); err != nil {
		return ProcNone, err
	}
	if count == 0 {
		return ProcNone, fmt.Errorf("schema: empty PROCOPT()")
	}
	return po, nil
}

func (p *parser) parseBlade() (*BladeDef, error) {
	kw := p.next() // BLADE
	name, _, err := p.expectIdent("blade name")
	if err != nil {
		return nil, err
	}
	b := &BladeDef{
		Name:     name,
		Mode:     BladeModeProcess,
		Position: kw.pos,
	}

	for p.cur().kind != tokSemi && p.cur().kind != tokEOF {
		switch {
		case p.matchKW("PATH"):
			pathTok, err := p.expect(tokString, "blade path string")
			if err != nil {
				return nil, err
			}
			b.Path = pathTok.lit
		case p.matchKW("MODE"):
			raw, pos, err := p.expectIdent("blade mode")
			if err != nil {
				return nil, err
			}
			m := BladeMode(strings.ToLower(raw))
			switch m {
			case BladeModeNative, BladeModeProcess:
				b.Mode = m
			default:
				return nil, fmt.Errorf("schema: invalid BLADE MODE %q at %d:%d", raw, pos.Line, pos.Col)
			}
		case p.matchKW("KIND"):
			raw, pos, err := p.expectIdent("blade kind")
			if err != nil {
				return nil, err
			}
			k := BladeKind(strings.ToLower(raw))
			switch k {
			case BladeKindIndex, BladeKindRandomizer, BladeKindCodec, BladeKindProc:
				b.Kind = k
			default:
				return nil, fmt.Errorf("schema: invalid BLADE KIND %q at %d:%d", raw, pos.Line, pos.Col)
			}
		default:
			t := p.cur()
			return nil, fmt.Errorf("schema: unexpected token %q in BLADE %s at %d:%d", t.lit, name, t.pos.Line, t.pos.Col)
		}
	}
	if _, err := p.expect(tokSemi, "';'"); err != nil {
		return nil, err
	}
	if b.Path == "" {
		return nil, fmt.Errorf("schema: BLADE %s missing required PATH clause at %d:%d", name, b.Position.Line, b.Position.Col)
	}
	return b, nil
}

func (p *parser) parseAlter() (*AlterTreeDef, error) {
	kw := p.next() // ALTER
	if err := p.expectKW("TREE"); err != nil {
		return nil, err
	}
	treeName, _, err := p.expectIdent("tree name")
	if err != nil {
		return nil, err
	}
	if err := p.expectKW("ADD"); err != nil {
		return nil, err
	}

	alt := &AlterTreeDef{
		TreeName: treeName,
		Position: kw.pos,
	}

	switch {
	case p.matchKW("FIELD"):
		alt.Kind = AlterAddField
		// Support all three intuitive forms:
		//   1. ADD FIELD <Seg>.<Field> <Type> [mods]
		//   2. ADD FIELD <Seg> <Field> <Type> [mods]
		//   3. ADD FIELD <Field> <Type> [mods] TO <Seg>
		//   4. ADD FIELD TO <Seg> <Field> <Type> [mods]
		if p.matchKW("TO") {
			segName, _, err := p.expectIdent("segment name")
			if err != nil {
				return nil, err
			}
			f, err := p.parseField(false)
			if err != nil {
				return nil, err
			}
			alt.SegmentName = segName
			alt.Field = f
		} else {
			first, firstPos, err := p.expectIdent("segment or field name")
			if err != nil {
				return nil, err
			}
			if p.cur().kind == tokDot {
				p.next()
				f, err := p.parseField(false)
				if err != nil {
					return nil, err
				}
				alt.SegmentName = first
				alt.Field = f
			} else if p.cur().kind == tokIdent && isFieldTypeKeyword(p.cur().lit) {
				f, err := p.parseFieldAfterName(first, firstPos, true)
				if err != nil {
					return nil, err
				}
				if err := p.expectKW("TO"); err != nil {
					return nil, err
				}
				segName, _, err := p.expectIdent("segment name")
				if err != nil {
					return nil, err
				}
				alt.SegmentName = segName
				alt.Field = f
			} else {
				f, err := p.parseField(false)
				if err != nil {
					return nil, err
				}
				alt.SegmentName = first
				alt.Field = f
			}
		}
		if _, err := p.expect(tokSemi, "';'"); err != nil {
			return nil, err
		}

	case p.isKW("SEGMENT"):
		alt.Kind = AlterAddSegment
		seg, err := p.parseSegment()
		if err != nil {
			return nil, err
		}
		alt.Segment = seg

	case p.isKW("INDEX") || (p.isKW("UNIQUE") && p.peek(1).kind == tokIdent && strings.EqualFold(p.peek(1).lit, "INDEX")):
		alt.Kind = AlterAddIndex
		idx, err := p.parseIndex()
		if err != nil {
			return nil, err
		}
		alt.Index = idx

	default:
		t := p.cur()
		return nil, fmt.Errorf("schema: expected FIELD, SEGMENT, or INDEX after ALTER TREE %s ADD, got %q at %d:%d", treeName, t.lit, t.pos.Line, t.pos.Col)
	}

	return alt, nil
}

func (p *parser) parseIdentList() ([]string, error) {
	if _, err := p.expect(tokLParen, "'('"); err != nil {
		return nil, err
	}
	var out []string
	if p.cur().kind == tokRParen {
		p.next()
		return out, nil
	}
	for {
		id, _, err := p.expectIdent("identifier")
		if err != nil {
			return nil, err
		}
		out = append(out, id)
		if p.cur().kind == tokComma {
			p.next()
			continue
		}
		break
	}
	if _, err := p.expect(tokRParen, "')'"); err != nil {
		return nil, err
	}
	return out, nil
}

func (p *parser) parseLiteral() (*Literal, error) {
	t := p.cur()
	switch t.kind {
	case tokString:
		p.next()
		return &Literal{Kind: LitString, Raw: t.lit, StrVal: t.lit}, nil
	case tokNumber:
		p.next()
		if !strings.ContainsAny(t.lit, ".eE") {
			if iv, err := strconv.ParseInt(t.lit, 10, 64); err == nil {
				return &Literal{Kind: LitInt, Raw: t.lit, IntVal: iv}, nil
			}
		}
		return &Literal{Kind: LitDecimal, Raw: t.lit}, nil
	case tokIdent:
		switch strings.ToUpper(t.lit) {
		case "TRUE":
			p.next()
			return &Literal{Kind: LitBool, Raw: "TRUE", BoolVal: true}, nil
		case "FALSE":
			p.next()
			return &Literal{Kind: LitBool, Raw: "FALSE", BoolVal: false}, nil
		case "NULL":
			p.next()
			return &Literal{Kind: LitNull, Raw: "NULL"}, nil
		}
	}
	return nil, fmt.Errorf("schema: expected literal value, got %q at %d:%d", t.lit, t.pos.Line, t.pos.Col)
}

func (p *parser) parseSizeToken(desc string) (uint64, error) {
	t := p.cur()
	if t.kind != tokNumber && t.kind != tokQuant {
		return 0, fmt.Errorf("schema: expected %s, got %q at %d:%d", desc, t.lit, t.pos.Line, t.pos.Col)
	}
	p.next()
	return parseByteSize(t.lit, t.pos)
}

func parseByteSize(raw string, pos Pos) (uint64, error) {
	i := 0
	for i < len(raw) && raw[i] >= '0' && raw[i] <= '9' {
		i++
	}
	if i == 0 {
		return 0, fmt.Errorf("schema: invalid size %q at %d:%d", raw, pos.Line, pos.Col)
	}
	num, err := strconv.ParseUint(raw[:i], 10, 64)
	if err != nil {
		return 0, fmt.Errorf("schema: invalid size %q at %d:%d: %w", raw, pos.Line, pos.Col, err)
	}
	unit := strings.ToUpper(raw[i:])
	var mult uint64
	switch unit {
	case "", "B":
		mult = 1
	case "K", "KB":
		mult = 1024
	case "M", "MB":
		mult = 1024 * 1024
	case "G", "GB":
		mult = 1024 * 1024 * 1024
	case "T", "TB":
		mult = 1024 * 1024 * 1024 * 1024
	default:
		return 0, fmt.Errorf("schema: unknown size unit %q in %q at %d:%d", unit, raw, pos.Line, pos.Col)
	}
	if num > 0 && mult > (^uint64(0))/num {
		return 0, fmt.Errorf("schema: size %q overflows uint64 at %d:%d", raw, pos.Line, pos.Col)
	}
	return num * mult, nil
}

func (p *parser) parseDurationToken() (time.Duration, error) {
	t := p.cur()
	if t.kind != tokQuant && t.kind != tokString && t.kind != tokNumber {
		return 0, fmt.Errorf("schema: expected duration, got %q at %d:%d", t.lit, t.pos.Line, t.pos.Col)
	}
	p.next()
	if t.kind == tokNumber {
		// Plain integer treated as seconds.
		secs, err := strconv.ParseInt(t.lit, 10, 64)
		if err != nil || secs < 0 {
			return 0, fmt.Errorf("schema: invalid duration %q at %d:%d", t.lit, t.pos.Line, t.pos.Col)
		}
		return time.Duration(secs) * time.Second, nil
	}
	d, err := time.ParseDuration(t.lit)
	if err != nil || d < 0 {
		return 0, fmt.Errorf("schema: invalid duration %q at %d:%d", t.lit, t.pos.Line, t.pos.Col)
	}
	return d, nil
}
