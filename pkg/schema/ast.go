// Copyright 2026 The CladeDB Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package schema

import (
	"strings"
	"time"
)

// Pos identifies a 1-based line and column in DDL source text.
type Pos struct {
	Line int
	Col  int
}

// Script is a parsed sequence of top-level CladeDB DDL statements.
type Script struct {
	Stmts []Stmt
}

// Stmt is implemented by every top-level DDL statement AST node.
type Stmt interface {
	stmtNode()
	Pos() Pos
}

// SpaceType identifies the storage role of a SPACE.
type SpaceType string

const (
	SpaceDB   SpaceType = "dbspace"
	SpaceSB   SpaceType = "sbspace"
	SpacePLog SpaceType = "plog"
	SpaceLLog SpaceType = "llog"
	SpaceTemp SpaceType = "temp"
	SpaceMem  SpaceType = "memspace"
)

// SpaceDef represents a SPACE declaration.
type SpaceDef struct {
	Name         string
	Type         SpaceType
	PageSize     uint32
	Logged       bool
	LoggedSet    bool
	Dedup        bool
	DedupSet     bool
	SizeBytes    uint64
	Profile      string // Optional storage media profile (nvme, nvmeof, fc_san, ficon, iscsi, sas_hdd, sata_hdd, dm_smr, hm_smr, zns, cloud_block, raw_block)
	Compress     string // Optional Inflate-on-Touch codec (none, deflate_hw, lz4)
	L2CacheBytes uint64 // Optional L2 NVMe/SSD exclusive ring cache ceiling
	Position     Pos
}

func (*SpaceDef) stmtNode()  {}
func (s *SpaceDef) Pos() Pos { return s.Position }

// Clone returns a deep copy of SpaceDef.
func (s *SpaceDef) Clone() *SpaceDef {
	if s == nil {
		return nil
	}
	cp := *s
	return &cp
}

// TreeOrg identifies the physical storage organization of a TREE.
type TreeOrg string

const (
	OrgHDAM  TreeOrg = "hdam"
	OrgHIDAM TreeOrg = "hidam"
	OrgDEDB  TreeOrg = "dedb"
)

// TreeDef represents a TREE declaration containing segments and secondary indexes.
type TreeDef struct {
	Name       string
	Org        TreeOrg
	Space      string
	Areas      uint16
	Randomizer string
	Segments   []*SegmentDef
	Indexes    []*IndexDef
	Position   Pos
}

func (*TreeDef) stmtNode()  {}
func (t *TreeDef) Pos() Pos { return t.Position }

// SegmentByName returns the named segment in t, or nil if absent.
func (t *TreeDef) SegmentByName(name string) *SegmentDef {
	for _, s := range t.Segments {
		if s.Name == name {
			return s
		}
	}
	return nil
}

// RootSegment returns the unique root segment (Parent == "") of t, or nil.
func (t *TreeDef) RootSegment() *SegmentDef {
	for _, s := range t.Segments {
		if s.Parent == "" {
			return s
		}
	}
	return nil
}

// IndexByName returns the named secondary index in t, or nil if absent.
func (t *TreeDef) IndexByName(name string) *IndexDef {
	for _, idx := range t.Indexes {
		if idx.Name == name {
			return idx
		}
	}
	return nil
}

// Clone returns a deep copy of TreeDef.
func (t *TreeDef) Clone() *TreeDef {
	if t == nil {
		return nil
	}
	cp := *t
	cp.Segments = make([]*SegmentDef, len(t.Segments))
	for i, s := range t.Segments {
		cp.Segments[i] = s.Clone()
	}
	cp.Indexes = make([]*IndexDef, len(t.Indexes))
	for i, idx := range t.Indexes {
		cp.Indexes[i] = idx.Clone()
	}
	return &cp
}

// StorageKind specifies DEDB dependent storage mode.
type StorageKind string

const (
	StorageDefault StorageKind = ""
	StorageDDEP    StorageKind = "ddep"
	StorageSDEP    StorageKind = "sdep"
)

// SegmentDef represents a SEGMENT declaration within a TREE.
type SegmentDef struct {
	Name         string
	Parent       string
	KeyFields    []string
	KeyUnique    bool
	KeyUniqueSet bool
	Storage      StorageKind
	Fields       []*FieldDef
	Links        []*LinkDef
	Position     Pos
}

// IsRoot reports whether s is a root segment.
func (s *SegmentDef) IsRoot() bool {
	return s.Parent == ""
}

// IsSDEP reports whether s uses sequential dependent (SDEP) storage.
func (s *SegmentDef) IsSDEP() bool {
	return s.Storage == StorageSDEP
}

// FieldByName returns the named field in s, or nil if absent.
func (s *SegmentDef) FieldByName(name string) *FieldDef {
	for _, f := range s.Fields {
		if f.Name == name {
			return f
		}
	}
	return nil
}

// LinkByName returns the named inline LINK in s, or nil if absent.
func (s *SegmentDef) LinkByName(name string) *LinkDef {
	for _, l := range s.Links {
		if l.Name == name {
			return l
		}
	}
	return nil
}

// Clone returns a deep copy of SegmentDef.
func (s *SegmentDef) Clone() *SegmentDef {
	if s == nil {
		return nil
	}
	cp := *s
	if len(s.KeyFields) > 0 {
		cp.KeyFields = append([]string(nil), s.KeyFields...)
	}
	cp.Fields = make([]*FieldDef, len(s.Fields))
	for i, f := range s.Fields {
		cp.Fields[i] = f.Clone()
	}
	cp.Links = make([]*LinkDef, len(s.Links))
	for i, l := range s.Links {
		cp.Links[i] = l.Clone()
	}
	return &cp
}

// FieldType identifies a column data type inside a SEGMENT.
type FieldType string

const (
	TypeInt64     FieldType = "INT64"
	TypeUint64    FieldType = "UINT64"
	TypeFloat64   FieldType = "FLOAT64"
	TypeBool      FieldType = "BOOL"
	TypeDec128    FieldType = "DEC128"
	TypeFixed     FieldType = "FIXED"
	TypeVarchar   FieldType = "VARCHAR"
	TypeVarbytes  FieldType = "VARBYTES"
	TypeBitfield  FieldType = "BITFIELD"
	TypePic       FieldType = "PIC"
	TypeTimestamp FieldType = "TIMESTAMP"
	TypeUUID      FieldType = "UUID"
	TypeSBlob     FieldType = "SBLOB"
)

// LiteralKind classifies a DEFAULT literal value.
type LiteralKind uint8

const (
	LitNull LiteralKind = iota
	LitString
	LitInt
	LitDecimal
	LitBool
)

// Literal holds a parsed DEFAULT expression literal.
type Literal struct {
	Kind    LiteralKind
	Raw     string
	StrVal  string
	IntVal  int64
	BoolVal bool
}

// Clone returns a copy of Literal.
func (l *Literal) Clone() *Literal {
	if l == nil {
		return nil
	}
	cp := *l
	return &cp
}

// FieldDef represents one field inside a SEGMENT.
type FieldDef struct {
	Name     string
	Type     FieldType
	Length   int
	Pattern  string
	Space    string
	NotNull  bool
	Default  *Literal
	Position Pos
}

// Clone returns a deep copy of FieldDef.
func (f *FieldDef) Clone() *FieldDef {
	if f == nil {
		return nil
	}
	cp := *f
	cp.Default = f.Default.Clone()
	return &cp
}

// LinkDirection specifies whether a logical cross-tree LINK is one-way or two-way.
type LinkDirection string

const (
	LinkUnidirectional LinkDirection = "unidirectional"
	LinkBidirectional  LinkDirection = "bidirectional"
)

// OnDeleteAction specifies referential integrity behavior on target deletion.
type OnDeleteAction string

const (
	OnDeleteRestrict OnDeleteAction = "restrict"
	OnDeleteCascade  OnDeleteAction = "cascade"
)

// LinkDef represents an inline cross-tree logical LINK declaration inside a SEGMENT.
type LinkDef struct {
	Name          string
	TargetTree    string
	TargetSegment string
	ByFields      []string
	Direction     LinkDirection
	OnDelete      OnDeleteAction
	Position      Pos
}

// Clone returns a deep copy of LinkDef.
func (l *LinkDef) Clone() *LinkDef {
	if l == nil {
		return nil
	}
	cp := *l
	if len(l.ByFields) > 0 {
		cp.ByFields = append([]string(nil), l.ByFields...)
	}
	return &cp
}

// IndexMethod identifies a secondary index implementation.
type IndexMethod string

const (
	IndexBTree IndexMethod = "btree"
	IndexHash  IndexMethod = "hash"
	IndexBlade IndexMethod = "blade"
)

// IndexDef represents a secondary INDEX declaration inside a TREE.
type IndexDef struct {
	Name          string
	Segment       string
	Fields        []string
	TargetSegment string
	Method        IndexMethod
	BladeName     string
	Unique        bool
	Position      Pos
}

// Clone returns a deep copy of IndexDef.
func (idx *IndexDef) Clone() *IndexDef {
	if idx == nil {
		return nil
	}
	cp := *idx
	if len(idx.Fields) > 0 {
		cp.Fields = append([]string(nil), idx.Fields...)
	}
	return &cp
}

// IsolationLevel identifies the transactional isolation semantics of a VIEW.
type IsolationLevel string

const (
	IsoCommittedRead  IsolationLevel = "committed_read"
	IsoSnapshot       IsolationLevel = "snapshot"
	IsoRepeatableRead IsolationLevel = "repeatable_read"
)

// ProcOpt is a bitmask of DL/I processing options (G, I, R, D).
type ProcOpt uint8

const (
	ProcNone    ProcOpt = 0
	ProcGet     ProcOpt = 1 << iota // G: Get / read
	ProcInsert                      // I: Insert
	ProcReplace                     // R: Replace
	ProcDelete                      // D: Delete
	ProcAll     = ProcGet | ProcInsert | ProcReplace | ProcDelete
)

// Has reports whether all bits in flag are set in p.
func (p ProcOpt) Has(flag ProcOpt) bool {
	return p&flag == flag
}

// Allows reports whether p permits the single-letter PROCOPT ('G', 'I', 'R', 'D').
func (p ProcOpt) Allows(op byte) bool {
	switch op {
	case 'G', 'g':
		return p.Has(ProcGet)
	case 'I', 'i':
		return p.Has(ProcInsert)
	case 'R', 'r':
		return p.Has(ProcReplace)
	case 'D', 'd':
		return p.Has(ProcDelete)
	case 0:
		return true
	default:
		return false
	}
}

// String formats p as comma-separated canonical letters (e.g. "G,I,R,D").
func (p ProcOpt) String() string {
	var parts []string
	if p.Has(ProcGet) {
		parts = append(parts, "G")
	}
	if p.Has(ProcInsert) {
		parts = append(parts, "I")
	}
	if p.Has(ProcReplace) {
		parts = append(parts, "R")
	}
	if p.Has(ProcDelete) {
		parts = append(parts, "D")
	}
	return strings.Join(parts, ",")
}

// SenSegDef represents a SENSEG entry inside a VIEW.
type SenSegDef struct {
	Segment     string
	Tree        string // Optional target tree for cross-tree linked SENSEGs
	Parent      string
	ProcOpt     ProcOpt
	Fields      []string
	FollowLinks []string
	Position    Pos
}

// Clone returns a deep copy of SenSegDef.
func (s *SenSegDef) Clone() *SenSegDef {
	if s == nil {
		return nil
	}
	cp := *s
	if len(s.Fields) > 0 {
		cp.Fields = append([]string(nil), s.Fields...)
	}
	if len(s.FollowLinks) > 0 {
		cp.FollowLinks = append([]string(nil), s.FollowLinks...)
	}
	return &cp
}

// ViewDef represents a VIEW (Program Specification / PCB view) over a TREE.
type ViewDef struct {
	Name      string
	Tree      string
	Isolation IsolationLevel
	HoldTTL   time.Duration
	SenSegs   []*SenSegDef
	Position  Pos
}

func (*ViewDef) stmtNode()  {}
func (v *ViewDef) Pos() Pos { return v.Position }

// SenSegByName returns the named SENSEG in v, or nil if absent.
func (v *ViewDef) SenSegByName(name string) *SenSegDef {
	for _, s := range v.SenSegs {
		if s.Segment == name {
			return s
		}
	}
	return nil
}

// Clone returns a deep copy of ViewDef.
func (v *ViewDef) Clone() *ViewDef {
	if v == nil {
		return nil
	}
	cp := *v
	cp.SenSegs = make([]*SenSegDef, len(v.SenSegs))
	for i, s := range v.SenSegs {
		cp.SenSegs[i] = s.Clone()
	}
	return &cp
}

// BladeMode specifies how a Extension executes.
type BladeMode string

const (
	BladeModeNative  BladeMode = "native"
	BladeModeProcess BladeMode = "process"
)

// BladeKind specifies the extension point a Extension implements.
type BladeKind string

const (
	BladeKindIndex      BladeKind = "index"
	BladeKindRandomizer BladeKind = "randomizer"
	BladeKindCodec      BladeKind = "codec"
	BladeKindProc       BladeKind = "proc"
)

// BladeDef represents a BLADE extension registration.
type BladeDef struct {
	Name     string
	Path     string
	Mode     BladeMode
	Kind     BladeKind
	Position Pos
}

func (*BladeDef) stmtNode()  {}
func (b *BladeDef) Pos() Pos { return b.Position }

// Clone returns a deep copy of BladeDef.
func (b *BladeDef) Clone() *BladeDef {
	if b == nil {
		return nil
	}
	cp := *b
	return &cp
}

// AlterKind identifies the mutation performed by an ALTER TREE statement.
type AlterKind string

const (
	AlterAddField   AlterKind = "ADD_FIELD"
	AlterAddSegment AlterKind = "ADD_SEGMENT"
	AlterAddIndex   AlterKind = "ADD_INDEX"
)

// AlterTreeDef represents an online non-breaking ALTER TREE statement.
type AlterTreeDef struct {
	TreeName    string
	Kind        AlterKind
	SegmentName string // populated for AlterAddField
	Field       *FieldDef
	Segment     *SegmentDef
	Index       *IndexDef
	Position    Pos
}

func (*AlterTreeDef) stmtNode()  {}
func (a *AlterTreeDef) Pos() Pos { return a.Position }

// SchemaState holds a complete snapshot of schema objects for standalone or
// incremental validation.
type SchemaState struct {
	Spaces map[string]*SpaceDef
	Trees  map[string]*TreeDef
	Views  map[string]*ViewDef
	Blades map[string]*BladeDef
}

// NewSchemaState constructs an empty SchemaState.
func NewSchemaState() *SchemaState {
	return &SchemaState{
		Spaces: make(map[string]*SpaceDef),
		Trees:  make(map[string]*TreeDef),
		Views:  make(map[string]*ViewDef),
		Blades: make(map[string]*BladeDef),
	}
}

// Clone returns a deep copy of SchemaState suitable for transactional dry-run validation.
func (st *SchemaState) Clone() *SchemaState {
	cp := NewSchemaState()
	if st == nil {
		return cp
	}
	for k, v := range st.Spaces {
		cp.Spaces[k] = v.Clone()
	}
	for k, v := range st.Trees {
		cp.Trees[k] = v.Clone()
	}
	for k, v := range st.Views {
		cp.Views[k] = v.Clone()
	}
	for k, v := range st.Blades {
		cp.Blades[k] = v.Clone()
	}
	return cp
}
