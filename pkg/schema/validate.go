// Copyright 2026 The CladeDB Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package schema

import (
	"fmt"
	"strconv"
	"strings"
)

// ValidateScript semantically validates a standalone DDL script.
func ValidateScript(script *Script) error {
	_, err := ValidateAgainst(script, nil)
	return err
}

// ValidateAgainst semantically validates script on top of an optional existing
// SchemaState without mutating existing. It returns the resulting validated
// SchemaState if all statements succeed.
func ValidateAgainst(script *Script, existing *SchemaState) (*SchemaState, error) {
	if script == nil {
		return nil, fmt.Errorf("schema: nil script")
	}
	st := existing.Clone()

	// Pass 1: register spaces, blades, trees, views, and apply ALTER statements
	// in statement order while checking name uniqueness and local definitions.
	var newTrees []*TreeDef
	var newViews []*ViewDef

	for _, stmt := range script.Stmts {
		switch s := stmt.(type) {
		case *SpaceDef:
			if err := validateSpace(s, st); err != nil {
				return nil, err
			}
			st.Spaces[s.Name] = s.Clone()

		case *BladeDef:
			if err := validateBlade(s, st); err != nil {
				return nil, err
			}
			st.Blades[s.Name] = s.Clone()

		case *TreeDef:
			if _, dup := st.Trees[s.Name]; dup {
				return nil, fmt.Errorf("schema: duplicate TREE %q at %d:%d", s.Name, s.Position.Line, s.Position.Col)
			}
			cp := s.Clone()
			if err := validateTreeLocal(cp, st); err != nil {
				return nil, err
			}
			st.Trees[cp.Name] = cp
			newTrees = append(newTrees, cp)

		case *ViewDef:
			if _, dup := st.Views[s.Name]; dup {
				return nil, fmt.Errorf("schema: duplicate VIEW %q at %d:%d", s.Name, s.Position.Line, s.Position.Col)
			}
			cp := s.Clone()
			st.Views[cp.Name] = cp
			newViews = append(newViews, cp)

		case *AlterTreeDef:
			if err := validateAndApplyAlter(s, st); err != nil {
				return nil, err
			}
		}
	}

	// Pass 2: cross-tree LINK target validation (allows mutually linked trees in the same script)
	// plus RANDOMIZER / INDEX blade checks.
	for _, tr := range newTrees {
		if err := validateTreeCrossRefs(tr, st); err != nil {
			return nil, err
		}
	}
	// Also verify any altered existing trees retain valid cross-refs.
	for _, stmt := range script.Stmts {
		if alt, ok := stmt.(*AlterTreeDef); ok {
			if tr, exists := st.Trees[alt.TreeName]; exists {
				if err := validateTreeCrossRefs(tr, st); err != nil {
					return nil, err
				}
			}
		}
	}

	// Pass 3: VIEW validation (requires all trees and links to be resolved).
	for _, v := range newViews {
		if err := validateView(v, st); err != nil {
			return nil, err
		}
	}

	return st, nil
}

func validateSpace(s *SpaceDef, st *SchemaState) error {
	if s.Name == "" {
		return fmt.Errorf("schema: empty SPACE name")
	}
	if _, dup := st.Spaces[s.Name]; dup {
		return fmt.Errorf("schema: duplicate SPACE %q at %d:%d", s.Name, s.Position.Line, s.Position.Col)
	}
	switch s.Type {
	case SpaceDB, SpaceSB, SpacePLog, SpaceLLog, SpaceTemp, SpaceMem:
	default:
		return fmt.Errorf("schema: SPACE %s has invalid type %q", s.Name, s.Type)
	}
	if s.Profile != "" {
		switch s.Profile {
		case "auto", "nvme", "nvmeof", "fc_san", "iscsi", "ficon", "sas_hdd", "sata_hdd", "dm_smr", "hm_smr", "zns", "cloud_block", "raw_block":
		default:
			return fmt.Errorf("schema: SPACE %s has invalid PROFILE %q", s.Name, s.Profile)
		}
	}
	if s.Compress != "" {
		switch s.Compress {
		case "none", "deflate_hw", "lz4":
		default:
			return fmt.Errorf("schema: SPACE %s has invalid COMPRESS %q (expected none, deflate_hw, or lz4)", s.Name, s.Compress)
		}
	}
	if s.PageSize == 0 {
		s.PageSize = 8192
	}
	if s.PageSize != 8192 && s.PageSize != 16384 && s.PageSize != 65536 {
		return fmt.Errorf("schema: SPACE %s invalid page size %d (must be 8K, 16K, or 64K)", s.Name, s.PageSize)
	}
	if s.Dedup && s.Type != SpaceSB {
		return fmt.Errorf("schema: SPACE %s DEDUP ON is only supported for sbspace (got %s)", s.Name, s.Type)
	}
	return nil
}

func validateBlade(b *BladeDef, st *SchemaState) error {
	if b.Name == "" {
		return fmt.Errorf("schema: empty BLADE name")
	}
	if _, dup := st.Blades[b.Name]; dup {
		return fmt.Errorf("schema: duplicate BLADE %q at %d:%d", b.Name, b.Position.Line, b.Position.Col)
	}
	if strings.TrimSpace(b.Path) == "" {
		return fmt.Errorf("schema: BLADE %s requires a non-empty PATH", b.Name)
	}
	if b.Mode == "" {
		b.Mode = BladeModeProcess
	}
	switch b.Mode {
	case BladeModeNative, BladeModeProcess:
	default:
		return fmt.Errorf("schema: BLADE %s invalid mode %q", b.Name, b.Mode)
	}
	if b.Kind != "" {
		switch b.Kind {
		case BladeKindIndex, BladeKindRandomizer, BladeKindCodec, BladeKindProc:
		default:
			return fmt.Errorf("schema: BLADE %s invalid kind %q", b.Name, b.Kind)
		}
	}
	return nil
}

func validateTreeLocal(tr *TreeDef, st *SchemaState) error {
	sp, ok := st.Spaces[tr.Space]
	if !ok {
		return fmt.Errorf("schema: TREE %s references unknown SPACE %q", tr.Name, tr.Space)
	}
	if sp.Type != SpaceDB {
		return fmt.Errorf("schema: TREE %s space %q must be type dbspace (got %s)", tr.Name, tr.Space, sp.Type)
	}
	if tr.Areas == 0 {
		tr.Areas = 1
	}
	if tr.Areas > 1 && tr.Org != OrgDEDB {
		return fmt.Errorf("schema: TREE %s AREAS > 1 is only valid for ORG dedb (got %s)", tr.Name, tr.Org)
	}
	if tr.Randomizer != "" && tr.Org == OrgHIDAM {
		return fmt.Errorf("schema: TREE %s ORG hidam cannot specify a RANDOMIZER", tr.Name)
	}
	if len(tr.Segments) == 0 {
		return fmt.Errorf("schema: TREE %s must declare at least one SEGMENT", tr.Name)
	}

	segMap := make(map[string]*SegmentDef, len(tr.Segments))
	var root *SegmentDef
	sdepCount := 0

	for _, seg := range tr.Segments {
		if _, dup := segMap[seg.Name]; dup {
			return fmt.Errorf("schema: TREE %s has duplicate SEGMENT %q", tr.Name, seg.Name)
		}
		segMap[seg.Name] = seg
		if seg.Parent == "" {
			if root != nil {
				return fmt.Errorf("schema: TREE %s has multiple root segments (%q and %q)", tr.Name, root.Name, seg.Name)
			}
			root = seg
		}
		if seg.Storage == StorageSDEP {
			sdepCount++
		}
	}

	if root == nil {
		return fmt.Errorf("schema: TREE %s has no root segment (missing segment without PARENT)", tr.Name)
	}
	if sdepCount > 1 {
		return fmt.Errorf("schema: TREE %s may have at most one SDEP segment (got %d)", tr.Name, sdepCount)
	}

	// Validate parent references and check hierarchy acyclicity.
	childrenOf := make(map[string][]*SegmentDef, len(tr.Segments))
	for _, seg := range tr.Segments {
		if seg.Parent != "" {
			if _, ok := segMap[seg.Parent]; !ok {
				return fmt.Errorf("schema: TREE %s SEGMENT %s references unknown PARENT %q", tr.Name, seg.Name, seg.Parent)
			}
			childrenOf[seg.Parent] = append(childrenOf[seg.Parent], seg)
		}
	}

	// Walk from root to confirm all segments are reachable (no cycles or disconnected components).
	visited := make(map[string]bool, len(tr.Segments))
	var walk func(name string) error
	walk = func(name string) error {
		if visited[name] {
			return fmt.Errorf("schema: TREE %s contains cycle involving SEGMENT %q", tr.Name, name)
		}
		visited[name] = true
		for _, ch := range childrenOf[name] {
			if err := walk(ch.Name); err != nil {
				return err
			}
		}
		return nil
	}
	if err := walk(root.Name); err != nil {
		return err
	}
	if len(visited) != len(tr.Segments) {
		for _, seg := range tr.Segments {
			if !visited[seg.Name] {
				return fmt.Errorf("schema: TREE %s SEGMENT %q is part of a cycle or disconnected from root %q", tr.Name, seg.Name, root.Name)
			}
		}
	}

	// Validate per-segment storage rules, fields, keys, and local link BY fields.
	for _, seg := range tr.Segments {
		if err := validateSegment(tr, seg, root.Name, len(childrenOf[seg.Name]) > 0, st); err != nil {
			return err
		}
	}

	// Validate indexes within tree (blade existence checked in Pass 2).
	idxNames := make(map[string]bool, len(tr.Indexes))
	for _, idx := range tr.Indexes {
		if idxNames[idx.Name] {
			return fmt.Errorf("schema: TREE %s has duplicate INDEX %q", tr.Name, idx.Name)
		}
		idxNames[idx.Name] = true
		if err := validateIndexLocal(tr, idx, segMap); err != nil {
			return err
		}
	}
	return nil
}

func validateSegment(tr *TreeDef, seg *SegmentDef, rootName string, hasChildren bool, st *SchemaState) error {
	if seg.Storage == StorageSDEP {
		if tr.Org != OrgDEDB {
			return fmt.Errorf("schema: SEGMENT %s.%s STORAGE sdep is only allowed in ORG dedb trees", tr.Name, seg.Name)
		}
		if seg.Parent != rootName {
			return fmt.Errorf("schema: SDEP SEGMENT %s.%s must be a direct child of root %q (got parent %q)", tr.Name, seg.Name, rootName, seg.Parent)
		}
		if hasChildren {
			return fmt.Errorf("schema: SDEP SEGMENT %s.%s must be a leaf segment (cannot have children)", tr.Name, seg.Name)
		}
	}
	if seg.Storage == StorageDDEP {
		if tr.Org != OrgDEDB {
			return fmt.Errorf("schema: SEGMENT %s.%s STORAGE ddep is only allowed in ORG dedb trees", tr.Name, seg.Name)
		}
		if seg.IsRoot() {
			return fmt.Errorf("schema: root SEGMENT %s.%s cannot declare STORAGE ddep", tr.Name, seg.Name)
		}
	}

	if len(seg.Fields) == 0 {
		return fmt.Errorf("schema: SEGMENT %s.%s must declare at least one field", tr.Name, seg.Name)
	}

	names := make(map[string]bool, len(seg.Fields)+len(seg.Links))
	fieldMap := make(map[string]*FieldDef, len(seg.Fields))
	for _, f := range seg.Fields {
		if names[f.Name] {
			return fmt.Errorf("schema: duplicate field name %q in SEGMENT %s.%s", f.Name, tr.Name, seg.Name)
		}
		names[f.Name] = true
		if err := validateField(tr.Name, seg.Name, f, st); err != nil {
			return err
		}
		fieldMap[f.Name] = f
	}

	// Validate KEY fields.
	if seg.IsRoot() && len(seg.KeyFields) > 0 && !seg.KeyUnique {
		return fmt.Errorf("schema: root SEGMENT %s.%s KEY must be UNIQUE", tr.Name, seg.Name)
	}
	keySeen := make(map[string]bool, len(seg.KeyFields))
	for _, kf := range seg.KeyFields {
		if keySeen[kf] {
			return fmt.Errorf("schema: duplicate KEY field %q on SEGMENT %s.%s", kf, tr.Name, seg.Name)
		}
		keySeen[kf] = true
		fd, ok := fieldMap[kf]
		if !ok {
			return fmt.Errorf("schema: KEY field %q does not exist on SEGMENT %s.%s", kf, tr.Name, seg.Name)
		}
		if fd.Type == TypeSBlob {
			return fmt.Errorf("schema: SBLOB field %q cannot be part of KEY on SEGMENT %s.%s", kf, tr.Name, seg.Name)
		}
	}

	// Validate inline LINK names and BY fields (cross-tree target checked in Pass 2).
	for _, lnk := range seg.Links {
		if names[lnk.Name] {
			return fmt.Errorf("schema: LINK name %q collides with field or link in SEGMENT %s.%s", lnk.Name, tr.Name, seg.Name)
		}
		names[lnk.Name] = true
		if len(lnk.ByFields) == 0 {
			return fmt.Errorf("schema: LINK %s on %s.%s requires at least one BY field", lnk.Name, tr.Name, seg.Name)
		}
		for _, bf := range lnk.ByFields {
			if _, ok := fieldMap[bf]; !ok {
				return fmt.Errorf("schema: LINK %s on %s.%s references unknown BY field %q", lnk.Name, tr.Name, seg.Name, bf)
			}
		}
	}
	return nil
}

func validateField(treeName, segName string, f *FieldDef, st *SchemaState) error {
	switch f.Type {
	case TypeInt64, TypeUint64, TypeFloat64, TypeBool, TypeDec128, TypeTimestamp, TypeUUID:
		// fixed scalar types
	case TypeFixed, TypeVarchar, TypeVarbytes:
		if f.Length <= 0 || f.Length > 65535 {
			return fmt.Errorf("schema: field %s.%s.%s invalid length %d (must be 1..65535)", treeName, segName, f.Name, f.Length)
		}
	case TypeBitfield:
		if f.Length <= 0 || f.Length > 65536 {
			return fmt.Errorf("schema: field %s.%s.%s invalid BITFIELD width %d (must be 1..65536)", treeName, segName, f.Name, f.Length)
		}
	case TypePic:
		if err := validatePicPattern(f.Pattern); err != nil {
			return fmt.Errorf("schema: field %s.%s.%s invalid PIC(%q): %w", treeName, segName, f.Name, f.Pattern, err)
		}
	case TypeSBlob:
		if f.Space != "" {
			sp, ok := st.Spaces[f.Space]
			if !ok {
				return fmt.Errorf("schema: SBLOB field %s.%s.%s references unknown space %q", treeName, segName, f.Name, f.Space)
			}
			if sp.Type != SpaceSB {
				return fmt.Errorf("schema: SBLOB field %s.%s.%s space %q must be type sbspace (got %s)", treeName, segName, f.Name, f.Space, sp.Type)
			}
		}
	default:
		return fmt.Errorf("schema: field %s.%s.%s has unknown type %q", treeName, segName, f.Name, f.Type)
	}

	if f.Default != nil {
		if err := validateDefaultLiteral(treeName, segName, f); err != nil {
			return err
		}
	}
	return nil
}

func validateDefaultLiteral(treeName, segName string, f *FieldDef) error {
	lit := f.Default
	if lit.Kind == LitNull {
		if f.NotNull {
			return fmt.Errorf("schema: field %s.%s.%s is NOT NULL and cannot have DEFAULT NULL", treeName, segName, f.Name)
		}
		return nil
	}
	switch f.Type {
	case TypeInt64, TypeTimestamp:
		if lit.Kind != LitInt {
			return fmt.Errorf("schema: field %s.%s.%s (%s) requires integer DEFAULT", treeName, segName, f.Name, f.Type)
		}
	case TypeUint64:
		if lit.Kind != LitInt || lit.IntVal < 0 {
			if _, err := strconv.ParseUint(lit.Raw, 10, 64); err != nil {
				return fmt.Errorf("schema: field %s.%s.%s (UINT64) requires non-negative integer DEFAULT", treeName, segName, f.Name)
			}
		}
	case TypeFloat64:
		if lit.Kind != LitInt && lit.Kind != LitDecimal {
			return fmt.Errorf("schema: field %s.%s.%s (FLOAT64) requires numeric DEFAULT", treeName, segName, f.Name)
		}
		if err := validateFloat64Literal(lit.Raw); err != nil {
			return fmt.Errorf("schema: field %s.%s.%s invalid FLOAT64 DEFAULT %q: %w", treeName, segName, f.Name, lit.Raw, err)
		}
	case TypeDec128:
		if lit.Kind != LitInt && lit.Kind != LitDecimal && lit.Kind != LitString {
			return fmt.Errorf("schema: field %s.%s.%s (DEC128) requires numeric or decimal-string DEFAULT", treeName, segName, f.Name)
		}
		raw := lit.Raw
		if lit.Kind == LitString {
			raw = lit.StrVal
		}
		if err := validateDec128Literal(raw); err != nil {
			return fmt.Errorf("schema: field %s.%s.%s invalid DEC128 DEFAULT %q: %w", treeName, segName, f.Name, raw, err)
		}
	case TypeBool:
		if lit.Kind != LitBool {
			return fmt.Errorf("schema: field %s.%s.%s (BOOL) requires TRUE/FALSE DEFAULT", treeName, segName, f.Name)
		}
	case TypeFixed, TypeVarchar, TypeVarbytes:
		if lit.Kind != LitString {
			return fmt.Errorf("schema: field %s.%s.%s (%s) requires string DEFAULT", treeName, segName, f.Name, f.Type)
		}
		if len(lit.StrVal) > f.Length {
			return fmt.Errorf("schema: field %s.%s.%s DEFAULT length %d exceeds max %d", treeName, segName, f.Name, len(lit.StrVal), f.Length)
		}
	case TypePic:
		return validatePicDefault(treeName, segName, f)
	case TypeBitfield:
		if lit.Kind != LitString && lit.Kind != LitInt {
			return fmt.Errorf("schema: field %s.%s.%s (BITFIELD) requires bit-string or integer DEFAULT", treeName, segName, f.Name)
		}
	case TypeUUID:
		if lit.Kind != LitString {
			return fmt.Errorf("schema: field %s.%s.%s (UUID) requires string DEFAULT", treeName, segName, f.Name)
		}
	case TypeSBlob:
		return fmt.Errorf("schema: SBLOB field %s.%s.%s cannot have a non-NULL DEFAULT", treeName, segName, f.Name)
	}
	return nil
}

func validateIndexLocal(tr *TreeDef, idx *IndexDef, segMap map[string]*SegmentDef) error {
	srcSeg, ok := segMap[idx.Segment]
	if !ok {
		return fmt.Errorf("schema: INDEX %s.%s references unknown source SEGMENT %q", tr.Name, idx.Name, idx.Segment)
	}
	for _, fn := range idx.Fields {
		if srcSeg.FieldByName(fn) == nil {
			return fmt.Errorf("schema: INDEX %s.%s references unknown field %q on SEGMENT %s", tr.Name, idx.Name, fn, srcSeg.Name)
		}
	}
	if idx.TargetSegment == "" {
		idx.TargetSegment = idx.Segment
	}
	if _, ok := segMap[idx.TargetSegment]; !ok {
		return fmt.Errorf("schema: INDEX %s.%s references unknown TARGET SEGMENT %q", tr.Name, idx.Name, idx.TargetSegment)
	}
	// Verify TargetSegment is SourceSegment or an ancestor of SourceSegment.
	cur := srcSeg
	isAncestor := false
	for cur != nil {
		if cur.Name == idx.TargetSegment {
			isAncestor = true
			break
		}
		if cur.Parent == "" {
			break
		}
		cur = segMap[cur.Parent]
	}
	if !isAncestor {
		return fmt.Errorf("schema: INDEX %s.%s TARGET %q must be %q or one of its ancestors", tr.Name, idx.Name, idx.TargetSegment, idx.Segment)
	}
	return nil
}

func isBuiltinRandomizer(name string) bool {
	switch strings.ToLower(name) {
	case "", "default", "fnv1a", "crc32", "modulo", "hash", "xxhash":
		return true
	default:
		return false
	}
}

func validateTreeCrossRefs(tr *TreeDef, st *SchemaState) error {
	if tr.Randomizer != "" && !isBuiltinRandomizer(tr.Randomizer) {
		bl, ok := st.Blades[tr.Randomizer]
		if !ok {
			return fmt.Errorf("schema: TREE %s RANDOMIZER %q is neither a built-in randomizer nor a declared BLADE", tr.Name, tr.Randomizer)
		}
		if bl.Kind != "" && bl.Kind != BladeKindRandomizer {
			return fmt.Errorf("schema: TREE %s RANDOMIZER BLADE %q has kind %q (want randomizer)", tr.Name, bl.Name, bl.Kind)
		}
	}

	for _, seg := range tr.Segments {
		for _, lnk := range seg.Links {
			tgtTree, ok := st.Trees[lnk.TargetTree]
			if !ok {
				return fmt.Errorf("schema: LINK %s on %s.%s references unknown target TREE %q", lnk.Name, tr.Name, seg.Name, lnk.TargetTree)
			}
			if tgtTree.SegmentByName(lnk.TargetSegment) == nil {
				return fmt.Errorf("schema: LINK %s on %s.%s references unknown target SEGMENT %s.%s", lnk.Name, tr.Name, seg.Name, lnk.TargetTree, lnk.TargetSegment)
			}
		}
	}

	for _, idx := range tr.Indexes {
		if idx.Method == IndexBlade {
			bl, ok := st.Blades[idx.BladeName]
			if !ok {
				return fmt.Errorf("schema: INDEX %s.%s references unknown BLADE %q", tr.Name, idx.Name, idx.BladeName)
			}
			if bl.Kind != "" && bl.Kind != BladeKindIndex {
				return fmt.Errorf("schema: INDEX %s.%s BLADE %q has kind %q (want index)", tr.Name, idx.Name, bl.Name, bl.Kind)
			}
		}
	}
	return nil
}

func validateView(v *ViewDef, st *SchemaState) error {
	tr, ok := st.Trees[v.Tree]
	if !ok {
		return fmt.Errorf("schema: VIEW %s references unknown TREE %q", v.Name, v.Tree)
	}
	if len(v.SenSegs) == 0 {
		return fmt.Errorf("schema: VIEW %s must declare at least one SENSEG", v.Name)
	}

	// Track reachable external segments introduced via FOLLOW LINK.
	linkedTargets := make(map[string]*SegmentDef) // "Seg" or "Tree.Seg" -> target *SegmentDef
	baseSensitized := make(map[string]bool)
	seenSenSeg := make(map[string]bool)

	// First pass: check SENSEG identity, PROCOPT, FOLLOW LINK, and fields.
	for _, ss := range v.SenSegs {
		key := ss.Segment
		if ss.Tree != "" {
			key = ss.Tree + "." + ss.Segment
		}
		if seenSenSeg[key] {
			return fmt.Errorf("schema: VIEW %s has duplicate SENSEG %q", v.Name, key)
		}
		seenSenSeg[key] = true

		if ss.ProcOpt == ProcNone {
			return fmt.Errorf("schema: VIEW %s SENSEG %q has empty PROCOPT", v.Name, key)
		}

		var seg *SegmentDef
		var segTree *TreeDef
		if ss.Tree == "" || ss.Tree == tr.Name {
			seg = tr.SegmentByName(ss.Segment)
			if seg != nil {
				segTree = tr
				baseSensitized[seg.Name] = true
			}
		} else {
			if extTree, ok := st.Trees[ss.Tree]; ok {
				seg = extTree.SegmentByName(ss.Segment)
				segTree = extTree
			}
		}
		if seg == nil {
			// Check if reachable via a FOLLOW LINK already declared on a preceding SENSEG.
			if ext, ok := linkedTargets[key]; ok {
				seg = ext
			} else {
				return fmt.Errorf("schema: VIEW %s SENSEG %q does not exist in TREE %s (or reachable FOLLOW LINK)", v.Name, key, v.Tree)
			}
		}

		for _, fn := range ss.Fields {
			if seg.FieldByName(fn) == nil {
				return fmt.Errorf("schema: VIEW %s SENSEG %s references unknown field %q", v.Name, ss.Segment, fn)
			}
		}

		for _, linkName := range ss.FollowLinks {
			lnk := seg.LinkByName(linkName)
			if lnk == nil {
				return fmt.Errorf("schema: VIEW %s SENSEG %s FOLLOW LINK %q does not exist on segment %s", v.Name, ss.Segment, linkName, seg.Name)
			}
			if tgtTree, ok := st.Trees[lnk.TargetTree]; ok {
				if tgtSeg := tgtTree.SegmentByName(lnk.TargetSegment); tgtSeg != nil {
					linkedTargets[tgtSeg.Name] = tgtSeg
					linkedTargets[tgtTree.Name+"."+tgtSeg.Name] = tgtSeg
				}
			}
		}
		_ = segTree
	}

	// Verify hierarchical closure on base tree: root must be sensitized, and
	// every sensitized non-root base segment must have its parent sensitized.
	root := tr.RootSegment()
	if root != nil && !baseSensitized[root.Name] {
		return fmt.Errorf("schema: VIEW %s on TREE %s must sensitize root segment %q", v.Name, tr.Name, root.Name)
	}
	for segName := range baseSensitized {
		seg := tr.SegmentByName(segName)
		if seg.Parent != "" && !baseSensitized[seg.Parent] {
			return fmt.Errorf("schema: VIEW %s sensitizes %q without sensitizing its parent %q", v.Name, seg.Name, seg.Parent)
		}
	}

	return nil
}

func validateAndApplyAlter(alt *AlterTreeDef, st *SchemaState) error {
	tr, ok := st.Trees[alt.TreeName]
	if !ok {
		return fmt.Errorf("schema: ALTER TREE %q references unknown TREE at %d:%d", alt.TreeName, alt.Position.Line, alt.Position.Col)
	}

	switch alt.Kind {
	case AlterAddField:
		seg := tr.SegmentByName(alt.SegmentName)
		if seg == nil {
			return fmt.Errorf("schema: ALTER TREE %s ADD FIELD references unknown SEGMENT %q", tr.Name, alt.SegmentName)
		}
		if alt.Field == nil {
			return fmt.Errorf("schema: ALTER TREE %s ADD FIELD missing field definition", tr.Name)
		}
		if seg.FieldByName(alt.Field.Name) != nil || seg.LinkByName(alt.Field.Name) != nil {
			return fmt.Errorf("schema: ALTER TREE %s SEGMENT %s already has field or link %q", tr.Name, seg.Name, alt.Field.Name)
		}
		// Non-breaking online evolution rule: a newly added NOT NULL field MUST supply a DEFAULT.
		if alt.Field.NotNull && (alt.Field.Default == nil || alt.Field.Default.Kind == LitNull) {
			return fmt.Errorf("schema: ALTER TREE %s ADD FIELD %s.%s NOT NULL requires a non-NULL DEFAULT for non-breaking evolution", tr.Name, seg.Name, alt.Field.Name)
		}
		if err := validateField(tr.Name, seg.Name, alt.Field, st); err != nil {
			return err
		}
		seg.Fields = append(seg.Fields, alt.Field.Clone())
		return nil

	case AlterAddSegment:
		if alt.Segment == nil {
			return fmt.Errorf("schema: ALTER TREE %s ADD SEGMENT missing segment definition", tr.Name)
		}
		if tr.SegmentByName(alt.Segment.Name) != nil {
			return fmt.Errorf("schema: ALTER TREE %s already has SEGMENT %q", tr.Name, alt.Segment.Name)
		}
		if alt.Segment.Parent == "" {
			return fmt.Errorf("schema: ALTER TREE %s ADD SEGMENT %q must specify an existing PARENT (cannot add second root)", tr.Name, alt.Segment.Name)
		}
		parentSeg := tr.SegmentByName(alt.Segment.Parent)
		if parentSeg == nil {
			return fmt.Errorf("schema: ALTER TREE %s ADD SEGMENT %q references unknown PARENT %q", tr.Name, alt.Segment.Name, alt.Segment.Parent)
		}
		if parentSeg.Storage == StorageSDEP {
			return fmt.Errorf("schema: ALTER TREE %s cannot add child SEGMENT %q under SDEP leaf %q", tr.Name, alt.Segment.Name, parentSeg.Name)
		}
		if alt.Segment.Storage == StorageSDEP {
			for _, existing := range tr.Segments {
				if existing.Storage == StorageSDEP {
					return fmt.Errorf("schema: ALTER TREE %s already has SDEP segment %q", tr.Name, existing.Name)
				}
			}
		}
		root := tr.RootSegment()
		cp := alt.Segment.Clone()
		if err := validateSegment(tr, cp, root.Name, false, st); err != nil {
			return err
		}
		tr.Segments = append(tr.Segments, cp)
		return nil

	case AlterAddIndex:
		if alt.Index == nil {
			return fmt.Errorf("schema: ALTER TREE %s ADD INDEX missing index definition", tr.Name)
		}
		if tr.IndexByName(alt.Index.Name) != nil {
			return fmt.Errorf("schema: ALTER TREE %s already has INDEX %q", tr.Name, alt.Index.Name)
		}
		segMap := make(map[string]*SegmentDef, len(tr.Segments))
		for _, s := range tr.Segments {
			segMap[s.Name] = s
		}
		cp := alt.Index.Clone()
		if err := validateIndexLocal(tr, cp, segMap); err != nil {
			return err
		}
		tr.Indexes = append(tr.Indexes, cp)
		return nil

	default:
		return fmt.Errorf("schema: unknown ALTER TREE kind %q", alt.Kind)
	}
}
