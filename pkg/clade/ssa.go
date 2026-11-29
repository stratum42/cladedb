// Copyright 2026 The CladeDB Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package cladedb is the official zero-ORM Go client SDK for CladeDB over QUIC
// (ALPN "cladedb-dli/1").
package clade

import "github.com/stratum42/cladedb/pkg/dli"

// SSABuilder constructs a DL/I Segment Search Argument fluently without string
// concatenation or ORM reflection overhead.
type SSABuilder struct {
	ssa dli.SSA
}

// SSA begins building a Segment Search Argument targeting segment.
func SSA(segment string) *SSABuilder {
	return &SSABuilder{
		ssa: dli.SSA{Segment: segment},
	}
}

// FromSSA wraps an existing dli.SSA in an SSABuilder for fluent extension.
func FromSSA(s dli.SSA) *SSABuilder {
	return &SSABuilder{ssa: s}
}

// Where appends a predicate onto the builder's qualification (combining with
// AND if a predicate already exists).
func (b *SSABuilder) Where(field string, op dli.CompareOp, val any) *SSABuilder {
	return b.AndExpr(dli.PredExpr(field, op, val))
}

// Eq adds `field = val` (ANDed with any prior predicate).
func (b *SSABuilder) Eq(field string, val any) *SSABuilder {
	return b.Where(field, dli.OpEq, val)
}

// Ne adds `field != val` (ANDed with any prior predicate).
func (b *SSABuilder) Ne(field string, val any) *SSABuilder {
	return b.Where(field, dli.OpNe, val)
}

// Lt adds `field < val` (ANDed with any prior predicate).
func (b *SSABuilder) Lt(field string, val any) *SSABuilder {
	return b.Where(field, dli.OpLt, val)
}

// Le adds `field <= val` (ANDed with any prior predicate).
func (b *SSABuilder) Le(field string, val any) *SSABuilder {
	return b.Where(field, dli.OpLe, val)
}

// Gt adds `field > val` (ANDed with any prior predicate).
func (b *SSABuilder) Gt(field string, val any) *SSABuilder {
	return b.Where(field, dli.OpGt, val)
}

// Ge adds `field >= val` (ANDed with any prior predicate).
func (b *SSABuilder) Ge(field string, val any) *SSABuilder {
	return b.Where(field, dli.OpGe, val)
}

// In adds `field IN (vals...)` (ANDed with any prior predicate).
func (b *SSABuilder) In(field string, vals ...any) *SSABuilder {
	return b.Where(field, dli.OpIn, vals)
}

// Match adds `field MATCH pattern` (ANDed with any prior predicate).
func (b *SSABuilder) Match(field string, pattern string) *SSABuilder {
	return b.Where(field, dli.OpMatch, pattern)
}

// And combines the current qualification with `field op val` using logical AND.
func (b *SSABuilder) And(field string, op dli.CompareOp, val any) *SSABuilder {
	return b.AndExpr(dli.PredExpr(field, op, val))
}

// Or combines the current qualification with `field op val` using logical OR.
func (b *SSABuilder) Or(field string, op dli.CompareOp, val any) *SSABuilder {
	return b.OrExpr(dli.PredExpr(field, op, val))
}

// AndExpr combines the current qualification with q using logical AND.
func (b *SSABuilder) AndExpr(q *dli.QualExpr) *SSABuilder {
	if q == nil {
		return b
	}
	if b.ssa.Qual == nil {
		b.ssa.Qual = q
	} else {
		b.ssa.Qual = dli.And(b.ssa.Qual, q)
	}
	return b
}

// OrExpr combines the current qualification with q using logical OR.
func (b *SSABuilder) OrExpr(q *dli.QualExpr) *SSABuilder {
	if q == nil {
		return b
	}
	if b.ssa.Qual == nil {
		b.ssa.Qual = q
	} else {
		b.ssa.Qual = dli.Or(b.ssa.Qual, q)
	}
	return b
}

// PathCall sets command code *D (retrieve/insert full hierarchical path).
func (b *SSABuilder) PathCall() *SSABuilder {
	b.ssa.Cmds |= dli.CmdPathCall
	return b
}

// First sets command code *F (first occurrence under current parent).
func (b *SSABuilder) First() *SSABuilder {
	b.ssa.Cmds |= dli.CmdFirst
	return b
}

// Last sets command code *L (last occurrence under current parent).
func (b *SSABuilder) Last() *SSABuilder {
	b.ssa.Cmds |= dli.CmdLast
	return b
}

// Pin sets command code *U (pin parentage/currency at this segment level).
func (b *SSABuilder) Pin() *SSABuilder {
	b.ssa.Cmds |= dli.CmdPinLevel
	return b
}

// PinAll sets command code *V (pin parentage/currency at this and all higher levels).
func (b *SSABuilder) PinAll() *SSABuilder {
	b.ssa.Cmds |= dli.CmdPinAll
	return b
}

// ReplaceSkip sets command code *N (skip replacing this segment in a path REPL).
func (b *SSABuilder) ReplaceSkip() *SSABuilder {
	b.ssa.Cmds |= dli.CmdReplaceSkip
	return b
}

// Reserve sets command code *Q (enqueue/reserve segment lock).
func (b *SSABuilder) Reserve() *SSABuilder {
	b.ssa.Cmds |= dli.CmdReserve
	return b
}

// Cmd sets arbitrary DL/I command code bits on the SSA.
func (b *SSABuilder) Cmd(c dli.CmdCode) *SSABuilder {
	b.ssa.Cmds |= c
	return b
}

// Index sets an explicit secondary index (XDFLD / Extension) hint (@indexName).
func (b *SSABuilder) Index(name string) *SSABuilder {
	b.ssa.IndexName = name
	return b
}

// Build returns the finalized immutable dli.SSA value.
func (b *SSABuilder) Build() dli.SSA {
	if b == nil {
		return dli.SSA{}
	}
	return b.ssa
}

// String formats the SSA in canonical DL/I syntax.
func (b *SSABuilder) String() string {
	return b.Build().String()
}

func buildSSAs(builders []*SSABuilder) []dli.SSA {
	if len(builders) == 0 {
		return nil
	}
	out := make([]dli.SSA, 0, len(builders))
	for _, b := range builders {
		if b != nil {
			out = append(out, b.Build())
		}
	}
	return out
}
