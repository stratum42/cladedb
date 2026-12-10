// Copyright 2026 The CladeDB Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ext

import (
	"math"

	"github.com/stratum42/cladedb/pkg/simd"
)

// ClosureDirection selects traversal direction for exact transitive BFS closure.
type ClosureDirection uint8

const (
	ClosureOutbound ClosureDirection = 1
	ClosureInbound  ClosureDirection = 2
	ClosureBoth     ClosureDirection = 3
)

// Edge represents a directed typed reference edge (From -> To) of Kind.
type Edge struct {
	From uint64
	To   uint64
	Kind uint8
}

// ClosureResult is the closed three-outcome result of an exact transitive BFS.
// When Unavailable is true, Complete is false and Nodes is nil (fail-closed;
// never degraded to partial or ranked results). When Bounded is true,
// ClosureBounded exceeded MaxNodes and failed closed (Unavailable == true,
// Complete == false, Nodes == nil).
type ClosureResult struct {
	Complete          bool
	Nodes             []uint64
	Unavailable       bool
	UnreconciledNode  uint64
	HasUnreconciled   bool
	IncompleteKind    uint8
	HasIncompleteKind bool
	Bounded           bool
	MaxNodes          int
}

// EdgeStore exposes an authoritative durable bidirectional reference-edge area.
type EdgeStore interface {
	AddEdge(from, to uint64, kind uint8) error
	RemoveEdge(from, to uint64, kind uint8) error
	RemoveNode(id uint64) error
	HasEdge(from, to uint64, kind uint8) (bool, error)
	Outbound(from uint64, kinds ...uint8) ([]Edge, error)
	Inbound(to uint64, kinds ...uint8) ([]Edge, error)
	OutboundLimit(id uint64, limit int, kinds ...uint8) ([]Edge, bool, error)
	InboundLimit(id uint64, limit int, kinds ...uint8) ([]Edge, bool, error)
	Closure(root uint64, dir ClosureDirection, kinds ...uint8) (ClosureResult, error)
	ClosureBounded(root uint64, dir ClosureDirection, maxNodes int, kinds ...uint8) (ClosureResult, error)
	MarkUnreconciled(id uint64) error
	ClearUnreconciled(id uint64) error
	IsUnreconciled(id uint64) (bool, error)
	MarkKindIncomplete(kind uint8) error
	ClearKindIncomplete(kind uint8) error
	IsKindIncomplete(kind uint8) bool
	IncompleteKinds() []uint8
	Flush() error
	Close() error
}

// MatchMode selects tokenization rules for inverted posting indexing.
type MatchMode uint8

const (
	MatchProse      MatchMode = 0
	MatchIdentifier MatchMode = 1
)

// UnionResult reports sorted merged document IDs and stop-key cutoff metadata.
type UnionResult struct {
	IDs             []uint64
	SkippedStopKeys []string
	StoodDown       bool
}

// ScoredDoc is a ranked document hit returned by PostingStore.TopK.
type ScoredDoc struct {
	ID    uint64
	Score float64
}

// PostingStore exposes a persistent paged ISAM prime+overflow inverted posting store.
type PostingStore interface {
	Add(key string, docID uint64) error
	AddBatch(key string, docIDs []uint64) error
	AddIfAbsent(key string, docID uint64) (bool, error)
	AddDocument(docID uint64, text string, mode MatchMode) error
	AddDocumentKeys(docID uint64, keys []string) error
	Contains(key string, docID uint64) (bool, error)
	Delete(key string, docID uint64) (bool, error)
	DocFreq(key string) (count uint32, isPrime bool, err error)
	DocCount() uint64
	SetDocCount(n uint64) error
	Intersect(keys []string) ([]uint64, error)
	IntersectBounded(keys []string, limit int) ([]uint64, error)
	Union(keys []string) (UnionResult, error)
	TopK(terms []string, k int) ([]ScoredDoc, error)
	DictVersion() string
	Flush() error
	Close() error
}

// VectorHit is one ranked vector similarity search result.
type VectorHit struct {
	ID    uint64
	Score float32
}

// VectorEntry pairs an external vector ID with its float32 coordinates for
// batched writes via VectorStore.UpsertBatch.
type VectorEntry struct {
	ID  uint64
	Vec []float32
}

// CoverState identifies the 3-state spherical cone cover machine.
type CoverState uint8

const (
	CoverUncovered CoverState = 0
	CoverEmpty     CoverState = 1
	CoverBounded   CoverState = 2
)

// Cover is a spherical cone cover over a set of vectors in R^dims.
type Cover struct {
	State    CoverState
	Members  uint32
	CosTheta float32
	Centroid []float32
}

// CoverBound pairs a cover ID with its guaranteed cosine upper bound.
type CoverBound struct {
	CoverID uint64
	Bound   float32
}

// VectorStore exposes a crash-ordered append-only packed float32 vector index.
type VectorStore interface {
	Dims() int
	Upsert(id uint64, vec []float32) error
	UpsertBatch(entries []VectorEntry) error
	Get(id uint64) ([]float32, bool, error)
	Delete(id uint64) (uint32, error)
	RetractReplaced(id uint64) (uint32, error)
	AppendNew(id uint64, vec []float32) (uint32, error)
	Reinstate(id uint64, prevSlot uint32) error
	Search(query []float32, k int, scope map[uint64]bool) ([]VectorHit, error)
	SearchFast(query []float32, k int, scope map[uint64]bool) ([]VectorHit, error)
	Compact() (uint64, error)
	LiveCount() uint64
	Flush() error
	Close() error
}

// CoverStore exposes a 64 KiB page-aligned spherical cone cover store backed
// by an incremental sparse 3-tier hierarchical cover tree.
type CoverStore interface {
	Dims() int
	Set(coverID uint64, c Cover) error
	Get(coverID uint64) (Cover, error)
	CoverCount() uint64
	TopKBoundsBatch(queries [][]float32, k int, workers int) ([][]CoverBound, error)
	FullReloadCount() uint64
	Flush() error
	Close() error
}

// RetentionStore exposes an authoritative sparse 64-bit TAGE saturating
// retention store with O(1) lazy global epoch decay.
type RetentionStore interface {
	Reserve(maxID uint64) error
	Credit(id uint64, delta int) (uint8, error)
	Age(id uint64) (uint8, error)
	AgeRange(lo, hi uint64) (uint64, error)
	AgeAll() error
	GlobalEpoch() uint64
	Get(id uint64) (uint8, error)
	ReservedSlots() uint64
	Flush() error
	Close() error
}

// Interval represents a 1D unsigned 64-bit interval [Lo, Hi) identified by ID
// (or zero-width point when Lo == Hi).
type Interval struct {
	ID uint64
	Lo uint64
	Hi uint64
}

// StabMode selects half-open [Lo, Hi) or closed [Lo, Hi] stabbing semantics.
type StabMode uint8

const (
	StabHalfOpen StabMode = 0
	StabClosed   StabMode = 1
)

// IntervalIndex exposes a 24-bit-partitioned Box32 BVH4 1D interval stabbing index.
type IntervalIndex interface {
	SelectHalfOpen(queries []uint64) ([][]Interval, error)
	SelectClosed(queries []uint64) ([][]Interval, error)
	Select(queries []uint64, mode StabMode) ([][]Interval, error)
	SpanCount() int
	NodeCount() int
	SaveToFile(path string) error
	Close() error
}

// MemoryBudget exposes explicit operator-declared engine memory budgeting.
type MemoryBudget interface {
	Reserve(n int64) error
	Release(n int64)
	Used() int64
	Limit() int64
	Remaining() int64
	SetLimit(n int64)
}

// CosineSimilarity computes deterministic cross-architecture float32 cosine
// similarity using CladeDB's FMA-barred pkg/simd reductions.
func CosineSimilarity(a, b []float32) float32 {
	if len(a) == 0 || len(a) != len(b) {
		return 0
	}
	dot := simd.Dot64(a, b)
	na := simd.SumSq64(a)
	nb := simd.SumSq64(b)
	denom := math.Sqrt(na) * math.Sqrt(nb)
	if denom == 0 || math.IsNaN(denom) || math.IsInf(denom, 0) {
		return 0
	}
	return float32(dot / denom)
}
