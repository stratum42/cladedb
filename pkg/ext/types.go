// Copyright 2026 The CladeDB Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package ext defines CladeDB's public, clean-room Extension SDK v2 interfaces
// and value types. It depends only on the Go standard library, github.com/quic-go/quic-go,
// and CladeDB's public pkg/* packages so external Go modules can build portable
// CladeDB extensions without importing any internal/ packages.
package ext

import (
	"context"
	"time"

	"github.com/stratum42/cladedb/pkg/dli"
	"github.com/stratum42/cladedb/pkg/schema"
)

// ExtDLIRequest aliases dli.CallRequest for native in-UOW DL/I calls executed
// through a least-privilege HostContext.
type ExtDLIRequest = dli.CallRequest

// ExtDLIResponse aliases dli.CallResponse returned by HostContext.CallDLI.
type ExtDLIResponse = dli.CallResponse

// NodeHeader is a lightweight structural header returned by
// HostContext.ScanNodeHeaders without decoding full segment payloads.
type NodeHeader struct {
	RID           dli.RID
	ParentRID     dli.RID
	FirstChildRID dli.RID
	SegType       string
	Key           []byte
	Deleted       bool
}

// BlobStat describes Smart Large Object metadata returned by
// HostContext.BlobStat without materializing blob payload bytes in RAM.
type BlobStat struct {
	Handle         dli.LOHandle
	SpaceID        uint16
	OID            uint64
	Gen            uint32
	Size           uint64
	RefCount       uint32
	Pages          uint64
	SHA256         [32]byte
	PendingReclaim bool
	Logged         bool
	Dedup          bool
}

// MemEntry is the public projection of a hierarchical MEMSPACE entry.
type MemEntry struct {
	Path       string
	Kind       string
	Value      []byte
	Int64Val   int64
	Dec128Val  dli.Dec128
	Version    uint64
	TTL        time.Duration
	LeaseOwner string
	FenceToken uint64
}

// MemEvent is delivered asynchronously by a MEMSPACE subtree watch.
type MemEvent struct {
	Kind      string
	Path      string
	Version   uint64
	Value     []byte
	Int64Val  int64
	Dec128Val dli.Dec128
	Timestamp time.Time
}

// MemWatcher streams non-blocking subtree mutation events from MEMSPACE.
type MemWatcher interface {
	Events() <-chan MemEvent
	Close()
}

// UOW represents an active CladeDB Unit of Work opened through HostContext.
type UOW interface {
	ID() uint64
	CommitSeq() uint64
	Commit() error
	Rollback() error
	RegisterParticipant(p TxParticipant)
}

// TxParticipant enlists an extension into CladeDB's atomic UOW lifecycle.
// OnPrepare runs before durable commit logging; any error vetoes the commit and
// triggers LIFO OnRollback. OnCommit runs after WAL flush and MVCC publication.
type TxParticipant interface {
	Name() string
	OnPrepare(uowID uint64) error
	OnCommit(uowID uint64, commitSeq uint64) error
	OnRollback(uowID uint64) error
}

// RecoveryOLRParticipant may optionally be implemented alongside TxParticipant
// to receive WAL recovery replay records and Online Reorganization RID cutovers.
type RecoveryOLRParticipant interface {
	TxParticipant
	OnRecoveryReplay(lsn uint64, payload []byte) error
	OnOLRCutover(oldRID, newRID dli.RID) error
}

// Extension is the public lifecycle contract for an in-process CladeDB ABI v2
// extension loaded into a HostServer.
type Extension interface {
	Name() string
	Version() string
	Init(ctx HostContext) error
	TxParticipant() TxParticipant
	Close() error
}

// KindProvider may optionally be implemented by an Extension to declare a
// specific schema.BladeKind (defaults to schema.BladeKindProc if omitted).
type KindProvider interface {
	Kind() schema.BladeKind
}

// IndexExtension may optionally be implemented by an Extension to handle
// secondary index mutations and lookups.
type IndexExtension interface {
	IndexInsert(ctx context.Context, indexName string, keyBytes []byte, rid dli.RID) error
	IndexDelete(ctx context.Context, indexName string, keyBytes []byte, rid dli.RID) error
	IndexSearch(ctx context.Context, indexName string, query any, limit int) ([]dli.RID, error)
}

// ProcExtension may optionally be implemented by an Extension to serve named
// stored procedures.
type ProcExtension interface {
	InvokeProc(ctx context.Context, proc string, args []byte) ([]byte, error)
}

// SpanExtension may optionally be implemented by an Extension to serve ABI v2
// bulk span calls up to 16 MiB.
type SpanExtension interface {
	InvokeSpan(ctx context.Context, symbol string, in []byte, maxOut int) ([]byte, error)
}

// CodecExtension may optionally be implemented by an Extension to serve live
// BladeKindCodec encode/decode transforms.
type CodecExtension interface {
	CodecEncode(ctx context.Context, raw []byte) ([]byte, error)
	CodecDecode(ctx context.Context, encoded []byte) ([]byte, error)
}

// RandomizerExtension may optionally be implemented by an Extension to serve
// custom HDAM/DEDB anchor hashing.
type RandomizerExtension interface {
	Randomize(keyBytes []byte, numAnchors uint32) (uint32, error)
}

// DecisionState identifies the durable outcome of a transactional UOW request.
type DecisionState uint8

const (
	DecisionOpen DecisionState = iota
	DecisionCommitted
	DecisionAborted
	DecisionIndeterminate
)

// String returns the canonical symbolic name of s.
func (s DecisionState) String() string {
	switch s {
	case DecisionOpen:
		return "OPEN"
	case DecisionCommitted:
		return "COMMITTED"
	case DecisionAborted:
		return "ABORTED"
	case DecisionIndeterminate:
		return "INDETERMINATE"
	default:
		return "UNKNOWN"
	}
}

// DecisionKey uniquely identifies a client UOW request and its canonical digest
// for durable idempotency and commit-token tracking.
type DecisionKey struct {
	Principal     string
	Tenant        string
	UOWID         uint64
	RequestID     string
	RequestDigest [32]byte
}

// DecisionRecord is the durable idempotency outcome recorded for a DecisionKey.
type DecisionRecord struct {
	Principal     string
	Tenant        string
	UOWID         uint64
	RequestID     string
	RequestDigest [32]byte
	State         DecisionState
	CommitToken   [16]byte
	CommitSeq     uint64
	DecidedAtUnix int64
	PayloadDigest [32]byte
}

// DecisionLedger provides durable, bounded-retention commit-token storage and
// request idempotency enforcement across server restarts.
type DecisionLedger interface {
	Open(key DecisionKey) (DecisionRecord, bool, error)
	Lookup(key DecisionKey) (DecisionRecord, bool, error)
	RecordCommit(key DecisionKey, commitSeq uint64, payloadDigest [32]byte) (DecisionRecord, error)
	RecordAbort(key DecisionKey) (DecisionRecord, error)
	Compact() (int, error)
	Close() error
}
