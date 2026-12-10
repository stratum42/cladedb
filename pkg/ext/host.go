// Copyright 2026 The CladeDB Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ext

import (
	"context"
	"crypto/tls"
	"net"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/stratum42/cladedb/pkg/dli"
	"github.com/stratum42/cladedb/pkg/schema"
	"github.com/stratum42/cladedb/pkg/wire"
)

// BackgroundJobFunc is a cooperative callback scheduled periodically onto the
// host's DeferredList (strictly isolated from interactive Express workers).
type BackgroundJobFunc func(ctx context.Context) error

// TransportContext carries the authenticated QUIC session identity, negotiated
// TLS 1.3 ALPN, peer certificate state, and live PoD disconnect handle for a
// custom ALPN connection or multiplexed extension stream.
type TransportContext struct {
	SessionID  uint64
	Principal  string
	ALPN       string
	TLSState   tls.ConnectionState
	Context    context.Context
	RemoteAddr net.Addr
	LocalAddr  net.Addr
	Disconnect func(reason string) bool
}

// ALPNConnHandler handles an accepted QUIC connection whose negotiated TLS 1.3
// ALPN was registered via HostServer.RegisterALPN.
type ALPNConnHandler func(conn *quic.Conn, tc TransportContext)

// ExtStream represents an authenticated bidirectional extension stream opened
// via wire.OpOpenExtStream on a "cladedb-dli/1" QUIC connection with an
// automatic UOW abort guard.
type ExtStream interface {
	Transport() TransportContext
	StreamID() uint64
	Protocol() string
	ViewName() string
	Metadata() map[string]string
	BindUOWAbort(uowID uint64, abortFn func())
	ClearUOW(uowID uint64)
	HasOpenUOW() bool
	ReadExtFrame(buf []byte) (wire.Header, *wire.ExtFramePayload, error)
	WriteExtFrame(reqID uint64, flags uint8, frame *wire.ExtFramePayload) error
	ReadFrame(buf []byte) (wire.Header, []byte, error)
	WriteFrame(op wire.Op, flags uint8, reqID uint64, payload []byte) error
	WriteError(op wire.Op, flags uint8, reqID uint64, status dli.StatusCode, msg string) error
	RawStream() *quic.Stream
}

// ExtStreamHandler serves a multiplexed extension stream opened via
// wire.OpOpenExtStream on an authenticated "cladedb-dli/1" connection.
type ExtStreamHandler func(ctx context.Context, stream ExtStream) error

// HostContext is the least-privilege ABI v2 host capability surface injected
// into extensions loaded by HostServer.
type HostContext interface {
	ViewName() string
	Principal() string

	// Native in-UOW DL/I & lightweight structural header scan.
	CallDLI(ctx context.Context, req ExtDLIRequest) (ExtDLIResponse, error)
	ScanNodeHeaders(view, segType string, limit int) ([]NodeHeader, error)
	ScanNodeHeadersPage(view, segType string, afterRID dli.RID, limit int) ([]NodeHeader, dli.RID, bool, error)

	// Content-addressed Smart Large Object (sbspace) CAS access.
	BlobStat(h dli.LOHandle) (BlobStat, error)
	BlobLookupByHash(spaceName string, sha256 [32]byte) (dli.LOHandle, bool, error)
	BlobRead(h dli.LOHandle, dst []byte, off int64) (int, error)
	BlobCreate(spaceName string, uowID uint64, data []byte) (dli.LOHandle, error)
	BlobCreateBatch(spaceName string, uowID uint64, blobs [][]byte) ([]dli.LOHandle, error)
	BlobClone(uowID uint64, h dli.LOHandle) (dli.LOHandle, error)

	// RAM-resident hierarchical MEMSPACE access (TTLs, leases, Dec128 counters, watch).
	MemSet(spaceName, path string, value []byte, ttl time.Duration) (bool, error)
	MemGet(spaceName, path string) (MemEntry, bool, error)
	MemDel(spaceName, path string) (int, error)
	MemAcquireLease(spaceName, path, owner string, ttl time.Duration) (uint64, bool, error)
	MemRenewLease(spaceName, path, owner string, fenceToken uint64, ttl time.Duration) (bool, error)
	MemReleaseLease(spaceName, path, owner string, fenceToken uint64) (bool, error)
	MemIncrDec128(spaceName, path string, delta dli.Dec128, ttl time.Duration) (dli.Dec128, error)
	MemIncrDec128WithCap(spaceName, path string, delta, maxCap dli.Dec128, ttl time.Duration) (dli.Dec128, bool, error)
	MemWatch(spaceName, prefix string, bufSize int) (MemWatcher, error)

	// Append-only DEDB SDEP ring write.
	SDEPAppend(ctx context.Context, segType string, parentRID dli.RID, fields map[string]any, uowID uint64) (dli.RID, error)

	// Transactional UOW & DeferredList background job hooks.
	BeginUOW(iso schema.IsolationLevel, holdTTL time.Duration) (UOW, error)
	RegisterTxParticipant(uowID uint64, p TxParticipant) error
	RegisterBackgroundJob(name string, interval time.Duration, fn BackgroundJobFunc) error

	// Attached specialized persistent storage areas (may be nil if not attached).
	Edges() EdgeStore
	Postings() PostingStore
	Vectors() VectorStore
	Covers() CoverStore
	Retention() RetentionStore
	Intervals() IntervalIndex

	Close() error
}
