// Copyright 2026 The CladeDB Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ext

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/stratum42/cladedb/pkg/dli"
)

// ShardQUICALPN is the mandatory TLS 1.3 ALPN protocol negotiated for all
// inter-node CladeDB shard Multi-Raft, 2PC, DL/I, DEC128 analytics, and split RPCs.
const ShardQUICALPN = "cladedb-shard/1"

// ShardAdminExtProtocol is the authenticated Extension Stream protocol name
// (multiplexed over "cladedb-dli/1" via wire.OpOpenExtStream) used by cladectl
// and read-only MCP introspection tools to inspect and administer shards.
const ShardAdminExtProtocol = "cladedb-shard-admin/1"

// ShardID uniquely identifies a horizontal range shard within a CladeDB cluster
// (supporting up to 65,535 shards).
type ShardID uint16

// HLCTimestamp is a causal Hybrid Logical Clock timestamp combining a bounded
// physical wall-clock component (nanoseconds since Unix epoch) with a monotonic
// logical tie-breaker counter.
type HLCTimestamp struct {
	PhysicalNS int64
	Logical    uint32
}

// IsZero reports whether t is the unset zero timestamp.
func (t HLCTimestamp) IsZero() bool {
	return t.PhysicalNS == 0 && t.Logical == 0
}

// Compare orders t against other: -1 if t < other, 0 if equal, +1 if t > other.
func (t HLCTimestamp) Compare(other HLCTimestamp) int {
	if t.PhysicalNS < other.PhysicalNS {
		return -1
	}
	if t.PhysicalNS > other.PhysicalNS {
		return 1
	}
	if t.Logical < other.Logical {
		return -1
	}
	if t.Logical > other.Logical {
		return 1
	}
	return 0
}

// Equal reports whether t and other represent the exact same HLC instant.
func (t HLCTimestamp) Equal(other HLCTimestamp) bool {
	return t.PhysicalNS == other.PhysicalNS && t.Logical == other.Logical
}

// Before reports whether t strictly precedes other.
func (t HLCTimestamp) Before(other HLCTimestamp) bool {
	return t.Compare(other) < 0
}

// After reports whether t strictly follows other.
func (t HLCTimestamp) After(other HLCTimestamp) bool {
	return t.Compare(other) > 0
}

// MarshalBinary encodes t into canonical 12-byte little-endian layout:
// PhysicalNS [0:8], Logical [8:12].
func (t HLCTimestamp) MarshalBinary() [12]byte {
	var b [12]byte
	binary.LittleEndian.PutUint64(b[0:8], uint64(t.PhysicalNS))
	binary.LittleEndian.PutUint32(b[8:12], t.Logical)
	return b
}

// UnmarshalBinary decodes canonical 12-byte little-endian layout into t.
func (t *HLCTimestamp) UnmarshalBinary(b []byte) error {
	if len(b) < 12 {
		return errors.New("ext: HLCTimestamp buffer shorter than 12 bytes")
	}
	t.PhysicalNS = int64(binary.LittleEndian.Uint64(b[0:8]))
	t.Logical = binary.LittleEndian.Uint32(b[8:12])
	return nil
}

// String formats t in compact human-readable form.
func (t HLCTimestamp) String() string {
	return fmt.Sprintf("hlc(%d.%d)", t.PhysicalNS, t.Logical)
}

// ShardState describes the lifecycle state of a range shard in the cluster directory.
type ShardState uint8

const (
	ShardStateActive ShardState = iota
	ShardStateSplitting
	ShardStateDraining
	ShardStateOffline
)

// String returns the canonical symbolic name of s.
func (s ShardState) String() string {
	switch s {
	case ShardStateActive:
		return "ACTIVE"
	case ShardStateSplitting:
		return "SPLITTING"
	case ShardStateDraining:
		return "DRAINING"
	case ShardStateOffline:
		return "OFFLINE"
	default:
		return fmt.Sprintf("UNKNOWN(%d)", uint8(s))
	}
}

// ShardRange describes the half-open lexicographic key range [StartKey, EndKey)
// owned by a shard, along with its consensus placement and directory epoch.
// An empty StartKey represents negative infinity; an empty EndKey represents
// positive infinity.
type ShardRange struct {
	ShardID  ShardID
	StartKey []byte
	EndKey   []byte
	LeaderID string
	Replicas []string
	Epoch    uint64
	State    ShardState
}

// Contains reports whether key falls within the half-open interval [StartKey, EndKey).
func (r ShardRange) Contains(key []byte) bool {
	if len(r.StartKey) > 0 && bytes.Compare(key, r.StartKey) < 0 {
		return false
	}
	if len(r.EndKey) > 0 && bytes.Compare(key, r.EndKey) >= 0 {
		return false
	}
	return true
}

// Overlaps reports whether r intersects the half-open interval [start, end).
// Empty start denotes -infinity; empty end denotes +infinity.
func (r ShardRange) Overlaps(start, end []byte) bool {
	if len(r.EndKey) > 0 && len(start) > 0 && bytes.Compare(r.EndKey, start) <= 0 {
		return false
	}
	if len(end) > 0 && len(r.StartKey) > 0 && bytes.Compare(end, r.StartKey) <= 0 {
		return false
	}
	return true
}

// Clone returns a deep copy of r with independent key and replica slices.
func (r ShardRange) Clone() ShardRange {
	out := r
	if r.StartKey != nil {
		out.StartKey = append([]byte(nil), r.StartKey...)
	}
	if r.EndKey != nil {
		out.EndKey = append([]byte(nil), r.EndKey...)
	}
	if r.Replicas != nil {
		out.Replicas = append([]string(nil), r.Replicas...)
	}
	return out
}

// ShardSplitResult captures the atomic result of splitting an active shard at
// SplitKey into LeftRange (OriginalShard) and RightRange (NewShard).
type ShardSplitResult struct {
	OriginalShard ShardID
	NewShard      ShardID
	SplitKey      []byte
	NewEpoch      uint64
	LeftRange     ShardRange
	RightRange    ShardRange
	Timestamp     HLCTimestamp
}

// TwoPCState identifies the durable phase/outcome of a distributed 2PC transaction.
type TwoPCState uint8

const (
	TwoPCPrepared TwoPCState = iota
	TwoPCCommitted
	TwoPCAborted
	TwoPCInDoubt
)

// String returns the canonical symbolic name of s.
func (s TwoPCState) String() string {
	switch s {
	case TwoPCPrepared:
		return "PREPARED"
	case TwoPCCommitted:
		return "COMMITTED"
	case TwoPCAborted:
		return "ABORTED"
	case TwoPCInDoubt:
		return "IN_DOUBT"
	default:
		return fmt.Sprintf("UNKNOWN(%d)", uint8(s))
	}
}

// TwoPCBranch defines the work, prepare lock keys, native DL/I operations, and
// optional opaque extension payload for one participating shard in a 2PC transaction.
type TwoPCBranch struct {
	ShardID  ShardID
	LockKeys [][]byte
	DLIOps   []ExtDLIRequest
	Payload  []byte
}

// TwoPCRequest describes an atomic cross-shard Two-Phase Commit transaction.
type TwoPCRequest struct {
	TxID      uint64
	RequestID string
	Principal string
	Tenant    string
	Branches  []TwoPCBranch
}

// TwoPCResult summarizes the durable outcome of a cross-shard 2PC transaction.
type TwoPCResult struct {
	TxID            uint64
	RequestID       string
	State           TwoPCState
	CommitToken     [16]byte
	CommitSeq       uint64
	CommitTimestamp HLCTimestamp
	Participants    []ShardID
	ShardResponses  map[ShardID][]ExtDLIResponse
	Error           string
}

// TwoPCRecoveryReport summarizes in-doubt cross-shard transactions resolved
// deterministically from the coordinator's durable DecisionLedger.
type TwoPCRecoveryReport struct {
	TotalInDoubt       int
	RecoveredCommitted int
	RecoveredAborted   int
	Results            []TwoPCResult
}

// TwoPCBranchHandler allows external Go modules to participate in CladeDB's
// durable cross-shard 2PC prepare, commit, abort, and crash-recovery lifecycle
// using opaque branch payloads persisted in each shard's Prepare WAL.
type TwoPCBranchHandler interface {
	PrepareBranch(ctx context.Context, shardID ShardID, txID uint64, payload []byte) error
	CommitBranch(ctx context.Context, shardID ShardID, txID uint64, commitToken [16]byte, commitTS HLCTimestamp, payload []byte) error
	AbortBranch(ctx context.Context, shardID ShardID, txID uint64, payload []byte) error
}

// ReplicationSlotStatus reports the live catch-up and LLog floor-pinning state
// of one physical-redo standby replication slot.
type ReplicationSlotStatus struct {
	SlotID         string
	StandbyID      string
	ConfirmedLSN   uint64
	PrimaryLSN     uint64
	LagLSN         uint64
	PinnedFloorLSN uint64
	Connected      bool
	AppliedFrames  uint64
	PendingFrames  uint64
	LastActiveUnix int64
}

// ShardRouter provides atomic range-shard routing, directory epoch queries,
// and online shard splitting.
type ShardRouter interface {
	Epoch() uint64
	RouteKey(key []byte) (ShardRange, uint64, error)
	RouteRange(start, end []byte) ([]ShardRange, uint64, error)
	ListShards() ([]ShardRange, uint64)
	GetShard(shardID ShardID) (ShardRange, bool)
	SplitShard(shardID ShardID, splitKey []byte, newShardID ShardID) (ShardSplitResult, error)
}

// ClusterCoordinator exposes CladeDB's distributed HLC clock, range routing,
// 1-RTT single-shard execution, durable cross-shard 2PC + crash recovery,
// distributed DEC128 scatter-gather analytics, and physical replication slot
// telemetry without leaking internal/ packages.
type ClusterCoordinator interface {
	ShardRouter
	NowHLC() HLCTimestamp
	UpdateHLC(remote HLCTimestamp) (HLCTimestamp, error)
	ExecuteSingleShard(ctx context.Context, key []byte, req ExtDLIRequest) (ExtDLIResponse, ShardID, HLCTimestamp, error)
	ExecuteMultiShard2PC(ctx context.Context, req TwoPCRequest) (TwoPCResult, error)
	PrepareOnly2PC(ctx context.Context, req TwoPCRequest) (TwoPCResult, error)
	PrepareAndDecideCommit2PC(ctx context.Context, req TwoPCRequest) (TwoPCResult, error)
	RecoverInDoubtTransactions(ctx context.Context) (TwoPCRecoveryReport, error)
	ScatterAnalyzeDec128(ctx context.Context, req *dli.AnalyzeRequest, startKey, endKey []byte) (*dli.AnalyzeResponse, HLCTimestamp, error)
	ReplicationSlots(shardID ShardID) ([]ReplicationSlotStatus, error)
	Close() error
}

// NetworkedShardInfo summarizes live consensus, 2PC, replication, and QUIC
// transport metadata for one shard in a networked multi-node cluster.
type NetworkedShardInfo struct {
	NodeID           string                  `json:"node_id"`
	ShardID          ShardID                 `json:"shard_id"`
	ListenAddr       string                  `json:"listen_addr"`
	ClientAddr       string                  `json:"client_addr,omitempty"`
	Role             string                  `json:"role"`
	LeaderID         string                  `json:"leader_id"`
	RaftTerm         uint64                  `json:"raft_term"`
	CommitIndex      uint64                  `json:"commit_index"`
	LastApplied      uint64                  `json:"last_applied"`
	SnapshotIndex    uint64                  `json:"snapshot_index"`
	InDoubtCount     int                     `json:"in_doubt_count"`
	ActiveLocks      int                     `json:"active_locks"`
	Range            ShardRange              `json:"range"`
	ReplicationSlots []ReplicationSlotStatus `json:"replication_slots,omitempty"`
}

// NetworkedClusterStatus aggregates live topology, peer QUIC endpoints,
// per-shard Raft/2PC state, and DecisionLedger counts across a networked cluster.
type NetworkedClusterStatus struct {
	NodeID          string               `json:"node_id"`
	ListenAddr      string               `json:"listen_addr"`
	DirectoryEpoch  uint64               `json:"directory_epoch"`
	Peers           map[string]string    `json:"peers,omitempty"`
	Shards          []NetworkedShardInfo `json:"shards"`
	RPCsSent        uint64               `json:"rpcs_sent"`
	RPCsReceived    uint64               `json:"rpcs_received"`
	PooledConns     int                  `json:"pooled_conns"`
	LedgerCommitted int                  `json:"ledger_committed"`
	LedgerAborted   int                  `json:"ledger_aborted"`
	LedgerOpen      int                  `json:"ledger_open"`
}

// ShardAdminRequest is the JSON control payload exchanged over the
// ShardAdminExtProtocol ("cladedb-shard-admin/1") extension stream.
type ShardAdminRequest struct {
	Action       string  `json:"action"` // "list" | "route" | "split" | "2pc-status" | "recover" | "slots"
	ShardID      ShardID `json:"shard_id,omitempty"`
	HasShardID   bool    `json:"has_shard_id,omitempty"`
	NewShardID   ShardID `json:"new_shard_id,omitempty"`
	Key          string  `json:"key,omitempty"`
	KeyHex       string  `json:"key_hex,omitempty"`
	SplitKey     string  `json:"split_key,omitempty"`
	SplitKeyHex  string  `json:"split_key_hex,omitempty"`
	TargetNodeID string  `json:"target_node_id,omitempty"`
}

// ShardAdmin2PCShard summarizes per-shard 2PC prepare lock & in-doubt state.
type ShardAdmin2PCShard struct {
	ShardID      ShardID  `json:"shard_id"`
	NodeID       string   `json:"node_id,omitempty"`
	InDoubtCount int      `json:"in_doubt_count"`
	ActiveLocks  int      `json:"active_locks"`
	InDoubtTxIDs []uint64 `json:"in_doubt_tx_ids,omitempty"`
}

// ShardAdmin2PCStatus reports cluster-wide 2PC coordinator DecisionLedger
// counters and per-shard PrepareWAL in-doubt status.
type ShardAdmin2PCStatus struct {
	DirectoryEpoch   uint64               `json:"directory_epoch"`
	LedgerLive       int                  `json:"ledger_live"`
	LedgerOpen       int                  `json:"ledger_open"`
	LedgerCommitted  int                  `json:"ledger_committed"`
	LedgerAborted    int                  `json:"ledger_aborted"`
	LedgerFsyncs     uint64               `json:"ledger_fsyncs"`
	LedgerFileBytes  int64                `json:"ledger_file_bytes"`
	TotalInDoubt     int                  `json:"total_in_doubt"`
	TotalActiveLocks int                  `json:"total_active_locks"`
	Shards           []ShardAdmin2PCShard `json:"shards"`
}

// ShardAdminRouteResult reports the ShardDirectory routing decision for a key.
type ShardAdminRouteResult struct {
	Key    string     `json:"key,omitempty"`
	KeyHex string     `json:"key_hex"`
	Epoch  uint64     `json:"epoch"`
	Range  ShardRange `json:"range"`
}

// ShardAdminSlotsResult reports physical-redo replication slots by shard.
type ShardAdminSlotsResult struct {
	DirectoryEpoch uint64                             `json:"directory_epoch"`
	SlotsByShard   map[ShardID][]ReplicationSlotStatus `json:"slots_by_shard"`
}

// ShardAdminResponse is the JSON reply envelope for ShardAdminExtProtocol.
type ShardAdminResponse struct {
	OK        bool                    `json:"ok"`
	Error     string                  `json:"error,omitempty"`
	Status    *NetworkedClusterStatus `json:"status,omitempty"`
	Route     *ShardAdminRouteResult  `json:"route,omitempty"`
	Split     *ShardSplitResult       `json:"split,omitempty"`
	TwoPC     *ShardAdmin2PCStatus    `json:"two_pc,omitempty"`
	Recovery  *TwoPCRecoveryReport    `json:"recovery,omitempty"`
	Slots     *ShardAdminSlotsResult  `json:"slots,omitempty"`
}
