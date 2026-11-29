// Copyright 2026 The CladeDB Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ext

import (
	"context"
	"time"
)

// BackupFileSpec declares a persistent auxiliary file or directory owned by an
// extension inside the server's DataDir that must be captured, SHA-256 verified,
// optionally encrypted, and restored atomically alongside CladeDB core spaces
// during hot backup and Point-in-Time Recovery (PITR).
type BackupFileSpec struct {
	// RelPath is the path relative to the server's DataDir (e.g. "aux_edges.dat"
	// or "aux_vectors"). Paths escaping DataDir ("..") are rejected fail-closed.
	RelPath string `json:"rel_path"`
	// Kind is an optional manifest tag describing this auxiliary artifact
	// (defaults to "ext_aux" when empty).
	Kind string `json:"kind,omitempty"`
	// IsDir marks RelPath as a directory whose regular files are discovered
	// recursively in deterministic lexicographic order. Directories are also
	// detected automatically via stat.
	IsDir bool `json:"is_dir,omitempty"`
	// Optional allows the file or directory to be absent at backup time without
	// failing the snapshot (e.g. lazily-created auxiliary WAL or index files).
	Optional bool `json:"optional,omitempty"`
}

// BackupParticipant may optionally be implemented by an Extension (or its
// TxParticipant) to participate atomically in CladeDB hot backups and
// Point-in-Time Recovery (PITR).
type BackupParticipant interface {
	// BackupFiles returns the persistent auxiliary files and/or directories
	// under DataDir that must be included in the hot backup bundle.
	BackupFiles(ctx context.Context) ([]BackupFileSpec, error)
	// QuiesceForSnapshot flushes and pauses background writes to the extension's
	// auxiliary files so the hot backup captures a crash-consistent image. The
	// returned resume function is guaranteed to be called once snapshotting
	// completes (or on error).
	QuiesceForSnapshot(ctx context.Context) (resume func(), err error)
	// OnRestoreComplete is invoked after RestorePITR restores core spaces and
	// auxiliary extension files into dataDir so the extension can validate or
	// reopen its restored auxiliary state.
	OnRestoreComplete(ctx context.Context, dataDir string) error
}

// ReorgOptions configures a live Dual-Side (A <-> M) Online Reorganization
// triggered through HostServer or the live DriftWatchdog.
type ReorgOptions struct {
	TreeName          string        `json:"tree_name"`
	NewAnchors        uint32        `json:"new_anchors,omitempty"`
	NewRandomizer     string        `json:"new_randomizer,omitempty"`
	UORSize           int           `json:"uor_size,omitempty"`
	PaceInterval      time.Duration `json:"pace_interval,omitempty"`
	AreaIDs           []uint16      `json:"area_ids,omitempty"`
	CompactTombstones bool          `json:"compact_tombstones"`
}

// ReorgStatus summarizes the state and physical telemetry of an Online Reorganization.
type ReorgStatus struct {
	TreeName          string  `json:"tree_name"`
	ActiveSide        string  `json:"active_side"`
	ShadowSide        string  `json:"shadow_side"`
	Phase             string  `json:"phase"`
	RootsMoved        uint64  `json:"roots_moved"`
	RootsTotal        uint64  `json:"roots_total"`
	SegmentsMoved     uint64  `json:"segments_moved"`
	OverflowHopsAfter uint64  `json:"overflow_hops_after"`
	RAAHitRateAfter   float64 `json:"raa_hit_rate_after"`
	PagesReclaimed    uint64  `json:"pages_reclaimed"`
	DurationMS        float64 `json:"duration_ms"`
	Error             string  `json:"error,omitempty"`
}

// BackupSummary summarizes a completed verified hot backup created via HostServer.
type BackupSummary struct {
	BackupID   string `json:"backup_id"`
	StartLSN   uint64 `json:"start_lsn"`
	EndLSN     uint64 `json:"end_lsn"`
	FileCount  int    `json:"file_count"`
	TotalBytes uint64 `json:"total_bytes"`
	Encrypted  bool   `json:"encrypted"`
}
