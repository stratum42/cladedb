// Copyright 2026 The CladeDB Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ext

import (
	"time"

	"github.com/stratum42/cladedb/pkg/schema"
)

// SchemaAssembleOptions configures mathematical schema induction and live
// empirical fixed-point verification over representative domain seed data.
type SchemaAssembleOptions struct {
	Domain                 string  `json:"domain,omitempty"`
	RootName               string  `json:"root_name,omitempty"`
	Profile                string  `json:"profile,omitempty"`
	PageSize               int     `json:"page_size,omitempty"`
	MaxPageSize            int     `json:"max_page_size,omitempty"`
	MaxIterations          int     `json:"max_iterations,omitempty"`
	Delta                  float64 `json:"delta,omitempty"`
	TargetOccupancy        float64 `json:"target_occupancy,omitempty"`
	BlobPeelThresholdBytes int     `json:"blob_peel_threshold_bytes,omitempty"`
	ExpectedRoots          int     `json:"expected_roots,omitempty"`
	RangeScanPct           float64 `json:"range_scan_pct,omitempty"`
	SkipEmpirical          bool    `json:"skip_empirical,omitempty"`
}

// Quantiles holds empirical distribution summary statistics.
type Quantiles struct {
	Min      float64 `json:"min"`
	P50      float64 `json:"p50"`
	P95      float64 `json:"p95"`
	P99      float64 `json:"p99"`
	Max      float64 `json:"max"`
	Mean     float64 `json:"mean"`
	Variance float64 `json:"variance"`
}

// IntervalIndexSpec describes an empirical [lo, hi] attribute pair flagged for
// interval stabbing index acceleration.
type IntervalIndexSpec struct {
	Name            string  `json:"name"`
	LowField        string  `json:"low_field"`
	HighField       string  `json:"high_field"`
	Engine          string  `json:"engine"`
	ValidOrderRatio float64 `json:"valid_order_ratio"`
}

// CompressionGateReport records the measured page compression probe result
// against CladeDB's 12.5% shrink law.
type CompressionGateReport struct {
	Codec           string  `json:"codec"` // "deflate_hw" | "none"
	RawBytes        uint32  `json:"raw_bytes"`
	CompressedBytes uint32  `json:"compressed_bytes"`
	ShrinkRatio     float64 `json:"shrink_ratio"`
	ShrinkLawPassed bool    `json:"shrink_law_passed"`
	RoundTripOK     bool    `json:"round_trip_ok"`
}

// KnapsackStep records one marginal-benefit physical rewrite step taken during
// chance-constrained RAA packing or empirical fixed-point refinement.
type KnapsackStep struct {
	Tree        string  `json:"tree"`
	Action      string  `json:"action"`
	Target      string  `json:"target"`
	BytesFreed  float64 `json:"bytes_freed"`
	DeltaIOCost float64 `json:"delta_io_cost"`
	Phi         float64 `json:"phi"`
	Q95Before   float64 `json:"q95_before"`
	Q95After    float64 `json:"q95_after"`
	Reason      string  `json:"reason"`
}

// ArborescenceEdge records one ownership edge chosen by maximum-weight
// spanning arborescence topology induction.
type ArborescenceEdge struct {
	ParentEntity      string  `json:"parent_entity"`
	ChildEntity       string  `json:"child_entity"`
	ForeignKeyField   string  `json:"foreign_key_field"`
	MutualInformation float64 `json:"mutual_information"`
	CoverageRatio     float64 `json:"coverage_ratio"`
	OverflowPenalty   float64 `json:"overflow_penalty"`
	Weight            float64 `json:"weight"`
}

// SchemaAuditFinding reports one static physical-design finding against
// CladeDB's hierarchical layout laws.
type SchemaAuditFinding struct {
	Code       string `json:"code"`
	Severity   string `json:"severity"` // "error" | "warning" | "info"
	Law        string `json:"law"`
	Tree       string `json:"tree,omitempty"`
	Segment    string `json:"segment,omitempty"`
	Field      string `json:"field,omitempty"`
	View       string `json:"view,omitempty"`
	Message    string `json:"message"`
	Suggestion string `json:"suggestion"`
}

// EmpiricalLocalityMetrics holds live execution telemetry collected from an
// isolated CladeDB engine loaded with the actual seed records.
type EmpiricalLocalityMetrics struct {
	SeededRoots         int      `json:"seeded_roots"`
	SeededChildren      int      `json:"seeded_children"`
	BlobsWritten        int      `json:"blobs_written"`
	BlobBytesWritten    uint64   `json:"blob_bytes_written"`
	LinksPopulated      int      `json:"links_populated"`
	QueriesExecuted     int      `json:"queries_executed"`
	RootAvgPagesRead    float64  `json:"root_avg_pages_read"`
	PathAvgPagesRead    float64  `json:"path_avg_pages_read"`
	AvgPagesRead        float64  `json:"avg_pages_read"`
	MaxPagesRead        uint32   `json:"max_pages_read"`
	AvgOverflowHops     float64  `json:"avg_overflow_hops"`
	MaxOverflowHops     uint32   `json:"max_overflow_hops"`
	ServerOverflowPages uint32   `json:"server_overflow_pages"`
	ServerOverflowHops  uint64   `json:"server_overflow_hops"`
	RAAHitRatePct       float64  `json:"raa_hit_rate_pct"`
	AvgLatencyUS        float64  `json:"avg_latency_us"`
	P99LatencyUS        float64  `json:"p99_latency_us"`
	HTAPVerified        bool     `json:"htap_verified"`
	HTAPField           string   `json:"htap_field,omitempty"`
	HTAPBackend         string   `json:"htap_backend,omitempty"`
	HTAPParitySHA256    string   `json:"htap_parity_sha256,omitempty"`
	PIIMaskingVerified  bool     `json:"pii_masking_verified"`
	OverflowingTrees    []string `json:"overflowing_trees,omitempty"`
	OverflowingSegments []string `json:"overflowing_segments,omitempty"`
}

// InducedField describes one physical field inside an induced segment.
type InducedField struct {
	Name            string           `json:"name"`
	SourceName      string           `json:"source_name"`
	Type            schema.FieldType `json:"type"`
	Length          int              `json:"length,omitempty"`
	Space           string           `json:"space,omitempty"`
	NotNull         bool             `json:"not_null"`
	Sensitive       bool             `json:"sensitive"`
	SensitiveReason string           `json:"sensitive_reason,omitempty"`
	PeeledToSBlob   bool             `json:"peeled_to_sblob"`
	PeelReason      string           `json:"peel_reason,omitempty"`
	IsSynthetic     bool             `json:"is_synthetic,omitempty"`
	IsForeignKey    bool             `json:"is_foreign_key,omitempty"`
	FKTargetEntity  string           `json:"fk_target_entity,omitempty"`
	FKTargetField   string           `json:"fk_target_field,omitempty"`
	P95Bytes        float64          `json:"p95_bytes"`
	MeanBytes       float64          `json:"mean_bytes"`
	DedupRatio      float64          `json:"dedup_ratio"`
}

// InducedEdgeLink describes a cross-tree logical LINK declaration.
type InducedEdgeLink struct {
	Name          string   `json:"name"`
	SourceTree    string   `json:"source_tree"`
	SourceSegment string   `json:"source_segment"`
	TargetTree    string   `json:"target_tree"`
	TargetSegment string   `json:"target_segment"`
	ByFields      []string `json:"by_fields"`
	Direction     string   `json:"direction"`
	OnDelete      string   `json:"on_delete"`
	Reason        string   `json:"reason"`
}

// InducedSegment describes one physical segment inside an induced TREE.
type InducedSegment struct {
	Name             string              `json:"name"`
	SourceEntity     string              `json:"source_entity"`
	Parent           string              `json:"parent,omitempty"`
	ParentEntity     string              `json:"parent_entity,omitempty"`
	KeyFields        []string            `json:"key_fields"`
	KeyUnique        bool                `json:"key_unique"`
	Storage          schema.StorageKind  `json:"storage,omitempty"`
	IsVerticalDetail bool                `json:"is_vertical_detail,omitempty"`
	Fields           []InducedField      `json:"fields"`
	Links            []InducedEdgeLink   `json:"links,omitempty"`
	IntervalIndexes  []IntervalIndexSpec `json:"interval_indexes,omitempty"`
	P50Fanout        float64             `json:"p50_fanout"`
	P95Fanout        float64             `json:"p95_fanout"`
	P99Fanout        float64             `json:"p99_fanout"`
	EstRecordBytes   float64             `json:"est_record_bytes"`
	MonotonicAppend  bool                `json:"monotonic_append"`
	MonotonicField   string              `json:"monotonic_field,omitempty"`
}

// InducedTree describes one physical CladeDB TREE and its dual least-privilege VIEWs.
type InducedTree struct {
	Name               string           `json:"name"`
	RootEntity         string           `json:"root_entity"`
	Role               string           `json:"role"` // "primary" | "taxonomy" | "sibling"
	Org                schema.TreeOrg   `json:"org"`
	Space              string           `json:"space"`
	Areas              uint16           `json:"areas"`
	RecommendedAnchors int              `json:"recommended_anchors"`
	Segments           []InducedSegment `json:"segments"`
	BIViewName         string           `json:"bi_view_name"`
	OpsViewName        string           `json:"ops_view_name"`
	SubtreeBytes       Quantiles        `json:"subtree_bytes"`
	EffectiveRAABudget int              `json:"effective_raa_budget"`
	FitsSingleRAAPage  bool             `json:"fits_single_raa_page"`
}

// InducedTaxonomy records the MDL factorization evaluation for a candidate
// shared reference or taxonomy entity.
type InducedTaxonomy struct {
	Entity             string   `json:"entity"`
	TreeName           string   `json:"tree_name,omitempty"`
	KeyFields          []string `json:"key_fields"`
	ReferencesM        int      `json:"references_m"`
	DistinctD          int      `json:"distinct_d"`
	SharingRatio       float64  `json:"sharing_ratio"`
	ThresholdRatio     float64  `json:"threshold_ratio"`
	AvgPayloadBytes    float64  `json:"avg_payload_bytes"`
	AvgKeyBytes        float64  `json:"avg_key_bytes"`
	EdgeCostBytes      float64  `json:"edge_cost_bytes"`
	PayloadEntropy     float64  `json:"payload_entropy"`
	ConditionalEntropy float64  `json:"conditional_entropy"`
	EntropyGuardLimit  float64  `json:"entropy_guard_limit"`
	MDLSavingBytes     float64  `json:"mdl_saving_bytes"`
	Factored           bool     `json:"factored"`
	Reason             string   `json:"reason"`
}

// IterationTrace captures the full auditable provenance of one iteration of
// the closed-loop empirical fixed-point prover.
type IterationTrace struct {
	Iteration      int                       `json:"iteration"`
	Rationale      string                    `json:"rationale"`
	RewriteApplied string                    `json:"rewrite_applied,omitempty"`
	PageSize       int                       `json:"page_size"`
	AuditScore     int                       `json:"audit_score"`
	AuditGrade     string                    `json:"audit_grade"`
	AuditFindings  []SchemaAuditFinding      `json:"audit_findings,omitempty"`
	Empirical      *EmpiricalLocalityMetrics `json:"empirical,omitempty"`
	Converged      bool                      `json:"converged"`
	DDL            string                    `json:"ddl"`
}

// SchemaAssembleReport is the complete public DTO returned by CladeDB's
// self-assembling schema engine across Go SDK, CLI, and MCP surfaces.
type SchemaAssembleReport struct {
	Converged           bool                      `json:"converged"`
	PassedLocalityGate  bool                      `json:"passed_locality_gate"`
	GateCriteria        string                    `json:"gate_criteria"`
	Domain              string                    `json:"domain,omitempty"`
	SeedName            string                    `json:"seed_name,omitempty"`
	SourceFormat        string                    `json:"source_format,omitempty"`
	TotalRecords        int                       `json:"total_records"`
	DDL                 string                    `json:"ddl"`
	DBSpaceName         string                    `json:"db_space_name,omitempty"`
	SBSpaceName         string                    `json:"sb_space_name,omitempty"`
	NeedsSBSpace        bool                      `json:"needs_sb_space"`
	PageSize            int                       `json:"page_size"`
	Profile             string                    `json:"profile,omitempty"`
	Compress            string                    `json:"compress,omitempty"`
	EffectiveBudget     int                       `json:"effective_budget"`
	Delta               float64                   `json:"delta,omitempty"`
	TargetOccupancy     float64                   `json:"target_occupancy,omitempty"`
	AuditScore          int                       `json:"audit_score"`
	AuditGrade          string                    `json:"audit_grade"`
	AuditFindings       []SchemaAuditFinding      `json:"audit_findings,omitempty"`
	RootAvgPagesRead    float64                   `json:"root_avg_pages_read"`
	PathAvgPagesRead    float64                   `json:"path_avg_pages_read,omitempty"`
	MaxOverflowHops     uint32                    `json:"max_overflow_hops"`
	ServerOverflowPages uint32                    `json:"server_overflow_pages"`
	RAAHitRatePct       float64                   `json:"raa_hit_rate_pct"`
	P99LatencyUS        float64                   `json:"p99_latency_us"`
	HTAPVerified        bool                      `json:"htap_verified"`
	PIIMaskingVerified  bool                      `json:"pii_masking_verified"`
	Empirical           *EmpiricalLocalityMetrics `json:"empirical,omitempty"`
	CompressionGate     CompressionGateReport     `json:"compression_gate"`
	Trees               []InducedTree             `json:"trees"`
	Taxonomies          []InducedTaxonomy         `json:"taxonomies,omitempty"`
	Links               []InducedEdgeLink         `json:"links,omitempty"`
	Arborescence        []ArborescenceEdge        `json:"arborescence,omitempty"`
	KnapsackSteps       []KnapsackStep            `json:"knapsack_steps,omitempty"`
	Iterations          []IterationTrace          `json:"iterations,omitempty"`
}

// DriftMetrics carries one live telemetry window observed from a running
// CladeDB deployment for drift evaluation against a Day-1 baseline.
type DriftMetrics struct {
	TreeName         string             `json:"tree_name,omitempty"`
	WindowQueries    uint64             `json:"window_queries"`
	OverflowQueries  uint64             `json:"overflow_queries"`
	MaxOverflowHops  uint32             `json:"max_overflow_hops"`
	RootAvgPagesRead float64            `json:"root_avg_pages_read"`
	RAAHitRatePct    float64            `json:"raa_hit_rate_pct"`
	SegmentP95Fanout map[string]float64 `json:"segment_p95_fanout,omitempty"`
	SegmentP95Bytes  map[string]float64 `json:"segment_p95_bytes,omitempty"`
}

// DriftReport captures the evaluation of one production telemetry window
// against the Day-1 induced baseline.
type DriftReport struct {
	Drifted              bool      `json:"drifted"`
	Reasons              []string  `json:"reasons,omitempty"`
	OverflowRate         float64   `json:"overflow_rate"`
	RootAvgPagesReadEWMA float64   `json:"root_avg_pages_read_ewma"`
	MaxFanoutGrowthRatio float64   `json:"max_fanout_growth_ratio"`
	MaxBytesGrowthRatio  float64   `json:"max_bytes_growth_ratio"`
	ObservedAt           time.Time `json:"observed_at"`
}

// SchemaDiffItem describes one structural or physical change between a Day-1
// baseline schema and an evolved target schema.
type SchemaDiffItem struct {
	Kind      string `json:"kind"`
	Tree      string `json:"tree"`
	Segment   string `json:"segment,omitempty"`
	Field     string `json:"field,omitempty"`
	Before    string `json:"before"`
	After     string `json:"after"`
	Rationale string `json:"rationale"`
}

// DriftConfig configures threshold triggers for live production drift detection.
type DriftConfig struct {
	EWMAAlpha                 float64 `json:"ewma_alpha,omitempty"`
	MaxOverflowRate           float64 `json:"max_overflow_rate,omitempty"`
	MaxRootAvgPagesRead       float64 `json:"max_root_avg_pages_read,omitempty"`
	MinRAAHitRatePct          float64 `json:"min_raa_hit_rate_pct,omitempty"`
	MaxFanoutGrowthRatio      float64 `json:"max_fanout_growth_ratio,omitempty"`
	MaxRecordBytesGrowthRatio float64 `json:"max_record_bytes_growth_ratio,omitempty"`
}

// ReorgPlan is a structured, machine-executable Online Reorganization
// specification emitted by DriftWatchdog alongside prose OLRSteps.
type ReorgPlan struct {
	TreeName          string         `json:"tree_name"`
	Area              string         `json:"area,omitempty"`
	AreaIDs           []uint16       `json:"area_ids,omitempty"`
	Table             string         `json:"table,omitempty"`
	Mode              string         `json:"mode"` // "online_reorg" | "shadow_tree_cutover" | "alter_tree_online" | "none"
	TargetOrg         schema.TreeOrg `json:"target_org,omitempty"`
	NewAnchors        uint32         `json:"new_anchors,omitempty"`
	NewAreas          uint16         `json:"new_areas,omitempty"`
	UORSize           int            `json:"uor_size,omitempty"`
	CompactTombstones bool           `json:"compact_tombstones"`
	TargetDDL         string         `json:"target_ddl,omitempty"`
	Executable        bool           `json:"executable"`
}

// DriftWatchdogConfig configures a live periodic DriftWatchdog loop on HostServer.
type DriftWatchdogConfig struct {
	Interval      time.Duration                                                              `json:"interval"`
	DriftConfig   DriftConfig                                                                `json:"drift_config"`
	Trees         []string                                                                   `json:"trees,omitempty"`
	AutoReorg     bool                                                                       `json:"auto_reorg"`
	Cooldown      time.Duration                                                              `json:"cooldown,omitempty"`
	OnDrift       func(treeName string, plan *EvolutionPlan, triggered bool, err error)      `json:"-"`
	MetricsSource func(treeName string) (DriftMetrics, bool)                                 `json:"-"`
}

// EvolutionPlan is a validated Online Reorganization (OLR) evolution plan
// emitted when live production drift breaches the Day-1 physical baseline.
type EvolutionPlan struct {
	Triggered      bool                  `json:"triggered"`
	Drift          DriftReport           `json:"drift"`
	BaselineDDL    string                `json:"baseline_ddl"`
	TargetDDL      string                `json:"target_ddl,omitempty"`
	Diff           []SchemaDiffItem      `json:"diff,omitempty"`
	OLRReady       bool                  `json:"olr_ready"`
	OLRMode        string                `json:"olr_mode"` // "online_reorg" | "shadow_tree_cutover" | "alter_tree_online" | "none"
	OLRSteps       []string              `json:"olr_steps,omitempty"`
	ReorgPlans     []ReorgPlan           `json:"reorg_plans,omitempty"`
	TargetAssemble *SchemaAssembleReport `json:"target_assemble,omitempty"`
}
