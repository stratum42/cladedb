// Copyright 2026 The CladeDB Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package dli

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

// Verb identifies a DL/I, Smart Large Object, transaction, or analytics call.
type Verb string

const (
	VerbGU      Verb = "GU"
	VerbGN      Verb = "GN"
	VerbGNP     Verb = "GNP"
	VerbGHU     Verb = "GHU"
	VerbGHN     Verb = "GHN"
	VerbGHNP    Verb = "GHNP"
	VerbISRT    Verb = "ISRT"
	VerbREPL    Verb = "REPL"
	VerbDLET    Verb = "DLET"
	VerbSYNC    Verb = "SYNC"
	VerbROLB    Verb = "ROLB"
	VerbLOOpen  Verb = "LO_OPEN"
	VerbLORead  Verb = "LO_READ"
	VerbLOWrite Verb = "LO_WRITE"
	VerbLOStat  Verb = "LO_STAT"
	VerbAnalyze Verb = "ANALYZE"
)

// ParseVerb parses a DL/I verb case-insensitively, accepting both underscore
// and compact forms for Smart Large Object verbs (e.g. LO_OPEN or LOOPEN).
func ParseVerb(s string) (Verb, error) {
	u := strings.ToUpper(strings.TrimSpace(s))
	switch u {
	case "GU":
		return VerbGU, nil
	case "GN":
		return VerbGN, nil
	case "GNP":
		return VerbGNP, nil
	case "GHU":
		return VerbGHU, nil
	case "GHN":
		return VerbGHN, nil
	case "GHNP":
		return VerbGHNP, nil
	case "ISRT":
		return VerbISRT, nil
	case "REPL":
		return VerbREPL, nil
	case "DLET":
		return VerbDLET, nil
	case "SYNC":
		return VerbSYNC, nil
	case "ROLB":
		return VerbROLB, nil
	case "LO_OPEN", "LOOPEN":
		return VerbLOOpen, nil
	case "LO_READ", "LOREAD":
		return VerbLORead, nil
	case "LO_WRITE", "LOWRITE":
		return VerbLOWrite, nil
	case "LO_STAT", "LOSTAT":
		return VerbLOStat, nil
	case "ANALYZE":
		return VerbAnalyze, nil
	default:
		return "", fmt.Errorf("dli: unknown verb %q", s)
	}
}

// Valid reports whether v is a recognized DL/I verb.
func (v Verb) Valid() bool {
	switch v {
	case VerbGU, VerbGN, VerbGNP, VerbGHU, VerbGHN, VerbGHNP,
		VerbISRT, VerbREPL, VerbDLET, VerbSYNC, VerbROLB,
		VerbLOOpen, VerbLORead, VerbLOWrite, VerbLOStat, VerbAnalyze:
		return true
	default:
		return false
	}
}

// IsGet reports whether v is a segment retrieval verb (GU/GN/GNP/GHU/GHN/GHNP).
func (v Verb) IsGet() bool {
	switch v {
	case VerbGU, VerbGN, VerbGNP, VerbGHU, VerbGHN, VerbGHNP:
		return true
	default:
		return false
	}
}

// IsHold reports whether v acquires a Get-Hold lock on the retrieved segment.
func (v Verb) IsHold() bool {
	switch v {
	case VerbGHU, VerbGHN, VerbGHNP:
		return true
	default:
		return false
	}
}

// IsMutating reports whether v modifies stored segment or SBLOB state.
func (v Verb) IsMutating() bool {
	switch v {
	case VerbISRT, VerbREPL, VerbDLET, VerbLOWrite:
		return true
	default:
		return false
	}
}

// RequiredProcOpt returns the PROCOPT character ('G', 'I', 'R', 'D') required
// for segment-level calls, or 0 for transaction/control verbs.
func (v Verb) RequiredProcOpt() byte {
	switch v {
	case VerbGU, VerbGN, VerbGNP, VerbGHU, VerbGHN, VerbGHNP, VerbAnalyze, VerbLORead, VerbLOStat:
		return 'G'
	case VerbISRT:
		return 'I'
	case VerbREPL, VerbLOWrite:
		return 'R'
	case VerbDLET:
		return 'D'
	default:
		return 0
	}
}

// CmdCode is a bitmask of DL/I SSA command codes (*D, *F, *L, *U, *V, *N, *Q).
type CmdCode uint16

const (
	CmdNone        CmdCode = 0
	CmdPathCall    CmdCode = 1 << iota // *D: Path call (retrieve/insert full path)
	CmdFirst                           // *F: First occurrence under parent
	CmdLast                            // *L: Last occurrence under parent
	CmdPinLevel                        // *U: Maintain parentage/position at this level
	CmdPinAll                          // *V: Maintain parentage/position at this and all higher levels
	CmdReplaceSkip                     // *N: Skip replacing this segment in a path REPL
	CmdReserve                         // *Q: Reserve / enqueue segment lock
)

// Has reports whether all bits in flag are set in c.
func (c CmdCode) Has(flag CmdCode) bool {
	return c&flag == flag
}

// String formats the command code bitmask in canonical DL/I *<letters> form.
func (c CmdCode) String() string {
	if c == CmdNone {
		return ""
	}
	var b strings.Builder
	b.WriteByte('*')
	if c.Has(CmdPathCall) {
		b.WriteByte('D')
	}
	if c.Has(CmdFirst) {
		b.WriteByte('F')
	}
	if c.Has(CmdLast) {
		b.WriteByte('L')
	}
	if c.Has(CmdPinLevel) {
		b.WriteByte('U')
	}
	if c.Has(CmdPinAll) {
		b.WriteByte('V')
	}
	if c.Has(CmdReplaceSkip) {
		b.WriteByte('N')
	}
	if c.Has(CmdReserve) {
		b.WriteByte('Q')
	}
	return b.String()
}

// ParseCmdCodes parses a sequence of DL/I command letters (with or without leading '*').
func ParseCmdCodes(s string) (CmdCode, error) {
	if s == "" {
		return CmdNone, nil
	}
	if s[0] == '*' {
		s = s[1:]
	}
	if s == "" {
		return CmdNone, errors.New("dli: empty command code after '*'")
	}
	var c CmdCode
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case 'D', 'd':
			c |= CmdPathCall
		case 'F', 'f':
			c |= CmdFirst
		case 'L', 'l':
			c |= CmdLast
		case 'U', 'u':
			c |= CmdPinLevel
		case 'V', 'v':
			c |= CmdPinAll
		case 'N', 'n':
			c |= CmdReplaceSkip
		case 'Q', 'q':
			c |= CmdReserve
		default:
			return CmdNone, fmt.Errorf("dli: unknown SSA command code %q", s[i])
		}
	}
	return c, nil
}

// RIDSize is the serialized byte size of a physical Format v2 RID.
const RIDSize = 12

// RID is a compact 12-byte physical record identifier locating a slotted page
// record inside a storage area with full 64-bit PageID addressing.
type RID struct {
	AreaID  uint16
	PageID  uint64
	SlotIdx uint16
}

// IsZero reports whether r is the unset zero RID.
func (r RID) IsZero() bool {
	return r.AreaID == 0 && r.PageID == 0 && r.SlotIdx == 0
}

// Marshal12 serializes r into canonical 12-byte little-endian layout:
// AreaID [0:2], PageID [2:10], SlotIdx [10:12].
func (r RID) Marshal12() [12]byte {
	var b [12]byte
	binary.LittleEndian.PutUint16(b[0:2], r.AreaID)
	binary.LittleEndian.PutUint64(b[2:10], r.PageID)
	binary.LittleEndian.PutUint16(b[10:12], r.SlotIdx)
	return b
}

// MarshalBE12 serializes r into 12-byte big-endian layout whose unsigned byte
// lexicographic order matches (AreaID, PageID, SlotIdx) ascending order.
func (r RID) MarshalBE12() [12]byte {
	var b [12]byte
	binary.BigEndian.PutUint16(b[0:2], r.AreaID)
	binary.BigEndian.PutUint64(b[2:10], r.PageID)
	binary.BigEndian.PutUint16(b[10:12], r.SlotIdx)
	return b
}

// Unmarshal12 decodes canonical 12-byte little-endian bytes into r.
func (r *RID) Unmarshal12(b []byte) error {
	if len(b) < RIDSize {
		return fmt.Errorf("dli: RID buffer too short (%d < %d)", len(b), RIDSize)
	}
	r.AreaID = binary.LittleEndian.Uint16(b[0:2])
	r.PageID = binary.LittleEndian.Uint64(b[2:10])
	r.SlotIdx = binary.LittleEndian.Uint16(b[10:12])
	return nil
}

// UnmarshalRID12 decodes canonical 12-byte little-endian bytes into a RID.
func UnmarshalRID12(b []byte) (RID, error) {
	var r RID
	err := r.Unmarshal12(b)
	return r, err
}

// Compare orders two RIDs by (AreaID, PageID, SlotIdx).
func (r RID) Compare(o RID) int {
	if r.AreaID != o.AreaID {
		if r.AreaID < o.AreaID {
			return -1
		}
		return 1
	}
	if r.PageID != o.PageID {
		if r.PageID < o.PageID {
			return -1
		}
		return 1
	}
	if r.SlotIdx != o.SlotIdx {
		if r.SlotIdx < o.SlotIdx {
			return -1
		}
		return 1
	}
	return 0
}

func (r RID) String() string {
	return fmt.Sprintf("rid(%d:%d:%d)", r.AreaID, r.PageID, r.SlotIdx)
}

// LOHandleSize is the exact serialized wire size of an LOHandle.
const LOHandleSize = 24

// LOHandle is a fixed 24-byte Smart Large Object (SBLOB) handle stored inline
// inside segment records and referencing immutable/versioned extents in an sbspace.
type LOHandle struct {
	SpaceID uint16
	Flags   uint16
	Gen     uint32
	OID     uint64
	Size    uint64
}

// IsZero reports whether h is an empty/unset Smart Large Object handle.
func (h LOHandle) IsZero() bool {
	return h.SpaceID == 0 && h.Flags == 0 && h.Gen == 0 && h.OID == 0 && h.Size == 0
}

// Marshal24 serializes h into canonical 24-byte little-endian format:
// SpaceID [0:2], Flags [2:4], Gen [4:8], OID [8:16], Size [16:24].
func (h LOHandle) Marshal24() [24]byte {
	var b [24]byte
	binary.LittleEndian.PutUint16(b[0:2], h.SpaceID)
	binary.LittleEndian.PutUint16(b[2:4], h.Flags)
	binary.LittleEndian.PutUint32(b[4:8], h.Gen)
	binary.LittleEndian.PutUint64(b[8:16], h.OID)
	binary.LittleEndian.PutUint64(b[16:24], h.Size)
	return b
}

// Unmarshal24 decodes canonical 24-byte little-endian bytes into h.
func (h *LOHandle) Unmarshal24(b []byte) error {
	if len(b) < LOHandleSize {
		return fmt.Errorf("dli: LOHandle buffer too short (%d < %d)", len(b), LOHandleSize)
	}
	h.SpaceID = binary.LittleEndian.Uint16(b[0:2])
	h.Flags = binary.LittleEndian.Uint16(b[2:4])
	h.Gen = binary.LittleEndian.Uint32(b[4:8])
	h.OID = binary.LittleEndian.Uint64(b[8:16])
	h.Size = binary.LittleEndian.Uint64(b[16:24])
	return nil
}

// UnmarshalLOHandle24 decodes 24 canonical little-endian bytes into an LOHandle.
func UnmarshalLOHandle24(b []byte) (LOHandle, error) {
	var h LOHandle
	err := h.Unmarshal24(b)
	return h, err
}

func (h LOHandle) String() string {
	return fmt.Sprintf("lo(space=%d oid=%d gen=%d size=%d flags=0x%x)", h.SpaceID, h.OID, h.Gen, h.Size, h.Flags)
}

// LinkPtrSize is the exact serialized wire size of a Format v2 LinkPtr.
const LinkPtrSize = 20

// LinkPtr is a fixed 20-byte cross-tree logical pointer stored inline in a
// segment record to directly target another tree's segment occurrence.
type LinkPtr struct {
	TreeID    uint16
	SegID     uint16
	Flags     uint32
	TargetRID RID
}

// IsZero reports whether p is an unset logical pointer.
func (p LinkPtr) IsZero() bool {
	return p.TreeID == 0 && p.SegID == 0 && p.Flags == 0 && p.TargetRID.IsZero()
}

// Marshal20 serializes p into canonical 20-byte little-endian format:
// TreeID [0:2], SegID [2:4], Flags [4:8], TargetRID [8:20].
func (p LinkPtr) Marshal20() [20]byte {
	var b [20]byte
	binary.LittleEndian.PutUint16(b[0:2], p.TreeID)
	binary.LittleEndian.PutUint16(b[2:4], p.SegID)
	binary.LittleEndian.PutUint32(b[4:8], p.Flags)
	ridBytes := p.TargetRID.Marshal12()
	copy(b[8:20], ridBytes[:])
	return b
}

// Unmarshal20 decodes canonical 20-byte little-endian bytes into p.
func (p *LinkPtr) Unmarshal20(b []byte) error {
	if len(b) < LinkPtrSize {
		return fmt.Errorf("dli: LinkPtr buffer too short (%d < %d)", len(b), LinkPtrSize)
	}
	p.TreeID = binary.LittleEndian.Uint16(b[0:2])
	p.SegID = binary.LittleEndian.Uint16(b[2:4])
	p.Flags = binary.LittleEndian.Uint32(b[4:8])
	return p.TargetRID.Unmarshal12(b[8:20])
}

// UnmarshalLinkPtr20 decodes 20 canonical little-endian bytes into a LinkPtr.
func UnmarshalLinkPtr20(b []byte) (LinkPtr, error) {
	var p LinkPtr
	err := p.Unmarshal20(b)
	return p, err
}

func (p LinkPtr) String() string {
	return fmt.Sprintf("link(tree=%d seg=%d target=%s flags=0x%x)", p.TreeID, p.SegID, p.TargetRID, p.Flags)
}

// SegmentData holds a retrieved or submitted segment occurrence along with its
// physical RID, schema generation, raw encoded bytes, and decoded field map.
type SegmentData struct {
	Segment   string
	RID       RID
	SchemaGen uint16
	Raw       []byte
	Fields    map[string]any
}

// ExecTrace captures per-call execution telemetry across storage, index, and
// Extension layers.
type ExecTrace struct {
	PagesRead    uint32
	RAAHits      uint32
	OverflowHops uint32
	IndexUsed    string
	BladeUsed    string
	LatencyNS    uint64
	Isolation    string
}

// CallRequest represents a single DL/I or Smart Large Object operation request.
type CallRequest struct {
	Verb       Verb
	ViewName   string
	TxID       uint64
	SSAs       []SSA
	Segment    string
	Fields     map[string]any
	Raw        []byte
	PathData   []SegmentData
	LOHandle   *LOHandle
	LOOffset   int64
	LOLength   int
	LOData     []byte
	LOSpace    string
	LOFlags    uint16
	FollowLink string
	// Limit optionally caps the number of visible index matches materialized by
	// an index-backed GN scan (0 = unbounded).
	Limit int
}

// CallResponse carries the outcome of a DL/I or Smart Large Object call.
// Single-segment calls populate Segment; *D path calls populate Path (and
// optionally set Segment to the leaf segment).
type CallResponse struct {
	Status   StatusCode
	Message  string
	TxID     uint64
	Segment  *SegmentData
	Path     []SegmentData
	LOHandle *LOHandle
	LOData   []byte
	Trace    ExecTrace
}

// AnalyzeOp identifies an Analytics Virtual Processor operation.
type AnalyzeOp string

const (
	OpSum         AnalyzeOp = "SUM"
	OpDot         AnalyzeOp = "DOT"
	OpMin         AnalyzeOp = "MIN"
	OpMax         AnalyzeOp = "MAX"
	OpAvg         AnalyzeOp = "AVG"
	OpCount       AnalyzeOp = "COUNT"
	OpFilterCount AnalyzeOp = "FILTER_COUNT"
	OpTopKDotI8   AnalyzeOp = "TOPK_DOT_I8"
)

// TopKHit represents one ranked match returned by OpTopKDotI8.
type TopKHit struct {
	RID      RID
	Key      string
	Score    int64
	ScoreF64 float64
	Fields   map[string]any
}

// GroupAgg stores aggregated metrics for a single GroupBy bucket.
type GroupAgg struct {
	Key       string
	Count     uint64
	SumDec128 Dec128
	SumF64    float64
	MinF64    float64
	MaxF64    float64
	AvgF64    float64
	SumI64    int64
}

// AnalyzeRequest defines an analytical aggregation or vector top-K scan
// executed directly over raw buffer-pool segment pages by the Analytics VP.
type AnalyzeRequest struct {
	Op           AnalyzeOp
	ViewName     string
	Segment      string
	Field        string
	FieldB       string
	GroupByField string
	QueryVecI8   []int8
	TopK         int
	Filter       *QualExpr
	VerifyParity bool
	TxID         uint64
}

// AnalyzeResponse carries the results and parity proof of an AnalyzeRequest.
type AnalyzeResponse struct {
	Status         StatusCode
	Message        string
	Count          uint64
	SumDec128      Dec128
	SumF64         float64
	MinF64         float64
	MaxF64         float64
	AvgF64         float64
	SumI64         int64
	TopK           []TopKHit
	Groups         map[string]GroupAgg
	Backend        string
	ParityVerified bool
	ParitySHA256   string
	LatencyNS      uint64
	PagesScanned   uint32
}
