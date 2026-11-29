// Copyright 2026 The CladeDB Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package dli

import (
	"errors"
	"testing"
)

func TestVerbsAndProcOpts(t *testing.T) {
	verbs := []struct {
		v        Verb
		raw      string
		isGet    bool
		isHold   bool
		mutating bool
		procOpt  byte
	}{
		{VerbGU, "gu", true, false, false, 'G'},
		{VerbGN, "GN", true, false, false, 'G'},
		{VerbGNP, "GNP", true, false, false, 'G'},
		{VerbGHU, "GHU", true, true, false, 'G'},
		{VerbGHN, "GHN", true, true, false, 'G'},
		{VerbGHNP, "GHNP", true, true, false, 'G'},
		{VerbISRT, "ISRT", false, false, true, 'I'},
		{VerbREPL, "REPL", false, false, true, 'R'},
		{VerbDLET, "DLET", false, false, true, 'D'},
		{VerbSYNC, "SYNC", false, false, false, 0},
		{VerbROLB, "ROLB", false, false, false, 0},
		{VerbLOOpen, "LOOPEN", false, false, false, 0},
		{VerbLORead, "LO_READ", false, false, false, 'G'},
		{VerbLOWrite, "LOWRITE", false, false, true, 'R'},
		{VerbLOStat, "LO_STAT", false, false, false, 'G'},
		{VerbAnalyze, "ANALYZE", false, false, false, 'G'},
	}
	for _, tc := range verbs {
		if !tc.v.Valid() {
			t.Fatalf("verb %q should be valid", tc.v)
		}
		parsed, err := ParseVerb(tc.raw)
		if err != nil || parsed != tc.v {
			t.Fatalf("ParseVerb(%q) = (%q, %v), want %q", tc.raw, parsed, err, tc.v)
		}
		if tc.v.IsGet() != tc.isGet || tc.v.IsHold() != tc.isHold || tc.v.IsMutating() != tc.mutating || tc.v.RequiredProcOpt() != tc.procOpt {
			t.Fatalf("verb %q traits mismatch", tc.v)
		}
	}
	if _, err := ParseVerb("NOPE"); err == nil {
		t.Fatalf("expected error for unknown verb")
	}
}

func TestStatusCodesAndErrors(t *testing.T) {
	all := []StatusCode{
		StatusOK, StatusGE, StatusGB, StatusGA, StatusGK,
		StatusII, StatusDJ, StatusDA, StatusAC, StatusAM,
		StatusFD, StatusLB, StatusLC, StatusAB, StatusAD,
	}
	for _, sc := range all {
		if sc.Description() == "" {
			t.Fatalf("status %q has empty description", sc)
		}
		if sc == StatusOK {
			if !sc.OK() || !sc.HasSegment() || sc.AsError() != nil || sc.String() != "OK" {
				t.Fatalf("StatusOK helpers mismatch")
			}
		} else {
			if sc.OK() || sc.AsError() == nil || sc.String() != string(sc) {
				t.Fatalf("non-OK status %q helpers mismatch", sc)
			}
		}
	}
	if !StatusGA.HasSegment() || !StatusGK.HasSegment() || StatusGE.HasSegment() {
		t.Fatalf("HasSegment semantics mismatch")
	}

	base := errors.New("lock cycle")
	err := WrapError(StatusFD, "tx 42 aborted", base)
	if !errors.Is(err, StatusFD) || !errors.Is(err, base) {
		t.Fatalf("WrapError matching failed: %v", err)
	}
	if StatusOf(err) != StatusFD {
		t.Fatalf("StatusOf = %q, want FD", StatusOf(err))
	}
	if StatusOf(nil) != StatusOK {
		t.Fatalf("StatusOf(nil) != StatusOK")
	}
}

func TestCmdCodes(t *testing.T) {
	all := CmdPathCall | CmdFirst | CmdLast | CmdPinLevel | CmdPinAll | CmdReplaceSkip | CmdReserve
	if got := all.String(); got != "*DFLUVNQ" {
		t.Fatalf("CmdCode.String() = %q, want *DFLUVNQ", got)
	}
	parsed, err := ParseCmdCodes("*dqf")
	if err != nil {
		t.Fatalf("ParseCmdCodes failed: %v", err)
	}
	want := CmdPathCall | CmdReserve | CmdFirst
	if parsed != want {
		t.Fatalf("ParseCmdCodes = %v, want %v", parsed, want)
	}
	if _, err := ParseCmdCodes("*Z"); err == nil {
		t.Fatalf("expected error for invalid command code *Z")
	}
}

func TestRIDLOHandleAndLinkPtrBinary(t *testing.T) {
	// RID v2: 12-byte exact packing with 64-bit PageID > 0xFFFFFFFF
	rid := RID{AreaID: 7, PageID: 0x00000123_456789AB, SlotIdx: 42}
	if rid.IsZero() {
		t.Fatalf("non-zero RID reported zero")
	}
	b12 := rid.Marshal12()
	if len(b12) != RIDSize || RIDSize != 12 {
		t.Fatalf("RID Marshal12 size = %d (RIDSize=%d), want 12", len(b12), RIDSize)
	}
	gotRID, err := UnmarshalRID12(b12[:])
	if err != nil || gotRID != rid {
		t.Fatalf("RID Marshal12 round-trip = (%+v, %v), want %+v", gotRID, err, rid)
	}
	if _, err := UnmarshalRID12(b12[:11]); err == nil {
		t.Fatalf("expected error for short RID buffer")
	}
	// Verify ordering across 64-bit PageIDs (including > 2^32).
	hiA := RID{AreaID: 1, PageID: (uint64(1) << 33) + 5, SlotIdx: 3}
	hiB := RID{AreaID: 1, PageID: (uint64(1) << 33) + 5, SlotIdx: 4}
	hiC := RID{AreaID: 1, PageID: (uint64(1) << 40) + 1, SlotIdx: 0}
	if hiA.Compare(hiB) >= 0 || hiB.Compare(hiC) >= 0 || hiC.Compare(hiA) <= 0 {
		t.Fatalf("RID.Compare ordering wrong for 64-bit PageIDs")
	}
	beA, beB, beC := hiA.MarshalBE12(), hiB.MarshalBE12(), hiC.MarshalBE12()
	if string(beA[:]) >= string(beB[:]) || string(beB[:]) >= string(beC[:]) {
		t.Fatalf("RID.MarshalBE12 lexicographic order mismatch")
	}

	// LOHandle: exact 24 bytes
	lo := LOHandle{SpaceID: 3, Flags: 0x00A5, Gen: 9, OID: 0xDEADBEEFCAFEBABE, Size: 1 << 30}
	b24 := lo.Marshal24()
	if len(b24) != 24 {
		t.Fatalf("LOHandle Marshal24 size = %d, want 24", len(b24))
	}
	var loOut LOHandle
	if err := loOut.Unmarshal24(b24[:]); err != nil || loOut != lo {
		t.Fatalf("LOHandle round-trip = (%+v, %v), want %+v", loOut, err, lo)
	}
	if err := loOut.Unmarshal24(b24[:23]); err == nil {
		t.Fatalf("expected error for short LOHandle buffer")
	}

	// LinkPtr v2: exact 20 bytes carrying 12-byte 64-bit TargetRID
	lp := LinkPtr{TreeID: 2, SegID: 5, Flags: 0x01020304, TargetRID: rid}
	b20 := lp.Marshal20()
	if len(b20) != LinkPtrSize || LinkPtrSize != 20 {
		t.Fatalf("LinkPtr Marshal20 size = %d (LinkPtrSize=%d), want 20", len(b20), LinkPtrSize)
	}
	var lpOut LinkPtr
	if err := lpOut.Unmarshal20(b20[:]); err != nil || lpOut != lp {
		t.Fatalf("LinkPtr round-trip = (%+v, %v), want %+v", lpOut, err, lp)
	}
	if err := lpOut.Unmarshal20(b20[:19]); err == nil {
		t.Fatalf("expected error for short LinkPtr buffer")
	}
}

func TestParseSSAAndFormatAndEval(t *testing.T) {
	input := "Account*D(acct_id = 'A1' AND balance >= 100.00)"
	ssa, err := ParseSSA(input)
	if err != nil {
		t.Fatalf("ParseSSA(%q) err: %v", input, err)
	}
	if ssa.Segment != "Account" || !ssa.Cmds.Has(CmdPathCall) || ssa.Qual == nil {
		t.Fatalf("unexpected parsed SSA: %+v", ssa)
	}
	if got := ssa.String(); got != input {
		t.Fatalf("SSA.String() = %q, want %q", got, input)
	}

	// Evaluate against record maps (both Dec128 and float64 fields)
	rowMatch := map[string]any{
		"acct_id": "A1",
		"balance": MustParseDec128("250.75"),
	}
	ok, err := EvalQual(ssa.Qual, func(f string) (any, bool) { v, ok := rowMatch[f]; return v, ok })
	if err != nil || !ok {
		t.Fatalf("EvalQual(rowMatch) = (%v, %v), want (true, nil)", ok, err)
	}

	rowMiss := map[string]any{
		"acct_id": "A1",
		"balance": 99.99,
	}
	ok, err = EvalQual(ssa.Qual, func(f string) (any, bool) { v, ok := rowMiss[f]; return v, ok })
	if err != nil || ok {
		t.Fatalf("EvalQual(rowMiss) = (%v, %v), want (false, nil)", ok, err)
	}

	// Secondary index, multi-command codes, precedence, IN, MATCH, escaped quote.
	complex := "Passenger@idx_name*DF((tier = 'GOLD' OR tier IN ('PLATINUM', 'DIAMOND')) AND name MATCH 'O''Con*')"
	ssa2, err := ParseSSA(complex)
	if err != nil {
		t.Fatalf("ParseSSA complex failed: %v", err)
	}
	if ssa2.IndexName != "idx_name" || !ssa2.Cmds.Has(CmdPathCall|CmdFirst) {
		t.Fatalf("unexpected complex SSA header: %+v", ssa2)
	}
	formatted := ssa2.String()
	ssa2Round, err := ParseSSA(formatted)
	if err != nil || ssa2Round.String() != formatted {
		t.Fatalf("complex SSA round-trip failed: %q -> %q (err=%v)", formatted, ssa2Round.String(), err)
	}

	rec := map[string]any{"tier": "DIAMOND", "name": "O'Connor"}
	ok, err = EvalQual(ssa2.Qual, func(f string) (any, bool) { v, ok := rec[f]; return v, ok })
	if err != nil || !ok {
		t.Fatalf("complex EvalQual = (%v, %v), want (true, nil)", ok, err)
	}

	// Unqualified SSA and error cases.
	unqual, err := ParseSSA("FlightLeg*L")
	if err != nil || unqual.Segment != "FlightLeg" || !unqual.Cmds.Has(CmdLast) || unqual.Qual != nil {
		t.Fatalf("unqualified SSA failed: %+v, %v", unqual, err)
	}
	for _, bad := range []string{"", "123Seg", "Seg*Z", "Seg(a = 'unterminated)", "Seg(a = 1) extra", "Seg(a == )"} {
		if _, err := ParseSSA(bad); err == nil {
			t.Errorf("ParseSSA(%q) expected error, got nil", bad)
		}
	}
}

func TestCallAndAnalyzeStructures(t *testing.T) {
	req := CallRequest{
		Verb:     VerbGHU,
		ViewName: "AgentBookingView",
		TxID:     1001,
		SSAs:     []SSA{{Segment: "Booking", Cmds: CmdPathCall}},
	}
	resp := CallResponse{
		Status: StatusOK,
		TxID:   req.TxID,
		Path: []SegmentData{
			{Segment: "Booking", RID: RID{AreaID: 1, PageID: 10, SlotIdx: 0}, SchemaGen: 1},
			{Segment: "Passenger", RID: RID{AreaID: 1, PageID: 10, SlotIdx: 1}, SchemaGen: 1},
		},
		Trace: ExecTrace{PagesRead: 1, RAAHits: 1, Isolation: "repeatable_read"},
	}
	if len(resp.Path) != 2 || !resp.Status.OK() {
		t.Fatalf("unexpected CallResponse: %+v", resp)
	}

	areq := AnalyzeRequest{
		Op:           OpTopKDotI8,
		ViewName:     "AnalyticsView",
		Segment:      "Booking",
		Field:        "fare_dec",
		FieldB:       "embedding",
		GroupByField: "carrier",
		QueryVecI8:   []int8{1, -2, 3, 4},
		TopK:         5,
		VerifyParity: true,
	}
	aresp := AnalyzeResponse{
		Status:         StatusOK,
		Count:          100,
		SumDec128:      MustParseDec128("12345.67"),
		TopK:           []TopKHit{{RID: RID{AreaID: 1, PageID: 2, SlotIdx: 3}, Score: 42}},
		Groups:         map[string]GroupAgg{"UA": {Key: "UA", Count: 50, SumDec128: MustParseDec128("6000.00")}},
		Backend:        "neon",
		ParityVerified: true,
		ParitySHA256:   "abc123",
	}
	if areq.TopK != 5 || aresp.SumDec128.String() != "12345.67" || len(aresp.TopK) != 1 {
		t.Fatalf("unexpected Analyze structs")
	}
}
