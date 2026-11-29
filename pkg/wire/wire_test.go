// Copyright 2026 The CladeDB Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package wire

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math"
	"reflect"
	"testing"
	"time"

	"github.com/stratum42/cladedb/pkg/dli"
)

func TestHeaderLayoutAndZeroAlloc(t *testing.T) {
	h := NewHeader(OpDLICall, FlagTrace|FlagPathCall, 0x1122334455667788, 123456)
	h.HeaderPad = 0xBEEF

	var raw [HeaderSize]byte
	EncodeHeader(&raw, h)

	if raw[0] != 'C' || raw[1] != 'L' {
		t.Fatalf("unexpected magic: %q", raw[0:2])
	}
	if binary.LittleEndian.Uint16(raw[2:4]) != ProtocolVersion {
		t.Fatalf("unexpected version: %d", binary.LittleEndian.Uint16(raw[2:4]))
	}
	if Op(raw[4]) != OpDLICall {
		t.Fatalf("unexpected op: %d", raw[4])
	}
	if raw[5] != (FlagTrace | FlagPathCall) {
		t.Fatalf("unexpected flags: 0x%x", raw[5])
	}
	if binary.LittleEndian.Uint16(raw[6:8]) != 0xBEEF {
		t.Fatalf("unexpected pad: 0x%x", binary.LittleEndian.Uint16(raw[6:8]))
	}
	if binary.LittleEndian.Uint64(raw[8:16]) != 0x1122334455667788 {
		t.Fatalf("unexpected reqID: 0x%x", binary.LittleEndian.Uint64(raw[8:16]))
	}
	if binary.LittleEndian.Uint32(raw[16:20]) != 123456 {
		t.Fatalf("unexpected payloadLen: %d", binary.LittleEndian.Uint32(raw[16:20]))
	}

	got, err := DecodeHeader(raw[:])
	if err != nil {
		t.Fatalf("DecodeHeader failed: %v", err)
	}
	if got != h {
		t.Fatalf("header mismatch:\ngot:  %+v\nwant: %+v", got, h)
	}

	// Verify 0 allocations on header encode & decode.
	var sink Header
	allocs := testing.AllocsPerRun(1000, func() {
		EncodeHeader(&raw, h)
		var derr error
		sink, derr = DecodeHeader(raw[:])
		if derr != nil {
			t.Fatal(derr)
		}
	})
	if allocs != 0 {
		t.Fatalf("expected 0 allocs/op for header encode+decode, got %.2f (sink=%v)", allocs, sink.Op)
	}
}

func TestHeaderValidation(t *testing.T) {
	if _, err := DecodeHeader(make([]byte, HeaderSize-1)); !errors.Is(err, ErrHeaderTooShort) {
		t.Fatalf("expected ErrHeaderTooShort, got %v", err)
	}

	var buf [HeaderSize]byte
	EncodeHeader(&buf, NewHeader(OpHello, 0, 1, 16))

	badMagic := buf
	badMagic[0] = 'Z'
	if _, err := DecodeHeader(badMagic[:]); !errors.Is(err, ErrBadMagic) {
		t.Fatalf("expected ErrBadMagic, got %v", err)
	}

	badVer := buf
	binary.LittleEndian.PutUint16(badVer[2:4], 99)
	if _, err := DecodeHeader(badVer[:]); !errors.Is(err, ErrBadVersion) {
		t.Fatalf("expected ErrBadVersion, got %v", err)
	}

	badOp := buf
	badOp[4] = 0
	if _, err := DecodeHeader(badOp[:]); !errors.Is(err, ErrInvalidOp) {
		t.Fatalf("expected ErrInvalidOp, got %v", err)
	}

	tooBig := buf
	binary.LittleEndian.PutUint32(tooBig[16:20], MaxFramePayload+1)
	if _, err := DecodeHeader(tooBig[:]); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("expected ErrFrameTooLarge, got %v", err)
	}

	var out bytes.Buffer
	if _, err := WriteFrame(&out, NewHeader(OpDLICall, 0, 1, 0), make([]byte, MaxFramePayload+1)); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("WriteFrame should reject >16MiB payload, got %v", err)
	}
}

func TestFrameReadWriteRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	payloads := [][]byte{
		nil,
		[]byte("small-frame-coalesced"),
		bytes.Repeat([]byte{0xAB}, 4096),
	}
	for i, p := range payloads {
		h := NewHeader(OpDLICall, FlagTrace, uint64(i+1), uint32(len(p)))
		n, err := WriteFrame(&buf, h, p)
		if err != nil {
			t.Fatalf("WriteFrame[%d]: %v", i, err)
		}
		if n != HeaderSize+len(p) {
			t.Fatalf("WriteFrame[%d] wrote %d, want %d", i, n, HeaderSize+len(p))
		}
	}

	var reuse []byte
	for i, want := range payloads {
		h, got, err := ReadFrameInto(&buf, reuse)
		if err != nil {
			t.Fatalf("ReadFrameInto[%d]: %v", i, err)
		}
		if h.ReqID != uint64(i+1) || h.Op != OpDLICall || !h.HasFlag(FlagTrace) {
			t.Fatalf("ReadFrameInto[%d] header mismatch: %+v", i, h)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("ReadFrameInto[%d] payload mismatch", i)
		}
		reuse = got
	}
}

func TestCallRequestAndResponseRoundTrip(t *testing.T) {
	dec := dli.MustParseDec128("123456.78901234")
	bs, err := dli.ParseBitString("1011001110")
	if err != nil {
		t.Fatal(err)
	}
	ts := time.Date(2026, 11, 24, 12, 34, 56, 789000000, time.UTC)
	uuid := [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	lo := dli.LOHandle{SpaceID: 3, Flags: 0x05, Gen: 9, OID: 424242, Size: 8192}
	lp := dli.LinkPtr{TreeID: 2, SegID: 4, Flags: 1, TargetRID: dli.RID{AreaID: 1, PageID: 99, SlotIdx: 7}}
	rid := dli.RID{AreaID: 2, PageID: 17, SlotIdx: 3}

	qual := dli.And(
		dli.PredExpr("acct_id", dli.OpEq, "A100"),
		dli.Or(
			dli.PredExpr("balance", dli.OpGe, dec),
			dli.PredExpr("status", dli.OpIn, []any{"OPEN", "VIP"}),
		),
	)

	req := &dli.CallRequest{
		Verb:     dli.VerbGU,
		ViewName: "V_BOOKING",
		TxID:     777,
		SSAs: []dli.SSA{
			{Segment: "PNR", Cmds: dli.CmdPathCall | dli.CmdPinLevel, IndexName: "idx_pnr", Qual: qual},
			{Segment: "Coupon", Cmds: dli.CmdFirst, Qual: dli.PredExpr("name", dli.OpMatch, "smith*")},
		},
		Segment: "Coupon",
		Fields: map[string]any{
			"null_f":   nil,
			"bool_f":   true,
			"i64_f":    int64(-9999999999),
			"u64_f":    uint64(18446744073709551000),
			"f64_f":    3.141592653589793,
			"str_f":    "hello-cladedb",
			"bytes_f":  []byte{0xDE, 0xAD, 0xBE, 0xEF},
			"dec_f":    dec,
			"lo_f":     lo,
			"link_f":   lp,
			"rid_f":    rid,
			"bits_f":   bs,
			"time_f":   ts,
			"uuid_f":   uuid,
			"nested_f": []any{"x", int64(42), dec},
		},
		Raw: []byte{1, 2, 3, 4},
		PathData: []dli.SegmentData{
			{Segment: "PNR", RID: rid, SchemaGen: 2, Raw: []byte{9, 8}, Fields: map[string]any{"pnr": "CL1234"}},
		},
		LOHandle:   &lo,
		LOOffset:   512,
		LOLength:   4096,
		LOData:     []byte("chunk-bytes"),
		LOSpace:    "sblob0",
		LOFlags:    3,
		FollowLink: "FLIGHT_LINK",
	}

	b1, err := EncodeCallRequest(req)
	if err != nil {
		t.Fatalf("EncodeCallRequest: %v", err)
	}
	b2, err := EncodeCallRequest(req)
	if err != nil {
		t.Fatalf("EncodeCallRequest(2): %v", err)
	}
	if !bytes.Equal(b1, b2) {
		t.Fatalf("EncodeCallRequest is not canonically deterministic")
	}

	gotReq, err := DecodeCallRequest(b1)
	if err != nil {
		t.Fatalf("DecodeCallRequest: %v", err)
	}
	if gotReq.Verb != req.Verb || gotReq.ViewName != req.ViewName || gotReq.TxID != req.TxID || gotReq.FollowLink != req.FollowLink {
		t.Fatalf("CallRequest top-level mismatch:\ngot:  %+v\nwant: %+v", gotReq, req)
	}
	if len(gotReq.SSAs) != 2 || gotReq.SSAs[0].String() != req.SSAs[0].String() || gotReq.SSAs[1].String() != req.SSAs[1].String() {
		t.Fatalf("SSAs mismatch:\ngot:  %v\nwant: %v", gotReq.SSAs, req.SSAs)
	}
	if gotDec, ok := gotReq.Fields["dec_f"].(dli.Dec128); !ok || gotDec.Cmp(dec) != 0 {
		t.Fatalf("dec_f mismatch: %#v", gotReq.Fields["dec_f"])
	}
	if gotBS, ok := gotReq.Fields["bits_f"].(dli.BitString); !ok || !gotBS.Equal(bs) {
		t.Fatalf("bits_f mismatch: %#v", gotReq.Fields["bits_f"])
	}
	if gotT, ok := gotReq.Fields["time_f"].(time.Time); !ok || !gotT.Equal(ts) {
		t.Fatalf("time_f mismatch: %#v", gotReq.Fields["time_f"])
	}
	if gotU, ok := gotReq.Fields["uuid_f"].([16]byte); !ok || gotU != uuid {
		t.Fatalf("uuid_f mismatch: %#v", gotReq.Fields["uuid_f"])
	}
	if *gotReq.LOHandle != lo || gotReq.LOOffset != 512 || gotReq.LOLength != 4096 {
		t.Fatalf("LO fields mismatch: %+v", gotReq)
	}

	resp := &dli.CallResponse{
		Status:  dli.StatusGK,
		Message: "segment type changed",
		TxID:    777,
		Segment: &dli.SegmentData{
			Segment:   "Coupon",
			RID:       rid,
			SchemaGen: 3,
			Raw:       []byte{0x10, 0x20},
			Fields:    map[string]any{"fare": dec, "seat": "12A"},
		},
		Path: []dli.SegmentData{
			{Segment: "PNR", RID: dli.RID{AreaID: 1, PageID: 5, SlotIdx: 0}, SchemaGen: 1, Fields: map[string]any{"pnr": "CL1234"}},
			{Segment: "Coupon", RID: rid, SchemaGen: 3, Fields: map[string]any{"fare": dec, "seat": "12A"}},
		},
		LOHandle: &lo,
		LOData:   []byte("payload-lo"),
		Trace: dli.ExecTrace{
			PagesRead:    1,
			RAAHits:      1,
			OverflowHops: 0,
			IndexUsed:    "idx_pnr",
			BladeUsed:    "trigram",
			LatencyNS:    42100,
			Isolation:    "snapshot",
		},
	}

	rb, err := EncodeCallResponse(resp)
	if err != nil {
		t.Fatalf("EncodeCallResponse: %v", err)
	}
	gotResp, err := DecodeCallResponse(rb)
	if err != nil {
		t.Fatalf("DecodeCallResponse: %v", err)
	}
	if gotResp.Status != resp.Status || gotResp.Message != resp.Message || gotResp.TxID != resp.TxID {
		t.Fatalf("CallResponse mismatch: %+v", gotResp)
	}
	if gotResp.Segment == nil || gotResp.Segment.RID != rid || len(gotResp.Path) != 2 {
		t.Fatalf("CallResponse segment/path mismatch: %+v", gotResp)
	}
	if gotResp.Trace != resp.Trace {
		t.Fatalf("ExecTrace mismatch:\ngot:  %+v\nwant: %+v", gotResp.Trace, resp.Trace)
	}
}

func TestAnalyzeAndControlAndLORoundTrips(t *testing.T) {
	sumDec := dli.MustParseDec128("9876543210.12345")
	aReq := &dli.AnalyzeRequest{
		Op:           dli.OpTopKDotI8,
		ViewName:     "V_ANALYTICS",
		Segment:      "Passenger",
		Field:        "fare",
		FieldB:       "embedding",
		GroupByField: "cabin",
		QueryVecI8:   []int8{-128, -1, 0, 1, 127},
		TopK:         10,
		Filter:       dli.PredExpr("active", dli.OpEq, true),
		VerifyParity: true,
		TxID:         55,
	}
	ab, err := EncodeAnalyzeRequest(aReq)
	if err != nil {
		t.Fatalf("EncodeAnalyzeRequest: %v", err)
	}
	gotAReq, err := DecodeAnalyzeRequest(ab)
	if err != nil {
		t.Fatalf("DecodeAnalyzeRequest: %v", err)
	}
	if gotAReq.Op != aReq.Op || !reflect.DeepEqual(gotAReq.QueryVecI8, aReq.QueryVecI8) || !gotAReq.VerifyParity || gotAReq.TopK != 10 {
		t.Fatalf("AnalyzeRequest mismatch: %+v", gotAReq)
	}

	aResp := &dli.AnalyzeResponse{
		Status:    dli.StatusOK,
		Count:     100000,
		SumDec128: sumDec,
		SumF64:    1234.5,
		MinF64:    -10.25,
		MaxF64:    999.75,
		AvgF64:    42.125,
		SumI64:    999999,
		TopK: []dli.TopKHit{
			{RID: dli.RID{AreaID: 1, PageID: 2, SlotIdx: 3}, Key: "PNR1", Score: 512, ScoreF64: 0.99, Fields: map[string]any{"name": "Alice"}},
		},
		Groups: map[string]dli.GroupAgg{
			"FIRST": {Key: "FIRST", Count: 50, SumDec128: sumDec, SumF64: 500, MinF64: 10, MaxF64: 20, AvgF64: 15, SumI64: 500},
			"ECON":  {Key: "ECON", Count: 950, SumDec128: dli.Dec128FromInt64(1200), SumF64: 1200},
		},
		Backend:        "metal",
		ParityVerified: true,
		ParitySHA256:   "deadbeef",
		LatencyNS:      150000,
		PagesScanned:   64,
	}
	arb, err := EncodeAnalyzeResponse(aResp)
	if err != nil {
		t.Fatalf("EncodeAnalyzeResponse: %v", err)
	}
	gotAResp, err := DecodeAnalyzeResponse(arb)
	if err != nil {
		t.Fatalf("DecodeAnalyzeResponse: %v", err)
	}
	if gotAResp.Count != aResp.Count || gotAResp.SumDec128.Cmp(sumDec) != 0 || len(gotAResp.TopK) != 1 || len(gotAResp.Groups) != 2 || !gotAResp.ParityVerified {
		t.Fatalf("AnalyzeResponse mismatch: %+v", gotAResp)
	}

	// Control frames.
	ddlBytes, err := EncodeDDLRequest(&DDLRequest{DDL: "CREATE TREE Foo ORG HDAM;"})
	if err != nil {
		t.Fatal(err)
	}
	ddlGot, err := DecodeDDLRequest(ddlBytes)
	if err != nil || ddlGot.DDL != "CREATE TREE Foo ORG HDAM;" {
		t.Fatalf("DDL round-trip failed: %+v %v", ddlGot, err)
	}

	baBytes, err := EncodeExtAdminRequest(&ExtAdminRequest{
		Action: "swap",
		Args:   map[string]string{"blade": "yield_rules", "version": "v2"},
	})
	if err != nil {
		t.Fatal(err)
	}
	baGot, err := DecodeExtAdminRequest(baBytes)
	if err != nil || baGot.Action != "swap" || baGot.Args["blade"] != "yield_rules" {
		t.Fatalf("ExtAdmin round-trip failed: %+v %v", baGot, err)
	}

	// LO chunk frames.
	loH := dli.LOHandle{SpaceID: 2, Flags: 1, Gen: 4, OID: 88, Size: 1024}
	loOpenB, err := EncodeLOOpenRequest(&LOOpenRequest{TxID: 9, Space: "sb0", Flags: 2, Handle: &loH, InitialData: []byte("init")})
	if err != nil {
		t.Fatal(err)
	}
	loOpenGot, err := DecodeLOOpenRequest(loOpenB)
	if err != nil || loOpenGot.Space != "sb0" || *loOpenGot.Handle != loH || string(loOpenGot.InitialData) != "init" {
		t.Fatalf("LOOpen round-trip failed: %+v %v", loOpenGot, err)
	}

	loReadB, err := EncodeLOReadRequest(&LOReadRequest{TxID: 9, Handle: loH, Offset: 128, Length: 256})
	if err != nil {
		t.Fatal(err)
	}
	loReadGot, err := DecodeLOReadRequest(loReadB)
	if err != nil || loReadGot.Handle != loH || loReadGot.Offset != 128 || loReadGot.Length != 256 {
		t.Fatalf("LORead round-trip failed: %+v %v", loReadGot, err)
	}

	loWriteB, err := EncodeLOWriteRequest(&LOWriteRequest{TxID: 9, Handle: loH, Offset: 64, Data: []byte("blob-data")})
	if err != nil {
		t.Fatal(err)
	}
	loWriteGot, err := DecodeLOWriteRequest(loWriteB)
	if err != nil || loWriteGot.Handle != loH || string(loWriteGot.Data) != "blob-data" {
		t.Fatalf("LOWrite round-trip failed: %+v %v", loWriteGot, err)
	}

	loRespB, err := EncodeLOResponse(&LOResponse{Status: dli.StatusOK, TxID: 9, Handle: loH, Data: []byte("ok"), Size: 1024, EOF: true})
	if err != nil {
		t.Fatal(err)
	}
	loRespGot, err := DecodeLOResponse(loRespB)
	if err != nil || !loRespGot.EOF || loRespGot.Size != 1024 || string(loRespGot.Data) != "ok" {
		t.Fatalf("LOResponse round-trip failed: %+v %v", loRespGot, err)
	}

	// NaN canonicalization check.
	aRespNaN := &dli.AnalyzeResponse{SumF64: math.NaN()}
	nanB, err := EncodeAnalyzeResponse(aRespNaN)
	if err != nil {
		t.Fatal(err)
	}
	nanGot, err := DecodeAnalyzeResponse(nanB)
	if err != nil || !math.IsNaN(nanGot.SumF64) {
		t.Fatalf("NaN round-trip failed: %v %v", nanGot, err)
	}
}

func TestReorgAdminWireRoundTripAndOpCode(t *testing.T) {
	// Verify OpReorgAdmin = 0x10 and all existing 0x01..0x0F preserved.
	if OpHello != 0x01 || OpHARedirect != 0x0F || OpReorgAdmin != 0x10 {
		t.Fatalf("op code mismatch: hello=0x%x redirect=0x%x reorg=0x%x", OpHello, OpHARedirect, OpReorgAdmin)
	}
	if !OpReorgAdmin.Valid() || !OpReorgAdmin.IsControl() || OpReorgAdmin.String() != "REORG_ADMIN" {
		t.Fatalf("OpReorgAdmin metadata invalid: valid=%v ctrl=%v str=%q", OpReorgAdmin.Valid(), OpReorgAdmin.IsControl(), OpReorgAdmin.String())
	}
	if Op(0x1A).Valid() {
		t.Fatalf("Op(0x1A) must not be valid")
	}

	req := &ReorgAdminRequest{
		Action:        "start",
		TreeName:      "PNRTree",
		NewAnchors:    4096,
		NewRandomizer: "fnv1a_v2",
		UORSize:       64,
		PaceMS:        5,
	}
	b, err := EncodeReorgAdminRequest(req)
	if err != nil {
		t.Fatalf("EncodeReorgAdminRequest: %v", err)
	}
	gotReq, err := DecodeReorgAdminRequest(b)
	if err != nil {
		t.Fatalf("DecodeReorgAdminRequest: %v", err)
	}
	if *gotReq != *req {
		t.Fatalf("ReorgAdminRequest mismatch:\ngot:  %+v\nwant: %+v", gotReq, req)
	}

	// Trailing byte & invalid UTF-8 checks.
	if _, err := DecodeReorgAdminRequest(append(append([]byte(nil), b...), 0xFF)); !errors.Is(err, ErrTrailingBytes) {
		t.Fatalf("expected ErrTrailingBytes, got %v", err)
	}
	if _, err := EncodeReorgAdminRequest(&ReorgAdminRequest{Action: string([]byte{0xff})}); !errors.Is(err, ErrInvalidUTF8) {
		t.Fatalf("expected ErrInvalidUTF8, got %v", err)
	}
	if _, err := EncodeReorgAdminRequest(nil); err == nil {
		t.Fatalf("expected error on nil ReorgAdminRequest")
	}

	resp := &ReorgAdminResponse{
		OK:      true,
		Message: "reorg running",
		Data:    []byte(`{"tree":"PNRTree","state":"RUNNING","roots_migrated":128}`),
	}
	rb, err := EncodeReorgAdminResponse(resp)
	if err != nil {
		t.Fatalf("EncodeReorgAdminResponse: %v", err)
	}
	gotResp, err := DecodeReorgAdminResponse(rb)
	if err != nil {
		t.Fatalf("DecodeReorgAdminResponse: %v", err)
	}
	if gotResp.OK != resp.OK || gotResp.Message != resp.Message || !bytes.Equal(gotResp.Data, resp.Data) {
		t.Fatalf("ReorgAdminResponse mismatch:\ngot:  %+v\nwant: %+v", gotResp, resp)
	}
	if _, err := DecodeReorgAdminResponse(rb[:len(rb)-1]); !errors.Is(err, ErrTruncated) {
		t.Fatalf("expected ErrTruncated, got %v", err)
	}
	if _, err := EncodeReorgAdminResponse(nil); err == nil {
		t.Fatalf("expected error on nil ReorgAdminResponse")
	}

	// Frame header round-trip for OpReorgAdmin.
	var hdrBuf [HeaderSize]byte
	hdr := NewHeader(OpReorgAdmin, FlagNone, 777, uint32(len(b)))
	if err := PutHeader(hdrBuf[:], hdr); err != nil {
		t.Fatalf("PutHeader(OpReorgAdmin): %v", err)
	}
	gotHdr, err := DecodeHeader(hdrBuf[:])
	if err != nil || gotHdr != hdr {
		t.Fatalf("DecodeHeader(OpReorgAdmin): got=%+v err=%v", gotHdr, err)
	}
}

func TestSecurityBoundsAndInvalidUTF8(t *testing.T) {
	// Invalid UTF-8 rejected on encode.
	if _, err := EncodeDDLRequest(&DDLRequest{DDL: string([]byte{0xff, 0xfe})}); !errors.Is(err, ErrInvalidUTF8) {
		t.Fatalf("expected ErrInvalidUTF8 on encode, got %v", err)
	}

	// Invalid UTF-8 rejected on decode.
	badUTF8 := make([]byte, 6)
	binary.LittleEndian.PutUint32(badUTF8[0:4], 2)
	badUTF8[4] = 0xff
	badUTF8[5] = 0xfe
	if _, err := DecodeDDLRequest(badUTF8); !errors.Is(err, ErrInvalidUTF8) {
		t.Fatalf("expected ErrInvalidUTF8 on decode, got %v", err)
	}

	// Crafted huge slice length must return ErrTruncated without OOM.
	crafted := make([]byte, 8)
	binary.LittleEndian.PutUint32(crafted[0:4], 0x7FFFFFFF)
	if _, err := DecodeDDLRequest(crafted); !errors.Is(err, ErrTruncated) {
		t.Fatalf("expected ErrTruncated for crafted length, got %v", err)
	}

	// Trailing garbage rejected.
	valid, err := EncodeStatRequest(&StatRequest{Flags: "-u"})
	if err != nil {
		t.Fatal(err)
	}
	withTrailing := append(valid, 0x00)
	if _, err := DecodeStatRequest(withTrailing); !errors.Is(err, ErrTrailingBytes) {
		t.Fatalf("expected ErrTrailingBytes, got %v", err)
	}

	// Excessively nested QualExpr rejected.
	q := dli.PredExpr("a", dli.OpEq, int64(1))
	for i := 0; i < maxNestDepth+5; i++ {
		q = dli.And(q, dli.PredExpr("b", dli.OpEq, int64(2)))
	}
	if _, err := EncodeCallRequest(&dli.CallRequest{
		Verb: dli.VerbGU,
		SSAs: []dli.SSA{{Segment: "S", Qual: q}},
	}); !errors.Is(err, ErrDepthExceeded) {
		t.Fatalf("expected ErrDepthExceeded, got %v", err)
	}
}

func TestExtStreamWireOpsAndRoundTrip(t *testing.T) {
	if OpOpenExtStream != 0x18 || OpExtFrame != 0x19 {
		t.Fatalf("ext op code mismatch: open=0x%x frame=0x%x", OpOpenExtStream, OpExtFrame)
	}
	if !OpOpenExtStream.Valid() || OpOpenExtStream.IsControl() || OpOpenExtStream.String() != "OPEN_EXT_STREAM" {
		t.Fatalf("OpOpenExtStream metadata invalid: valid=%v ctrl=%v str=%q",
			OpOpenExtStream.Valid(), OpOpenExtStream.IsControl(), OpOpenExtStream.String())
	}
	if !OpExtFrame.Valid() || OpExtFrame.IsControl() || OpExtFrame.String() != "EXT_FRAME" {
		t.Fatalf("OpExtFrame metadata invalid: valid=%v ctrl=%v str=%q",
			OpExtFrame.Valid(), OpExtFrame.IsControl(), OpExtFrame.String())
	}
	if Op(0x1A).Valid() {
		t.Fatalf("Op(0x1A) must not be valid")
	}

	req := &OpenExtStreamRequest{
		Protocol: "example-stream/1",
		ViewName: "V_EXT",
		Flags:    0x03,
		Metadata: map[string]string{"mode": "bulk", "version": "2"},
	}
	b1, err := EncodeOpenExtStreamRequest(req)
	if err != nil {
		t.Fatalf("EncodeOpenExtStreamRequest: %v", err)
	}
	b2, err := EncodeOpenExtStreamRequest(req)
	if err != nil {
		t.Fatalf("EncodeOpenExtStreamRequest(2): %v", err)
	}
	if !bytes.Equal(b1, b2) {
		t.Fatalf("EncodeOpenExtStreamRequest is not deterministic")
	}
	gotReq, err := DecodeOpenExtStreamRequest(b1)
	if err != nil {
		t.Fatalf("DecodeOpenExtStreamRequest: %v", err)
	}
	if gotReq.Protocol != req.Protocol || gotReq.ViewName != req.ViewName || gotReq.Flags != req.Flags || !reflect.DeepEqual(gotReq.Metadata, req.Metadata) {
		t.Fatalf("OpenExtStreamRequest mismatch: got=%+v want=%+v", gotReq, req)
	}
	if _, err := DecodeOpenExtStreamRequest(append(append([]byte(nil), b1...), 0x01)); !errors.Is(err, ErrTrailingBytes) {
		t.Fatalf("expected ErrTrailingBytes, got %v", err)
	}
	if _, err := EncodeOpenExtStreamRequest(&OpenExtStreamRequest{Protocol: string([]byte{0xff})}); !errors.Is(err, ErrInvalidUTF8) {
		t.Fatalf("expected ErrInvalidUTF8, got %v", err)
	}
	if _, err := EncodeOpenExtStreamRequest(nil); err == nil {
		t.Fatalf("expected error on nil OpenExtStreamRequest")
	}

	resp := &OpenExtStreamResponse{
		Status:   dli.StatusOK,
		StreamID: 42,
		Protocol: "example-stream/1",
		Message:  "opened",
		Metadata: map[string]string{"caps": "uow-guard"},
	}
	rb, err := EncodeOpenExtStreamResponse(resp)
	if err != nil {
		t.Fatalf("EncodeOpenExtStreamResponse: %v", err)
	}
	gotResp, err := DecodeOpenExtStreamResponse(rb)
	if err != nil {
		t.Fatalf("DecodeOpenExtStreamResponse: %v", err)
	}
	if gotResp.Status != resp.Status || gotResp.StreamID != resp.StreamID || gotResp.Protocol != resp.Protocol || gotResp.Message != resp.Message || !reflect.DeepEqual(gotResp.Metadata, resp.Metadata) {
		t.Fatalf("OpenExtStreamResponse mismatch: got=%+v want=%+v", gotResp, resp)
	}
	if _, err := DecodeOpenExtStreamResponse(rb[:len(rb)-1]); !errors.Is(err, ErrTruncated) {
		t.Fatalf("expected ErrTruncated, got %v", err)
	}
	if _, err := EncodeOpenExtStreamResponse(nil); err == nil {
		t.Fatalf("expected error on nil OpenExtStreamResponse")
	}

	fp := &ExtFramePayload{
		Kind:  7,
		Flags: 0x0003,
		Data:  []byte("opaque-protocol-payload"),
	}
	fb, err := EncodeExtFramePayload(fp)
	if err != nil {
		t.Fatalf("EncodeExtFramePayload: %v", err)
	}
	gotFP, err := DecodeExtFramePayload(fb)
	if err != nil {
		t.Fatalf("DecodeExtFramePayload: %v", err)
	}
	if gotFP.Kind != fp.Kind || gotFP.Flags != fp.Flags || !bytes.Equal(gotFP.Data, fp.Data) {
		t.Fatalf("ExtFramePayload mismatch: got=%+v want=%+v", gotFP, fp)
	}
	if _, err := DecodeExtFramePayload(fb[:len(fb)-1]); !errors.Is(err, ErrTruncated) {
		t.Fatalf("expected ErrTruncated, got %v", err)
	}
	if _, err := DecodeExtFramePayload(append(append([]byte(nil), fb...), 0xAA)); !errors.Is(err, ErrTrailingBytes) {
		t.Fatalf("expected ErrTrailingBytes, got %v", err)
	}
	if _, err := EncodeExtFramePayload(nil); err == nil {
		t.Fatalf("expected error on nil ExtFramePayload")
	}
}

func TestRIDAndLinkPtr64BitPageIDRoundTrip(t *testing.T) {
	hiRID := dli.RID{AreaID: 0x1234, PageID: 0x0000010203040506, SlotIdx: 0x0789}
	maxRID := dli.RID{AreaID: 0xFFFF, PageID: 0xFFFFFFFFFFFFFFFF, SlotIdx: 0xFFFE}
	hiLink := dli.LinkPtr{TreeID: 9, SegID: 12, Flags: 0xA5A55A5A, TargetRID: hiRID}
	maxLink := dli.LinkPtr{TreeID: 7, SegID: 3, Flags: 0x00000001, TargetRID: maxRID}

	req := &dli.CallRequest{
		Verb:     dli.VerbISRT,
		ViewName: "V_BIG64",
		TxID:     42,
		Segment:  "Item",
		Fields: map[string]any{
			"hi_rid":   hiRID,
			"max_rid":  &maxRID,
			"hi_link":  hiLink,
			"max_link": &maxLink,
		},
		PathData: []dli.SegmentData{
			{Segment: "Root", RID: hiRID, SchemaGen: 1},
			{Segment: "Item", RID: maxRID, SchemaGen: 2},
		},
	}
	rawReq, err := EncodeCallRequest(req)
	if err != nil {
		t.Fatalf("EncodeCallRequest: %v", err)
	}
	gotReq, err := DecodeCallRequest(rawReq)
	if err != nil {
		t.Fatalf("DecodeCallRequest: %v", err)
	}
	if got, ok := gotReq.Fields["hi_rid"].(dli.RID); !ok || got != hiRID {
		t.Fatalf("hi_rid mismatch: got=%#v want=%+v", gotReq.Fields["hi_rid"], hiRID)
	}
	if got, ok := gotReq.Fields["max_rid"].(dli.RID); !ok || got != maxRID {
		t.Fatalf("max_rid mismatch: got=%#v want=%+v", gotReq.Fields["max_rid"], maxRID)
	}
	if got, ok := gotReq.Fields["hi_link"].(dli.LinkPtr); !ok || got != hiLink {
		t.Fatalf("hi_link mismatch: got=%#v want=%+v", gotReq.Fields["hi_link"], hiLink)
	}
	if got, ok := gotReq.Fields["max_link"].(dli.LinkPtr); !ok || got != maxLink {
		t.Fatalf("max_link mismatch: got=%#v want=%+v", gotReq.Fields["max_link"], maxLink)
	}
	if len(gotReq.PathData) != 2 || gotReq.PathData[0].RID != hiRID || gotReq.PathData[1].RID != maxRID {
		t.Fatalf("PathData RID mismatch: got=%+v", gotReq.PathData)
	}

	resp := &dli.CallResponse{
		Status: dli.StatusOK,
		Segment: &dli.SegmentData{
			Segment:   "Item",
			RID:       hiRID,
			SchemaGen: 2,
			Fields:    map[string]any{"link": hiLink, "self": maxRID},
		},
		Path: []dli.SegmentData{
			{Segment: "Root", RID: hiRID, SchemaGen: 1},
			{Segment: "Item", RID: maxRID, SchemaGen: 2},
		},
	}
	rawResp, err := EncodeCallResponse(resp)
	if err != nil {
		t.Fatalf("EncodeCallResponse: %v", err)
	}
	gotResp, err := DecodeCallResponse(rawResp)
	if err != nil {
		t.Fatalf("DecodeCallResponse: %v", err)
	}
	if gotResp.Segment == nil || gotResp.Segment.RID != hiRID {
		t.Fatalf("CallResponse Segment.RID mismatch: %+v", gotResp.Segment)
	}
	if got, ok := gotResp.Segment.Fields["link"].(dli.LinkPtr); !ok || got != hiLink {
		t.Fatalf("CallResponse link mismatch: %#v", gotResp.Segment.Fields["link"])
	}
	if got, ok := gotResp.Segment.Fields["self"].(dli.RID); !ok || got != maxRID {
		t.Fatalf("CallResponse self mismatch: %#v", gotResp.Segment.Fields["self"])
	}
	if len(gotResp.Path) != 2 || gotResp.Path[0].RID != hiRID || gotResp.Path[1].RID != maxRID {
		t.Fatalf("CallResponse Path RID mismatch: %+v", gotResp.Path)
	}

	aResp := &dli.AnalyzeResponse{
		Status: dli.StatusOK,
		TopK: []dli.TopKHit{
			{RID: hiRID, Key: "K1", Score: 100, ScoreF64: 1.0},
			{RID: maxRID, Key: "K2", Score: 90, ScoreF64: 0.9},
		},
	}
	rawAResp, err := EncodeAnalyzeResponse(aResp)
	if err != nil {
		t.Fatalf("EncodeAnalyzeResponse: %v", err)
	}
	gotAResp, err := DecodeAnalyzeResponse(rawAResp)
	if err != nil {
		t.Fatalf("DecodeAnalyzeResponse: %v", err)
	}
	if len(gotAResp.TopK) != 2 || gotAResp.TopK[0].RID != hiRID || gotAResp.TopK[1].RID != maxRID {
		t.Fatalf("AnalyzeResponse TopK RID mismatch: %+v", gotAResp.TopK)
	}
}
