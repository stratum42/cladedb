// Copyright 2026 The CladeDB Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package wire

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stratum42/cladedb/pkg/dli"
)

type goldenFixture struct {
	Protocol     string            `json:"protocol"`
	Version      uint16            `json:"version"`
	Dec128BID128 map[string]string `json:"dec128_bid128"`
	Frames       map[string]string `json:"frames"`
	Payloads     map[string]string `json:"payloads"`
}

func buildGoldenPayloads(t *testing.T) (goldenFixture, map[string]func([]byte) error) {
	t.Helper()

	decMain := dli.MustParseDec128("123456.78901234")
	decNeg := dli.MustParseDec128("-9876543210.12345")
	bs, err := dli.ParseBitString("1011001110")
	if err != nil {
		t.Fatal(err)
	}
	ts := time.Date(2026, 11, 24, 12, 34, 56, 789000000, time.UTC)
	uuid := [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	lo := dli.LOHandle{SpaceID: 3, Flags: 0x05, Gen: 9, OID: 424242, Size: 8192}
	lp := dli.LinkPtr{TreeID: 2, SegID: 4, Flags: 1, TargetRID: dli.RID{AreaID: 1, PageID: 0x0000000100000063, SlotIdx: 7}}
	rid := dli.RID{AreaID: 2, PageID: 0x0000000200000011, SlotIdx: 3}

	mustEnc := func(name string, fn func() ([]byte, error)) string {
		b, err := fn()
		if err != nil {
			t.Fatalf("encode %s: %v", name, err)
		}
		return hex.EncodeToString(b)
	}

	var hdrDLI [HeaderSize]byte
	hDLI := NewHeader(OpDLICall, FlagTrace|FlagPathCall, 0x1122334455667788, 123456)
	hDLI.HeaderPad = 0xBEEF
	EncodeHeader(&hdrDLI, hDLI)

	var hdrReorg [HeaderSize]byte
	hReorg := NewHeader(OpReorgAdmin, FlagNone, 777, 64)
	EncodeHeader(&hdrReorg, hReorg)

	qual := dli.And(
		dli.PredExpr("acct_id", dli.OpEq, "A100"),
		dli.Or(
			dli.PredExpr("balance", dli.OpGe, decMain),
			dli.PredExpr("status", dli.OpIn, []any{"OPEN", "VIP"}),
		),
	)

	callReq := &dli.CallRequest{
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
			"dec_f":    decMain,
			"lo_f":     lo,
			"link_f":   lp,
			"rid_f":    rid,
			"bits_f":   bs,
			"time_f":   ts,
			"uuid_f":   uuid,
			"nested_f": []any{"x", int64(42), decMain},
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

	callResp := &dli.CallResponse{
		Status:  dli.StatusGK,
		Message: "segment type changed",
		TxID:    777,
		Segment: &dli.SegmentData{
			Segment:   "Coupon",
			RID:       rid,
			SchemaGen: 3,
			Raw:       []byte{0x10, 0x20},
			Fields:    map[string]any{"fare": decMain, "seat": "12A"},
		},
		Path: []dli.SegmentData{
			{Segment: "PNR", RID: dli.RID{AreaID: 1, PageID: 5, SlotIdx: 0}, SchemaGen: 1, Fields: map[string]any{"pnr": "CL1234"}},
			{Segment: "Coupon", RID: rid, SchemaGen: 3, Fields: map[string]any{"fare": decMain, "seat": "12A"}},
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

	analyzeReq := &dli.AnalyzeRequest{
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

	analyzeResp := &dli.AnalyzeResponse{
		Status:    dli.StatusOK,
		Count:     100000,
		SumDec128: decNeg,
		SumF64:    1234.5,
		MinF64:    -10.25,
		MaxF64:    999.75,
		AvgF64:    42.125,
		SumI64:    999999,
		TopK: []dli.TopKHit{
			{RID: dli.RID{AreaID: 1, PageID: 2, SlotIdx: 3}, Key: "PNR1", Score: 512, ScoreF64: 0.99, Fields: map[string]any{"name": "Alice"}},
		},
		Groups: map[string]dli.GroupAgg{
			"FIRST": {Key: "FIRST", Count: 50, SumDec128: decMain, SumF64: 500, MinF64: 10, MaxF64: 20, AvgF64: 15, SumI64: 500},
			"ECON":  {Key: "ECON", Count: 950, SumDec128: dli.Dec128FromInt64(1200), SumF64: 1200},
		},
		Backend:        "metal",
		ParityVerified: true,
		ParitySHA256:   "deadbeef",
		LatencyNS:      150000,
		PagesScanned:   64,
	}

	decSamples := []string{
		"0",
		"0.00",
		"-0.00",
		"1",
		"-1",
		"100.00",
		"123456.78901234",
		"-9876543210.12345",
		"9999999999999999999999999999999999",
		"NaN",
		"Infinity",
		"-Infinity",
	}
	decMap := make(map[string]string, len(decSamples))
	for _, s := range decSamples {
		raw := dli.Dec128ToBID128Bytes(dli.MustParseDec128(s))
		decMap[s] = hex.EncodeToString(raw[:])
	}

	fix := goldenFixture{
		Protocol:     ALPN,
		Version:      ProtocolVersion,
		Dec128BID128: decMap,
		Frames: map[string]string{
			"header_dli_call":    hex.EncodeToString(hdrDLI[:]),
			"header_reorg_admin": hex.EncodeToString(hdrReorg[:]),
		},
		Payloads: map[string]string{
			"hello_request": mustEnc("hello_request", func() ([]byte, error) {
				return EncodeHelloRequest(&HelloRequest{ClientName: "cladedb-polyglot", ClientVersion: "1.0.0", Features: 1})
			}),
			"hello_response": mustEnc("hello_response", func() ([]byte, error) {
				return EncodeHelloResponse(&HelloResponse{ServerName: "claded", ServerVersion: "1.0.0", SessionID: 42, Features: 3, MaxFrameBytes: MaxFramePayload})
			}),
			"auth_request": mustEnc("auth_request", func() ([]byte, error) {
				return EncodeAuthRequest(&AuthRequest{Mechanism: "token", Principal: "agent-01", Token: []byte{0xCA, 0xFE, 0xBA, 0xBE}})
			}),
			"auth_response": mustEnc("auth_response", func() ([]byte, error) {
				return EncodeAuthResponse(&AuthResponse{Authenticated: true, SessionID: 42, Principal: "agent-01", Message: "ok"})
			}),
			"ddl_request": mustEnc("ddl_request", func() ([]byte, error) {
				return EncodeDDLRequest(&DDLRequest{DDL: "SPACE db1 TYPE dbspace PAGE 16K LOGGED SIZE 1G;"})
			}),
			"ddl_response": mustEnc("ddl_response", func() ([]byte, error) {
				return EncodeDDLResponse(&DDLResponse{Status: dli.StatusOK, Summary: "applied 1 statement", Error: ""})
			}),
			"stat_request": mustEnc("stat_request", func() ([]byte, error) { return EncodeStatRequest(&StatRequest{Flags: "-u"}) }),
			"stat_response": mustEnc("stat_response", func() ([]byte, error) {
				return EncodeStatResponse(&StatResponse{Status: dli.StatusOK, Payload: []byte("OK-STAT"), Error: ""})
			}),
			"ext_admin_request": mustEnc("ext_admin_request", func() ([]byte, error) {
				return EncodeExtAdminRequest(&ExtAdminRequest{Action: "swap", Args: map[string]string{"blade": "yield_rules", "version": "v2"}})
			}),
			"ext_admin_response": mustEnc("ext_admin_response", func() ([]byte, error) {
				return EncodeExtAdminResponse(&ExtAdminResponse{Status: dli.StatusOK, Payload: []byte(`{"swapped":true}`), Error: ""})
			}),
			"reorg_admin_request": mustEnc("reorg_admin_request", func() ([]byte, error) {
				return EncodeReorgAdminRequest(&ReorgAdminRequest{Action: "start", TreeName: "PNRTree", NewAnchors: 4096, NewRandomizer: "fnv1a_v2", UORSize: 64, PaceMS: 5})
			}),
			"reorg_admin_response": mustEnc("reorg_admin_response", func() ([]byte, error) {
				return EncodeReorgAdminResponse(&ReorgAdminResponse{OK: true, Message: "reorg running", Data: []byte(`{"tree":"PNRTree","state":"RUNNING"}`)})
			}),
			"open_pcb_request": mustEnc("open_pcb_request", func() ([]byte, error) {
				return EncodeOpenPCBRequest(&OpenPCBRequest{ViewName: "AgentBookingView", Flags: 1})
			}),
			"open_pcb_response": mustEnc("open_pcb_response", func() ([]byte, error) {
				return EncodeOpenPCBResponse(&OpenPCBResponse{Status: dli.StatusOK, PCBID: 99, ViewName: "AgentBookingView", Message: ""})
			}),
			"close_pcb_request": mustEnc("close_pcb_request", func() ([]byte, error) { return EncodeClosePCBRequest(&ClosePCBRequest{PCBID: 99, Commit: true}) }),
			"close_pcb_response": mustEnc("close_pcb_response", func() ([]byte, error) {
				return EncodeClosePCBResponse(&ClosePCBResponse{Status: dli.StatusOK, Message: "committed"})
			}),
			"ha_redirect": mustEnc("ha_redirect", func() ([]byte, error) {
				return EncodeHARedirect(&HARedirect{LeaderAddr: "10.0.0.1:7443", Epoch: 7, Reason: "standby"})
			}),
			"error_payload": mustEnc("error_payload", func() ([]byte, error) {
				return EncodeErrorPayload(&ErrorPayload{Status: dli.StatusAM, Code: 403, Message: "denied"})
			}),
			"lo_open_request": mustEnc("lo_open_request", func() ([]byte, error) {
				return EncodeLOOpenRequest(&LOOpenRequest{TxID: 9, Space: "sb0", Flags: 2, Handle: &lo, InitialData: []byte("init")})
			}),
			"lo_read_request": mustEnc("lo_read_request", func() ([]byte, error) {
				return EncodeLOReadRequest(&LOReadRequest{TxID: 9, Handle: lo, Offset: 128, Length: 256})
			}),
			"lo_write_request": mustEnc("lo_write_request", func() ([]byte, error) {
				return EncodeLOWriteRequest(&LOWriteRequest{TxID: 9, Handle: lo, Offset: 64, Data: []byte("blob-data")})
			}),
			"lo_stat_request": mustEnc("lo_stat_request", func() ([]byte, error) { return EncodeLOStatRequest(&LOStatRequest{TxID: 9, Handle: lo}) }),
			"lo_response": mustEnc("lo_response", func() ([]byte, error) {
				return EncodeLOResponse(&LOResponse{Status: dli.StatusOK, Message: "", TxID: 9, Handle: lo, Data: []byte("ok"), Size: 8192, EOF: true})
			}),
			"call_request_full":     mustEnc("call_request_full", func() ([]byte, error) { return EncodeCallRequest(callReq) }),
			"call_response_path":    mustEnc("call_response_path", func() ([]byte, error) { return EncodeCallResponse(callResp) }),
			"analyze_request_topk":  mustEnc("analyze_request_topk", func() ([]byte, error) { return EncodeAnalyzeRequest(analyzeReq) }),
			"analyze_response_full": mustEnc("analyze_response_full", func() ([]byte, error) { return EncodeAnalyzeResponse(analyzeResp) }),
			"analyze_response_nan": mustEnc("analyze_response_nan", func() ([]byte, error) {
				return EncodeAnalyzeResponse(&dli.AnalyzeResponse{SumF64: math.Float64frombits(0xfff8000000001234)})
			}),
		},
	}

	decoders := map[string]func([]byte) error{
		"hello_request":         func(b []byte) error { _, err := DecodeHelloRequest(b); return err },
		"hello_response":        func(b []byte) error { _, err := DecodeHelloResponse(b); return err },
		"auth_request":          func(b []byte) error { _, err := DecodeAuthRequest(b); return err },
		"auth_response":         func(b []byte) error { _, err := DecodeAuthResponse(b); return err },
		"ddl_request":           func(b []byte) error { _, err := DecodeDDLRequest(b); return err },
		"ddl_response":          func(b []byte) error { _, err := DecodeDDLResponse(b); return err },
		"stat_request":          func(b []byte) error { _, err := DecodeStatRequest(b); return err },
		"stat_response":         func(b []byte) error { _, err := DecodeStatResponse(b); return err },
		"ext_admin_request":     func(b []byte) error { _, err := DecodeExtAdminRequest(b); return err },
		"ext_admin_response":    func(b []byte) error { _, err := DecodeExtAdminResponse(b); return err },
		"reorg_admin_request":   func(b []byte) error { _, err := DecodeReorgAdminRequest(b); return err },
		"reorg_admin_response":  func(b []byte) error { _, err := DecodeReorgAdminResponse(b); return err },
		"open_pcb_request":      func(b []byte) error { _, err := DecodeOpenPCBRequest(b); return err },
		"open_pcb_response":     func(b []byte) error { _, err := DecodeOpenPCBResponse(b); return err },
		"close_pcb_request":     func(b []byte) error { _, err := DecodeClosePCBRequest(b); return err },
		"close_pcb_response":    func(b []byte) error { _, err := DecodeClosePCBResponse(b); return err },
		"ha_redirect":           func(b []byte) error { _, err := DecodeHARedirect(b); return err },
		"error_payload":         func(b []byte) error { _, err := DecodeErrorPayload(b); return err },
		"lo_open_request":       func(b []byte) error { _, err := DecodeLOOpenRequest(b); return err },
		"lo_read_request":       func(b []byte) error { _, err := DecodeLOReadRequest(b); return err },
		"lo_write_request":      func(b []byte) error { _, err := DecodeLOWriteRequest(b); return err },
		"lo_stat_request":       func(b []byte) error { _, err := DecodeLOStatRequest(b); return err },
		"lo_response":           func(b []byte) error { _, err := DecodeLOResponse(b); return err },
		"call_request_full":     func(b []byte) error { _, err := DecodeCallRequest(b); return err },
		"call_response_path":    func(b []byte) error { _, err := DecodeCallResponse(b); return err },
		"analyze_request_topk":  func(b []byte) error { _, err := DecodeAnalyzeRequest(b); return err },
		"analyze_response_full": func(b []byte) error { _, err := DecodeAnalyzeResponse(b); return err },
		"analyze_response_nan":  func(b []byte) error { _, err := DecodeAnalyzeResponse(b); return err },
	}
	return fix, decoders
}

func TestGoldenWireVectors(t *testing.T) {
	generated, decoders := buildGoldenPayloads(t)
	goldenPath := filepath.Join("..", "..", "sdk", "golden_vectors.json")

	if os.Getenv("CLADE_UPDATE_GOLDEN") == "1" {
		if err := os.MkdirAll(filepath.Dir(goldenPath), 0o755); err != nil {
			t.Fatal(err)
		}
		raw, err := json.MarshalIndent(generated, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		raw = append(raw, '\n')
		if err := os.WriteFile(goldenPath, raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	raw, err := os.ReadFile(goldenPath)
	if err != nil {
		t.Fatalf("read %s: %v (run with CLADE_UPDATE_GOLDEN=1 to regenerate)", goldenPath, err)
	}
	var want goldenFixture
	if err := json.Unmarshal(raw, &want); err != nil {
		t.Fatalf("parse %s: %v", goldenPath, err)
	}

	for s, wantHex := range want.Dec128BID128 {
		gotHex := generated.Dec128BID128[s]
		if gotHex != wantHex {
			t.Errorf("Dec128(%q) BID128 mismatch:\ngot:  %s\nwant: %s", s, gotHex, wantHex)
		}
	}
	for name, wantHex := range want.Frames {
		gotHex := generated.Frames[name]
		if gotHex != wantHex {
			t.Errorf("Frame %s mismatch:\ngot:  %s\nwant: %s", name, gotHex, wantHex)
		}
		rawBytes, err := hex.DecodeString(wantHex)
		if err != nil {
			t.Fatalf("decode hex %s: %v", name, err)
		}
		if _, err := DecodeHeader(rawBytes); err != nil {
			t.Errorf("DecodeHeader(%s): %v", name, err)
		}
	}
	for name, wantHex := range want.Payloads {
		gotHex := generated.Payloads[name]
		if gotHex != wantHex {
			t.Errorf("Payload %s byte-for-byte mismatch:\ngot:  %s\nwant: %s", name, gotHex, wantHex)
		}
		rawBytes, err := hex.DecodeString(wantHex)
		if err != nil {
			t.Fatalf("decode hex %s: %v", name, err)
		}
		decFn, ok := decoders[name]
		if !ok {
			t.Errorf("missing decoder for %s", name)
			continue
		}
		if err := decFn(rawBytes); err != nil {
			t.Errorf("decode %s failed: %v", name, err)
		}
		if !bytes.Equal(rawBytes, mustDecodeHex(t, gotHex)) {
			t.Errorf("raw byte mismatch for %s", name)
		}
	}
}

func mustDecodeHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
