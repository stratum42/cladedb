// Copyright 2026 The CladeDB Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package wire

import (
	"testing"

	"github.com/stratum42/cladedb/pkg/dli"
)

func TestFabricWireOpsRoundTrip(t *testing.T) {
	for _, op := range []Op{OpAAACoA, OpAAADisconnect, OpSessionResume, OpWatchdog, OpDLIBurst, OpKVOp, OpKVWatch} {
		if !op.Valid() {
			t.Fatalf("op %v should be valid", op)
		}
		if op == OpDLIBurst {
			if op.IsControl() {
				t.Fatalf("OpDLIBurst should not be Stream 0 control op")
			}
		} else if !op.IsControl() {
			t.Fatalf("op %v should be Stream 0 control op", op)
		}
	}

	coa := &AAACoARequest{
		SessionID:      "sess-1",
		AllowedViews:   []string{"v_bi"},
		MaxProcOpt:     "G",
		SessionTimeout: 300,
		Reason:         "narrow agent scope",
	}
	b, err := EncodeAAACoARequest(coa)
	if err != nil {
		t.Fatalf("EncodeAAACoARequest: %v", err)
	}
	gotCoA, err := DecodeAAACoARequest(b)
	if err != nil || gotCoA.MaxProcOpt != "G" || gotCoA.SessionID != "sess-1" {
		t.Fatalf("DecodeAAACoARequest mismatch: %+v err=%v", gotCoA, err)
	}

	burstReq := &DLIBurstRequest{
		StopOnError: true,
		Calls: []*dli.CallRequest{
			{Verb: dli.VerbGU, ViewName: "v_order", Segment: "ORDER"},
			{Verb: dli.VerbGNP, ViewName: "v_order", Segment: "ITEM"},
		},
	}
	bb, err := EncodeDLIBurstRequest(burstReq)
	if err != nil {
		t.Fatalf("EncodeDLIBurstRequest: %v", err)
	}
	gotBurst, err := DecodeDLIBurstRequest(bb)
	if err != nil || !gotBurst.StopOnError || len(gotBurst.Calls) != 2 || gotBurst.Calls[1].Verb != dli.VerbGNP {
		t.Fatalf("DecodeDLIBurstRequest mismatch: %+v err=%v", gotBurst, err)
	}

	burstResp := &DLIBurstResponse{
		StatusBitmap: []byte{0x03},
		Responses: []*dli.CallResponse{
			{Status: dli.StatusOK},
			{Status: dli.StatusOK},
		},
	}
	brb, err := EncodeDLIBurstResponse(burstResp)
	if err != nil {
		t.Fatalf("EncodeDLIBurstResponse: %v", err)
	}
	gotBResp, err := DecodeDLIBurstResponse(brb)
	if err != nil || len(gotBResp.Responses) != 2 || gotBResp.StatusBitmap[0] != 0x03 {
		t.Fatalf("DecodeDLIBurstResponse mismatch: %+v err=%v", gotBResp, err)
	}

	kvReq := &KVOpRequest{
		Space:    "mem_rates",
		Op:       "INCR_DEC128_CAP",
		Path:     "tenant:acme/sess:1/spend",
		DecDelta: "0.0025",
		DecCap:   "5.0000",
		TTLMS:    60000,
	}
	kb, err := EncodeKVOpRequest(kvReq)
	if err != nil {
		t.Fatalf("EncodeKVOpRequest: %v", err)
	}
	gotKV, err := DecodeKVOpRequest(kb)
	if err != nil || gotKV.DecCap != "5.0000" || gotKV.TTLMS != 60000 {
		t.Fatalf("DecodeKVOpRequest mismatch: %+v err=%v", gotKV, err)
	}
}
