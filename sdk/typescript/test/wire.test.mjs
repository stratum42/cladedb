// Copyright 2026 The CladeDB Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  ALPN,
  AnalyzeOp,
  BitString,
  CompareOp,
  Dec128,
  Flag,
  HEADER_SIZE,
  InMemoryTransport,
  LOHandle,
  LinkPtr,
  MAX_FRAME_PAYLOAD,
  Op,
  RID,
  RedirectError,
  StatusCode,
  TimestampNS,
  UUIDBytes,
  Verb,
  WireError,
  CladeClient,
  andExpr,
  decodeAnalyzeRequest,
  decodeAnalyzeResponse,
  decodeAuthRequest,
  decodeAuthResponse,
  decodeExtAdminRequest,
  decodeExtAdminResponse,
  decodeCallRequest,
  decodeCallResponse,
  decodeClosePCBRequest,
  decodeClosePCBResponse,
  decodeDDLRequest,
  decodeDDLResponse,
  decodeErrorPayload,
  decodeFrame,
  decodeHARedirect,
  decodeHeader,
  decodeHelloRequest,
  decodeHelloResponse,
  decodeLOOpenRequest,
  decodeLOReadRequest,
  decodeLOResponse,
  decodeLOStatRequest,
  decodeLOWriteRequest,
  decodeStatRequest,
  decodeStatResponse,
  decodeOpenPCBRequest,
  decodeOpenPCBResponse,
  decodeReorgAdminRequest,
  decodeReorgAdminResponse,
  encodeAnalyzeRequest,
  encodeAnalyzeResponse,
  encodeAuthRequest,
  encodeAuthResponse,
  encodeExtAdminRequest,
  encodeExtAdminResponse,
  encodeCallRequest,
  encodeCallResponse,
  encodeClosePCBRequest,
  encodeClosePCBResponse,
  encodeDDLRequest,
  encodeDDLResponse,
  encodeErrorPayload,
  encodeFrame,
  encodeHARedirect,
  encodeHeader,
  encodeHelloRequest,
  encodeHelloResponse,
  encodeLOOpenRequest,
  encodeLOReadRequest,
  encodeLOResponse,
  encodeLOStatRequest,
  encodeLOWriteRequest,
  encodeStatRequest,
  encodeStatResponse,
  encodeOpenPCBRequest,
  encodeOpenPCBResponse,
  encodeReorgAdminRequest,
  encodeReorgAdminResponse,
  formatSSA,
  int64,
  isControlOp,
  newHeader,
  orExpr,
  predExpr,
  ssa,
  uint64,
} from "../src/index.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const goldenPath = path.resolve(__dirname, "../../golden_vectors.json");
const golden = JSON.parse(fs.readFileSync(goldenPath, "utf8"));

const toHex = (bytes) => Buffer.from(bytes).toString("hex");
const fromHex = (hex) => new Uint8Array(Buffer.from(hex, "hex"));
const utf8 = (s) => new TextEncoder().encode(s);

test("protocol constants and all 16 Op codes", () => {
  assert.equal(golden.protocol, ALPN);
  assert.equal(Object.keys(Op).length, 16);
  assert.equal(Op.Hello, 1);
  assert.equal(Op.HARedirect, 15);
  assert.equal(Op.ReorgAdmin, 0x10);
  assert.equal(isControlOp(Op.ReorgAdmin), true);
  assert.equal(isControlOp(Op.DLICall), false);
});

test("Dec128 BID128 golden bytes match Go pkg/wire bit-for-bit", () => {
  for (const [text, wantHex] of Object.entries(golden.dec128_bid128)) {
    const d = Dec128.fromString(text);
    assert.equal(toHex(d.toBID128Bytes()), wantHex, `Dec128(${text}) BID128 mismatch`);
    const rt = Dec128.fromBID128Bytes(fromHex(wantHex));
    assert.equal(rt.toString(), text, `Dec128(${text}) round-trip string mismatch`);
    assert.equal(toHex(rt.toBID128Bytes()), wantHex);
  }
});

test("golden frame headers match Go pkg/wire byte-for-byte", () => {
  const hDLI = newHeader(Op.DLICall, Flag.Trace | Flag.PathCall, 0x1122334455667788n, 123456, 0xbeef);
  const encDLI = encodeHeader(hDLI);
  assert.equal(toHex(encDLI), golden.frames.header_dli_call);
  assert.deepEqual(decodeHeader(encDLI), hDLI);

  const hReorg = newHeader(Op.ReorgAdmin, Flag.None, 777n, 64, 0);
  const encReorg = encodeHeader(hReorg);
  assert.equal(toHex(encReorg), golden.frames.header_reorg_admin);
  assert.deepEqual(decodeHeader(encReorg), hReorg);
});

test("all 28 golden wire payloads match Go pkg/wire byte-for-byte", () => {
  const decMain = Dec128.fromString("123456.78901234");
  const decNeg = Dec128.fromString("-9876543210.12345");
  const bs = BitString.parse("1011001110");
  const ts = TimestampNS.fromDate(new Date("2026-11-24T12:34:56.789Z"));
  const uuid = new UUIDBytes(new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]));
  const lo = new LOHandle(3, 0x05, 9, 424242n, 8192n);
  const lp = new LinkPtr(2, 4, 1, new RID(1, 0x0000000100000063n, 7));
  const rid = new RID(2, 0x0000000200000011n, 3);

  const qual = andExpr(
    predExpr("acct_id", CompareOp.Eq, "A100"),
    orExpr(predExpr("balance", CompareOp.Ge, decMain), predExpr("status", CompareOp.In, ["OPEN", "VIP"])),
  );

  const callReq = {
    verb: Verb.GU,
    viewName: "V_BOOKING",
    txId: 777n,
    ssas: [
      ssa("PNR").index("idx_pnr").pathCall().pin().andQual(qual).build(),
      ssa("Coupon").first().match("name", "smith*").build(),
    ],
    segment: "Coupon",
    fields: {
      null_f: null,
      bool_f: true,
      i64_f: int64(-9999999999n),
      u64_f: uint64(18446744073709551000n),
      f64_f: 3.141592653589793,
      str_f: "hello-cladedb",
      bytes_f: new Uint8Array([0xde, 0xad, 0xbe, 0xef]),
      dec_f: decMain,
      lo_f: lo,
      link_f: lp,
      rid_f: rid,
      bits_f: bs,
      time_f: ts,
      uuid_f: uuid,
      nested_f: ["x", int64(42), decMain],
    },
    raw: new Uint8Array([1, 2, 3, 4]),
    pathData: [
      { segment: "PNR", rid, schemaGen: 2, raw: new Uint8Array([9, 8]), fields: { pnr: "CL1234" } },
    ],
    loHandle: lo,
    loOffset: 512n,
    loLength: 4096,
    loData: utf8("chunk-bytes"),
    loSpace: "sblob0",
    loFlags: 3,
    followLink: "FLIGHT_LINK",
  };

  const callResp = {
    status: StatusCode.GK,
    message: "segment type changed",
    txId: 777n,
    segment: {
      segment: "Coupon",
      rid,
      schemaGen: 3,
      raw: new Uint8Array([0x10, 0x20]),
      fields: { fare: decMain, seat: "12A" },
    },
    path: [
      { segment: "PNR", rid: new RID(1, 5, 0), schemaGen: 1, raw: new Uint8Array(0), fields: { pnr: "CL1234" } },
      { segment: "Coupon", rid, schemaGen: 3, raw: new Uint8Array(0), fields: { fare: decMain, seat: "12A" } },
    ],
    loHandle: lo,
    loData: utf8("payload-lo"),
    trace: {
      pagesRead: 1,
      raaHits: 1,
      overflowHops: 0,
      indexUsed: "idx_pnr",
      bladeUsed: "trigram",
      latencyNs: 42100n,
      isolation: "snapshot",
    },
  };

  const analyzeReq = {
    op: AnalyzeOp.TopKDotI8,
    viewName: "V_ANALYTICS",
    segment: "Passenger",
    field: "fare",
    fieldB: "embedding",
    groupByField: "cabin",
    queryVecI8: [-128, -1, 0, 1, 127],
    topK: 10,
    filter: predExpr("active", CompareOp.Eq, true),
    verifyParity: true,
    txId: 55n,
  };

  const analyzeResp = {
    status: "",
    message: "",
    count: 100000n,
    sumDec128: decNeg,
    sumF64: 1234.5,
    minF64: -10.25,
    maxF64: 999.75,
    avgF64: 42.125,
    sumI64: 999999n,
    topK: [{ rid: new RID(1, 2, 3), key: "PNR1", score: 512n, scoreF64: 0.99, fields: { name: "Alice" } }],
    groups: {
      FIRST: {
        key: "FIRST",
        count: 50n,
        sumDec128: decMain,
        sumF64: 500,
        minF64: 10,
        maxF64: 20,
        avgF64: 15,
        sumI64: 500n,
      },
      ECON: {
        key: "ECON",
        count: 950n,
        sumDec128: Dec128.fromInt(1200),
        sumF64: 1200,
        minF64: 0,
        maxF64: 0,
        avgF64: 0,
        sumI64: 0n,
      },
    },
    backend: "metal",
    parityVerified: true,
    paritySha256: "deadbeef",
    latencyNs: 150000n,
    pagesScanned: 64,
  };

  const analyzeRespNaN = {
    status: "",
    message: "",
    count: 0n,
    sumDec128: Dec128.zero(),
    sumF64: Number.NaN,
    minF64: 0,
    maxF64: 0,
    avgF64: 0,
    sumI64: 0n,
    topK: [],
    groups: {},
    backend: "",
    parityVerified: false,
    paritySha256: "",
    latencyNs: 0n,
    pagesScanned: 0,
  };

  const cases = [
    ["hello_request", { clientName: "cladedb-polyglot", clientVersion: "1.0.0", features: 1n }, encodeHelloRequest, decodeHelloRequest],
    ["hello_response", { serverName: "claded", serverVersion: "1.0.0", sessionId: 42n, features: 3n, maxFrameBytes: MAX_FRAME_PAYLOAD }, encodeHelloResponse, decodeHelloResponse],
    ["auth_request", { mechanism: "token", principal: "agent-01", token: new Uint8Array([0xca, 0xfe, 0xba, 0xbe]) }, encodeAuthRequest, decodeAuthRequest],
    ["auth_response", { authenticated: true, sessionId: 42n, principal: "agent-01", message: "ok" }, encodeAuthResponse, decodeAuthResponse],
    ["ddl_request", { ddl: "SPACE db1 TYPE dbspace PAGE 16K LOGGED SIZE 1G;" }, encodeDDLRequest, decodeDDLRequest],
    ["ddl_response", { status: "", summary: "applied 1 statement", error: "" }, encodeDDLResponse, decodeDDLResponse],
    ["stat_request", { flags: "-u" }, encodeStatRequest, decodeStatRequest],
    ["stat_response", { status: "", payload: utf8("OK-STAT"), error: "" }, encodeStatResponse, decodeStatResponse],
    ["ext_admin_request", { action: "swap", args: { blade: "yield_rules", version: "v2" } }, encodeExtAdminRequest, decodeExtAdminRequest],
    ["ext_admin_response", { status: "", payload: utf8('{"swapped":true}'), error: "" }, encodeExtAdminResponse, decodeExtAdminResponse],
    ["reorg_admin_request", { action: "start", treeName: "PNRTree", newAnchors: 4096, newRandomizer: "fnv1a_v2", uorSize: 64, paceMs: 5 }, encodeReorgAdminRequest, decodeReorgAdminRequest],
    ["reorg_admin_response", { ok: true, message: "reorg running", data: utf8('{"tree":"PNRTree","state":"RUNNING"}') }, encodeReorgAdminResponse, decodeReorgAdminResponse],
    ["open_pcb_request", { viewName: "AgentBookingView", flags: 1 }, encodeOpenPCBRequest, decodeOpenPCBRequest],
    ["open_pcb_response", { status: "", pcbId: 99n, viewName: "AgentBookingView", message: "" }, encodeOpenPCBResponse, decodeOpenPCBResponse],
    ["close_pcb_request", { pcbId: 99n, commit: true }, encodeClosePCBRequest, decodeClosePCBRequest],
    ["close_pcb_response", { status: "", message: "committed" }, encodeClosePCBResponse, decodeClosePCBResponse],
    ["ha_redirect", { leaderAddr: "10.0.0.1:7443", epoch: 7n, reason: "standby" }, encodeHARedirect, decodeHARedirect],
    ["error_payload", { status: "AM", code: 403, message: "denied" }, encodeErrorPayload, decodeErrorPayload],
    ["lo_open_request", { txId: 9n, space: "sb0", flags: 2, handle: lo, initialData: utf8("init") }, encodeLOOpenRequest, decodeLOOpenRequest],
    ["lo_read_request", { txId: 9n, handle: lo, offset: 128n, length: 256 }, encodeLOReadRequest, decodeLOReadRequest],
    ["lo_write_request", { txId: 9n, handle: lo, offset: 64n, data: utf8("blob-data") }, encodeLOWriteRequest, decodeLOWriteRequest],
    ["lo_stat_request", { txId: 9n, handle: lo }, encodeLOStatRequest, decodeLOStatRequest],
    ["lo_response", { status: "", message: "", txId: 9n, handle: lo, data: utf8("ok"), size: 8192n, eof: true }, encodeLOResponse, decodeLOResponse],
    ["call_request_full", callReq, encodeCallRequest, decodeCallRequest],
    ["call_response_path", callResp, encodeCallResponse, decodeCallResponse],
    ["analyze_request_topk", analyzeReq, encodeAnalyzeRequest, decodeAnalyzeRequest],
    ["analyze_response_full", analyzeResp, encodeAnalyzeResponse, decodeAnalyzeResponse],
    ["analyze_response_nan", analyzeRespNaN, encodeAnalyzeResponse, decodeAnalyzeResponse],
  ];

  assert.deepEqual(
    cases.map(([n]) => n).sort(),
    Object.keys(golden.payloads).sort(),
  );

  for (const [name, obj, encFn, decFn] of cases) {
    const wantHex = golden.payloads[name];
    const gotBytes = encFn(obj);
    assert.equal(toHex(gotBytes), wantHex, `${name} encode diverged from Go pkg/wire`);
    const decoded = decFn(fromHex(wantHex));
    const reencoded = encFn(decoded);
    assert.equal(toHex(reencoded), wantHex, `${name} decode->re-encode diverged`);
    if (name === "analyze_response_nan") {
      assert.equal(Number.isNaN(decoded.sumF64), true);
    }
  }
});

test("fluent SSA formatting and wire security bounds", () => {
  const built = ssa("Account")
    .index("idx_status")
    .pathCall()
    .first()
    .eq("acct_id", "A1")
    .ge("balance", Dec128.fromString("100.00"))
    .build();
  assert.equal(formatSSA(built), "Account@idx_status*DF(acct_id = 'A1' AND balance >= 100.00)");

  const valid = encodeStatRequest({ flags: "-u" });
  const trailing = new Uint8Array(valid.length + 1);
  trailing.set(valid, 0);
  assert.throws(() => decodeStatRequest(trailing), WireError);

  const badUTF8 = new Uint8Array([2, 0, 0, 0, 0xff, 0xfe]);
  assert.throws(() => decodeDDLRequest(badUTF8), WireError);

  const crafted = new Uint8Array([0xff, 0xff, 0xff, 0x7f, 0, 0, 0, 0]);
  assert.throws(() => decodeDDLRequest(crafted), WireError);

  let deep = predExpr("a", CompareOp.Eq, int64(1));
  for (let i = 0; i < 70; i++) {
    deep = andExpr(deep, predExpr("b", CompareOp.Eq, int64(2)));
  }
  assert.throws(() => encodeCallRequest({ verb: Verb.GU, ssas: [ssa("S").andQual(deep).build()] }), WireError);

  const framed = encodeFrame(Op.DDL, valid, Flag.Trace, 99n);
  assert.equal(framed.byteLength, HEADER_SIZE + valid.byteLength);
  const { header, payload } = decodeFrame(framed);
  assert.equal(header.op, Op.DDL);
  assert.equal(header.reqId, 99n);
  assert.equal(toHex(payload), toHex(valid));
});

test("CladeClient + PCB async lifecycle, sweep, reorg, and HA redirect", async () => {
  let redirectOn = false;
  const transport = new InMemoryTransport((hdr, payload) => {
    switch (hdr.op) {
      case Op.Hello:
        return [{ op: Op.Hello, payload: encodeHelloResponse({ serverName: "claded", serverVersion: "1.0", sessionId: 88n, features: 1n, maxFrameBytes: MAX_FRAME_PAYLOAD }) }];
      case Op.Auth: {
        const req = decodeAuthRequest(payload);
        return [{ op: Op.Auth, payload: encodeAuthResponse({ authenticated: true, sessionId: 88n, principal: req.principal, message: "ok" }) }];
      }
      case Op.DDL: {
        if (redirectOn) {
          return [{ op: Op.HARedirect, payload: encodeHARedirect({ leaderAddr: "10.0.0.9:7443", epoch: 5n, reason: "standby" }) }];
        }
        const req = decodeDDLRequest(payload);
        return [{ op: Op.DDL, payload: encodeDDLResponse({ status: "", summary: "OK:" + req.ddl, error: "" }) }];
      }
      case Op.Stat: {
        const req = decodeStatRequest(payload);
        return [{ op: Op.Stat, payload: encodeStatResponse({ status: "", payload: utf8("STAT " + req.flags), error: "" }) }];
      }
      case Op.ReorgAdmin: {
        const req = decodeReorgAdminRequest(payload);
        return [{ op: Op.ReorgAdmin, payload: encodeReorgAdminResponse({ ok: true, message: "ok", data: utf8(`{"action":"${req.action}","tree":"${req.treeName}"}`) }) }];
      }
      case Op.OpenPCB: {
        const req = decodeOpenPCBRequest(payload);
        return [{ op: Op.OpenPCB, payload: encodeOpenPCBResponse({ status: "", pcbId: 101n, viewName: req.viewName, message: "" }) }];
      }
      case Op.ClosePCB:
        return [{ op: Op.ClosePCB, payload: encodeClosePCBResponse({ status: "", message: "" }) }];
      case Op.DLICall: {
        const req = decodeCallRequest(payload);
        if ((hdr.flags & Flag.StreamSweep) !== 0) {
          return [
            {
              op: Op.DLISweepChunk,
              payload: encodeCallResponse({
                status: "",
                message: "",
                txId: 0n,
                segment: { segment: "Coupon", rid: new RID(1, 1, 0), schemaGen: 1, raw: new Uint8Array(0), fields: { seq: int64(0) } },
                path: [],
                loHandle: null,
                loData: new Uint8Array(0),
                trace: { pagesRead: 0, raaHits: 0, overflowHops: 0, indexUsed: "", bladeUsed: "", latencyNs: 0n, isolation: "" },
              }),
            },
            { op: Op.DLISweepChunk, flags: Flag.EndOfStream, payload: new Uint8Array(0) },
          ];
        }
        return [
          {
            op: Op.DLICall,
            payload: encodeCallResponse({
              status: "",
              message: "",
              txId: req.verb === Verb.SYNC || req.verb === Verb.ROLB ? 0n : 500n,
              segment: { segment: "Account", rid: new RID(1, 2, 3), schemaGen: 1, raw: new Uint8Array(0), fields: { balance: Dec128.fromString("420.50") } },
              path: [{ segment: "Account", rid: new RID(1, 2, 3), schemaGen: 1, raw: new Uint8Array(0), fields: { balance: Dec128.fromString("420.50") } }],
              loHandle: null,
              loData: new Uint8Array(0),
              trace: { pagesRead: 1, raaHits: 1, overflowHops: 0, indexUsed: "", bladeUsed: "", latencyNs: 1000n, isolation: "snapshot" },
            }),
          },
        ];
      }
      case Op.Analyze:
        return [
          {
            op: Op.Analyze,
            payload: encodeAnalyzeResponse({
              status: "",
              message: "",
              count: 10n,
              sumDec128: Dec128.fromString("1000.00"),
              sumF64: 1000,
              minF64: 0,
              maxF64: 0,
              avgF64: 0,
              sumI64: 0n,
              topK: [],
              groups: {},
              backend: "accelerate",
              parityVerified: true,
              paritySha256: "abc",
              latencyNs: 500n,
              pagesScanned: 1,
            }),
          },
        ];
      default:
        throw new Error(`unexpected op ${hdr.op}`);
    }
  });

  const cli = await CladeClient.fromTransport(transport, {
    auth: { mechanism: "token", principal: "ts-agent", token: utf8("secret") },
  });
  try {
    assert.equal(cli.sessionId, 88n);
    assert.equal(await cli.applyDDL("SPACE db1 TYPE dbspace;"), "OK:SPACE db1 TYPE dbspace;");
    assert.equal(new TextDecoder().decode(await cli.stat("-u")), "STAT -u");
    assert.equal(
      new TextDecoder().decode(await cli.startOnlineReorg("PNR", { newAnchors: 4096 })),
      '{"action":"start","tree":"PNR"}',
    );

    const pcb = await cli.openPCB("AgentBookingView");
    pcb.withTrace(true);
    const resp = await pcb.getUnique(ssa("Account").eq("acct_id", "A1").pathCall());
    assert.equal(resp.status, "");
    assert.equal(resp.txId, 500n);
    assert.equal(resp.segment.fields.balance.toString(), "420.50");
    assert.equal(resp.trace.raaHits, 1);

    const items = [];
    for await (const chunk of await pcb.sweep(ssa("Coupon"))) {
      items.push(chunk);
    }
    assert.equal(items.length, 1);

    const an = await pcb.analyze({ op: AnalyzeOp.Sum, segment: "Account", field: "balance", verifyParity: true });
    assert.equal(an.parityVerified, true);
    assert.equal(an.sumDec128.toString(), "1000.00");

    await pcb.sync();
    assert.equal(pcb.txId, 0n);
    await pcb.close();

    redirectOn = true;
    await assert.rejects(
      () => cli.applyDDL("SPACE s2 TYPE dbspace;"),
      (err) => err instanceof RedirectError && err.leaderAddr === "10.0.0.9:7443" && err.epoch === 5n,
    );
  } finally {
    await cli.close();
  }
});
