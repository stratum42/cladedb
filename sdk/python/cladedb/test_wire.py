# Copyright 2026 The CladeDB Authors. All rights reserved.
# Use of this source code is governed by a BSD-style
# license that can be found in the LICENSE file.

"""Byte-for-byte golden wire verification and async client tests for CladeDB Python SDK."""

from __future__ import annotations

import asyncio
import datetime
import json
import math
import pathlib
import struct
import unittest
from typing import Any

from cladedb import (
    ALPN,
    HEADER_SIZE,
    MAX_FRAME_PAYLOAD,
    AnalyzeOp,
    AnalyzeRequest,
    AnalyzeResponse,
    AuthRequest,
    AuthResponse,
    BitString,
    ExtAdminRequest,
    ExtAdminResponse,
    CallRequest,
    CallResponse,
    ClosePCBRequest,
    ClosePCBResponse,
    CmdCode,
    CompareOp,
    DDLRequest,
    DDLResponse,
    Dec128,
    ErrorPayload,
    ExecTrace,
    Flag,
    GroupAgg,
    HARedirect,
    Header,
    HelloRequest,
    HelloResponse,
    InMemoryTransport,
    LOHandle,
    LOOpenRequest,
    LOReadRequest,
    LOResponse,
    LOStatRequest,
    LOWriteRequest,
    LinkPtr,
    StatRequest,
    StatResponse,
    Op,
    OpenPCBRequest,
    OpenPCBResponse,
    RID,
    RedirectError,
    ReorgAdminRequest,
    ReorgAdminResponse,
    SSA,
    SegmentData,
    StatusCode,
    TimestampNS,
    TopKHit,
    UUIDBytes,
    Uint64,
    Verb,
    WireError,
    CladeClient,
    pred_expr,
    qual_and,
    qual_or,
)
from cladedb.wire import (
    decode_analyze_request,
    decode_analyze_response,
    decode_auth_request,
    decode_auth_response,
    decode_ext_admin_request,
    decode_ext_admin_response,
    decode_call_request,
    decode_call_response,
    decode_close_pcb_request,
    decode_close_pcb_response,
    decode_ddl_request,
    decode_ddl_response,
    decode_error_payload,
    decode_frame,
    decode_ha_redirect,
    decode_header,
    decode_hello_request,
    decode_hello_response,
    decode_lo_open_request,
    decode_lo_read_request,
    decode_lo_response,
    decode_lo_stat_request,
    decode_lo_write_request,
    decode_stat_request,
    decode_stat_response,
    decode_open_pcb_request,
    decode_open_pcb_response,
    decode_reorg_admin_request,
    decode_reorg_admin_response,
    encode_analyze_request,
    encode_analyze_response,
    encode_auth_request,
    encode_auth_response,
    encode_ext_admin_request,
    encode_ext_admin_response,
    encode_call_request,
    encode_call_response,
    encode_close_pcb_request,
    encode_close_pcb_response,
    encode_ddl_request,
    encode_ddl_response,
    encode_error_payload,
    encode_frame,
    encode_ha_redirect,
    encode_header,
    encode_hello_request,
    encode_hello_response,
    encode_lo_open_request,
    encode_lo_read_request,
    encode_lo_response,
    encode_lo_stat_request,
    encode_lo_write_request,
    encode_stat_request,
    encode_stat_response,
    encode_open_pcb_request,
    encode_open_pcb_response,
    encode_reorg_admin_request,
    encode_reorg_admin_response,
)

GOLDEN_PATH = pathlib.Path(__file__).resolve().parents[2] / "golden_vectors.json"


class TestGoldenWireCompatibility(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        with GOLDEN_PATH.open("r", encoding="utf-8") as fh:
            cls.golden = json.load(fh)

    def test_protocol_and_all_16_ops(self) -> None:
        self.assertEqual(self.golden["protocol"], ALPN)
        self.assertEqual(len(Op), 16)
        self.assertEqual(Op.HELLO, 1)
        self.assertEqual(Op.HA_REDIRECT, 15)
        self.assertEqual(Op.REORG_ADMIN, 0x10)
        self.assertTrue(Op.REORG_ADMIN.is_control())
        self.assertFalse(Op.DLI_CALL.is_control())

    def test_dec128_bid128_golden_bytes(self) -> None:
        for text, want_hex in self.golden["dec128_bid128"].items():
            d = Dec128.from_str(text)
            got_hex = d.to_bid128_bytes().hex()
            self.assertEqual(got_hex, want_hex, f"Dec128({text!r}) BID128 mismatch")
            rt = Dec128.from_bid128_bytes(bytes.fromhex(want_hex))
            self.assertEqual(rt.to_str(), text, f"Dec128({text!r}) round-trip string mismatch")
            self.assertEqual(rt.to_bid128_bytes().hex(), want_hex)

    def test_golden_frame_headers(self) -> None:
        h_dli = Header(
            op=Op.DLI_CALL,
            flags=Flag.TRACE | Flag.PATH_CALL,
            header_pad=0xBEEF,
            req_id=0x1122334455667788,
            payload_len=123456,
        )
        got_dli = encode_header(h_dli)
        self.assertEqual(got_dli.hex(), self.golden["frames"]["header_dli_call"])
        self.assertEqual(decode_header(got_dli), h_dli)

        h_reorg = Header(op=Op.REORG_ADMIN, flags=Flag.NONE, req_id=777, payload_len=64)
        got_reorg = encode_header(h_reorg)
        self.assertEqual(got_reorg.hex(), self.golden["frames"]["header_reorg_admin"])
        self.assertEqual(decode_header(got_reorg), h_reorg)

    def test_all_golden_payloads_byte_for_byte(self) -> None:
        dec_main = Dec128.from_str("123456.78901234")
        dec_neg = Dec128.from_str("-9876543210.12345")
        bs = BitString.parse("1011001110")
        ts = TimestampNS.from_datetime(datetime.datetime(2026, 11, 24, 12, 34, 56, 789000, tzinfo=datetime.timezone.utc))
        u = UUIDBytes(bytes(range(1, 17)))
        lo = LOHandle(space_id=3, flags=0x05, gen=9, oid=424242, size=8192)
        lp = LinkPtr(tree_id=2, seg_id=4, flags=1, target_rid=RID(area_id=1, page_id=0x0000000100000063, slot_idx=7))
        rid = RID(area_id=2, page_id=0x0000000200000011, slot_idx=3)

        qual = qual_and(
            pred_expr("acct_id", CompareOp.EQ, "A100"),
            qual_or(
                pred_expr("balance", CompareOp.GE, dec_main),
                pred_expr("status", CompareOp.IN, ["OPEN", "VIP"]),
            ),
        )

        call_req = CallRequest(
            verb=Verb.GU,
            view_name="V_BOOKING",
            tx_id=777,
            ssas=[
                SSA("PNR").index("idx_pnr").path_call().pin().and_expr(qual).build(),
                SSA("Coupon").first().match("name", "smith*").build(),
            ],
            segment="Coupon",
            fields={
                "null_f": None,
                "bool_f": True,
                "i64_f": -9999999999,
                "u64_f": Uint64(18446744073709551000),
                "f64_f": 3.141592653589793,
                "str_f": "hello-cladedb",
                "bytes_f": bytes([0xDE, 0xAD, 0xBE, 0xEF]),
                "dec_f": dec_main,
                "lo_f": lo,
                "link_f": lp,
                "rid_f": rid,
                "bits_f": bs,
                "time_f": ts,
                "uuid_f": u,
                "nested_f": ["x", 42, dec_main],
            },
            raw=bytes([1, 2, 3, 4]),
            path_data=[
                SegmentData(segment="PNR", rid=rid, schema_gen=2, raw=bytes([9, 8]), fields={"pnr": "CL1234"}),
            ],
            lo_handle=lo,
            lo_offset=512,
            lo_length=4096,
            lo_data=b"chunk-bytes",
            lo_space="sblob0",
            lo_flags=3,
            follow_link="FLIGHT_LINK",
        )

        call_resp = CallResponse(
            status=StatusCode.GK.value,
            message="segment type changed",
            tx_id=777,
            segment=SegmentData(
                segment="Coupon",
                rid=rid,
                schema_gen=3,
                raw=bytes([0x10, 0x20]),
                fields={"fare": dec_main, "seat": "12A"},
            ),
            path=[
                SegmentData(segment="PNR", rid=RID(1, 5, 0), schema_gen=1, fields={"pnr": "CL1234"}),
                SegmentData(segment="Coupon", rid=rid, schema_gen=3, fields={"fare": dec_main, "seat": "12A"}),
            ],
            lo_handle=lo,
            lo_data=b"payload-lo",
            trace=ExecTrace(
                pages_read=1,
                raa_hits=1,
                overflow_hops=0,
                index_used="idx_pnr",
                blade_used="trigram",
                latency_ns=42100,
                isolation="snapshot",
            ),
        )

        analyze_req = AnalyzeRequest(
            op=AnalyzeOp.TOPK_DOT_I8,
            view_name="V_ANALYTICS",
            segment="Passenger",
            field_name="fare",
            field_b="embedding",
            group_by_field="cabin",
            query_vec_i8=[-128, -1, 0, 1, 127],
            top_k=10,
            filter=pred_expr("active", CompareOp.EQ, True),
            verify_parity=True,
            tx_id=55,
        )

        analyze_resp = AnalyzeResponse(
            status="",
            count=100000,
            sum_dec128=dec_neg,
            sum_f64=1234.5,
            min_f64=-10.25,
            max_f64=999.75,
            avg_f64=42.125,
            sum_i64=999999,
            top_k=[TopKHit(rid=RID(1, 2, 3), key="PNR1", score=512, score_f64=0.99, fields={"name": "Alice"})],
            groups={
                "FIRST": GroupAgg(key="FIRST", count=50, sum_dec128=dec_main, sum_f64=500.0, min_f64=10.0, max_f64=20.0, avg_f64=15.0, sum_i64=500),
                "ECON": GroupAgg(key="ECON", count=950, sum_dec128=Dec128.from_int(1200), sum_f64=1200.0),
            },
            backend="metal",
            parity_verified=True,
            parity_sha256="deadbeef",
            latency_ns=150000,
            pages_scanned=64,
        )

        cases: list[tuple[str, Any, Any, Any]] = [
            ("hello_request", HelloRequest("cladedb-polyglot", "1.0.0", 1), encode_hello_request, decode_hello_request),
            ("hello_response", HelloResponse("claded", "1.0.0", 42, 3, MAX_FRAME_PAYLOAD), encode_hello_response, decode_hello_response),
            ("auth_request", AuthRequest("token", "agent-01", bytes([0xCA, 0xFE, 0xBA, 0xBE])), encode_auth_request, decode_auth_request),
            ("auth_response", AuthResponse(True, 42, "agent-01", "ok"), encode_auth_response, decode_auth_response),
            ("ddl_request", DDLRequest("SPACE db1 TYPE dbspace PAGE 16K LOGGED SIZE 1G;"), encode_ddl_request, decode_ddl_request),
            ("ddl_response", DDLResponse("", "applied 1 statement", ""), encode_ddl_response, decode_ddl_response),
            ("stat_request", StatRequest("-u"), encode_stat_request, decode_stat_request),
            ("stat_response", StatResponse("", b"OK-STAT", ""), encode_stat_response, decode_stat_response),
            ("ext_admin_request", ExtAdminRequest("swap", {"blade": "yield_rules", "version": "v2"}), encode_ext_admin_request, decode_ext_admin_request),
            ("ext_admin_response", ExtAdminResponse("", b'{"swapped":true}', ""), encode_ext_admin_response, decode_ext_admin_response),
            ("reorg_admin_request", ReorgAdminRequest("start", "PNRTree", 4096, "fnv1a_v2", 64, 5), encode_reorg_admin_request, decode_reorg_admin_request),
            ("reorg_admin_response", ReorgAdminResponse(True, "reorg running", b'{"tree":"PNRTree","state":"RUNNING"}'), encode_reorg_admin_response, decode_reorg_admin_response),
            ("open_pcb_request", OpenPCBRequest("AgentBookingView", 1), encode_open_pcb_request, decode_open_pcb_request),
            ("open_pcb_response", OpenPCBResponse("", 99, "AgentBookingView", ""), encode_open_pcb_response, decode_open_pcb_response),
            ("close_pcb_request", ClosePCBRequest(99, True), encode_close_pcb_request, decode_close_pcb_request),
            ("close_pcb_response", ClosePCBResponse("", "committed"), encode_close_pcb_response, decode_close_pcb_response),
            ("ha_redirect", HARedirect("10.0.0.1:7443", 7, "standby"), encode_ha_redirect, decode_ha_redirect),
            ("error_payload", ErrorPayload("AM", 403, "denied"), encode_error_payload, decode_error_payload),
            ("lo_open_request", LOOpenRequest(9, "sb0", 2, lo, b"init"), encode_lo_open_request, decode_lo_open_request),
            ("lo_read_request", LOReadRequest(9, lo, 128, 256), encode_lo_read_request, decode_lo_read_request),
            ("lo_write_request", LOWriteRequest(9, lo, 64, b"blob-data"), encode_lo_write_request, decode_lo_write_request),
            ("lo_stat_request", LOStatRequest(9, lo), encode_lo_stat_request, decode_lo_stat_request),
            ("lo_response", LOResponse("", "", 9, lo, b"ok", 8192, True), encode_lo_response, decode_lo_response),
            ("call_request_full", call_req, encode_call_request, decode_call_request),
            ("call_response_path", call_resp, encode_call_response, decode_call_response),
            ("analyze_request_topk", analyze_req, encode_analyze_request, decode_analyze_request),
            ("analyze_response_full", analyze_resp, encode_analyze_response, decode_analyze_response),
            ("analyze_response_nan", AnalyzeResponse(sum_f64=float("nan")), encode_analyze_response, decode_analyze_response),
        ]

        self.assertEqual({name for name, _, _, _ in cases}, set(self.golden["payloads"].keys()))

        for name, obj, enc_fn, dec_fn in cases:
            with self.subTest(payload=name):
                want_bytes = bytes.fromhex(self.golden["payloads"][name])
                got_bytes = enc_fn(obj)
                self.assertEqual(got_bytes, want_bytes, f"{name} encode diverged from Go pkg/wire")
                decoded = dec_fn(want_bytes)
                reencoded = enc_fn(decoded)
                self.assertEqual(reencoded, want_bytes, f"{name} decode->re-encode diverged")
                if name == "analyze_response_nan":
                    self.assertTrue(math.isnan(decoded.sum_f64))

    def test_fluent_ssa_formatting_and_security_bounds(self) -> None:
        s = (
            SSA("Account")
            .index("idx_status")
            .path_call()
            .first()
            .eq("acct_id", "A1")
            .ge("balance", Dec128.from_str("100.00"))
            .build()
        )
        self.assertEqual(str(s), "Account@idx_status*DF(acct_id = 'A1' AND balance >= 100.00)")

        # Trailing garbage rejected
        valid = encode_stat_request(StatRequest("-u"))
        with self.assertRaises(WireError):
            decode_stat_request(valid + b"\x00")

        # Invalid UTF-8 rejected on decode
        bad_utf8 = struct.pack("<I", 2) + b"\xff\xfe"
        with self.assertRaises(WireError):
            decode_ddl_request(bad_utf8)

        # Crafted huge slice length rejected without OOM
        crafted = struct.pack("<I", 0x7FFFFFFF) + b"\x00\x00\x00\x00"
        with self.assertRaises(WireError):
            decode_ddl_request(crafted)

        # Excessive QualExpr depth rejected
        q = pred_expr("a", CompareOp.EQ, 1)
        for _ in range(70):
            q = qual_and(q, pred_expr("b", CompareOp.EQ, 2))
        with self.assertRaises(WireError):
            encode_call_request(CallRequest(verb=Verb.GU, ssas=[SSA("S").and_expr(q).build()]))

        # Frame encode/decode round-trip
        framed = encode_frame(Op.DDL, valid, flags=Flag.TRACE, req_id=99)
        self.assertEqual(len(framed), HEADER_SIZE + len(valid))
        h, p = decode_frame(framed)
        self.assertEqual(h.op, Op.DDL)
        self.assertEqual(h.req_id, 99)
        self.assertEqual(p, valid)


class TestAsyncCladeClient(unittest.TestCase):
    def test_client_pcb_sweep_reorg_and_redirect(self) -> None:
        redirect_on = False

        def handler(hdr: Header, payload: bytes) -> list[tuple[Op, Flag, bytes]]:
            nonlocal redirect_on
            if hdr.op == Op.HELLO:
                return [(Op.HELLO, Flag.NONE, encode_hello_response(HelloResponse("claded", "1.0", 77, 1, MAX_FRAME_PAYLOAD)))]
            if hdr.op == Op.AUTH:
                req = decode_auth_request(payload)
                return [(Op.AUTH, Flag.NONE, encode_auth_response(AuthResponse(True, 77, req.principal, "ok")))]
            if hdr.op == Op.DDL:
                if redirect_on:
                    return [(Op.HA_REDIRECT, Flag.NONE, encode_ha_redirect(HARedirect("10.0.0.9:7443", 5, "standby")))]
                req = decode_ddl_request(payload)
                return [(Op.DDL, Flag.NONE, encode_ddl_response(DDLResponse("", "OK:" + req.ddl, "")))]
            if hdr.op == Op.STAT:
                req = decode_stat_request(payload)
                return [(Op.STAT, Flag.NONE, encode_stat_response(StatResponse("", ("STAT " + req.flags).encode(), "")))]
            if hdr.op == Op.REORG_ADMIN:
                req = decode_reorg_admin_request(payload)
                return [(Op.REORG_ADMIN, Flag.NONE, encode_reorg_admin_response(ReorgAdminResponse(True, "ok", f'{{"action":"{req.action}","tree":"{req.tree_name}"}}'.encode())))]
            if hdr.op == Op.OPEN_PCB:
                req = decode_open_pcb_request(payload)
                return [(Op.OPEN_PCB, Flag.NONE, encode_open_pcb_response(OpenPCBResponse("", 101, req.view_name, "")))]
            if hdr.op == Op.CLOSE_PCB:
                return [(Op.CLOSE_PCB, Flag.NONE, encode_close_pcb_response(ClosePCBResponse("", "")))]
            if hdr.op == Op.DLI_CALL:
                req = decode_call_request(payload)
                if hdr.has_flag(Flag.STREAM_SWEEP):
                    frames = [
                        (
                            Op.DLI_SWEEP_CHUNK,
                            Flag.NONE,
                            encode_call_response(
                                CallResponse(
                                    status="",
                                    segment=SegmentData("Coupon", RID(1, i + 1, 0), 1, b"", {"seq": i}),
                                )
                            ),
                        )
                        for i in range(3)
                    ]
                    frames.append((Op.DLI_SWEEP_CHUNK, Flag.END_OF_STREAM, b""))
                    return frames
                return [
                    (
                        Op.DLI_CALL,
                        Flag.NONE,
                        encode_call_response(
                            CallResponse(
                                status="",
                                tx_id=500 if req.verb not in (Verb.SYNC, Verb.ROLB) else 0,
                                segment=SegmentData("Account", RID(1, 2, 3), 1, b"", {"balance": Dec128.from_str("420.50")}),
                                path=[SegmentData("Account", RID(1, 2, 3), 1, b"", {"balance": Dec128.from_str("420.50")})],
                                trace=ExecTrace(pages_read=1, raa_hits=1, isolation="snapshot"),
                            )
                        ),
                    )
                ]
            if hdr.op == Op.ANALYZE:
                return [
                    (
                        Op.ANALYZE,
                        Flag.NONE,
                        encode_analyze_response(
                            AnalyzeResponse(status="", count=10, sum_dec128=Dec128.from_str("1000.00"), parity_verified=True, backend="accelerate")
                        ),
                    )
                ]
            raise AssertionError(f"unexpected op {hdr.op}")

        async def run() -> None:
            nonlocal redirect_on
            transport = InMemoryTransport(handler)
            async with await CladeClient.from_transport(
                transport,
                auth=AuthRequest("token", "py-agent", b"secret"),
            ) as cli:
                self.assertEqual(cli.session_id, 77)
                self.assertEqual(await cli.apply_ddl("SPACE db1 TYPE dbspace;"), "OK:SPACE db1 TYPE dbspace;")
                self.assertEqual(await cli.stat("-u"), b"STAT -u")
                self.assertEqual(await cli.start_online_reorg("PNR", new_anchors=4096), b'{"action":"start","tree":"PNR"}')

                async with await cli.open_pcb("AgentBookingView") as pcb:
                    pcb.with_trace(True)
                    resp = await pcb.get_unique(SSA("Account").eq("acct_id", "A1").path_call())
                    self.assertEqual(resp.status, "")
                    self.assertEqual(resp.tx_id, 500)
                    self.assertIsNotNone(resp.segment)
                    assert resp.segment is not None
                    self.assertEqual(resp.segment.fields["balance"], Dec128.from_str("420.50"))
                    self.assertEqual(resp.trace.raa_hits, 1)

                    sw = await pcb.sweep(SSA("Coupon"))
                    items = [chunk async for chunk in sw]
                    self.assertEqual(len(items), 3)

                    an = await pcb.analyze(AnalyzeRequest(op=AnalyzeOp.SUM, segment="Account", field_name="balance", verify_parity=True))
                    self.assertTrue(an.parity_verified)
                    self.assertEqual(an.sum_dec128, Dec128.from_str("1000.00"))

                    await pcb.sync()
                    self.assertEqual(pcb.tx_id, 0)

                redirect_on = True
                with self.assertRaises(RedirectError) as ctx:
                    await cli.apply_ddl("SPACE s2 TYPE dbspace;")
                self.assertEqual(ctx.exception.leader_addr, "10.0.0.9:7443")
                self.assertEqual(ctx.exception.epoch, 5)

        asyncio.run(run())


if __name__ == "__main__":
    unittest.main()
