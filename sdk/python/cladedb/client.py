# Copyright 2026 The CladeDB Authors. All rights reserved.
# Use of this source code is governed by a BSD-style
# license that can be found in the LICENSE file.

"""Async QUIC client (CladeClient, PCB, SweepIterator) for CladeDB (ALPN cladedb-dli/1)."""

from __future__ import annotations

import asyncio
import ssl
from typing import Any, AsyncIterator, Callable, Protocol, Sequence

from .ssa import CmdCode, SSABuilder, SSAData, coerce_ssas
from .wire import (
    ALPN,
    HEADER_SIZE,
    MAX_FRAME_PAYLOAD,
    AnalyzeRequest,
    AnalyzeResponse,
    AuthRequest,
    ExtAdminRequest,
    CallRequest,
    CallResponse,
    ClosePCBRequest,
    DDLRequest,
    Flag,
    Header,
    HelloRequest,
    LOHandle,
    LOOpenRequest,
    LOReadRequest,
    LOResponse,
    LOStatRequest,
    LOWriteRequest,
    StatRequest,
    Op,
    OpenPCBRequest,
    ReorgAdminRequest,
    ReorgAdminResponse,
    SegmentData,
    Verb,
    decode_analyze_response,
    decode_auth_response,
    decode_ext_admin_response,
    decode_call_response,
    decode_close_pcb_response,
    decode_ddl_response,
    decode_error_payload,
    decode_ha_redirect,
    decode_header,
    decode_hello_response,
    decode_lo_response,
    decode_stat_response,
    decode_open_pcb_response,
    decode_reorg_admin_response,
    encode_analyze_request,
    encode_auth_request,
    encode_ext_admin_request,
    encode_call_request,
    encode_close_pcb_request,
    encode_ddl_request,
    encode_frame,
    encode_hello_request,
    encode_lo_open_request,
    encode_lo_read_request,
    encode_lo_stat_request,
    encode_lo_write_request,
    encode_stat_request,
    encode_open_pcb_request,
    encode_reorg_admin_request,
)


class CladeError(Exception):
    """Base error raised by CladeClient and PCB operations."""


class DLIError(CladeError):
    """Raised when claded returns a non-OK DL/I status code."""

    def __init__(self, status: str, message: str = "") -> None:
        self.status = status
        self.message = message
        super().__init__(f"dli {status or 'AD'}: {message}" if message else f"dli {status or 'AD'}")


class RedirectError(CladeError):
    """Raised when a standby claded node replies with Op.HA_REDIRECT."""

    def __init__(self, leader_addr: str, epoch: int, reason: str = "") -> None:
        self.leader_addr = leader_addr
        self.epoch = epoch
        self.reason = reason
        super().__init__(f"cladedb: HA redirect to {leader_addr} (epoch={epoch}): {reason}")


class BidiStream(Protocol):
    """Async bidirectional byte stream (QUIC stream or in-memory bridge)."""

    async def write(self, data: bytes) -> None: ...
    async def read_exactly(self, n: int) -> bytes: ...
    async def close(self) -> None: ...
    async def reset(self, error_code: int = 1) -> None: ...


class QuicTransport(Protocol):
    """Transport adapter opening Stream 0 and per-PCB bidirectional QUIC streams."""

    async def open_stream(self) -> BidiStream: ...
    async def close(self) -> None: ...


async def _write_frame(stream: BidiStream, op: Op, payload: bytes, *, flags: Flag = Flag.NONE, req_id: int = 0) -> None:
    await stream.write(encode_frame(op, payload, flags=flags, req_id=req_id))


async def _read_frame(stream: BidiStream) -> tuple[Header, bytes]:
    hdr_bytes = await stream.read_exactly(HEADER_SIZE)
    hdr = decode_header(hdr_bytes)
    payload = await stream.read_exactly(hdr.payload_len) if hdr.payload_len > 0 else b""
    return hdr, payload


def _check_frame_error(hdr: Header, payload: bytes) -> None:
    if hdr.op == Op.HA_REDIRECT:
        redir = decode_ha_redirect(payload)
        raise RedirectError(redir.leader_addr, redir.epoch, redir.reason)
    if hdr.has_flag(Flag.ERROR):
        ep = decode_error_payload(payload)
        raise DLIError(ep.status or "AD", ep.message)


class _AioquicStream:
    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self._reader = reader
        self._writer = writer

    async def write(self, data: bytes) -> None:
        self._writer.write(data)
        await self._writer.drain()

    async def read_exactly(self, n: int) -> bytes:
        return await self._reader.readexactly(n)

    async def close(self) -> None:
        self._writer.close()

    async def reset(self, error_code: int = 1) -> None:
        transport = self._writer.transport
        if hasattr(transport, "abort"):
            transport.abort()
        else:
            self._writer.close()


class AioquicTransport:
    """Native TLS 1.3 QUIC transport backed by optional `aioquic` (ALPN cladedb-dli/1)."""

    def __init__(self, cm: Any, proto: Any) -> None:
        self._cm = cm
        self._proto = proto

    @classmethod
    async def connect(
        cls,
        addr: str,
        *,
        insecure_dev_tls: bool = False,
        cafile: str | None = None,
        certfile: str | None = None,
        keyfile: str | None = None,
        server_name: str | None = None,
    ) -> AioquicTransport:
        try:
            from aioquic.asyncio import connect as aioquic_connect
            from aioquic.quic.configuration import QuicConfiguration
        except ImportError as exc:
            raise ImportError(
                "aioquic is required for direct QUIC connections (pip install aioquic); "
                "wire.py and ssa.py work with zero external dependencies."
            ) from exc

        host, port_str = _split_host_port(addr)
        cfg = QuicConfiguration(is_client=True, alpn_protocols=[ALPN])
        cfg.verify_mode = ssl.CERT_NONE if insecure_dev_tls else ssl.CERT_REQUIRED
        if cafile:
            cfg.load_verify_locations(cafile=cafile)
        if certfile:
            cfg.load_cert_chain(certfile=certfile, keyfile=keyfile)
        if server_name:
            cfg.server_name = server_name
        cm = aioquic_connect(host, int(port_str), configuration=cfg)
        proto = await cm.__aenter__()
        return cls(cm, proto)

    async def open_stream(self) -> BidiStream:
        reader, writer = await self._proto.create_stream()
        return _AioquicStream(reader, writer)

    async def close(self) -> None:
        await self._cm.__aexit__(None, None, None)


class InMemoryBidiStream:
    """In-memory bidirectional stream used by custom bridges and unit tests."""

    def __init__(self, handler: Callable[[Header, bytes], list[tuple[Op, Flag, bytes]]]) -> None:
        self._handler = handler
        self._rx = bytearray()
        self._tx = bytearray()
        self.closed = False
        self.reset_code: int | None = None

    async def write(self, data: bytes) -> None:
        if self.closed:
            raise CladeError("stream closed")
        self._tx.extend(data)
        while len(self._tx) >= HEADER_SIZE:
            hdr = decode_header(self._tx[:HEADER_SIZE])
            total = HEADER_SIZE + hdr.payload_len
            if len(self._tx) < total:
                break
            payload = bytes(self._tx[HEADER_SIZE:total])
            del self._tx[:total]
            for resp_op, resp_flags, resp_payload in self._handler(hdr, payload):
                self._rx.extend(encode_frame(resp_op, resp_payload, flags=resp_flags, req_id=hdr.req_id))

    async def read_exactly(self, n: int) -> bytes:
        if len(self._rx) < n:
            raise EOFError("in-memory stream EOF")
        out = bytes(self._rx[:n])
        del self._rx[:n]
        return out

    async def close(self) -> None:
        self.closed = True

    async def reset(self, error_code: int = 1) -> None:
        self.closed = True
        self.reset_code = error_code


class InMemoryTransport:
    """Pluggable in-memory QuicTransport adapter for local bridges and tests."""

    def __init__(self, handler: Callable[[Header, bytes], list[tuple[Op, Flag, bytes]]]) -> None:
        self._handler = handler
        self.closed = False

    async def open_stream(self) -> BidiStream:
        return InMemoryBidiStream(self._handler)

    async def close(self) -> None:
        self.closed = True


class SweepIterator:
    """Async iterator for pull-driven DL/I streaming sweeps (Op.DLI_SWEEP_CHUNK)."""

    def __init__(self, pcb: PCB) -> None:
        self._pcb = pcb
        self._done = False

    def __aiter__(self) -> AsyncIterator[CallResponse]:
        return self

    async def __anext__(self) -> CallResponse:
        if self._done:
            raise StopAsyncIteration
        hdr, payload = await _read_frame(self._pcb._stream)
        if hdr.has_flag(Flag.END_OF_STREAM):
            self._done = True
            self._pcb._lock.release()
            if hdr.has_flag(Flag.ERROR):
                _check_frame_error(hdr, payload)
            raise StopAsyncIteration
        try:
            _check_frame_error(hdr, payload)
        except Exception:
            self._done = True
            self._pcb._lock.release()
            raise
        if hdr.op != Op.DLI_SWEEP_CHUNK:
            self._done = True
            await self._pcb._stream.reset(0)
            self._pcb._lock.release()
            raise CladeError(f"unexpected frame {hdr.op} during sweep")
        return decode_call_response(payload)

    async def close(self) -> None:
        if not self._done:
            self._done = True
            self._pcb._closed = True
            await self._pcb._stream.reset(0)
            self._pcb._lock.release()


class PCB:
    """Stateful hierarchical cursor and Unit of Work bound 1:1 to a QUIC stream."""

    def __init__(self, stream: BidiStream, pcb_id: int, view_name: str) -> None:
        self._stream = stream
        self.pcb_id = pcb_id
        self.view_name = view_name
        self.tx_id = 0
        self.trace_enabled = False
        self._req_seq = 1
        self._closed = False
        self._lock = asyncio.Lock()

    def with_trace(self, enabled: bool = True) -> PCB:
        self.trace_enabled = enabled
        return self

    async def __aenter__(self) -> PCB:
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if not self._closed:
            await self.close()

    def _flags_for_call(self, req: CallRequest) -> Flag:
        flags = Flag.NONE
        if self.trace_enabled:
            flags |= Flag.TRACE
        if req.path_data or any((s.cmds & CmdCode.PATH_CALL) for s in req.ssas):
            flags |= Flag.PATH_CALL
        return flags

    async def call(self, req: CallRequest, *, req_id: int | None = None) -> CallResponse:
        async with self._lock:
            if self._closed:
                raise CladeError("PCB stream closed")
            if not req.view_name:
                req.view_name = self.view_name
            if req.tx_id == 0:
                req.tx_id = self.tx_id
            payload = encode_call_request(req)
            if req_id is None:
                self._req_seq += 1
                req_id = self._req_seq
            await _write_frame(self._stream, Op.DLI_CALL, payload, flags=self._flags_for_call(req), req_id=req_id)
            hdr, rp = await _read_frame(self._stream)
            _check_frame_error(hdr, rp)
            resp = decode_call_response(rp)
            if req.verb in (Verb.SYNC, Verb.ROLB):
                if resp.status == "":
                    self.tx_id = 0
            elif resp.tx_id != 0:
                self.tx_id = resp.tx_id
            return resp

    async def get_unique(self, *ssas: SSABuilder | SSAData) -> CallResponse:
        return await self.call(CallRequest(verb=Verb.GU, ssas=coerce_ssas(ssas)))

    async def get_next(self, *ssas: SSABuilder | SSAData) -> CallResponse:
        return await self.call(CallRequest(verb=Verb.GN, ssas=coerce_ssas(ssas)))

    async def get_next_in_parent(self, *ssas: SSABuilder | SSAData) -> CallResponse:
        return await self.call(CallRequest(verb=Verb.GNP, ssas=coerce_ssas(ssas)))

    async def get_hold_unique(self, *ssas: SSABuilder | SSAData) -> CallResponse:
        return await self.call(CallRequest(verb=Verb.GHU, ssas=coerce_ssas(ssas)))

    async def get_hold_next(self, *ssas: SSABuilder | SSAData) -> CallResponse:
        return await self.call(CallRequest(verb=Verb.GHN, ssas=coerce_ssas(ssas)))

    async def get_hold_next_in_parent(self, *ssas: SSABuilder | SSAData) -> CallResponse:
        return await self.call(CallRequest(verb=Verb.GHNP, ssas=coerce_ssas(ssas)))

    async def insert(self, segment: str, fields: dict[str, Any], *ssas: SSABuilder | SSAData) -> CallResponse:
        return await self.call(CallRequest(verb=Verb.ISRT, segment=segment, fields=fields, ssas=coerce_ssas(ssas)))

    async def insert_path(self, path_data: list[SegmentData], *ssas: SSABuilder | SSAData) -> CallResponse:
        return await self.call(CallRequest(verb=Verb.ISRT, path_data=path_data, ssas=coerce_ssas(ssas)))

    async def replace(self, fields: dict[str, Any], *ssas: SSABuilder | SSAData) -> CallResponse:
        return await self.call(CallRequest(verb=Verb.REPL, fields=fields, ssas=coerce_ssas(ssas)))

    async def delete(self, *ssas: SSABuilder | SSAData) -> CallResponse:
        return await self.call(CallRequest(verb=Verb.DLET, ssas=coerce_ssas(ssas)))

    async def sync(self) -> CallResponse:
        return await self.call(CallRequest(verb=Verb.SYNC))

    async def rollback(self) -> CallResponse:
        return await self.call(CallRequest(verb=Verb.ROLB))

    async def sweep(self, *ssas: SSABuilder | SSAData, verb: Verb = Verb.GN) -> SweepIterator:
        await self._lock.acquire()
        if self._closed:
            self._lock.release()
            raise CladeError("PCB stream closed")
        req = CallRequest(verb=verb, view_name=self.view_name, tx_id=self.tx_id, ssas=coerce_ssas(ssas))
        payload = encode_call_request(req)
        self._req_seq += 1
        flags = self._flags_for_call(req) | Flag.STREAM_SWEEP
        try:
            await _write_frame(self._stream, Op.DLI_CALL, payload, flags=flags, req_id=self._req_seq)
        except Exception:
            self._lock.release()
            raise
        return SweepIterator(self)

    async def analyze(self, req: AnalyzeRequest) -> AnalyzeResponse:
        async with self._lock:
            if self._closed:
                raise CladeError("PCB stream closed")
            if not req.view_name:
                req.view_name = self.view_name
            if req.tx_id == 0:
                req.tx_id = self.tx_id
            payload = encode_analyze_request(req)
            flags = Flag.NONE
            if self.trace_enabled:
                flags |= Flag.TRACE
            if req.verify_parity:
                flags |= Flag.PARITY_VERIFY
            self._req_seq += 1
            await _write_frame(self._stream, Op.ANALYZE, payload, flags=flags, req_id=self._req_seq)
            hdr, rp = await _read_frame(self._stream)
            _check_frame_error(hdr, rp)
            return decode_analyze_response(rp)

    async def _lo_rpc(self, op: Op, payload: bytes) -> LOResponse:
        async with self._lock:
            if self._closed:
                raise CladeError("PCB stream closed")
            self._req_seq += 1
            await _write_frame(self._stream, op, payload, req_id=self._req_seq)
            hdr, rp = await _read_frame(self._stream)
            _check_frame_error(hdr, rp)
            resp = decode_lo_response(rp)
            if resp.tx_id != 0:
                self.tx_id = resp.tx_id
            if resp.status != "":
                raise DLIError(resp.status, resp.message)
            return resp

    async def lo_open(self, space: str, flags: int = 0, initial_data: bytes = b"") -> LOHandle:
        payload = encode_lo_open_request(
            LOOpenRequest(tx_id=self.tx_id, space=space, flags=flags, initial_data=initial_data)
        )
        return (await self._lo_rpc(Op.LO_OPEN, payload)).handle

    async def lo_read(self, handle: LOHandle, offset: int, length: int) -> bytes:
        if length < 0 or length > MAX_FRAME_PAYLOAD:
            raise DLIError("AD", f"invalid LORead length {length}")
        payload = encode_lo_read_request(
            LOReadRequest(tx_id=self.tx_id, handle=handle, offset=offset, length=length)
        )
        return (await self._lo_rpc(Op.LO_READ, payload)).data

    async def lo_write(self, handle: LOHandle, offset: int, data: bytes) -> LOHandle:
        payload = encode_lo_write_request(
            LOWriteRequest(tx_id=self.tx_id, handle=handle, offset=offset, data=data)
        )
        return (await self._lo_rpc(Op.LO_WRITE, payload)).handle

    async def lo_stat(self, handle: LOHandle) -> LOHandle:
        payload = encode_lo_stat_request(LOStatRequest(tx_id=self.tx_id, handle=handle))
        return (await self._lo_rpc(Op.LO_STAT, payload)).handle

    async def close(self, *, commit: bool = False) -> None:
        async with self._lock:
            if self._closed:
                return
            self._closed = True
            try:
                self._req_seq += 1
                payload = encode_close_pcb_request(ClosePCBRequest(pcb_id=self.pcb_id, commit=commit))
                await _write_frame(self._stream, Op.CLOSE_PCB, payload, req_id=self._req_seq)
                hdr, rp = await _read_frame(self._stream)
                _check_frame_error(hdr, rp)
                resp = decode_close_pcb_response(rp)
                if resp.status != "":
                    raise DLIError(resp.status, resp.message)
            finally:
                self.tx_id = 0
                await self._stream.close()

    async def close_commit(self) -> None:
        await self.close(commit=True)

    async def abort(self) -> None:
        self._closed = True
        self.tx_id = 0
        await self._stream.reset(1)


class CladeClient:
    """Async QUIC client for CladeDB (`ALPN: cladedb-dli/1`)."""

    def __init__(self, transport: QuicTransport, ctrl: BidiStream, session_id: int) -> None:
        self._transport = transport
        self._ctrl = ctrl
        self.session_id = session_id
        self._req_seq = 1
        self._closed = False
        self._ctrl_lock = asyncio.Lock()

    @classmethod
    async def connect(
        cls,
        addr: str,
        *,
        client_name: str = "cladedb-python",
        client_version: str = "1.0.0",
        auth: AuthRequest | None = None,
        insecure_dev_tls: bool = False,
        cafile: str | None = None,
        certfile: str | None = None,
        keyfile: str | None = None,
        server_name: str | None = None,
    ) -> CladeClient:
        transport = await AioquicTransport.connect(
            addr,
            insecure_dev_tls=insecure_dev_tls,
            cafile=cafile,
            certfile=certfile,
            keyfile=keyfile,
            server_name=server_name,
        )
        return await cls.from_transport(
            transport,
            client_name=client_name,
            client_version=client_version,
            auth=auth,
        )

    @classmethod
    async def from_transport(
        cls,
        transport: QuicTransport,
        *,
        client_name: str = "cladedb-python",
        client_version: str = "1.0.0",
        auth: AuthRequest | None = None,
    ) -> CladeClient:
        ctrl = await transport.open_stream()
        req_seq = 1
        await _write_frame(
            ctrl,
            Op.HELLO,
            encode_hello_request(HelloRequest(client_name=client_name, client_version=client_version, features=1)),
            req_id=req_seq,
        )
        hdr, rp = await _read_frame(ctrl)
        _check_frame_error(hdr, rp)
        h_resp = decode_hello_response(rp)

        if auth is not None:
            req_seq += 1
            await _write_frame(ctrl, Op.AUTH, encode_auth_request(auth), req_id=req_seq)
            ah, arp = await _read_frame(ctrl)
            _check_frame_error(ah, arp)
            a_resp = decode_auth_response(arp)
            if not a_resp.authenticated:
                await transport.close()
                raise DLIError("AM", f"authentication failed: {a_resp.message}")

        cli = cls(transport=transport, ctrl=ctrl, session_id=h_resp.session_id)
        cli._req_seq = req_seq
        return cli

    async def __aenter__(self) -> CladeClient:
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self.close()

    async def _control_rpc(self, op: Op, payload: bytes) -> tuple[Header, bytes]:
        async with self._ctrl_lock:
            if self._closed:
                raise CladeError("client closed")
            self._req_seq += 1
            await _write_frame(self._ctrl, op, payload, req_id=self._req_seq)
            hdr, rp = await _read_frame(self._ctrl)
            _check_frame_error(hdr, rp)
            return hdr, rp

    async def apply_ddl(self, ddl: str) -> str:
        _, rp = await self._control_rpc(Op.DDL, encode_ddl_request(DDLRequest(ddl=ddl)))
        resp = decode_ddl_response(rp)
        if resp.error or resp.status != "":
            raise DLIError(resp.status or "AD", resp.error)
        return resp.summary

    async def stat(self, flags: str = "-a") -> bytes:
        _, rp = await self._control_rpc(Op.STAT, encode_stat_request(StatRequest(flags=flags)))
        resp = decode_stat_response(rp)
        if resp.error or resp.status != "":
            raise DLIError(resp.status or "AD", resp.error)
        return resp.payload

    async def blade_admin(self, action: str, args: dict[str, str] | None = None) -> bytes:
        _, rp = await self._control_rpc(
            Op.EXT_ADMIN, encode_ext_admin_request(ExtAdminRequest(action=action, args=args or {}))
        )
        resp = decode_ext_admin_response(rp)
        if resp.error or resp.status != "":
            raise DLIError(resp.status or "AD", resp.error)
        return resp.payload

    async def reorg_admin(self, req: ReorgAdminRequest) -> ReorgAdminResponse:
        _, rp = await self._control_rpc(Op.REORG_ADMIN, encode_reorg_admin_request(req))
        return decode_reorg_admin_response(rp)

    async def start_online_reorg(
        self,
        tree_name: str,
        *,
        new_anchors: int = 0,
        uor_size: int = 0,
        pace_ms: int = 0,
        randomizer: str = "",
    ) -> bytes:
        resp = await self.reorg_admin(
            ReorgAdminRequest(
                action="start",
                tree_name=tree_name,
                new_anchors=new_anchors,
                new_randomizer=randomizer,
                uor_size=uor_size,
                pace_ms=pace_ms,
            )
        )
        if not resp.ok:
            raise DLIError("AD", resp.message or "reorg start failed")
        return resp.data

    async def reorg_status(self, tree_name: str) -> bytes:
        resp = await self.reorg_admin(ReorgAdminRequest(action="status", tree_name=tree_name))
        if not resp.ok:
            raise DLIError("AD", resp.message or "reorg status failed")
        return resp.data

    async def pause_online_reorg(self, tree_name: str) -> bytes:
        resp = await self.reorg_admin(ReorgAdminRequest(action="pause", tree_name=tree_name))
        if not resp.ok:
            raise DLIError("AD", resp.message or "reorg pause failed")
        return resp.data

    async def resume_online_reorg(self, tree_name: str) -> bytes:
        resp = await self.reorg_admin(ReorgAdminRequest(action="resume", tree_name=tree_name))
        if not resp.ok:
            raise DLIError("AD", resp.message or "reorg resume failed")
        return resp.data

    async def abort_online_reorg(self, tree_name: str) -> bytes:
        resp = await self.reorg_admin(ReorgAdminRequest(action="abort", tree_name=tree_name))
        if not resp.ok:
            raise DLIError("AD", resp.message or "reorg abort failed")
        return resp.data

    async def list_reorgs(self) -> bytes:
        resp = await self.reorg_admin(ReorgAdminRequest(action="list"))
        if not resp.ok:
            raise DLIError("AD", resp.message or "reorg list failed")
        return resp.data

    async def open_pcb(self, view_name: str, *, flags: int = 0) -> PCB:
        if self._closed:
            raise CladeError("client closed")
        stream = await self._transport.open_stream()
        try:
            await _write_frame(
                stream,
                Op.OPEN_PCB,
                encode_open_pcb_request(OpenPCBRequest(view_name=view_name, flags=flags)),
                req_id=1,
            )
            hdr, rp = await _read_frame(stream)
            _check_frame_error(hdr, rp)
            resp = decode_open_pcb_response(rp)
            if resp.status != "":
                raise DLIError(resp.status, resp.message)
            return PCB(stream=stream, pcb_id=resp.pcb_id, view_name=resp.view_name)
        except Exception:
            await stream.close()
            raise

    async def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        await self._ctrl.close()
        await self._transport.close()


def _split_host_port(addr: str) -> tuple[str, str]:
    if addr.startswith("["):
        end = addr.find("]")
        if end == -1 or end + 2 > len(addr) or addr[end + 1] != ":":
            raise ValueError(f"invalid IPv6 host:port address: {addr!r}")
        return addr[1:end], addr[end + 2 :]
    host, sep, port = addr.rpartition(":")
    if not sep or not host:
        raise ValueError(f"invalid host:port address: {addr!r}")
    return host, port
