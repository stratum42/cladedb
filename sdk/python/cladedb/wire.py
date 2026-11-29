# Copyright 2026 The CladeDB Authors. All rights reserved.
# Use of this source code is governed by a BSD-style
# license that can be found in the LICENSE file.

"""Canonical little-endian binary wire protocol codec for CladeDB (ALPN cladedb-dli/1)."""

from __future__ import annotations

import datetime
import decimal
import math
import struct
import uuid
from dataclasses import dataclass, field
from enum import Enum, IntEnum, IntFlag
from typing import Any

from .ssa import CmdCode, CompareOp, LogicOp, Pred, QualExpr, SSAData, pred_expr, qual_and, qual_or

# Protocol constants matching pkg/wire/frame.go.
ALPN = "cladedb-dli/1"
HEADER_SIZE = 20
PROTOCOL_VERSION = 1
MAX_FRAME_PAYLOAD = 16 << 20
MAGIC = b"CL"
MAX_NEST_DEPTH = 64

CANONICAL_QNAN_BITS = 0x7FF8000000000000
_F64_EXP_MASK = 0x7FF0000000000000
_F64_FRAC_MASK = 0x000FFFFFFFFFFFFF


class WireError(ValueError):
    """Raised on malformed, truncated, oversized, or invalid wire frames."""


class Op(IntEnum):
    """Canonical wire protocol operation codes (0x01..0x10)."""

    HELLO = 1
    AUTH = 2
    DDL = 3
    STAT = 4
    EXT_ADMIN = 5
    OPEN_PCB = 6
    DLI_CALL = 7
    DLI_SWEEP_CHUNK = 8
    LO_OPEN = 9
    LO_READ = 10
    LO_WRITE = 11
    LO_STAT = 12
    ANALYZE = 13
    CLOSE_PCB = 14
    HA_REDIRECT = 15
    REORG_ADMIN = 0x10

    def is_control(self) -> bool:
        return self in (
            Op.HELLO,
            Op.AUTH,
            Op.DDL,
            Op.STAT,
            Op.EXT_ADMIN,
            Op.HA_REDIRECT,
            Op.REORG_ADMIN,
        )


class Flag(IntFlag):
    """Frame header flag bitmask."""

    NONE = 0
    TRACE = 1 << 0
    PATH_CALL = 1 << 1
    STREAM_SWEEP = 1 << 2
    PARITY_VERIFY = 1 << 3
    END_OF_STREAM = 1 << 4
    ERROR = 1 << 5


class Verb(str, Enum):
    """DL/I, Smart Large Object, transaction, and analytics verbs."""

    NONE = ""
    GU = "GU"
    GN = "GN"
    GNP = "GNP"
    GHU = "GHU"
    GHN = "GHN"
    GHNP = "GHNP"
    ISRT = "ISRT"
    REPL = "REPL"
    DLET = "DLET"
    SYNC = "SYNC"
    ROLB = "ROLB"
    LO_OPEN = "LO_OPEN"
    LO_READ = "LO_READ"
    LO_WRITE = "LO_WRITE"
    LO_STAT = "LO_STAT"
    ANALYZE = "ANALYZE"


_VERB_TO_BYTE: dict[Verb, int] = {
    Verb.NONE: 0,
    Verb.GU: 1,
    Verb.GN: 2,
    Verb.GNP: 3,
    Verb.GHU: 4,
    Verb.GHN: 5,
    Verb.GHNP: 6,
    Verb.ISRT: 7,
    Verb.REPL: 8,
    Verb.DLET: 9,
    Verb.SYNC: 10,
    Verb.ROLB: 11,
    Verb.LO_OPEN: 12,
    Verb.LO_READ: 13,
    Verb.LO_WRITE: 14,
    Verb.LO_STAT: 15,
    Verb.ANALYZE: 16,
}
_BYTE_TO_VERB: dict[int, Verb] = {v: k for k, v in _VERB_TO_BYTE.items()}


class AnalyzeOp(str, Enum):
    """Analytics Virtual Processor pushdown operations."""

    SUM = "SUM"
    DOT = "DOT"
    MIN = "MIN"
    MAX = "MAX"
    AVG = "AVG"
    COUNT = "COUNT"
    FILTER_COUNT = "FILTER_COUNT"
    TOPK_DOT_I8 = "TOPK_DOT_I8"


_ANALYZE_OP_TO_BYTE: dict[AnalyzeOp, int] = {
    AnalyzeOp.SUM: 1,
    AnalyzeOp.DOT: 2,
    AnalyzeOp.MIN: 3,
    AnalyzeOp.MAX: 4,
    AnalyzeOp.AVG: 5,
    AnalyzeOp.COUNT: 6,
    AnalyzeOp.FILTER_COUNT: 7,
    AnalyzeOp.TOPK_DOT_I8: 8,
}
_BYTE_TO_ANALYZE_OP: dict[int, AnalyzeOp] = {v: k for k, v in _ANALYZE_OP_TO_BYTE.items()}

_COMPARE_OP_TO_BYTE: dict[CompareOp, int] = {
    CompareOp.EQ: 1,
    CompareOp.NE: 2,
    CompareOp.LT: 3,
    CompareOp.LE: 4,
    CompareOp.GT: 5,
    CompareOp.GE: 6,
    CompareOp.IN: 7,
    CompareOp.MATCH: 8,
}
_BYTE_TO_COMPARE_OP: dict[int, CompareOp] = {v: k for k, v in _COMPARE_OP_TO_BYTE.items()}


class StatusCode(str, Enum):
    """Authentic two-character DL/I PCB status codes."""

    OK = ""
    GE = "GE"
    GB = "GB"
    GA = "GA"
    GK = "GK"
    II = "II"
    DJ = "DJ"
    DA = "DA"
    AC = "AC"
    AM = "AM"
    FD = "FD"
    LB = "LB"
    LC = "LC"
    AB = "AB"
    AD = "AD"


# --- Core fixed-size binary data types ---

RID_SIZE = 12
LO_HANDLE_SIZE = 24
LINK_PTR_SIZE = 20


@dataclass(frozen=True)
class RID:
    """12-byte physical record identifier (AreaID[0:2], PageID[2:10], SlotIdx[10:12])."""

    area_id: int = 0
    page_id: int = 0
    slot_idx: int = 0

    def is_zero(self) -> bool:
        return self.area_id == 0 and self.page_id == 0 and self.slot_idx == 0

    def marshal12(self) -> bytes:
        return struct.pack("<HQH", self.area_id, self.page_id, self.slot_idx)

    @classmethod
    def unmarshal12(cls, data: bytes | memoryview) -> RID:
        if len(data) < RID_SIZE:
            raise WireError(f"RID buffer too short ({len(data)} < {RID_SIZE})")
        area_id, page_id, slot_idx = struct.unpack_from("<HQH", data, 0)
        return cls(area_id=area_id, page_id=page_id, slot_idx=slot_idx)


@dataclass(frozen=True)
class LOHandle:
    """24-byte Smart Large Object (SBLOB) handle."""

    space_id: int = 0
    flags: int = 0
    gen: int = 0
    oid: int = 0
    size: int = 0

    def is_zero(self) -> bool:
        return self.space_id == 0 and self.flags == 0 and self.gen == 0 and self.oid == 0 and self.size == 0

    def marshal24(self) -> bytes:
        return struct.pack("<HHIQQ", self.space_id, self.flags, self.gen, self.oid, self.size)

    @classmethod
    def unmarshal24(cls, data: bytes | memoryview) -> LOHandle:
        if len(data) < LO_HANDLE_SIZE:
            raise WireError(f"LOHandle buffer too short ({len(data)} < {LO_HANDLE_SIZE})")
        space_id, flags, gen, oid, size = struct.unpack_from("<HHIQQ", data, 0)
        return cls(space_id=space_id, flags=flags, gen=gen, oid=oid, size=size)


@dataclass(frozen=True)
class LinkPtr:
    """20-byte cross-tree logical pointer."""

    tree_id: int = 0
    seg_id: int = 0
    flags: int = 0
    target_rid: RID = field(default_factory=RID)

    def is_zero(self) -> bool:
        return self.tree_id == 0 and self.seg_id == 0 and self.flags == 0 and self.target_rid.is_zero()

    def marshal20(self) -> bytes:
        return struct.pack("<HHI", self.tree_id, self.seg_id, self.flags) + self.target_rid.marshal12()

    @classmethod
    def unmarshal20(cls, data: bytes | memoryview) -> LinkPtr:
        if len(data) < LINK_PTR_SIZE:
            raise WireError(f"LinkPtr buffer too short ({len(data)} < {LINK_PTR_SIZE})")
        tree_id, seg_id, flags = struct.unpack_from("<HHI", data, 0)
        rid = RID.unmarshal12(data[8:20])
        return cls(tree_id=tree_id, seg_id=seg_id, flags=flags, target_rid=rid)


@dataclass(frozen=True)
class BitString:
    """Packed BIT(n) bit string in canonical big-endian MSB-0 order."""

    bits: bytes
    nbits: int

    def __post_init__(self) -> None:
        if self.nbits <= 0:
            object.__setattr__(self, "bits", b"")
            object.__setattr__(self, "nbits", 0)
            return
        need = (self.nbits + 7) // 8
        buf = bytearray(need)
        src = bytes(self.bits)
        n = min(len(src), need)
        buf[:n] = src[:n]
        rem = self.nbits & 7
        if rem != 0:
            buf[-1] &= (0xFF << (8 - rem)) & 0xFF
        object.__setattr__(self, "bits", bytes(buf))

    @classmethod
    def from_bytes(cls, data: bytes, nbits: int) -> BitString:
        return cls(bits=data, nbits=nbits)

    @classmethod
    def parse(cls, s: str) -> BitString:
        s = s.strip()
        if len(s) >= 3 and s[0] == "'" and (s.endswith("'B") or s.endswith("'b")):
            s = s[1:-2]
        cleaned = []
        for ch in s:
            if ch in ("0", "1"):
                cleaned.append(ch)
            elif ch in ("_", " "):
                continue
            else:
                raise ValueError(f"invalid bit string literal: {s!r}")
        nbits = len(cleaned)
        if nbits == 0:
            return cls(b"", 0)
        buf = bytearray((nbits + 7) // 8)
        for i, ch in enumerate(cleaned):
            if ch == "1":
                buf[i >> 3] |= 0x80 >> (i & 7)
        return cls(bytes(buf), nbits)

    def get(self, i: int) -> bool:
        if i < 0 or i >= self.nbits:
            raise IndexError(f"bit index {i} out of range (nbits={self.nbits})")
        return (self.bits[i >> 3] & (0x80 >> (i & 7))) != 0

    def to_str(self) -> str:
        return "".join("1" if self.get(i) else "0" for i in range(self.nbits))

    def __str__(self) -> str:
        return self.to_str()


@dataclass(frozen=True)
class Uint64:
    """Explicit unsigned 64-bit integer wrapper for lossless tagged wire encoding."""

    value: int

    def __post_init__(self) -> None:
        if not (0 <= self.value <= 0xFFFFFFFFFFFFFFFF):
            raise ValueError(f"Uint64 out of range: {self.value}")


@dataclass(frozen=True)
class TimestampNS:
    """UTC timestamp encoded on the wire as int64 nanoseconds since Unix epoch."""

    unix_ns: int

    @classmethod
    def from_datetime(cls, dt: datetime.datetime) -> TimestampNS:
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.timezone.utc)
        else:
            dt = dt.astimezone(datetime.timezone.utc)
        epoch = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)
        delta = dt - epoch
        ns = (delta.days * 86400 + delta.seconds) * 1_000_000_000 + delta.microseconds * 1_000
        return cls(ns)

    def to_datetime(self) -> datetime.datetime:
        secs, rem_ns = divmod(self.unix_ns, 1_000_000_000)
        return datetime.datetime.fromtimestamp(secs, tz=datetime.timezone.utc) + datetime.timedelta(
            microseconds=rem_ns // 1000
        )


@dataclass(frozen=True)
class UUIDBytes:
    """16-byte raw UUID wire value (tag 13)."""

    raw: bytes

    def __post_init__(self) -> None:
        if len(self.raw) != 16:
            raise ValueError(f"UUIDBytes requires 16 bytes, got {len(self.raw)}")

    @classmethod
    def from_uuid(cls, u: uuid.UUID) -> UUIDBytes:
        return cls(u.bytes)

    def to_uuid(self) -> uuid.UUID:
        return uuid.UUID(bytes=self.raw)


# --- Exact IEEE 754-2008 16-byte BID128 Dec128 ---

_DEC128_PRECISION = 34
_DEC128_EMIN = -6143
_DEC128_EMAX = 6144
_DEC128_ETINY = -6176
_DEC128_EMAX_Q = 6111
_DEC128_BIAS = 6176
_DEC128_MAX_SIG = (10**34) - 1

_BID_SIGN_BIT = 1 << 63
_BID_INF_MASK = 0x7C00000000000000
_BID_INF_BITS = 0x7800000000000000
_BID_QNAN_BITS = 0x7C00000000000000
_BID_LARGE_SIG_TAG = 0x6000000000000000
_BID_SIG_HI_MASK = 0x0001FFFFFFFFFFFF


@dataclass(frozen=True)
class Dec128:
    """Exact IEEE 754-2008 34-digit decimal128 in canonical 16-byte LE BID128 layout."""

    neg: bool = False
    sig: int = 0
    exp: int = 0
    special: str = "finite"  # "finite", "inf", "nan"

    @classmethod
    def zero(cls, *, neg: bool = False, exp: int = 0) -> Dec128:
        exp = max(_DEC128_ETINY, min(_DEC128_EMAX_Q, exp))
        return cls(neg=neg, sig=0, exp=exp, special="finite")

    @classmethod
    def nan(cls) -> Dec128:
        return cls(neg=False, sig=0, exp=0, special="nan")

    @classmethod
    def inf(cls, sign: int = 1) -> Dec128:
        return cls(neg=sign < 0, sig=0, exp=0, special="inf")

    @classmethod
    def from_int(cls, v: int) -> Dec128:
        if v < 0:
            neg = True
            mag = -v
        else:
            neg = False
            mag = v
        if mag <= _DEC128_MAX_SIG:
            return cls(neg=neg, sig=mag, exp=0, special="finite")
        return cls.from_str(str(v))

    @classmethod
    def from_decimal(cls, d: decimal.Decimal) -> Dec128:
        if d.is_nan():
            return cls.nan()
        if d.is_infinite():
            return cls.inf(-1 if d.is_signed() else 1)
        return cls.from_str(str(d))

    @classmethod
    def from_str(cls, s: str) -> Dec128:
        s = s.strip()
        if not s:
            raise ValueError("invalid Dec128 syntax: empty string")
        neg = False
        if s[0] == "-":
            neg = True
            s = s[1:]
        elif s[0] == "+":
            s = s[1:]
        if not s:
            raise ValueError("invalid Dec128 syntax")
        low = s.lower()
        if low in ("nan", "snan", "qnan"):
            return cls.nan()
        if low in ("inf", "infinity"):
            return cls.inf(-1 if neg else 1)

        digits: list[int] = []
        seen_digit = False
        seen_dot = False
        sticky = False
        exp = 0
        i = 0
        n = len(s)
        while i < n:
            ch = s[i]
            if "0" <= ch <= "9":
                seen_digit = True
                d = ord(ch) - 48
                if not digits and d == 0:
                    if seen_dot:
                        exp -= 1
                elif len(digits) < 72:
                    digits.append(d)
                    if seen_dot:
                        exp -= 1
                else:
                    if d != 0:
                        sticky = True
                    if not seen_dot:
                        exp += 1
                i += 1
            elif ch == "." and not seen_dot:
                seen_dot = True
                i += 1
            elif ch == "_":
                i += 1
            else:
                break
        if not seen_digit:
            raise ValueError(f"invalid Dec128 syntax: {s!r}")

        if i < n and s[i] in ("e", "E"):
            i += 1
            eneg = False
            if i < n and s[i] in ("+", "-"):
                eneg = s[i] == "-"
                i += 1
            if i == n or not ("0" <= s[i] <= "9"):
                raise ValueError(f"invalid Dec128 exponent: {s!r}")
            e = 0
            while i < n and "0" <= s[i] <= "9":
                if e < 1_000_000_000:
                    e = e * 10 + (ord(s[i]) - 48)
                i += 1
            exp = exp - e if eneg else exp + e

        if i != n:
            raise ValueError(f"invalid Dec128 trailing characters: {s!r}")

        if not digits:
            return cls.zero(neg=neg, exp=exp)

        return _finalize_dec128(neg, digits, exp, sticky)

    def to_bid128_bytes(self) -> bytes:
        if self.special == "nan":
            return struct.pack("<QQ", 0, _BID_QNAN_BITS)
        if self.special == "inf":
            raw_hi = _BID_INF_BITS | (_BID_SIGN_BIT if self.neg else 0)
            return struct.pack("<QQ", 0, raw_hi)
        exp = max(_DEC128_ETINY, min(_DEC128_EMAX_Q, self.exp))
        biased = (exp + _DEC128_BIAS) & 0x3FFF
        sig_lo = self.sig & 0xFFFFFFFFFFFFFFFF
        sig_hi = (self.sig >> 64) & _BID_SIG_HI_MASK
        raw_hi = (biased << 49) | sig_hi
        if self.neg:
            raw_hi |= _BID_SIGN_BIT
        return struct.pack("<QQ", sig_lo, raw_hi)

    @classmethod
    def from_bid128_bytes(cls, data: bytes | memoryview) -> Dec128:
        if len(data) != 16:
            raise WireError(f"BID128 requires 16 bytes, got {len(data)}")
        raw_lo, raw_hi = struct.unpack_from("<QQ", data, 0)
        neg = (raw_hi & _BID_SIGN_BIT) != 0
        if (raw_hi & _BID_INF_MASK) == _BID_QNAN_BITS:
            return cls.nan()
        if (raw_hi & _BID_INF_MASK) == _BID_INF_BITS:
            return cls.inf(-1 if neg else 1)
        if (raw_hi & _BID_LARGE_SIG_TAG) == _BID_LARGE_SIG_TAG:
            biased = (raw_hi >> 47) & 0x3FFF
            return cls(neg=neg, sig=0, exp=biased - _DEC128_BIAS, special="finite")
        biased = (raw_hi >> 49) & 0x3FFF
        sig = ((raw_hi & _BID_SIG_HI_MASK) << 64) | raw_lo
        if sig > _DEC128_MAX_SIG:
            sig = 0
        return cls(neg=neg, sig=sig, exp=biased - _DEC128_BIAS, special="finite")

    def to_str(self) -> str:
        if self.special == "nan":
            return "NaN"
        if self.special == "inf":
            return "-Infinity" if self.neg else "Infinity"
        digs = "0" if self.sig == 0 else str(self.sig)
        nd = len(digs)
        prefix = "-" if self.neg else ""
        adj_exp = self.exp + nd - 1
        if self.exp <= 0 and adj_exp >= -6:
            if self.exp == 0:
                return prefix + digs
            if adj_exp >= 0:
                ip = adj_exp + 1
                return prefix + digs[:ip] + "." + digs[ip:]
            return prefix + "0." + ("0" * (-adj_exp - 1)) + digs
        body = digs[0] if nd == 1 else f"{digs[0]}.{digs[1:]}"
        sign_e = "-" if adj_exp < 0 else "+"
        return f"{prefix}{body}E{sign_e}{abs(adj_exp)}"

    def to_decimal(self) -> decimal.Decimal:
        return decimal.Decimal(self.to_str())

    def is_zero(self) -> bool:
        return self.special == "finite" and self.sig == 0

    def __str__(self) -> str:
        return self.to_str()


def _should_round_up_half_even(last_kept: int, first_dropped: int, sticky: bool) -> bool:
    if first_dropped == 0 and not sticky:
        return False
    if first_dropped > 5:
        return True
    if first_dropped < 5:
        return False
    if sticky:
        return True
    return (last_kept & 1) != 0


def _finalize_dec128(neg: bool, digits: list[int], exp: int, extra_sticky: bool) -> Dec128:
    start = 0
    while start < len(digits) and digits[start] == 0:
        start += 1
    if start == len(digits):
        return Dec128.zero(neg=neg, exp=_DEC128_ETINY if extra_sticky else exp)
    d = digits[start:]
    n = len(d)
    if extra_sticky and n < _DEC128_PRECISION and exp > _DEC128_ETINY:
        add = min(_DEC128_PRECISION - n, exp - _DEC128_ETINY)
        d = d + [0] * add
        n += add
        exp -= add

    drop = max(0, n - _DEC128_PRECISION)
    if exp + drop < _DEC128_ETINY:
        drop = _DEC128_ETINY - exp

    sticky = extra_sticky
    if drop > 0:
        if drop > n:
            if drop == n + 1:
                first_dropped = d[0]
                sticky = sticky or any(x != 0 for x in d[1:])
            else:
                first_dropped = 0
                sticky = True
            kept: list[int] = []
            exp += drop
        else:
            klen = n - drop
            kept = list(d[:klen])
            first_dropped = d[klen]
            sticky = sticky or any(x != 0 for x in d[klen + 1 :])
            exp += drop
        last_kept = kept[-1] if kept else 0
        if _should_round_up_half_even(last_kept, first_dropped, sticky):
            kept, exp = _round_increment(kept, exp)
    else:
        kept = list(d)
        if sticky:
            last_kept = kept[-1] if kept else 0
            if _should_round_up_half_even(last_kept, 0, True):
                kept, exp = _round_increment(kept, exp)

    if kept and exp + len(kept) - 1 > _DEC128_EMAX:
        return Dec128.inf(-1 if neg else 1)

    if kept and exp > _DEC128_EMAX_Q:
        shift = exp - _DEC128_EMAX_Q
        if len(kept) + shift <= _DEC128_PRECISION:
            kept.extend([0] * shift)
            exp = _DEC128_EMAX_Q

    sig = 0
    for digit in kept:
        sig = sig * 10 + digit
    if sig == 0:
        return Dec128.zero(neg=neg, exp=exp)
    return Dec128(neg=neg, sig=sig, exp=max(_DEC128_ETINY, min(_DEC128_EMAX_Q, exp)), special="finite")


def _round_increment(kept: list[int], exp: int) -> tuple[list[int], int]:
    if not kept:
        return [1], exp
    carry = 1
    for i in range(len(kept) - 1, -1, -1):
        s = kept[i] + carry
        if s == 10:
            kept[i] = 0
            carry = 1
        else:
            kept[i] = s
            carry = 0
            break
    if carry:
        if len(kept) < _DEC128_PRECISION:
            kept.insert(0, 1)
        else:
            kept = [1] + [0] * (_DEC128_PRECISION - 1)
            exp += 1
    return kept, exp


# --- Frame header & payload dataclasses ---

@dataclass(frozen=True)
class Header:
    """Canonical 20-byte little-endian frame header."""

    op: Op
    flags: Flag = Flag.NONE
    req_id: int = 0
    payload_len: int = 0
    header_pad: int = 0
    version: int = PROTOCOL_VERSION
    magic: bytes = MAGIC

    def has_flag(self, flag: Flag) -> bool:
        return (self.flags & flag) == flag


def encode_header(h: Header) -> bytes:
    """Serialize a 20-byte canonical little-endian wire header."""
    magic = h.magic if h.magic else MAGIC
    if magic != MAGIC:
        raise WireError(f"invalid frame magic: {magic!r}")
    ver = h.version if h.version else PROTOCOL_VERSION
    if ver != PROTOCOL_VERSION:
        raise WireError(f"unsupported protocol version: {ver}")
    try:
        op = Op(h.op)
    except ValueError as exc:
        raise WireError(f"unrecognized op code: {h.op}") from exc
    if not (0 <= h.payload_len <= MAX_FRAME_PAYLOAD):
        raise WireError(f"frame payload length out of range: {h.payload_len}")
    return struct.pack(
        "<2sHBBHQI",
        magic,
        ver,
        int(op),
        int(h.flags) & 0xFF,
        h.header_pad & 0xFFFF,
        h.req_id & 0xFFFFFFFFFFFFFFFF,
        h.payload_len,
    )


def decode_header(src: bytes | memoryview) -> Header:
    """Parse and validate a 20-byte canonical little-endian wire header."""
    if len(src) < HEADER_SIZE:
        raise WireError(f"frame header shorter than {HEADER_SIZE} bytes")
    magic, ver, op_raw, flags_raw, pad, req_id, payload_len = struct.unpack_from("<2sHBBHQI", src, 0)
    if magic != MAGIC:
        raise WireError(f"invalid frame magic: {magic!r}")
    if ver != PROTOCOL_VERSION:
        raise WireError(f"unsupported protocol version: {ver}")
    try:
        op = Op(op_raw)
    except ValueError as exc:
        raise WireError(f"unrecognized op code: {op_raw}") from exc
    if payload_len > MAX_FRAME_PAYLOAD:
        raise WireError(f"frame payload exceeds 16 MiB ceiling: {payload_len}")
    return Header(
        magic=magic,
        version=ver,
        op=op,
        flags=Flag(flags_raw),
        header_pad=pad,
        req_id=req_id,
        payload_len=payload_len,
    )


def encode_frame(op: Op, payload: bytes, *, flags: Flag = Flag.NONE, req_id: int = 0, header_pad: int = 0) -> bytes:
    """Encode a complete wire frame (20-byte header + payload)."""
    if len(payload) > MAX_FRAME_PAYLOAD:
        raise WireError(f"frame payload exceeds 16 MiB ceiling: {len(payload)}")
    hdr = Header(op=op, flags=flags, req_id=req_id, payload_len=len(payload), header_pad=header_pad)
    return encode_header(hdr) + payload


def decode_frame(data: bytes | memoryview) -> tuple[Header, bytes]:
    """Decode a single complete wire frame from data."""
    hdr = decode_header(data)
    end = HEADER_SIZE + hdr.payload_len
    if len(data) < end:
        raise WireError("truncated frame payload")
    if len(data) > end:
        raise WireError(f"unexpected trailing bytes in frame: {len(data) - end}")
    return hdr, bytes(data[HEADER_SIZE:end])


# --- Payload structs matching pkg/wire/codec.go and pkg/dli/types.go ---

@dataclass
class HelloRequest:
    client_name: str = ""
    client_version: str = ""
    features: int = 1


@dataclass
class HelloResponse:
    server_name: str = ""
    server_version: str = ""
    session_id: int = 0
    features: int = 0
    max_frame_bytes: int = MAX_FRAME_PAYLOAD


@dataclass
class AuthRequest:
    mechanism: str = ""
    principal: str = ""
    token: bytes = b""


@dataclass
class AuthResponse:
    authenticated: bool = False
    session_id: int = 0
    principal: str = ""
    message: str = ""


@dataclass
class DDLRequest:
    ddl: str = ""


@dataclass
class DDLResponse:
    status: str = ""
    summary: str = ""
    error: str = ""


@dataclass
class StatRequest:
    flags: str = ""


@dataclass
class StatResponse:
    status: str = ""
    payload: bytes = b""
    error: str = ""


@dataclass
class ExtAdminRequest:
    action: str = ""
    args: dict[str, str] = field(default_factory=dict)


@dataclass
class ExtAdminResponse:
    status: str = ""
    payload: bytes = b""
    error: str = ""


@dataclass
class ReorgAdminRequest:
    action: str = ""
    tree_name: str = ""
    new_anchors: int = 0
    new_randomizer: str = ""
    uor_size: int = 0
    pace_ms: int = 0


@dataclass
class ReorgAdminResponse:
    ok: bool = False
    message: str = ""
    data: bytes = b""


@dataclass
class OpenPCBRequest:
    view_name: str = ""
    flags: int = 0


@dataclass
class OpenPCBResponse:
    status: str = ""
    pcb_id: int = 0
    view_name: str = ""
    message: str = ""


@dataclass
class ClosePCBRequest:
    pcb_id: int = 0
    commit: bool = False


@dataclass
class ClosePCBResponse:
    status: str = ""
    message: str = ""


@dataclass
class HARedirect:
    leader_addr: str = ""
    epoch: int = 0
    reason: str = ""


@dataclass
class ErrorPayload:
    status: str = ""
    code: int = 0
    message: str = ""


@dataclass
class SegmentData:
    segment: str = ""
    rid: RID = field(default_factory=RID)
    schema_gen: int = 0
    raw: bytes = b""
    fields: dict[str, Any] = field(default_factory=dict)


@dataclass
class ExecTrace:
    pages_read: int = 0
    raa_hits: int = 0
    overflow_hops: int = 0
    index_used: str = ""
    blade_used: str = ""
    latency_ns: int = 0
    isolation: str = ""


@dataclass
class CallRequest:
    verb: Verb = Verb.NONE
    view_name: str = ""
    tx_id: int = 0
    ssas: list[SSAData] = field(default_factory=list)
    segment: str = ""
    fields: dict[str, Any] = field(default_factory=dict)
    raw: bytes = b""
    path_data: list[SegmentData] = field(default_factory=list)
    lo_handle: LOHandle | None = None
    lo_offset: int = 0
    lo_length: int = 0
    lo_data: bytes = b""
    lo_space: str = ""
    lo_flags: int = 0
    follow_link: str = ""


@dataclass
class CallResponse:
    status: str = ""
    message: str = ""
    tx_id: int = 0
    segment: SegmentData | None = None
    path: list[SegmentData] = field(default_factory=list)
    lo_handle: LOHandle | None = None
    lo_data: bytes = b""
    trace: ExecTrace = field(default_factory=ExecTrace)


@dataclass
class TopKHit:
    rid: RID = field(default_factory=RID)
    key: str = ""
    score: int = 0
    score_f64: float = 0.0
    fields: dict[str, Any] = field(default_factory=dict)


@dataclass
class GroupAgg:
    key: str = ""
    count: int = 0
    sum_dec128: Dec128 = field(default_factory=Dec128.zero)
    sum_f64: float = 0.0
    min_f64: float = 0.0
    max_f64: float = 0.0
    avg_f64: float = 0.0
    sum_i64: int = 0


@dataclass
class AnalyzeRequest:
    op: AnalyzeOp = AnalyzeOp.SUM
    view_name: str = ""
    segment: str = ""
    field_name: str = ""
    field_b: str = ""
    group_by_field: str = ""
    query_vec_i8: list[int] = field(default_factory=list)
    top_k: int = 0
    filter: QualExpr | None = None
    verify_parity: bool = False
    tx_id: int = 0


@dataclass
class AnalyzeResponse:
    status: str = ""
    message: str = ""
    count: int = 0
    sum_dec128: Dec128 = field(default_factory=Dec128.zero)
    sum_f64: float = 0.0
    min_f64: float = 0.0
    max_f64: float = 0.0
    avg_f64: float = 0.0
    sum_i64: int = 0
    top_k: list[TopKHit] = field(default_factory=list)
    groups: dict[str, GroupAgg] = field(default_factory=dict)
    backend: str = ""
    parity_verified: bool = False
    parity_sha256: str = ""
    latency_ns: int = 0
    pages_scanned: int = 0


@dataclass
class LOOpenRequest:
    tx_id: int = 0
    space: str = ""
    flags: int = 0
    handle: LOHandle | None = None
    initial_data: bytes = b""


@dataclass
class LOReadRequest:
    tx_id: int = 0
    handle: LOHandle = field(default_factory=LOHandle)
    offset: int = 0
    length: int = 0


@dataclass
class LOWriteRequest:
    tx_id: int = 0
    handle: LOHandle = field(default_factory=LOHandle)
    offset: int = 0
    data: bytes = b""


@dataclass
class LOStatRequest:
    tx_id: int = 0
    handle: LOHandle = field(default_factory=LOHandle)


@dataclass
class LOResponse:
    status: str = ""
    message: str = ""
    tx_id: int = 0
    handle: LOHandle = field(default_factory=LOHandle)
    data: bytes = b""
    size: int = 0
    eof: bool = False


# --- Low-level canonical LE binary encoder & decoder ---

_VAL_TAG_NULL = 0
_VAL_TAG_BOOL = 1
_VAL_TAG_INT64 = 2
_VAL_TAG_UINT64 = 3
_VAL_TAG_FLOAT64 = 4
_VAL_TAG_STRING = 5
_VAL_TAG_BYTES = 6
_VAL_TAG_DEC128 = 7
_VAL_TAG_LO_HANDLE = 8
_VAL_TAG_LINK_PTR = 9
_VAL_TAG_RID = 10
_VAL_TAG_BITSTRING = 11
_VAL_TAG_TIME = 12
_VAL_TAG_UUID = 13
_VAL_TAG_LIST = 14

_QUAL_TAG_NIL = 0
_QUAL_TAG_LEAF = 1
_QUAL_TAG_AND = 2
_QUAL_TAG_OR = 3


def _canon_nan_bits(u: int) -> int:
    if (u & _F64_EXP_MASK) == _F64_EXP_MASK and (u & _F64_FRAC_MASK) != 0:
        return CANONICAL_QNAN_BITS
    return u


class _Encoder:
    def __init__(self) -> None:
        self.buf = bytearray()

    def write_u8(self, v: int) -> None:
        self.buf.append(v & 0xFF)

    def write_bool(self, v: bool) -> None:
        self.buf.append(1 if v else 0)

    def write_u16(self, v: int) -> None:
        self.buf.extend(struct.pack("<H", v))

    def write_u32(self, v: int) -> None:
        self.buf.extend(struct.pack("<I", v))

    def write_u64(self, v: int) -> None:
        self.buf.extend(struct.pack("<Q", v))

    def write_i64(self, v: int) -> None:
        self.buf.extend(struct.pack("<q", v))

    def write_f64(self, v: float) -> None:
        raw_bits = struct.unpack("<Q", struct.pack("<d", v))[0]
        self.write_u64(_canon_nan_bits(raw_bits))

    def write_dec128(self, v: Dec128) -> None:
        self.buf.extend(v.to_bid128_bytes())

    def write_string(self, s: str) -> None:
        try:
            raw = s.encode("utf-8", errors="strict")
        except UnicodeEncodeError as exc:
            raise WireError("invalid UTF-8 string") from exc
        if len(raw) > MAX_FRAME_PAYLOAD:
            raise WireError("string exceeds 16 MiB ceiling")
        self.write_u32(len(raw))
        self.buf.extend(raw)

    def write_bytes(self, data: bytes | bytearray | memoryview | None) -> None:
        if not data:
            self.write_u32(0)
            return
        raw = bytes(data)
        if len(raw) > MAX_FRAME_PAYLOAD:
            raise WireError("bytes exceed 16 MiB ceiling")
        self.write_u32(len(raw))
        self.buf.extend(raw)

    def write_any(self, v: Any, depth: int = 0) -> None:
        if depth > MAX_NEST_DEPTH:
            raise WireError("expression nesting depth exceeded")
        if v is None:
            self.write_u8(_VAL_TAG_NULL)
        elif isinstance(v, bool):
            self.write_u8(_VAL_TAG_BOOL)
            self.write_bool(v)
        elif isinstance(v, Uint64):
            self.write_u8(_VAL_TAG_UINT64)
            self.write_u64(v.value)
        elif isinstance(v, int):
            if -(1 << 63) <= v <= (1 << 63) - 1:
                self.write_u8(_VAL_TAG_INT64)
                self.write_i64(v)
            elif 0 <= v <= 0xFFFFFFFFFFFFFFFF:
                self.write_u8(_VAL_TAG_UINT64)
                self.write_u64(v)
            else:
                raise WireError(f"integer out of 64-bit wire range: {v}")
        elif isinstance(v, float):
            self.write_u8(_VAL_TAG_FLOAT64)
            self.write_f64(v)
        elif isinstance(v, str):
            self.write_u8(_VAL_TAG_STRING)
            self.write_string(v)
        elif isinstance(v, (bytes, bytearray, memoryview)):
            self.write_u8(_VAL_TAG_BYTES)
            self.write_bytes(v)
        elif isinstance(v, Dec128):
            self.write_u8(_VAL_TAG_DEC128)
            self.write_dec128(v)
        elif isinstance(v, decimal.Decimal):
            self.write_u8(_VAL_TAG_DEC128)
            self.write_dec128(Dec128.from_decimal(v))
        elif isinstance(v, LOHandle):
            self.write_u8(_VAL_TAG_LO_HANDLE)
            self.buf.extend(v.marshal24())
        elif isinstance(v, LinkPtr):
            self.write_u8(_VAL_TAG_LINK_PTR)
            self.buf.extend(v.marshal20())
        elif isinstance(v, RID):
            self.write_u8(_VAL_TAG_RID)
            self.buf.extend(v.marshal12())
        elif isinstance(v, BitString):
            self.write_u8(_VAL_TAG_BITSTRING)
            self.write_u32(v.nbits)
            self.write_bytes(v.bits)
        elif isinstance(v, TimestampNS):
            self.write_u8(_VAL_TAG_TIME)
            self.write_i64(v.unix_ns)
        elif isinstance(v, datetime.datetime):
            self.write_u8(_VAL_TAG_TIME)
            self.write_i64(TimestampNS.from_datetime(v).unix_ns)
        elif isinstance(v, UUIDBytes):
            self.write_u8(_VAL_TAG_UUID)
            self.buf.extend(v.raw)
        elif isinstance(v, uuid.UUID):
            self.write_u8(_VAL_TAG_UUID)
            self.buf.extend(v.bytes)
        elif isinstance(v, (list, tuple)):
            self.write_u8(_VAL_TAG_LIST)
            self.write_u32(len(v))
            for item in v:
                self.write_any(item, depth + 1)
        else:
            raise WireError(f"unsupported wire value type: {type(v).__name__}")

    def write_field_map(self, m: dict[str, Any] | None) -> None:
        if not m:
            self.write_u32(0)
            return
        keys = sorted(m.keys(), key=lambda s: s.encode("utf-8"))
        self.write_u32(len(keys))
        for k in keys:
            self.write_string(k)
            self.write_any(m[k], 0)

    def write_string_map(self, m: dict[str, str] | None) -> None:
        if not m:
            self.write_u32(0)
            return
        keys = sorted(m.keys(), key=lambda s: s.encode("utf-8"))
        self.write_u32(len(keys))
        for k in keys:
            self.write_string(k)
            self.write_string(m[k])

    def write_qual_expr(self, q: QualExpr | None, depth: int = 0) -> None:
        if depth > MAX_NEST_DEPTH:
            raise WireError("expression nesting depth exceeded")
        if q is None:
            self.write_u8(_QUAL_TAG_NIL)
            return
        if q.op == LogicOp.NONE:
            if q.pred is None:
                self.write_u8(_QUAL_TAG_NIL)
                return
            self.write_u8(_QUAL_TAG_LEAF)
            self.write_string(q.pred.field)
            op_byte = _COMPARE_OP_TO_BYTE.get(q.pred.op)
            if op_byte is None:
                raise WireError(f"invalid CompareOp: {q.pred.op!r}")
            self.write_u8(op_byte)
            self.write_any(q.pred.value, depth + 1)
        elif q.op == LogicOp.AND:
            self.write_u8(_QUAL_TAG_AND)
            self.write_qual_expr(q.left, depth + 1)
            self.write_qual_expr(q.right, depth + 1)
        elif q.op == LogicOp.OR:
            self.write_u8(_QUAL_TAG_OR)
            self.write_qual_expr(q.left, depth + 1)
            self.write_qual_expr(q.right, depth + 1)
        else:
            raise WireError(f"invalid LogicOp: {q.op!r}")

    def write_ssa(self, s: SSAData) -> None:
        self.write_string(s.segment)
        self.write_u16(int(s.cmds) & 0xFFFF)
        self.write_string(s.index_name)
        self.write_qual_expr(s.qual, 0)

    def write_segment_data(self, seg: SegmentData) -> None:
        self.write_string(seg.segment)
        self.buf.extend(seg.rid.marshal12())
        self.write_u16(seg.schema_gen)
        self.write_bytes(seg.raw)
        self.write_field_map(seg.fields)

    def write_opt_lo_handle(self, h: LOHandle | None) -> None:
        if h is None:
            self.write_bool(False)
            return
        self.write_bool(True)
        self.buf.extend(h.marshal24())

    def write_exec_trace(self, t: ExecTrace) -> None:
        self.write_u32(t.pages_read)
        self.write_u32(t.raa_hits)
        self.write_u32(t.overflow_hops)
        self.write_string(t.index_used)
        self.write_string(t.blade_used)
        self.write_u64(t.latency_ns)
        self.write_string(t.isolation)

    def finish(self) -> bytes:
        if len(self.buf) > MAX_FRAME_PAYLOAD:
            raise WireError(f"payload exceeds 16 MiB ceiling: {len(self.buf)}")
        return bytes(self.buf)


class _Decoder:
    def __init__(self, data: bytes | memoryview) -> None:
        if len(data) > MAX_FRAME_PAYLOAD:
            raise WireError(f"payload exceeds 16 MiB ceiling: {len(data)}")
        self.mv = memoryview(data)
        self.pos = 0

    def rem(self) -> int:
        return len(self.mv) - self.pos

    def check_done(self) -> None:
        if self.pos != len(self.mv):
            raise WireError(f"unexpected trailing bytes in payload: {len(self.mv) - self.pos}")

    def read_u8(self) -> int:
        if self.rem() < 1:
            raise WireError("truncated binary payload")
        v = self.mv[self.pos]
        self.pos += 1
        return v

    def read_bool(self) -> bool:
        v = self.read_u8()
        if v > 1:
            raise WireError(f"invalid boolean byte: {v}")
        return v == 1

    def read_u16(self) -> int:
        if self.rem() < 2:
            raise WireError("truncated binary payload")
        v = struct.unpack_from("<H", self.mv, self.pos)[0]
        self.pos += 2
        return v

    def read_u32(self) -> int:
        if self.rem() < 4:
            raise WireError("truncated binary payload")
        v = struct.unpack_from("<I", self.mv, self.pos)[0]
        self.pos += 4
        return v

    def read_u64(self) -> int:
        if self.rem() < 8:
            raise WireError("truncated binary payload")
        v = struct.unpack_from("<Q", self.mv, self.pos)[0]
        self.pos += 8
        return v

    def read_i64(self) -> int:
        if self.rem() < 8:
            raise WireError("truncated binary payload")
        v = struct.unpack_from("<q", self.mv, self.pos)[0]
        self.pos += 8
        return v

    def read_f64(self) -> float:
        bits = _canon_nan_bits(self.read_u64())
        return struct.unpack("<d", struct.pack("<Q", bits))[0]

    def read_dec128(self) -> Dec128:
        if self.rem() < 16:
            raise WireError("truncated binary payload")
        d = Dec128.from_bid128_bytes(self.mv[self.pos : self.pos + 16])
        self.pos += 16
        return d

    def read_string(self) -> str:
        n = self.read_u32()
        if n > self.rem():
            raise WireError("truncated binary payload")
        if n == 0:
            return ""
        raw = bytes(self.mv[self.pos : self.pos + n])
        self.pos += n
        try:
            return raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise WireError("invalid UTF-8 string") from exc

    def read_bytes(self) -> bytes:
        n = self.read_u32()
        if n > self.rem():
            raise WireError("truncated binary payload")
        if n == 0:
            return b""
        out = bytes(self.mv[self.pos : self.pos + n])
        self.pos += n
        return out

    def read_rid(self) -> RID:
        if self.rem() < RID_SIZE:
            raise WireError("truncated binary payload")
        r = RID.unmarshal12(self.mv[self.pos : self.pos + RID_SIZE])
        self.pos += RID_SIZE
        return r

    def read_lo_handle(self) -> LOHandle:
        if self.rem() < LO_HANDLE_SIZE:
            raise WireError("truncated binary payload")
        h = LOHandle.unmarshal24(self.mv[self.pos : self.pos + LO_HANDLE_SIZE])
        self.pos += LO_HANDLE_SIZE
        return h

    def read_opt_lo_handle(self) -> LOHandle | None:
        if not self.read_bool():
            return None
        return self.read_lo_handle()

    def read_any(self, depth: int = 0) -> Any:
        if depth > MAX_NEST_DEPTH:
            raise WireError("expression nesting depth exceeded")
        tag = self.read_u8()
        if tag == _VAL_TAG_NULL:
            return None
        if tag == _VAL_TAG_BOOL:
            return self.read_bool()
        if tag == _VAL_TAG_INT64:
            return self.read_i64()
        if tag == _VAL_TAG_UINT64:
            return Uint64(self.read_u64())
        if tag == _VAL_TAG_FLOAT64:
            return self.read_f64()
        if tag == _VAL_TAG_STRING:
            return self.read_string()
        if tag == _VAL_TAG_BYTES:
            return self.read_bytes()
        if tag == _VAL_TAG_DEC128:
            return self.read_dec128()
        if tag == _VAL_TAG_LO_HANDLE:
            return self.read_lo_handle()
        if tag == _VAL_TAG_LINK_PTR:
            if self.rem() < LINK_PTR_SIZE:
                raise WireError("truncated binary payload")
            p = LinkPtr.unmarshal20(self.mv[self.pos : self.pos + LINK_PTR_SIZE])
            self.pos += LINK_PTR_SIZE
            return p
        if tag == _VAL_TAG_RID:
            return self.read_rid()
        if tag == _VAL_TAG_BITSTRING:
            nbits = self.read_u32()
            raw = self.read_bytes()
            if nbits > len(raw) * 8:
                raise WireError("truncated bitstring bytes")
            return BitString.from_bytes(raw, nbits)
        if tag == _VAL_TAG_TIME:
            return TimestampNS(self.read_i64())
        if tag == _VAL_TAG_UUID:
            if self.rem() < 16:
                raise WireError("truncated binary payload")
            u = UUIDBytes(bytes(self.mv[self.pos : self.pos + 16]))
            self.pos += 16
            return u
        if tag == _VAL_TAG_LIST:
            n = self.read_u32()
            if n > self.rem():
                raise WireError("truncated binary payload")
            return [self.read_any(depth + 1) for _ in range(n)]
        raise WireError(f"unsupported value type tag: {tag}")

    def read_field_map(self) -> dict[str, Any]:
        n = self.read_u32()
        if n == 0:
            return {}
        if n * 5 > self.rem():
            raise WireError("truncated binary payload")
        out: dict[str, Any] = {}
        for _ in range(n):
            k = self.read_string()
            out[k] = self.read_any(0)
        return out

    def read_string_map(self) -> dict[str, str]:
        n = self.read_u32()
        if n == 0:
            return {}
        if n * 8 > self.rem():
            raise WireError("truncated binary payload")
        out: dict[str, str] = {}
        for _ in range(n):
            k = self.read_string()
            out[k] = self.read_string()
        return out

    def read_qual_expr(self, depth: int = 0) -> QualExpr | None:
        if depth > MAX_NEST_DEPTH:
            raise WireError("expression nesting depth exceeded")
        tag = self.read_u8()
        if tag == _QUAL_TAG_NIL:
            return None
        if tag == _QUAL_TAG_LEAF:
            fld = self.read_string()
            op_b = self.read_u8()
            op = _BYTE_TO_COMPARE_OP.get(op_b)
            if op is None:
                raise WireError(f"invalid CompareOp tag: {op_b}")
            val = self.read_any(depth + 1)
            return pred_expr(fld, op, val)
        if tag == _QUAL_TAG_AND:
            left = self.read_qual_expr(depth + 1)
            right = self.read_qual_expr(depth + 1)
            if left is None or right is None:
                raise WireError("nil branch in AND QualExpr")
            return qual_and(left, right)
        if tag == _QUAL_TAG_OR:
            left = self.read_qual_expr(depth + 1)
            right = self.read_qual_expr(depth + 1)
            if left is None or right is None:
                raise WireError("nil branch in OR QualExpr")
            return qual_or(left, right)
        raise WireError(f"invalid QualExpr tag: {tag}")

    def read_ssa(self) -> SSAData:
        seg = self.read_string()
        cmds = CmdCode(self.read_u16())
        idx = self.read_string()
        qual = self.read_qual_expr(0)
        return SSAData(segment=seg, cmds=cmds, index_name=idx, qual=qual)

    def read_segment_data(self) -> SegmentData:
        seg = self.read_string()
        rid = self.read_rid()
        gen = self.read_u16()
        raw = self.read_bytes()
        fields = self.read_field_map()
        return SegmentData(segment=seg, rid=rid, schema_gen=gen, raw=raw, fields=fields)

    def read_exec_trace(self) -> ExecTrace:
        return ExecTrace(
            pages_read=self.read_u32(),
            raa_hits=self.read_u32(),
            overflow_hops=self.read_u32(),
            index_used=self.read_string(),
            blade_used=self.read_string(),
            latency_ns=self.read_u64(),
            isolation=self.read_string(),
        )


# --- Public payload encoders & decoders ---

def encode_hello_request(r: HelloRequest) -> bytes:
    e = _Encoder()
    e.write_string(r.client_name)
    e.write_string(r.client_version)
    e.write_u64(r.features)
    return e.finish()


def decode_hello_request(b: bytes) -> HelloRequest:
    d = _Decoder(b)
    r = HelloRequest(client_name=d.read_string(), client_version=d.read_string(), features=d.read_u64())
    d.check_done()
    return r


def encode_hello_response(r: HelloResponse) -> bytes:
    e = _Encoder()
    e.write_string(r.server_name)
    e.write_string(r.server_version)
    e.write_u64(r.session_id)
    e.write_u64(r.features)
    e.write_u32(r.max_frame_bytes)
    return e.finish()


def decode_hello_response(b: bytes) -> HelloResponse:
    d = _Decoder(b)
    r = HelloResponse(
        server_name=d.read_string(),
        server_version=d.read_string(),
        session_id=d.read_u64(),
        features=d.read_u64(),
        max_frame_bytes=d.read_u32(),
    )
    d.check_done()
    return r


def encode_auth_request(r: AuthRequest) -> bytes:
    e = _Encoder()
    e.write_string(r.mechanism)
    e.write_string(r.principal)
    e.write_bytes(r.token)
    return e.finish()


def decode_auth_request(b: bytes) -> AuthRequest:
    d = _Decoder(b)
    r = AuthRequest(mechanism=d.read_string(), principal=d.read_string(), token=d.read_bytes())
    d.check_done()
    return r


def encode_auth_response(r: AuthResponse) -> bytes:
    e = _Encoder()
    e.write_bool(r.authenticated)
    e.write_u64(r.session_id)
    e.write_string(r.principal)
    e.write_string(r.message)
    return e.finish()


def decode_auth_response(b: bytes) -> AuthResponse:
    d = _Decoder(b)
    r = AuthResponse(
        authenticated=d.read_bool(),
        session_id=d.read_u64(),
        principal=d.read_string(),
        message=d.read_string(),
    )
    d.check_done()
    return r


def encode_ddl_request(r: DDLRequest) -> bytes:
    e = _Encoder()
    e.write_string(r.ddl)
    return e.finish()


def decode_ddl_request(b: bytes) -> DDLRequest:
    d = _Decoder(b)
    r = DDLRequest(ddl=d.read_string())
    d.check_done()
    return r


def encode_ddl_response(r: DDLResponse) -> bytes:
    e = _Encoder()
    e.write_string(r.status)
    e.write_string(r.summary)
    e.write_string(r.error)
    return e.finish()


def decode_ddl_response(b: bytes) -> DDLResponse:
    d = _Decoder(b)
    r = DDLResponse(status=d.read_string(), summary=d.read_string(), error=d.read_string())
    d.check_done()
    return r


def encode_stat_request(r: StatRequest) -> bytes:
    e = _Encoder()
    e.write_string(r.flags)
    return e.finish()


def decode_stat_request(b: bytes) -> StatRequest:
    d = _Decoder(b)
    r = StatRequest(flags=d.read_string())
    d.check_done()
    return r


def encode_stat_response(r: StatResponse) -> bytes:
    e = _Encoder()
    e.write_string(r.status)
    e.write_bytes(r.payload)
    e.write_string(r.error)
    return e.finish()


def decode_stat_response(b: bytes) -> StatResponse:
    d = _Decoder(b)
    r = StatResponse(status=d.read_string(), payload=d.read_bytes(), error=d.read_string())
    d.check_done()
    return r


def encode_ext_admin_request(r: ExtAdminRequest) -> bytes:
    e = _Encoder()
    e.write_string(r.action)
    e.write_string_map(r.args)
    return e.finish()


def decode_ext_admin_request(b: bytes) -> ExtAdminRequest:
    d = _Decoder(b)
    r = ExtAdminRequest(action=d.read_string(), args=d.read_string_map())
    d.check_done()
    return r


def encode_ext_admin_response(r: ExtAdminResponse) -> bytes:
    e = _Encoder()
    e.write_string(r.status)
    e.write_bytes(r.payload)
    e.write_string(r.error)
    return e.finish()


def decode_ext_admin_response(b: bytes) -> ExtAdminResponse:
    d = _Decoder(b)
    r = ExtAdminResponse(status=d.read_string(), payload=d.read_bytes(), error=d.read_string())
    d.check_done()
    return r


def encode_reorg_admin_request(r: ReorgAdminRequest) -> bytes:
    e = _Encoder()
    e.write_string(r.action)
    e.write_string(r.tree_name)
    e.write_u32(r.new_anchors)
    e.write_string(r.new_randomizer)
    e.write_u32(r.uor_size)
    e.write_u32(r.pace_ms)
    return e.finish()


def decode_reorg_admin_request(b: bytes) -> ReorgAdminRequest:
    d = _Decoder(b)
    r = ReorgAdminRequest(
        action=d.read_string(),
        tree_name=d.read_string(),
        new_anchors=d.read_u32(),
        new_randomizer=d.read_string(),
        uor_size=d.read_u32(),
        pace_ms=d.read_u32(),
    )
    d.check_done()
    return r


def encode_reorg_admin_response(r: ReorgAdminResponse) -> bytes:
    e = _Encoder()
    e.write_bool(r.ok)
    e.write_string(r.message)
    e.write_bytes(r.data)
    return e.finish()


def decode_reorg_admin_response(b: bytes) -> ReorgAdminResponse:
    d = _Decoder(b)
    r = ReorgAdminResponse(ok=d.read_bool(), message=d.read_string(), data=d.read_bytes())
    d.check_done()
    return r


def encode_open_pcb_request(r: OpenPCBRequest) -> bytes:
    e = _Encoder()
    e.write_string(r.view_name)
    e.write_u32(r.flags)
    return e.finish()


def decode_open_pcb_request(b: bytes) -> OpenPCBRequest:
    d = _Decoder(b)
    r = OpenPCBRequest(view_name=d.read_string(), flags=d.read_u32())
    d.check_done()
    return r


def encode_open_pcb_response(r: OpenPCBResponse) -> bytes:
    e = _Encoder()
    e.write_string(r.status)
    e.write_u64(r.pcb_id)
    e.write_string(r.view_name)
    e.write_string(r.message)
    return e.finish()


def decode_open_pcb_response(b: bytes) -> OpenPCBResponse:
    d = _Decoder(b)
    r = OpenPCBResponse(
        status=d.read_string(),
        pcb_id=d.read_u64(),
        view_name=d.read_string(),
        message=d.read_string(),
    )
    d.check_done()
    return r


def encode_close_pcb_request(r: ClosePCBRequest) -> bytes:
    e = _Encoder()
    e.write_u64(r.pcb_id)
    e.write_bool(r.commit)
    return e.finish()


def decode_close_pcb_request(b: bytes) -> ClosePCBRequest:
    d = _Decoder(b)
    r = ClosePCBRequest(pcb_id=d.read_u64(), commit=d.read_bool())
    d.check_done()
    return r


def encode_close_pcb_response(r: ClosePCBResponse) -> bytes:
    e = _Encoder()
    e.write_string(r.status)
    e.write_string(r.message)
    return e.finish()


def decode_close_pcb_response(b: bytes) -> ClosePCBResponse:
    d = _Decoder(b)
    r = ClosePCBResponse(status=d.read_string(), message=d.read_string())
    d.check_done()
    return r


def encode_ha_redirect(r: HARedirect) -> bytes:
    e = _Encoder()
    e.write_string(r.leader_addr)
    e.write_u64(r.epoch)
    e.write_string(r.reason)
    return e.finish()


def decode_ha_redirect(b: bytes) -> HARedirect:
    d = _Decoder(b)
    r = HARedirect(leader_addr=d.read_string(), epoch=d.read_u64(), reason=d.read_string())
    d.check_done()
    return r


def encode_error_payload(r: ErrorPayload) -> bytes:
    e = _Encoder()
    e.write_string(r.status)
    e.write_u32(r.code)
    e.write_string(r.message)
    return e.finish()


def decode_error_payload(b: bytes) -> ErrorPayload:
    d = _Decoder(b)
    r = ErrorPayload(status=d.read_string(), code=d.read_u32(), message=d.read_string())
    d.check_done()
    return r


def encode_call_request(req: CallRequest) -> bytes:
    e = _Encoder()
    verb = req.verb if isinstance(req.verb, Verb) else Verb(req.verb)
    vb = _VERB_TO_BYTE.get(verb)
    if vb is None:
        raise WireError(f"invalid DL/I verb: {req.verb!r}")
    e.write_u8(vb)
    e.write_string(req.view_name)
    e.write_u64(req.tx_id)
    e.write_u32(len(req.ssas))
    for ssa in req.ssas:
        e.write_ssa(ssa)
    e.write_string(req.segment)
    e.write_field_map(req.fields)
    e.write_bytes(req.raw)
    e.write_u32(len(req.path_data))
    for seg in req.path_data:
        e.write_segment_data(seg)
    e.write_opt_lo_handle(req.lo_handle)
    e.write_i64(req.lo_offset)
    if req.lo_length < 0 or req.lo_length > MAX_FRAME_PAYLOAD:
        raise WireError(f"invalid lo_length: {req.lo_length}")
    e.write_u32(req.lo_length)
    e.write_bytes(req.lo_data)
    e.write_string(req.lo_space)
    e.write_u16(req.lo_flags)
    e.write_string(req.follow_link)
    return e.finish()


def decode_call_request(b: bytes) -> CallRequest:
    d = _Decoder(b)
    vb = d.read_u8()
    verb = _BYTE_TO_VERB.get(vb)
    if verb is None:
        raise WireError(f"invalid verb tag: {vb}")
    view_name = d.read_string()
    tx_id = d.read_u64()
    n_ssa = d.read_u32()
    if n_ssa * 11 > d.rem():
        raise WireError("truncated binary payload")
    ssas = [d.read_ssa() for _ in range(n_ssa)]
    segment = d.read_string()
    fields = d.read_field_map()
    raw = d.read_bytes()
    n_path = d.read_u32()
    if n_path * (14 + RID_SIZE) > d.rem():
        raise WireError("truncated binary payload")
    path_data = [d.read_segment_data() for _ in range(n_path)]
    lo_handle = d.read_opt_lo_handle()
    lo_offset = d.read_i64()
    lo_length = d.read_u32()
    if lo_length > MAX_FRAME_PAYLOAD:
        raise WireError("lo_length exceeds 16 MiB ceiling")
    lo_data = d.read_bytes()
    lo_space = d.read_string()
    lo_flags = d.read_u16()
    follow_link = d.read_string()
    d.check_done()
    return CallRequest(
        verb=verb,
        view_name=view_name,
        tx_id=tx_id,
        ssas=ssas,
        segment=segment,
        fields=fields,
        raw=raw,
        path_data=path_data,
        lo_handle=lo_handle,
        lo_offset=lo_offset,
        lo_length=lo_length,
        lo_data=lo_data,
        lo_space=lo_space,
        lo_flags=lo_flags,
        follow_link=follow_link,
    )


def encode_call_response(resp: CallResponse) -> bytes:
    e = _Encoder()
    e.write_string(resp.status)
    e.write_string(resp.message)
    e.write_u64(resp.tx_id)
    if resp.segment is None:
        e.write_bool(False)
    else:
        e.write_bool(True)
        e.write_segment_data(resp.segment)
    e.write_u32(len(resp.path))
    for seg in resp.path:
        e.write_segment_data(seg)
    e.write_opt_lo_handle(resp.lo_handle)
    e.write_bytes(resp.lo_data)
    e.write_exec_trace(resp.trace)
    return e.finish()


def decode_call_response(b: bytes) -> CallResponse:
    d = _Decoder(b)
    status = d.read_string()
    message = d.read_string()
    tx_id = d.read_u64()
    has_seg = d.read_bool()
    seg = d.read_segment_data() if has_seg else None
    n_path = d.read_u32()
    if n_path * (14 + RID_SIZE) > d.rem():
        raise WireError("truncated binary payload")
    path = [d.read_segment_data() for _ in range(n_path)]
    lo_handle = d.read_opt_lo_handle()
    lo_data = d.read_bytes()
    trace = d.read_exec_trace()
    d.check_done()
    return CallResponse(
        status=status,
        message=message,
        tx_id=tx_id,
        segment=seg,
        path=path,
        lo_handle=lo_handle,
        lo_data=lo_data,
        trace=trace,
    )


def encode_analyze_request(req: AnalyzeRequest) -> bytes:
    e = _Encoder()
    op = req.op if isinstance(req.op, AnalyzeOp) else AnalyzeOp(req.op)
    op_b = _ANALYZE_OP_TO_BYTE.get(op)
    if op_b is None:
        raise WireError(f"invalid AnalyzeOp: {req.op!r}")
    e.write_u8(op_b)
    e.write_string(req.view_name)
    e.write_string(req.segment)
    e.write_string(req.field_name)
    e.write_string(req.field_b)
    e.write_string(req.group_by_field)
    if len(req.query_vec_i8) > MAX_FRAME_PAYLOAD:
        raise WireError("query_vec_i8 exceeds 16 MiB ceiling")
    e.write_u32(len(req.query_vec_i8))
    for v in req.query_vec_i8:
        if not (-128 <= v <= 127):
            raise WireError(f"int8 element out of range: {v}")
        e.write_u8(v & 0xFF)
    if req.top_k < 0 or req.top_k > MAX_FRAME_PAYLOAD:
        raise WireError(f"invalid top_k: {req.top_k}")
    e.write_u32(req.top_k)
    e.write_qual_expr(req.filter, 0)
    e.write_bool(req.verify_parity)
    e.write_u64(req.tx_id)
    return e.finish()


def decode_analyze_request(b: bytes) -> AnalyzeRequest:
    d = _Decoder(b)
    op_b = d.read_u8()
    op = _BYTE_TO_ANALYZE_OP.get(op_b)
    if op is None:
        raise WireError(f"invalid AnalyzeOp tag: {op_b}")
    view_name = d.read_string()
    segment = d.read_string()
    field_name = d.read_string()
    field_b = d.read_string()
    group_by = d.read_string()
    n_vec = d.read_u32()
    if n_vec > d.rem():
        raise WireError("truncated binary payload")
    vec = [struct.unpack_from("<b", d.mv, d.pos + i)[0] for i in range(n_vec)]
    d.pos += n_vec
    top_k = d.read_u32()
    flt = d.read_qual_expr(0)
    verify_parity = d.read_bool()
    tx_id = d.read_u64()
    d.check_done()
    return AnalyzeRequest(
        op=op,
        view_name=view_name,
        segment=segment,
        field_name=field_name,
        field_b=field_b,
        group_by_field=group_by,
        query_vec_i8=vec,
        top_k=top_k,
        filter=flt,
        verify_parity=verify_parity,
        tx_id=tx_id,
    )


def encode_analyze_response(resp: AnalyzeResponse) -> bytes:
    e = _Encoder()
    e.write_string(resp.status)
    e.write_string(resp.message)
    e.write_u64(resp.count)
    e.write_dec128(resp.sum_dec128)
    e.write_f64(resp.sum_f64)
    e.write_f64(resp.min_f64)
    e.write_f64(resp.max_f64)
    e.write_f64(resp.avg_f64)
    e.write_i64(resp.sum_i64)

    e.write_u32(len(resp.top_k))
    for hit in resp.top_k:
        e.buf.extend(hit.rid.marshal12())
        e.write_string(hit.key)
        e.write_i64(hit.score)
        e.write_f64(hit.score_f64)
        e.write_field_map(hit.fields)

    if not resp.groups:
        e.write_u32(0)
    else:
        keys = sorted(resp.groups.keys(), key=lambda s: s.encode("utf-8"))
        e.write_u32(len(keys))
        for k in keys:
            g = resp.groups[k]
            e.write_string(k)
            e.write_string(g.key)
            e.write_u64(g.count)
            e.write_dec128(g.sum_dec128)
            e.write_f64(g.sum_f64)
            e.write_f64(g.min_f64)
            e.write_f64(g.max_f64)
            e.write_f64(g.avg_f64)
            e.write_i64(g.sum_i64)

    e.write_string(resp.backend)
    e.write_bool(resp.parity_verified)
    e.write_string(resp.parity_sha256)
    e.write_u64(resp.latency_ns)
    e.write_u32(resp.pages_scanned)
    return e.finish()


def decode_analyze_response(b: bytes) -> AnalyzeResponse:
    d = _Decoder(b)
    status = d.read_string()
    message = d.read_string()
    count = d.read_u64()
    sum_dec = d.read_dec128()
    sum_f64 = d.read_f64()
    min_f64 = d.read_f64()
    max_f64 = d.read_f64()
    avg_f64 = d.read_f64()
    sum_i64 = d.read_i64()

    n_top = d.read_u32()
    if n_top * (24 + RID_SIZE) > d.rem():
        raise WireError("truncated binary payload")
    top_k = [
        TopKHit(
            rid=d.read_rid(),
            key=d.read_string(),
            score=d.read_i64(),
            score_f64=d.read_f64(),
            fields=d.read_field_map(),
        )
        for _ in range(n_top)
    ]

    n_grp = d.read_u32()
    if n_grp * 72 > d.rem():
        raise WireError("truncated binary payload")
    groups: dict[str, GroupAgg] = {}
    for _ in range(n_grp):
        mk = d.read_string()
        groups[mk] = GroupAgg(
            key=d.read_string(),
            count=d.read_u64(),
            sum_dec128=d.read_dec128(),
            sum_f64=d.read_f64(),
            min_f64=d.read_f64(),
            max_f64=d.read_f64(),
            avg_f64=d.read_f64(),
            sum_i64=d.read_i64(),
        )

    backend = d.read_string()
    parity_verified = d.read_bool()
    parity_sha256 = d.read_string()
    latency_ns = d.read_u64()
    pages_scanned = d.read_u32()
    d.check_done()
    return AnalyzeResponse(
        status=status,
        message=message,
        count=count,
        sum_dec128=sum_dec,
        sum_f64=sum_f64,
        min_f64=min_f64,
        max_f64=max_f64,
        avg_f64=avg_f64,
        sum_i64=sum_i64,
        top_k=top_k,
        groups=groups,
        backend=backend,
        parity_verified=parity_verified,
        parity_sha256=parity_sha256,
        latency_ns=latency_ns,
        pages_scanned=pages_scanned,
    )


def encode_lo_open_request(r: LOOpenRequest) -> bytes:
    e = _Encoder()
    e.write_u64(r.tx_id)
    e.write_string(r.space)
    e.write_u16(r.flags)
    e.write_opt_lo_handle(r.handle)
    e.write_bytes(r.initial_data)
    return e.finish()


def decode_lo_open_request(b: bytes) -> LOOpenRequest:
    d = _Decoder(b)
    r = LOOpenRequest(
        tx_id=d.read_u64(),
        space=d.read_string(),
        flags=d.read_u16(),
        handle=d.read_opt_lo_handle(),
        initial_data=d.read_bytes(),
    )
    d.check_done()
    return r


def encode_lo_read_request(r: LOReadRequest) -> bytes:
    e = _Encoder()
    e.write_u64(r.tx_id)
    e.buf.extend(r.handle.marshal24())
    e.write_i64(r.offset)
    if r.length < 0 or r.length > MAX_FRAME_PAYLOAD:
        raise WireError(f"lo_read length out of range: {r.length}")
    e.write_u32(r.length)
    return e.finish()


def decode_lo_read_request(b: bytes) -> LOReadRequest:
    d = _Decoder(b)
    r = LOReadRequest(
        tx_id=d.read_u64(),
        handle=d.read_lo_handle(),
        offset=d.read_i64(),
        length=d.read_u32(),
    )
    if r.length > MAX_FRAME_PAYLOAD:
        raise WireError("lo_read length exceeds 16 MiB ceiling")
    d.check_done()
    return r


def encode_lo_write_request(r: LOWriteRequest) -> bytes:
    e = _Encoder()
    e.write_u64(r.tx_id)
    e.buf.extend(r.handle.marshal24())
    e.write_i64(r.offset)
    e.write_bytes(r.data)
    return e.finish()


def decode_lo_write_request(b: bytes) -> LOWriteRequest:
    d = _Decoder(b)
    r = LOWriteRequest(
        tx_id=d.read_u64(),
        handle=d.read_lo_handle(),
        offset=d.read_i64(),
        data=d.read_bytes(),
    )
    d.check_done()
    return r


def encode_lo_stat_request(r: LOStatRequest) -> bytes:
    e = _Encoder()
    e.write_u64(r.tx_id)
    e.buf.extend(r.handle.marshal24())
    return e.finish()


def decode_lo_stat_request(b: bytes) -> LOStatRequest:
    d = _Decoder(b)
    r = LOStatRequest(tx_id=d.read_u64(), handle=d.read_lo_handle())
    d.check_done()
    return r


def encode_lo_response(r: LOResponse) -> bytes:
    e = _Encoder()
    e.write_string(r.status)
    e.write_string(r.message)
    e.write_u64(r.tx_id)
    e.buf.extend(r.handle.marshal24())
    e.write_bytes(r.data)
    e.write_u64(r.size)
    e.write_bool(r.eof)
    return e.finish()


def decode_lo_response(b: bytes) -> LOResponse:
    d = _Decoder(b)
    r = LOResponse(
        status=d.read_string(),
        message=d.read_string(),
        tx_id=d.read_u64(),
        handle=d.read_lo_handle(),
        data=d.read_bytes(),
        size=d.read_u64(),
        eof=d.read_bool(),
    )
    d.check_done()
    return r
