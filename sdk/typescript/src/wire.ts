// Copyright 2026 The CladeDB Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

import {
  CompareOp,
  LogicOp,
  andExpr,
  orExpr,
  predExpr,
  type QualExpr,
  type SSAData,
} from "./ssa.ts";

export const ALPN = "cladedb-dli/1";
export const HEADER_SIZE = 20;
export const PROTOCOL_VERSION = 1;
export const MAX_FRAME_PAYLOAD = 16 << 20;
export const MAGIC_0 = 0x43; // 'C'
export const MAGIC_1 = 0x4c; // 'L'
export const MAX_NEST_DEPTH = 64;

export const CANONICAL_QNAN_BITS = 0x7ff8000000000000n;
const F64_EXP_MASK = 0x7ff0000000000000n;
const F64_FRAC_MASK = 0x000fffffffffffffn;

export class WireError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "WireError";
  }
}

export const Op = {
  Hello: 1,
  Auth: 2,
  DDL: 3,
  Stat: 4,
  ExtAdmin: 5,
  OpenPCB: 6,
  DLICall: 7,
  DLISweepChunk: 8,
  LOOpen: 9,
  LORead: 10,
  LOWrite: 11,
  LOStat: 12,
  Analyze: 13,
  ClosePCB: 14,
  HARedirect: 15,
  ReorgAdmin: 0x10,
} as const;

export type Op = (typeof Op)[keyof typeof Op];

export function isValidOp(op: number): op is Op {
  return Number.isInteger(op) && op >= Op.Hello && op <= Op.ReorgAdmin;
}

export function isControlOp(op: Op): boolean {
  return (
    op === Op.Hello ||
    op === Op.Auth ||
    op === Op.DDL ||
    op === Op.Stat ||
    op === Op.ExtAdmin ||
    op === Op.HARedirect ||
    op === Op.ReorgAdmin
  );
}

export const Flag = {
  None: 0,
  Trace: 1 << 0,
  PathCall: 1 << 1,
  StreamSweep: 1 << 2,
  ParityVerify: 1 << 3,
  EndOfStream: 1 << 4,
  Error: 1 << 5,
} as const;

export const Verb = {
  None: "",
  GU: "GU",
  GN: "GN",
  GNP: "GNP",
  GHU: "GHU",
  GHN: "GHN",
  GHNP: "GHNP",
  ISRT: "ISRT",
  REPL: "REPL",
  DLET: "DLET",
  SYNC: "SYNC",
  ROLB: "ROLB",
  LOOpen: "LO_OPEN",
  LORead: "LO_READ",
  LOWrite: "LO_WRITE",
  LOStat: "LO_STAT",
  Analyze: "ANALYZE",
} as const;

export type Verb = (typeof Verb)[keyof typeof Verb];

const VERB_TO_BYTE: Record<Verb, number> = {
  [Verb.None]: 0,
  [Verb.GU]: 1,
  [Verb.GN]: 2,
  [Verb.GNP]: 3,
  [Verb.GHU]: 4,
  [Verb.GHN]: 5,
  [Verb.GHNP]: 6,
  [Verb.ISRT]: 7,
  [Verb.REPL]: 8,
  [Verb.DLET]: 9,
  [Verb.SYNC]: 10,
  [Verb.ROLB]: 11,
  [Verb.LOOpen]: 12,
  [Verb.LORead]: 13,
  [Verb.LOWrite]: 14,
  [Verb.LOStat]: 15,
  [Verb.Analyze]: 16,
};

const BYTE_TO_VERB: readonly Verb[] = [
  Verb.None,
  Verb.GU,
  Verb.GN,
  Verb.GNP,
  Verb.GHU,
  Verb.GHN,
  Verb.GHNP,
  Verb.ISRT,
  Verb.REPL,
  Verb.DLET,
  Verb.SYNC,
  Verb.ROLB,
  Verb.LOOpen,
  Verb.LORead,
  Verb.LOWrite,
  Verb.LOStat,
  Verb.Analyze,
];

export const AnalyzeOp = {
  Sum: "SUM",
  Dot: "DOT",
  Min: "MIN",
  Max: "MAX",
  Avg: "AVG",
  Count: "COUNT",
  FilterCount: "FILTER_COUNT",
  TopKDotI8: "TOPK_DOT_I8",
} as const;

export type AnalyzeOp = (typeof AnalyzeOp)[keyof typeof AnalyzeOp];

const ANALYZE_OP_TO_BYTE: Record<AnalyzeOp, number> = {
  [AnalyzeOp.Sum]: 1,
  [AnalyzeOp.Dot]: 2,
  [AnalyzeOp.Min]: 3,
  [AnalyzeOp.Max]: 4,
  [AnalyzeOp.Avg]: 5,
  [AnalyzeOp.Count]: 6,
  [AnalyzeOp.FilterCount]: 7,
  [AnalyzeOp.TopKDotI8]: 8,
};

const BYTE_TO_ANALYZE_OP: Record<number, AnalyzeOp> = {
  1: AnalyzeOp.Sum,
  2: AnalyzeOp.Dot,
  3: AnalyzeOp.Min,
  4: AnalyzeOp.Max,
  5: AnalyzeOp.Avg,
  6: AnalyzeOp.Count,
  7: AnalyzeOp.FilterCount,
  8: AnalyzeOp.TopKDotI8,
};

const COMPARE_OP_TO_BYTE: Record<CompareOp, number> = {
  [CompareOp.Eq]: 1,
  [CompareOp.Ne]: 2,
  [CompareOp.Lt]: 3,
  [CompareOp.Le]: 4,
  [CompareOp.Gt]: 5,
  [CompareOp.Ge]: 6,
  [CompareOp.In]: 7,
  [CompareOp.Match]: 8,
};

const BYTE_TO_COMPARE_OP: Record<number, CompareOp> = {
  1: CompareOp.Eq,
  2: CompareOp.Ne,
  3: CompareOp.Lt,
  4: CompareOp.Le,
  5: CompareOp.Gt,
  6: CompareOp.Ge,
  7: CompareOp.In,
  8: CompareOp.Match,
};

export const StatusCode = {
  OK: "",
  GE: "GE",
  GB: "GB",
  GA: "GA",
  GK: "GK",
  II: "II",
  DJ: "DJ",
  DA: "DA",
  AC: "AC",
  AM: "AM",
  FD: "FD",
  LB: "LB",
  LC: "LC",
  AB: "AB",
  AD: "AD",
} as const;

// --- Fixed-size binary data types ---

export const RID_SIZE = 12;
export const LO_HANDLE_SIZE = 24;
export const LINK_PTR_SIZE = 20;

export class RID {
  readonly areaId: number;
  readonly pageId: bigint;
  readonly slotIdx: number;

  constructor(areaId = 0, pageId: bigint | number = 0n, slotIdx = 0) {
    this.areaId = areaId & 0xffff;
    this.pageId = BigInt.asUintN(64, BigInt(pageId));
    this.slotIdx = slotIdx & 0xffff;
  }

  isZero(): boolean {
    return this.areaId === 0 && this.pageId === 0n && this.slotIdx === 0;
  }

  marshal12(): Uint8Array {
    const out = new Uint8Array(RID_SIZE);
    const dv = new DataView(out.buffer);
    dv.setUint16(0, this.areaId, true);
    dv.setBigUint64(2, this.pageId, true);
    dv.setUint16(10, this.slotIdx, true);
    return out;
  }

  static unmarshal12(data: Uint8Array, offset = 0): RID {
    if (data.byteLength - offset < RID_SIZE) {
      throw new WireError("RID buffer too short");
    }
    const dv = new DataView(data.buffer, data.byteOffset + offset, RID_SIZE);
    return new RID(dv.getUint16(0, true), dv.getBigUint64(2, true), dv.getUint16(10, true));
  }
}

export class LOHandle {
  readonly spaceId: number;
  readonly flags: number;
  readonly gen: number;
  readonly oid: bigint;
  readonly size: bigint;

  constructor(spaceId = 0, flags = 0, gen = 0, oid = 0n, size = 0n) {
    this.spaceId = spaceId & 0xffff;
    this.flags = flags & 0xffff;
    this.gen = gen >>> 0;
    this.oid = BigInt(oid);
    this.size = BigInt(size);
  }

  marshal24(): Uint8Array {
    const out = new Uint8Array(LO_HANDLE_SIZE);
    const dv = new DataView(out.buffer);
    dv.setUint16(0, this.spaceId, true);
    dv.setUint16(2, this.flags, true);
    dv.setUint32(4, this.gen, true);
    dv.setBigUint64(8, this.oid, true);
    dv.setBigUint64(16, this.size, true);
    return out;
  }

  static unmarshal24(data: Uint8Array, offset = 0): LOHandle {
    if (data.byteLength - offset < LO_HANDLE_SIZE) {
      throw new WireError("LOHandle buffer too short");
    }
    const dv = new DataView(data.buffer, data.byteOffset + offset, LO_HANDLE_SIZE);
    return new LOHandle(
      dv.getUint16(0, true),
      dv.getUint16(2, true),
      dv.getUint32(4, true),
      dv.getBigUint64(8, true),
      dv.getBigUint64(16, true),
    );
  }
}

export class LinkPtr {
  readonly treeId: number;
  readonly segId: number;
  readonly flags: number;
  readonly targetRid: RID;

  constructor(treeId = 0, segId = 0, flags = 0, targetRid: RID = new RID()) {
    this.treeId = treeId & 0xffff;
    this.segId = segId & 0xffff;
    this.flags = flags >>> 0;
    this.targetRid = targetRid;
  }

  marshal20(): Uint8Array {
    const out = new Uint8Array(LINK_PTR_SIZE);
    const dv = new DataView(out.buffer);
    dv.setUint16(0, this.treeId, true);
    dv.setUint16(2, this.segId, true);
    dv.setUint32(4, this.flags, true);
    out.set(this.targetRid.marshal12(), 8);
    return out;
  }

  static unmarshal20(data: Uint8Array, offset = 0): LinkPtr {
    if (data.byteLength - offset < LINK_PTR_SIZE) {
      throw new WireError("LinkPtr buffer too short");
    }
    const dv = new DataView(data.buffer, data.byteOffset + offset, LINK_PTR_SIZE);
    return new LinkPtr(
      dv.getUint16(0, true),
      dv.getUint16(2, true),
      dv.getUint32(4, true),
      RID.unmarshal12(data, offset + 8),
    );
  }
}

export class BitString {
  readonly bits: Uint8Array;
  readonly nbits: number;

  constructor(bits: Uint8Array, nbits: number) {
    if (nbits <= 0) {
      this.bits = new Uint8Array(0);
      this.nbits = 0;
      return;
    }
    const need = (nbits + 7) >> 3;
    const buf = new Uint8Array(need);
    buf.set(bits.subarray(0, Math.min(bits.length, need)), 0);
    const rem = nbits & 7;
    if (rem !== 0) {
      buf[need - 1] &= (0xff << (8 - rem)) & 0xff;
    }
    this.bits = buf;
    this.nbits = nbits;
  }

  static parse(input: string): BitString {
    let s = input.trim();
    if (s.length >= 3 && s.startsWith("'") && (s.endsWith("'B") || s.endsWith("'b"))) {
      s = s.slice(1, -2);
    }
    const cleaned: number[] = [];
    for (let i = 0; i < s.length; i++) {
      const ch = s[i];
      if (ch === "0") cleaned.push(0);
      else if (ch === "1") cleaned.push(1);
      else if (ch === "_" || ch === " ") continue;
      else throw new Error(`invalid bit string literal: ${input}`);
    }
    const nbits = cleaned.length;
    const buf = new Uint8Array((nbits + 7) >> 3);
    for (let i = 0; i < nbits; i++) {
      if (cleaned[i] === 1) {
        buf[i >> 3] |= 0x80 >> (i & 7);
      }
    }
    return new BitString(buf, nbits);
  }

  get(i: number): boolean {
    if (i < 0 || i >= this.nbits) throw new RangeError(`bit index ${i} out of bounds`);
    return (this.bits[i >> 3] & (0x80 >> (i & 7))) !== 0;
  }

  toString(): string {
    let out = "";
    for (let i = 0; i < this.nbits; i++) {
      out += this.get(i) ? "1" : "0";
    }
    return out;
  }
}

export class Int64Value {
  readonly value: bigint;
  constructor(value: bigint | number) {
    const v = BigInt(value);
    if (v < -(1n << 63n) || v > (1n << 63n) - 1n) {
      throw new RangeError(`Int64 out of range: ${v}`);
    }
    this.value = v;
  }
}

export class Uint64Value {
  readonly value: bigint;
  constructor(value: bigint | number) {
    const v = BigInt(value);
    if (v < 0n || v > 0xffffffffffffffffn) {
      throw new RangeError(`Uint64 out of range: ${v}`);
    }
    this.value = v;
  }
}

export class TimestampNS {
  readonly unixNS: bigint;
  constructor(unixNS: bigint | number) {
    this.unixNS = BigInt(unixNS);
  }
  static fromDate(d: Date): TimestampNS {
    return new TimestampNS(BigInt(d.getTime()) * 1_000_000n);
  }
  toDate(): Date {
    return new Date(Number(this.unixNS / 1_000_000n));
  }
}

export class UUIDBytes {
  readonly raw: Uint8Array;
  constructor(raw: Uint8Array) {
    if (raw.byteLength !== 16) {
      throw new RangeError(`UUIDBytes requires 16 bytes, got ${raw.byteLength}`);
    }
    this.raw = new Uint8Array(raw);
  }
}

export function int64(v: bigint | number): Int64Value {
  return new Int64Value(v);
}

export function uint64(v: bigint | number): Uint64Value {
  return new Uint64Value(v);
}

// --- Exact IEEE 754-2008 16-byte BID128 Dec128 ---

const DEC128_PRECISION = 34;
const DEC128_EMAX = 6144;
const DEC128_ETINY = -6176;
const DEC128_EMAX_Q = 6111;
const DEC128_BIAS = 6176;
const DEC128_MAX_SIG = 10n ** 34n - 1n;

const BID_SIGN_BIT = 1n << 63n;
const BID_INF_MASK = 0x7c00000000000000n;
const BID_INF_BITS = 0x7800000000000000n;
const BID_QNAN_BITS = 0x7c00000000000000n;
const BID_LARGE_SIG_TAG = 0x6000000000000000n;
const BID_SIG_HI_MASK = 0x0001ffffffffffffn;
const MASK_U64 = 0xffffffffffffffffn;

export type Dec128Special = "finite" | "inf" | "nan";

export class Dec128 {
  readonly neg: boolean;
  readonly sig: bigint;
  readonly exp: number;
  readonly special: Dec128Special;

  constructor(neg = false, sig = 0n, exp = 0, special: Dec128Special = "finite") {
    this.neg = neg;
    this.sig = sig;
    this.exp = exp;
    this.special = special;
  }

  static zero(neg = false, exp = 0): Dec128 {
    return new Dec128(neg, 0n, Math.max(DEC128_ETINY, Math.min(DEC128_EMAX_Q, exp)), "finite");
  }

  static nan(): Dec128 {
    return new Dec128(false, 0n, 0, "nan");
  }

  static inf(sign = 1): Dec128 {
    return new Dec128(sign < 0, 0n, 0, "inf");
  }

  static fromInt(v: bigint | number): Dec128 {
    const b = BigInt(v);
    const neg = b < 0n;
    const mag = neg ? -b : b;
    if (mag <= DEC128_MAX_SIG) {
      return new Dec128(neg, mag, 0, "finite");
    }
    return Dec128.fromString(b.toString());
  }

  static fromString(input: string): Dec128 {
    let s = input.trim();
    if (!s) throw new Error("invalid Dec128 syntax: empty string");
    let neg = false;
    if (s[0] === "-") {
      neg = true;
      s = s.slice(1);
    } else if (s[0] === "+") {
      s = s.slice(1);
    }
    if (!s) throw new Error("invalid Dec128 syntax");
    const low = s.toLowerCase();
    if (low === "nan" || low === "snan" || low === "qnan") return Dec128.nan();
    if (low === "inf" || low === "infinity") return Dec128.inf(neg ? -1 : 1);

    const digits: number[] = [];
    let seenDigit = false;
    let seenDot = false;
    let sticky = false;
    let exp = 0;
    let i = 0;

    while (i < s.length) {
      const code = s.charCodeAt(i);
      if (code >= 48 && code <= 57) {
        seenDigit = true;
        const d = code - 48;
        if (digits.length === 0 && d === 0) {
          if (seenDot) exp--;
        } else if (digits.length < 72) {
          digits.push(d);
          if (seenDot) exp--;
        } else {
          if (d !== 0) sticky = true;
          if (!seenDot) exp++;
        }
        i++;
      } else if (code === 46 && !seenDot) {
        seenDot = true;
        i++;
      } else if (code === 95) {
        i++;
      } else {
        break;
      }
    }
    if (!seenDigit) throw new Error(`invalid Dec128 syntax: ${input}`);

    if (i < s.length && (s[i] === "e" || s[i] === "E")) {
      i++;
      let eneg = false;
      if (i < s.length && (s[i] === "+" || s[i] === "-")) {
        eneg = s[i] === "-";
        i++;
      }
      if (i >= s.length || s.charCodeAt(i) < 48 || s.charCodeAt(i) > 57) {
        throw new Error(`invalid Dec128 exponent: ${input}`);
      }
      let e = 0;
      while (i < s.length && s.charCodeAt(i) >= 48 && s.charCodeAt(i) <= 57) {
        if (e < 1_000_000_000) e = e * 10 + (s.charCodeAt(i) - 48);
        i++;
      }
      exp = eneg ? exp - e : exp + e;
    }

    if (i !== s.length) throw new Error(`invalid Dec128 trailing characters: ${input}`);
    if (digits.length === 0) return Dec128.zero(neg, exp);
    return finalizeDec128(neg, digits, exp, sticky);
  }

  toBID128Bytes(): Uint8Array {
    const out = new Uint8Array(16);
    const dv = new DataView(out.buffer);
    if (this.special === "nan") {
      dv.setBigUint64(0, 0n, true);
      dv.setBigUint64(8, BID_QNAN_BITS, true);
      return out;
    }
    if (this.special === "inf") {
      const rawHi = BID_INF_BITS | (this.neg ? BID_SIGN_BIT : 0n);
      dv.setBigUint64(0, 0n, true);
      dv.setBigUint64(8, rawHi, true);
      return out;
    }
    const clampedExp = Math.max(DEC128_ETINY, Math.min(DEC128_EMAX_Q, this.exp));
    const biased = BigInt((clampedExp + DEC128_BIAS) & 0x3fff);
    const sigLo = this.sig & MASK_U64;
    const sigHi = (this.sig >> 64n) & BID_SIG_HI_MASK;
    let rawHi = (biased << 49n) | sigHi;
    if (this.neg) rawHi |= BID_SIGN_BIT;
    dv.setBigUint64(0, sigLo, true);
    dv.setBigUint64(8, rawHi, true);
    return out;
  }

  static fromBID128Bytes(data: Uint8Array, offset = 0): Dec128 {
    if (data.byteLength - offset < 16) {
      throw new WireError("BID128 requires 16 bytes");
    }
    const dv = new DataView(data.buffer, data.byteOffset + offset, 16);
    const rawLo = dv.getBigUint64(0, true);
    const rawHi = dv.getBigUint64(8, true);
    const neg = (rawHi & BID_SIGN_BIT) !== 0n;
    if ((rawHi & BID_INF_MASK) === BID_QNAN_BITS) return Dec128.nan();
    if ((rawHi & BID_INF_MASK) === BID_INF_BITS) return Dec128.inf(neg ? -1 : 1);
    if ((rawHi & BID_LARGE_SIG_TAG) === BID_LARGE_SIG_TAG) {
      const biased = Number((rawHi >> 47n) & 0x3fffn);
      return new Dec128(neg, 0n, biased - DEC128_BIAS, "finite");
    }
    const biased = Number((rawHi >> 49n) & 0x3fffn);
    let sig = ((rawHi & BID_SIG_HI_MASK) << 64n) | rawLo;
    if (sig > DEC128_MAX_SIG) sig = 0n;
    return new Dec128(neg, sig, biased - DEC128_BIAS, "finite");
  }

  toString(): string {
    if (this.special === "nan") return "NaN";
    if (this.special === "inf") return this.neg ? "-Infinity" : "Infinity";
    const digs = this.sig === 0n ? "0" : this.sig.toString();
    const nd = digs.length;
    const prefix = this.neg ? "-" : "";
    const adjExp = this.exp + nd - 1;
    if (this.exp <= 0 && adjExp >= -6) {
      if (this.exp === 0) return prefix + digs;
      if (adjExp >= 0) {
        const ip = adjExp + 1;
        return `${prefix}${digs.slice(0, ip)}.${digs.slice(ip)}`;
      }
      return `${prefix}0.${"0".repeat(-adjExp - 1)}${digs}`;
    }
    const body = nd === 1 ? digs[0] : `${digs[0]}.${digs.slice(1)}`;
    const signE = adjExp < 0 ? "-" : "+";
    return `${prefix}${body}E${signE}${Math.abs(adjExp)}`;
  }

  isZero(): boolean {
    return this.special === "finite" && this.sig === 0n;
  }
}

function shouldRoundUpHalfEven(lastKept: number, firstDropped: number, sticky: boolean): boolean {
  if (firstDropped === 0 && !sticky) return false;
  if (firstDropped > 5) return true;
  if (firstDropped < 5) return false;
  if (sticky) return true;
  return (lastKept & 1) !== 0;
}

function roundIncrement(kept: number[], exp: number): [number[], number] {
  if (kept.length === 0) return [[1], exp];
  let carry = 1;
  for (let i = kept.length - 1; i >= 0 && carry !== 0; i--) {
    const s = kept[i] + carry;
    if (s === 10) {
      kept[i] = 0;
      carry = 1;
    } else {
      kept[i] = s;
      carry = 0;
    }
  }
  if (carry !== 0) {
    if (kept.length < DEC128_PRECISION) {
      kept.unshift(1);
    } else {
      const next = new Array<number>(DEC128_PRECISION).fill(0);
      next[0] = 1;
      return [next, exp + 1];
    }
  }
  return [kept, exp];
}

function finalizeDec128(neg: boolean, digitsIn: number[], exp: number, extraSticky: boolean): Dec128 {
  let start = 0;
  while (start < digitsIn.length && digitsIn[start] === 0) start++;
  if (start === digitsIn.length) {
    return Dec128.zero(neg, extraSticky ? DEC128_ETINY : exp);
  }
  let d = digitsIn.slice(start);
  let n = d.length;
  if (extraSticky && n < DEC128_PRECISION && exp > DEC128_ETINY) {
    const add = Math.min(DEC128_PRECISION - n, exp - DEC128_ETINY);
    for (let k = 0; k < add; k++) d.push(0);
    n += add;
    exp -= add;
  }

  let drop = Math.max(0, n - DEC128_PRECISION);
  if (exp + drop < DEC128_ETINY) drop = DEC128_ETINY - exp;

  let kept: number[];
  let sticky = extraSticky;
  if (drop > 0) {
    let firstDropped = 0;
    if (drop > n) {
      if (drop === n + 1) {
        firstDropped = d[0];
        for (let i = 1; i < n; i++) if (d[i] !== 0) sticky = true;
      } else {
        sticky = true;
      }
      kept = [];
      exp += drop;
    } else {
      const klen = n - drop;
      kept = d.slice(0, klen);
      firstDropped = d[klen];
      for (let i = klen + 1; i < n; i++) if (d[i] !== 0) sticky = true;
      exp += drop;
    }
    const lastKept = kept.length > 0 ? kept[kept.length - 1] : 0;
    if (shouldRoundUpHalfEven(lastKept, firstDropped, sticky)) {
      [kept, exp] = roundIncrement(kept, exp);
    }
  } else {
    kept = d.slice();
    if (sticky) {
      const lastKept = kept.length > 0 ? kept[kept.length - 1] : 0;
      if (shouldRoundUpHalfEven(lastKept, 0, true)) {
        [kept, exp] = roundIncrement(kept, exp);
      }
    }
  }

  if (kept.length > 0 && exp + kept.length - 1 > DEC128_EMAX) {
    return Dec128.inf(neg ? -1 : 1);
  }
  if (kept.length > 0 && exp > DEC128_EMAX_Q) {
    const shift = exp - DEC128_EMAX_Q;
    if (kept.length + shift <= DEC128_PRECISION) {
      for (let k = 0; k < shift; k++) kept.push(0);
      exp = DEC128_EMAX_Q;
    }
  }

  let sig = 0n;
  for (const dig of kept) sig = sig * 10n + BigInt(dig);
  if (sig === 0n) return Dec128.zero(neg, exp);
  return new Dec128(neg, sig, Math.max(DEC128_ETINY, Math.min(DEC128_EMAX_Q, exp)), "finite");
}

// --- Wire frame header ---

export interface Header {
  readonly op: Op;
  readonly flags: number;
  readonly headerPad: number;
  readonly reqId: bigint;
  readonly payloadLen: number;
  readonly version: number;
}

export function newHeader(op: Op, flags = 0, reqId = 0n, payloadLen = 0, headerPad = 0): Header {
  return {
    op,
    flags: flags & 0xff,
    headerPad: headerPad & 0xffff,
    reqId: BigInt(reqId),
    payloadLen: payloadLen >>> 0,
    version: PROTOCOL_VERSION,
  };
}

export function encodeHeader(h: Header): Uint8Array {
  if (!isValidOp(h.op)) throw new WireError(`unrecognized op code: ${h.op}`);
  const ver = h.version === 0 ? PROTOCOL_VERSION : h.version;
  if (ver !== PROTOCOL_VERSION) throw new WireError(`unsupported protocol version: ${ver}`);
  if (h.payloadLen < 0 || h.payloadLen > MAX_FRAME_PAYLOAD) {
    throw new WireError(`frame payload exceeds 16 MiB ceiling: ${h.payloadLen}`);
  }
  const out = new Uint8Array(HEADER_SIZE);
  const dv = new DataView(out.buffer);
  out[0] = MAGIC_0;
  out[1] = MAGIC_1;
  dv.setUint16(2, ver, true);
  out[4] = h.op;
  out[5] = h.flags & 0xff;
  dv.setUint16(6, h.headerPad & 0xffff, true);
  dv.setBigUint64(8, BigInt(h.reqId), true);
  dv.setUint32(16, h.payloadLen >>> 0, true);
  return out;
}

export function decodeHeader(src: Uint8Array, offset = 0): Header {
  if (src.byteLength - offset < HEADER_SIZE) {
    throw new WireError(`frame header shorter than ${HEADER_SIZE} bytes`);
  }
  const dv = new DataView(src.buffer, src.byteOffset + offset, HEADER_SIZE);
  if (src[offset] !== MAGIC_0 || src[offset + 1] !== MAGIC_1) {
    throw new WireError("invalid frame magic");
  }
  const ver = dv.getUint16(2, true);
  if (ver !== PROTOCOL_VERSION) throw new WireError(`unsupported protocol version: ${ver}`);
  const opRaw = src[offset + 4];
  if (!isValidOp(opRaw)) throw new WireError(`unrecognized op code: ${opRaw}`);
  const flags = src[offset + 5];
  const headerPad = dv.getUint16(6, true);
  const reqId = dv.getBigUint64(8, true);
  const payloadLen = dv.getUint32(16, true);
  if (payloadLen > MAX_FRAME_PAYLOAD) {
    throw new WireError(`frame payload exceeds 16 MiB ceiling: ${payloadLen}`);
  }
  return { op: opRaw, flags, headerPad, reqId, payloadLen, version: ver };
}

export function encodeFrame(op: Op, payload: Uint8Array, flags = 0, reqId = 0n, headerPad = 0): Uint8Array {
  if (payload.byteLength > MAX_FRAME_PAYLOAD) {
    throw new WireError(`frame payload exceeds 16 MiB ceiling: ${payload.byteLength}`);
  }
  const hdr = encodeHeader(newHeader(op, flags, reqId, payload.byteLength, headerPad));
  const out = new Uint8Array(HEADER_SIZE + payload.byteLength);
  out.set(hdr, 0);
  out.set(payload, HEADER_SIZE);
  return out;
}

export function decodeFrame(data: Uint8Array): { header: Header; payload: Uint8Array } {
  const header = decodeHeader(data);
  const end = HEADER_SIZE + header.payloadLen;
  if (data.byteLength < end) throw new WireError("truncated frame payload");
  if (data.byteLength > end) throw new WireError("unexpected trailing bytes in frame");
  return { header, payload: data.slice(HEADER_SIZE, end) };
}

// --- Payload interfaces ---

export interface HelloRequest {
  clientName: string;
  clientVersion: string;
  features: bigint;
}

export interface HelloResponse {
  serverName: string;
  serverVersion: string;
  sessionId: bigint;
  features: bigint;
  maxFrameBytes: number;
}

export interface AuthRequest {
  mechanism: string;
  principal: string;
  token: Uint8Array;
}

export interface AuthResponse {
  authenticated: boolean;
  sessionId: bigint;
  principal: string;
  message: string;
}

export interface DDLRequest {
  ddl: string;
}

export interface DDLResponse {
  status: string;
  summary: string;
  error: string;
}

export interface StatRequest {
  flags: string;
}

export interface StatResponse {
  status: string;
  payload: Uint8Array;
  error: string;
}

export interface ExtAdminRequest {
  action: string;
  args: Record<string, string>;
}

export interface ExtAdminResponse {
  status: string;
  payload: Uint8Array;
  error: string;
}

export interface ReorgAdminRequest {
  action: string;
  treeName: string;
  newAnchors: number;
  newRandomizer: string;
  uorSize: number;
  paceMs: number;
}

export interface ReorgAdminResponse {
  ok: boolean;
  message: string;
  data: Uint8Array;
}

export interface OpenPCBRequest {
  viewName: string;
  flags: number;
}

export interface OpenPCBResponse {
  status: string;
  pcbId: bigint;
  viewName: string;
  message: string;
}

export interface ClosePCBRequest {
  pcbId: bigint;
  commit: boolean;
}

export interface ClosePCBResponse {
  status: string;
  message: string;
}

export interface HARedirect {
  leaderAddr: string;
  epoch: bigint;
  reason: string;
}

export interface ErrorPayload {
  status: string;
  code: number;
  message: string;
}

export interface SegmentData {
  segment: string;
  rid: RID;
  schemaGen: number;
  raw: Uint8Array;
  fields: Record<string, unknown>;
}

export interface ExecTrace {
  pagesRead: number;
  raaHits: number;
  overflowHops: number;
  indexUsed: string;
  bladeUsed: string;
  latencyNs: bigint;
  isolation: string;
}

export interface CallRequest {
  verb: Verb;
  viewName?: string;
  txId?: bigint;
  ssas?: SSAData[];
  segment?: string;
  fields?: Record<string, unknown>;
  raw?: Uint8Array;
  pathData?: SegmentData[];
  loHandle?: LOHandle | null;
  loOffset?: bigint;
  loLength?: number;
  loData?: Uint8Array;
  loSpace?: string;
  loFlags?: number;
  followLink?: string;
}

export interface CallResponse {
  status: string;
  message: string;
  txId: bigint;
  segment: SegmentData | null;
  path: SegmentData[];
  loHandle: LOHandle | null;
  loData: Uint8Array;
  trace: ExecTrace;
}

export interface TopKHit {
  rid: RID;
  key: string;
  score: bigint;
  scoreF64: number;
  fields: Record<string, unknown>;
}

export interface GroupAgg {
  key: string;
  count: bigint;
  sumDec128: Dec128;
  sumF64: number;
  minF64: number;
  maxF64: number;
  avgF64: number;
  sumI64: bigint;
}

export interface AnalyzeRequest {
  op: AnalyzeOp;
  viewName?: string;
  segment: string;
  field?: string;
  fieldB?: string;
  groupByField?: string;
  queryVecI8?: number[];
  topK?: number;
  filter?: QualExpr | null;
  verifyParity?: boolean;
  txId?: bigint;
}

export interface AnalyzeResponse {
  status: string;
  message: string;
  count: bigint;
  sumDec128: Dec128;
  sumF64: number;
  minF64: number;
  maxF64: number;
  avgF64: number;
  sumI64: bigint;
  topK: TopKHit[];
  groups: Record<string, GroupAgg>;
  backend: string;
  parityVerified: boolean;
  paritySha256: string;
  latencyNs: bigint;
  pagesScanned: number;
}

export interface LOOpenRequest {
  txId: bigint;
  space: string;
  flags: number;
  handle: LOHandle | null;
  initialData: Uint8Array;
}

export interface LOReadRequest {
  txId: bigint;
  handle: LOHandle;
  offset: bigint;
  length: number;
}

export interface LOWriteRequest {
  txId: bigint;
  handle: LOHandle;
  offset: bigint;
  data: Uint8Array;
}

export interface LOStatRequest {
  txId: bigint;
  handle: LOHandle;
}

export interface LOResponse {
  status: string;
  message: string;
  txId: bigint;
  handle: LOHandle;
  data: Uint8Array;
  size: bigint;
  eof: boolean;
}

// --- Low-level canonical LE binary writer / reader ---

const VAL_TAG_NULL = 0;
const VAL_TAG_BOOL = 1;
const VAL_TAG_INT64 = 2;
const VAL_TAG_UINT64 = 3;
const VAL_TAG_FLOAT64 = 4;
const VAL_TAG_STRING = 5;
const VAL_TAG_BYTES = 6;
const VAL_TAG_DEC128 = 7;
const VAL_TAG_LO_HANDLE = 8;
const VAL_TAG_LINK_PTR = 9;
const VAL_TAG_RID = 10;
const VAL_TAG_BITSTRING = 11;
const VAL_TAG_TIME = 12;
const VAL_TAG_UUID = 13;
const VAL_TAG_LIST = 14;

const QUAL_TAG_NIL = 0;
const QUAL_TAG_LEAF = 1;
const QUAL_TAG_AND = 2;
const QUAL_TAG_OR = 3;

const UTF8_ENC = new TextEncoder();
const UTF8_DEC = new TextDecoder("utf-8", { fatal: true });

const _f64Tmp = new ArrayBuffer(8);
const _f64View = new DataView(_f64Tmp);

function canonNaNBits(bits: bigint): bigint {
  if ((bits & F64_EXP_MASK) === F64_EXP_MASK && (bits & F64_FRAC_MASK) !== 0n) {
    return CANONICAL_QNAN_BITS;
  }
  return bits;
}

function float64ToCanonBits(v: number): bigint {
  _f64View.setFloat64(0, v, true);
  return canonNaNBits(_f64View.getBigUint64(0, true));
}

function canonBitsToFloat64(bits: bigint): number {
  _f64View.setBigUint64(0, canonNaNBits(bits), true);
  return _f64View.getFloat64(0, true);
}

function compareUTF8Keys(a: string, b: string): number {
  const ab = UTF8_ENC.encode(a);
  const bb = UTF8_ENC.encode(b);
  const n = Math.min(ab.length, bb.length);
  for (let i = 0; i < n; i++) {
    if (ab[i] !== bb[i]) return ab[i] - bb[i];
  }
  return ab.length - bb.length;
}

class Encoder {
  private buf: Uint8Array;
  private dv: DataView;
  private pos = 0;

  constructor(cap = 128) {
    this.buf = new Uint8Array(Math.max(64, cap));
    this.dv = new DataView(this.buf.buffer);
  }

  private ensure(extra: number): void {
    const need = this.pos + extra;
    if (need <= this.buf.byteLength) return;
    let nextCap = this.buf.byteLength * 2;
    while (nextCap < need) nextCap *= 2;
    const grown = new Uint8Array(nextCap);
    grown.set(this.buf.subarray(0, this.pos), 0);
    this.buf = grown;
    this.dv = new DataView(this.buf.buffer);
  }

  writeU8(v: number): void {
    this.ensure(1);
    this.buf[this.pos++] = v & 0xff;
  }

  writeBool(v: boolean): void {
    this.writeU8(v ? 1 : 0);
  }

  writeU16(v: number): void {
    this.ensure(2);
    this.dv.setUint16(this.pos, v & 0xffff, true);
    this.pos += 2;
  }

  writeU32(v: number): void {
    this.ensure(4);
    this.dv.setUint32(this.pos, v >>> 0, true);
    this.pos += 4;
  }

  writeU64(v: bigint): void {
    this.ensure(8);
    this.dv.setBigUint64(this.pos, BigInt(v), true);
    this.pos += 8;
  }

  writeI64(v: bigint): void {
    this.ensure(8);
    this.dv.setBigInt64(this.pos, BigInt(v), true);
    this.pos += 8;
  }

  writeF64(v: number): void {
    this.writeU64(float64ToCanonBits(v));
  }

  writeRaw(b: Uint8Array): void {
    this.ensure(b.byteLength);
    this.buf.set(b, this.pos);
    this.pos += b.byteLength;
  }

  writeDec128(v: Dec128): void {
    this.writeRaw(v.toBID128Bytes());
  }

  writeString(s: string): void {
    // Reject lone UTF-16 surrogates to match Go utf8.ValidString strictness.
    for (let i = 0; i < s.length; i++) {
      const c = s.charCodeAt(i);
      if (c >= 0xd800 && c <= 0xdbff) {
        if (i + 1 >= s.length) throw new WireError("invalid UTF-8 string");
        const next = s.charCodeAt(i + 1);
        if (next < 0xdc00 || next > 0xdfff) throw new WireError("invalid UTF-8 string");
        i++;
      } else if (c >= 0xdc00 && c <= 0xdfff) {
        throw new WireError("invalid UTF-8 string");
      }
    }
    const raw = UTF8_ENC.encode(s);
    if (raw.byteLength > MAX_FRAME_PAYLOAD) throw new WireError("string exceeds 16 MiB ceiling");
    this.writeU32(raw.byteLength);
    this.writeRaw(raw);
  }

  writeBytes(p?: Uint8Array | null): void {
    if (!p || p.byteLength === 0) {
      this.writeU32(0);
      return;
    }
    if (p.byteLength > MAX_FRAME_PAYLOAD) throw new WireError("bytes exceed 16 MiB ceiling");
    this.writeU32(p.byteLength);
    this.writeRaw(p);
  }

  writeAny(v: unknown, depth = 0): void {
    if (depth > MAX_NEST_DEPTH) throw new WireError("expression nesting depth exceeded");
    if (v === null || v === undefined) {
      this.writeU8(VAL_TAG_NULL);
    } else if (typeof v === "boolean") {
      this.writeU8(VAL_TAG_BOOL);
      this.writeBool(v);
    } else if (v instanceof Int64Value) {
      this.writeU8(VAL_TAG_INT64);
      this.writeI64(v.value);
    } else if (v instanceof Uint64Value) {
      this.writeU8(VAL_TAG_UINT64);
      this.writeU64(v.value);
    } else if (typeof v === "bigint") {
      if (v >= -(1n << 63n) && v <= (1n << 63n) - 1n) {
        this.writeU8(VAL_TAG_INT64);
        this.writeI64(v);
      } else if (v >= 0n && v <= MASK_U64) {
        this.writeU8(VAL_TAG_UINT64);
        this.writeU64(v);
      } else {
        throw new WireError(`bigint out of 64-bit wire range: ${v}`);
      }
    } else if (typeof v === "number") {
      this.writeU8(VAL_TAG_FLOAT64);
      this.writeF64(v);
    } else if (typeof v === "string") {
      this.writeU8(VAL_TAG_STRING);
      this.writeString(v);
    } else if (v instanceof Uint8Array) {
      this.writeU8(VAL_TAG_BYTES);
      this.writeBytes(v);
    } else if (v instanceof Dec128) {
      this.writeU8(VAL_TAG_DEC128);
      this.writeDec128(v);
    } else if (v instanceof LOHandle) {
      this.writeU8(VAL_TAG_LO_HANDLE);
      this.writeRaw(v.marshal24());
    } else if (v instanceof LinkPtr) {
      this.writeU8(VAL_TAG_LINK_PTR);
      this.writeRaw(v.marshal20());
    } else if (v instanceof RID) {
      this.writeU8(VAL_TAG_RID);
      this.writeRaw(v.marshal12());
    } else if (v instanceof BitString) {
      this.writeU8(VAL_TAG_BITSTRING);
      this.writeU32(v.nbits);
      this.writeBytes(v.bits);
    } else if (v instanceof TimestampNS) {
      this.writeU8(VAL_TAG_TIME);
      this.writeI64(v.unixNS);
    } else if (v instanceof Date) {
      this.writeU8(VAL_TAG_TIME);
      this.writeI64(TimestampNS.fromDate(v).unixNS);
    } else if (v instanceof UUIDBytes) {
      this.writeU8(VAL_TAG_UUID);
      this.writeRaw(v.raw);
    } else if (Array.isArray(v)) {
      this.writeU8(VAL_TAG_LIST);
      this.writeU32(v.length);
      for (const item of v) {
        this.writeAny(item, depth + 1);
      }
    } else {
      throw new WireError(`unsupported wire value type: ${typeof v}`);
    }
  }

  writeFieldMap(m?: Record<string, unknown> | null): void {
    if (!m) {
      this.writeU32(0);
      return;
    }
    const keys = Object.keys(m).sort(compareUTF8Keys);
    this.writeU32(keys.length);
    for (const k of keys) {
      this.writeString(k);
      this.writeAny(m[k], 0);
    }
  }

  writeStringMap(m?: Record<string, string> | null): void {
    if (!m) {
      this.writeU32(0);
      return;
    }
    const keys = Object.keys(m).sort(compareUTF8Keys);
    this.writeU32(keys.length);
    for (const k of keys) {
      this.writeString(k);
      this.writeString(m[k]);
    }
  }

  writeQualExpr(q: QualExpr | null | undefined, depth = 0): void {
    if (depth > MAX_NEST_DEPTH) throw new WireError("expression nesting depth exceeded");
    if (!q) {
      this.writeU8(QUAL_TAG_NIL);
      return;
    }
    if (q.op === LogicOp.None) {
      if (!q.pred) {
        this.writeU8(QUAL_TAG_NIL);
        return;
      }
      this.writeU8(QUAL_TAG_LEAF);
      this.writeString(q.pred.field);
      const opByte = COMPARE_OP_TO_BYTE[q.pred.op];
      if (!opByte) throw new WireError(`invalid CompareOp: ${q.pred.op}`);
      this.writeU8(opByte);
      this.writeAny(q.pred.value, depth + 1);
    } else if (q.op === LogicOp.And) {
      this.writeU8(QUAL_TAG_AND);
      this.writeQualExpr(q.left, depth + 1);
      this.writeQualExpr(q.right, depth + 1);
    } else if (q.op === LogicOp.Or) {
      this.writeU8(QUAL_TAG_OR);
      this.writeQualExpr(q.left, depth + 1);
      this.writeQualExpr(q.right, depth + 1);
    } else {
      throw new WireError(`invalid LogicOp: ${String(q.op)}`);
    }
  }

  writeSSA(s: SSAData): void {
    this.writeString(s.segment);
    this.writeU16(s.cmds);
    this.writeString(s.indexName);
    this.writeQualExpr(s.qual, 0);
  }

  writeSegmentData(seg: SegmentData): void {
    this.writeString(seg.segment);
    this.writeRaw(seg.rid.marshal12());
    this.writeU16(seg.schemaGen);
    this.writeBytes(seg.raw);
    this.writeFieldMap(seg.fields);
  }

  writeOptLOHandle(h?: LOHandle | null): void {
    if (!h) {
      this.writeBool(false);
      return;
    }
    this.writeBool(true);
    this.writeRaw(h.marshal24());
  }

  writeExecTrace(t: ExecTrace): void {
    this.writeU32(t.pagesRead);
    this.writeU32(t.raaHits);
    this.writeU32(t.overflowHops);
    this.writeString(t.indexUsed);
    this.writeString(t.bladeUsed);
    this.writeU64(t.latencyNs);
    this.writeString(t.isolation);
  }

  finish(): Uint8Array {
    if (this.pos > MAX_FRAME_PAYLOAD) {
      throw new WireError(`payload exceeds 16 MiB ceiling: ${this.pos}`);
    }
    return this.buf.slice(0, this.pos);
  }
}

class Decoder {
  private readonly buf: Uint8Array;
  private readonly dv: DataView;
  private pos = 0;

  constructor(data: Uint8Array) {
    if (data.byteLength > MAX_FRAME_PAYLOAD) {
      throw new WireError(`payload exceeds 16 MiB ceiling: ${data.byteLength}`);
    }
    this.buf = data;
    this.dv = new DataView(data.buffer, data.byteOffset, data.byteLength);
  }

  rem(): number {
    return this.buf.byteLength - this.pos;
  }

  checkDone(): void {
    if (this.pos !== this.buf.byteLength) {
      throw new WireError(`unexpected trailing bytes in payload: ${this.buf.byteLength - this.pos}`);
    }
  }

  readU8(): number {
    if (this.rem() < 1) throw new WireError("truncated binary payload");
    return this.buf[this.pos++];
  }

  readBool(): boolean {
    const v = this.readU8();
    if (v > 1) throw new WireError(`invalid boolean byte: ${v}`);
    return v === 1;
  }

  readU16(): number {
    if (this.rem() < 2) throw new WireError("truncated binary payload");
    const v = this.dv.getUint16(this.pos, true);
    this.pos += 2;
    return v;
  }

  readU32(): number {
    if (this.rem() < 4) throw new WireError("truncated binary payload");
    const v = this.dv.getUint32(this.pos, true);
    this.pos += 4;
    return v;
  }

  readU64(): bigint {
    if (this.rem() < 8) throw new WireError("truncated binary payload");
    const v = this.dv.getBigUint64(this.pos, true);
    this.pos += 8;
    return v;
  }

  readI64(): bigint {
    if (this.rem() < 8) throw new WireError("truncated binary payload");
    const v = this.dv.getBigInt64(this.pos, true);
    this.pos += 8;
    return v;
  }

  readF64(): number {
    return canonBitsToFloat64(this.readU64());
  }

  readDec128(): Dec128 {
    if (this.rem() < 16) throw new WireError("truncated binary payload");
    const d = Dec128.fromBID128Bytes(this.buf, this.pos);
    this.pos += 16;
    return d;
  }

  readString(): string {
    const n = this.readU32();
    if (n > this.rem()) throw new WireError("truncated binary payload");
    if (n === 0) return "";
    const slice = this.buf.subarray(this.pos, this.pos + n);
    this.pos += n;
    try {
      return UTF8_DEC.decode(slice);
    } catch {
      throw new WireError("invalid UTF-8 string");
    }
  }

  readBytes(): Uint8Array {
    const n = this.readU32();
    if (n > this.rem()) throw new WireError("truncated binary payload");
    if (n === 0) return new Uint8Array(0);
    const out = this.buf.slice(this.pos, this.pos + n);
    this.pos += n;
    return out;
  }

  readRID(): RID {
    if (this.rem() < RID_SIZE) throw new WireError("truncated binary payload");
    const r = RID.unmarshal12(this.buf, this.pos);
    this.pos += RID_SIZE;
    return r;
  }

  readLOHandle(): LOHandle {
    if (this.rem() < LO_HANDLE_SIZE) throw new WireError("truncated binary payload");
    const h = LOHandle.unmarshal24(this.buf, this.pos);
    this.pos += LO_HANDLE_SIZE;
    return h;
  }

  readOptLOHandle(): LOHandle | null {
    return this.readBool() ? this.readLOHandle() : null;
  }

  readAny(depth = 0): unknown {
    if (depth > MAX_NEST_DEPTH) throw new WireError("expression nesting depth exceeded");
    const tag = this.readU8();
    switch (tag) {
      case VAL_TAG_NULL:
        return null;
      case VAL_TAG_BOOL:
        return this.readBool();
      case VAL_TAG_INT64:
        return new Int64Value(this.readI64());
      case VAL_TAG_UINT64:
        return new Uint64Value(this.readU64());
      case VAL_TAG_FLOAT64:
        return this.readF64();
      case VAL_TAG_STRING:
        return this.readString();
      case VAL_TAG_BYTES:
        return this.readBytes();
      case VAL_TAG_DEC128:
        return this.readDec128();
      case VAL_TAG_LO_HANDLE:
        return this.readLOHandle();
      case VAL_TAG_LINK_PTR: {
        if (this.rem() < LINK_PTR_SIZE) throw new WireError("truncated binary payload");
        const lp = LinkPtr.unmarshal20(this.buf, this.pos);
        this.pos += LINK_PTR_SIZE;
        return lp;
      }
      case VAL_TAG_RID:
        return this.readRID();
      case VAL_TAG_BITSTRING: {
        const nbits = this.readU32();
        const raw = this.readBytes();
        if (nbits > raw.byteLength * 8) throw new WireError("truncated bitstring bytes");
        return new BitString(raw, nbits);
      }
      case VAL_TAG_TIME:
        return new TimestampNS(this.readI64());
      case VAL_TAG_UUID: {
        if (this.rem() < 16) throw new WireError("truncated binary payload");
        const u = new UUIDBytes(this.buf.subarray(this.pos, this.pos + 16));
        this.pos += 16;
        return u;
      }
      case VAL_TAG_LIST: {
        const n = this.readU32();
        if (n > this.rem()) throw new WireError("truncated binary payload");
        const out: unknown[] = new Array(n);
        for (let i = 0; i < n; i++) out[i] = this.readAny(depth + 1);
        return out;
      }
      default:
        throw new WireError(`unsupported value type tag: ${tag}`);
    }
  }

  readFieldMap(): Record<string, unknown> {
    const n = this.readU32();
    const out: Record<string, unknown> = {};
    if (n === 0) return out;
    if (n * 5 > this.rem()) throw new WireError("truncated binary payload");
    for (let i = 0; i < n; i++) {
      const k = this.readString();
      out[k] = this.readAny(0);
    }
    return out;
  }

  readStringMap(): Record<string, string> {
    const n = this.readU32();
    const out: Record<string, string> = {};
    if (n === 0) return out;
    if (n * 8 > this.rem()) throw new WireError("truncated binary payload");
    for (let i = 0; i < n; i++) {
      const k = this.readString();
      out[k] = this.readString();
    }
    return out;
  }

  readQualExpr(depth = 0): QualExpr | null {
    if (depth > MAX_NEST_DEPTH) throw new WireError("expression nesting depth exceeded");
    const tag = this.readU8();
    switch (tag) {
      case QUAL_TAG_NIL:
        return null;
      case QUAL_TAG_LEAF: {
        const field = this.readString();
        const opByte = this.readU8();
        const op = BYTE_TO_COMPARE_OP[opByte];
        if (!op) throw new WireError(`invalid CompareOp tag: ${opByte}`);
        const val = this.readAny(depth + 1);
        return predExpr(field, op, val);
      }
      case QUAL_TAG_AND: {
        const l = this.readQualExpr(depth + 1);
        const r = this.readQualExpr(depth + 1);
        if (!l || !r) throw new WireError("nil branch in AND QualExpr");
        return andExpr(l, r);
      }
      case QUAL_TAG_OR: {
        const l = this.readQualExpr(depth + 1);
        const r = this.readQualExpr(depth + 1);
        if (!l || !r) throw new WireError("nil branch in OR QualExpr");
        return orExpr(l, r);
      }
      default:
        throw new WireError(`invalid QualExpr tag: ${tag}`);
    }
  }

  readSSA(): SSAData {
    return {
      segment: this.readString(),
      cmds: this.readU16(),
      indexName: this.readString(),
      qual: this.readQualExpr(0),
    };
  }

  readSegmentData(): SegmentData {
    return {
      segment: this.readString(),
      rid: this.readRID(),
      schemaGen: this.readU16(),
      raw: this.readBytes(),
      fields: this.readFieldMap(),
    };
  }

  readExecTrace(): ExecTrace {
    return {
      pagesRead: this.readU32(),
      raaHits: this.readU32(),
      overflowHops: this.readU32(),
      indexUsed: this.readString(),
      bladeUsed: this.readString(),
      latencyNs: this.readU64(),
      isolation: this.readString(),
    };
  }
}

// --- Public payload encoders & decoders ---

export function encodeHelloRequest(r: HelloRequest): Uint8Array {
  const e = new Encoder();
  e.writeString(r.clientName);
  e.writeString(r.clientVersion);
  e.writeU64(r.features);
  return e.finish();
}

export function decodeHelloRequest(b: Uint8Array): HelloRequest {
  const d = new Decoder(b);
  const r: HelloRequest = { clientName: d.readString(), clientVersion: d.readString(), features: d.readU64() };
  d.checkDone();
  return r;
}

export function encodeHelloResponse(r: HelloResponse): Uint8Array {
  const e = new Encoder();
  e.writeString(r.serverName);
  e.writeString(r.serverVersion);
  e.writeU64(r.sessionId);
  e.writeU64(r.features);
  e.writeU32(r.maxFrameBytes);
  return e.finish();
}

export function decodeHelloResponse(b: Uint8Array): HelloResponse {
  const d = new Decoder(b);
  const r: HelloResponse = {
    serverName: d.readString(),
    serverVersion: d.readString(),
    sessionId: d.readU64(),
    features: d.readU64(),
    maxFrameBytes: d.readU32(),
  };
  d.checkDone();
  return r;
}

export function encodeAuthRequest(r: AuthRequest): Uint8Array {
  const e = new Encoder();
  e.writeString(r.mechanism);
  e.writeString(r.principal);
  e.writeBytes(r.token);
  return e.finish();
}

export function decodeAuthRequest(b: Uint8Array): AuthRequest {
  const d = new Decoder(b);
  const r: AuthRequest = { mechanism: d.readString(), principal: d.readString(), token: d.readBytes() };
  d.checkDone();
  return r;
}

export function encodeAuthResponse(r: AuthResponse): Uint8Array {
  const e = new Encoder();
  e.writeBool(r.authenticated);
  e.writeU64(r.sessionId);
  e.writeString(r.principal);
  e.writeString(r.message);
  return e.finish();
}

export function decodeAuthResponse(b: Uint8Array): AuthResponse {
  const d = new Decoder(b);
  const r: AuthResponse = {
    authenticated: d.readBool(),
    sessionId: d.readU64(),
    principal: d.readString(),
    message: d.readString(),
  };
  d.checkDone();
  return r;
}

export function encodeDDLRequest(r: DDLRequest): Uint8Array {
  const e = new Encoder();
  e.writeString(r.ddl);
  return e.finish();
}

export function decodeDDLRequest(b: Uint8Array): DDLRequest {
  const d = new Decoder(b);
  const r: DDLRequest = { ddl: d.readString() };
  d.checkDone();
  return r;
}

export function encodeDDLResponse(r: DDLResponse): Uint8Array {
  const e = new Encoder();
  e.writeString(r.status);
  e.writeString(r.summary);
  e.writeString(r.error);
  return e.finish();
}

export function decodeDDLResponse(b: Uint8Array): DDLResponse {
  const d = new Decoder(b);
  const r: DDLResponse = { status: d.readString(), summary: d.readString(), error: d.readString() };
  d.checkDone();
  return r;
}

export function encodeStatRequest(r: StatRequest): Uint8Array {
  const e = new Encoder();
  e.writeString(r.flags);
  return e.finish();
}

export function decodeStatRequest(b: Uint8Array): StatRequest {
  const d = new Decoder(b);
  const r: StatRequest = { flags: d.readString() };
  d.checkDone();
  return r;
}

export function encodeStatResponse(r: StatResponse): Uint8Array {
  const e = new Encoder();
  e.writeString(r.status);
  e.writeBytes(r.payload);
  e.writeString(r.error);
  return e.finish();
}

export function decodeStatResponse(b: Uint8Array): StatResponse {
  const d = new Decoder(b);
  const r: StatResponse = { status: d.readString(), payload: d.readBytes(), error: d.readString() };
  d.checkDone();
  return r;
}

export function encodeExtAdminRequest(r: ExtAdminRequest): Uint8Array {
  const e = new Encoder();
  e.writeString(r.action);
  e.writeStringMap(r.args);
  return e.finish();
}

export function decodeExtAdminRequest(b: Uint8Array): ExtAdminRequest {
  const d = new Decoder(b);
  const r: ExtAdminRequest = { action: d.readString(), args: d.readStringMap() };
  d.checkDone();
  return r;
}

export function encodeExtAdminResponse(r: ExtAdminResponse): Uint8Array {
  const e = new Encoder();
  e.writeString(r.status);
  e.writeBytes(r.payload);
  e.writeString(r.error);
  return e.finish();
}

export function decodeExtAdminResponse(b: Uint8Array): ExtAdminResponse {
  const d = new Decoder(b);
  const r: ExtAdminResponse = { status: d.readString(), payload: d.readBytes(), error: d.readString() };
  d.checkDone();
  return r;
}

export function encodeReorgAdminRequest(r: ReorgAdminRequest): Uint8Array {
  const e = new Encoder();
  e.writeString(r.action);
  e.writeString(r.treeName);
  e.writeU32(r.newAnchors);
  e.writeString(r.newRandomizer);
  e.writeU32(r.uorSize);
  e.writeU32(r.paceMs);
  return e.finish();
}

export function decodeReorgAdminRequest(b: Uint8Array): ReorgAdminRequest {
  const d = new Decoder(b);
  const r: ReorgAdminRequest = {
    action: d.readString(),
    treeName: d.readString(),
    newAnchors: d.readU32(),
    newRandomizer: d.readString(),
    uorSize: d.readU32(),
    paceMs: d.readU32(),
  };
  d.checkDone();
  return r;
}

export function encodeReorgAdminResponse(r: ReorgAdminResponse): Uint8Array {
  const e = new Encoder();
  e.writeBool(r.ok);
  e.writeString(r.message);
  e.writeBytes(r.data);
  return e.finish();
}

export function decodeReorgAdminResponse(b: Uint8Array): ReorgAdminResponse {
  const d = new Decoder(b);
  const r: ReorgAdminResponse = { ok: d.readBool(), message: d.readString(), data: d.readBytes() };
  d.checkDone();
  return r;
}

export function encodeOpenPCBRequest(r: OpenPCBRequest): Uint8Array {
  const e = new Encoder();
  e.writeString(r.viewName);
  e.writeU32(r.flags);
  return e.finish();
}

export function decodeOpenPCBRequest(b: Uint8Array): OpenPCBRequest {
  const d = new Decoder(b);
  const r: OpenPCBRequest = { viewName: d.readString(), flags: d.readU32() };
  d.checkDone();
  return r;
}

export function encodeOpenPCBResponse(r: OpenPCBResponse): Uint8Array {
  const e = new Encoder();
  e.writeString(r.status);
  e.writeU64(r.pcbId);
  e.writeString(r.viewName);
  e.writeString(r.message);
  return e.finish();
}

export function decodeOpenPCBResponse(b: Uint8Array): OpenPCBResponse {
  const d = new Decoder(b);
  const r: OpenPCBResponse = {
    status: d.readString(),
    pcbId: d.readU64(),
    viewName: d.readString(),
    message: d.readString(),
  };
  d.checkDone();
  return r;
}

export function encodeClosePCBRequest(r: ClosePCBRequest): Uint8Array {
  const e = new Encoder();
  e.writeU64(r.pcbId);
  e.writeBool(r.commit);
  return e.finish();
}

export function decodeClosePCBRequest(b: Uint8Array): ClosePCBRequest {
  const d = new Decoder(b);
  const r: ClosePCBRequest = { pcbId: d.readU64(), commit: d.readBool() };
  d.checkDone();
  return r;
}

export function encodeClosePCBResponse(r: ClosePCBResponse): Uint8Array {
  const e = new Encoder();
  e.writeString(r.status);
  e.writeString(r.message);
  return e.finish();
}

export function decodeClosePCBResponse(b: Uint8Array): ClosePCBResponse {
  const d = new Decoder(b);
  const r: ClosePCBResponse = { status: d.readString(), message: d.readString() };
  d.checkDone();
  return r;
}

export function encodeHARedirect(r: HARedirect): Uint8Array {
  const e = new Encoder();
  e.writeString(r.leaderAddr);
  e.writeU64(r.epoch);
  e.writeString(r.reason);
  return e.finish();
}

export function decodeHARedirect(b: Uint8Array): HARedirect {
  const d = new Decoder(b);
  const r: HARedirect = { leaderAddr: d.readString(), epoch: d.readU64(), reason: d.readString() };
  d.checkDone();
  return r;
}

export function encodeErrorPayload(r: ErrorPayload): Uint8Array {
  const e = new Encoder();
  e.writeString(r.status);
  e.writeU32(r.code);
  e.writeString(r.message);
  return e.finish();
}

export function decodeErrorPayload(b: Uint8Array): ErrorPayload {
  const d = new Decoder(b);
  const r: ErrorPayload = { status: d.readString(), code: d.readU32(), message: d.readString() };
  d.checkDone();
  return r;
}

export function encodeCallRequest(req: CallRequest): Uint8Array {
  const e = new Encoder(128);
  const vb = VERB_TO_BYTE[req.verb];
  if (vb === undefined) throw new WireError(`invalid DL/I verb: ${String(req.verb)}`);
  e.writeU8(vb);
  e.writeString(req.viewName ?? "");
  e.writeU64(req.txId ?? 0n);
  const ssas = req.ssas ?? [];
  e.writeU32(ssas.length);
  for (const s of ssas) e.writeSSA(s);
  e.writeString(req.segment ?? "");
  e.writeFieldMap(req.fields);
  e.writeBytes(req.raw);
  const pathData = req.pathData ?? [];
  e.writeU32(pathData.length);
  for (const seg of pathData) e.writeSegmentData(seg);
  e.writeOptLOHandle(req.loHandle);
  e.writeI64(req.loOffset ?? 0n);
  const loLen = req.loLength ?? 0;
  if (loLen < 0 || loLen > MAX_FRAME_PAYLOAD) throw new WireError(`invalid loLength: ${loLen}`);
  e.writeU32(loLen);
  e.writeBytes(req.loData);
  e.writeString(req.loSpace ?? "");
  e.writeU16(req.loFlags ?? 0);
  e.writeString(req.followLink ?? "");
  return e.finish();
}

export function decodeCallRequest(b: Uint8Array): CallRequest {
  const d = new Decoder(b);
  const vb = d.readU8();
  const verb = BYTE_TO_VERB[vb];
  if (verb === undefined) throw new WireError(`invalid verb tag: ${vb}`);
  const viewName = d.readString();
  const txId = d.readU64();
  const nSSA = d.readU32();
  if (nSSA * 11 > d.rem()) throw new WireError("truncated binary payload");
  const ssas: SSAData[] = [];
  for (let i = 0; i < nSSA; i++) ssas.push(d.readSSA());
  const segment = d.readString();
  const fields = d.readFieldMap();
  const raw = d.readBytes();
  const nPath = d.readU32();
  if (nPath * (14 + RID_SIZE) > d.rem()) throw new WireError("truncated binary payload");
  const pathData: SegmentData[] = [];
  for (let i = 0; i < nPath; i++) pathData.push(d.readSegmentData());
  const loHandle = d.readOptLOHandle();
  const loOffset = d.readI64();
  const loLength = d.readU32();
  if (loLength > MAX_FRAME_PAYLOAD) throw new WireError("loLength exceeds 16 MiB ceiling");
  const loData = d.readBytes();
  const loSpace = d.readString();
  const loFlags = d.readU16();
  const followLink = d.readString();
  d.checkDone();
  return {
    verb,
    viewName,
    txId,
    ssas,
    segment,
    fields,
    raw,
    pathData,
    loHandle,
    loOffset,
    loLength,
    loData,
    loSpace,
    loFlags,
    followLink,
  };
}

export function encodeCallResponse(resp: CallResponse): Uint8Array {
  const e = new Encoder(128);
  e.writeString(resp.status);
  e.writeString(resp.message);
  e.writeU64(resp.txId);
  if (!resp.segment) {
    e.writeBool(false);
  } else {
    e.writeBool(true);
    e.writeSegmentData(resp.segment);
  }
  e.writeU32(resp.path.length);
  for (const seg of resp.path) e.writeSegmentData(seg);
  e.writeOptLOHandle(resp.loHandle);
  e.writeBytes(resp.loData);
  e.writeExecTrace(resp.trace);
  return e.finish();
}

export function decodeCallResponse(b: Uint8Array): CallResponse {
  const d = new Decoder(b);
  const status = d.readString();
  const message = d.readString();
  const txId = d.readU64();
  const segment = d.readBool() ? d.readSegmentData() : null;
  const nPath = d.readU32();
  if (nPath * (14 + RID_SIZE) > d.rem()) throw new WireError("truncated binary payload");
  const path: SegmentData[] = [];
  for (let i = 0; i < nPath; i++) path.push(d.readSegmentData());
  const loHandle = d.readOptLOHandle();
  const loData = d.readBytes();
  const trace = d.readExecTrace();
  d.checkDone();
  return { status, message, txId, segment, path, loHandle, loData, trace };
}

export function encodeAnalyzeRequest(req: AnalyzeRequest): Uint8Array {
  const e = new Encoder(128);
  const opByte = ANALYZE_OP_TO_BYTE[req.op];
  if (!opByte) throw new WireError(`invalid AnalyzeOp: ${String(req.op)}`);
  e.writeU8(opByte);
  e.writeString(req.viewName ?? "");
  e.writeString(req.segment);
  e.writeString(req.field ?? "");
  e.writeString(req.fieldB ?? "");
  e.writeString(req.groupByField ?? "");
  const vec = req.queryVecI8 ?? [];
  if (vec.length > MAX_FRAME_PAYLOAD) throw new WireError("queryVecI8 exceeds 16 MiB ceiling");
  e.writeU32(vec.length);
  for (const v of vec) {
    if (v < -128 || v > 127) throw new WireError(`int8 element out of range: ${v}`);
    e.writeU8(v & 0xff);
  }
  const topK = req.topK ?? 0;
  if (topK < 0 || topK > MAX_FRAME_PAYLOAD) throw new WireError(`invalid topK: ${topK}`);
  e.writeU32(topK);
  e.writeQualExpr(req.filter ?? null, 0);
  e.writeBool(req.verifyParity ?? false);
  e.writeU64(req.txId ?? 0n);
  return e.finish();
}

export function decodeAnalyzeRequest(b: Uint8Array): AnalyzeRequest {
  const d = new Decoder(b);
  const opByte = d.readU8();
  const op = BYTE_TO_ANALYZE_OP[opByte];
  if (!op) throw new WireError(`invalid AnalyzeOp tag: ${opByte}`);
  const viewName = d.readString();
  const segment = d.readString();
  const field = d.readString();
  const fieldB = d.readString();
  const groupByField = d.readString();
  const nVec = d.readU32();
  if (nVec > d.rem()) throw new WireError("truncated binary payload");
  const queryVecI8: number[] = [];
  for (let i = 0; i < nVec; i++) {
    const u = d.readU8();
    queryVecI8.push(u >= 128 ? u - 256 : u);
  }
  const topK = d.readU32();
  const filter = d.readQualExpr(0);
  const verifyParity = d.readBool();
  const txId = d.readU64();
  d.checkDone();
  return { op, viewName, segment, field, fieldB, groupByField, queryVecI8, topK, filter, verifyParity, txId };
}

export function encodeAnalyzeResponse(resp: AnalyzeResponse): Uint8Array {
  const e = new Encoder(256);
  e.writeString(resp.status);
  e.writeString(resp.message);
  e.writeU64(resp.count);
  e.writeDec128(resp.sumDec128);
  e.writeF64(resp.sumF64);
  e.writeF64(resp.minF64);
  e.writeF64(resp.maxF64);
  e.writeF64(resp.avgF64);
  e.writeI64(resp.sumI64);

  e.writeU32(resp.topK.length);
  for (const hit of resp.topK) {
    e.writeRaw(hit.rid.marshal12());
    e.writeString(hit.key);
    e.writeI64(hit.score);
    e.writeF64(hit.scoreF64);
    e.writeFieldMap(hit.fields);
  }

  const grpKeys = Object.keys(resp.groups).sort(compareUTF8Keys);
  e.writeU32(grpKeys.length);
  for (const k of grpKeys) {
    const g = resp.groups[k];
    e.writeString(k);
    e.writeString(g.key);
    e.writeU64(g.count);
    e.writeDec128(g.sumDec128);
    e.writeF64(g.sumF64);
    e.writeF64(g.minF64);
    e.writeF64(g.maxF64);
    e.writeF64(g.avgF64);
    e.writeI64(g.sumI64);
  }

  e.writeString(resp.backend);
  e.writeBool(resp.parityVerified);
  e.writeString(resp.paritySha256);
  e.writeU64(resp.latencyNs);
  e.writeU32(resp.pagesScanned);
  return e.finish();
}

export function decodeAnalyzeResponse(b: Uint8Array): AnalyzeResponse {
  const d = new Decoder(b);
  const status = d.readString();
  const message = d.readString();
  const count = d.readU64();
  const sumDec128 = d.readDec128();
  const sumF64 = d.readF64();
  const minF64 = d.readF64();
  const maxF64 = d.readF64();
  const avgF64 = d.readF64();
  const sumI64 = d.readI64();

  const nTop = d.readU32();
  if (nTop * (24 + RID_SIZE) > d.rem()) throw new WireError("truncated binary payload");
  const topK: TopKHit[] = [];
  for (let i = 0; i < nTop; i++) {
    topK.push({
      rid: d.readRID(),
      key: d.readString(),
      score: d.readI64(),
      scoreF64: d.readF64(),
      fields: d.readFieldMap(),
    });
  }

  const nGrp = d.readU32();
  if (nGrp * 72 > d.rem()) throw new WireError("truncated binary payload");
  const groups: Record<string, GroupAgg> = {};
  for (let i = 0; i < nGrp; i++) {
    const mk = d.readString();
    groups[mk] = {
      key: d.readString(),
      count: d.readU64(),
      sumDec128: d.readDec128(),
      sumF64: d.readF64(),
      minF64: d.readF64(),
      maxF64: d.readF64(),
      avgF64: d.readF64(),
      sumI64: d.readI64(),
    };
  }

  const backend = d.readString();
  const parityVerified = d.readBool();
  const paritySha256 = d.readString();
  const latencyNs = d.readU64();
  const pagesScanned = d.readU32();
  d.checkDone();
  return {
    status,
    message,
    count,
    sumDec128,
    sumF64,
    minF64,
    maxF64,
    avgF64,
    sumI64,
    topK,
    groups,
    backend,
    parityVerified,
    paritySha256,
    latencyNs,
    pagesScanned,
  };
}

export function encodeLOOpenRequest(r: LOOpenRequest): Uint8Array {
  const e = new Encoder();
  e.writeU64(r.txId);
  e.writeString(r.space);
  e.writeU16(r.flags);
  e.writeOptLOHandle(r.handle);
  e.writeBytes(r.initialData);
  return e.finish();
}

export function decodeLOOpenRequest(b: Uint8Array): LOOpenRequest {
  const d = new Decoder(b);
  const r: LOOpenRequest = {
    txId: d.readU64(),
    space: d.readString(),
    flags: d.readU16(),
    handle: d.readOptLOHandle(),
    initialData: d.readBytes(),
  };
  d.checkDone();
  return r;
}

export function encodeLOReadRequest(r: LOReadRequest): Uint8Array {
  const e = new Encoder();
  e.writeU64(r.txId);
  e.writeRaw(r.handle.marshal24());
  e.writeI64(r.offset);
  if (r.length < 0 || r.length > MAX_FRAME_PAYLOAD) throw new WireError("loRead length out of range");
  e.writeU32(r.length);
  return e.finish();
}

export function decodeLOReadRequest(b: Uint8Array): LOReadRequest {
  const d = new Decoder(b);
  const r: LOReadRequest = {
    txId: d.readU64(),
    handle: d.readLOHandle(),
    offset: d.readI64(),
    length: d.readU32(),
  };
  if (r.length > MAX_FRAME_PAYLOAD) throw new WireError("loRead length exceeds 16 MiB ceiling");
  d.checkDone();
  return r;
}

export function encodeLOWriteRequest(r: LOWriteRequest): Uint8Array {
  const e = new Encoder();
  e.writeU64(r.txId);
  e.writeRaw(r.handle.marshal24());
  e.writeI64(r.offset);
  e.writeBytes(r.data);
  return e.finish();
}

export function decodeLOWriteRequest(b: Uint8Array): LOWriteRequest {
  const d = new Decoder(b);
  const r: LOWriteRequest = {
    txId: d.readU64(),
    handle: d.readLOHandle(),
    offset: d.readI64(),
    data: d.readBytes(),
  };
  d.checkDone();
  return r;
}

export function encodeLOStatRequest(r: LOStatRequest): Uint8Array {
  const e = new Encoder();
  e.writeU64(r.txId);
  e.writeRaw(r.handle.marshal24());
  return e.finish();
}

export function decodeLOStatRequest(b: Uint8Array): LOStatRequest {
  const d = new Decoder(b);
  const r: LOStatRequest = { txId: d.readU64(), handle: d.readLOHandle() };
  d.checkDone();
  return r;
}

export function encodeLOResponse(r: LOResponse): Uint8Array {
  const e = new Encoder();
  e.writeString(r.status);
  e.writeString(r.message);
  e.writeU64(r.txId);
  e.writeRaw(r.handle.marshal24());
  e.writeBytes(r.data);
  e.writeU64(r.size);
  e.writeBool(r.eof);
  return e.finish();
}

export function decodeLOResponse(b: Uint8Array): LOResponse {
  const d = new Decoder(b);
  const r: LOResponse = {
    status: d.readString(),
    message: d.readString(),
    txId: d.readU64(),
    handle: d.readLOHandle(),
    data: d.readBytes(),
    size: d.readU64(),
    eof: d.readBool(),
  };
  d.checkDone();
  return r;
}
