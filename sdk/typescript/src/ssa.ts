// Copyright 2026 The CladeDB Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

/**
 * DL/I SSA command codes (*D, *F, *L, *U, *V, *N, *Q).
 * Bit positions match Go pkg/dli.CmdCode (where CmdNone occupies iota 0,
 * so CmdPathCall = 1 << 1 through CmdReserve = 1 << 7).
 */
export const CmdCode = {
  None: 0,
  PathCall: 1 << 1,
  First: 1 << 2,
  Last: 1 << 3,
  PinLevel: 1 << 4,
  PinAll: 1 << 5,
  ReplaceSkip: 1 << 6,
  Reserve: 1 << 7,
} as const;

export type CmdCodeMask = number;

export function formatCmdCodes(cmds: CmdCodeMask): string {
  if (cmds === 0) return "";
  let out = "*";
  if ((cmds & CmdCode.PathCall) !== 0) out += "D";
  if ((cmds & CmdCode.First) !== 0) out += "F";
  if ((cmds & CmdCode.Last) !== 0) out += "L";
  if ((cmds & CmdCode.PinLevel) !== 0) out += "U";
  if ((cmds & CmdCode.PinAll) !== 0) out += "V";
  if ((cmds & CmdCode.ReplaceSkip) !== 0) out += "N";
  if ((cmds & CmdCode.Reserve) !== 0) out += "Q";
  return out;
}

export const CompareOp = {
  Eq: "=",
  Ne: "!=",
  Lt: "<",
  Le: "<=",
  Gt: ">",
  Ge: ">=",
  In: "IN",
  Match: "MATCH",
} as const;

export type CompareOp = (typeof CompareOp)[keyof typeof CompareOp];

export const LogicOp = {
  None: "",
  And: "AND",
  Or: "OR",
} as const;

export type LogicOp = (typeof LogicOp)[keyof typeof LogicOp];

export interface Pred {
  readonly field: string;
  readonly op: CompareOp;
  readonly value: unknown;
}

export interface QualExpr {
  readonly op: LogicOp;
  readonly left?: QualExpr | null;
  readonly right?: QualExpr | null;
  readonly pred?: Pred | null;
}

export function predExpr(field: string, op: CompareOp, value: unknown): QualExpr {
  return { op: LogicOp.None, pred: { field, op, value } };
}

export function andExpr(left: QualExpr, right: QualExpr): QualExpr {
  return { op: LogicOp.And, left, right };
}

export function orExpr(left: QualExpr, right: QualExpr): QualExpr {
  return { op: LogicOp.Or, left, right };
}

export interface SSAData {
  readonly segment: string;
  readonly cmds: CmdCodeMask;
  readonly indexName: string;
  readonly qual: QualExpr | null;
}

function formatLiteral(v: unknown): string {
  if (v === null || v === undefined) return "NULL";
  if (typeof v === "boolean") return v ? "TRUE" : "FALSE";
  if (typeof v === "string") return `'${v.replaceAll("'", "''")}'`;
  if (typeof v === "number" || typeof v === "bigint") return String(v);
  if (v instanceof Uint8Array) {
    const s = new TextDecoder().decode(v);
    return `'${s.replaceAll("'", "''")}'`;
  }
  if (typeof v === "object" && v !== null && "toString" in v && typeof (v as { toString(): string }).toString === "function") {
    return (v as { toString(): string }).toString();
  }
  return String(v);
}

export function formatPred(p: Pred): string {
  if (p.op === CompareOp.In) {
    const items = Array.isArray(p.value) ? p.value : [p.value];
    return `${p.field} IN (${items.map(formatLiteral).join(", ")})`;
  }
  return `${p.field} ${p.op} ${formatLiteral(p.value)}`;
}

export function formatQual(q: QualExpr | null | undefined): string {
  if (!q) return "";
  if (q.op === LogicOp.None) {
    return q.pred ? formatPred(q.pred) : "";
  }
  const fmtChild = (child: QualExpr | null | undefined): string => {
    if (!child) return "";
    const text = formatQual(child);
    return q.op === LogicOp.And && child.op === LogicOp.Or ? `(${text})` : text;
  };
  return `${fmtChild(q.left)} ${q.op} ${fmtChild(q.right)}`;
}

export function formatSSA(s: SSAData): string {
  let out = s.segment;
  if (s.indexName) out += `@${s.indexName}`;
  if (s.cmds !== 0) out += formatCmdCodes(s.cmds);
  if (s.qual) out += `(${formatQual(s.qual)})`;
  return out;
}

export class SSABuilder {
  private readonly segmentName: string;
  private cmdsMask: CmdCodeMask = CmdCode.None;
  private idxName = "";
  private qualTree: QualExpr | null = null;

  constructor(segment: string) {
    this.segmentName = segment;
  }

  where(field: string, op: CompareOp, value: unknown): this {
    return this.andQual(predExpr(field, op, value));
  }

  eq(field: string, value: unknown): this {
    return this.where(field, CompareOp.Eq, value);
  }

  ne(field: string, value: unknown): this {
    return this.where(field, CompareOp.Ne, value);
  }

  lt(field: string, value: unknown): this {
    return this.where(field, CompareOp.Lt, value);
  }

  le(field: string, value: unknown): this {
    return this.where(field, CompareOp.Le, value);
  }

  gt(field: string, value: unknown): this {
    return this.where(field, CompareOp.Gt, value);
  }

  ge(field: string, value: unknown): this {
    return this.where(field, CompareOp.Ge, value);
  }

  inList(field: string, values: readonly unknown[]): this {
    return this.where(field, CompareOp.In, [...values]);
  }

  match(field: string, pattern: string): this {
    return this.where(field, CompareOp.Match, pattern);
  }

  and(field: string, op: CompareOp, value: unknown): this {
    return this.andQual(predExpr(field, op, value));
  }

  or(field: string, op: CompareOp, value: unknown): this {
    return this.orQual(predExpr(field, op, value));
  }

  andQual(expr: QualExpr | null): this {
    if (!expr) return this;
    this.qualTree = this.qualTree ? andExpr(this.qualTree, expr) : expr;
    return this;
  }

  orQual(expr: QualExpr | null): this {
    if (!expr) return this;
    this.qualTree = this.qualTree ? orExpr(this.qualTree, expr) : expr;
    return this;
  }

  pathCall(): this {
    this.cmdsMask |= CmdCode.PathCall;
    return this;
  }

  first(): this {
    this.cmdsMask |= CmdCode.First;
    return this;
  }

  last(): this {
    this.cmdsMask |= CmdCode.Last;
    return this;
  }

  pin(): this {
    this.cmdsMask |= CmdCode.PinLevel;
    return this;
  }

  pinAll(): this {
    this.cmdsMask |= CmdCode.PinAll;
    return this;
  }

  replaceSkip(): this {
    this.cmdsMask |= CmdCode.ReplaceSkip;
    return this;
  }

  reserve(): this {
    this.cmdsMask |= CmdCode.Reserve;
    return this;
  }

  cmd(mask: CmdCodeMask): this {
    this.cmdsMask |= mask;
    return this;
  }

  index(name: string): this {
    this.idxName = name;
    return this;
  }

  build(): SSAData {
    return {
      segment: this.segmentName,
      cmds: this.cmdsMask,
      indexName: this.idxName,
      qual: this.qualTree,
    };
  }

  toString(): string {
    return formatSSA(this.build());
  }
}

export type SSAInput = SSABuilder | SSAData;

export function ssa(segment: string): SSABuilder {
  return new SSABuilder(segment);
}

export function coerceSSAs(inputs: readonly SSAInput[]): SSAData[] {
  return inputs.map((item) => (item instanceof SSABuilder ? item.build() : item));
}
