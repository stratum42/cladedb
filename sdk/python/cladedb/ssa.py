# Copyright 2026 The CladeDB Authors. All rights reserved.
# Use of this source code is governed by a BSD-style
# license that can be found in the LICENSE file.

"""Fluent DL/I Segment Search Argument (SSA) builder and qualification AST."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum, IntFlag
from typing import Any, Iterable, Sequence


class CmdCode(IntFlag):
    """DL/I SSA command codes (*D, *F, *L, *U, *V, *N, *Q).

    Bit positions match Go pkg/dli.CmdCode (where CmdNone occupies iota 0,
    so CmdPathCall = 1 << 1 through CmdReserve = 1 << 7).
    """

    NONE = 0
    PATH_CALL = 1 << 1     # *D: Path call (retrieve/insert full path)
    FIRST = 1 << 2         # *F: First occurrence under parent
    LAST = 1 << 3          # *L: Last occurrence under parent
    PIN_LEVEL = 1 << 4     # *U: Maintain parentage/position at this level
    PIN_ALL = 1 << 5       # *V: Maintain parentage/position at this and higher levels
    REPLACE_SKIP = 1 << 6  # *N: Skip replacing this segment in a path REPL
    RESERVE = 1 << 7       # *Q: Reserve / enqueue segment lock

    def format(self) -> str:
        if self == CmdCode.NONE:
            return ""
        parts = ["*"]
        if self & CmdCode.PATH_CALL:
            parts.append("D")
        if self & CmdCode.FIRST:
            parts.append("F")
        if self & CmdCode.LAST:
            parts.append("L")
        if self & CmdCode.PIN_LEVEL:
            parts.append("U")
        if self & CmdCode.PIN_ALL:
            parts.append("V")
        if self & CmdCode.REPLACE_SKIP:
            parts.append("N")
        if self & CmdCode.RESERVE:
            parts.append("Q")
        return "".join(parts)


class CompareOp(str, Enum):
    """Relational predicate operator inside an SSA qualification."""

    EQ = "="
    NE = "!="
    LT = "<"
    LE = "<="
    GT = ">"
    GE = ">="
    IN = "IN"
    MATCH = "MATCH"


class LogicOp(str, Enum):
    """Boolean connective for QualExpr nodes."""

    NONE = ""
    AND = "AND"
    OR = "OR"


@dataclass(frozen=True)
class Pred:
    """Leaf SSA predicate comparing field against value using op."""

    field: str
    op: CompareOp
    value: Any

    def format(self) -> str:
        if self.op == CompareOp.IN:
            if isinstance(self.value, (list, tuple)):
                inner = ", ".join(_format_literal(v) for v in self.value)
            else:
                inner = _format_literal(self.value)
            return f"{self.field} IN ({inner})"
        return f"{self.field} {self.op.value} {_format_literal(self.value)}"


@dataclass(frozen=True)
class QualExpr:
    """Recursive boolean qualification tree (AND/OR or leaf Pred)."""

    op: LogicOp = LogicOp.NONE
    left: QualExpr | None = None
    right: QualExpr | None = None
    pred: Pred | None = None

    def is_leaf(self) -> bool:
        return self.op == LogicOp.NONE and self.pred is not None

    def format(self) -> str:
        if self.op == LogicOp.NONE:
            return "" if self.pred is None else self.pred.format()

        def fmt_child(child: QualExpr | None) -> str:
            if child is None:
                return ""
            need_paren = self.op == LogicOp.AND and child.op == LogicOp.OR
            text = child.format()
            return f"({text})" if need_paren else text

        return f"{fmt_child(self.left)} {self.op.value} {fmt_child(self.right)}"

    def __str__(self) -> str:
        return self.format()


def pred_expr(field: str, op: CompareOp, value: Any) -> QualExpr:
    """Construct a leaf QualExpr."""
    return QualExpr(op=LogicOp.NONE, pred=Pred(field=field, op=op, value=value))


def qual_and(left: QualExpr, right: QualExpr) -> QualExpr:
    """Construct a logical AND of two qualification expressions."""
    return QualExpr(op=LogicOp.AND, left=left, right=right)


def qual_or(left: QualExpr, right: QualExpr) -> QualExpr:
    """Construct a logical OR of two qualification expressions."""
    return QualExpr(op=LogicOp.OR, left=left, right=right)


@dataclass(frozen=True)
class SSAData:
    """Immutable Segment Search Argument value sent over the wire."""

    segment: str
    cmds: CmdCode = CmdCode.NONE
    index_name: str = ""
    qual: QualExpr | None = None

    def format(self) -> str:
        out = [self.segment]
        if self.index_name:
            out.append("@")
            out.append(self.index_name)
        if self.cmds != CmdCode.NONE:
            out.append(self.cmds.format())
        if self.qual is not None:
            out.append("(")
            out.append(self.qual.format())
            out.append(")")
        return "".join(out)

    def __str__(self) -> str:
        return self.format()


class SSABuilder:
    """Fluent builder for DL/I Segment Search Arguments."""

    def __init__(self, segment: str, *, cmds: CmdCode = CmdCode.NONE, index_name: str = "", qual: QualExpr | None = None) -> None:
        self._segment = segment
        self._cmds = CmdCode(cmds)
        self._index_name = index_name
        self._qual = qual

    def where(self, field: str, op: CompareOp, value: Any) -> SSABuilder:
        return self.and_expr(pred_expr(field, op, value))

    def eq(self, field: str, value: Any) -> SSABuilder:
        return self.where(field, CompareOp.EQ, value)

    def ne(self, field: str, value: Any) -> SSABuilder:
        return self.where(field, CompareOp.NE, value)

    def lt(self, field: str, value: Any) -> SSABuilder:
        return self.where(field, CompareOp.LT, value)

    def le(self, field: str, value: Any) -> SSABuilder:
        return self.where(field, CompareOp.LE, value)

    def gt(self, field: str, value: Any) -> SSABuilder:
        return self.where(field, CompareOp.GT, value)

    def ge(self, field: str, value: Any) -> SSABuilder:
        return self.where(field, CompareOp.GE, value)

    def in_list(self, field: str, values: Iterable[Any]) -> SSABuilder:
        return self.where(field, CompareOp.IN, list(values))

    def match(self, field: str, pattern: str) -> SSABuilder:
        return self.where(field, CompareOp.MATCH, pattern)

    def and_pred(self, field: str, op: CompareOp, value: Any) -> SSABuilder:
        return self.and_expr(pred_expr(field, op, value))

    def or_pred(self, field: str, op: CompareOp, value: Any) -> SSABuilder:
        return self.or_expr(pred_expr(field, op, value))

    def and_expr(self, expr: QualExpr | None) -> SSABuilder:
        if expr is None:
            return self
        self._qual = expr if self._qual is None else qual_and(self._qual, expr)
        return self

    def or_expr(self, expr: QualExpr | None) -> SSABuilder:
        if expr is None:
            return self
        self._qual = expr if self._qual is None else qual_or(self._qual, expr)
        return self

    def path_call(self) -> SSABuilder:
        self._cmds |= CmdCode.PATH_CALL
        return self

    def first(self) -> SSABuilder:
        self._cmds |= CmdCode.FIRST
        return self

    def last(self) -> SSABuilder:
        self._cmds |= CmdCode.LAST
        return self

    def pin(self) -> SSABuilder:
        self._cmds |= CmdCode.PIN_LEVEL
        return self

    def pin_all(self) -> SSABuilder:
        self._cmds |= CmdCode.PIN_ALL
        return self

    def replace_skip(self) -> SSABuilder:
        self._cmds |= CmdCode.REPLACE_SKIP
        return self

    def reserve(self) -> SSABuilder:
        self._cmds |= CmdCode.RESERVE
        return self

    def cmd(self, code: CmdCode) -> SSABuilder:
        self._cmds |= code
        return self

    def index(self, name: str) -> SSABuilder:
        self._index_name = name
        return self

    def build(self) -> SSAData:
        return SSAData(
            segment=self._segment,
            cmds=self._cmds,
            index_name=self._index_name,
            qual=self._qual,
        )

    def __str__(self) -> str:
        return self.build().format()


def SSA(segment: str) -> SSABuilder:
    """Begin building a Segment Search Argument targeting segment."""
    return SSABuilder(segment)


def coerce_ssas(ssas: Sequence[SSABuilder | SSAData]) -> list[SSAData]:
    """Convert a sequence of SSABuilder or SSAData objects into a list of SSAData."""
    out: list[SSAData] = []
    for item in ssas:
        if isinstance(item, SSABuilder):
            out.append(item.build())
        elif isinstance(item, SSAData):
            out.append(item)
        else:
            raise TypeError(f"expected SSABuilder or SSAData, got {type(item).__name__}")
    return out


def _format_literal(v: Any) -> str:
    if v is None:
        return "NULL"
    if isinstance(v, bool):
        return "TRUE" if v else "FALSE"
    if isinstance(v, str):
        return "'" + v.replace("'", "''") + "'"
    if isinstance(v, (bytes, bytearray)):
        return "'" + v.decode("utf-8", errors="replace").replace("'", "''") + "'"
    return str(v)
