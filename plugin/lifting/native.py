"""
NativeIR: a simple native-like intermediate representation.
VInstrToNative: converts an SSAProgram into NativeIR.
"""
from __future__ import annotations
from dataclasses import dataclass, field
from typing import Optional, Union
from .ssa import (
    SSAProgram, SSABlock, SSAInstr, SSAValue, SSAVar, SSAConst, SSAPhi,
)


# ------------------------------------------------------------------
# Native IR nodes
# ------------------------------------------------------------------

@dataclass
class IRConst:
    value: int
    width: int

    def __repr__(self) -> str:
        return f"{self.value:#x}"


@dataclass
class IRVar:
    name:  str
    width: int

    def __repr__(self) -> str:
        return self.name


@dataclass
class IRBinOp:
    op:    str    # "+" "-" "*" "/" "&" "|" "^" "<<" ">>" ">>>"
    left:  "IRExpr"
    right: "IRExpr"
    width: int

    def __repr__(self) -> str:
        return f"({self.left!r} {self.op} {self.right!r})"


@dataclass
class IRUnOp:
    op:    str    # "~" "-"
    operand: "IRExpr"
    width: int

    def __repr__(self) -> str:
        return f"({self.op}{self.operand!r})"


@dataclass
class IRDeref:
    addr:  "IRExpr"
    width: int

    def __repr__(self) -> str:
        return f"*({self.addr!r})"


IRExpr = Union[IRConst, IRVar, IRBinOp, IRUnOp, IRDeref]


@dataclass
class IRAssign:
    dst:  IRVar
    src:  IRExpr

    def __repr__(self) -> str:
        return f"{self.dst!r} = {self.src!r};"


@dataclass
class IRStore:
    addr:  IRExpr
    value: IRExpr
    width: int

    def __repr__(self) -> str:
        return f"*({self.addr!r}) = {self.value!r};"


@dataclass
class IRGoto:
    target_label: str

    def __repr__(self) -> str:
        return f"goto {self.target_label};"


@dataclass
class IRIf:
    cond:       IRExpr
    true_label: str
    else_label: str

    def __repr__(self) -> str:
        return f"if ({self.cond!r}) goto {self.true_label}; else goto {self.else_label};"


@dataclass
class IRReturn:
    value: Optional[IRExpr] = None

    def __repr__(self) -> str:
        if self.value:
            return f"return {self.value!r};"
        return "return;"


@dataclass
class IRLabel:
    name: str

    def __repr__(self) -> str:
        return f"{self.name}:"


IRStmt = Union[IRAssign, IRStore, IRGoto, IRIf, IRReturn, IRLabel]


@dataclass
class IRFunction:
    name:   str
    stmts:  list[IRStmt]   = field(default_factory=list)
    params: list[IRVar]    = field(default_factory=list)
    ret_type: str          = "__int64"

    def emit_c(self) -> str:
        params_s = ", ".join(f"__int64 {p.name}" for p in self.params)
        lines    = [f"{self.ret_type} __fastcall {self.name}({params_s})", "{"]
        for stmt in self.stmts:
            if isinstance(stmt, IRLabel):
                lines.append(f"{stmt!r}")
            else:
                lines.append(f"  {stmt!r}")
        lines.append("}")
        return "\n".join(lines)


# ------------------------------------------------------------------
# SSA value → IR expression
# ------------------------------------------------------------------

def ssa_to_ir_expr(v: SSAValue) -> IRExpr:
    if isinstance(v, SSAConst):
        return IRConst(v.value, v.width)
    if isinstance(v, SSAVar):
        return IRVar(v.name, v.width)
    if isinstance(v, SSAPhi):
        # Phi nodes become the first input (simplified for C emission)
        if v.inputs:
            return ssa_to_ir_expr(v.inputs[0])
        return IRConst(0, v.width)
    return IRConst(0, 64)


# ------------------------------------------------------------------
# VInstrToNative
# ------------------------------------------------------------------

class VInstrToNative:
    """
    Converts an SSAProgram into an IRFunction containing flat IR statements.
    Each SSA block becomes a labeled section with a trailing goto/if.
    """

    def convert(self, ssa: SSAProgram, func_name: str) -> IRFunction:
        ir = IRFunction(name=func_name)

        for sblk in ssa.blocks:
            # Label for this block
            ir.stmts.append(IRLabel(f"blk_{sblk.id}"))

            for instr in sblk.instrs:
                stmts = self._lower_instr(instr)
                ir.stmts.extend(stmts)

            # Block terminator
            term_stmts = self._lower_terminator(sblk)
            ir.stmts.extend(term_stmts)

        return ir

    # ------------------------------------------------------------------

    def _lower_instr(self, instr: SSAInstr) -> list[IRStmt]:
        stmts: list[IRStmt] = []
        op = instr.op

        # Skip control-flow instructions (handled in terminator)
        if op in ("JMP", "JCC", "RET", "UNKNOWN"):
            return []

        if op == "PHI":
            if instr.dst and instr.srcs:
                dst = IRVar(instr.dst.name, instr.dst.width)
                src = ssa_to_ir_expr(instr.srcs[0])
                stmts.append(IRAssign(dst, src))
            return stmts

        if op == "LOAD_REG":
            if instr.dst and instr.srcs:
                dst    = IRVar(instr.dst.name, instr.dst.width)
                reg_id = instr.srcs[0].value if isinstance(instr.srcs[0], SSAConst) else 0
                src    = IRVar(f"vr{reg_id}", instr.width)
                stmts.append(IRAssign(dst, src))
            return stmts

        if op == "STORE_REG":
            if len(instr.srcs) >= 2:
                reg_id = instr.srcs[0].value if isinstance(instr.srcs[0], SSAConst) else 0
                dst    = IRVar(f"vr{reg_id}", instr.width)
                src    = ssa_to_ir_expr(instr.srcs[1])
                stmts.append(IRAssign(dst, src))
            return stmts

        if instr.dst is None:
            # Side-effecting instructions without result
            if op.startswith("STORE"):
                if len(instr.srcs) >= 2:
                    addr  = ssa_to_ir_expr(instr.srcs[0])
                    val   = ssa_to_ir_expr(instr.srcs[1])
                    stmts.append(IRStore(addr, val, instr.width))
            return stmts

        dst = IRVar(instr.dst.name, instr.dst.width)

        _binop_map = {
            "ADD": "+", "SUB": "-", "MUL": "*", "DIV": "/",
            "AND": "&", "OR":  "|", "XOR": "^",
            "SHL": "<<", "SHR": ">>", "SAR": ">>>",
        }
        _unop_map = {"NOT": "~", "NEG": "-"}

        if op in _binop_map and len(instr.srcs) >= 2:
            l   = ssa_to_ir_expr(instr.srcs[0])
            r   = ssa_to_ir_expr(instr.srcs[1])
            src = IRBinOp(_binop_map[op], l, r, instr.width)
            stmts.append(IRAssign(dst, src))

        elif op in _unop_map and instr.srcs:
            inner = ssa_to_ir_expr(instr.srcs[0])
            src   = IRUnOp(_unop_map[op], inner, instr.width)
            stmts.append(IRAssign(dst, src))

        elif op.startswith("LOAD") and instr.srcs:
            addr = ssa_to_ir_expr(instr.srcs[0])
            src  = IRDeref(addr, instr.width)
            stmts.append(IRAssign(dst, src))

        return stmts

    def _lower_terminator(self, sblk: SSABlock) -> list[IRStmt]:
        stmts: list[IRStmt] = []

        # Find control-flow instruction in this block
        for instr in sblk.instrs:
            if instr.op == "JMP":
                target = f"blk_{sblk.succs[0].id}" if sblk.succs else "epilogue"
                stmts.append(IRGoto(target))
                return stmts

            if instr.op == "JCC":
                cond = ssa_to_ir_expr(instr.srcs[0]) if instr.srcs else IRConst(0, 1)
                true_lbl  = f"blk_{sblk.succs[0].id}" if len(sblk.succs) > 0 else "epilogue"
                false_lbl = f"blk_{sblk.succs[1].id}" if len(sblk.succs) > 1 else "epilogue"
                stmts.append(IRIf(cond, true_lbl, false_lbl))
                return stmts

            if instr.op == "RET":
                stmts.append(IRReturn(IRVar("vr0", 64)))
                return stmts

        # Fall-through
        if sblk.succs:
            stmts.append(IRGoto(f"blk_{sblk.succs[0].id}"))

        return stmts
