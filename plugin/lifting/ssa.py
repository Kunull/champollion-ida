"""
StackToSSA: converts a stack-machine VProgram into SSA form.

The virtual program is a stack machine — instructions implicitly push/pop
an operand stack.  We convert this to explicit named temporaries in SSA form
so the lifting pipeline can reason about values directly.
"""
from __future__ import annotations
from dataclasses import dataclass, field
from typing import Optional, Union

from ..ir import (
    VInstr, VInstrType, VOperand, VOperandKind,
    VBasicBlock, VirtualCFG, VProgram,
)


# ------------------------------------------------------------------
# SSA value types
# ------------------------------------------------------------------

@dataclass(frozen=True)
class SSAConst:
    value: int
    width: int

    def __repr__(self) -> str:
        return f"#{self.value:#x}"


@dataclass(frozen=True)
class SSAVar:
    name:  str
    width: int

    def __repr__(self) -> str:
        return self.name


@dataclass(frozen=True)
class SSAPhi:
    name:   str
    inputs: tuple  # tuple of SSAVar
    width:  int

    def __repr__(self) -> str:
        alts = ", ".join(repr(i) for i in self.inputs)
        return f"φ({alts})"


SSAValue = Union[SSAConst, SSAVar, SSAPhi]


# ------------------------------------------------------------------
# SSA instructions
# ------------------------------------------------------------------

@dataclass
class SSAInstr:
    op:     str              # ADD, SUB, AND, OR, XOR, NOT, NEG, SHL, SHR, SAR
                             # LOAD8/16/32/64, STORE8/16/32/64
                             # JMP, JCC, RET, EXIT, NOP, PHI
    dst:    Optional[SSAVar]
    srcs:   list[SSAValue]
    width:  int              = 64
    orig:   Optional[VInstr] = None  # back-link to the original VInstr

    def __repr__(self) -> str:
        dst_s = f"{self.dst!r} = " if self.dst else ""
        srcs_s = ", ".join(repr(s) for s in self.srcs)
        return f"{dst_s}{self.op}({srcs_s})"


@dataclass
class SSABlock:
    id:     int
    instrs: list[SSAInstr]      = field(default_factory=list)
    preds:  list[SSABlock]      = field(default_factory=list)
    succs:  list[SSABlock]      = field(default_factory=list)
    orig:   Optional[VBasicBlock] = None


@dataclass
class SSAProgram:
    blocks:  list[SSABlock]
    entry:   Optional[SSABlock]
    # Mapping from native register index to its SSA variable at function exit
    reg_map: dict[int, SSAVar]  = field(default_factory=dict)


# ------------------------------------------------------------------
# StackToSSA converter
# ------------------------------------------------------------------

_var_counter = 0


def _fresh(prefix: str, width: int) -> SSAVar:
    global _var_counter
    _var_counter += 1
    return SSAVar(f"{prefix}{_var_counter}", width)


def _reset() -> None:
    global _var_counter
    _var_counter = 0


class StackToSSA:
    """
    Converts a VirtualCFG (stack machine) into an SSAProgram.

    Algorithm (per block):
      - Maintain a virtual operand stack of SSAValues
      - For each VInstr, pop operands and push results as fresh SSA variables
      - At CFG join points (multiple predecessors), insert φ-nodes

    This is a simplified "on-the-fly" approach that handles acyclic CFGs
    exactly and approximates loop-carried values with φ-nodes at loop headers.
    """

    def convert(self, program: VProgram) -> SSAProgram:
        _reset()
        cfg      = program.cfg
        ssa_blks = [SSABlock(id=b.id, orig=b) for b in cfg.blocks]
        # Key by object id so VBasicBlock doesn't need to be hashable
        blk_map  = {id(cfg.blocks[i]): ssa_blks[i] for i in range(len(cfg.blocks))}

        # Copy CFG edges
        for vblk, sblk in zip(cfg.blocks, ssa_blks):
            sblk.preds = [blk_map[id(p)] for p in vblk.preds if id(p) in blk_map]
            sblk.succs = [blk_map[id(s)] for s in vblk.succs if id(s) in blk_map]

        # Process each block in topological order
        stack_at_entry: dict[int, list[SSAValue]] = {}
        stack_at_exit:  dict[int, list[SSAValue]] = {}

        order = self._topo_sort(ssa_blks)
        for sblk in order:
            entry_stack = self._merge_stacks(sblk, stack_at_exit)
            exit_stack  = self._process_block(sblk, entry_stack)
            stack_at_entry[sblk.id] = list(entry_stack)
            stack_at_exit[sblk.id]  = exit_stack

        entry = ssa_blks[0] if ssa_blks else None
        return SSAProgram(blocks=ssa_blks, entry=entry)

    # ------------------------------------------------------------------
    # Block processing
    # ------------------------------------------------------------------

    def _process_block(
        self,
        sblk: SSABlock,
        stack: list[SSAValue],
    ) -> list[SSAValue]:
        stack = list(stack)  # local copy

        for vinstr in (sblk.orig.instrs if sblk.orig else []):
            stack = self._translate_instr(vinstr, sblk, stack)

        return stack

    def _translate_instr(
        self,
        vi: VInstr,
        sblk: SSABlock,
        stack: list[SSAValue],
    ) -> list[SSAValue]:
        w = vi.width or 64

        def pop() -> SSAValue:
            return stack.pop() if stack else SSAConst(0, w)

        def push(v: SSAValue) -> None:
            stack.append(v)

        def emit(instr: SSAInstr) -> None:
            sblk.instrs.append(instr)

        match vi.type:

            # --- Pushes ---
            case VInstrType.VPUSH_IMM8 | VInstrType.VPUSH_IMM16 \
               | VInstrType.VPUSH_IMM32 | VInstrType.VPUSH_IMM64:
                imm = vi.operands[0].value if vi.operands else 0
                push(SSAConst(imm, w))

            case VInstrType.VPUSH_REG:
                reg = vi.operands[0].value if vi.operands else 0
                v = _fresh(f"vr{reg}_", w)
                emit(SSAInstr("LOAD_REG", v, [SSAConst(reg, 8)], w, vi))
                push(v)

            # --- Pops ---
            case VInstrType.VPOP_REG:
                reg = vi.operands[0].value if vi.operands else 0
                src = pop()
                emit(SSAInstr("STORE_REG", None, [SSAConst(reg, 8), src], w, vi))

            # --- Arithmetic ---
            case VInstrType.VADD:
                b, a = pop(), pop()
                dst = _fresh("add_", w)
                emit(SSAInstr("ADD", dst, [a, b], w, vi))
                push(dst)

            case VInstrType.VSUB:
                b, a = pop(), pop()
                dst = _fresh("sub_", w)
                emit(SSAInstr("SUB", dst, [a, b], w, vi))
                push(dst)

            case VInstrType.VMUL | VInstrType.VIMUL:
                b, a = pop(), pop()
                dst = _fresh("mul_", w)
                emit(SSAInstr("MUL", dst, [a, b], w, vi))
                push(dst)

            case VInstrType.VDIV | VInstrType.VIDIV:
                b, a = pop(), pop()
                dst = _fresh("div_", w)
                emit(SSAInstr("DIV", dst, [a, b], w, vi))
                push(dst)

            case VInstrType.VNEG:
                a = pop()
                dst = _fresh("neg_", w)
                emit(SSAInstr("NEG", dst, [a], w, vi))
                push(dst)

            # --- Bitwise ---
            case VInstrType.VAND:
                b, a = pop(), pop()
                dst = _fresh("and_", w)
                emit(SSAInstr("AND", dst, [a, b], w, vi))
                push(dst)

            case VInstrType.VOR:
                b, a = pop(), pop()
                dst = _fresh("or_", w)
                emit(SSAInstr("OR", dst, [a, b], w, vi))
                push(dst)

            case VInstrType.VXOR:
                b, a = pop(), pop()
                dst = _fresh("xor_", w)
                emit(SSAInstr("XOR", dst, [a, b], w, vi))
                push(dst)

            case VInstrType.VNOT:
                a = pop()
                dst = _fresh("not_", w)
                emit(SSAInstr("NOT", dst, [a], w, vi))
                push(dst)

            case VInstrType.VSHL:
                shift, a = pop(), pop()
                dst = _fresh("shl_", w)
                emit(SSAInstr("SHL", dst, [a, shift], w, vi))
                push(dst)

            case VInstrType.VSHR:
                shift, a = pop(), pop()
                dst = _fresh("shr_", w)
                emit(SSAInstr("SHR", dst, [a, shift], w, vi))
                push(dst)

            case VInstrType.VSAR:
                shift, a = pop(), pop()
                dst = _fresh("sar_", w)
                emit(SSAInstr("SAR", dst, [a, shift], w, vi))
                push(dst)

            # --- Memory ---
            case (VInstrType.VLOAD8 | VInstrType.VLOAD16
                  | VInstrType.VLOAD32 | VInstrType.VLOAD64):
                addr = pop()
                dst  = _fresh("ld_", w)
                emit(SSAInstr(f"LOAD{w}", dst, [addr], w, vi))
                push(dst)

            case (VInstrType.VSTORE8 | VInstrType.VSTORE16
                  | VInstrType.VSTORE32 | VInstrType.VSTORE64):
                addr = pop()
                val  = pop()
                emit(SSAInstr(f"STORE{w}", None, [addr, val], w, vi))

            # --- Control flow ---
            case VInstrType.VJMP:
                target = vi.operands[0].value if vi.operands else 0
                emit(SSAInstr("JMP", None, [SSAConst(target, 64)], 0, vi))

            case VInstrType.VJCC:
                flags  = pop()
                target = vi.operands[0].value if vi.operands else 0
                emit(SSAInstr("JCC", None, [flags, SSAConst(target, 64)], 0, vi))

            case VInstrType.VRET | VInstrType.VEXIT:
                emit(SSAInstr("RET", None, [], 0, vi))

            case VInstrType.VNOP:
                pass

            case _:
                emit(SSAInstr("UNKNOWN", None, [], 0, vi))

        return stack

    # ------------------------------------------------------------------
    # Stack merging at join points
    # ------------------------------------------------------------------

    def _merge_stacks(
        self,
        sblk: SSABlock,
        stack_at_exit: dict[int, list[SSAValue]],
    ) -> list[SSAValue]:
        pred_stacks = [
            stack_at_exit[p.id]
            for p in sblk.preds
            if p.id in stack_at_exit
        ]
        if not pred_stacks:
            return []
        if len(pred_stacks) == 1:
            return list(pred_stacks[0])

        # Multiple predecessors: insert phi nodes for differing stack slots
        depth = min(len(s) for s in pred_stacks)
        merged: list[SSAValue] = []
        for i in range(depth):
            vals = [s[i] for s in pred_stacks]
            if all(v == vals[0] for v in vals):
                merged.append(vals[0])
            else:
                w = vals[0].width if hasattr(vals[0], "width") else 64
                phi = _fresh("phi_", w)
                phi_node = SSAInstr("PHI", phi, list(vals), w)
                # Insert phi at front of block (will be prepended)
                sblk.instrs.insert(0, phi_node)
                merged.append(phi)
        return merged

    # ------------------------------------------------------------------
    # Topological sort (Kahn's algorithm)
    # ------------------------------------------------------------------

    def _topo_sort(self, blocks: list[SSABlock]) -> list[SSABlock]:
        in_degree = {b.id: len(b.preds) for b in blocks}
        by_id     = {b.id: b for b in blocks}
        queue     = [b for b in blocks if in_degree[b.id] == 0]
        order: list[SSABlock] = []

        while queue:
            node = queue.pop(0)
            order.append(node)
            for succ in node.succs:
                in_degree[succ.id] -= 1
                if in_degree[succ.id] == 0:
                    queue.append(succ)

        # Append any remaining blocks (in case of cycles)
        seen = {b.id for b in order}
        for b in blocks:
            if b.id not in seen:
                order.append(b)

        return order
