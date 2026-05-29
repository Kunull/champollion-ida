"""
SymbolicExecutor: abstract-interprets normalized handler microcode to compute
the handler's effect on the virtual context (ContextDelta).
"""
from __future__ import annotations
from dataclasses import dataclass, field
from enum import Enum, auto
from typing import Optional
import z3

from .abstract import (
    AbstractContext, AbstractValue, AbstractMemory, MemRegion, MemAccess,
    Concrete, Symbolic, Expr, Op,
    abstract_binop, abstract_unop, abstract_zext, abstract_sext, abstract_trunc,
    to_z3, fresh_sym, make_initial_context,
    VCTX_VIP_OFFSET, VCTX_KEY_OFFSET, VCTX_FLAGS_OFFSET, NUM_VREGS,
)
from .microcode import iter_blocks, iter_instructions, topo_order
from .utils import HAS_IDA, warn

if HAS_IDA:
    import ida_hexrays as hr


class BranchOutcome(Enum):
    ALWAYS_TRUE  = auto()
    ALWAYS_FALSE = auto()
    CONDITIONAL  = auto()
    UNKNOWN      = auto()


@dataclass
class ContextDelta:
    """
    Observed change in abstract context after executing one handler.
    This is what SemanticClassifier uses to determine the VInstrType.
    """
    # Change in virtual stack pointer (negative = push, positive = pop)
    vsp_delta: Optional[int]              = None

    # How VIP changed (concrete = known byte count consumed)
    vip_delta: Optional[AbstractValue]    = None

    # Bytecode bytes consumed beyond the handler index byte
    bc_bytes_consumed: int                = 0

    # Virtual registers read by the handler
    vregs_read: set[int]                  = field(default_factory=set)

    # Virtual registers written (index → new abstract value)
    vregs_written: dict[int, AbstractValue] = field(default_factory=dict)

    # Memory access log (from AbstractMemory)
    memory_accesses: list[MemAccess]      = field(default_factory=list)

    # Key was consumed (VMProtect 3.x)
    key_consumed: bool                    = False

    # Handler is a VM exit (VEXIT)
    is_vm_exit: bool                      = False

    # Whether classification is reliable
    reliable: bool                        = True
    error:    str                         = ""


class SymbolicExecutor:
    """
    Executes normalized handler microcode symbolically.

    Inputs are the initial AbstractContext (symbolic virtual register values,
    symbolic VIP, symbolic VSP).  The executor steps through each microcode
    instruction, updating the context.  At the end it computes the
    ContextDelta by comparing entry and exit contexts.
    """

    MAX_ITERATIONS = 5    # for loops inside handlers (rare, due to obfuscation)
    Z3_TIMEOUT_MS  = 3000

    def __init__(self) -> None:
        self._z3_ctx = z3.Context()
        self._solver  = z3.Solver(ctx=self._z3_ctx)
        self._solver.set("timeout", self.Z3_TIMEOUT_MS)

    def execute(self, norm_handler) -> ContextDelta:
        """
        norm_handler: NormalizedHandler from MicrocodeNormalizer.
        Returns a ContextDelta.
        """
        if norm_handler.failed or norm_handler.mba is None:
            return ContextDelta(reliable=False, error=norm_handler.error_msg)

        ctx_in  = make_initial_context()
        ctx_out = self._run(norm_handler.mba, ctx_in.copy())
        return self._compute_delta(ctx_in, ctx_out)

    # ------------------------------------------------------------------
    # Abstract interpretation loop
    # ------------------------------------------------------------------

    def _run(self, mba, ctx: AbstractContext) -> AbstractContext:
        if not HAS_IDA:
            return ctx

        blocks = topo_order(mba)
        for blk in blocks:
            for insn in iter_instructions(blk):
                ctx = self._step(insn, ctx)
        return ctx

    def _step(self, insn, ctx: AbstractContext) -> AbstractContext:
        if not HAS_IDA:
            return ctx

        op = insn.opcode

        # --- Data movement ---
        if op == hr.m_mov:
            val = self._eval_operand(insn.l, ctx)
            return self._assign(insn.d, val, ctx)

        # --- Arithmetic ---
        if op == hr.m_add:
            l = self._eval_operand(insn.l, ctx)
            r = self._eval_operand(insn.r, ctx)
            return self._assign(insn.d, abstract_binop(Op.ADD, l, r, insn.d.size * 8), ctx)

        if op == hr.m_sub:
            l = self._eval_operand(insn.l, ctx)
            r = self._eval_operand(insn.r, ctx)
            return self._assign(insn.d, abstract_binop(Op.SUB, l, r, insn.d.size * 8), ctx)

        if op == hr.m_mul or op == hr.m_mulu:
            l = self._eval_operand(insn.l, ctx)
            r = self._eval_operand(insn.r, ctx)
            return self._assign(insn.d, abstract_binop(Op.MUL, l, r, insn.d.size * 8), ctx)

        if op == hr.m_neg:
            v = self._eval_operand(insn.l, ctx)
            return self._assign(insn.d, abstract_unop(Op.NEG, v, insn.d.size * 8), ctx)

        # --- Bitwise ---
        if op == hr.m_and:
            l = self._eval_operand(insn.l, ctx)
            r = self._eval_operand(insn.r, ctx)
            return self._assign(insn.d, abstract_binop(Op.AND, l, r, insn.d.size * 8), ctx)

        if op == hr.m_or:
            l = self._eval_operand(insn.l, ctx)
            r = self._eval_operand(insn.r, ctx)
            return self._assign(insn.d, abstract_binop(Op.OR, l, r, insn.d.size * 8), ctx)

        if op == hr.m_xor:
            l = self._eval_operand(insn.l, ctx)
            r = self._eval_operand(insn.r, ctx)
            return self._assign(insn.d, abstract_binop(Op.XOR, l, r, insn.d.size * 8), ctx)

        if op == hr.m_bnot:
            v = self._eval_operand(insn.l, ctx)
            return self._assign(insn.d, abstract_unop(Op.NOT, v, insn.d.size * 8), ctx)

        # --- Shifts ---
        if op == hr.m_shl:
            l = self._eval_operand(insn.l, ctx)
            r = self._eval_operand(insn.r, ctx)
            return self._assign(insn.d, abstract_binop(Op.SHL, l, r, insn.d.size * 8), ctx)

        if op == hr.m_shr:
            l = self._eval_operand(insn.l, ctx)
            r = self._eval_operand(insn.r, ctx)
            return self._assign(insn.d, abstract_binop(Op.SHR, l, r, insn.d.size * 8), ctx)

        if op == hr.m_sar:
            l = self._eval_operand(insn.l, ctx)
            r = self._eval_operand(insn.r, ctx)
            return self._assign(insn.d, abstract_binop(Op.SAR, l, r, insn.d.size * 8), ctx)

        # --- Width changes ---
        if op == hr.m_xdu:  # zero-extend
            v = self._eval_operand(insn.l, ctx)
            return self._assign(insn.d, abstract_zext(v, insn.d.size * 8), ctx)

        if op == hr.m_xds:  # sign-extend
            v = self._eval_operand(insn.l, ctx)
            return self._assign(insn.d, abstract_sext(v, insn.l.size * 8, insn.d.size * 8), ctx)

        if op == hr.m_low:  # truncate (low N bytes)
            v = self._eval_operand(insn.l, ctx)
            return self._assign(insn.d, abstract_trunc(v, insn.d.size * 8), ctx)

        # --- Memory ---
        if op == hr.m_ldx:  # load
            addr = self._eval_operand(insn.r, ctx)
            val  = ctx.memory.load(addr, insn.d.size)
            return self._assign(insn.d, val, ctx)

        if op == hr.m_stx:  # store
            addr = self._eval_operand(insn.d, ctx)
            val  = self._eval_operand(insn.l, ctx)
            ctx.memory.store(addr, val, insn.l.size)
            return ctx

        # --- Conditionals (resolve via Z3) ---
        if op == hr.m_jcnd:
            cond = self._eval_operand(insn.l, ctx)
            outcome = self._resolve_branch(cond)
            if outcome == BranchOutcome.ALWAYS_FALSE:
                # Skip the branch; continue fall-through (already done by topo order)
                pass
            # We don't follow actual branches — topo order handles reachability
            return ctx

        if op in (hr.m_goto, hr.m_ijmp):
            return ctx  # handled by block traversal order

        if op in (hr.m_ret, hr.m_nop):
            return ctx

        # Unknown opcode — treat as opaque, continue
        return ctx

    # ------------------------------------------------------------------
    # Operand evaluation
    # ------------------------------------------------------------------

    def _eval_operand(self, op, ctx: AbstractContext) -> AbstractValue:
        if not HAS_IDA or op is None:
            return fresh_sym(64, "unk")

        if op.t == hr.mop_n:   # integer constant
            return Concrete(op.nnn.value, op.size * 8)

        if op.t == hr.mop_r:   # register
            return ctx.get_reg(op.r, op.size)

        if op.t == hr.mop_v:   # global variable / address
            return Concrete(op.g, 64)

        if op.t == hr.mop_d:   # result of a sub-instruction
            # Recursively evaluate the sub-instruction result
            sub = op.d
            if sub is not None:
                return self._eval_operand(sub.d, ctx)
            return fresh_sym(op.size * 8, "sub")

        if op.t == hr.mop_S:   # stack variable
            offset = Concrete(op.s.off, 64)
            return ctx.memory.load(
                Expr(Op.ADD, (Symbolic("vsp", 64), offset), 64),
                op.size,
            )

        if op.t == hr.mop_l:   # local variable / lvar
            return fresh_sym(op.size * 8, "lvar")

        return fresh_sym(op.size * 8, "unk")

    def _assign(self, dst, val: AbstractValue, ctx: AbstractContext) -> AbstractContext:
        if not HAS_IDA or dst is None:
            return ctx

        if dst.t == hr.mop_r:
            ctx.set_reg(dst.r, val)

        elif dst.t == hr.mop_S:
            offset = Concrete(dst.s.off, 64)
            addr   = Expr(Op.ADD, (Symbolic("vsp", 64), offset), 64)
            ctx.memory.store(addr, val, dst.size)

        return ctx

    # ------------------------------------------------------------------
    # Branch resolution via Z3
    # ------------------------------------------------------------------

    def _resolve_branch(self, cond: AbstractValue) -> BranchOutcome:
        if isinstance(cond, Concrete):
            return BranchOutcome.ALWAYS_TRUE if cond.masked() else BranchOutcome.ALWAYS_FALSE

        try:
            z3_cond = to_z3(cond, self._z3_ctx)

            # Check if always true (negation is unsat)
            self._solver.push()
            self._solver.add(z3.Not(z3_cond))
            r = self._solver.check()
            self._solver.pop()
            if r == z3.unsat:
                return BranchOutcome.ALWAYS_TRUE

            # Check if always false
            self._solver.push()
            self._solver.add(z3_cond)
            r2 = self._solver.check()
            self._solver.pop()
            if r2 == z3.unsat:
                return BranchOutcome.ALWAYS_FALSE

        except Exception:
            return BranchOutcome.UNKNOWN

        return BranchOutcome.CONDITIONAL

    # ------------------------------------------------------------------
    # Delta computation
    # ------------------------------------------------------------------

    def _compute_delta(
        self,
        ctx_in: AbstractContext,
        ctx_out: AbstractContext,
    ) -> ContextDelta:
        delta = ContextDelta()
        delta.memory_accesses = ctx_out.memory.accesses

        # VSP delta: compare symbolic VSP names
        # If ctx_out.vsp is Concrete relative to ctx_in.vsp, we know the delta
        vsp_in_name  = getattr(ctx_in.vsp, "name", None)
        vsp_out      = ctx_out.vsp
        if isinstance(vsp_out, Concrete):
            delta.vsp_delta = vsp_out.masked()
        elif isinstance(vsp_out, Expr) and vsp_out.op == Op.ADD:
            l, r = vsp_out.args
            if isinstance(l, Symbolic) and l.name == vsp_in_name and isinstance(r, Concrete):
                delta.vsp_delta = r.masked() if r.masked() < 0x8000000000000000 else r.masked() - (1 << 64)
            elif isinstance(r, Symbolic) and r.name == vsp_in_name and isinstance(l, Concrete):
                delta.vsp_delta = l.masked() if l.masked() < 0x8000000000000000 else l.masked() - (1 << 64)
        elif isinstance(vsp_out, Expr) and vsp_out.op == Op.SUB:
            l, r = vsp_out.args
            if isinstance(l, Symbolic) and l.name == vsp_in_name and isinstance(r, Concrete):
                delta.vsp_delta = -(r.masked())

        # VIP delta
        vip_in_name = getattr(ctx_in.vip, "name", None)
        vip_out     = ctx_out.vip
        if isinstance(vip_out, Expr) and vip_out.op == Op.ADD:
            l, r = vip_out.args
            if isinstance(l, Symbolic) and l.name == vip_in_name and isinstance(r, Concrete):
                delta.vip_delta     = vip_out
                delta.bc_bytes_consumed = r.masked()
            elif isinstance(r, Symbolic) and r.name == vip_in_name and isinstance(l, Concrete):
                delta.vip_delta     = vip_out
                delta.bc_bytes_consumed = l.masked()
        elif isinstance(vip_out, Concrete):
            delta.vip_delta = vip_out

        # Virtual registers read / written
        for i in range(NUM_VREGS):
            in_val  = ctx_in.vregs[i]
            out_val = ctx_out.vregs[i]
            in_name  = getattr(in_val,  "name", None)
            out_name = getattr(out_val, "name", None)
            if in_name != out_name or type(in_val) != type(out_val):
                delta.vregs_written[i] = out_val
            # Check if the input was read by looking at memory accesses
            for acc in ctx_out.memory.accesses:
                if acc.region == MemRegion.VCONTEXT and acc.is_read:
                    slot_offset = i * 8
                    if isinstance(acc.offset, Concrete) and acc.offset.masked() == slot_offset:
                        delta.vregs_read.add(i)
                        break

        # Key consumption (VMProtect 3.x)
        key_in_name = getattr(ctx_in.key, "name", None)
        key_out     = ctx_out.key
        if getattr(key_out, "name", None) != key_in_name:
            delta.key_consumed = True

        # VM exit detection: look for VEXIT-like instruction (pops all regs back)
        if len(delta.vregs_written) >= 8:
            delta.is_vm_exit = True

        return delta
