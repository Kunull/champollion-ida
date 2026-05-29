"""
SemanticClassifier: maps a ContextDelta to a VInstrType.
HandlerDB: stores the classification results for all 256 handler indices.
"""
from __future__ import annotations
from dataclasses import dataclass, field
from typing import Optional

from .ir import VInstrType, VOperand, VOperandKind
from .abstract import (
    AbstractValue, Concrete, Symbolic, Expr, MemRegion, MemAccess,
)
from .symbolic import ContextDelta
from .utils import warn


# ------------------------------------------------------------------
# Classification result
# ------------------------------------------------------------------

@dataclass
class ClassifiedHandler:
    index:      int             # 0–255 handler table index
    handler_ea: int
    vtype:      VInstrType
    # For VPUSH_IMM*, the width in bytes of the immediate operand
    imm_size:   int = 0
    # For VPUSH_REG / VPOP_REG, the virtual register index
    reg_index:  int = 0
    # Total bytecode bytes consumed by this handler (after the index byte)
    bc_bytes:   int = 0
    # Width of the operation (8/16/32/64)
    op_width:   int = 64


# ------------------------------------------------------------------
# Classifier
# ------------------------------------------------------------------

class SemanticClassifier:
    """
    Inspects a ContextDelta and assigns a VInstrType.

    Matching is done by structural properties of the delta:
      - VSP delta (negative = push onto vstack, positive = pop)
      - VIP delta / bytecode bytes consumed
      - Which virtual registers were read / written
      - Memory access pattern (reads/writes to VSTACK vs VCONTEXT)

    Rules are checked in specificity order; the first match wins.
    """

    def classify(self, delta: ContextDelta, handler_idx: int, handler_ea: int) -> ClassifiedHandler:
        if not delta.reliable:
            return ClassifiedHandler(handler_idx, handler_ea, VInstrType.VUNKNOWN)

        if delta.is_vm_exit:
            return ClassifiedHandler(handler_idx, handler_ea, VInstrType.VEXIT)

        vsp   = delta.vsp_delta
        bc    = delta.bc_bytes_consumed
        reads = delta.vregs_read
        writ  = delta.vregs_written

        # VPUSH_IMM* — VSP decreases, bytecode bytes consumed > 0,
        #              no virtual register read, a write to vstack top
        if vsp is not None and vsp < 0 and bc > 0 and len(reads) == 0:
            push_width = -vsp * 8  # e.g. vsp=-8 → 64-bit push
            imm_size   = bc
            vtype = {
                1: VInstrType.VPUSH_IMM8,
                2: VInstrType.VPUSH_IMM16,
                4: VInstrType.VPUSH_IMM32,
                8: VInstrType.VPUSH_IMM64,
            }.get(imm_size, VInstrType.VUNKNOWN)
            return ClassifiedHandler(
                handler_idx, handler_ea, vtype,
                imm_size=imm_size, bc_bytes=bc, op_width=push_width,
            )

        # VPUSH_REG — VSP decreases, exactly 1 virtual register read, bc=0 or 1
        if vsp is not None and vsp < 0 and len(reads) == 1 and bc <= 2:
            reg = next(iter(reads))
            return ClassifiedHandler(
                handler_idx, handler_ea, VInstrType.VPUSH_REG,
                reg_index=reg, bc_bytes=bc, op_width=-vsp * 8,
            )

        # VPOP_REG — VSP increases (pop), exactly 1 virtual register written
        if vsp is not None and vsp > 0 and len(writ) == 1 and bc <= 2:
            reg = next(iter(writ))
            return ClassifiedHandler(
                handler_idx, handler_ea, VInstrType.VPOP_REG,
                reg_index=reg, bc_bytes=bc, op_width=vsp * 8,
            )

        # Binary stack operations (pop 2, push 1 → net vsp += size)
        if vsp is not None and vsp > 0 and len(reads) == 0 and len(writ) == 0:
            op_width = vsp * 8
            vtype = self._classify_binary_op(delta)
            if vtype != VInstrType.VUNKNOWN:
                return ClassifiedHandler(
                    handler_idx, handler_ea, vtype,
                    bc_bytes=bc, op_width=op_width,
                )

        # VNOT / VNEG — VSP unchanged, unary op on vstack top
        if vsp == 0 and len(reads) == 0 and len(writ) == 0 and bc == 0:
            vtype = self._classify_unary_op(delta)
            if vtype != VInstrType.VUNKNOWN:
                return ClassifiedHandler(handler_idx, handler_ea, vtype, bc_bytes=0)

        # VLOAD* — VSP unchanged, reads from NATIVE memory, bc = 0
        if vsp == 0 and self._has_native_read(delta) and bc == 0:
            width = self._load_width(delta)
            vtype = {
                8:  VInstrType.VLOAD8,
                16: VInstrType.VLOAD16,
                32: VInstrType.VLOAD32,
                64: VInstrType.VLOAD64,
            }.get(width, VInstrType.VLOAD64)
            return ClassifiedHandler(handler_idx, handler_ea, vtype, op_width=width)

        # VSTORE* — VSP increases by 2 slots (pop addr + pop val), bc = 0
        if vsp is not None and vsp >= 8 and self._has_native_write(delta) and bc == 0:
            width = self._store_width(delta)
            vtype = {
                8:  VInstrType.VSTORE8,
                16: VInstrType.VSTORE16,
                32: VInstrType.VSTORE32,
                64: VInstrType.VSTORE64,
            }.get(width, VInstrType.VSTORE64)
            return ClassifiedHandler(handler_idx, handler_ea, vtype, op_width=width)

        # VJMP — VSP increases, bc > 4 (target address from bytecode or vstack)
        if vsp is not None and vsp > 0 and bc >= 4:
            return ClassifiedHandler(
                handler_idx, handler_ea, VInstrType.VJMP, bc_bytes=bc,
            )

        # VJCC — VSP increases by 2 slots (pop flags + pop target), bc >= 4
        if vsp is not None and vsp >= 16 and bc >= 4:
            return ClassifiedHandler(
                handler_idx, handler_ea, VInstrType.VJCC, bc_bytes=bc,
            )

        # VRET / VEXIT — VSP changes to restore native context
        if delta.is_vm_exit or (vsp is not None and abs(vsp) >= 64):
            return ClassifiedHandler(handler_idx, handler_ea, VInstrType.VEXIT)

        # VNOP
        if vsp == 0 and bc == 0 and len(reads) == 0 and len(writ) == 0:
            if not delta.memory_accesses:
                return ClassifiedHandler(handler_idx, handler_ea, VInstrType.VNOP)

        return ClassifiedHandler(handler_idx, handler_ea, VInstrType.VUNKNOWN)

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _classify_binary_op(self, delta: ContextDelta) -> VInstrType:
        accs = delta.memory_accesses
        # Look at what computation happens on the two vstack values
        # Heuristic: use the memory access pattern and any hints from vregs
        reads  = [a for a in accs if a.region == MemRegion.VSTACK and a.is_read]
        writes = [a for a in accs if a.region == MemRegion.VSTACK and not a.is_read]

        # We expect: read slot[0], read slot[1], write slot[1] (result at top)
        if len(reads) >= 2 and len(writes) >= 1:
            # Can't distinguish ADD/SUB/etc. from delta alone without value tracking
            # Return ADD as the "default binary op" — refined in bytecode context
            return VInstrType.VADD

        return VInstrType.VUNKNOWN

    def _classify_unary_op(self, delta: ContextDelta) -> VInstrType:
        accs  = delta.memory_accesses
        reads  = [a for a in accs if a.region == MemRegion.VSTACK and a.is_read]
        writes = [a for a in accs if a.region == MemRegion.VSTACK and not a.is_read]
        if reads and writes:
            return VInstrType.VNOT   # default; will be refined
        return VInstrType.VUNKNOWN

    def _has_native_read(self, delta: ContextDelta) -> bool:
        return any(
            a.region == MemRegion.NATIVE and a.is_read
            for a in delta.memory_accesses
        )

    def _has_native_write(self, delta: ContextDelta) -> bool:
        return any(
            a.region == MemRegion.NATIVE and not a.is_read
            for a in delta.memory_accesses
        )

    def _load_width(self, delta: ContextDelta) -> int:
        for a in delta.memory_accesses:
            if a.region == MemRegion.NATIVE and a.is_read:
                return a.size * 8
        return 64

    def _store_width(self, delta: ContextDelta) -> int:
        for a in delta.memory_accesses:
            if a.region == MemRegion.NATIVE and not a.is_read:
                return a.size * 8
        return 64


# ------------------------------------------------------------------
# HandlerDB
# ------------------------------------------------------------------

class HandlerDB:
    """
    Stores classification results for all 256 handler table entries.
    Backed by HandlerCache for persistence between sessions.
    """

    def __init__(self) -> None:
        self._handlers: dict[int, ClassifiedHandler] = {}

    def store(self, result: ClassifiedHandler) -> None:
        self._handlers[result.index] = result

    def lookup(self, handler_idx: int) -> Optional[ClassifiedHandler]:
        return self._handlers.get(handler_idx)

    def all(self) -> list[ClassifiedHandler]:
        return sorted(self._handlers.values(), key=lambda h: h.index)

    def classified_count(self) -> int:
        return sum(1 for h in self._handlers.values()
                   if h.vtype != VInstrType.VUNKNOWN)

    def unknown_count(self) -> int:
        return sum(1 for h in self._handlers.values()
                   if h.vtype == VInstrType.VUNKNOWN)

    def coverage_pct(self) -> float:
        total = len(self._handlers)
        if total == 0:
            return 0.0
        return 100.0 * self.classified_count() / total

    def __repr__(self) -> str:
        lines = [f"HandlerDB: {self.classified_count()}/{len(self._handlers)} classified"]
        for h in self.all():
            lines.append(f"  [{h.index:3d}]  {h.handler_ea:#010x}  {h.vtype.value}")
        return "\n".join(lines)

    def load_from_cache(self, cache) -> None:
        from .ir import VInstrType as VIT
        for row in cache.all_handlers():
            h = ClassifiedHandler(
                index=row["handler_idx"],
                handler_ea=row["handler_ea"],
                vtype=VIT(row["vinstr_type"]),
                bc_bytes=row["bc_bytes"],
            )
            self._handlers[h.index] = h

    def save_to_cache(self, cache) -> None:
        for h in self._handlers.values():
            cache.store_handler(
                handler_ea=h.handler_ea,
                handler_idx=h.index,
                vinstr_type=h.vtype,
                operand_info={"reg": h.reg_index, "imm_size": h.imm_size},
                bc_bytes=h.bc_bytes,
            )
