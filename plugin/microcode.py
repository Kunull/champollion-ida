"""
MicrocodeNormalizer: lift a handler's instruction range to IDA microcode at
MMAT_GLBOPT2, then apply additional normalization passes to strip obfuscation.
"""
from __future__ import annotations
from dataclasses import dataclass
from typing import Optional

from .utils import HAS_IDA, require_ida, warn, info

if HAS_IDA:
    import ida_hexrays
    import ida_range
    import ida_funcs


# Maturity level: after global optimization, before register allocation.
# At this point IDA has already folded constants and simplified many
# opaque predicates, leaving the semantic core of the handler.
TARGET_MATURITY = None  # set at runtime if HAS_IDA


def _set_maturity() -> None:
    global TARGET_MATURITY
    if HAS_IDA:
        TARGET_MATURITY = ida_hexrays.MMAT_GLBOPT2


@dataclass
class NormalizedHandler:
    """Result of normalizing a single handler."""
    handler_ea:   int
    handler_end:  int
    mba:          object   # ida_hexrays.mba_t  (typed as object for non-IDA envs)
    insn_count:   int
    failed:       bool = False
    error_msg:    str  = ""


class MicrocodeNormalizer:
    """
    Generates and normalizes IDA microcode for a VMProtect handler.

    The normalization sequence:
      1. gen_microcode at MMAT_GLBOPT2
         - IDA performs constant propagation, dead code elimination,
           copy propagation, and opaque predicate folding internally
      2. Additional dead store elimination pass
      3. Unused-result pruning
    """

    def __init__(self) -> None:
        _set_maturity()

    def normalize(self, handler_ea: int, handler_end: int) -> NormalizedHandler:
        require_ida()

        mbr = ida_hexrays.mba_ranges_t()
        mbr.ranges.push_back(ida_range.range_t(handler_ea, handler_end))

        hf = ida_hexrays.hexrays_failure_t()

        try:
            mba = ida_hexrays.gen_microcode(
                mbr,
                hf,
                None,
                ida_hexrays.DECOMP_NO_WAIT | ida_hexrays.DECOMP_NO_CACHE,
                TARGET_MATURITY,
            )
        except Exception as exc:
            return NormalizedHandler(
                handler_ea=handler_ea,
                handler_end=handler_end,
                mba=None,
                insn_count=0,
                failed=True,
                error_msg=str(exc),
            )

        if mba is None:
            return NormalizedHandler(
                handler_ea=handler_ea,
                handler_end=handler_end,
                mba=None,
                insn_count=0,
                failed=True,
                error_msg=str(hf),
            )

        self._prune_dead_stores(mba)
        count = self._count_instructions(mba)

        return NormalizedHandler(
            handler_ea=handler_ea,
            handler_end=handler_end,
            mba=mba,
            insn_count=count,
        )

    # ------------------------------------------------------------------
    # Normalization passes
    # ------------------------------------------------------------------

    def _prune_dead_stores(self, mba) -> None:
        """
        Remove stores whose destination is never subsequently read.
        IDA's own pass may miss stores to local variables that are only
        used as junk computation sinks.
        """
        try:
            # Collect all operands that are read anywhere in the microcode
            reads: set[int] = set()
            for i in range(mba.qty):
                blk = mba.get_mblock(i)
                insn = blk.head
                while insn:
                    self._collect_reads(insn, reads)
                    insn = insn.next

            # Remove stores whose destination register is never read
            for i in range(mba.qty):
                blk = mba.get_mblock(i)
                insn = blk.head
                while insn:
                    nxt = insn.next
                    if self._is_dead_store(insn, reads):
                        blk.remove_from_block(insn)
                    insn = nxt
        except Exception:
            pass  # normalization is best-effort

    def _collect_reads(self, insn, reads: set[int]) -> None:
        if not HAS_IDA:
            return
        for op in (insn.l, insn.r):
            if op and op.t == ida_hexrays.mop_r:
                reads.add(op.r)

    def _is_dead_store(self, insn, reads: set[int]) -> bool:
        if not HAS_IDA:
            return False
        # Only consider MOV/copy-like instructions with a register destination
        if insn.opcode != ida_hexrays.m_mov:
            return False
        d = insn.d
        if d and d.t == ida_hexrays.mop_r:
            return d.r not in reads
        return False

    def _count_instructions(self, mba) -> int:
        total = 0
        for i in range(mba.qty):
            blk = mba.get_mblock(i)
            insn = blk.head
            while insn:
                total += 1
                insn = insn.next
        return total


# ------------------------------------------------------------------
# Microcode block/instruction iterators (used by SymbolicExecutor)
# ------------------------------------------------------------------

def iter_blocks(mba):
    """Yield mblock_t in index order."""
    for i in range(mba.qty):
        yield mba.get_mblock(i)


def iter_instructions(blk):
    """Yield minsn_t in sequential order within a block."""
    insn = blk.head
    while insn:
        yield insn
        insn = insn.next


def topo_order(mba) -> list:
    """Return mblock_t list in approximate topological order (entry block first)."""
    blocks = list(iter_blocks(mba))
    if not blocks:
        return []
    # Simple BFS from block 0
    visited = []
    seen    = set()
    queue   = [blocks[0]]
    while queue:
        blk = queue.pop(0)
        bid = blk.serial
        if bid in seen:
            continue
        seen.add(bid)
        visited.append(blk)
        for succ_serial in _block_succs(blk, mba):
            succ = mba.get_mblock(succ_serial)
            if succ and succ.serial not in seen:
                queue.append(succ)
    # Append any blocks not reachable from entry (dead code left by normalizer)
    for blk in blocks:
        if blk.serial not in seen:
            visited.append(blk)
    return visited


def _block_succs(blk, mba) -> list[int]:
    if not HAS_IDA:
        return []
    succs = []
    try:
        for i in range(blk.nsucc()):
            succs.append(blk.succ(i))
    except Exception:
        pass
    return succs
