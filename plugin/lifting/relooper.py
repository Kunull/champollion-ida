"""
CFGStructurer: implements the Relooper algorithm to recover structured
control flow (if/else, while loops) from an arbitrary CFG.

Reference: "Emscripten: An LLVM-to-JavaScript Compiler" (Zakai 2011)
"""
from __future__ import annotations
from dataclasses import dataclass, field
from typing import Optional, Union
from .native import IRFunction, IRStmt, IRAssign, IRStore, IRGoto, IRIf, IRReturn, IRLabel, IRConst, IRVar


# ------------------------------------------------------------------
# Structured block types
# ------------------------------------------------------------------

@dataclass
class SimpleBlock:
    """A single basic block with no branching."""
    label:  str
    stmts:  list[IRStmt]
    orig_id: int = 0


@dataclass
class LoopBlock:
    """A while/do-while loop."""
    header:  "StructuredBlock"
    body:    "StructuredBlock"
    exit:    Optional["StructuredBlock"]


@dataclass
class MultipleBlock:
    """An if/else or switch."""
    cond:      IRStmt   # the IRIf that caused the split
    true_blk:  "StructuredBlock"
    false_blk: Optional["StructuredBlock"]
    next_blk:  Optional["StructuredBlock"]


@dataclass
class SequenceBlock:
    """A linear sequence of structured blocks."""
    items: list["StructuredBlock"]


StructuredBlock = Union[SimpleBlock, LoopBlock, MultipleBlock, SequenceBlock]


# ------------------------------------------------------------------
# C code emitter for structured blocks
# ------------------------------------------------------------------

def emit_c(blk: StructuredBlock, indent: int = 0) -> str:
    pad = "  " * indent
    lines: list[str] = []

    if isinstance(blk, SimpleBlock):
        for stmt in blk.stmts:
            if isinstance(stmt, IRLabel):
                continue   # labels are implicit in structured output
            lines.append(f"{pad}{stmt!r}")

    elif isinstance(blk, SequenceBlock):
        for item in blk.items:
            lines.append(emit_c(item, indent))

    elif isinstance(blk, LoopBlock):
        lines.append(f"{pad}while (1) {{")
        lines.append(emit_c(blk.header, indent + 1))
        lines.append(emit_c(blk.body, indent + 1))
        lines.append(f"{pad}}}")
        if blk.exit:
            lines.append(emit_c(blk.exit, indent))

    elif isinstance(blk, MultipleBlock):
        cond_repr = repr(blk.cond)
        # Extract condition from IRIf
        if isinstance(blk.cond, IRIf):
            cond_repr = repr(blk.cond.cond)
        lines.append(f"{pad}if ({cond_repr}) {{")
        lines.append(emit_c(blk.true_blk, indent + 1))
        if blk.false_blk:
            lines.append(f"{pad}}} else {{")
            lines.append(emit_c(blk.false_blk, indent + 1))
        lines.append(f"{pad}}}")
        if blk.next_blk:
            lines.append(emit_c(blk.next_blk, indent))

    return "\n".join(lines)


# ------------------------------------------------------------------
# CFGStructurer
# ------------------------------------------------------------------

class _Block:
    """Internal node used during Relooper computation."""
    def __init__(self, id: int, stmts: list[IRStmt]) -> None:
        self.id    = id
        self.stmts = stmts
        self.preds: list[_Block] = []
        self.succs: list[_Block] = []
        self.dom_by: Optional[_Block] = None  # immediate dominator

    def branch_cond(self) -> Optional[IRStmt]:
        for s in self.stmts:
            if isinstance(s, IRIf):
                return s
        return None

    def __repr__(self) -> str:
        return f"_Block({self.id})"


class CFGStructurer:
    """
    Converts an IRFunction (flat with labels/gotos) into a StructuredBlock tree.
    """

    def structure(self, ir_func: IRFunction) -> StructuredBlock:
        blocks = self._parse_blocks(ir_func)
        if not blocks:
            return SimpleBlock("entry", ir_func.stmts)

        self._compute_dominators(blocks)
        root = self._reloop(list(blocks.values()), blocks[0] if 0 in blocks else next(iter(blocks.values())))
        return root

    # ------------------------------------------------------------------
    # Parse flat IRFunction into _Blocks
    # ------------------------------------------------------------------

    def _parse_blocks(self, ir_func: IRFunction) -> dict[int, _Block]:
        blocks: dict[int, _Block] = {}
        current_id   = -1
        current_stmts: list[IRStmt] = []
        label_to_id: dict[str, int] = {}
        blk_id = 0

        for stmt in ir_func.stmts:
            if isinstance(stmt, IRLabel):
                if current_id >= 0:
                    blocks[current_id] = _Block(current_id, current_stmts)
                current_id    = blk_id
                current_stmts = []
                label_to_id[stmt.name] = blk_id
                blk_id += 1
            else:
                current_stmts.append(stmt)

        if current_id >= 0:
            blocks[current_id] = _Block(current_id, current_stmts)

        # Resolve gotos → edges
        for blk in blocks.values():
            for stmt in blk.stmts:
                if isinstance(stmt, IRGoto):
                    tgt_id = label_to_id.get(stmt.target_label)
                    if tgt_id is not None and tgt_id in blocks:
                        blk.succs.append(blocks[tgt_id])
                        blocks[tgt_id].preds.append(blk)
                elif isinstance(stmt, IRIf):
                    for lbl in (stmt.true_label, stmt.else_label):
                        tgt_id = label_to_id.get(lbl)
                        if tgt_id is not None and tgt_id in blocks:
                            blk.succs.append(blocks[tgt_id])
                            blocks[tgt_id].preds.append(blk)

        return blocks

    # ------------------------------------------------------------------
    # Dominator computation (simple iterative algorithm)
    # ------------------------------------------------------------------

    def _compute_dominators(self, blocks: dict[int, _Block]) -> None:
        if not blocks:
            return
        entry = blocks[min(blocks)]
        dom: dict[int, set[int]] = {}
        all_ids = set(blocks)

        for blk in blocks.values():
            dom[blk.id] = all_ids.copy()
        dom[entry.id] = {entry.id}

        changed = True
        while changed:
            changed = False
            for blk in blocks.values():
                if blk is entry:
                    continue
                pred_doms = [dom[p.id] for p in blk.preds if p.id in dom]
                if not pred_doms:
                    continue
                new_dom = set.intersection(*pred_doms) | {blk.id}
                if new_dom != dom[blk.id]:
                    dom[blk.id] = new_dom
                    changed = True

    # ------------------------------------------------------------------
    # Relooper
    # ------------------------------------------------------------------

    def _reloop(
        self,
        blocks: list[_Block],
        entry: _Block,
    ) -> StructuredBlock:
        if not blocks:
            return SimpleBlock("empty", [])

        if len(blocks) == 1:
            return SimpleBlock(f"blk_{blocks[0].id}", blocks[0].stmts, blocks[0].id)

        # Detect back-edges (loops) using DFS
        loops = self._find_loops(blocks, entry)

        if loops:
            header, body_set = loops[0]
            body_blocks  = [b for b in blocks if b in body_set]
            outer_blocks = [b for b in blocks if b not in body_set and b is not header]

            header_struct = SimpleBlock(f"blk_{header.id}", header.stmts, header.id)
            body_struct   = self._reloop(body_blocks, body_blocks[0]) if body_blocks else SimpleBlock("empty", [])
            exit_block    = self._find_loop_exit(header, body_set, blocks)
            exit_struct   = self._reloop(outer_blocks, exit_block) if outer_blocks and exit_block else None

            return LoopBlock(header=header_struct, body=body_struct, exit=exit_struct)

        # Acyclic: structure as if/else or sequence
        cond = entry.branch_cond()
        if cond and len(entry.succs) == 2:
            true_blk, false_blk = entry.succs[0], entry.succs[1]
            # Find merge point (first block dominated by entry but reachable from both branches)
            merge = self._find_merge(entry, true_blk, false_blk, blocks)

            true_blocks  = self._reachable_before(true_blk, merge, set(blocks))
            false_blocks = self._reachable_before(false_blk, merge, set(blocks))
            rest_blocks  = [b for b in blocks
                            if b not in true_blocks and b not in false_blocks and b is not entry]

            header_stmts = [s for s in entry.stmts if not isinstance(s, IRIf)]
            header_struct = SimpleBlock(f"blk_{entry.id}", header_stmts, entry.id)

            true_struct  = self._reloop(true_blocks, true_blk) if true_blocks else SimpleBlock("empty", [])
            false_struct = self._reloop(false_blocks, false_blk) if false_blocks else None
            next_struct  = self._reloop(rest_blocks, merge) if rest_blocks and merge else None

            multi = MultipleBlock(
                cond=cond,
                true_blk=true_struct,
                false_blk=false_struct,
                next_blk=next_struct,
            )
            if header_stmts:
                return SequenceBlock([header_struct, multi])
            return multi

        # Linear sequence: entry → successor
        entry_struct = SimpleBlock(f"blk_{entry.id}", entry.stmts, entry.id)
        rest = [b for b in blocks if b is not entry]
        if not rest:
            return entry_struct
        next_entry = entry.succs[0] if entry.succs else rest[0]
        return SequenceBlock([entry_struct, self._reloop(rest, next_entry)])

    def _find_loops(
        self,
        blocks: list[_Block],
        entry: _Block,
    ) -> list[tuple[_Block, set[_Block]]]:
        visited: set[int] = set()
        stack:   set[int] = set()
        loops:   list[tuple[_Block, set[_Block]]] = []

        def dfs(b: _Block) -> None:
            visited.add(b.id)
            stack.add(b.id)
            for succ in b.succs:
                if succ not in [x for x in blocks]:
                    continue
                if succ.id not in visited:
                    dfs(succ)
                elif succ.id in stack:
                    # Back-edge: succ is the loop header
                    body = self._collect_loop_body(succ, b, set(blocks))
                    loops.append((succ, body))
            stack.discard(b.id)

        dfs(entry)
        return loops

    def _collect_loop_body(
        self,
        header: _Block,
        back_edge_src: _Block,
        all_blocks: set[_Block],
    ) -> set[_Block]:
        body: set[_Block] = set()
        work  = [back_edge_src]
        while work:
            b = work.pop()
            if b in body or b is header:
                continue
            body.add(b)
            for pred in b.preds:
                if pred in all_blocks:
                    work.append(pred)
        return body

    def _find_loop_exit(
        self,
        header: _Block,
        body: set[_Block],
        all_blocks: list[_Block],
    ) -> Optional[_Block]:
        for b in body | {header}:
            for succ in b.succs:
                if succ not in body and succ is not header:
                    return succ
        return None

    def _find_merge(
        self,
        branch: _Block,
        true_blk: _Block,
        false_blk: _Block,
        blocks: list[_Block],
    ) -> Optional[_Block]:
        true_reach  = self._all_reachable(true_blk, set(blocks))
        false_reach = self._all_reachable(false_blk, set(blocks))
        common = true_reach & false_reach
        if not common:
            return None
        # Return the common block with the smallest depth (earliest in topo order)
        block_order = {b.id: i for i, b in enumerate(blocks)}
        return min(common, key=lambda b: block_order.get(b.id, 9999))

    def _all_reachable(self, start: _Block, all_blocks: set[_Block]) -> set[_Block]:
        visited: set[_Block] = set()
        queue = [start]
        while queue:
            b = queue.pop()
            if b in visited:
                continue
            visited.add(b)
            for s in b.succs:
                if s in all_blocks:
                    queue.append(s)
        return visited

    def _reachable_before(
        self,
        start: _Block,
        stop: Optional[_Block],
        all_blocks: set[_Block],
    ) -> list[_Block]:
        visited: list[_Block] = []
        seen: set[int]        = set()
        queue = [start]
        while queue:
            b = queue.pop(0)
            if b.id in seen or b is stop:
                continue
            seen.add(b.id)
            visited.append(b)
            for s in b.succs:
                if s in all_blocks:
                    queue.append(s)
        return visited
