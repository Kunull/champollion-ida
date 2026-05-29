"""
BytecodeDecoder: walks the VM bytecode stream and produces VInstrs.
CFGReconstructor: builds a VirtualCFG from the decoded instruction list.
"""
from __future__ import annotations
from dataclasses import dataclass
from typing import Optional

from .ir import (
    VInstr, VInstrType, VOperand, VOperandKind,
    VBasicBlock, VirtualCFG, VProgram,
    VMVersion, VMLayout,
)
from .classifier import HandlerDB, ClassifiedHandler
from .utils import HAS_IDA, read_byte, read_word, read_dword, read_qword, warn, info

# Maximum bytecode instructions to decode before giving up
MAX_INSTRS = 4096
# Maximum size for a single bytecode stream
MAX_BC_SIZE = 1 << 20  # 1 MB


class BytecodeDecoder:
    """
    Walks the VM bytecode starting at bytecode_start_ea.
    Uses HandlerDB to resolve each handler index → VInstrType + operand size.
    Handles VMProtect 2.x (no key) and 3.x (rolling XOR key).
    """

    def __init__(self, handler_db: HandlerDB, layout: VMLayout) -> None:
        self._db      = handler_db
        self._layout  = layout
        self._version = layout.version

    def decode(self, bytecode_start_ea: int) -> list[VInstr]:
        if not HAS_IDA:
            return []

        instrs:  list[VInstr] = []
        visited: set[int]     = set()
        key = 0
        vip = bytecode_start_ea

        for _ in range(MAX_INSTRS):
            if vip in visited:
                warn(f"BytecodeDecoder: loop detected at {vip:#x}, stopping")
                break
            visited.add(vip)

            bc_start = vip

            # Read handler index byte
            raw = read_byte(vip)
            vip += 1

            # Decrypt index for VMProtect 3.x
            if self._version == VMVersion.V3:
                handler_idx = raw ^ key
                key = read_byte(vip)
                vip += 1
            else:
                handler_idx = raw & 0xFF

            handler_idx &= 0xFF
            classified = self._db.lookup(handler_idx)

            if classified is None:
                instr = VInstr(
                    type=VInstrType.VUNKNOWN,
                    bytecode_ea=bc_start,
                    handler_ea=self._layout.handler_addrs[handler_idx]
                               if handler_idx < len(self._layout.handler_addrs) else 0,
                    bc_size=1,
                )
                instrs.append(instr)
                vip += 1
                continue

            # Decode operands from bytecode based on handler type
            operands, extra_bytes = self._decode_operands(classified, vip)
            vip += extra_bytes

            instr = VInstr(
                type=classified.vtype,
                operands=operands,
                bytecode_ea=bc_start,
                handler_ea=classified.handler_ea,
                bc_size=(vip - bc_start),
                width=classified.op_width,
            )
            instrs.append(instr)

            # Stop at VM exit / return
            if classified.vtype in (VInstrType.VRET, VInstrType.VEXIT):
                break

            # For VJMP, follow the jump target (non-conditional)
            if classified.vtype == VInstrType.VJMP and operands:
                target_ea = operands[0].value
                if target_ea != vip and 0 < target_ea < 0xFFFFFFFFFFFFFFFF:
                    vip = target_ea

        info(f"BytecodeDecoder: decoded {len(instrs)} virtual instructions")
        return instrs

    # ------------------------------------------------------------------
    # Operand decoding
    # ------------------------------------------------------------------

    def _decode_operands(
        self,
        classified: ClassifiedHandler,
        vip: int,
    ) -> tuple[list[VOperand], int]:
        vtype = classified.vtype
        ops: list[VOperand] = []
        consumed = 0

        # IMM push: read the immediate from bytecode
        if vtype in (VInstrType.VPUSH_IMM8, VInstrType.VPUSH_IMM16,
                     VInstrType.VPUSH_IMM32, VInstrType.VPUSH_IMM64):
            size = {
                VInstrType.VPUSH_IMM8:  1,
                VInstrType.VPUSH_IMM16: 2,
                VInstrType.VPUSH_IMM32: 4,
                VInstrType.VPUSH_IMM64: 8,
            }[vtype]
            imm = self._read_imm(vip, size)
            ops.append(VOperand(VOperandKind.IMM, imm, size * 8))
            consumed = size

        # REG push/pop: read register index from bytecode
        elif vtype in (VInstrType.VPUSH_REG, VInstrType.VPOP_REG):
            if classified.bc_bytes > 0:
                reg_idx = read_byte(vip) & 0xF
                consumed = classified.bc_bytes
            else:
                reg_idx = classified.reg_index
            ops.append(VOperand(VOperandKind.VREG, reg_idx, classified.op_width))

        # Jump: read target address from bytecode
        elif vtype in (VInstrType.VJMP, VInstrType.VJCC):
            if classified.bc_bytes >= 4:
                target = self._read_imm(vip, classified.bc_bytes)
                ops.append(VOperand(VOperandKind.IMM, target, classified.bc_bytes * 8))
                consumed = classified.bc_bytes

        return ops, consumed

    def _read_imm(self, ea: int, size: int) -> int:
        if size == 1:
            return read_byte(ea)
        if size == 2:
            return read_word(ea)
        if size == 4:
            return read_dword(ea)
        if size == 8:
            return read_qword(ea)
        return 0


# ------------------------------------------------------------------
# CFGReconstructor
# ------------------------------------------------------------------

class CFGReconstructor:
    """
    Builds a VirtualCFG from a flat list of VInstrs.

    Algorithm:
      1. Collect all branch targets (VJMP/VJCC operands)
      2. Split the instruction list at every branch target → basic blocks
      3. Add edges based on terminators
    """

    def build(self, instrs: list[VInstr]) -> VirtualCFG:
        if not instrs:
            return VirtualCFG()

        targets = self._collect_targets(instrs)
        blocks  = self._split_into_blocks(instrs, targets)
        cfg     = VirtualCFG(blocks=blocks, entry=blocks[0] if blocks else None)

        self._add_edges(cfg)
        info(f"CFGReconstructor: {len(blocks)} blocks, {self._count_edges(cfg)} edges")
        return cfg

    # ------------------------------------------------------------------

    def _collect_targets(self, instrs: list[VInstr]) -> set[int]:
        targets: set[int] = set()
        for instr in instrs:
            if instr.type in (VInstrType.VJMP, VInstrType.VJCC) and instr.operands:
                targets.add(instr.operands[0].value)
        return targets

    def _split_into_blocks(
        self,
        instrs: list[VInstr],
        targets: set[int],
    ) -> list[VBasicBlock]:
        blocks: list[VBasicBlock] = []
        current: list[VInstr]     = []
        block_id = 0

        for instr in instrs:
            # Start a new block if this EA is a branch target
            if instr.bytecode_ea in targets and current:
                blk = VBasicBlock(id=block_id, instrs=current, start_ea=current[0].bytecode_ea)
                blocks.append(blk)
                block_id += 1
                current = []

            current.append(instr)

            # End block at any terminator
            if instr.type in (VInstrType.VJMP, VInstrType.VJCC,
                               VInstrType.VRET, VInstrType.VEXIT):
                blk = VBasicBlock(id=block_id, instrs=current, start_ea=current[0].bytecode_ea)
                blocks.append(blk)
                block_id += 1
                current = []

        if current:
            blk = VBasicBlock(id=block_id, instrs=current, start_ea=current[0].bytecode_ea)
            blocks.append(blk)

        return blocks

    def _add_edges(self, cfg: VirtualCFG) -> None:
        for i, blk in enumerate(cfg.blocks):
            last = blk.last()
            if last is None:
                continue

            if last.type == VInstrType.VJMP:
                target_ea = last.operands[0].value if last.operands else None
                if target_ea is not None:
                    dst = cfg.block_at(target_ea)
                    if dst:
                        cfg.add_edge(blk, dst)

            elif last.type == VInstrType.VJCC:
                # True branch
                if last.operands:
                    dst = cfg.block_at(last.operands[0].value)
                    if dst:
                        cfg.add_edge(blk, dst)
                # Fall-through (false branch)
                if i + 1 < len(cfg.blocks):
                    cfg.add_edge(blk, cfg.blocks[i + 1])

            elif last.type not in (VInstrType.VRET, VInstrType.VEXIT):
                # Fall-through
                if i + 1 < len(cfg.blocks):
                    cfg.add_edge(blk, cfg.blocks[i + 1])

    def _count_edges(self, cfg: VirtualCFG) -> int:
        return sum(len(b.succs) for b in cfg.blocks)
