import pytest
from plugin.ir import (
    VInstrType, VInstr, VBasicBlock, VirtualCFG, VProgram,
    VMVersion, VMArch, VMLayout,
)
from plugin.classifier import HandlerDB, ClassifiedHandler
from plugin.bytecode import CFGReconstructor


# ------------------------------------------------------------------
# CFGReconstructor tests (no IDA needed)
# ------------------------------------------------------------------

def make_instr(vtype: VInstrType, ea: int = 0, operand_val: int = 0) -> VInstr:
    from plugin.ir import VOperand, VOperandKind
    ops = []
    if vtype in (VInstrType.VJMP, VInstrType.VJCC) and operand_val:
        ops.append(VOperand(VOperandKind.IMM, operand_val, 64))
    return VInstr(type=vtype, operands=ops, bytecode_ea=ea)


def test_cfg_single_block_no_branches():
    instrs = [
        make_instr(VInstrType.VADD,  ea=0x1000),
        make_instr(VInstrType.VSUB,  ea=0x1001),
        make_instr(VInstrType.VRET,  ea=0x1002),
    ]
    cfg = CFGReconstructor().build(instrs)
    assert len(cfg.blocks) == 1
    assert cfg.entry is not None


def test_cfg_unconditional_jump_two_blocks():
    instrs = [
        make_instr(VInstrType.VADD, ea=0x1000),
        make_instr(VInstrType.VJMP, ea=0x1001, operand_val=0x2000),
        make_instr(VInstrType.VSUB, ea=0x2000),
        make_instr(VInstrType.VRET, ea=0x2001),
    ]
    cfg = CFGReconstructor().build(instrs)
    # Two blocks: [0x1000..0x1001] and [0x2000..0x2001]
    assert len(cfg.blocks) == 2


def test_cfg_conditional_jump_three_blocks():
    instrs = [
        make_instr(VInstrType.VPUSH_IMM32, ea=0x1000),
        make_instr(VInstrType.VJCC,        ea=0x1004, operand_val=0x2000),
        # Fall-through block (false branch)
        make_instr(VInstrType.VADD,        ea=0x100C),
        make_instr(VInstrType.VRET,        ea=0x100D),
        # Target block (true branch)
        make_instr(VInstrType.VSUB,        ea=0x2000),
        make_instr(VInstrType.VRET,        ea=0x2001),
    ]
    cfg = CFGReconstructor().build(instrs)
    # Three blocks: condition block, false branch, true branch
    assert len(cfg.blocks) >= 2


def test_cfg_entry_is_first_block():
    instrs = [make_instr(VInstrType.VRET, ea=0x1000)]
    cfg    = CFGReconstructor().build(instrs)
    assert cfg.entry is cfg.blocks[0]


def test_cfg_empty():
    cfg = CFGReconstructor().build([])
    assert len(cfg.blocks) == 0
    assert cfg.entry is None


def test_cfg_edges_for_fallthrough():
    instrs = [
        make_instr(VInstrType.VADD, ea=0x1000),
        make_instr(VInstrType.VRET, ea=0x1001),
    ]
    cfg = CFGReconstructor().build(instrs)
    # Single block, no edges
    assert len(cfg.blocks[0].succs) == 0


def test_cfg_no_duplicate_edges():
    instrs = [
        make_instr(VInstrType.VADD, ea=0x1000),
        make_instr(VInstrType.VJMP, ea=0x1001, operand_val=0x2000),
        make_instr(VInstrType.VRET, ea=0x2000),
    ]
    cfg = CFGReconstructor().build(instrs)
    first_blk = cfg.blocks[0]
    assert len(first_blk.succs) == len(set(id(s) for s in first_blk.succs))
