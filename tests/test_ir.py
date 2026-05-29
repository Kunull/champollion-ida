import pytest
from plugin.ir import (
    VInstrType, VOperand, VOperandKind, VInstr,
    VBasicBlock, VirtualCFG, VProgram, VMVersion, VMArch, VMLayout,
)


def test_vinstr_repr():
    instr = VInstr(
        type=VInstrType.VPUSH_IMM32,
        operands=[VOperand(VOperandKind.IMM, 0xDEAD, 32)],
        bytecode_ea=0x1000,
    )
    r = repr(instr)
    assert "vpush_imm32" in r
    assert "0xdead" in r


def test_vbasicblock_last():
    blk = VBasicBlock(id=0, instrs=[
        VInstr(type=VInstrType.VPUSH_IMM32),
        VInstr(type=VInstrType.VRET),
    ])
    assert blk.last().type == VInstrType.VRET
    assert blk.is_terminator()


def test_vbasicblock_empty():
    blk = VBasicBlock(id=0)
    assert blk.last() is None
    assert not blk.is_terminator()


def test_virtual_cfg_block_at():
    blk0 = VBasicBlock(id=0, start_ea=0x1000)
    blk1 = VBasicBlock(id=1, start_ea=0x1010)
    cfg  = VirtualCFG(blocks=[blk0, blk1], entry=blk0)
    assert cfg.block_at(0x1000) is blk0
    assert cfg.block_at(0x1010) is blk1
    assert cfg.block_at(0x9999) is None


def test_virtual_cfg_add_edge():
    blk0 = VBasicBlock(id=0)
    blk1 = VBasicBlock(id=1)
    cfg  = VirtualCFG(blocks=[blk0, blk1])
    cfg.add_edge(blk0, blk1)
    assert blk1 in blk0.succs
    assert blk0 in blk1.preds
    # No duplicates
    cfg.add_edge(blk0, blk1)
    assert blk0.succs.count(blk1) == 1


def test_vprogram_num_unknown():
    instrs = [
        VInstr(type=VInstrType.VADD),
        VInstr(type=VInstrType.VUNKNOWN),
        VInstr(type=VInstrType.VUNKNOWN),
    ]
    prog = VProgram(instrs=instrs, cfg=VirtualCFG(), entry_ea=0, vm_entry_ea=0)
    assert prog.num_unknown() == 2


def test_vmlayout_fields():
    layout = VMLayout(
        version=VMVersion.V3,
        arch=VMArch.X64,
        vm_entry_ea=0x140001000,
        handler_table_ea=0x14002A000,
        handler_addrs=list(range(256)),
        bytecode_base=0x14005A000,
    )
    assert layout.version == VMVersion.V3
    assert layout.arch == VMArch.X64
    assert len(layout.handler_addrs) == 256
