import pytest
from plugin.ir import (
    VInstr, VInstrType, VOperand, VOperandKind,
    VBasicBlock, VirtualCFG, VProgram,
)
from plugin.lifting.ssa import StackToSSA, SSAConst, SSAVar
from plugin.lifting.native import VInstrToNative, IRAssign, IRBinOp, IRReturn
from plugin.lifting.relooper import CFGStructurer, SimpleBlock, SequenceBlock


# ------------------------------------------------------------------
# Helpers
# ------------------------------------------------------------------

def make_program(instrs: list[VInstr]) -> VProgram:
    blk = VBasicBlock(id=0, instrs=instrs, start_ea=0x1000)
    cfg = VirtualCFG(blocks=[blk], entry=blk)
    return VProgram(instrs=instrs, cfg=cfg, entry_ea=0x1000, vm_entry_ea=0x2000)


def imm(v: int, w: int = 32) -> VInstr:
    sz_map = {8: VInstrType.VPUSH_IMM8, 16: VInstrType.VPUSH_IMM16,
              32: VInstrType.VPUSH_IMM32, 64: VInstrType.VPUSH_IMM64}
    return VInstr(
        type=sz_map[w],
        operands=[VOperand(VOperandKind.IMM, v, w)],
        width=w,
    )


def op_add(w: int = 32) -> VInstr:
    return VInstr(type=VInstrType.VADD, width=w)


def op_ret() -> VInstr:
    return VInstr(type=VInstrType.VRET)


# ------------------------------------------------------------------
# StackToSSA
# ------------------------------------------------------------------

def test_ssa_push_imm_produces_const():
    prog = make_program([imm(42), op_ret()])
    ssa  = StackToSSA().convert(prog)
    assert ssa.entry is not None
    # The VPUSH_IMM should not generate an instruction (constants go on stack)
    # The RET generates a RET instruction
    ret_instrs = [i for i in ssa.entry.instrs if i.op == "RET"]
    assert len(ret_instrs) == 1


def test_ssa_add_generates_add_instr():
    prog = make_program([imm(3), imm(5), op_add(), op_ret()])
    ssa  = StackToSSA().convert(prog)
    add_instrs = [i for blk in ssa.blocks for i in blk.instrs if i.op == "ADD"]
    assert len(add_instrs) == 1
    # Operands should be SSAConst(3) and SSAConst(5)
    add = add_instrs[0]
    values = {s.value for s in add.srcs if isinstance(s, SSAConst)}
    assert 3 in values and 5 in values


def test_ssa_sub_generates_sub_instr():
    prog = make_program([imm(10), imm(3), VInstr(type=VInstrType.VSUB, width=32), op_ret()])
    ssa  = StackToSSA().convert(prog)
    sub_instrs = [i for blk in ssa.blocks for i in blk.instrs if i.op == "SUB"]
    assert len(sub_instrs) == 1


def test_ssa_multiple_blocks():
    """Two blocks joined by a fallthrough edge."""
    blk0 = VBasicBlock(id=0, instrs=[imm(1), imm(2), op_add()], start_ea=0x1000)
    blk1 = VBasicBlock(id=1, instrs=[op_ret()],                  start_ea=0x1010)
    blk0.succs = [blk1]
    blk1.preds = [blk0]
    cfg  = VirtualCFG(blocks=[blk0, blk1], entry=blk0)
    prog = VProgram(instrs=blk0.instrs + blk1.instrs, cfg=cfg,
                    entry_ea=0x1000, vm_entry_ea=0x2000)
    ssa  = StackToSSA().convert(prog)
    assert len(ssa.blocks) == 2


# ------------------------------------------------------------------
# VInstrToNative
# ------------------------------------------------------------------

def test_native_add_emits_assign():
    prog = make_program([imm(7), imm(3), op_add(), op_ret()])
    ssa  = StackToSSA().convert(prog)
    ir   = VInstrToNative().convert(ssa, "test_func")
    assigns = [s for s in ir.stmts if isinstance(s, IRAssign)
               and isinstance(s.src, IRBinOp) and s.src.op == "+"]
    assert len(assigns) >= 1


def test_native_ret_emits_return():
    prog = make_program([op_ret()])
    ssa  = StackToSSA().convert(prog)
    ir   = VInstrToNative().convert(ssa, "test_func")
    rets = [s for s in ir.stmts if isinstance(s, IRReturn)]
    assert len(rets) >= 1


def test_native_emit_c_contains_func_name():
    prog = make_program([imm(0), op_ret()])
    ssa  = StackToSSA().convert(prog)
    ir   = VInstrToNative().convert(ssa, "my_lifted_func")
    c    = ir.emit_c()
    assert "my_lifted_func" in c


# ------------------------------------------------------------------
# CFGStructurer / Relooper
# ------------------------------------------------------------------

def test_relooper_single_block():
    prog = make_program([imm(1), op_ret()])
    ssa  = StackToSSA().convert(prog)
    ir   = VInstrToNative().convert(ssa, "single")
    structured = CFGStructurer().structure(ir)
    # Should produce a SimpleBlock or SequenceBlock — not crash
    assert structured is not None


def test_relooper_two_blocks_sequence():
    prog = make_program([imm(1), imm(2), op_add(), op_ret()])
    ssa  = StackToSSA().convert(prog)
    ir   = VInstrToNative().convert(ssa, "seq")
    structured = CFGStructurer().structure(ir)
    assert structured is not None
