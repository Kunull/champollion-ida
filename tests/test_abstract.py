import pytest
import z3
from plugin.abstract import (
    Concrete, Symbolic, Expr, Op,
    abstract_binop, abstract_unop, abstract_zext, abstract_sext, abstract_trunc,
    to_z3, AbstractMemory, MemRegion, AbstractContext,
    make_initial_context, fresh_sym, reset_sym_counter,
    VCTX_VIP_OFFSET, NUM_VREGS,
)


def setup_function():
    reset_sym_counter()


# ------------------------------------------------------------------
# Concrete arithmetic
# ------------------------------------------------------------------

def test_concrete_add():
    result = abstract_binop(Op.ADD, Concrete(3, 32), Concrete(5, 32), 32)
    assert isinstance(result, Concrete)
    assert result.masked() == 8


def test_concrete_add_overflow():
    result = abstract_binop(Op.ADD, Concrete(0xFFFFFFFF, 32), Concrete(1, 32), 32)
    assert isinstance(result, Concrete)
    assert result.masked() == 0   # overflow wraps


def test_concrete_sub():
    result = abstract_binop(Op.SUB, Concrete(10, 32), Concrete(3, 32), 32)
    assert result.masked() == 7


def test_concrete_and():
    result = abstract_binop(Op.AND, Concrete(0xFF, 32), Concrete(0x0F, 32), 32)
    assert result.masked() == 0x0F


def test_concrete_xor():
    result = abstract_binop(Op.XOR, Concrete(0xAA, 8), Concrete(0xFF, 8), 8)
    assert result.masked() == 0x55


def test_concrete_not():
    result = abstract_unop(Op.NOT, Concrete(0, 8), 8)
    assert result.masked() == 0xFF


def test_concrete_neg():
    result = abstract_unop(Op.NEG, Concrete(1, 8), 8)
    assert result.masked() == 0xFF  # -1 mod 256


def test_concrete_shl():
    result = abstract_binop(Op.SHL, Concrete(1, 32), Concrete(4, 32), 32)
    assert result.masked() == 16


def test_concrete_shr():
    result = abstract_binop(Op.SHR, Concrete(0x80, 8), Concrete(1, 8), 8)
    assert result.masked() == 0x40


def test_zext():
    result = abstract_zext(Concrete(0xFF, 8), 32)
    assert isinstance(result, Concrete)
    assert result.masked() == 0xFF
    assert result.width == 32


def test_sext_positive():
    result = abstract_sext(Concrete(0x7F, 8), 8, 32)
    assert result.masked() == 0x7F   # positive value, no sign extension


def test_sext_negative():
    result = abstract_sext(Concrete(0xFF, 8), 8, 32)
    assert result.masked() == 0xFFFFFFFF  # sign-extended -1


def test_trunc():
    result = abstract_trunc(Concrete(0xDEADBEEF, 32), 8)
    assert isinstance(result, Concrete)
    assert result.masked() == 0xEF


# ------------------------------------------------------------------
# Symbolic arithmetic
# ------------------------------------------------------------------

def test_symbolic_add_stays_symbolic():
    s = Symbolic("x", 32)
    result = abstract_binop(Op.ADD, s, Concrete(5, 32), 32)
    assert isinstance(result, Expr)
    assert result.op == Op.ADD


def test_expr_repr():
    s = Symbolic("x", 32)
    e = abstract_binop(Op.ADD, s, Concrete(1, 32), 32)
    r = repr(e)
    assert "ADD" in r


# ------------------------------------------------------------------
# Z3 translation
# ------------------------------------------------------------------

def test_z3_concrete():
    ctx  = z3.Context()
    val  = Concrete(42, 32)
    z3v  = to_z3(val, ctx)
    assert z3v.size() == 32


def test_z3_symbolic():
    ctx  = z3.Context()
    val  = Symbolic("x", 64)
    z3v  = to_z3(val, ctx)
    assert z3v.size() == 64


def test_z3_expr_add():
    ctx  = z3.Context()
    x    = Symbolic("x", 32)
    y    = Symbolic("y", 32)
    expr = abstract_binop(Op.ADD, x, y, 32)
    z3e  = to_z3(expr, ctx)
    assert z3e.size() == 32


def test_z3_equivalence_xor_add():
    """Verify (a XOR b) + 2*(a AND b) == a + b using Z3."""
    ctx    = z3.Context()
    solver = z3.Solver(ctx=ctx)

    a  = z3.BitVec("a", 32, ctx=ctx)
    b  = z3.BitVec("b", 32, ctx=ctx)

    lhs = (a ^ b) + (z3.BitVecVal(2, 32, ctx=ctx) * (a & b))
    rhs = a + b

    solver.add(lhs != rhs)
    assert solver.check() == z3.unsat   # equivalent


# ------------------------------------------------------------------
# AbstractMemory
# ------------------------------------------------------------------

def test_memory_vcontext_store_load():
    mem = AbstractMemory()
    # Simulate VBP-relative address for slot 0
    addr = Expr(Op.ADD, (Symbolic("vbp", 64), Concrete(0, 64)), 64)
    mem.store(addr, Concrete(0x1234, 64), 8)
    loaded = mem.load(addr, 8)
    assert isinstance(loaded, Concrete)
    assert loaded.masked() == 0x1234


def test_memory_native_read_returns_symbolic():
    mem = AbstractMemory()
    addr = Symbolic("native_ptr", 64)
    loaded = mem.load(addr, 8)
    assert isinstance(loaded, Symbolic)


def test_memory_access_log():
    mem  = AbstractMemory()
    addr = Expr(Op.ADD, (Symbolic("vsp", 64), Concrete(0, 64)), 64)
    mem.store(addr, Concrete(42, 64), 8)
    mem.load(addr, 8)
    writes = mem.vstack_writes()
    reads  = mem.vstack_reads()
    assert len(writes) == 1
    assert len(reads)  == 1


# ------------------------------------------------------------------
# AbstractContext
# ------------------------------------------------------------------

def test_initial_context_has_vregs():
    ctx = make_initial_context()
    assert len(ctx.vregs) == NUM_VREGS
    for vr in ctx.vregs:
        assert isinstance(vr, Symbolic)


def test_context_copy_independence():
    ctx1 = make_initial_context()
    ctx2 = ctx1.copy()
    ctx2.vregs[0] = Concrete(999, 64)
    assert isinstance(ctx1.vregs[0], Symbolic)  # original unchanged


def test_context_get_set_reg():
    ctx = make_initial_context()
    ctx.set_reg(5, Concrete(0xABCD, 64))
    val = ctx.get_reg(5, 8)
    assert isinstance(val, Concrete)
    assert val.masked() == 0xABCD
