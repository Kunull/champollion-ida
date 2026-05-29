"""
Abstract domain for symbolic execution of VMProtect handlers.

Three value kinds:
  Concrete  — a known integer value
  Symbolic  — an unknown input, represented by a Z3 BitVec
  Expr      — a compound expression over abstract values
"""
from __future__ import annotations
from dataclasses import dataclass, field
from enum import Enum, auto
from typing import Optional, Union
import z3


_sym_counter = 0

def fresh_sym(width: int, name: str = "s") -> "Symbolic":
    global _sym_counter
    _sym_counter += 1
    return Symbolic(f"{name}_{_sym_counter}", width)


def reset_sym_counter() -> None:
    global _sym_counter
    _sym_counter = 0


class Op(Enum):
    ADD  = auto()
    SUB  = auto()
    MUL  = auto()
    AND  = auto()
    OR   = auto()
    XOR  = auto()
    NOT  = auto()
    NEG  = auto()
    SHL  = auto()
    SHR  = auto()  # logical
    SAR  = auto()  # arithmetic
    ZEXT = auto()
    SEXT = auto()
    TRUNC = auto()


@dataclass(frozen=True)
class Concrete:
    value: int
    width: int   # bit width

    def mask(self) -> int:
        return (1 << self.width) - 1

    def masked(self) -> int:
        return self.value & self.mask()

    def __repr__(self) -> str:
        return f"#{self.masked():#x}:{self.width}"


@dataclass(frozen=True)
class Symbolic:
    name:  str
    width: int

    def __repr__(self) -> str:
        return f"{self.name}:{self.width}"


@dataclass(frozen=True)
class Expr:
    op:    Op
    args:  tuple  # tuple of AbstractValue
    width: int

    def __repr__(self) -> str:
        args_str = ", ".join(repr(a) for a in self.args)
        return f"({self.op.name} {args_str}):{self.width}"


AbstractValue = Union[Concrete, Symbolic, Expr]


# ---------------------------------------------------------------------------
# Abstract arithmetic
# ---------------------------------------------------------------------------

def _mask(v: int, width: int) -> int:
    return v & ((1 << width) - 1)


def _concrete_binop(op: Op, l: Concrete, r: Concrete) -> Concrete:
    w = l.width
    lv, rv = l.masked(), r.masked()
    match op:
        case Op.ADD:  result = lv + rv
        case Op.SUB:  result = lv - rv
        case Op.MUL:  result = lv * rv
        case Op.AND:  result = lv & rv
        case Op.OR:   result = lv | rv
        case Op.XOR:  result = lv ^ rv
        case Op.SHL:  result = lv << (rv % w)
        case Op.SHR:  result = lv >> (rv % w)
        case Op.SAR:
            # sign-extend lv then arithmetic shift
            if lv >> (w - 1):
                lv_signed = lv - (1 << w)
            else:
                lv_signed = lv
            result = lv_signed >> (rv % w)
        case _:
            raise ValueError(f"Not a binop: {op}")
    return Concrete(_mask(result, w), w)


def _concrete_unop(op: Op, v: Concrete) -> Concrete:
    w, val = v.width, v.masked()
    match op:
        case Op.NOT: result = ~val
        case Op.NEG: result = -val
        case _:      raise ValueError(f"Not a unop: {op}")
    return Concrete(_mask(result, w), w)


def abstract_binop(op: Op, l: AbstractValue, r: AbstractValue, width: int) -> AbstractValue:
    if isinstance(l, Concrete) and isinstance(r, Concrete):
        result = _concrete_binop(op, l, r)
        return Concrete(result.masked(), width)
    return Expr(op, (l, r), width)


def abstract_unop(op: Op, v: AbstractValue, width: int) -> AbstractValue:
    if isinstance(v, Concrete):
        return _concrete_unop(op, v)
    return Expr(op, (v,), width)


def abstract_zext(v: AbstractValue, target_width: int) -> AbstractValue:
    if isinstance(v, Concrete):
        return Concrete(v.masked(), target_width)
    return Expr(Op.ZEXT, (v,), target_width)


def abstract_sext(v: AbstractValue, src_width: int, target_width: int) -> AbstractValue:
    if isinstance(v, Concrete):
        val = v.masked()
        if val >> (src_width - 1):
            val = val - (1 << src_width)
        return Concrete(_mask(val, target_width), target_width)
    return Expr(Op.SEXT, (v,), target_width)


def abstract_trunc(v: AbstractValue, target_width: int) -> AbstractValue:
    if isinstance(v, Concrete):
        return Concrete(v.masked() & ((1 << target_width) - 1), target_width)
    return Expr(Op.TRUNC, (v,), target_width)


def is_concrete(v: AbstractValue) -> bool:
    return isinstance(v, Concrete)


def concrete_value(v: AbstractValue) -> Optional[int]:
    if isinstance(v, Concrete):
        return v.masked()
    return None


# ---------------------------------------------------------------------------
# Z3 translation
# ---------------------------------------------------------------------------

def to_z3(v: AbstractValue, ctx: z3.Context) -> z3.BitVecRef:
    match v:
        case Concrete(value, width):
            return z3.BitVecVal(value & ((1 << width) - 1), width, ctx=ctx)

        case Symbolic(name, width):
            return z3.BitVec(name, width, ctx=ctx)

        case Expr(op, args, width):
            zargs = [to_z3(a, ctx) for a in args]
            match op:
                case Op.ADD:   return zargs[0] + zargs[1]
                case Op.SUB:   return zargs[0] - zargs[1]
                case Op.MUL:   return zargs[0] * zargs[1]
                case Op.AND:   return zargs[0] & zargs[1]
                case Op.OR:    return zargs[0] | zargs[1]
                case Op.XOR:   return zargs[0] ^ zargs[1]
                case Op.NOT:   return ~zargs[0]
                case Op.NEG:   return -zargs[0]
                case Op.SHL:   return zargs[0] << zargs[1]
                case Op.SHR:   return z3.LShR(zargs[0], zargs[1])
                case Op.SAR:   return zargs[0] >> zargs[1]
                case Op.ZEXT:
                    ext = width - zargs[0].size()
                    return z3.ZeroExt(ext, zargs[0])
                case Op.SEXT:
                    ext = width - zargs[0].size()
                    return z3.SignExt(ext, zargs[0])
                case Op.TRUNC:
                    return z3.Extract(width - 1, 0, zargs[0])

    raise TypeError(f"Cannot convert to Z3: {v!r}")


# ---------------------------------------------------------------------------
# Abstract memory
# ---------------------------------------------------------------------------

class MemRegion(Enum):
    VCONTEXT = auto()   # virtual register save area (relative to VBP)
    VSTACK   = auto()   # virtual operand stack (relative to VSP)
    NATIVE   = auto()   # native heap / global memory


@dataclass
class MemAccess:
    region:  MemRegion
    offset:  AbstractValue   # offset within region (or full address for NATIVE)
    size:    int              # bytes
    is_read: bool


@dataclass
class AbstractMemory:
    # Virtual context slots indexed by byte offset from VBP
    vcontext: dict[int, AbstractValue] = field(default_factory=dict)
    # Virtual stack slots indexed by byte offset from VSP baseline
    vstack:   dict[int, AbstractValue] = field(default_factory=dict)
    # Log of all memory accesses (used for semantic classification)
    accesses: list[MemAccess]          = field(default_factory=list)

    # Constants identifying memory region base registers
    # These are set by the scanner once the VM layout is known
    vbp_reg: int = -1   # microcode register ID used as virtual base pointer
    vsp_reg: int = -1   # microcode register ID used as virtual stack pointer

    def load(self, addr: AbstractValue, size: int,
             base_reg: Optional[int] = None) -> AbstractValue:
        region, offset = self._classify(addr, base_reg)
        access = MemAccess(region, offset, size, is_read=True)
        self.accesses.append(access)

        if region == MemRegion.VCONTEXT and isinstance(offset, Concrete):
            slot = offset.masked()
            return self.vcontext.get(slot, fresh_sym(size * 8, "vctx"))

        if region == MemRegion.VSTACK and isinstance(offset, Concrete):
            slot = offset.masked()
            return self.vstack.get(slot, fresh_sym(size * 8, "vstk"))

        return fresh_sym(size * 8, "mem")

    def store(self, addr: AbstractValue, val: AbstractValue, size: int,
              base_reg: Optional[int] = None) -> None:
        region, offset = self._classify(addr, base_reg)
        access = MemAccess(region, offset, size, is_read=False)
        self.accesses.append(access)

        if region == MemRegion.VCONTEXT and isinstance(offset, Concrete):
            self.vcontext[offset.masked()] = val

        elif region == MemRegion.VSTACK and isinstance(offset, Concrete):
            self.vstack[offset.masked()] = val

    def _classify(self, addr: AbstractValue,
                  base_reg: Optional[int]) -> tuple[MemRegion, AbstractValue]:
        # When address is an expression involving VBP or VSP, classify region
        if isinstance(addr, Expr) and addr.op == Op.ADD:
            l, r = addr.args
            if isinstance(l, Symbolic):
                if "vbp" in l.name:
                    return MemRegion.VCONTEXT, r
                if "vsp" in l.name:
                    return MemRegion.VSTACK, r
            if isinstance(r, Symbolic):
                if "vbp" in r.name:
                    return MemRegion.VCONTEXT, l
                if "vsp" in r.name:
                    return MemRegion.VSTACK, l

        if isinstance(addr, Symbolic):
            if "vbp" in addr.name:
                return MemRegion.VCONTEXT, Concrete(0, addr.width)
            if "vsp" in addr.name:
                return MemRegion.VSTACK, Concrete(0, addr.width)

        return MemRegion.NATIVE, addr

    def vstack_reads(self) -> list[MemAccess]:
        return [a for a in self.accesses
                if a.region == MemRegion.VSTACK and a.is_read]

    def vstack_writes(self) -> list[MemAccess]:
        return [a for a in self.accesses
                if a.region == MemRegion.VSTACK and not a.is_read]

    def vcontext_reads(self) -> list[MemAccess]:
        return [a for a in self.accesses
                if a.region == MemRegion.VCONTEXT and a.is_read]

    def vcontext_writes(self) -> list[MemAccess]:
        return [a for a in self.accesses
                if a.region == MemRegion.VCONTEXT and not a.is_read]

    def copy(self) -> AbstractMemory:
        return AbstractMemory(
            vcontext=dict(self.vcontext),
            vstack=dict(self.vstack),
            accesses=list(self.accesses),
            vbp_reg=self.vbp_reg,
            vsp_reg=self.vsp_reg,
        )


# ---------------------------------------------------------------------------
# Abstract context (full VM state at a program point)
# ---------------------------------------------------------------------------

# Number of virtual registers (matches x64 GPR count)
NUM_VREGS = 16

# Byte offset of VIP in the virtual context block
VCTX_VIP_OFFSET  = 0x88
VCTX_KEY_OFFSET  = 0x90
VCTX_FLAGS_OFFSET = 0x80


@dataclass
class AbstractContext:
    vregs:  list[AbstractValue]  = field(default_factory=lambda: [fresh_sym(64, f"vr{i}") for i in range(NUM_VREGS)])
    vsp:    AbstractValue        = field(default_factory=lambda: fresh_sym(64, "vsp"))
    vip:    AbstractValue        = field(default_factory=lambda: fresh_sym(64, "vip"))
    key:    AbstractValue        = field(default_factory=lambda: Concrete(0, 64))
    vflags: AbstractValue        = field(default_factory=lambda: fresh_sym(64, "vfl"))
    memory: AbstractMemory       = field(default_factory=AbstractMemory)
    # Native general-purpose registers (microcode reg IDs → abstract values)
    regs:   dict[int, AbstractValue] = field(default_factory=dict)

    def copy(self) -> AbstractContext:
        return AbstractContext(
            vregs=list(self.vregs),
            vsp=self.vsp,
            vip=self.vip,
            key=self.key,
            vflags=self.vflags,
            memory=self.memory.copy(),
            regs=dict(self.regs),
        )

    def get_reg(self, reg_id: int, width: int) -> AbstractValue:
        v = self.regs.get(reg_id)
        if v is None:
            v = fresh_sym(width * 8, f"r{reg_id}")
            self.regs[reg_id] = v
        return v

    def set_reg(self, reg_id: int, val: AbstractValue) -> None:
        self.regs[reg_id] = val


def make_initial_context(layout_width: int = 64) -> AbstractContext:
    """Create a fresh abstract context representing handler entry state."""
    ctx = AbstractContext()
    ctx.memory.vcontext[VCTX_VIP_OFFSET]  = ctx.vip
    ctx.memory.vcontext[VCTX_KEY_OFFSET]  = ctx.key
    ctx.memory.vcontext[VCTX_FLAGS_OFFSET] = ctx.vflags
    for i, vr in enumerate(ctx.vregs):
        ctx.memory.vcontext[i * 8] = vr
    return ctx
