from __future__ import annotations
from dataclasses import dataclass, field
from enum import Enum, auto
from typing import Optional


class VInstrType(Enum):
    # Stack push
    VPUSH_IMM8  = "vpush_imm8"
    VPUSH_IMM16 = "vpush_imm16"
    VPUSH_IMM32 = "vpush_imm32"
    VPUSH_IMM64 = "vpush_imm64"
    VPUSH_REG   = "vpush_reg"

    # Stack pop
    VPOP_REG    = "vpop_reg"

    # Arithmetic
    VADD  = "vadd"
    VSUB  = "vsub"
    VMUL  = "vmul"
    VIMUL = "vimul"
    VDIV  = "vdiv"
    VIDIV = "vidiv"
    VNEG  = "vneg"

    # Bitwise
    VAND  = "vand"
    VOR   = "vor"
    VXOR  = "vxor"
    VNOT  = "vnot"
    VSHL  = "vshl"
    VSHR  = "vshr"
    VSAR  = "vsar"

    # Comparisons (produce flags on vstack)
    VCMP  = "vcmp"
    VTEST = "vtest"

    # Memory
    VLOAD8   = "vload8"
    VLOAD16  = "vload16"
    VLOAD32  = "vload32"
    VLOAD64  = "vload64"
    VSTORE8  = "vstore8"
    VSTORE16 = "vstore16"
    VSTORE32 = "vstore32"
    VSTORE64 = "vstore64"

    # Control flow
    VJMP  = "vjmp"
    VJCC  = "vjcc"
    VCALL = "vcall"
    VRET  = "vret"

    # VM lifecycle
    VENTER   = "venter"
    VEXIT    = "vexit"
    VNOP     = "vnop"
    VUNKNOWN = "vunknown"


class VOperandKind(Enum):
    IMM   = auto()
    VREG  = auto()
    FLAGS = auto()


@dataclass
class VOperand:
    kind:  VOperandKind
    value: int   # IMM: constant; VREG: register index
    width: int   # bit width: 8, 16, 32, 64

    def __repr__(self) -> str:
        if self.kind == VOperandKind.IMM:
            return f"#{self.value:#x}"
        if self.kind == VOperandKind.VREG:
            return f"vr{self.value}"
        return "flags"


@dataclass
class VInstr:
    type:        VInstrType
    operands:    list[VOperand]       = field(default_factory=list)
    bytecode_ea: int                  = 0   # EA of first bytecode byte for this instr
    handler_ea:  int                  = 0   # EA of the handler that implements it
    bc_size:     int                  = 0   # bytes consumed from bytecode stream
    width:       int                  = 64  # operand width of this instruction

    def __repr__(self) -> str:
        ops = " ".join(repr(o) for o in self.operands)
        return f"{self.type.value:<14} {ops}"


@dataclass
class VBasicBlock:
    id:     int
    instrs: list[VInstr]          = field(default_factory=list)
    preds:  list[VBasicBlock]     = field(default_factory=list)
    succs:  list[VBasicBlock]     = field(default_factory=list)

    # Bytecode address of first instruction in this block
    start_ea: int = 0

    def last(self) -> Optional[VInstr]:
        return self.instrs[-1] if self.instrs else None

    def is_terminator(self) -> bool:
        if not self.instrs:
            return False
        return self.last().type in (
            VInstrType.VJMP, VInstrType.VJCC,
            VInstrType.VRET, VInstrType.VEXIT,
        )


@dataclass
class VirtualCFG:
    blocks: list[VBasicBlock]     = field(default_factory=list)
    entry:  Optional[VBasicBlock] = None

    def add_block(self, blk: VBasicBlock) -> None:
        self.blocks.append(blk)

    def add_edge(self, src: VBasicBlock, dst: VBasicBlock) -> None:
        if dst not in src.succs:
            src.succs.append(dst)
        if src not in dst.preds:
            dst.preds.append(src)

    def block_at(self, ea: int) -> Optional[VBasicBlock]:
        for b in self.blocks:
            if b.start_ea == ea:
                return b
        return None


@dataclass
class VProgram:
    instrs:      list[VInstr]
    cfg:         VirtualCFG
    entry_ea:    int   # bytecode start address
    vm_entry_ea: int   # native VM entry stub address

    def num_unknown(self) -> int:
        return sum(1 for i in self.instrs if i.type == VInstrType.VUNKNOWN)

    def __repr__(self) -> str:
        lines = [f"; VProgram @ {self.entry_ea:#x}  ({len(self.instrs)} instrs)"]
        for i in self.instrs:
            lines.append(f"  {i.bytecode_ea:#010x}  {i!r}")
        return "\n".join(lines)


class VMVersion(Enum):
    V2 = "2.x"
    V3 = "3.x"
    UNKNOWN = "unknown"


class VMArch(Enum):
    X86 = "x86"
    X64 = "x64"


@dataclass
class VMLayout:
    version:      VMVersion
    arch:         VMArch
    vm_entry_ea:  int             # address of the shared VM entry stub
    handler_table_ea: int         # address of the 256-entry handler table
    handler_addrs: list[int]      = field(default_factory=list)  # 256 entries
    bytecode_base: int            = 0   # base address of VM bytecode section


@dataclass
class VMEntry:
    ea:              int   # address of the PUSH+JMP stub
    bytecode_offset: int   # value of the PUSH (bytecode stream offset)
    vm_entry_ea:     int   # where the JMP lands (shared VM entry)
