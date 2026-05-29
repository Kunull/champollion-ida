"""
BytecodeView: shows the decoded VM bytecode as a disassembly-style listing.
"""
from __future__ import annotations
from ..utils import HAS_IDA, warn
from ..ir import VProgram, VInstr, VInstrType

if HAS_IDA:
    import ida_kernwin


class BytecodeView:
    """
    Dockable text view showing the VM bytecode disassembly for a given
    VProgram, one instruction per row with bytecode EA and handler EA.
    """

    def __init__(self, program: VProgram) -> None:
        self._program = program
        self._lines   = self._build_lines()

    def show(self) -> None:
        if not HAS_IDA:
            print(self.as_text())
            return
        try:
            viewer = _BytecodeTextViewer(
                f"VMP Bytecode @ {self._program.entry_ea:#x}",
                self._lines,
            )
            viewer.show()
        except Exception as exc:
            warn(f"BytecodeView: {exc}")
            print(self.as_text())

    def as_text(self) -> str:
        return "\n".join(self._lines)

    def _build_lines(self) -> list[str]:
        lines = [
            f"; VMProtect bytecode — VM entry {self._program.vm_entry_ea:#x}",
            f"; Bytecode base: {self._program.entry_ea:#x}",
            f"; Instructions:  {len(self._program.instrs)}",
            "",
        ]
        prev_block_id = -1
        for instr in self._program.instrs:
            # Block separator
            block = self._block_for(instr)
            if block is not None and block.id != prev_block_id:
                lines.append(f"block_{block.id}:")
                prev_block_id = block.id

            operand_str = "  ".join(self._fmt_operand(o) for o in instr.operands)
            handler_s   = f" ; handler={instr.handler_ea:#x}" if instr.handler_ea else ""
            lines.append(
                f"  {instr.bytecode_ea:#010x}:  {instr.type.value:<16} {operand_str}{handler_s}"
            )

        return lines

    def _fmt_operand(self, op) -> str:
        from ..ir import VOperandKind
        if op.kind == VOperandKind.IMM:
            return f"{op.value:#x}"
        if op.kind == VOperandKind.VREG:
            return f"vr{op.value}"
        return "flags"

    def _block_for(self, instr: VInstr):
        for blk in self._program.cfg.blocks:
            if blk.instrs and blk.instrs[0].bytecode_ea == instr.bytecode_ea:
                return blk
        return None


if HAS_IDA:
    class _BytecodeTextViewer(ida_kernwin.simplecustviewer_t):
        def __init__(self, title: str, lines: list[str]) -> None:
            super().__init__()
            self._title = title
            self._lines = lines

        def show(self) -> None:
            if not self.Create(self._title):
                return
            for line in self._lines:
                self.AddLine(line)
            self.Show()
            self.Refresh()
