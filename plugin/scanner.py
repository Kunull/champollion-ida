"""
VM structure recovery: detect VM entry stubs, locate the handler dispatch
table, determine VMProtect version and architecture.
"""
from __future__ import annotations
from dataclasses import dataclass, field
from typing import Optional

from .ir import VMEntry, VMLayout, VMVersion, VMArch
from .utils import (
    HAS_IDA, require_ida, read_byte, read_word, read_dword, read_qword,
    read_ptr, read_bytes, decode_insn, next_head, is_code,
    iter_exec_segments, warn, info, err,
)

if HAS_IDA:
    import ida_ua
    import ida_allins
    import ida_bytes
    import ida_segment
    import ida_funcs


# ---------------------------------------------------------------------------
# Scoring thresholds
# ---------------------------------------------------------------------------

ENTRY_SCORE_THRESHOLD = 20
HANDLER_TABLE_SIZE    = 256
PTR_SIZE_X64          = 8
PTR_SIZE_X86          = 4


# ---------------------------------------------------------------------------
# VMEntryScanner
# ---------------------------------------------------------------------------

class VMEntryScanner:
    """
    Scans executable segments for VMProtect entry stubs.

    A VM entry stub has the pattern:
        x86:  PUSH imm32  /  JMP vm_entry
        x64:  MOV rax, imm64  PUSH rax  JMP vm_entry   (or similar)

    The JMP target is scored against the VM entry heuristic.
    """

    def __init__(self, arch: VMArch = VMArch.X64) -> None:
        self.arch = arch
        self._entry_stub_cache: dict[int, bool] = {}

    def scan(self) -> list[VMEntry]:
        require_ida()
        entries: list[VMEntry] = []
        for seg_start, seg_end in iter_exec_segments():
            entries.extend(self._scan_segment(seg_start, seg_end))
        info(f"VMEntryScanner: found {len(entries)} candidate VM entries")
        return entries

    def _scan_segment(self, start: int, end: int) -> list[VMEntry]:
        results: list[VMEntry] = []
        ea = start
        while ea < end:
            entry = self._try_parse_entry(ea, end)
            if entry is not None:
                results.append(entry)
                ea += 6  # skip past the stub
            else:
                ea = next_head(ea, end)
                if ea == 0xFFFFFFFFFFFFFFFF:
                    break
        return results

    def _try_parse_entry(self, ea: int, seg_end: int) -> Optional[VMEntry]:
        insn, length = decode_insn(ea)
        if insn is None:
            return None

        bytecode_offset: Optional[int] = None
        jmp_ea: Optional[int] = None

        if self.arch == VMArch.X64:
            # Pattern: MOV RAX, imm64  (opcode 48 B8)
            if insn.itype == ida_allins.NN_mov and length == 10:
                bytecode_offset = insn.ops[1].value
                next_ea = ea + length
                jmp_insn, jmp_len = decode_insn(next_ea)
                if jmp_insn is None:
                    return None
                # PUSH RAX
                if jmp_insn.itype == ida_allins.NN_push:
                    after_push = next_ea + jmp_len
                    jmp2, jmp2_len = decode_insn(after_push)
                    if jmp2 and jmp2.itype == ida_allins.NN_jmp:
                        jmp_ea = jmp2.ops[0].addr
            # Pattern: PUSH imm32 then JMP (x64 with sign-extended imm)
            elif insn.itype == ida_allins.NN_push and insn.ops[0].type == ida_ua.o_imm:
                bytecode_offset = insn.ops[0].value & 0xFFFFFFFF
                next_ea = ea + length
                jmp_insn, _ = decode_insn(next_ea)
                if jmp_insn and jmp_insn.itype == ida_allins.NN_jmp:
                    jmp_ea = jmp_insn.ops[0].addr
        else:  # X86
            # Pattern: PUSH imm32 then JMP near
            if insn.itype == ida_allins.NN_push and insn.ops[0].type == ida_ua.o_imm:
                bytecode_offset = insn.ops[0].value & 0xFFFFFFFF
                next_ea = ea + length
                jmp_insn, _ = decode_insn(next_ea)
                if jmp_insn and jmp_insn.itype == ida_allins.NN_jmp:
                    jmp_ea = jmp_insn.ops[0].addr

        if bytecode_offset is None or jmp_ea is None:
            return None

        if not self._score_vm_entry(jmp_ea):
            return None

        return VMEntry(
            ea=ea,
            bytecode_offset=bytecode_offset,
            vm_entry_ea=jmp_ea,
        )

    def _score_vm_entry(self, ea: int) -> bool:
        """Heuristic: does ea look like a VM entry stub?"""
        if ea in self._entry_stub_cache:
            return self._entry_stub_cache[ea]

        score = 0
        has_pushad      = False
        has_table_jmp   = False
        has_vip_load    = False
        has_ret         = False

        cursor = ea
        for _ in range(80):
            insn, length = decode_insn(cursor)
            if insn is None:
                break

            # Full register save
            if insn.itype in (ida_allins.NN_pushad, ida_allins.NN_pusha):
                has_pushad = True
                score += 10

            # Sequence of individual PUSHes (x64 style)
            if insn.itype == ida_allins.NN_push:
                score += 1  # accumulates for push sequences

            # Indirect JMP through a table: JMP [reg*8 + base]
            if insn.itype == ida_allins.NN_jmp:
                op = insn.ops[0]
                if op.type == ida_ua.o_phrase or op.type == ida_ua.o_displ:
                    if op.specval & 0xFF in (3, 4):  # scale=8 in SIB
                        has_table_jmp = True
                        score += 10

            # Load from a computed address (VIP initialization)
            if insn.itype == ida_allins.NN_mov:
                if insn.ops[1].type == ida_ua.o_displ:
                    has_vip_load = True
                    score += 5

            # Functions shouldn't return inside a VM entry stub
            if insn.itype in (ida_allins.NN_retn, ida_allins.NN_retf):
                has_ret = True
                score -= 20

            cursor += length

        result = score >= ENTRY_SCORE_THRESHOLD
        self._entry_stub_cache[ea] = result
        return result


# ---------------------------------------------------------------------------
# HandlerTableLocator
# ---------------------------------------------------------------------------

class HandlerTableLocator:
    """
    Given a confirmed VM entry address, locate the handler dispatch table.

    Strategy:
      1. Find the indirect JMP in the dispatch loop: JMP [base + idx*8]
      2. Extract the table base address from the SIB operand
      3. Read 256 entries and validate they all point to executable code
    """

    def __init__(self, arch: VMArch = VMArch.X64) -> None:
        self.arch = arch
        self._ptr_size = PTR_SIZE_X64 if arch == VMArch.X64 else PTR_SIZE_X86

    def locate(self, vm_entry_ea: int) -> Optional[int]:
        """Return handler table base address, or None if not found."""
        require_ida()
        dispatch_jmp_ea = self._find_dispatch_jmp(vm_entry_ea)
        if dispatch_jmp_ea is None:
            warn(f"HandlerTableLocator: dispatch JMP not found near {vm_entry_ea:#x}")
            return None

        table_base = self._extract_table_base(dispatch_jmp_ea)
        if table_base is None:
            return None

        if not self._validate_table(table_base):
            return None

        info(f"HandlerTableLocator: handler table at {table_base:#x}")
        return table_base

    def read_handler_addrs(self, table_base: int) -> list[int]:
        """Read all 256 handler addresses from the table."""
        require_ida()
        addrs = []
        ea = table_base
        for _ in range(HANDLER_TABLE_SIZE):
            ptr = read_ptr(ea, 64 if self.arch == VMArch.X64 else 32)
            addrs.append(ptr)
            ea += self._ptr_size
        return addrs

    def _find_dispatch_jmp(self, vm_entry_ea: int) -> Optional[int]:
        cursor = vm_entry_ea
        for _ in range(200):
            insn, length = decode_insn(cursor)
            if insn is None:
                break
            if insn.itype == ida_allins.NN_jmp:
                op = insn.ops[0]
                # Indirect indexed: JMP [reg + reg*8 + disp] or JMP [base + reg*N]
                if op.type in (ida_ua.o_phrase, ida_ua.o_displ):
                    return cursor
            # Follow unconditional jumps
            if insn.itype == ida_allins.NN_jmp and insn.ops[0].type == ida_ua.o_near:
                cursor = insn.ops[0].addr
                continue
            cursor += length
        return None

    def _extract_table_base(self, jmp_ea: int) -> Optional[int]:
        insn, _ = decode_insn(jmp_ea)
        if insn is None:
            return None
        op = insn.ops[0]
        # The displacement field of the SIB-encoded operand is the table base
        if op.type == ida_ua.o_displ:
            addr = op.addr
            if is_code(addr):
                return addr
            # Try reading as a pointer (x64 RIP-relative)
            if self.arch == VMArch.X64:
                rip_next = jmp_ea + 7  # typical JMP r/m64 length
                addr = rip_next + op.addr
                if is_code(addr):
                    return addr
        return None

    def _validate_table(self, table_base: int) -> bool:
        valid = 0
        ea = table_base
        for _ in range(HANDLER_TABLE_SIZE):
            try:
                ptr = read_ptr(ea, 64 if self.arch == VMArch.X64 else 32)
                if is_code(ptr):
                    valid += 1
            except Exception:
                pass
            ea += self._ptr_size
        # At least 80% of entries should point to code
        return valid >= (HANDLER_TABLE_SIZE * 80 // 100)


# ---------------------------------------------------------------------------
# VMVersionDetector
# ---------------------------------------------------------------------------

class VMVersionDetector:
    """
    Detect VMProtect version (2.x vs 3.x) by inspecting the dispatch loop.

    VMProtect 3.x dispatch uses a rolling XOR key:
        MOVZX eax, [VIP]
        XOR   eax, KEY
        AND   eax, 0xFF
        INC   VIP
        MOV   KEY, [VIP]  ← this extra key reload is the 3.x fingerprint
        INC   VIP
        JMP   [table + eax*8]

    VMProtect 2.x dispatch:
        MOVZX eax, [VIP]
        INC   VIP
        JMP   [table + eax*8]
    """

    def detect(self, vm_entry_ea: int) -> VMVersion:
        require_ida()
        xor_count  = 0
        mov_count  = 0
        cursor     = vm_entry_ea
        for _ in range(100):
            insn, length = decode_insn(cursor)
            if insn is None:
                break
            if insn.itype == ida_allins.NN_xor:
                xor_count += 1
            if insn.itype == ida_allins.NN_mov and insn.ops[1].type == ida_ua.o_displ:
                mov_count += 1
            cursor += length

        # 3.x has at least 2 XOR ops in the dispatch (key decrypt + update)
        if xor_count >= 2:
            info("VMVersionDetector: VMProtect 3.x detected (rolling key dispatch)")
            return VMVersion.V3
        info("VMVersionDetector: VMProtect 2.x detected")
        return VMVersion.V2

    def detect_arch(self) -> VMArch:
        require_ida()
        import ida_ida
        bits = ida_ida.inf_get_app_bitness()
        arch = VMArch.X64 if bits == 64 else VMArch.X86
        info(f"VMVersionDetector: architecture {arch.value}")
        return arch


# ---------------------------------------------------------------------------
# HandlerBoundaryFinder
# ---------------------------------------------------------------------------

class HandlerBoundaryFinder:
    """
    For each handler table entry address, determine the end of the handler.

    A handler ends at the re-dispatch JMP: JMP [table + reg*8 + base].
    We walk forward from the handler start, following unconditional JMPs,
    until we hit this pattern.
    """

    def __init__(self, table_base: int, arch: VMArch) -> None:
        self._table_base = table_base
        self._arch = arch

    def find_end(self, handler_start: int, max_instrs: int = 512) -> int:
        """Return the EA of the re-dispatch JMP, or handler_start+max on failure."""
        require_ida()
        visited = set()
        queue = [handler_start]
        while queue:
            ea = queue.pop()
            if ea in visited:
                continue
            visited.add(ea)
            for _ in range(max_instrs):
                insn, length = decode_insn(ea)
                if insn is None:
                    break
                if self._is_dispatch_jmp(insn):
                    return ea
                if insn.itype == ida_allins.NN_jmp and insn.ops[0].type == ida_ua.o_near:
                    target = insn.ops[0].addr
                    if target not in visited:
                        queue.append(target)
                    break
                if insn.itype in (ida_allins.NN_retn, ida_allins.NN_retf):
                    break
                ea += length
        return handler_start + 1024  # fallback

    def _is_dispatch_jmp(self, insn) -> bool:
        if insn.itype != ida_allins.NN_jmp:
            return False
        op = insn.ops[0]
        if op.type not in (ida_ua.o_phrase, ida_ua.o_displ):
            return False
        # The displacement should be the handler table base address
        return op.addr == self._table_base or op.phrase == self._table_base


# ---------------------------------------------------------------------------
# Top-level layout builder
# ---------------------------------------------------------------------------

def recover_vm_layout(vm_entry_ea: Optional[int] = None) -> Optional[VMLayout]:
    """
    Full VM structure recovery:
      1. Detect architecture and VMProtect version
      2. Find VM entry stubs (or use provided ea)
      3. Locate handler table
      4. Read all handler addresses
    """
    require_ida()

    detector = VMVersionDetector()
    arch     = detector.detect_arch()
    scanner  = VMEntryScanner(arch)

    if vm_entry_ea is None:
        entries = scanner.scan()
        if not entries:
            err("No VM entry stubs found in binary")
            return None
        # Use the first confirmed entry's target as the shared VM entry
        vm_entry_ea = entries[0].vm_entry_ea

    version = detector.detect(vm_entry_ea)

    locator = HandlerTableLocator(arch)
    table_ea = locator.locate(vm_entry_ea)
    if table_ea is None:
        err(f"Could not locate handler table from VM entry {vm_entry_ea:#x}")
        return None

    handler_addrs = locator.read_handler_addrs(table_ea)

    layout = VMLayout(
        version=version,
        arch=arch,
        vm_entry_ea=vm_entry_ea,
        handler_table_ea=table_ea,
        handler_addrs=handler_addrs,
    )
    info(f"VMLayout recovered: version={version.value} arch={arch.value} "
         f"table={table_ea:#x} handlers={len(handler_addrs)}")
    return layout
