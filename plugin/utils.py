"""Utilities shared across the plugin."""
from __future__ import annotations
import logging
import struct
from typing import Optional

log = logging.getLogger("vmp_deobf")


# ---------------------------------------------------------------------------
# IDA import guard — lets tests run without IDA installed
# ---------------------------------------------------------------------------

try:
    import ida_bytes
    import ida_ua
    import ida_segment
    import ida_funcs
    import ida_kernwin
    import ida_nalt
    import ida_name
    import ida_idaapi
    import ida_hexrays
    import ida_allins
    import ida_range
    import ida_pro
    HAS_IDA = True
except ImportError:
    HAS_IDA = False


def require_ida() -> None:
    if not HAS_IDA:
        raise RuntimeError("This function requires IDA Pro")


# ---------------------------------------------------------------------------
# Safe IDA byte/word readers
# ---------------------------------------------------------------------------

def read_byte(ea: int) -> int:
    require_ida()
    return ida_bytes.get_byte(ea)


def read_word(ea: int) -> int:
    require_ida()
    return ida_bytes.get_word(ea)


def read_dword(ea: int) -> int:
    require_ida()
    return ida_bytes.get_dword(ea)


def read_qword(ea: int) -> int:
    require_ida()
    return ida_bytes.get_qword(ea)


def read_bytes(ea: int, n: int) -> bytes:
    require_ida()
    return ida_bytes.get_bytes(ea, n)


def read_ptr(ea: int, arch_bits: int) -> int:
    if arch_bits == 64:
        return read_qword(ea)
    return read_dword(ea)


# ---------------------------------------------------------------------------
# Instruction helpers
# ---------------------------------------------------------------------------

def decode_insn(ea: int):
    """Return (insn_t, length) or (None, 0) on failure."""
    require_ida()
    insn = ida_ua.insn_t()
    length = ida_ua.decode_insn(insn, ea)
    if length == 0:
        return None, 0
    return insn, length


def next_head(ea: int, max_ea: int) -> int:
    require_ida()
    return ida_bytes.next_head(ea, max_ea)


def is_code(ea: int) -> bool:
    require_ida()
    return ida_bytes.is_code(ida_bytes.get_flags(ea))


def get_name(ea: int) -> str:
    require_ida()
    return ida_name.get_name(ea) or f"sub_{ea:X}"


def set_name(ea: int, name: str) -> None:
    require_ida()
    ida_name.set_name(ea, name, ida_name.SN_NOCHECK)


# ---------------------------------------------------------------------------
# Segment helpers
# ---------------------------------------------------------------------------

def iter_exec_segments():
    """Yield (start_ea, end_ea) for all executable segments."""
    require_ida()
    seg = ida_segment.get_first_seg()
    while seg:
        if seg.perm & ida_segment.SEGPERM_EXEC:
            yield seg.start_ea, seg.end_ea
        seg = ida_segment.get_next_seg(seg.start_ea)


def find_segment_by_name(name: str):
    require_ida()
    seg = ida_segment.get_segm_by_name(name)
    return seg


# ---------------------------------------------------------------------------
# Bit / arithmetic helpers
# ---------------------------------------------------------------------------

def sign_extend(value: int, src_bits: int, dst_bits: int) -> int:
    if value >> (src_bits - 1):
        value -= 1 << src_bits
    return value & ((1 << dst_bits) - 1)


def mask(value: int, bits: int) -> int:
    return value & ((1 << bits) - 1)


def pack_le(value: int, size: int) -> bytes:
    return value.to_bytes(size, "little")


def unpack_le(data: bytes) -> int:
    return int.from_bytes(data, "little")


# ---------------------------------------------------------------------------
# Logging helpers
# ---------------------------------------------------------------------------

def info(msg: str) -> None:
    log.info(msg)
    if HAS_IDA:
        ida_kernwin.msg(f"[VMP] {msg}\n")


def warn(msg: str) -> None:
    log.warning(msg)
    if HAS_IDA:
        ida_kernwin.msg(f"[VMP][!] {msg}\n")


def err(msg: str) -> None:
    log.error(msg)
    if HAS_IDA:
        ida_kernwin.msg(f"[VMP][ERR] {msg}\n")
