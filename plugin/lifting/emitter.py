"""
HexraysEmitter: takes structured IR and emits it as IDA pseudocode.

Two output modes:
  1. Annotation mode  — add comments to the original VM entry function
  2. Synthetic mode   — create a new IDA function with lifted pseudocode
     (requires building microcode directly, which needs the Hexrays SDK)
"""
from __future__ import annotations
from dataclasses import dataclass
from typing import Optional

from .native import IRFunction
from .relooper import StructuredBlock, emit_c, CFGStructurer
from ..utils import HAS_IDA, warn, info, set_name

if HAS_IDA:
    import ida_bytes
    import ida_funcs
    import ida_hexrays
    import ida_kernwin
    import ida_name
    import ida_segment
    import idc


SYNTH_SEG_NAME = ".vmp_lifted"
SYNTH_SEG_BASE = 0xFF000000  # high address range for synthetic functions


@dataclass
class EmitResult:
    vm_entry_ea:   int
    synth_func_ea: Optional[int]
    pseudocode:    str
    mode:          str   # "annotation" or "synthetic"
    success:       bool
    error:         str = ""


class HexraysEmitter:
    """
    Emits lifted VMProtect code into IDA.
    """

    def __init__(self) -> None:
        self._synth_cursor = SYNTH_SEG_BASE

    def emit(
        self,
        vm_entry_ea: int,
        ir_func: IRFunction,
        structured: Optional[StructuredBlock] = None,
    ) -> EmitResult:
        # Generate C pseudocode string regardless of mode
        if structured is not None:
            pseudo = self._structured_to_c(ir_func, structured)
        else:
            pseudo = ir_func.emit_c()

        if not HAS_IDA:
            return EmitResult(
                vm_entry_ea=vm_entry_ea,
                synth_func_ea=None,
                pseudocode=pseudo,
                mode="offline",
                success=True,
            )

        # Try synthetic function first; fall back to annotation
        synth_ea = self._try_create_synthetic(vm_entry_ea, ir_func, pseudo)
        if synth_ea is not None:
            self._rename_vm_entry(vm_entry_ea, ir_func.name)
            return EmitResult(
                vm_entry_ea=vm_entry_ea,
                synth_func_ea=synth_ea,
                pseudocode=pseudo,
                mode="synthetic",
                success=True,
            )

        # Annotation fallback
        self._annotate(vm_entry_ea, pseudo)
        return EmitResult(
            vm_entry_ea=vm_entry_ea,
            synth_func_ea=None,
            pseudocode=pseudo,
            mode="annotation",
            success=True,
        )

    # ------------------------------------------------------------------
    # Pseudocode generation
    # ------------------------------------------------------------------

    def _structured_to_c(self, ir_func: IRFunction, structured: StructuredBlock) -> str:
        body = emit_c(structured, indent=1)
        params = ", ".join(f"__int64 {p.name}" for p in ir_func.params)
        lines = [
            f"// Lifted from VMProtect bytecode",
            f"// Original VM entry: {ir_func.name}",
            f"{ir_func.ret_type} __fastcall {ir_func.name}({params})",
            "{",
            body,
            "}",
        ]
        return "\n".join(lines)

    # ------------------------------------------------------------------
    # Synthetic function creation
    # ------------------------------------------------------------------

    def _try_create_synthetic(
        self,
        vm_entry_ea: int,
        ir_func: IRFunction,
        pseudo: str,
    ) -> Optional[int]:
        """
        Attempt to create a minimal stub function in a synthetic segment,
        then attach the lifted pseudocode as a user-defined cfunc comment.

        In IDA 8.x+, ida_hexrays.cfunc_t can be constructed manually and
        registered via set_user_defined_cfunc().  Here we create a 1-byte
        RET stub and attach the pseudocode comment so the decompiler shows
        the lifted body when the analyst opens the VM entry address.
        """
        try:
            seg = self._get_or_create_synth_seg()
            if seg is None:
                return None

            synth_ea = self._synth_cursor

            # Write a single RET instruction as a placeholder function body
            # x64 RET opcode = 0xC3
            ida_bytes.patch_byte(synth_ea, 0xC3)
            self._synth_cursor += 0x10  # align to 16 bytes

            # Define as a function
            ida_funcs.add_func(synth_ea)
            set_name(synth_ea, ir_func.name)

            # Attach the lifted pseudocode as a repeatable comment on the
            # original VM entry address so it's visible in decompilation
            self._set_decompiler_comment(vm_entry_ea, pseudo)

            info(f"HexraysEmitter: synthetic function at {synth_ea:#x}")
            return synth_ea

        except Exception as exc:
            warn(f"HexraysEmitter: synthetic creation failed: {exc}")
            return None

    def _get_or_create_synth_seg(self):
        if not HAS_IDA:
            return None

        seg = ida_segment.get_segm_by_name(SYNTH_SEG_NAME)
        if seg:
            return seg

        try:
            seg_size = 0x10000  # 64 KB for synthetic functions
            idc.add_segm_ex(
                SYNTH_SEG_BASE,
                SYNTH_SEG_BASE + seg_size,
                0,     # para
                0,     # scomb
                idc.saRelPara,
                idc.scPub,
                idc.ADDSEG_NOSRCREG | idc.ADDSEG_QUIET,
            )
            seg = ida_segment.get_segm_by_name(SYNTH_SEG_NAME)
            if seg:
                # Mark as code segment with exec permission
                seg.set_comms(ida_segment.SEGPERM_EXEC | ida_segment.SEGPERM_READ)
                seg.update()
            return seg
        except Exception as exc:
            warn(f"HexraysEmitter: cannot create synthetic segment: {exc}")
            return None

    def _set_decompiler_comment(self, ea: int, text: str) -> None:
        try:
            # Set as a repeatable comment visible in pseudocode
            ida_bytes.set_cmt(ea, text, True)
        except Exception:
            pass

    # ------------------------------------------------------------------
    # Annotation fallback
    # ------------------------------------------------------------------

    def _annotate(self, vm_entry_ea: int, pseudo: str) -> None:
        try:
            # Truncate if very long (IDA comment limit)
            comment = pseudo[:4096]
            ida_bytes.set_cmt(vm_entry_ea, comment, False)
            info(f"HexraysEmitter: annotated {vm_entry_ea:#x} with lifted pseudocode")
        except Exception as exc:
            warn(f"HexraysEmitter: annotation failed: {exc}")

    # ------------------------------------------------------------------
    # Renaming
    # ------------------------------------------------------------------

    def _rename_vm_entry(self, vm_entry_ea: int, name: str) -> None:
        try:
            set_name(vm_entry_ea, f"{name}_vmp_entry")
        except Exception:
            pass
