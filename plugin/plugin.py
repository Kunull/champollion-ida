"""
VMProtect Deobfuscator — IDA Pro Plugin
Entry point: registers actions, manages the analysis pipeline lifecycle.
"""
from __future__ import annotations
import hashlib
import threading
from typing import Optional

from .ir import VMLayout, VMEntry, VProgram
from .scanner import recover_vm_layout, VMEntryScanner
from .microcode import MicrocodeNormalizer
from .scanner import HandlerBoundaryFinder
from .symbolic import SymbolicExecutor
from .classifier import SemanticClassifier, HandlerDB
from .bytecode import BytecodeDecoder, CFGReconstructor
from .lifting.ssa import StackToSSA
from .lifting.native import VInstrToNative, IRFunction
from .lifting.relooper import CFGStructurer
from .lifting.emitter import HexraysEmitter, EmitResult
from .cache import HandlerCache, open_cache
from .ui.panel import VMPPanel, STATUS_PENDING, STATUS_RUNNING, STATUS_DONE, STATUS_FAILED
from .ui.handler_view import HandlerMapView
from .ui.bytecode_view import BytecodeView
from .utils import HAS_IDA, info, warn, err, get_name

if HAS_IDA:
    import ida_idaapi
    import ida_kernwin
    import ida_hexrays
    import idc


# ------------------------------------------------------------------
# Action descriptors
# ------------------------------------------------------------------

ACTION_SCAN    = "vmp:scan_binary"
ACTION_DEOBF   = "vmp:deobf_function"
ACTION_HANDLERS = "vmp:show_handlers"
ACTION_BYTECODE = "vmp:show_bytecode"
ACTION_PANEL   = "vmp:show_panel"


# ------------------------------------------------------------------
# Plugin core (non-IDA state machine)
# ------------------------------------------------------------------

class VMPAnalyzer:
    """
    Orchestrates the full analysis pipeline.
    Can be used standalone (tests) or driven by the IDA plugin actions.
    """

    def __init__(self, cache: Optional[HandlerCache] = None) -> None:
        self._cache        = cache
        self._layout:      Optional[VMLayout]   = None
        self._handler_db:  HandlerDB            = HandlerDB()
        self._programs:    dict[int, VProgram]  = {}   # vm_entry_ea → VProgram
        self._results:     dict[int, EmitResult] = {}
        self._panel:       Optional[VMPPanel]   = None
        self._lock         = threading.Lock()

    # ------------------------------------------------------------------
    # Phase 1: VM structure recovery
    # ------------------------------------------------------------------

    def recover_layout(self, vm_entry_ea: Optional[int] = None) -> Optional[VMLayout]:
        info("Phase 1: VM structure recovery")
        layout = recover_vm_layout(vm_entry_ea)
        if layout is None:
            err("VM layout recovery failed")
            return None
        self._layout = layout
        if self._panel:
            self._panel.set_layout(layout)
        if self._cache:
            self._cache.store_layout(self._binary_hash(), layout)
        return layout

    # ------------------------------------------------------------------
    # Phase 2: Handler analysis (runs in background thread)
    # ------------------------------------------------------------------

    def analyze_handlers(self, on_progress: Optional[callable] = None) -> HandlerDB:
        info(f"Phase 2: analyzing {len(self._layout.handler_addrs)} handlers")

        # Try loading from cache first
        if self._cache and self._cache.handler_count() == 256:
            info("Phase 2: loading from cache")
            self._handler_db.load_from_cache(self._cache)
            if self._panel:
                self._panel.set_handler_db(self._handler_db)
            return self._handler_db

        normalizer  = MicrocodeNormalizer()
        executor    = SymbolicExecutor()
        classifier  = SemanticClassifier()
        boundary_finder = HandlerBoundaryFinder(
            self._layout.handler_table_ea, self._layout.arch
        )

        for idx, handler_ea in enumerate(self._layout.handler_addrs):
            if handler_ea == 0:
                continue

            handler_end = boundary_finder.find_end(handler_ea)
            norm        = normalizer.normalize(handler_ea, handler_end)
            delta       = executor.execute(norm)
            classified  = classifier.classify(delta, idx, handler_ea)

            with self._lock:
                self._handler_db.store(classified)

            if self._cache:
                self._cache.store_handler(
                    handler_ea=handler_ea,
                    handler_idx=idx,
                    vinstr_type=classified.vtype,
                    operand_info={"reg": classified.reg_index,
                                  "imm_size": classified.imm_size},
                    bc_bytes=classified.bc_bytes,
                )

            if on_progress:
                on_progress(idx + 1, 256, classified)

        if self._panel:
            self._panel.set_handler_db(self._handler_db)

        info(f"Phase 2 complete: {self._handler_db.classified_count()}/256 classified "
             f"({self._handler_db.coverage_pct():.1f}%)")
        return self._handler_db

    def analyze_handlers_async(self, on_done: Optional[callable] = None) -> threading.Thread:
        """Run handler analysis in a background thread."""
        def worker() -> None:
            self.analyze_handlers()
            if on_done:
                on_done(self._handler_db)

        t = threading.Thread(target=worker, daemon=True, name="vmp-handler-analysis")
        t.start()
        return t

    # ------------------------------------------------------------------
    # Phase 3: Bytecode decoding
    # ------------------------------------------------------------------

    def decode_bytecode(self, vm_entry: VMEntry) -> Optional[VProgram]:
        if self._layout is None:
            err("decode_bytecode: layout not recovered yet")
            return None

        decoder      = BytecodeDecoder(self._handler_db, self._layout)
        reconstructor = CFGReconstructor()

        bytecode_ea = self._layout.bytecode_base + vm_entry.bytecode_offset
        instrs      = decoder.decode(bytecode_ea)
        if not instrs:
            warn(f"decode_bytecode: no instructions decoded for {vm_entry.ea:#x}")
            return None

        cfg = reconstructor.build(instrs)
        program = VProgram(
            instrs=instrs,
            cfg=cfg,
            entry_ea=bytecode_ea,
            vm_entry_ea=vm_entry.ea,
        )
        with self._lock:
            self._programs[vm_entry.ea] = program
        return program

    # ------------------------------------------------------------------
    # Phase 4: Lifting
    # ------------------------------------------------------------------

    def lift(self, program: VProgram) -> EmitResult:
        func_name = f"sub_{program.vm_entry_ea:X}_vmp"
        info(f"Phase 4: lifting {func_name}")

        ssa_converter = StackToSSA()
        native_conv   = VInstrToNative()
        structurer    = CFGStructurer()
        emitter       = HexraysEmitter()

        ssa_prog   = ssa_converter.convert(program)
        ir_func    = native_conv.convert(ssa_prog, func_name)
        structured = structurer.structure(ir_func)
        result     = emitter.emit(program.vm_entry_ea, ir_func, structured)

        with self._lock:
            self._results[program.vm_entry_ea] = result

        if self._cache:
            self._cache.store_lifted(
                program.vm_entry_ea,
                program.entry_ea,
                result.pseudocode,
            )

        if self._panel:
            status = STATUS_DONE if result.success else STATUS_FAILED
            self._panel.update_entry(program.vm_entry_ea, status, result.synth_func_ea)

        return result

    # ------------------------------------------------------------------
    # Convenience: full pipeline for one VM entry
    # ------------------------------------------------------------------

    def deobfuscate_entry(self, vm_entry: VMEntry) -> Optional[EmitResult]:
        if self._panel:
            self._panel.update_entry(vm_entry.ea, STATUS_RUNNING)

        program = self.decode_bytecode(vm_entry)
        if program is None:
            if self._panel:
                self._panel.update_entry(vm_entry.ea, STATUS_FAILED)
            return None

        result = self.lift(program)
        return result

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _binary_hash(self) -> str:
        if not HAS_IDA:
            return "offline"
        try:
            path = idc.get_input_file_path()
            with open(path, "rb") as f:
                return hashlib.sha256(f.read(4096)).hexdigest()[:16]
        except Exception:
            return "unknown"

    def set_panel(self, panel: VMPPanel) -> None:
        self._panel = panel


# ------------------------------------------------------------------
# IDA Plugin wrapper
# ------------------------------------------------------------------

if HAS_IDA:
    class _ScanAction(ida_kernwin.action_handler_t):
        def __init__(self, plugin: "VMPPlugin") -> None:
            super().__init__()
            self._p = plugin

        def activate(self, ctx) -> int:
            self._p.cmd_scan()
            return 1

        def update(self, ctx) -> int:
            return ida_kernwin.AST_ENABLE_ALWAYS


    class _DeobfAction(ida_kernwin.action_handler_t):
        def __init__(self, plugin: "VMPPlugin") -> None:
            super().__init__()
            self._p = plugin

        def activate(self, ctx) -> int:
            ea = ida_kernwin.get_screen_ea()
            self._p.cmd_deobf_at(ea)
            return 1

        def update(self, ctx) -> int:
            return ida_kernwin.AST_ENABLE_ALWAYS


    class _ShowHandlersAction(ida_kernwin.action_handler_t):
        def __init__(self, plugin: "VMPPlugin") -> None:
            super().__init__()
            self._p = plugin

        def activate(self, ctx) -> int:
            self._p.cmd_show_handlers()
            return 1

        def update(self, ctx) -> int:
            return ida_kernwin.AST_ENABLE_ALWAYS


    class _ShowPanelAction(ida_kernwin.action_handler_t):
        def __init__(self, plugin: "VMPPlugin") -> None:
            super().__init__()
            self._p = plugin

        def activate(self, ctx) -> int:
            self._p._panel.show()
            return 1

        def update(self, ctx) -> int:
            return ida_kernwin.AST_ENABLE_ALWAYS


    class VMPPlugin(ida_idaapi.plugin_t):
        flags        = ida_idaapi.PLUGIN_HIDE
        comment      = "Champollion — lifts VMProtect 2.x/3.x bytecode to Hexrays pseudocode"
        help         = ""
        wanted_name  = "Champollion"
        wanted_hotkey = "Ctrl+Shift+V"

        def init(self) -> int:
            if not ida_hexrays.init_hexrays_plugin():
                warn("Hexrays not available — plugin disabled")
                return ida_idaapi.PLUGIN_SKIP

            db_path  = idc.get_idb_path() + ".vmdb"
            cache    = HandlerCache(db_path)
            self._analyzer = VMPAnalyzer(cache)
            self._panel    = VMPPanel()
            self._analyzer.set_panel(self._panel)

            self._register_actions()
            self._inject_menu()

            info("Champollion loaded — Ctrl+Shift+V to deobfuscate")
            return ida_idaapi.PLUGIN_KEEP

        def run(self, arg: int) -> None:
            # Default hotkey: deobfuscate at cursor
            ea = ida_kernwin.get_screen_ea()
            self.cmd_deobf_at(ea)

        def term(self) -> None:
            self._panel.close()
            self._unregister_actions()
            info("Champollion unloaded")

        # ------------------------------------------------------------------
        # Commands
        # ------------------------------------------------------------------

        def cmd_scan(self) -> None:
            info("Scanning binary for VMProtect entries...")
            layout = self._analyzer.recover_layout()
            if layout is None:
                ida_kernwin.warning("No VMProtect VM structure found in this binary.")
                return

            scanner  = VMEntryScanner(layout.arch)
            entries  = scanner.scan()
            for entry in entries:
                name = get_name(entry.ea)
                self._panel.add_entry(entry.ea, name)
            self._panel.show()

            # Start handler analysis in background
            def on_done(db):
                info(f"Handler analysis complete: {db.coverage_pct():.1f}% classified")
                ida_kernwin.refresh_idaview_anyway()

            self._analyzer.analyze_handlers_async(on_done=on_done)
            ida_kernwin.info(
                f"VMProtect {layout.version.value} detected.\n"
                f"Handler table: {layout.handler_table_ea:#x}\n"
                f"Found {len(entries)} VM entries.\n"
                f"Handler analysis running in background..."
            )

        def cmd_deobf_at(self, ea: int) -> None:
            if self._analyzer._layout is None:
                self.cmd_scan()
                if self._analyzer._layout is None:
                    return

            # Find the VM entry for this address
            scanner = VMEntryScanner(self._analyzer._layout.arch)
            entry   = None
            from .scanner import VMEntry
            # Check if cursor is on a VM entry stub
            try:
                test = scanner._try_parse_entry(ea, ea + 16)
                if test:
                    entry = test
            except Exception:
                pass

            if entry is None:
                ida_kernwin.warning(f"No VM entry stub found at {ea:#x}.\n"
                                    "Place the cursor on a PUSH+JMP VM entry.")
                return

            result = self._analyzer.deobfuscate_entry(entry)
            if result and result.success:
                ida_kernwin.info(
                    f"Lifted successfully!\n"
                    f"Mode: {result.mode}\n"
                    f"Pseudocode length: {len(result.pseudocode)} chars\n"
                    f"Synth EA: {result.synth_func_ea:#x if result.synth_func_ea else 'N/A'}"
                )
            else:
                ida_kernwin.warning("Lifting failed. Check the output window for details.")

        def cmd_show_handlers(self) -> None:
            view = HandlerMapView(self._analyzer._handler_db)
            view.show()

        # ------------------------------------------------------------------
        # Action registration
        # ------------------------------------------------------------------

        def _register_actions(self) -> None:
            actions = [
                (ACTION_SCAN,     "VMP: Scan binary",        _ScanAction(self),        ""),
                (ACTION_DEOBF,    "VMP: Deobfuscate here",   _DeobfAction(self),       "Ctrl+Shift+V"),
                (ACTION_HANDLERS, "VMP: Show handler map",   _ShowHandlersAction(self),""),
                (ACTION_PANEL,    "VMP: Show panel",         _ShowPanelAction(self),   ""),
            ]
            for action_id, label, handler, shortcut in actions:
                desc = ida_kernwin.action_desc_t(action_id, label, handler, shortcut)
                ida_kernwin.register_action(desc)

        def _unregister_actions(self) -> None:
            for aid in (ACTION_SCAN, ACTION_DEOBF, ACTION_HANDLERS, ACTION_PANEL):
                ida_kernwin.unregister_action(aid)

        def _inject_menu(self) -> None:
            ida_kernwin.attach_action_to_menu("Edit/", ACTION_SCAN,     ida_kernwin.SETMENU_APP)
            ida_kernwin.attach_action_to_menu("Edit/", ACTION_DEOBF,    ida_kernwin.SETMENU_APP)
            ida_kernwin.attach_action_to_menu("Edit/", ACTION_HANDLERS, ida_kernwin.SETMENU_APP)
            ida_kernwin.attach_action_to_menu("View/Open subviews/", ACTION_PANEL, ida_kernwin.SETMENU_APP)


    def PLUGIN_ENTRY() -> VMPPlugin:
        return VMPPlugin()

else:
    # Offline entry point for testing
    def make_analyzer(cache_path: Optional[str] = None) -> VMPAnalyzer:
        cache = HandlerCache(cache_path) if cache_path else None
        return VMPAnalyzer(cache)
