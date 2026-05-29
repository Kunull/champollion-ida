"""
Main UI panel: dockable window showing VM entries, analysis progress,
handler coverage, and lifted results.
"""
from __future__ import annotations
from typing import Optional, Callable

from ..utils import HAS_IDA, warn

if HAS_IDA:
    import ida_kernwin
    import ida_hexrays


# Column indices
COL_EA      = 0
COL_NAME    = 1
COL_STATUS  = 2
COL_SYNTH   = 3
NUM_COLS    = 4

STATUS_PENDING  = "Pending"
STATUS_RUNNING  = "Analyzing..."
STATUS_DONE     = "Lifted ✓"
STATUS_PARTIAL  = "Partial"
STATUS_FAILED   = "Failed"


class VMPPanel:
    """
    Dockable IDA widget showing:
      - Binary metadata (version, arch, handler table EA)
      - Handler coverage bar
      - Per-VM-entry status table
      - Action buttons
    """

    TITLE = "Champollion"

    def __init__(self) -> None:
        self._entries:   list[dict] = []       # {ea, name, status, synth_ea}
        self._layout:    Optional[object] = None
        self._handler_db: Optional[object] = None
        self._form:      Optional[object] = None

    # ------------------------------------------------------------------
    # Public API called by the plugin core
    # ------------------------------------------------------------------

    def set_layout(self, layout) -> None:
        self._layout = layout
        self._refresh()

    def set_handler_db(self, db) -> None:
        self._handler_db = db
        self._refresh()

    def add_entry(self, ea: int, name: str) -> None:
        for e in self._entries:
            if e["ea"] == ea:
                return
        self._entries.append({
            "ea":      ea,
            "name":    name,
            "status":  STATUS_PENDING,
            "synth_ea": None,
        })
        self._refresh()

    def update_entry(self, ea: int, status: str, synth_ea: Optional[int] = None) -> None:
        for e in self._entries:
            if e["ea"] == ea:
                e["status"]   = status
                if synth_ea is not None:
                    e["synth_ea"] = synth_ea
                break
        self._refresh()

    def show(self) -> None:
        if not HAS_IDA:
            return
        self._create_or_focus()

    def close(self) -> None:
        if self._form and HAS_IDA:
            try:
                ida_kernwin.close_widget(self._form, 0)
            except Exception:
                pass
        self._form = None

    # ------------------------------------------------------------------
    # IDA widget plumbing
    # ------------------------------------------------------------------

    def _create_or_focus(self) -> None:
        if not HAS_IDA:
            return
        if self._form:
            ida_kernwin.activate_widget(self._form, True)
            return
        # Open a new chooser-based widget
        self._form = self._open_chooser()

    def _open_chooser(self):
        """
        Opens a simple list chooser showing VM entries.
        In production this would be a full custom PluginForm; here we use
        the simpler Choose API which is available in all IDA versions.
        """
        try:
            chooser = _VMEntryChooser(self)
            chooser.Show(self.TITLE)
            return chooser
        except Exception as exc:
            warn(f"Panel: failed to open chooser: {exc}")
            return None

    def _refresh(self) -> None:
        if self._form and hasattr(self._form, "refresh"):
            try:
                self._form.refresh()
            except Exception:
                pass

    # ------------------------------------------------------------------
    # Summary text (used by chooser)
    # ------------------------------------------------------------------

    def summary_lines(self) -> list[str]:
        lines = []
        if self._layout:
            lines.append(f"VMProtect {self._layout.version.value}  |  "
                         f"Arch: {self._layout.arch.value}  |  "
                         f"Handler table: {self._layout.handler_table_ea:#x}")
        if self._handler_db:
            classified = self._handler_db.classified_count()
            total      = classified + self._handler_db.unknown_count()
            lines.append(f"Handlers classified: {classified}/{total}  "
                         f"({self._handler_db.coverage_pct():.1f}%)")
        done = sum(1 for e in self._entries if e["status"] == STATUS_DONE)
        lines.append(f"VM entries: {done}/{len(self._entries)} lifted")
        return lines

    def entry_rows(self) -> list[list[str]]:
        rows = []
        for e in self._entries:
            synth = f"{e['synth_ea']:#x}" if e["synth_ea"] else "—"
            rows.append([
                f"{e['ea']:#010x}",
                e["name"],
                e["status"],
                synth,
            ])
        return rows


if HAS_IDA:
    class _VMEntryChooser(ida_kernwin.Choose):
        """Simple IDA chooser listing VM entries."""
        COLS = [
            ["Address",       ida_kernwin.Choose.CHCOL_HEX   | 12],
            ["Name",          ida_kernwin.Choose.CHCOL_PLAIN  | 24],
            ["Status",        ida_kernwin.Choose.CHCOL_PLAIN  | 14],
            ["Synth EA",      ida_kernwin.Choose.CHCOL_HEX    | 14],
        ]

        def __init__(self, panel: VMPPanel) -> None:
            super().__init__(
                VMPPanel.TITLE,
                self.COLS,
                flags=ida_kernwin.Choose.CH_KEEP | ida_kernwin.Choose.CH_RESTORE,
            )
            self._panel = panel

        def OnGetSize(self) -> int:
            return len(self._panel._entries)

        def OnGetLine(self, n: int) -> list[str]:
            rows = self._panel.entry_rows()
            return rows[n] if n < len(rows) else [""] * NUM_COLS

        def OnSelectLine(self, n: int) -> None:
            if n < len(self._panel._entries):
                ea = self._panel._entries[n]["ea"]
                ida_kernwin.jumpto(ea)

        def OnRefresh(self, n: int) -> object:
            return self.adjust_last_item(n)
