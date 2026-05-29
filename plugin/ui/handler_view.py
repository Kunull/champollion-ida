"""
Handler map view: shows the 256-entry handler table with classification results.
"""
from __future__ import annotations
from ..utils import HAS_IDA, warn
from ..classifier import HandlerDB
from ..ir import VInstrType

if HAS_IDA:
    import ida_kernwin


class HandlerMapView:
    """
    Dockable chooser showing each of the 256 handler table entries with:
      - Index (0–255)
      - Handler EA
      - Classified VInstrType
      - Bytecode bytes consumed
    """

    TITLE = "VMP Handler Map"

    def __init__(self, db: HandlerDB) -> None:
        self._db   = db
        self._form = None

    def show(self) -> None:
        if not HAS_IDA:
            self._print_text()
            return
        if self._form:
            ida_kernwin.activate_widget(self._form, True)
            return
        try:
            chooser = _HandlerChooser(self._db)
            chooser.Show(self.TITLE)
            self._form = chooser
        except Exception as exc:
            warn(f"HandlerMapView: {exc}")

    def _print_text(self) -> None:
        print(f"\n{'Idx':>4}  {'Handler EA':>12}  {'Type':<20}  {'BC bytes':>8}")
        print("-" * 56)
        for h in self._db.all():
            print(f"{h.index:>4}  {h.handler_ea:#012x}  {h.vtype.value:<20}  {h.bc_bytes:>8}")


if HAS_IDA:
    class _HandlerChooser(ida_kernwin.Choose):
        COLS = [
            ["Idx",        ida_kernwin.Choose.CHCOL_DEC  |  4],
            ["Handler EA", ida_kernwin.Choose.CHCOL_HEX  | 14],
            ["Type",       ida_kernwin.Choose.CHCOL_PLAIN| 20],
            ["BC bytes",   ida_kernwin.Choose.CHCOL_DEC  |  8],
        ]

        def __init__(self, db: HandlerDB) -> None:
            super().__init__(
                HandlerMapView.TITLE,
                self.COLS,
                flags=ida_kernwin.Choose.CH_KEEP,
            )
            self._db = db

        def OnGetSize(self) -> int:
            return len(self._db.all())

        def OnGetLine(self, n: int) -> list[str]:
            handlers = self._db.all()
            if n >= len(handlers):
                return [""] * 4
            h = handlers[n]
            return [
                str(h.index),
                f"{h.handler_ea:#x}",
                h.vtype.value,
                str(h.bc_bytes),
            ]

        def OnSelectLine(self, n: int) -> None:
            handlers = self._db.all()
            if n < len(handlers):
                ida_kernwin.jumpto(handlers[n].handler_ea)
