"""SQLite-backed persistence for handler analysis results."""
from __future__ import annotations
import json
import sqlite3
import time
from dataclasses import asdict
from pathlib import Path
from typing import Optional

from .ir import VInstrType, VMVersion, VMArch, VMLayout


_SCHEMA = """
CREATE TABLE IF NOT EXISTS handler_results (
    handler_ea   INTEGER NOT NULL,
    handler_idx  INTEGER NOT NULL,
    vinstr_type  TEXT    NOT NULL,
    operand_info TEXT    NOT NULL DEFAULT '{}',
    bc_bytes     INTEGER NOT NULL DEFAULT 0,
    analyzed_at  REAL    NOT NULL,
    PRIMARY KEY (handler_ea, handler_idx)
);

CREATE TABLE IF NOT EXISTS vm_layouts (
    binary_hash  TEXT PRIMARY KEY,
    version      TEXT NOT NULL,
    arch         TEXT NOT NULL,
    vm_entry_ea  INTEGER NOT NULL,
    handler_table_ea INTEGER NOT NULL,
    handler_addrs    TEXT NOT NULL,
    bytecode_base    INTEGER NOT NULL,
    saved_at     REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS lifted_programs (
    vm_entry_ea  INTEGER PRIMARY KEY,
    bytecode_ea  INTEGER NOT NULL,
    listing      TEXT    NOT NULL,
    lifted_at    REAL    NOT NULL
);
"""


class HandlerCache:
    def __init__(self, db_path: str) -> None:
        self._path = db_path
        self._conn = sqlite3.connect(db_path)
        self._conn.row_factory = sqlite3.Row
        self._conn.executescript(_SCHEMA)
        self._conn.commit()

    def close(self) -> None:
        self._conn.close()

    # ------------------------------------------------------------------
    # Handler results
    # ------------------------------------------------------------------

    def store_handler(
        self,
        handler_ea: int,
        handler_idx: int,
        vinstr_type: VInstrType,
        operand_info: dict,
        bc_bytes: int,
    ) -> None:
        self._conn.execute(
            """INSERT OR REPLACE INTO handler_results
               (handler_ea, handler_idx, vinstr_type, operand_info, bc_bytes, analyzed_at)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (handler_ea, handler_idx, vinstr_type.value,
             json.dumps(operand_info), bc_bytes, time.time()),
        )
        self._conn.commit()

    def load_handler(
        self, handler_ea: int, handler_idx: int
    ) -> Optional[tuple[VInstrType, dict, int]]:
        row = self._conn.execute(
            "SELECT vinstr_type, operand_info, bc_bytes FROM handler_results "
            "WHERE handler_ea = ? AND handler_idx = ?",
            (handler_ea, handler_idx),
        ).fetchone()
        if row is None:
            return None
        return (
            VInstrType(row["vinstr_type"]),
            json.loads(row["operand_info"]),
            row["bc_bytes"],
        )

    def all_handlers(self) -> list[dict]:
        rows = self._conn.execute(
            "SELECT * FROM handler_results ORDER BY handler_idx"
        ).fetchall()
        return [dict(r) for r in rows]

    def handler_count(self) -> int:
        return self._conn.execute(
            "SELECT COUNT(*) FROM handler_results"
        ).fetchone()[0]

    # ------------------------------------------------------------------
    # VM layouts
    # ------------------------------------------------------------------

    def store_layout(self, binary_hash: str, layout: VMLayout) -> None:
        self._conn.execute(
            """INSERT OR REPLACE INTO vm_layouts
               (binary_hash, version, arch, vm_entry_ea, handler_table_ea,
                handler_addrs, bytecode_base, saved_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                binary_hash,
                layout.version.value,
                layout.arch.value,
                layout.vm_entry_ea,
                layout.handler_table_ea,
                json.dumps(layout.handler_addrs),
                layout.bytecode_base,
                time.time(),
            ),
        )
        self._conn.commit()

    def load_layout(self, binary_hash: str) -> Optional[VMLayout]:
        row = self._conn.execute(
            "SELECT * FROM vm_layouts WHERE binary_hash = ?",
            (binary_hash,),
        ).fetchone()
        if row is None:
            return None
        return VMLayout(
            version=VMVersion(row["version"]),
            arch=VMArch(row["arch"]),
            vm_entry_ea=row["vm_entry_ea"],
            handler_table_ea=row["handler_table_ea"],
            handler_addrs=json.loads(row["handler_addrs"]),
            bytecode_base=row["bytecode_base"],
        )

    # ------------------------------------------------------------------
    # Lifted programs
    # ------------------------------------------------------------------

    def store_lifted(self, vm_entry_ea: int, bytecode_ea: int, listing: str) -> None:
        self._conn.execute(
            """INSERT OR REPLACE INTO lifted_programs
               (vm_entry_ea, bytecode_ea, listing, lifted_at)
               VALUES (?, ?, ?, ?)""",
            (vm_entry_ea, bytecode_ea, listing, time.time()),
        )
        self._conn.commit()

    def load_lifted(self, vm_entry_ea: int) -> Optional[str]:
        row = self._conn.execute(
            "SELECT listing FROM lifted_programs WHERE vm_entry_ea = ?",
            (vm_entry_ea,),
        ).fetchone()
        return row["listing"] if row else None


def open_cache(idb_path: str) -> HandlerCache:
    db_path = idb_path + ".vmdb"
    return HandlerCache(db_path)
