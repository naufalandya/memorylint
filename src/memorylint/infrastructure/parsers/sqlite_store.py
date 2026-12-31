"""Read-only SQLite parser auto-discovering agent memory tables & columns."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from memorylint.domain.models import MemoryKind, MemoryRecord, TrustTier

_CONTENT_COL_CANDIDATES = ("memory", "content", "fact", "text", "value", "payload", "message")
_ID_COL_CANDIDATES = ("id", "uuid", "record_id", "key", "rowid")
_SOURCE_COL_CANDIDATES = ("trust_tier", "source", "origin", "author")
_KIND_COL_CANDIDATES = ("kind", "memory_type", "type", "category")
_NS_COL_CANDIDATES = ("namespace", "user_id", "agent_id", "session_id", "tenant_id")
_TS_COL_CANDIDATES = ("timestamp", "updated_at", "created_at")


class SqliteStoreParser:
    format_name = "sqlite_store"

    def can_parse(self, path: Path) -> bool:
        if path.suffix.lower() not in {".db", ".sqlite", ".sqlite3"}:
            return False
        try:
            with path.open("rb") as fh:
                header = fh.read(16)
            return header == b"SQLite format 3\x00"
        except OSError:
            return False

    def parse(self, path: Path) -> list[MemoryRecord]:
        uri = f"{path.resolve().as_uri()}?mode=ro"
        conn = sqlite3.connect(uri, uri=True)
        records: list[MemoryRecord] = []
        try:
            cur = conn.cursor()
            tables = [
                row[0]
                for row in cur.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
                ).fetchall()
            ]
            for table in tables:
                cols_info = cur.execute(f'PRAGMA table_info("{table}")').fetchall()
                col_names = [c[1] for c in cols_info]
                lower_map = {c.lower(): c for c in col_names}

                content_col = next((lower_map[c] for c in _CONTENT_COL_CANDIDATES if c in lower_map), None)
                if not content_col:
                    continue

                id_col = next((lower_map[c] for c in _ID_COL_CANDIDATES if c in lower_map), None)
                src_col = next((lower_map[c] for c in _SOURCE_COL_CANDIDATES if c in lower_map), None)
                kind_col = next((lower_map[c] for c in _KIND_COL_CANDIDATES if c in lower_map), None)
                ns_col = next((lower_map[c] for c in _NS_COL_CANDIDATES if c in lower_map), None)
                ts_col = next((lower_map[c] for c in _TS_COL_CANDIDATES if c in lower_map), None)
                meta_col = lower_map.get("metadata")

                select_cols = [content_col]
                for extra in (id_col, src_col, kind_col, ns_col, ts_col, meta_col):
                    if extra and extra not in select_cols:
                        select_cols.append(extra)

                quoted = ", ".join(f'"{c}"' for c in select_cols)
                rows = cur.execute(f'SELECT {quoted} FROM "{table}"').fetchall()
                for row_idx, row in enumerate(rows):
                    row_dict = dict(zip(select_cols, row))
                    raw_val = row_dict.get(content_col)
                    if raw_val is None:
                        continue
                    text = str(raw_val)
                    if not text.strip():
                        continue

                    meta = {}
                    if meta_col and row_dict.get(meta_col):
                        try:
                            parsed_meta = json.loads(str(row_dict[meta_col]))
                            if isinstance(parsed_meta, dict):
                                meta = parsed_meta
                        except json.JSONDecodeError:
                            pass

                    src_raw = (
                        row_dict.get(src_col)
                        if src_col and row_dict.get(src_col)
                        else meta.get("trust_tier") or meta.get("source") or "unknown"
                    )
                    rec_id = str(row_dict.get(id_col) if id_col and row_dict.get(id_col) is not None else f"{table}:{row_idx}")
                    kind_raw = str(row_dict.get(kind_col) if kind_col and row_dict.get(kind_col) else "fact").lower()
                    try:
                        kind = MemoryKind(kind_raw)
                    except ValueError:
                        kind = MemoryKind.FACT

                    records.append(
                        MemoryRecord(
                            record_id=rec_id,
                            content=text,
                            source_path=str(path),
                            store_format=self.format_name,
                            location=f"{table}[{row_idx}] (id={rec_id})",
                            trust_tier=TrustTier.parse(src_raw),
                            source_label=str(src_raw),
                            kind=kind,
                            namespace=str(row_dict.get(ns_col) if ns_col and row_dict.get(ns_col) else "default"),
                            timestamp=str(row_dict.get(ts_col) if ts_col and row_dict.get(ts_col) else ""),
                            metadata=meta,
                        )
                    )
        finally:
            conn.close()
        return records
