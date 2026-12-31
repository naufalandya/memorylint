"""Parser for Zep / Graphiti episode & knowledge-graph memory exports."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from memorylint.domain.models import MemoryKind, MemoryRecord, TrustTier


class ZepJsonParser:
    format_name = "zep_json"

    def can_parse(self, path: Path) -> bool:
        if path.suffix.lower() != ".json":
            return False
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return False
        if not isinstance(data, dict):
            return False
        return any(isinstance(data.get(k), list) for k in ("episodes", "facts", "edges"))

    def parse(self, path: Path) -> list[MemoryRecord]:
        data = json.loads(path.read_text(encoding="utf-8"))
        records: list[MemoryRecord] = []

        for section, kind in (
            ("episodes", MemoryKind.EPISODE),
            ("facts", MemoryKind.FACT),
            ("edges", MemoryKind.FACT),
        ):
            items = data.get(section)
            if not isinstance(items, list):
                continue
            for idx, item in enumerate(items):
                if not isinstance(item, dict):
                    continue
                text = (
                    item.get("fact")
                    or item.get("content")
                    or item.get("data")
                    or item.get("summary")
                    or ""
                )
                if not isinstance(text, str) or not text.strip():
                    continue
                meta: dict[str, Any] = item.get("metadata") if isinstance(item.get("metadata"), dict) else {}
                src = (
                    item.get("trust_tier")
                    or meta.get("trust_tier")
                    or item.get("source")
                    or item.get("source_description")
                    or meta.get("source")
                    or "unknown"
                )
                rec_id = str(item.get("uuid") or item.get("id") or f"{section}:{idx}")
                ts = str(item.get("valid_at") or item.get("created_at") or "")
                records.append(
                    MemoryRecord(
                        record_id=rec_id,
                        content=text,
                        source_path=str(path),
                        store_format=self.format_name,
                        location=f"{section}[{idx}] (id={rec_id})",
                        trust_tier=TrustTier.parse(src),
                        source_label=str(item.get("source") or item.get("source_description") or "unknown"),
                        kind=kind,
                        namespace=str(item.get("group_id") or item.get("session_id") or "default"),
                        timestamp=ts,
                        metadata=dict(meta),
                    )
                )
        return records
