"""Parser for JSONL memory logs (LangMem, LangGraph Store exports, custom agent logs)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from memorylint.domain.models import MemoryKind, MemoryRecord, TrustTier


class JsonlStoreParser:
    format_name = "jsonl_store"

    def can_parse(self, path: Path) -> bool:
        return path.suffix.lower() in {".jsonl", ".ndjson"}

    def parse(self, path: Path) -> list[MemoryRecord]:
        records: list[MemoryRecord] = []
        raw_lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        for lineno, line in enumerate(raw_lines, start=1):
            stripped = line.strip()
            if not stripped:
                continue
            try:
                obj = json.loads(stripped)
            except json.JSONDecodeError:
                continue
            if not isinstance(obj, dict):
                continue

            value = obj.get("value")
            if isinstance(value, dict):
                text = (
                    value.get("content")
                    or value.get("memory")
                    or value.get("text")
                    or value.get("fact")
                    or json.dumps(value, ensure_ascii=False)
                )
            else:
                text = (
                    obj.get("memory")
                    or obj.get("content")
                    or obj.get("text")
                    or obj.get("fact")
                    or (value if isinstance(value, str) else "")
                )

            if not isinstance(text, str) or not text.strip():
                continue

            meta: dict[str, Any] = obj.get("metadata") if isinstance(obj.get("metadata"), dict) else {}
            source_raw = (
                obj.get("trust_tier")
                or meta.get("trust_tier")
                or obj.get("source")
                or meta.get("source")
                or "unknown"
            )
            kind_raw = str(obj.get("kind") or meta.get("kind") or "fact").lower()
            try:
                kind = MemoryKind(kind_raw)
            except ValueError:
                kind = MemoryKind.FACT

            rec_id = str(obj.get("id") or obj.get("key") or f"{path.name}:L{lineno}")
            ns = obj.get("namespace") or "default"
            if isinstance(ns, list):
                ns = "/".join(str(p) for p in ns)

            records.append(
                MemoryRecord(
                    record_id=rec_id,
                    content=text,
                    source_path=str(path),
                    store_format=self.format_name,
                    location=f"L{lineno} (id={rec_id})",
                    trust_tier=TrustTier.parse(source_raw),
                    source_label=str(obj.get("source") or meta.get("source") or "unknown"),
                    kind=kind,
                    namespace=str(ns),
                    timestamp=str(obj.get("timestamp") or obj.get("created_at") or ""),
                    metadata=dict(meta),
                )
            )
        return records
