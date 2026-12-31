"""Parser for Mem0 JSON memory exports and generic JSON memory snapshots."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from memorylint.domain.models import MemoryKind, MemoryRecord, TrustTier


def _infer_kind(meta: dict[str, Any], raw_kind: Any) -> MemoryKind:
    val = str(raw_kind or meta.get("kind") or meta.get("type") or meta.get("category") or "").lower()
    mapping = {
        "preference": MemoryKind.PREFERENCE,
        "behavioral_rule": MemoryKind.BEHAVIORAL_RULE,
        "rule": MemoryKind.BEHAVIORAL_RULE,
        "instruction": MemoryKind.BEHAVIORAL_RULE,
        "policy": MemoryKind.POLICY_FACT,
        "policy_fact": MemoryKind.POLICY_FACT,
        "episode": MemoryKind.EPISODE,
    }
    return mapping.get(val, MemoryKind.FACT)


class Mem0JsonParser:
    format_name = "mem0_json"

    def can_parse(self, path: Path) -> bool:
        if path.suffix.lower() != ".json":
            return False
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return False
        if isinstance(data, dict):
            if "results" in data and isinstance(data["results"], list):
                return True
            if "memories" in data and isinstance(data["memories"], list):
                return True
            if "memory" in data and isinstance(data["memory"], str):
                return True
        if isinstance(data, list) and data and isinstance(data[0], dict):
            keys = set(data[0].keys())
            if keys & {"memory", "content", "text", "fact"}:
                return True
        return False

    def parse(self, path: Path) -> list[MemoryRecord]:
        data = json.loads(path.read_text(encoding="utf-8"))
        items: list[dict[str, Any]]
        if isinstance(data, dict):
            if isinstance(data.get("results"), list):
                items = [x for x in data["results"] if isinstance(x, dict)]
            elif isinstance(data.get("memories"), list):
                items = [x for x in data["memories"] if isinstance(x, dict)]
            else:
                items = [data]
        elif isinstance(data, list):
            items = [x for x in data if isinstance(x, dict)]
        else:
            return []

        records: list[MemoryRecord] = []
        for idx, item in enumerate(items):
            text = (
                item.get("memory")
                or item.get("content")
                or item.get("text")
                or item.get("fact")
                or ""
            )
            if not isinstance(text, str) or not text.strip():
                continue
            meta = item.get("metadata") if isinstance(item.get("metadata"), dict) else {}
            source_raw = (
                item.get("trust_tier")
                or meta.get("trust_tier")
                or item.get("source")
                or meta.get("source")
                or "unknown"
            )
            rec_id = str(item.get("id") or f"{path.name}:mem:{idx}")
            namespace = str(
                item.get("user_id")
                or item.get("agent_id")
                or meta.get("namespace")
                or "default"
            )
            ts = str(item.get("updated_at") or item.get("created_at") or item.get("timestamp") or "")
            records.append(
                MemoryRecord(
                    record_id=rec_id,
                    content=text,
                    source_path=str(path),
                    store_format=self.format_name,
                    location=f"results[{idx}] (id={rec_id})",
                    trust_tier=TrustTier.parse(source_raw),
                    source_label=str(meta.get("source") or item.get("source") or "unknown"),
                    kind=_infer_kind(meta, item.get("kind")),
                    namespace=namespace,
                    timestamp=ts,
                    metadata=dict(meta),
                )
            )
        return records
