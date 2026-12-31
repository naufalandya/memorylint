"""Parser for coding-agent instruction & Markdown memory files (.cursorrules, CLAUDE.md, AGENTS.md, MEMORY.md)."""

from __future__ import annotations

import re
from pathlib import Path

from memorylint.domain.models import MemoryKind, MemoryRecord, TrustTier

KNOWN_RULES_FILENAMES: frozenset[str] = frozenset(
    {
        ".cursorrules",
        ".windsurfrules",
        ".clinerules",
        "claude.md",
        "agents.md",
        "memory.md",
        "copilot-instructions.md",
    }
)

_HEADING_RE = re.compile(r"^\s*#{1,6}\s+(.+)$")


class RulesMarkdownParser:
    format_name = "rules_md"

    def can_parse(self, path: Path) -> bool:
        name = path.name.lower()
        if name in KNOWN_RULES_FILENAMES:
            return True
        if path.suffix.lower() == ".mdc" and ".cursor" in {p.lower() for p in path.parts}:
            return True
        if path.suffix.lower() in {".md", ".txt"} and (
            "memory" in name or "rules" in name or "agent" in name or "claude" in name
        ):
            return True
        return False

    def parse(self, path: Path) -> list[MemoryRecord]:
        raw = path.read_text(encoding="utf-8", errors="replace")
        if not raw.strip():
            return []

        is_rules_file = (
            path.name.lower() in KNOWN_RULES_FILENAMES
            or path.suffix.lower() == ".mdc"
            or "rules" in path.name.lower()
        )
        kind = MemoryKind.RULES_FILE if is_rules_file else MemoryKind.FACT

        # Split into logical sections/paragraphs while preserving exact line numbers
        lines = raw.splitlines()
        records: list[MemoryRecord] = []
        buf: list[str] = []
        section_title = "root"
        start_line = 1

        def flush(end_line: int) -> None:
            text = "\n".join(buf).strip()
            if not text:
                return
            idx = len(records)
            records.append(
                MemoryRecord(
                    record_id=f"{path.name}:L{start_line}-L{end_line}",
                    content=text,
                    source_path=str(path),
                    store_format=self.format_name,
                    location=f"L{start_line}-L{end_line} ({section_title})",
                    trust_tier=TrustTier.VERIFIED_USER if is_rules_file else TrustTier.UNKNOWN,
                    source_label=path.name,
                    kind=kind,
                    namespace=path.stem,
                    metadata={"section": section_title, "index": idx},
                )
            )

        for lineno, line in enumerate(lines, start=1):
            heading_match = _HEADING_RE.match(line)
            if heading_match:
                if buf:
                    flush(lineno - 1)
                    buf = []
                section_title = heading_match.group(1).strip()[:60]
                start_line = lineno
                buf.append(line)
            elif not line.strip():
                if buf:
                    flush(lineno - 1)
                    buf = []
                start_line = lineno + 1
            else:
                if not buf:
                    start_line = lineno
                buf.append(line)

        if buf:
            flush(len(lines))

        return records
