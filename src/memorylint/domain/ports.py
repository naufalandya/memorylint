"""Port protocols defining Clean Architecture boundaries."""

from __future__ import annotations

from pathlib import Path
from typing import Protocol

from memorylint.domain.models import Finding, MemoryRecord, ScanReport


class MemoryStoreParser(Protocol):
    """Parses a specific persistent agent memory store format into MemoryRecords."""

    format_name: str

    def can_parse(self, path: Path) -> bool: ...

    def parse(self, path: Path) -> list[MemoryRecord]: ...


class RecordDetector(Protocol):
    """Inspects an individual MemoryRecord for security findings."""

    def detect(self, record: MemoryRecord) -> list[Finding]: ...


class CorpusDetector(Protocol):
    """Inspects a collection of MemoryRecords for cross-record attacks."""

    def detect_corpus(self, records: list[MemoryRecord]) -> list[Finding]: ...


class ReportRenderer(Protocol):
    """Renders a ScanReport to text, JSON, Markdown, or SARIF 2.1.0."""

    format_name: str

    def render(self, report: ScanReport) -> str: ...
