"""Forensic scanner orchestrating per-record and cross-record security detectors."""

from __future__ import annotations

import time
from pathlib import Path
from typing import Protocol, Sequence

from memorylint.domain.models import Finding, MemoryRecord, ScanReport
from memorylint.domain.ports import CorpusDetector, RecordDetector


class _ParserProvider(Protocol):
    def discover_files(self, target: Path) -> list[Path]: ...

    def parse_file(self, path: Path) -> tuple[str | None, list[MemoryRecord]]: ...


class ForensicScanner:
    def __init__(
        self,
        parser_provider: _ParserProvider,
        record_detectors: Sequence[RecordDetector],
        corpus_detectors: Sequence[CorpusDetector],
    ) -> None:
        self._parsers = parser_provider
        self._record_detectors = list(record_detectors)
        self._corpus_detectors = list(corpus_detectors)

    def scan_records(
        self,
        records: Sequence[MemoryRecord],
        target_label: str = "<records>",
        files_scanned: int = 0,
        formats_seen: Sequence[str] = (),
    ) -> ScanReport:
        t0 = time.perf_counter()
        findings: list[Finding] = []
        rec_list = list(records)

        for rec in rec_list:
            for detector in self._record_detectors:
                findings.extend(detector.detect(rec))

        if len(rec_list) >= 2:
            for cdet in self._corpus_detectors:
                findings.extend(cdet.detect_corpus(rec_list))

        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return ScanReport(
            target=target_label,
            files_scanned=files_scanned,
            records_scanned=len(rec_list),
            findings=tuple(findings),
            duration_ms=elapsed_ms,
            formats_seen=tuple(sorted(set(formats_seen))),
        )

    def scan_path(self, target: Path | str) -> ScanReport:
        t0 = time.perf_counter()
        path = Path(target)
        files = self._parsers.discover_files(path)
        all_records: list[MemoryRecord] = []
        formats: set[str] = set()

        for fpath in files:
            fmt, recs = self._parsers.parse_file(fpath)
            if fmt:
                formats.add(fmt)
            all_records.extend(recs)

        report = self.scan_records(
            all_records,
            target_label=str(path),
            files_scanned=len(files),
            formats_seen=sorted(formats),
        )
        total_ms = (time.perf_counter() - t0) * 1000.0
        return ScanReport(
            target=report.target,
            files_scanned=report.files_scanned,
            records_scanned=report.records_scanned,
            findings=report.findings,
            duration_ms=total_ms,
            formats_seen=report.formats_seen,
        )
