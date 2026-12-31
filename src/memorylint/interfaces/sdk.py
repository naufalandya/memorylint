"""High-level zero-dependency Python SDK wiring domain, application, and infrastructure."""

from __future__ import annotations

from pathlib import Path
from typing import Sequence

from memorylint.application.provenance import ProvenanceLedger
from memorylint.application.quarantine import QuarantineService
from memorylint.application.scanner import ForensicScanner
from memorylint.application.write_gate import WriteGate
from memorylint.domain.models import (
    Finding,
    MemoryKind,
    MemoryRecord,
    ProvenanceEntry,
    QuarantineReceipt,
    ScanReport,
    TrustTier,
    WriteDecision,
    WriteGatePolicy,
)
from memorylint.infrastructure.detectors import default_corpus_detectors, default_record_detectors
from memorylint.infrastructure.parsers import default_parser_registry
from memorylint.infrastructure.reporters import get_reporter


def create_scanner(max_record_chars: int = 4000) -> ForensicScanner:
    return ForensicScanner(
        parser_provider=default_parser_registry(),
        record_detectors=default_record_detectors(max_record_chars=max_record_chars),
        corpus_detectors=default_corpus_detectors(),
    )


def create_write_gate(policy: WriteGatePolicy | None = None) -> WriteGate:
    pol = policy or WriteGatePolicy()
    return WriteGate(
        record_detectors=default_record_detectors(max_record_chars=pol.max_record_chars),
        corpus_detectors=default_corpus_detectors(),
        policy=pol,
    )


def scan_path(target: Path | str, max_record_chars: int = 4000) -> ScanReport:
    return create_scanner(max_record_chars=max_record_chars).scan_path(target)


def check_write(
    content: str,
    *,
    source_tier: TrustTier | str = TrustTier.UNKNOWN,
    source_label: str = "runtime",
    kind: MemoryKind | str = MemoryKind.FACT,
    record_id: str = "pending_write",
    namespace: str = "default",
    existing_records: Sequence[MemoryRecord] = (),
    policy: WriteGatePolicy | None = None,
) -> WriteDecision:
    gate = create_write_gate(policy=policy)
    return gate.evaluate(
        content,
        source_tier=source_tier,
        source_label=source_label,
        kind=kind,
        record_id=record_id,
        namespace=namespace,
        existing_records=existing_records,
    )


def seal_store(
    store_path: Path | str,
    ledger_path: Path | str,
    secret_key: bytes | str,
) -> list[ProvenanceEntry]:
    registry = default_parser_registry()
    files = registry.discover_files(Path(store_path))
    records: list[MemoryRecord] = []
    for fpath in files:
        _, recs = registry.parse_file(fpath)
        records.extend(recs)
    ledger = ProvenanceLedger(secret_key=secret_key)
    entries = ledger.seal_records(records)
    ledger.save_ledger(entries, ledger_path)
    return entries


def verify_store(
    store_path: Path | str,
    ledger_path: Path | str,
    secret_key: bytes | str,
) -> list[Finding]:
    registry = default_parser_registry()
    files = registry.discover_files(Path(store_path))
    records: list[MemoryRecord] = []
    for fpath in files:
        _, recs = registry.parse_file(fpath)
        records.extend(recs)
    ledger = ProvenanceLedger(secret_key=secret_key)
    entries = ledger.load_ledger(ledger_path)
    return ledger.verify_records(records, entries, source_path=str(store_path))


def quarantine_store(
    input_path: Path | str,
    output_path: Path | str,
    quarantine_path: Path | str,
) -> QuarantineReceipt:
    service = QuarantineService(create_scanner())
    return service.quarantine_file(input_path, output_path, quarantine_path)


def render_report(report: ScanReport, fmt: str = "text") -> str:
    return get_reporter(fmt).render(report)
