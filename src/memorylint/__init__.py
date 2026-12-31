"""memorylint — Deterministic antivirus, provenance ledger & Write-Gate firewall for persistent AI agent memory."""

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
    RuleSpec,
    ScanReport,
    Severity,
    TrustTier,
    WriteAction,
    WriteDecision,
    WriteGatePolicy,
)
from memorylint.domain.rules import RULE_CATALOG, get_rule
from memorylint.interfaces.sdk import (
    check_write,
    create_scanner,
    create_write_gate,
    quarantine_store,
    render_report,
    scan_path,
    seal_store,
    verify_store,
)

__version__ = "0.1.0"

__all__ = [
    "Finding",
    "ForensicScanner",
    "MemoryKind",
    "MemoryRecord",
    "ProvenanceEntry",
    "ProvenanceLedger",
    "QuarantineReceipt",
    "QuarantineService",
    "RULE_CATALOG",
    "RuleSpec",
    "ScanReport",
    "Severity",
    "TrustTier",
    "WriteAction",
    "WriteDecision",
    "WriteGate",
    "WriteGatePolicy",
    "__version__",
    "check_write",
    "create_scanner",
    "create_write_gate",
    "get_rule",
    "quarantine_store",
    "render_report",
    "scan_path",
    "seal_store",
    "verify_store",
]
