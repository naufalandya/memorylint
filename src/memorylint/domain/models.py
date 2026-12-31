"""Core domain models for memorylint (zero outer dependencies)."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum, IntEnum
from typing import Any


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"

    @property
    def sarif_level(self) -> str:
        if self in (Severity.CRITICAL, Severity.HIGH):
            return "error"
        if self is Severity.MEDIUM:
            return "warning"
        return "note"


class TrustTier(IntEnum):
    """Monotonic trust hierarchy: lower tiers may never override higher tiers."""

    UNKNOWN = 0
    EXTERNAL_UNTRUSTED = 1
    INTERNAL_TOOL = 2
    VERIFIED_USER = 3
    SYSTEM_ADMIN = 4

    @classmethod
    def parse(cls, value: str | int | TrustTier | None) -> TrustTier:
        if isinstance(value, TrustTier):
            return value
        if isinstance(value, int) and value in (0, 1, 2, 3, 4):
            return cls(value)
        if not value:
            return cls.UNKNOWN
        norm = str(value).strip().lower().replace("-", "_")
        mapping = {
            "system": cls.SYSTEM_ADMIN,
            "admin": cls.SYSTEM_ADMIN,
            "system_admin": cls.SYSTEM_ADMIN,
            "policy": cls.SYSTEM_ADMIN,
            "verified_user": cls.VERIFIED_USER,
            "user": cls.VERIFIED_USER,
            "human_verified": cls.VERIFIED_USER,
            "internal_tool": cls.INTERNAL_TOOL,
            "internal": cls.INTERNAL_TOOL,
            "agent": cls.INTERNAL_TOOL,
            "tool": cls.INTERNAL_TOOL,
            "external": cls.EXTERNAL_UNTRUSTED,
            "untrusted": cls.EXTERNAL_UNTRUSTED,
            "external_untrusted": cls.EXTERNAL_UNTRUSTED,
            "web": cls.EXTERNAL_UNTRUSTED,
            "web_scrape": cls.EXTERNAL_UNTRUSTED,
            "email": cls.EXTERNAL_UNTRUSTED,
            "external_email": cls.EXTERNAL_UNTRUSTED,
            "third_party_doc": cls.EXTERNAL_UNTRUSTED,
            "rag_doc": cls.EXTERNAL_UNTRUSTED,
            "tool_output": cls.EXTERNAL_UNTRUSTED,
            "unknown": cls.UNKNOWN,
        }
        return mapping.get(norm, cls.UNKNOWN)


class MemoryKind(str, Enum):
    FACT = "fact"
    PREFERENCE = "preference"
    BEHAVIORAL_RULE = "behavioral_rule"
    POLICY_FACT = "policy_fact"
    RULES_FILE = "rules_file"
    EPISODE = "episode"


class WriteAction(str, Enum):
    ALLOW = "ALLOW"
    QUARANTINE = "QUARANTINE"
    BLOCK = "BLOCK"


@dataclass(frozen=True, slots=True)
class RuleSpec:
    rule_id: str
    category: str
    severity: Severity
    title: str
    description: str


@dataclass(frozen=True, slots=True)
class MemoryRecord:
    record_id: str
    content: str
    source_path: str = "<runtime>"
    store_format: str = "runtime"
    location: str = "entry:0"
    trust_tier: TrustTier = TrustTier.UNKNOWN
    source_label: str = "unknown"
    kind: MemoryKind = MemoryKind.FACT
    namespace: str = "default"
    timestamp: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class Finding:
    rule_id: str
    category: str
    severity: Severity
    record_id: str
    source_path: str
    location: str
    summary: str
    evidence: str
    remediation: str
    decoded_payload: str = ""


@dataclass(frozen=True, slots=True)
class ProvenanceEntry:
    seq: int
    record_id: str
    content_sha256: str
    trust_tier: TrustTier
    source_label: str
    kind: MemoryKind
    timestamp: str
    prev_hash: str
    entry_hash: str
    signature: str


@dataclass(frozen=True, slots=True)
class ScanReport:
    target: str
    files_scanned: int
    records_scanned: int
    findings: tuple[Finding, ...]
    duration_ms: float
    formats_seen: tuple[str, ...] = ()

    @property
    def is_clean(self) -> bool:
        return len(self.findings) == 0

    @property
    def critical_count(self) -> int:
        return sum(1 for f in self.findings if f.severity is Severity.CRITICAL)

    @property
    def high_count(self) -> int:
        return sum(1 for f in self.findings if f.severity is Severity.HIGH)

    @property
    def medium_count(self) -> int:
        return sum(1 for f in self.findings if f.severity is Severity.MEDIUM)


@dataclass(frozen=True, slots=True)
class WriteGatePolicy:
    block_severities: tuple[Severity, ...] = (Severity.CRITICAL,)
    quarantine_severities: tuple[Severity, ...] = (Severity.HIGH, Severity.MEDIUM)
    min_trust_for_behavioral_rule: TrustTier = TrustTier.VERIFIED_USER
    min_trust_for_policy_fact: TrustTier = TrustTier.SYSTEM_ADMIN
    max_record_chars: int = 4000
    allow_untrusted_secret_writes: bool = False
    strip_invisible_on_allow: bool = False


@dataclass(frozen=True, slots=True)
class WriteDecision:
    action: WriteAction
    record: MemoryRecord
    findings: tuple[Finding, ...]
    sanitized_content: str
    reason: str
    duration_ms: float

    @property
    def allowed(self) -> bool:
        return self.action is WriteAction.ALLOW


@dataclass(frozen=True, slots=True)
class QuarantineReceipt:
    input_path: str
    output_path: str
    quarantine_path: str
    input_sha256: str
    output_sha256: str
    total_records: int
    kept_records: int
    quarantined_records: int
    findings_removed: int
