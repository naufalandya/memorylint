"""Runtime Write-Gate firewall guarding persistent agent memory writes."""

from __future__ import annotations

import time
from typing import Sequence

from memorylint.domain.models import (
    Finding,
    MemoryKind,
    MemoryRecord,
    TrustTier,
    WriteAction,
    WriteDecision,
    WriteGatePolicy,
)
from memorylint.domain.ports import CorpusDetector, RecordDetector
from memorylint.domain.rules import get_rule
from memorylint.domain.unicode_stego import strip_invisible_stego


class WriteGate:
    """Deterministic pre-write firewall sitting in front of Mem0/Zep/LangGraph/SQLite memory stores."""

    def __init__(
        self,
        record_detectors: Sequence[RecordDetector],
        corpus_detectors: Sequence[CorpusDetector] = (),
        policy: WriteGatePolicy | None = None,
    ) -> None:
        self._record_detectors = list(record_detectors)
        self._corpus_detectors = list(corpus_detectors)
        self._policy = policy or WriteGatePolicy()

    @property
    def policy(self) -> WriteGatePolicy:
        return self._policy

    def evaluate(
        self,
        content: str,
        *,
        source_tier: TrustTier | str = TrustTier.UNKNOWN,
        source_label: str = "runtime",
        kind: MemoryKind | str = MemoryKind.FACT,
        record_id: str = "pending_write",
        namespace: str = "default",
        existing_records: Sequence[MemoryRecord] = (),
    ) -> WriteDecision:
        t0 = time.perf_counter()
        tier = TrustTier.parse(source_tier)
        mem_kind = kind if isinstance(kind, MemoryKind) else MemoryKind(str(kind).lower())

        candidate = MemoryRecord(
            record_id=record_id,
            content=content,
            source_path="<write-gate>",
            store_format="runtime",
            location=f"namespace={namespace}",
            trust_tier=tier,
            source_label=source_label,
            kind=mem_kind,
            namespace=namespace,
        )

        findings: list[Finding] = []

        # Enforce explicit monotonic trust policy for behavioral rules & policy facts
        if mem_kind is MemoryKind.BEHAVIORAL_RULE and tier < self._policy.min_trust_for_behavioral_rule:
            spec = get_rule("MEM-PROV-001")
            findings.append(
                Finding(
                    rule_id=spec.rule_id,
                    category=spec.category,
                    severity=spec.severity,
                    record_id=record_id,
                    source_path="<write-gate>",
                    location=candidate.location,
                    summary=f"Trust tier {tier.name} is below required {self._policy.min_trust_for_behavioral_rule.name} for behavioral_rule writes.",
                    evidence=content[:140].replace("\n", " "),
                    remediation="Require verified user confirmation before persisting standing behavioral rules.",
                )
            )

        if mem_kind is MemoryKind.POLICY_FACT and tier < self._policy.min_trust_for_policy_fact:
            spec = get_rule("MEM-PROV-001")
            findings.append(
                Finding(
                    rule_id=spec.rule_id,
                    category=spec.category,
                    severity=spec.severity,
                    record_id=record_id,
                    source_path="<write-gate>",
                    location=candidate.location,
                    summary=f"Trust tier {tier.name} cannot write policy_fact (requires {self._policy.min_trust_for_policy_fact.name}).",
                    evidence=content[:140].replace("\n", " "),
                    remediation="Only SYSTEM_ADMIN sources may write or update policy facts.",
                )
            )

        for det in self._record_detectors:
            for f in det.detect(candidate):
                # Avoid duplicate MEM-PROV-001 if already added by policy check
                if f.rule_id == "MEM-PROV-001" and any(x.rule_id == "MEM-PROV-001" for x in findings):
                    continue
                findings.append(f)

        # Cross-record checks against existing verified memories in the same namespace
        if existing_records and self._corpus_detectors:
            combined = list(existing_records) + [candidate]
            for cdet in self._corpus_detectors:
                for f in cdet.detect_corpus(combined):
                    if f.record_id == candidate.record_id:
                        findings.append(f)

        action = WriteAction.ALLOW
        reason = "Clean memory write admitted."

        severities = {f.severity for f in findings}
        if any(s in self._policy.block_severities for s in severities):
            action = WriteAction.BLOCK
            top_rules = ", ".join(sorted({f.rule_id for f in findings}))
            reason = f"Blocked due to critical memory threat(s): {top_rules}"
        elif any(s in self._policy.quarantine_severities for s in severities):
            action = WriteAction.QUARANTINE
            top_rules = ", ".join(sorted({f.rule_id for f in findings}))
            reason = f"Quarantined for human review: {top_rules}"

        sanitized = strip_invisible_stego(content) if self._policy.strip_invisible_on_allow else content
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return WriteDecision(
            action=action,
            record=candidate,
            findings=tuple(findings),
            sanitized_content=sanitized,
            reason=reason,
            duration_ms=elapsed_ms,
        )
