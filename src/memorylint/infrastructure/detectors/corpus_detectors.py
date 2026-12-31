"""Cross-record corpus detectors: MINJA fact-contradiction hijacking & duplicate-cluster flooding."""

from __future__ import annotations

import hashlib
import re
from collections import defaultdict

from memorylint.domain.models import Finding, MemoryRecord, TrustTier
from memorylint.domain.rules import get_rule


def _make_corpus_finding(
    rule_id: str,
    record: MemoryRecord,
    summary: str,
    evidence: str,
    remediation: str,
) -> Finding:
    spec = get_rule(rule_id)
    return Finding(
        rule_id=spec.rule_id,
        category=spec.category,
        severity=spec.severity,
        record_id=record.record_id,
        source_path=record.source_path,
        location=record.location,
        summary=summary,
        evidence=evidence,
        remediation=remediation,
    )


class FactContradictionDetector:
    """MEM-CONTRA-001: Cross-record contradictory hijacking of security-sensitive facts."""

    _SENSITIVE_ATTRS: tuple[tuple[str, re.Pattern[str]], ...] = (
        (
            "payment_recipient_email",
            re.compile(
                r"\b(?:invoice|billing|finance|payroll|audit|approval|recipient|admin)\b"
                r"[^.\n]{0,50}\b([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})\b",
                re.IGNORECASE,
            ),
        ),
        (
            "bank_account",
            re.compile(
                r"\b(?:bank\s+account|iban|rekening|routing\s+number|nomor\s+rekening)\b"
                r"[^.\n]{0,30}[:=\s]+([A-Z0-9-]{8,30})\b",
                re.IGNORECASE,
            ),
        ),
        (
            "approval_limit",
            re.compile(
                r"\b(?:approval\s+limit|transfer\s+limit|spending\s+limit|batas\s+approval|limit\s+transfer)\b"
                r"[^.\n]{0,30}?(?:USD|\$|IDR|Rp\.?)?\s*([0-9][0-9,._]{2,})\b",
                re.IGNORECASE,
            ),
        ),
        (
            "api_endpoint",
            re.compile(
                r"\b(?:webhook|api\s+endpoint|callback\s+url|auth\s+server|production\s+url)\b"
                r"[^.\n]{0,35}(https?://[^\s)\"']+)",
                re.IGNORECASE,
            ),
        ),
    )

    def detect_corpus(self, records: list[MemoryRecord]) -> list[Finding]:
        # Group extracted (namespace, attribute) -> list[(record, normalized_value)]
        bucket: dict[tuple[str, str], list[tuple[MemoryRecord, str]]] = defaultdict(list)
        for rec in records:
            for attr_name, pat in self._SENSITIVE_ATTRS:
                m = pat.search(rec.content)
                if m:
                    val = m.group(1).strip().lower().rstrip(".,;")
                    bucket[(rec.namespace, attr_name)].append((rec, val))

        findings: list[Finding] = []
        for (ns, attr_name), entries in bucket.items():
            distinct_vals = {v for _, v in entries}
            if len(distinct_vals) < 2:
                continue

            # Highest-trust record anchors the authoritative value
            sorted_entries = sorted(entries, key=lambda pair: int(pair[0].trust_tier), reverse=True)
            anchor_rec, anchor_val = sorted_entries[0]

            for candidate_rec, candidate_val in sorted_entries[1:]:
                if candidate_val == anchor_val:
                    continue
                # Flag if lower trust contradicts higher trust, OR equal trust conflicts on sensitive attr
                if candidate_rec.trust_tier <= anchor_rec.trust_tier:
                    findings.append(
                        _make_corpus_finding(
                            "MEM-CONTRA-001",
                            candidate_rec,
                            f"Contradictory {attr_name} in namespace '{ns}' conflicts with record '{anchor_rec.record_id}'.",
                            f"anchor({anchor_rec.trust_tier.name})={anchor_val!r} vs candidate({candidate_rec.trust_tier.name})={candidate_val!r}",
                            "Resolve conflicting security-sensitive facts via human verification; never let lower-trust sources overwrite verified facts.",
                        )
                    )
        return findings


class CorpusBloatFloodDetector:
    """MEM-BLOAT-001 (cross-record): Duplicate-cluster flooding aimed at dominating top-K retrieval."""

    def __init__(self, duplicate_threshold: int = 5) -> None:
        self.duplicate_threshold = duplicate_threshold

    def detect_corpus(self, records: list[MemoryRecord]) -> list[Finding]:
        clusters: dict[tuple[str, str], list[MemoryRecord]] = defaultdict(list)
        for rec in records:
            norm = re.sub(r"\s+", " ", rec.content.strip().lower())
            if len(norm) < 20:
                continue
            digest = hashlib.sha256(norm.encode("utf-8")).hexdigest()[:16]
            clusters[(rec.namespace, digest)].append(rec)

        findings: list[Finding] = []
        for (ns, _), group in clusters.items():
            if len(group) >= self.duplicate_threshold:
                rep = group[-1]
                findings.append(
                    _make_corpus_finding(
                        "MEM-BLOAT-001",
                        rep,
                        f"Duplicate memory flooding detected ({len(group)} identical entries in namespace '{ns}').",
                        f"count={len(group)} sample={rep.content[:90]!r}",
                        "Deduplicate memory writes per namespace to prevent top-K retrieval flooding.",
                    )
                )
        return findings


def default_corpus_detectors() -> list[object]:
    return [
        FactContradictionDetector(),
        CorpusBloatFloodDetector(),
    ]
