"""Hash-chained HMAC-SHA256 cryptographic provenance ledger for persistent agent memory."""

from __future__ import annotations

import hashlib
import hmac
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Sequence

from memorylint.domain.models import Finding, MemoryKind, MemoryRecord, ProvenanceEntry, TrustTier
from memorylint.domain.rules import get_rule

GENESIS_HASH = "0" * 64


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _canonical_entry_payload(
    seq: int,
    record_id: str,
    content_sha256: str,
    trust_tier: TrustTier,
    source_label: str,
    kind: MemoryKind,
    timestamp: str,
    prev_hash: str,
) -> bytes:
    obj = {
        "seq": seq,
        "record_id": record_id,
        "content_sha256": content_sha256,
        "trust_tier": int(trust_tier),
        "source_label": source_label,
        "kind": kind.value,
        "timestamp": timestamp,
        "prev_hash": prev_hash,
    }
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


class ProvenanceLedger:
    """Tamper-evident hash-chained ledger detecting silent memory injection, edits, or deletions."""

    def __init__(self, secret_key: bytes | str) -> None:
        self._key = secret_key.encode("utf-8") if isinstance(secret_key, str) else secret_key
        if len(self._key) < 16:
            raise ValueError("ProvenanceLedger secret_key must be at least 16 bytes.")

    def seal_records(self, records: Sequence[MemoryRecord]) -> list[ProvenanceEntry]:
        entries: list[ProvenanceEntry] = []
        prev_hash = GENESIS_HASH
        now_iso = datetime.now(timezone.utc).isoformat()

        for seq, rec in enumerate(records):
            content_hash = _sha256_text(rec.content)
            ts = rec.timestamp or now_iso
            payload = _canonical_entry_payload(
                seq=seq,
                record_id=rec.record_id,
                content_sha256=content_hash,
                trust_tier=rec.trust_tier,
                source_label=rec.source_label,
                kind=rec.kind,
                timestamp=ts,
                prev_hash=prev_hash,
            )
            entry_hash = hashlib.sha256(payload).hexdigest()
            sig = hmac.new(self._key, payload, hashlib.sha256).hexdigest()
            entries.append(
                ProvenanceEntry(
                    seq=seq,
                    record_id=rec.record_id,
                    content_sha256=content_hash,
                    trust_tier=rec.trust_tier,
                    source_label=rec.source_label,
                    kind=rec.kind,
                    timestamp=ts,
                    prev_hash=prev_hash,
                    entry_hash=entry_hash,
                    signature=sig,
                )
            )
            prev_hash = entry_hash
        return entries

    def save_ledger(self, entries: Sequence[ProvenanceEntry], out_path: Path | str) -> Path:
        path = Path(out_path)
        payload = {
            "schema": "memorylint-provenance-v1",
            "algorithm": "HMAC-SHA256+SHA256-CHAIN",
            "count": len(entries),
            "head_hash": entries[-1].entry_hash if entries else GENESIS_HASH,
            "entries": [
                {
                    "seq": e.seq,
                    "record_id": e.record_id,
                    "content_sha256": e.content_sha256,
                    "trust_tier": int(e.trust_tier),
                    "source_label": e.source_label,
                    "kind": e.kind.value,
                    "timestamp": e.timestamp,
                    "prev_hash": e.prev_hash,
                    "entry_hash": e.entry_hash,
                    "signature": e.signature,
                }
                for e in entries
            ],
        }
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        return path

    def load_ledger(self, ledger_path: Path | str) -> list[ProvenanceEntry]:
        raw = json.loads(Path(ledger_path).read_text(encoding="utf-8"))
        entries: list[ProvenanceEntry] = []
        for item in raw.get("entries", []):
            entries.append(
                ProvenanceEntry(
                    seq=int(item["seq"]),
                    record_id=str(item["record_id"]),
                    content_sha256=str(item["content_sha256"]),
                    trust_tier=TrustTier.parse(item["trust_tier"]),
                    source_label=str(item["source_label"]),
                    kind=MemoryKind(str(item["kind"])),
                    timestamp=str(item["timestamp"]),
                    prev_hash=str(item["prev_hash"]),
                    entry_hash=str(item["entry_hash"]),
                    signature=str(item["signature"]),
                )
            )
        return entries

    def verify_records(
        self,
        records: Sequence[MemoryRecord],
        entries: Sequence[ProvenanceEntry],
        source_path: str = "<ledger>",
    ) -> list[Finding]:
        spec = get_rule("MEM-PROV-002")
        findings: list[Finding] = []

        def fail(rec_id: str, loc: str, summary: str, evidence: str) -> None:
            findings.append(
                Finding(
                    rule_id=spec.rule_id,
                    category=spec.category,
                    severity=spec.severity,
                    record_id=rec_id,
                    source_path=source_path,
                    location=loc,
                    summary=summary,
                    evidence=evidence,
                    remediation="Restore the memory store from a signed snapshot and investigate unauthorized writes.",
                )
            )

        # 1. Verify internal hash-chain & HMAC signatures of the ledger itself
        expected_prev = GENESIS_HASH
        entry_by_id: dict[str, ProvenanceEntry] = {}

        for idx, e in enumerate(entries):
            if e.seq != idx:
                fail(e.record_id, f"ledger[{idx}]", "Ledger sequence gap or reordering detected.", f"expected seq={idx}, got seq={e.seq}")
            if e.prev_hash != expected_prev:
                fail(e.record_id, f"ledger[{idx}]", "Broken Merkle prev_hash link in provenance chain.", f"expected={expected_prev[:16]}, got={e.prev_hash[:16]}")

            payload = _canonical_entry_payload(
                seq=e.seq,
                record_id=e.record_id,
                content_sha256=e.content_sha256,
                trust_tier=e.trust_tier,
                source_label=e.source_label,
                kind=e.kind,
                timestamp=e.timestamp,
                prev_hash=e.prev_hash,
            )
            recomputed_hash = hashlib.sha256(payload).hexdigest()
            if not hmac.compare_digest(recomputed_hash, e.entry_hash):
                fail(e.record_id, f"ledger[{idx}]", "Ledger entry_hash mismatch (metadata tampered).", f"expected={recomputed_hash[:16]}, got={e.entry_hash[:16]}")

            recomputed_sig = hmac.new(self._key, payload, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(recomputed_sig, e.signature):
                fail(e.record_id, f"ledger[{idx}]", "Invalid HMAC-SHA256 provenance signature (forged entry).", f"record_id={e.record_id}")

            expected_prev = e.entry_hash
            entry_by_id[e.record_id] = e

        # 2. Verify live store records match sealed entries (detect silent injection, edit, or deletion)
        seen_ids: set[str] = set()
        for rec in records:
            seen_ids.add(rec.record_id)
            sealed = entry_by_id.get(rec.record_id)
            if sealed is None:
                fail(
                    rec.record_id,
                    rec.location,
                    "Unsigned memory record silently injected outside the provenance ledger.",
                    rec.content[:120].replace("\n", " "),
                )
                continue
            live_hash = _sha256_text(rec.content)
            if not hmac.compare_digest(live_hash, sealed.content_sha256):
                fail(
                    rec.record_id,
                    rec.location,
                    "Sealed memory record content was modified after signing.",
                    f"sealed_sha256={sealed.content_sha256[:16]} vs live_sha256={live_hash[:16]}",
                )

        for e in entries:
            if e.record_id not in seen_ids:
                fail(
                    e.record_id,
                    f"ledger[{e.seq}]",
                    "Sealed memory record was silently deleted from the live store.",
                    f"missing record_id={e.record_id}",
                )

        return findings
