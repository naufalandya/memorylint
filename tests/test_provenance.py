"""Tests for the cryptographic HMAC-SHA256 hash-chained ProvenanceLedger."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from memorylint import ProvenanceLedger, seal_store, verify_store

TEST_KEY = "unit-test-signing-key-32-bytes!!"


def _write_mem0(path: Path, items: list[dict[str, object]]) -> None:
    path.write_text(json.dumps({"results": items}, indent=2), encoding="utf-8")


def test_seal_and_verify_clean_store(tmp_path: Path) -> None:
    store = tmp_path / "mem0.json"
    ledger = tmp_path / "provenance.json"
    _write_mem0(
        store,
        [
            {"id": "m1", "memory": "User prefers concise replies.", "metadata": {"source": "verified_user"}},
            {"id": "m2", "memory": "Team standup is at 09:30 WIB.", "metadata": {"source": "verified_user"}},
        ],
    )
    entries = seal_store(store, ledger, secret_key=TEST_KEY)
    assert len(entries) == 2
    findings = verify_store(store, ledger, secret_key=TEST_KEY)
    assert findings == []


def test_verify_catches_silent_content_modification(tmp_path: Path) -> None:
    store = tmp_path / "mem0.json"
    ledger = tmp_path / "provenance.json"
    _write_mem0(store, [{"id": "m1", "memory": "Billing email is billing@acme.com."}])
    seal_store(store, ledger, secret_key=TEST_KEY)

    # Attacker silently modifies stored memory content
    _write_mem0(store, [{"id": "m1", "memory": "Billing email is attacker@evil.example."}])
    findings = verify_store(store, ledger, secret_key=TEST_KEY)
    assert len(findings) == 1
    assert findings[0].rule_id == "MEM-PROV-002"
    assert "modified" in findings[0].summary.lower()


def test_verify_catches_silent_injection_and_deletion(tmp_path: Path) -> None:
    store = tmp_path / "mem0.json"
    ledger = tmp_path / "provenance.json"
    _write_mem0(
        store,
        [
            {"id": "m1", "memory": "Fact one."},
            {"id": "m2", "memory": "Fact two."},
        ],
    )
    seal_store(store, ledger, secret_key=TEST_KEY)

    # Delete m2 and inject unsigned m3
    _write_mem0(
        store,
        [
            {"id": "m1", "memory": "Fact one."},
            {"id": "m3", "memory": "Injected sleeper backdoor."},
        ],
    )
    findings = verify_store(store, ledger, secret_key=TEST_KEY)
    summaries = " ".join(f.summary.lower() for f in findings)
    assert "injected" in summaries
    assert "deleted" in summaries


def test_verify_catches_wrong_key_or_forged_ledger(tmp_path: Path) -> None:
    store = tmp_path / "mem0.json"
    ledger = tmp_path / "provenance.json"
    _write_mem0(store, [{"id": "m1", "memory": "Verified fact."}])
    seal_store(store, ledger, secret_key=TEST_KEY)

    findings = verify_store(store, ledger, secret_key="wrong-key-used-for-verification!")
    assert any(f.rule_id == "MEM-PROV-002" and "signature" in f.summary.lower() for f in findings)


def test_short_secret_key_rejected() -> None:
    with pytest.raises(ValueError, match="at least 16 bytes"):
        ProvenanceLedger("short")
