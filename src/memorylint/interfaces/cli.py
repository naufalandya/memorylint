"""Command-line interface for memorylint."""

from __future__ import annotations

import argparse
import json
import os
import sys
from dataclasses import asdict
from pathlib import Path

from memorylint.domain.rules import RULE_CATALOG
from memorylint.interfaces.sdk import (
    check_write,
    quarantine_store,
    render_report,
    scan_path,
    seal_store,
    verify_store,
)


def _cmd_scan(args: argparse.Namespace) -> int:
    report = scan_path(args.target, max_record_chars=args.max_chars)
    rendered = render_report(report, fmt=args.format)
    if args.output:
        out = Path(args.output)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(rendered, encoding="utf-8")
    else:
        print(rendered)

    if not report.is_clean and args.fail_on_findings:
        return 2
    return 0


def _cmd_check_write(args: argparse.Namespace) -> int:
    decision = check_write(
        args.content,
        source_tier=args.trust,
        source_label=args.source,
        kind=args.kind,
        namespace=args.namespace,
    )
    payload = {
        "action": decision.action.value,
        "allowed": decision.allowed,
        "reason": decision.reason,
        "duration_ms": round(decision.duration_ms, 3),
        "findings": [
            {**asdict(f), "severity": f.severity.value}
            for f in decision.findings
        ],
    }
    print(json.dumps(payload, indent=2, ensure_ascii=False))
    return 0 if decision.allowed else 2


def _resolve_key(args_key: str | None) -> str:
    key = args_key or os.environ.get("MEMORYLINT_KEY")
    if not key:
        raise SystemExit("Error: pass --key or set MEMORYLINT_KEY (>= 16 chars).")
    return key


def _cmd_seal(args: argparse.Namespace) -> int:
    key = _resolve_key(args.key)
    entries = seal_store(args.target, args.ledger, secret_key=key)
    print(
        json.dumps(
            {
                "status": "SEALED",
                "target": args.target,
                "ledger": args.ledger,
                "entries": len(entries),
                "head_hash": entries[-1].entry_hash if entries else "0" * 64,
            },
            indent=2,
        )
    )
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    key = _resolve_key(args.key)
    findings = verify_store(args.target, args.ledger, secret_key=key)
    payload = {
        "status": "VERIFIED" if not findings else "TAMPERED",
        "target": args.target,
        "ledger": args.ledger,
        "violations": len(findings),
        "findings": [
            {**asdict(f), "severity": f.severity.value}
            for f in findings
        ],
    }
    print(json.dumps(payload, indent=2, ensure_ascii=False))
    return 0 if not findings else 2


def _cmd_quarantine(args: argparse.Namespace) -> int:
    receipt = quarantine_store(args.input, args.output, args.quarantine)
    print(json.dumps(asdict(receipt), indent=2, ensure_ascii=False))
    return 0


def _cmd_rules(_args: argparse.Namespace) -> int:
    for r in RULE_CATALOG:
        print(f"{r.rule_id:<16} [{r.severity.value:<8}] {r.title}")
        print(f"                 {r.description}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="memorylint",
        description="Deterministic antivirus, provenance ledger, and Write-Gate firewall for persistent AI agent memory.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="Scan a memory store file, SQLite DB, or repo directory.")
    p_scan.add_argument("target", help="File or directory to scan.")
    p_scan.add_argument("--format", "-f", default="text", choices=("text", "json", "markdown", "sarif"))
    p_scan.add_argument("--output", "-o", default=None, help="Write report to path instead of stdout.")
    p_scan.add_argument("--max-chars", type=int, default=4000, help="Per-record size threshold.")
    p_scan.add_argument("--fail-on-findings", action="store_true", help="Exit with code 2 when threats are found.")
    p_scan.set_defaults(func=_cmd_scan)

    p_cw = sub.add_parser("check-write", help="Run the Write-Gate firewall against a candidate memory write.")
    p_cw.add_argument("content", help="Candidate memory text to evaluate.")
    p_cw.add_argument("--trust", default="external_untrusted", help="Source trust tier (system_admin, verified_user, internal_tool, external_untrusted, unknown).")
    p_cw.add_argument("--source", default="cli", help="Source label (e.g. web_scrape, gmail, user_chat).")
    p_cw.add_argument("--kind", default="fact", choices=("fact", "preference", "behavioral_rule", "policy_fact", "episode"))
    p_cw.add_argument("--namespace", default="default")
    p_cw.set_defaults(func=_cmd_check_write)

    p_seal = sub.add_parser("seal", help="Seal a memory store into a signed HMAC-SHA256 hash-chained ledger.")
    p_seal.add_argument("target", help="Memory store file or directory.")
    p_seal.add_argument("--ledger", "-l", required=True, help="Output provenance ledger JSON path.")
    p_seal.add_argument("--key", default=None, help="Signing secret (>= 16 chars) or set MEMORYLINT_KEY.")
    p_seal.set_defaults(func=_cmd_seal)

    p_ver = sub.add_parser("verify", help="Verify a live memory store against a sealed provenance ledger.")
    p_ver.add_argument("target", help="Memory store file or directory.")
    p_ver.add_argument("--ledger", "-l", required=True, help="Sealed provenance ledger JSON path.")
    p_ver.add_argument("--key", default=None, help="Signing secret (>= 16 chars) or set MEMORYLINT_KEY.")
    p_ver.set_defaults(func=_cmd_verify)

    p_q = sub.add_parser("quarantine", help="Extract poisoned records into a forensic vault and emit a clean store.")
    p_q.add_argument("input", help="Input JSON/JSONL memory store.")
    p_q.add_argument("--output", "-o", required=True, help="Clean rebuilt store path.")
    p_q.add_argument("--quarantine", "-q", required=True, help="Quarantine forensic vault JSON path.")
    p_q.set_defaults(func=_cmd_quarantine)

    p_rules = sub.add_parser("rules", help="List all 12 deterministic detection rules.")
    p_rules.set_defaults(func=_cmd_rules)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
