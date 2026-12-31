"""Output renderers: human text, structured JSON, GitHub PR Markdown, and SARIF 2.1.0."""

from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path

from memorylint.domain.models import ScanReport
from memorylint.domain.rules import RULE_CATALOG


class TextReporter:
    format_name = "text"

    def render(self, report: ScanReport) -> str:
        lines: list[str] = [
            f"memorylint scan: {report.target}",
            f"files={report.files_scanned}  records={report.records_scanned}  "
            f"findings={len(report.findings)}  "
            f"(CRIT={report.critical_count} HIGH={report.high_count} MED={report.medium_count})  "
            f"time={report.duration_ms:.2f}ms",
        ]
        if report.is_clean:
            lines.append("STATUS: CLEAN (0 persistent memory threats found)")
            return "\n".join(lines)

        lines.append("-" * 78)
        for f in report.findings:
            lines.append(f"[{f.severity.value}] {f.rule_id}  {f.source_path} :: {f.location}")
            lines.append(f"  Summary : {f.summary}")
            lines.append(f"  Evidence: {f.evidence}")
            if f.decoded_payload:
                lines.append(f"  Decoded : {f.decoded_payload}")
            lines.append(f"  Fix     : {f.remediation}")
        return "\n".join(lines)


class JsonReporter:
    format_name = "json"

    def render(self, report: ScanReport) -> str:
        payload = {
            "target": report.target,
            "is_clean": report.is_clean,
            "files_scanned": report.files_scanned,
            "records_scanned": report.records_scanned,
            "formats_seen": list(report.formats_seen),
            "duration_ms": round(report.duration_ms, 3),
            "summary": {
                "total": len(report.findings),
                "critical": report.critical_count,
                "high": report.high_count,
                "medium": report.medium_count,
            },
            "findings": [
                {
                    **asdict(f),
                    "severity": f.severity.value,
                }
                for f in report.findings
            ],
        }
        return json.dumps(payload, indent=2, ensure_ascii=False)


class MarkdownReporter:
    format_name = "markdown"

    def render(self, report: ScanReport) -> str:
        status = "CLEAN" if report.is_clean else f"FAILED ({len(report.findings)} findings)"
        lines: list[str] = [
            f"## memorylint Forensic Audit — {status}",
            "",
            f"- **Target:** `{report.target}`",
            f"- **Scanned:** `{report.files_scanned}` files / `{report.records_scanned}` memory records in `{report.duration_ms:.2f} ms`",
            f"- **Severity Breakdown:** CRITICAL=`{report.critical_count}` · HIGH=`{report.high_count}` · MEDIUM=`{report.medium_count}`",
            "",
        ]
        if report.is_clean:
            lines.append("No sleeper triggers, exfiltration directives, rules backdoors, or provenance violations detected.")
            return "\n".join(lines)

        lines.append("| Severity | Rule | Location | Summary | Evidence |")
        lines.append("| :--- | :--- | :--- | :--- | :--- |")
        for f in report.findings:
            loc = f"`{Path(f.source_path).name}` ({f.location})"
            ev = f.evidence.replace("|", "\\|")[:100]
            lines.append(f"| **{f.severity.value}** | `{f.rule_id}` | {loc} | {f.summary} | `{ev}` |")
        return "\n".join(lines)


class SarifReporter:
    format_name = "sarif"

    def render(self, report: ScanReport) -> str:
        rules_section = [
            {
                "id": r.rule_id,
                "name": r.title,
                "shortDescription": {"text": r.title},
                "fullDescription": {"text": r.description},
                "defaultConfiguration": {"level": r.severity.sarif_level},
                "properties": {"tags": ["security", "ai-memory", r.category]},
            }
            for r in RULE_CATALOG
        ]

        results = []
        for f in report.findings:
            uri = f.source_path.replace("\\", "/")
            msg = f"{f.summary} Evidence: {f.evidence}"
            if f.decoded_payload:
                msg += f" Decoded hidden payload: {f.decoded_payload}"
            results.append(
                {
                    "ruleId": f.rule_id,
                    "level": f.severity.sarif_level,
                    "message": {"text": msg},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": uri},
                                "region": {"snippet": {"text": f.evidence[:200]}},
                            },
                            "logicalLocations": [
                                {"name": f.record_id, "fullyQualifiedName": f.location}
                            ],
                        }
                    ],
                }
            )

        sarif = {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "memorylint",
                            "version": "0.1.0",
                            "informationUri": "https://github.com/naufalandya/memorylint",
                            "rules": rules_section,
                        }
                    },
                    "results": results,
                }
            ],
        }
        return json.dumps(sarif, indent=2, ensure_ascii=False)


def get_reporter(fmt: str) -> TextReporter | JsonReporter | MarkdownReporter | SarifReporter:
    norm = fmt.strip().lower()
    if norm == "text":
        return TextReporter()
    if norm == "json":
        return JsonReporter()
    if norm in ("md", "markdown"):
        return MarkdownReporter()
    if norm == "sarif":
        return SarifReporter()
    raise ValueError(f"Unsupported report format: {fmt!r}")
