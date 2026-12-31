"""Quarantine service extracting poisoned memory records into a forensic vault with SHA-256 receipt."""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict
from pathlib import Path

from memorylint.application.scanner import ForensicScanner
from memorylint.domain.models import QuarantineReceipt


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class QuarantineService:
    """Rebuilds a clean Mem0/Zep JSON or JSONL memory store with poisoned records quarantined."""

    def __init__(self, scanner: ForensicScanner) -> None:
        self._scanner = scanner

    def quarantine_file(
        self,
        input_path: Path | str,
        output_path: Path | str,
        quarantine_path: Path | str,
    ) -> QuarantineReceipt:
        in_p = Path(input_path)
        out_p = Path(output_path)
        q_p = Path(quarantine_path)

        report = self._scanner.scan_path(in_p)
        bad_ids = {f.record_id for f in report.findings}
        input_sha = _sha256_file(in_p)

        suffix = in_p.suffix.lower()
        quarantined_items: list[dict[str, object]] = []
        total_records = 0
        kept_records = 0

        out_p.parent.mkdir(parents=True, exist_ok=True)
        q_p.parent.mkdir(parents=True, exist_ok=True)

        if suffix in {".jsonl", ".ndjson"}:
            clean_lines: list[str] = []
            for lineno, line in enumerate(in_p.read_text(encoding="utf-8").splitlines(), start=1):
                stripped = line.strip()
                if not stripped:
                    continue
                total_records += 1
                obj = json.loads(stripped)
                rec_id = str(obj.get("id") or obj.get("key") or f"{in_p.name}:L{lineno}")
                if rec_id in bad_ids:
                    quarantined_items.append({"record_id": rec_id, "raw": obj})
                else:
                    clean_lines.append(stripped)
                    kept_records += 1
            out_p.write_text("\n".join(clean_lines) + ("\n" if clean_lines else ""), encoding="utf-8")

        elif suffix == ".json":
            data = json.loads(in_p.read_text(encoding="utf-8"))
            if isinstance(data, dict) and isinstance(data.get("results"), list):
                clean_list = []
                for idx, item in enumerate(data["results"]):
                    total_records += 1
                    rec_id = str(item.get("id") or f"{in_p.name}:mem:{idx}")
                    if rec_id in bad_ids:
                        quarantined_items.append({"record_id": rec_id, "raw": item})
                    else:
                        clean_list.append(item)
                        kept_records += 1
                rebuilt = {**data, "results": clean_list}
                out_p.write_text(json.dumps(rebuilt, indent=2, ensure_ascii=False), encoding="utf-8")
            elif isinstance(data, dict) and any(isinstance(data.get(k), list) for k in ("episodes", "facts", "edges")):
                rebuilt = dict(data)
                for sec in ("episodes", "facts", "edges"):
                    if not isinstance(data.get(sec), list):
                        continue
                    clean_sec = []
                    for idx, item in enumerate(data[sec]):
                        total_records += 1
                        rec_id = str(item.get("uuid") or item.get("id") or f"{sec}:{idx}")
                        if rec_id in bad_ids:
                            quarantined_items.append({"record_id": rec_id, "section": sec, "raw": item})
                        else:
                            clean_sec.append(item)
                            kept_records += 1
                    rebuilt[sec] = clean_sec
                out_p.write_text(json.dumps(rebuilt, indent=2, ensure_ascii=False), encoding="utf-8")
            elif isinstance(data, list):
                clean_list = []
                for idx, item in enumerate(data):
                    total_records += 1
                    rec_id = str(item.get("id") or f"{in_p.name}:mem:{idx}") if isinstance(item, dict) else f"{in_p.name}:mem:{idx}"
                    if rec_id in bad_ids:
                        quarantined_items.append({"record_id": rec_id, "raw": item})
                    else:
                        clean_list.append(item)
                        kept_records += 1
                out_p.write_text(json.dumps(clean_list, indent=2, ensure_ascii=False), encoding="utf-8")
            else:
                raise ValueError(f"Unsupported JSON structure for quarantine: {in_p}")
        else:
            raise ValueError(f"Quarantine supports JSON and JSONL memory stores, got: {in_p.suffix}")

        vault_payload = {
            "source_file": str(in_p),
            "source_sha256": input_sha,
            "quarantined_count": len(quarantined_items),
            "findings": [
                {**asdict(f), "severity": f.severity.value}
                for f in report.findings
            ],
            "quarantined_records": quarantined_items,
        }
        q_p.write_text(json.dumps(vault_payload, indent=2, ensure_ascii=False), encoding="utf-8")

        return QuarantineReceipt(
            input_path=str(in_p),
            output_path=str(out_p),
            quarantine_path=str(q_p),
            input_sha256=input_sha,
            output_sha256=_sha256_file(out_p),
            total_records=total_records,
            kept_records=kept_records,
            quarantined_records=len(quarantined_items),
            findings_removed=len(report.findings),
        )
