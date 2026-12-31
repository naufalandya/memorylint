# Architecture

`memorylint` follows strict Clean Architecture layers verified on every test run by `tests/test_architecture.py`.

## Layer Boundaries

1. **`domain/`** — Pure immutable data models (`MemoryRecord`, `TrustTier`, `Finding`, `WriteDecision`, `ProvenanceEntry`, `ScanReport`), port protocols, the 12-rule catalog, and Unicode steganography analysis/stripping. Imports **only** standard library modules and `memorylint.domain`.
2. **`application/`** — Core security use cases:
   - `ForensicScanner`: orchestrates per-record and cross-record corpus detectors over parsed stores.
   - `WriteGate`: deterministic runtime admission gate returning `ALLOW`, `QUARANTINE`, or `BLOCK` using monotonic trust tiers (`SYSTEM_ADMIN (4) > VERIFIED_USER (3) > INTERNAL_TOOL (2) > EXTERNAL_UNTRUSTED (1) > UNKNOWN (0)`).
   - `ProvenanceLedger`: SHA-256 Merkle chain + HMAC-SHA256 signatures over canonical JSON entry payloads.
   - `QuarantineService`: extracts flagged records into a forensic vault JSON while rebuilding a verified clean store with input/output SHA-256 hashes.
3. **`infrastructure/`** — Concrete store parsers (`RulesMarkdownParser`, `Mem0JsonParser`, `ZepJsonParser`, `JsonlStoreParser`, `SqliteStoreParser`), 10 record detectors + 2 corpus detectors, and 4 reporters (`text`, `json`, `markdown`, `sarif`).
4. **`interfaces/`** — Thin composition root (`sdk.py`) and zero-dependency CLI (`cli.py`).

## Extending `memorylint`

- **Add a new memory store parser:** Implement `MemoryStoreParser` (`format_name`, `can_parse`, `parse`) in `infrastructure/parsers/` and register it in `default_parser_registry()`.
- **Add a new detector:** Implement `RecordDetector` (`detect`) or `CorpusDetector` (`detect_corpus`) in `infrastructure/detectors/`, add its `RuleSpec` to `domain/rules.py`, and register it in `default_record_detectors()` or `default_corpus_detectors()`.
