# Security Policy

## Reporting a Vulnerability

If you discover a detector bypass, parser issue, or provenance verification flaw in `memorylint`, please report it privately via GitHub Security Advisories or email `andyadfaiz@gmail.com` with a minimal reproduction payload.

## Design Guarantees

- Zero network calls during scanning, sealing, verification, or quarantine.
- SQLite databases are opened strictly in read-only URI mode (`?mode=ro`).
- Cryptographic digest comparisons use constant-time `hmac.compare_digest`.
