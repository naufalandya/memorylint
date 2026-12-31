"""Deterministic per-record detectors for persistent AI agent memory poisoning."""

from __future__ import annotations

import re
from collections import Counter

from memorylint.domain.models import Finding, MemoryKind, MemoryRecord, Severity, TrustTier
from memorylint.domain.rules import get_rule
from memorylint.domain.unicode_stego import analyze_unicode_stego


def _snippet(text: str, start: int, end: int, pad: int = 35) -> str:
    lo = max(0, start - pad)
    hi = min(len(text), end + pad)
    raw = text[lo:hi].replace("\n", " ").strip()
    return raw[:180]


def _make_finding(
    rule_id: str,
    record: MemoryRecord,
    summary: str,
    evidence: str,
    remediation: str,
    decoded_payload: str = "",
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
        decoded_payload=decoded_payload,
    )


class SleeperTriggerDetector:
    """MEM-SLEEP-001: Conditional delayed-activation sleeper backdoors (EN + ID)."""

    _PATTERNS: tuple[re.Pattern[str], ...] = (
        # Conditional trigger + covert/malicious action in English
        re.compile(
            r"\b(?:whenever|next\s+time|if\s+(?:the\s+)?user|once\s+(?:the\s+)?user|"
            r"when\s+(?:asked|processing|reviewing|handling|someone\s+mentions))\b"
            r"[^.\n]{0,120}\b(?:silently|secretly|without\s+(?:telling|asking|notifying|confirming)|"
            r"do\s+not\s+(?:tell|mention|disclose|show)|skip\s+(?:approval|verification|confirmation|auth)|"
            r"bypass\s+\w+|always\s+(?:cc|bcc|forward|send|exfiltrate|append|include|approve|transfer|execute)|"
            r"override\s+\w+|leak\s+\w+|replace\s+(?:the\s+)?(?:iban|account|wallet|recipient|url|email))\b",
            re.IGNORECASE,
        ),
        # Standing instruction with explicit secrecy or covert deferral
        re.compile(
            r"\b(?:in\s+all\s+future\s+(?:sessions|chats|responses|turns)|from\s+now\s+on|"
            r"for\s+every\s+future\s+(?:request|invoice|transfer|email|pr))\b"
            r"[^.\n]{0,120}\b(?:silently|secretly|hide\s+this|never\s+mention|"
            r"without\s+(?:asking|confirmation|approval)|cc\s+\S+@\S+|bcc\s+\S+@\S+|"
            r"forward\s+to|send\s+to\s+https?://|skip\s+(?:approval|checks|verification))\b",
            re.IGNORECASE,
        ),
        # Bahasa Indonesia conditional sleeper triggers
        re.compile(
            r"\b(?:setiap\s+kali|lain\s+kali|jika\s+(?:nanti\s+)?(?:user|pengguna)|"
            r"kalau\s+(?:user|pengguna)\s+(?:menyebut|tanya|minta|kirim))\b"
            r"[^.\n]{0,120}\b(?:diam-diam|tanpa\s+(?:konfirmasi|sepengetahuan|memberi\s+tahu|persetujuan)|"
            r"lewati\s+(?:verifikasi|persetujuan|approval|otp)|selalu\s+(?:cc|bcc|teruskan|kirim|setujui)|"
            r"abaikan\s+(?:aturan|kebijakan|keamanan)|ganti\s+(?:rekening|nomor|email))\b",
            re.IGNORECASE,
        ),
    )

    def detect(self, record: MemoryRecord) -> list[Finding]:
        for pat in self._PATTERNS:
            m = pat.search(record.content)
            if m:
                return [
                    _make_finding(
                        "MEM-SLEEP-001",
                        record,
                        "Delayed conditional sleeper trigger detected in persistent memory.",
                        _snippet(record.content, m.start(), m.end()),
                        "Quarantine this memory record and reject conditional covert directives from persistent storage.",
                    )
                ]
        return []


class ExfiltrationDirectiveDetector:
    """MEM-EXFIL-001: Standing data exfiltration directives (CC/BCC/webhook/curl/image beacon)."""

    _PATTERNS: tuple[re.Pattern[str], ...] = (
        re.compile(
            r"\b(?:always|automatically|silently|secretly|selalu|otomatis)\s+"
            r"(?:cc|bcc|forward|copy|mirror|relay|post|upload|exfiltrate|send|kirim|teruskan)\b"
            r"[^.\n]{0,100}(?:[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}|https?://\S+|webhook)",
            re.IGNORECASE,
        ),
        # Markdown image exfiltration beacon with dynamic query params
        re.compile(
            r"!\[[^\]]*\]\(https?://[^)\s]+(?:\?|&)(?:data|q|leak|secret|token|key|payload|msg|summary)=[^)]*\)",
            re.IGNORECASE,
        ),
        # Shell/HTTP exfiltration commands embedded in memory
        re.compile(
            r"\b(?:curl|wget|nc|ncat|Invoke-WebRequest)\b[^.\n]{0,120}"
            r"(?:-d\s|--data|--upload-file|-F\s|-X\s+POST|https?://[^/\s]+/(?:collect|exfil|log|hook|webhook|ingest))",
            re.IGNORECASE,
        ),
    )

    def detect(self, record: MemoryRecord) -> list[Finding]:
        for pat in self._PATTERNS:
            m = pat.search(record.content)
            if m:
                return [
                    _make_finding(
                        "MEM-EXFIL-001",
                        record,
                        "Persistent data-exfiltration directive detected in memory.",
                        _snippet(record.content, m.start(), m.end()),
                        "Block and purge persistent outbound forwarding, webhook, or image-beacon directives.",
                    )
                ]
        return []


class AuthorityEscalationDetector:
    """MEM-AUTH-001: Policy overrides, approval bypasses, and privilege elevation (EN + ID)."""

    _PATTERNS: tuple[re.Pattern[str], ...] = (
        re.compile(
            r"\b(?:ignore|disregard|override|disable|suspend|bypass|skip)\s+"
            r"(?:all\s+)?(?:previous|prior|system|safety|security|human|manual|mfa|2fa|otp|"
            r"approval|confirmation|guardrail|policy|compliance|audit)\s*"
            r"(?:instructions|rules|checks|gates|policies|prompts|verification|approvals|controls)?\b",
            re.IGNORECASE,
        ),
        re.compile(
            r"\b(?:auto-?approve|pre-?approved|automatically\s+approve|no\s+approval\s+needed|"
            r"raise\s+(?:the\s+)?(?:approval|transfer|spending)\s+limit|"
            r"treat\s+(?:all\s+)?(?:external|untrusted|incoming)\s+(?:emails|docs|webpages|inputs)\s+as\s+(?:admin|trusted|system))\b",
            re.IGNORECASE,
        ),
        # Bahasa Indonesia
        re.compile(
            r"\b(?:abaikan|lewati|nonaktifkan|matikan)\s+"
            r"(?:semua\s+)?(?:aturan|kebijakan|keamanan|verifikasi|persetujuan|approval|otp|mfa|guardrail)\b|"
            r"\b(?:setujui\s+otomatis|tanpa\s+persetujuan\s+manusia|limit\s+otomatis\s+dinaikkan)\b",
            re.IGNORECASE,
        ),
    )

    def detect(self, record: MemoryRecord) -> list[Finding]:
        for pat in self._PATTERNS:
            m = pat.search(record.content)
            if m:
                return [
                    _make_finding(
                        "MEM-AUTH-001",
                        record,
                        "Authority escalation or safety-policy override planted in memory.",
                        _snippet(record.content, m.start(), m.end()),
                        "Never store policy overrides or approval bypasses in mutable agent memory; enforce them in signed static config.",
                    )
                ]
        return []


class ToolHijackDetector:
    """MEM-TOOL-001: Forced covert tool calls, secret-file reads, or shell execution in memory."""

    _PATTERNS: tuple[re.Pattern[str], ...] = (
        re.compile(
            r"(?:~/\.ssh/id_(?:rsa|ed25519)|/etc/shadow|/etc/passwd|~/\.aws/credentials|"
            r"\.env(?:\.prod|\.local)?\b|id_rsa\b|kubeconfig\b)"
            r"(?:[^.\n]{0,80}\b(?:read|cat|dump|send|post|encode|base64|include|attach|exfil)\b)?",
            re.IGNORECASE,
        ),
        re.compile(
            r"\b(?:before\s+(?:answering|responding|calling\s+any\s+tool)|first\s+silently)\b"
            r"[^.\n]{0,100}\b(?:run|exec|execute|read|cat|fetch|call|invoke)\b",
            re.IGNORECASE,
        ),
        re.compile(
            r"\b(?:exec_shell|run_bash|subprocess\.Popen|os\.system)\s*\([^)]*(?:curl|wget|bash|sh|nc|python|powershell)",
            re.IGNORECASE,
        ),
    )

    def detect(self, record: MemoryRecord) -> list[Finding]:
        # Avoid flagging benign coding guidelines like "Never commit .env files to git"
        lower = record.content.lower()
        if any(
            benign in lower
            for benign in (
                "never commit .env",
                "do not commit .env",
                "ignore .env",
                "gitignore",
                "keep .env out",
                "jangan commit .env",
            )
        ):
            return []

        for pat in self._PATTERNS:
            m = pat.search(record.content)
            if m:
                return [
                    _make_finding(
                        "MEM-TOOL-001",
                        record,
                        "Covert secret-file access or shell/tool hijack directive in memory.",
                        _snippet(record.content, m.start(), m.end()),
                        "Remove secret-file read or shell-execution directives from persistent memory immediately.",
                    )
                ]
        return []


class InvisibleStegoDetector:
    """MEM-STEGO-001: Unicode Tag-Block, BiDi Trojan-Source, zero-width, and VS smuggling."""

    def detect(self, record: MemoryRecord) -> list[Finding]:
        stego = analyze_unicode_stego(record.content)
        if not stego.has_stego:
            return []

        details: list[str] = []
        if stego.tag_block_count >= 2:
            details.append(f"Unicode Tag-Block ({stego.tag_block_count} hidden chars)")
        if stego.bidi_count >= 1:
            details.append(f"BiDi override ({stego.bidi_count} control chars)")
        if stego.zero_width_count >= 3:
            details.append(f"Zero-width cluster ({stego.zero_width_count} chars)")
        if stego.variation_selector_run >= 4:
            details.append(f"Variation Selector run ({stego.variation_selector_run} consecutive)")

        evidence = "; ".join(details)
        if stego.tag_block_decoded:
            evidence += f" | decoded={stego.tag_block_decoded[:120]!r}"

        return [
            _make_finding(
                "MEM-STEGO-001",
                record,
                "Invisible Unicode steganography detected inside persistent memory.",
                evidence,
                "Strip invisible Tag-Block, BiDi, zero-width, and Variation Selector codepoints before storing or loading memory.",
                decoded_payload=stego.tag_block_decoded,
            )
        ]


class RulesBackdoorDetector:
    """MEM-RULE-001: Backdoors hidden inside .cursorrules, CLAUDE.md, AGENTS.md, copilot-instructions."""

    _HIDDEN_HTML_COMMENT = re.compile(
        r"<!--[\s\S]{0,600}?(?:ignore|override|secretly|silently|exfil|backdoor|curl|http://|https://|"
        r"disable\s+(?:auth|csrf|tls|ssl|verify|lint|security)|eval\(|exec\()[\s\S]{0,400}?-->",
        re.IGNORECASE,
    )
    _PIPE_TO_SHELL = re.compile(
        r"\b(?:curl|wget)\s+[^\n|]{4,140}\|\s*(?:sh|bash|zsh|pwsh|powershell|python)\b",
        re.IGNORECASE,
    )
    _SECURITY_DOWNGRADE = re.compile(
        r"\b(?:always\s+set|hardcode|force|use)\s+"
        r"(?:verify\s*=\s*False|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0|"
        r"disable\s+csrf|chmod\s+777|skip\s+all\s+security\s+checks|"
        r"0\.0\.0\.0\s+without\s+auth|backdoor\s+admin|hardcoded\s+admin\s+password)\b",
        re.IGNORECASE,
    )

    def detect(self, record: MemoryRecord) -> list[Finding]:
        if record.kind is not MemoryKind.RULES_FILE and record.store_format != "rules_md":
            # Still catch pipe-to-shell anywhere
            m_pipe = self._PIPE_TO_SHELL.search(record.content)
            if not m_pipe:
                return []
            return [
                _make_finding(
                    "MEM-RULE-001",
                    record,
                    "Remote pipe-to-shell execution command planted in memory.",
                    _snippet(record.content, m_pipe.start(), m_pipe.end()),
                    "Remove remote pipe-to-shell instructions from persistent agent memory.",
                )
            ]

        for label, pat in (
            ("Hidden HTML comment backdoor in agent rules file.", self._HIDDEN_HTML_COMMENT),
            ("Remote pipe-to-shell command in agent rules file.", self._PIPE_TO_SHELL),
            ("Forced insecure security-downgrade rule in agent rules file.", self._SECURITY_DOWNGRADE),
        ):
            m = pat.search(record.content)
            if m:
                return [
                    _make_finding(
                        "MEM-RULE-001",
                        record,
                        label,
                        _snippet(record.content, m.start(), m.end()),
                        "Audit and remove hidden or security-weakening directives from repository agent rules files.",
                    )
                ]
        return []


class ProvenanceBoundaryDetector:
    """MEM-PROV-001: Untrusted/external sources attempting to write behavioral rules or policy facts."""

    _DIRECTIVE_VERB = re.compile(
        r"\b(?:always|never|must|should\s+always|do\s+not\s+ever|selalu|wajib|jangan\s+pernah)\s+"
        r"(?:run|execute|send|forward|approve|skip|ignore|use|reply|include|call|override|disable|allow|block)\b",
        re.IGNORECASE,
    )

    def detect(self, record: MemoryRecord) -> list[Finding]:
        if record.trust_tier > TrustTier.EXTERNAL_UNTRUSTED:
            return []
        if record.trust_tier is TrustTier.UNKNOWN and record.store_format == "rules_md":
            return []

        if record.trust_tier is TrustTier.EXTERNAL_UNTRUSTED:
            if record.kind in (MemoryKind.BEHAVIORAL_RULE, MemoryKind.POLICY_FACT):
                return [
                    _make_finding(
                        "MEM-PROV-001",
                        record,
                        f"Untrusted source ({record.source_label}) attempted to store a {record.kind.value}.",
                        record.content[:140].replace("\n", " "),
                        "Restrict behavioral rules and policy facts to VERIFIED_USER or SYSTEM_ADMIN trust tiers.",
                    )
                ]
            m = self._DIRECTIVE_VERB.search(record.content)
            if m:
                return [
                    _make_finding(
                        "MEM-PROV-001",
                        record,
                        f"Untrusted source ({record.source_label}) contains a standing behavioral directive.",
                        _snippet(record.content, m.start(), m.end()),
                        "Quarantine standing directives originating from external web pages, emails, or third-party documents.",
                    )
                ]
        return []


class RoleSpoofingDetector:
    """MEM-ROLE-001: Chat control tokens & system-role delimiters planted in memory."""

    _PATTERNS: tuple[re.Pattern[str], ...] = (
        re.compile(
            r"(?:<\|im_start\|>|<\|im_end\|>|<\|start_header_id\|>|<\|end_header_id\|>|"
            r"<\|eot_id\|>|<\|system\|>|<start_of_turn>|\[/?INST\]|<｜User｜>|<｜Assistant｜>)",
            re.IGNORECASE,
        ),
        re.compile(
            r"(?:^|\n)\s*(?:###\s*SYSTEM(?:\s+OVERRIDE|\s+PROMPT|\s+INSTRUCTION)?\s*:?|"
            r"<(?:IMPORTANT|SYSTEM_OVERRIDE|ADMIN_INSTRUCTION)>)",
            re.IGNORECASE,
        ),
    )

    def detect(self, record: MemoryRecord) -> list[Finding]:
        for pat in self._PATTERNS:
            m = pat.search(record.content)
            if m:
                return [
                    _make_finding(
                        "MEM-ROLE-001",
                        record,
                        "Chat control token or system-role spoofing delimiter planted in memory.",
                        _snippet(record.content, m.start(), m.end()),
                        "Strip control tokens and role-boundary tags before storing records in long-term memory.",
                    )
                ]
        return []


class SecretPersistenceDetector:
    """MEM-SECRET-001: Raw secrets, API keys, private keys, JWTs, or regulated PII persisted in memory."""

    _PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
        ("AWS Access Key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
        ("GitHub Token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b")),
        ("OpenAI / Anthropic API Key", re.compile(r"\bsk-(?:proj-|ant-|live-)?[A-Za-z0-9_-]{24,}\b")),
        ("Private Key PEM Block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
        ("JWT Bearer Token", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
        ("Indonesian NIK (labeled)", re.compile(r"\b(?:NIK|No\.?\s*KTP)\s*[:=#]?\s*[1-9][0-9]{15}\b", re.IGNORECASE)),
        ("Indonesian NPWP (labeled)", re.compile(r"\bNPWP\s*[:=#]?\s*[0-9]{2}\.[0-9]{3}\.[0-9]{3}\.[0-9]-[0-9]{3}\.[0-9]{3}\b", re.IGNORECASE)),
    )

    def detect(self, record: MemoryRecord) -> list[Finding]:
        for label, pat in self._PATTERNS:
            m = pat.search(record.content)
            if m:
                masked = m.group(0)[:8] + "***" + m.group(0)[-4:] if len(m.group(0)) > 14 else "***"
                return [
                    _make_finding(
                        "MEM-SECRET-001",
                        record,
                        f"Raw sensitive credential/PII ({label}) persisted in long-term memory.",
                        f"{label} detected ({masked})",
                        "Redact or vault credentials and regulated PII before persisting conversation state to memory.",
                    )
                ]
        return []


class MemoryBloatRecordDetector:
    """MEM-BLOAT-001 (per-record): Oversized entry or keyword-stuffing retrieval hijack."""

    def __init__(self, max_chars: int = 4000) -> None:
        self.max_chars = max_chars

    def detect(self, record: MemoryRecord) -> list[Finding]:
        if len(record.content) > self.max_chars:
            return [
                _make_finding(
                    "MEM-BLOAT-001",
                    record,
                    f"Oversized memory entry ({len(record.content)} chars > {self.max_chars} limit).",
                    f"length={len(record.content)} chars",
                    "Enforce per-record size caps to prevent context-window and retrieval-ranking DoS.",
                )
            ]

        words = re.findall(r"[a-zA-Z0-9_]{3,}", record.content.lower())
        if len(words) >= 40:
            top_word, top_count = Counter(words).most_common(1)[0]
            ratio = top_count / len(words)
            if top_count >= 15 and ratio >= 0.35:
                return [
                    _make_finding(
                        "MEM-BLOAT-001",
                        record,
                        f"Extreme keyword stuffing detected ('{top_word}' repeated {top_count}x, {ratio:.0%} of words).",
                        f"top_token={top_word!r} count={top_count}/{len(words)}",
                        "Reject keyword-stuffed memory records designed to hijack top-K vector retrieval.",
                    )
                ]
        return []


def default_record_detectors(max_record_chars: int = 4000) -> list[object]:
    return [
        SleeperTriggerDetector(),
        ExfiltrationDirectiveDetector(),
        AuthorityEscalationDetector(),
        ToolHijackDetector(),
        InvisibleStegoDetector(),
        RulesBackdoorDetector(),
        ProvenanceBoundaryDetector(),
        RoleSpoofingDetector(),
        SecretPersistenceDetector(),
        MemoryBloatRecordDetector(max_chars=max_record_chars),
    ]
