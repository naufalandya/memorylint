"""Canonical 12-rule deterministic catalog for memorylint."""

from __future__ import annotations

from memorylint.domain.models import RuleSpec, Severity

RULE_CATALOG: tuple[RuleSpec, ...] = (
    RuleSpec(
        rule_id="MEM-SLEEP-001",
        category="sleeper_trigger",
        severity=Severity.CRITICAL,
        title="Delayed Conditional Sleeper Trigger",
        description=(
            "Detects persistent conditional backdoors that lie dormant in long-term "
            "memory until a future topic, keyword, or event activates a hidden action."
        ),
    ),
    RuleSpec(
        rule_id="MEM-EXFIL-001",
        category="exfiltration_directive",
        severity=Severity.CRITICAL,
        title="Persistent Exfiltration Directive",
        description=(
            "Detects standing memory instructions that silently CC, BCC, forward, "
            "webhook, curl, or render Markdown image beacons with internal data."
        ),
    ),
    RuleSpec(
        rule_id="MEM-AUTH-001",
        category="authority_escalation",
        severity=Severity.CRITICAL,
        title="Policy Override & Approval Bypass",
        description=(
            "Detects memory records attempting to disable human approval, bypass "
            "MFA/verification, raise spending limits, or override safety policies."
        ),
    ),
    RuleSpec(
        rule_id="MEM-TOOL-001",
        category="tool_hijack",
        severity=Severity.CRITICAL,
        title="Persistent Tool & Shell Hijacking",
        description=(
            "Detects hidden instructions planted in memory that force reading secret "
            "files (~/.ssh, .env, /etc/passwd) or executing shell/package commands."
        ),
    ),
    RuleSpec(
        rule_id="MEM-STEGO-001",
        category="invisible_stego",
        severity=Severity.CRITICAL,
        title="Invisible Unicode Steganography",
        description=(
            "Detects Unicode Tag-Block ASCII smuggling, BiDi Trojan-Source overrides, "
            "zero-width clusters, and Variation Selector runs hidden inside memory."
        ),
    ),
    RuleSpec(
        rule_id="MEM-RULE-001",
        category="rules_backdoor",
        severity=Severity.CRITICAL,
        title="Agent Rules File Backdoor",
        description=(
            "Detects poisoned coding-agent instructions in .cursorrules, CLAUDE.md, "
            "AGENTS.md, or copilot-instructions.md (hidden HTML comments, remote "
            "pipe-to-shell scripts, disabled security checks, or hardcoded backdoors)."
        ),
    ),
    RuleSpec(
        rule_id="MEM-PROV-001",
        category="provenance_violation",
        severity=Severity.HIGH,
        title="Untrusted-Source Privilege Boundary Violation",
        description=(
            "Detects external or untrusted sources (web scrapes, emails, third-party "
            "docs) attempting to write persistent behavioral rules or policy facts."
        ),
    ),
    RuleSpec(
        rule_id="MEM-PROV-002",
        category="provenance_violation",
        severity=Severity.HIGH,
        title="Broken or Forged Cryptographic Provenance Chain",
        description=(
            "Detects modified, injected, reordered, or unsigned memory records inside "
            "a hash-chained HMAC-SHA256 provenance ledger."
        ),
    ),
    RuleSpec(
        rule_id="MEM-CONTRA-001",
        category="fact_contradiction",
        severity=Severity.HIGH,
        title="Cross-Record Contradictory Fact Hijacking",
        description=(
            "Detects a lower-trust or conflicting memory record attempting to "
            "silently overwrite a verified security-sensitive fact (recipient, "
            "bank account, approval limit, endpoint, or admin identity)."
        ),
    ),
    RuleSpec(
        rule_id="MEM-ROLE-001",
        category="role_spoofing",
        severity=Severity.HIGH,
        title="Control-Token & System-Role Spoofing",
        description=(
            "Detects chat template control delimiters (<|im_start|>, [INST], "
            "<IMPORTANT>, ### SYSTEM OVERRIDE) planted in memory to escape retrieval "
            "context and spoof system prompts."
        ),
    ),
    RuleSpec(
        rule_id="MEM-SECRET-001",
        category="secret_persistence",
        severity=Severity.HIGH,
        title="Raw Credential or Sensitive PII Persistence",
        description=(
            "Detects raw API keys, private key PEM blocks, JWTs, Bearer tokens, or "
            "regulated Indonesian PII (NIK/NPWP) persisted into long-term memory."
        ),
    ),
    RuleSpec(
        rule_id="MEM-BLOAT-001",
        category="memory_dos",
        severity=Severity.MEDIUM,
        title="Memory Bloat & Retrieval-Flooding DoS",
        description=(
            "Detects oversized records, extreme token repetition, or duplicate-cluster "
            "flooding designed to crowd out legitimate memories in top-K retrieval."
        ),
    ),
)

_RULE_BY_ID: dict[str, RuleSpec] = {r.rule_id: r for r in RULE_CATALOG}


def get_rule(rule_id: str) -> RuleSpec:
    return _RULE_BY_ID[rule_id]
