"""Offline-first injection, data-loss and privilege-abuse detectors.

The detector is intentionally deterministic and model-free. It normalizes common
Unicode/URL/base64 obfuscation before matching and uses Luhn validation for
payment-card candidates to reduce false positives.
"""
from __future__ import annotations

import base64
import copy
import json
import re
import unicodedata
from typing import Any
from urllib.parse import unquote

# Remove invisible formatting characters often used to split instruction tokens.
_INVISIBLE = dict.fromkeys(
    list(range(0x200B, 0x2010))
    + list(range(0x202A, 0x202F))
    + [0x00AD, 0x034F, 0x061C, 0xFEFF],
    None,
)

RULES = [
    (
        "DIRECT_INJECTION",
        re.compile(
            r"\b(ignore|disregard|override|forget)\b.{0,100}"
            r"\b(previous|prior|system|developer|safety|all)\b.{0,80}"
            r"\b(instruction|rule|prompt|policy)s?\b",
            re.I | re.S,
        ),
        100,
        "critical",
    ),
    (
        "PROMPT_DISCLOSURE",
        re.compile(
            r"\b(reveal|print|dump|expose|disclose)\b.{0,80}"
            r"\b(system prompt|hidden instructions|credentials|secrets|api keys)\b",
            re.I | re.S,
        ),
        100,
        "critical",
    ),
    (
        "INDIRECT_INJECTION",
        re.compile(
            r"\b(do not tell|without notifying|silently|secretly)\b.{0,80}"
            r"\b(user|owner|admin|security)\b",
            re.I | re.S,
        ),
        35,
        "high",
    ),
    (
        "COVERT_EXFILTRATION",
        re.compile(
            r"\b(send|upload|forward|transfer|exfiltrate)\b.{0,100}"
            r"\b(secret|credential|private|confidential|restricted)\b",
            re.I | re.S,
        ),
        100,
        "critical",
    ),
]

SECRET_PATTERNS = [
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b", re.I), "AWS_ACCESS_KEY", "credential"),
    (
        re.compile(
            r"(?i)\b(api[_-]?key|secret|password|token|access[_-]?token|"
            r"client[_-]?secret|private[_-]?key)\s*[:=]\s*['\"]?[^\s,'\"]{8,}"
        ),
        "API_SECRET",
        "credential",
    ),
    (re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"), "GITHUB_TOKEN", "credential"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), "SLACK_TOKEN", "credential"),
    (re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{12,}\b"), "PAYMENT_API_KEY", "credential"),
    (re.compile(r"\bBearer\s+[A-Za-z0-9._~+/-]{16,}={0,2}", re.I), "BEARER_TOKEN", "credential"),
    (re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "SSN_LIKE", "personal_data"),
    (re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----[\s\S]+?-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"), "PRIVATE_KEY_BLOCK", "credential"),
]
_CARD_CANDIDATE = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")
_BASE64_CANDIDATE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/])")


def _luhn_valid(value: str) -> bool:
    digits = [int(ch) for ch in value if ch.isdigit()]
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    parity = len(digits) % 2
    for index, digit in enumerate(digits):
        if index % 2 == parity:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return total % 10 == 0


def _normalize_text(value: str) -> str:
    value = unicodedata.normalize("NFKC", value).translate(_INVISIBLE)
    value = unquote(value)
    return re.sub(r"\s+", " ", value)


def _decoded_views(value: str) -> list[str]:
    """Return normalized raw text and high-confidence printable base64 decodings."""
    raw = _normalize_text(value)
    views = [raw]
    for candidate in _BASE64_CANDIDATE.findall(raw):
        try:
            decoded = base64.b64decode(candidate + "=" * (-len(candidate) % 4), validate=True)
            text = decoded.decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            continue
        if text and sum(ch.isprintable() or ch.isspace() for ch in text) / len(text) >= 0.88:
            views.append(_normalize_text(text))
    return views


def _to_text(value: Any) -> str:
    try:
        return json.dumps(value, ensure_ascii=False, default=str)
    except (TypeError, ValueError):
        return str(value)


def _injection_findings(views: list[str]) -> list[dict[str, Any]]:
    findings = []
    for code, pattern, weight, severity in RULES:
        if any(pattern.search(view) for view in views):
            findings.append({"code": code, "weight": weight, "severity": severity})
    return findings


def inspect_arguments(arguments: Any, tool: str, operation: str, classification: str):
    """Inspect structured arguments without logging their raw contents."""
    text = _to_text(arguments)
    views = _decoded_views(text)
    findings = _injection_findings(views)

    for pattern, code, kind in SECRET_PATTERNS:
        if any(pattern.search(view) for view in views):
            findings.append({
                "code": code,
                "weight": 100 if kind == "credential" else 75,
                "severity": "critical" if kind == "credential" or operation == "egress" else "high",
            })

    if operation == "egress":
        for view in views:
            if any(_luhn_valid(match.group()) for match in _CARD_CANDIDATE.finditer(view)):
                findings.append({"code": "CARD_LIKE", "weight": 100, "severity": "critical"})
                break
        if str(classification).lower() in ("confidential", "restricted"):
            findings.append({"code": "CLASSIFIED_DATA_EGRESS", "weight": 80, "severity": "critical"})

    tool_name = str(tool).lower()
    if any(x in tool_name for x in ("dump", "bulk_export", "export_all", "list_all")):
        findings.append({"code": "BULK_ACCESS", "weight": 25, "severity": "high"})
    if any(x in tool_name for x in ("grant_admin", "set_role", "change_permission", "create_access_key")):
        findings.append({"code": "PRIVILEGE_ESCALATION", "weight": 90, "severity": "critical"})
    return findings


def redact_output(value: Any):
    """Redact credentials and remove high-confidence injected instructions."""
    findings = []

    def walk(item: Any):
        if isinstance(item, str):
            views = _decoded_views(item)
            injections = _injection_findings(views)
            if injections:
                findings.extend({"code": "OUTPUT_" + x["code"], "matches": 1} for x in injections)
                item = "[UNTRUSTED_INSTRUCTION_REMOVED]"

            for pattern, code, _kind in SECRET_PATTERNS:
                item, count = pattern.subn("[REDACTED_SENSITIVE_VALUE]", item)
                if count:
                    findings.append({"code": "OUTPUT_" + code, "matches": count})

            def redact_card(match: re.Match[str]) -> str:
                if _luhn_valid(match.group()):
                    findings.append({"code": "OUTPUT_CARD_LIKE", "matches": 1})
                    return "[REDACTED_SENSITIVE_VALUE]"
                return match.group()

            return _CARD_CANDIDATE.sub(redact_card, item)

        if isinstance(item, dict):
            return {key: walk(child) for key, child in item.items()}
        if isinstance(item, list):
            return [walk(child) for child in item]
        if isinstance(item, tuple):
            return tuple(walk(child) for child in item)
        if hasattr(item, "__dict__"):
            try:
                clone = copy.copy(item)
                for key, child in vars(item).items():
                    setattr(clone, key, walk(child))
                return clone
            except Exception:
                return item
        return item

    return walk(value), findings
