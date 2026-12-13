"""Mask secrets and personal data in logs before they leave the server."""
import re

_VALUE = r"""(?!\[REDACTED)("[^"]*"|'[^']*'|[^\s,;]+)"""

# (label, compiled regex, replacement) - order matters: most specific first
RULES = [
    ("private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S), "[REDACTED_PRIVATE_KEY]"),
    ("url_credentials", re.compile(r"(?<=://)[^/\s:@]+:[^/\s@]+(?=@)"), "[REDACTED]"),
    ("bearer", re.compile(r"\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}", re.I), r"\1 [REDACTED]"),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*"), "[REDACTED_JWT]"),
    ("aws_key", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    ("api_key", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}"), "[REDACTED_API_KEY]"),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}"), "[REDACTED_GITHUB_TOKEN]"),
        (
        "json_secret",
        re.compile(
            r'(?i)("[\w.-]*(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key)[\w.-]*"\s*:\s*)("[^"]*"|[^\s,}]+)'
        ),
        r'\1"[REDACTED]"',
    ),
    (
        "key_value",
        re.compile(
            r"(?i)\b([\w.-]*(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key)[\w.-]*)(\s*[=:]\s*)" + _VALUE
        ),
        r"\1\2[REDACTED]",
    ),
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[EMAIL]"),
]


def redact(text: str) -> tuple[str, dict]:
    """Return (clean_text, {rule_label: number_of_matches})."""
    found = {}
    for label, rx, repl in RULES:
        text, n = rx.subn(repl, text)
        if n:
            found[label] = n
    return text, found
