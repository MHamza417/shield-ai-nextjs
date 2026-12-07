import re

SECRET_KEYS = re.compile(r"password|passwd|secret|token|authorization|cookie|api.?key|private.?key", re.I)
PATTERNS = [
    (
        re.compile(r"-----BEGIN [^-]*PRIVATE KEY-----.*?-----END [^-]*PRIVATE KEY-----", re.S),
        "[REDACTED PRIVATE KEY]",
    ),
    (re.compile(r"(?i)\b(?:bearer|basic)\s+[a-z0-9._~+/=-]+"), "[REDACTED AUTH]"),
    (re.compile(r"(?i)\b(password|secret|token|api[_-]?key)\s*[:=]\s*[^\s,;]+"), "[REDACTED SECRET]"),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{10,}"), "[REDACTED KEY]"),
    (re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.I), "[REDACTED EMAIL]"),
    (re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"), "[REDACTED IP]"),
]


def redact(value):
    if isinstance(value, dict):
        return {str(k): "[REDACTED]" if SECRET_KEYS.search(str(k)) else redact(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact(x) for x in value]
    if not isinstance(value, str):
        return value
    for pattern, replacement in PATTERNS:
        value = pattern.sub(replacement, value)
    return value
