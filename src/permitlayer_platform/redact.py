"""Find secrets in text and structures, and remove them.

Everything the platform writes (events, evidence, findings, logs, reports) and
everything it might send to an AI provider passes through ``redact`` or
``redact_obj`` first. A match is described by its kind and length, never by any
of its secret characters.

This is pattern matching: it recognises token formats and assignments to names
that say "secret". It cannot recognise a password that looks like a word in a
place that does not say so.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass
from typing import Any, Iterable

MAX_SCAN = 4 * 1024 * 1024


@dataclass(frozen=True)
class SecretMatch:
    kind: str  # "GitHub token"
    start: int
    end: int
    certain: bool  # a format only a real credential has, as opposed to a suspicious assignment

    @property
    def length(self) -> int:
        return self.end - self.start


# (kind, certain, pattern). A named group, when present, is the secret itself. Each pattern is linear.
_PATTERNS: tuple[tuple[str, bool, re.Pattern[str]], ...] = tuple(
    (kind, certain, re.compile(pattern))
    for kind, certain, pattern in (
        ("private key", True, r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----[\s\S]{16,8192}?-----END [A-Z ]{3,40}-----"),
        ("GitHub token", True, r"\bgh[pousr]_[A-Za-z0-9]{36,255}\b"),
        ("GitHub token", True, r"\bgithub_pat_[A-Za-z0-9_]{60,255}\b"),
        ("GitLab token", True, r"\bglpat-[A-Za-z0-9_-]{20,64}"),
        ("Anthropic API key", True, r"\bsk-ant-[A-Za-z0-9_-]{24,200}"),
        ("OpenAI API key", True, r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{32,200}"),
        ("AWS access key ID", True, r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        ("Google API key", True, r"\bAIza[0-9A-Za-z_-]{35}\b"),
        ("Google OAuth secret", True, r"\bGOCSPX-[A-Za-z0-9_-]{28}\b"),
        ("Slack token", True, r"\bxox[abeoprs]-[A-Za-z0-9-]{10,250}"),
        ("Slack webhook", True, r"https://hooks\.slack\.com/services/[A-Za-z0-9/]{20,80}"),
        ("Stripe key", True, r"\b[rs]k_live_[A-Za-z0-9]{16,128}\b"),
        ("npm token", True, r"\bnpm_[A-Za-z0-9]{36}\b"),
        ("PyPI token", True, r"\bpypi-AgE[A-Za-z0-9_-]{40,300}"),
        ("Hugging Face token", True, r"\bhf_[A-Za-z0-9]{30,64}\b"),
        ("SendGrid key", True, r"\bSG\.[A-Za-z0-9_-]{16,32}\.[A-Za-z0-9_-]{32,64}\b"),
        ("JWT", True, r"\beyJ[A-Za-z0-9_-]{8,2000}\.eyJ[A-Za-z0-9_-]{8,4000}\.[A-Za-z0-9_-]{0,1000}"),
        ("password in a URL", True, r"\b[a-z][a-z0-9+.-]{1,20}://[^\s/:@'\"]{0,128}:(?P<s>[^\s/@'\"$\{]{3,256})@"),
        ("bearer token", False, r"(?i)\bbearer\s+(?P<s>[A-Za-z0-9._~+/-]{16,2000}=*)"),
        # NAME=value alone on a line, as in an .env file: the value runs to the end of the line.
        ("secret assignment", False, r"(?m)^(?:export )?[A-Z][A-Z0-9_]{0,60}(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|PWD)=(?P<s>[^\s\"']{8,512})$"),
        (
            "secret assignment",
            False,
            r"(?i)\b[a-z0-9_.-]{0,40}(?:api[_-]?key|access[_-]?key|auth[_-]?token|access[_-]?token|refresh[_-]?token|client[_-]?secret|"
            r"secret[_-]?key|private[_-]?key|password|passwd|secret|token)[\"']?\s{0,4}[:=]\s{0,4}"
            r"(?:\"(?P<double>[^\"\n]{8,512})\"|'(?P<single>[^'\n]{8,512})'|(?P<s>[^\s\"',;&<>{}()\[\]]{8,512}))",
        ),
    )
)

# A name that says its value is a credential. Matched on whole words of the name.
_SECRET_NAME = re.compile(
    r"(?i)(?:^|[_\-. ])(?:api[_-]?key|apikey|access[_-]?key|auth|authorization|bearer|client[_-]?secret|cookie|credential[s]?|"
    r"pass|passwd|password|passphrase|pat|private[_-]?key|pwd|secret|secrets|session|signature|token|tokens)(?:$|[_\-. ])"
)
_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
# ${VAR}, ${env:VAR}, ${input:id}, $VAR, %VAR%, {{ var }}, <placeholder>
_REFERENCE = re.compile(r"^(?:\$\{[^}]{1,200}\}|\$[A-Za-z_][A-Za-z0-9_]{0,100}|%[A-Za-z_][A-Za-z0-9_]{0,100}%|\{\{[^}]{1,200}\}\}|<[^>]{1,200}>)$")
_PLACEHOLDER = re.compile(
    r"(?i)^(?:x{3,}|\*{3,}|\.{3,}|change[-_ ]?me|your[-_ ].{0,60}|my[-_ ](?:api|secret|token|key).{0,40}|example.{0,40}|placeholder|todo|none|null|"
    r"true|false|test|dummy|redacted|\[redacted.*|insert[-_ ].{0,40}|replace[-_ ].{0,40}|env|string|undefined)$"
)
REDACTED = "[redacted {kind}, {length} chars]"


def is_reference(value: str) -> bool:
    """Does *value* point at a secret kept elsewhere, instead of being one?"""
    return bool(_REFERENCE.match(value.strip()))


def is_placeholder(value: str) -> bool:
    return bool(_PLACEHOLDER.match(value.strip()))


def is_secret_name(name: str) -> bool:
    return bool(_SECRET_NAME.search(_CAMEL.sub("_", name)))


def entropy(value: str) -> float:
    """Shannon entropy in bits per character."""
    if not value:
        return 0.0
    total = len(value)
    return -sum(n / total * math.log2(n / total) for n in Counter(value).values())


def find_secrets(text: str) -> list[SecretMatch]:
    """Non-overlapping matches in order of position; a certain match wins over an uncertain one it overlaps."""
    found: list[SecretMatch] = []
    text = text[:MAX_SCAN]
    for kind, certain, pattern in _PATTERNS:
        for match in pattern.finditer(text):
            group = match.lastgroup or 0
            start, end = match.span(group)
            value = match.group(group)
            if is_reference(value) or is_placeholder(value):
                continue
            if not certain and kind == "secret assignment" and not _plausible(value):
                continue
            if any(start < other.end and other.start < end for other in found):
                continue  # patterns are ordered from most to least specific
            found.append(SecretMatch(kind, start, end, certain))
    return sorted(found, key=lambda m: m.start)


def _plausible(value: str) -> bool:
    """Is an assigned value more likely a credential than code or prose? Used only for the generic pattern."""
    if value.startswith(("os.", "process.", "env.", "self.", "config", "settings", "args.", "getenv", "req.", "options.", "str", "http")):
        return False
    if re.fullmatch(r"[A-Za-z_][A-Za-z_.]*", value):
        return False  # an identifier or a word
    classes = sum(bool(re.search(p, value)) for p in (r"[a-z]", r"[A-Z]", r"[0-9]", r"[^A-Za-z0-9]"))
    return entropy(value) >= 3.0 and classes >= 2


def redact(text: str) -> str:
    """*text* with every match replaced by its kind and length."""
    if not text:
        return text
    out: list[str] = []
    position = 0
    for match in find_secrets(text):
        out.append(text[position : match.start])
        out.append(REDACTED.format(kind=match.kind, length=match.length))
        position = match.end
    out.append(text[position:])
    return "".join(out)


def redact_obj(value: Any, *, _name: str = "", _depth: int = 0) -> Any:
    """A copy of a JSON-like value: strings are redacted, and so is anything held under a secret-looking name."""
    if _depth > 64:
        return "[nested too deeply]"
    if isinstance(value, str):
        if _name and is_secret_name(_name) and value and not is_reference(value) and not is_placeholder(value):
            return REDACTED.format(kind="value", length=len(value))
        return redact(value)
    if isinstance(value, dict):
        return {str(k): redact_obj(v, _name=str(k), _depth=_depth + 1) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact_obj(v, _name=_name, _depth=_depth + 1) for v in value]
    return value


@dataclass(frozen=True)
class ValueShape:
    """What may be said about a configured value without storing it."""

    given_as: str  # "literal", "reference", "placeholder" or "empty"
    secret_kind: str | None  # set when a literal looks like a credential
    length: int

    def as_dict(self) -> dict[str, Any]:
        return {"given_as": self.given_as, "secret_kind": self.secret_kind, "length": self.length}


def describe_value(name: str, value: str) -> ValueShape:
    """Classify an environment variable or header value from a configuration file."""
    text = value.strip()
    if not text:
        return ValueShape("empty", None, 0)
    body = re.sub(r"(?i)^(?:bearer|basic|token)\s+", "", text)
    if is_reference(body):
        return ValueShape("reference", None, len(value))
    if is_placeholder(body):
        return ValueShape("placeholder", None, len(value))
    certain = [m for m in find_secrets(text) if m.certain]
    if certain:
        return ValueShape("literal", certain[0].kind, len(value))
    if is_secret_name(name) and len(body) >= 6 and not re.fullmatch(r"[0-9]{1,6}|(?i:true|false|yes|no)", body) and not body.startswith(("/", "./", "~")):
        return ValueShape("literal", "credential", len(value))
    return ValueShape("literal", None, len(value))


def redact_args(args: Iterable[str]) -> list[str]:
    """Command-line arguments with secrets removed, including ``--api-key VALUE`` pairs."""
    out: list[str] = []
    previous = ""
    for arg in args:
        if previous.startswith("-") and "=" not in previous and is_secret_name(previous.lstrip("-")) and not arg.startswith("-"):
            shape = describe_value(previous.lstrip("-"), arg)
            out.append(arg if shape.given_as != "literal" else REDACTED.format(kind=shape.secret_kind or "value", length=len(arg)))
        elif arg.startswith("-") and "=" in arg and is_secret_name(arg.split("=", 1)[0].lstrip("-")):
            flag, value = arg.split("=", 1)
            shape = describe_value(flag.lstrip("-"), value)
            out.append(arg if shape.given_as != "literal" else f"{flag}={REDACTED.format(kind=shape.secret_kind or 'value', length=len(value))}")
        else:
            out.append(redact(arg))
        previous = arg
    return out
