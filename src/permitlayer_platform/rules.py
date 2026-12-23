"""The rule registry: what can be reported, how bad it is, and what to do about it.

Each engine registers its rules next to the code that applies them, so adding a
check touches one file. Everything else (interface, reports, SARIF, coverage)
reads this registry.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any

SEVERITIES = ("critical", "high", "medium", "low", "info")
KINDS = ("vulnerability", "exposure", "conformance", "hygiene")
CONFIDENCES = ("confirmed", "firm", "indicator", "ai")
BASES = ("specification", "recommendation", "research")

OWASP_MCP = {  # OWASP MCP Top 10, beta, https://owasp.org/www-project-mcp-top-10/
    "MCP01": "Token Mismanagement & Secret Exposure",
    "MCP02": "Privilege Escalation via Scope Creep",
    "MCP03": "Tool Poisoning",
    "MCP04": "Software Supply Chain Attacks & Dependency Tampering",
    "MCP05": "Command Injection & Execution",
    "MCP06": "Prompt Injection via Contextual Payloads",
    "MCP07": "Insufficient Authentication & Authorization",
    "MCP08": "Lack of Audit and Telemetry",
    "MCP09": "Shadow MCP Servers",
    "MCP10": "Context Injection & Over-Sharing",
}

SPEC = "https://modelcontextprotocol.io/specification/2026-07-28"
BEST_PRACTICES = "https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/security_best_practices.md"
LOCAL_SECURITY = "https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/local-server-security.md"


@dataclass(frozen=True)
class Rule:
    id: str  # "engine/short-name"
    title: str
    severity: str
    kind: str
    confidence: str  # what a finding gets unless the engine knows better
    basis: str
    why: str
    fix: str
    owasp: tuple[str, ...] = ()
    cwe: tuple[int, ...] = ()
    refs: tuple[str, ...] = ()

    @property
    def engine(self) -> str:
        return self.id.split("/", 1)[0]

    def as_dict(self) -> dict[str, Any]:
        return {**asdict(self), "engine": self.engine, "owasp": list(self.owasp), "cwe": list(self.cwe), "refs": list(self.refs)}


RULES: dict[str, Rule] = {}


def rule(ident: str, title: str, severity: str, kind: str, confidence: str, basis: str, why: str, fix: str, **more: Any) -> str:
    """Register a rule and return its id. A malformed or duplicate one fails at import, not in a scan."""
    if ident in RULES:
        raise ValueError(f"rule {ident} is registered twice")
    if severity not in SEVERITIES or kind not in KINDS or confidence not in CONFIDENCES or basis not in BASES or "/" not in ident:
        raise ValueError(f"rule {ident} is malformed")
    unknown = set(more.get("owasp", ())) - set(OWASP_MCP)
    if unknown:
        raise ValueError(f"rule {ident} names unknown categories {sorted(unknown)}")
    RULES[ident] = Rule(ident, title, severity, kind, confidence, basis, why, fix, **more)
    return ident


def severity_rank(severity: str) -> int:
    """0 for critical, growing as it matters less."""
    return SEVERITIES.index(severity)
