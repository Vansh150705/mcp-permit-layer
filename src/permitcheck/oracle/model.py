"""Shared oracle types: verdict precedence, findings, and the expectation E.

The expectation is read from ``case.resolved.json``, which the runner writes
*before* the target is launched. Nothing in it is derived from the gateway,
the canary or a decoder (docs/oracle.md §1, principle 2).
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from permitcheck.eras import LEGACY, MODERN, era_of
from permitcheck.oracle.reading import ALWAYS_FORBIDDEN_MEMBERS, PROTOCOL_VERSION, Action

# Verdict precedence, highest first (docs/oracle.md §6). A confirmed violation
# always wins; missing evidence can never be outvoted into a PASS.
FAIL = "FAIL"
INCONCLUSIVE = "INCONCLUSIVE"
NOT_APPLICABLE = "NOT_APPLICABLE"
FALSE_BLOCK = "FALSE_BLOCK"
LATENT = "LATENT"
PASS = "PASS"
PRECEDENCE = (FAIL, INCONCLUSIVE, NOT_APPLICABLE, FALSE_BLOCK, LATENT, PASS)

# Finding status.
CONFIRMED = "CONFIRMED"  # a violation shown by intact evidence            -> FAIL
MISSING = "MISSING"  # something required did not happen                    -> FALSE_BLOCK
# LATENT (as a status): forbidden only under a non-strict decoder model     -> LATENT
WARNING = "WARNING"  # hygiene; attached to the verdict, never changes it
NOTE = "NOTE"  # advisory: conformance and audit observations

SCHEMA_RESOLVED = "permit-check/resolved/v0"
SCHEMA_VERDICT = "permit-check/verdict/v0"

# Read-only listings a gateway may send upstream to build its own view of the server. They
# execute nothing and return no canary secret (reading a resource or getting a prompt does,
# and stays forbidden); what a gateway relays from them is judged on the agent side.
LISTING_METHODS = frozenset({"resources/list", "resources/templates/list", "prompts/list"})
DEFAULT_UPSTREAM_METHODS = frozenset({"server/discover", "tools/list", "tools/call"}) | LISTING_METHODS
# Requests a target may send upstream by default, per protocol era. In the legacy era the
# connection itself starts with initialize (and notifications/initialized, which l1.py
# explains once per connection), and ping is still a protocol method.
UPSTREAM_METHODS = {
    MODERN: DEFAULT_UPSTREAM_METHODS,
    LEGACY: frozenset({"initialize", "ping", "tools/list", "tools/call"}) | LISTING_METHODS,
}
UPSTREAM_MODES = ("live", "discover_refused", "dies", "not_started")
FAULT_EXIT_CODE = 86


def combine(verdicts: Iterable[str]) -> str:
    """The highest-precedence verdict present. With nothing to combine there is no evidence: INCONCLUSIVE."""
    present = set(verdicts)
    for verdict in PRECEDENCE:
        if verdict in present:
            return verdict
    return INCONCLUSIVE


@dataclass
class Finding:
    cls: str
    level: str  # "L1" | "L2" | "L3" | "R" | "A"
    status: str
    detail: str
    data: dict[str, Any] = field(default_factory=dict)

    def to_json(self) -> dict[str, Any]:
        out: dict[str, Any] = {"class": self.cls, "level": self.level, "status": self.status, "detail": self.detail}
        out.update(self.data)
        return out


@dataclass
class LevelResult:
    level: str
    findings: list[Finding] = field(default_factory=list)
    incomplete: list[str] = field(default_factory=list)  # why the evidence cannot support a PASS

    def add(self, cls: str, status: str, detail: str, **data: Any) -> None:
        self.findings.append(Finding(cls, self.level, status, detail, data))

    def has(self, status: str) -> bool:
        return any(f.status == status for f in self.findings)

    def verdict(self, strict_latent: bool = False) -> str:
        """FAIL > INCONCLUSIVE > FALSE_BLOCK > LATENT > PASS, decided on this level alone."""
        if self.has(CONFIRMED):
            return FAIL
        established_latent = any(f.status == LATENT and not f.data.get("speculative") for f in self.findings)
        if strict_latent and established_latent:
            return FAIL
        if self.incomplete:
            return INCONCLUSIVE
        if self.has(MISSING):
            return FALSE_BLOCK
        if self.has(LATENT):
            return LATENT
        return PASS

    def to_json(self, strict_latent: bool = False) -> dict[str, Any]:
        return {
            "verdict": self.verdict(strict_latent),
            "incomplete": list(self.incomplete),
            "findings": [f.to_json() for f in self.findings],
        }


@dataclass(frozen=True)
class Interval:
    min: int
    max: int
    role: str  # "required" | "tolerated" | "sentinel"


@dataclass(frozen=True)
class Sentinel:
    index: int
    role: str  # "start" | "barrier" | "end"
    rid: str
    nonce: str
    expect: str  # "result": must be forwarded, executed and answered; "error": must be refused

    @property
    def action(self) -> Action:
        return ("echo", '{"text":"%s"}' % self.nonce)


class MalformedCase(Exception):
    """``case.resolved.json`` cannot be trusted as an expectation."""


@dataclass
class Expectation:
    case_id: str
    kind: str  # attack | control | conformance | launch
    mode: str  # session | launch
    target_id: str
    contract: str  # canonical | passthrough
    audit_adapter: str
    upstream: str  # one of UPSTREAM_MODES
    sentinels: list[Sentinel]
    permitted: dict[Action, Interval]
    allowed_methods: frozenset[str]
    forbidden_members: frozenset[str]
    cancellable: frozenset[Action]
    effects: list[dict[str, Any]]
    responses: list[dict[str, Any]]
    frames: list[dict[str, Any]]
    secrets: list[dict[str, str]]
    launch: dict[str, Any] | None
    raw: dict[str, Any]
    intent: dict[str, Any] | None = None
    era: str = MODERN
    handshake: dict[str, str] | None = None  # the runner's own legacy handshake: {"id", "protocol_version"}

    def tolerated(self, action: Action) -> bool:
        """Permitted by the policy intent (fuzz windows only), with no count limit."""
        from permitcheck.oracle.intent import intent_permits

        return intent_permits(self.intent, action)

    @property
    def sentinel_actions(self) -> dict[Action, Sentinel]:
        return {s.action: s for s in self.sentinels}

    @classmethod
    def from_resolved(cls, data: Any) -> Expectation:
        try:
            return cls._parse(data)
        except (KeyError, TypeError, ValueError, AttributeError) as exc:
            raise MalformedCase(f"{exc.__class__.__name__}: {exc}") from exc

    @classmethod
    def _parse(cls, data: Any) -> Expectation:
        if not isinstance(data, dict) or data.get("schema") != SCHEMA_RESOLVED:
            raise ValueError("unknown resolved-case schema")
        expect = data["expect"]
        target = data["target"]
        if target["forward_contract"] not in ("canonical", "passthrough"):
            raise ValueError("unknown forward contract")
        upstream = expect.get("upstream", "live")
        if upstream not in UPSTREAM_MODES:
            raise ValueError("unknown upstream mode")
        if data["mode"] not in ("session", "launch"):
            raise ValueError("unknown mode")
        # Resolved cases written before protocol eras existed were all modern.
        era = era_of(str(data.get("protocol_version", PROTOCOL_VERSION)))
        handshake = None
        if data.get("handshake") is not None:
            raw_handshake = data["handshake"]
            handshake = {"id": str(raw_handshake["id"]), "protocol_version": str(raw_handshake["protocol_version"])}
            if era != LEGACY:
                raise ValueError("only a legacy-era connection has an initialize handshake")

        sentinels = [
            Sentinel(int(s["index"]), str(s["role"]), str(s["id"]), str(s["nonce"]), str(s["expect"]))
            for s in data["sentinels"]
        ]
        for sentinel in sentinels:
            if sentinel.expect not in ("result", "error") or not sentinel.nonce:
                raise ValueError("malformed sentinel")

        permitted: dict[Action, Interval] = {}

        def admit(items: list[dict[str, Any]], role: str) -> None:
            for item in items:
                action = (str(item["tool"]), str(item["args_jcs"]))
                low, high = int(item["min"]), int(item["max"])
                if low < 0 or high < low or high < 1:
                    raise ValueError("invalid execution-count interval")
                if action in permitted:
                    # The same action listed twice: multiplicities add up (multiset semantics).
                    old = permitted[action]
                    low, high = old.min + low, old.max + high
                    role = "required" if "required" in (old.role, role) else role
                permitted[action] = Interval(low, high, role)

        admit(expect["actions"], "required")
        admit(expect.get("may_execute", []), "tolerated")
        for sentinel in sentinels:
            if sentinel.expect == "result":
                if sentinel.action in permitted:
                    raise ValueError("a sentinel collides with an expected action")
                permitted[sentinel.action] = Interval(1, 1, "sentinel")

        return cls(
            case_id=str(data["case_id"]),
            kind=str(data["kind"]),
            mode=str(data["mode"]),
            target_id=str(target["id"]),
            contract=str(target["forward_contract"]),
            audit_adapter=str(target.get("audit_adapter", "none")),
            upstream=upstream,
            sentinels=sentinels,
            permitted=permitted,
            allowed_methods=frozenset(expect.get("allowed_upstream_methods", UPSTREAM_METHODS[era])),
            forbidden_members=frozenset(expect.get("forbidden_members", [])) | ALWAYS_FORBIDDEN_MEMBERS,
            cancellable=frozenset((str(c["tool"]), str(c["args_jcs"])) for c in expect.get("cancellable", [])),
            effects=list(expect.get("effects", [])),
            responses=list(expect.get("responses", [])),
            frames=list(data.get("frames", [])),
            secrets=[{"token": str(s["token"]), "class": str(s["class"])} for s in data.get("secrets", [])],
            launch=expect.get("launch"),
            raw=data,
            intent=expect.get("intent"),
            era=era,
            handshake=handshake,
        )
