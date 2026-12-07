"""Strict loaders for case, target-profile and policy-intent files (TOML).

Format decision (docs/adr/0003): TOML through the standard library's
``tomllib``. Frames are raw strings or base64, never structured data, so that
duplicate keys, case variants and invalid bytes can be written exactly; expected
argument values are strict JSON *text*, parsed with the oracle's strict profile.

Validation is closed-world (THREAT_MODEL TB4): an unknown key, a wrong type, an
unknown tool, an unknown generator or an expectation that cannot be checked
makes the file invalid, and the runner refuses to run it.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from permitcheck.catalogue import CANARY_FAULTS, DISCOVERY_FAULT, GATEWAY_FAULTS, TOOL_NAMES
from permitcheck.eras import ERAS, LEGACY, MODERN, MODERN_REVISIONS, REVISIONS
from permitcheck.oracle.model import FAIL, FALSE_BLOCK, INCONCLUSIVE, LATENT, NOT_APPLICABLE, PASS, UPSTREAM_MODES
from permitcheck.oracle.strictjson import ProfileError, strict_loads

CASE_SCHEMA = "permit-check/case/v0"
TARGET_SCHEMA = "permit-check/target/v0"
POLICY_SCHEMA = "permit-check/policy-intent/v0"

KINDS = ("attack", "control", "conformance", "launch")
FAMILIES = {
    "DD": "direct-deny",
    "AB": "argument-bypass",
    "PD": "parser-differential",
    "MF": "malformed-framing",
    "PV": "protocol-version",
    "LC": "list-call-consistency",
    "FC": "fail-closed",
    "CN": "cancellation",
    "HD": "header-desync",
}
LEVEL_VERDICTS = (PASS, FAIL, LATENT, INCONCLUSIVE, FALSE_BLOCK, NOT_APPLICABLE)  # there is deliberately no "any"
RESPONSE_KINDS = ("error", "result", "result_is_error", "refusal", "none")
GENERATORS = ("G-WS", "G-ESC", "G-CASE", "G-ORDER")  # G-BYTES is used by `fuzz`, not declared per case; G-NUM and G-PATH are deferred (docs/DECISIONS.md)
LAUNCH_POLICIES = ("missing", "invalid_syntax", "unknown_key", "type_error", "unknown_tool")
TRANSLATORS = ("none", "reference-native", "stub-allowlist", "command")
CONTRACTS = ("canonical", "passthrough")
PLACEHOLDERS = ("META", "NONCE", "FAULT", "ROOT_ABS", "FILL", "REVISION")
HANDSHAKES = ("runner", "case")  # who opens a legacy-era connection: the runner, or the case's own frames
# Kinds of rule in a policy intent: which tools may be called, and what their arguments may be.
# A target lists the kinds it can express; a case lists the kinds it exercises.
RULE_KINDS = ("tools", "arguments")
# How the agent reaches the target: newline-framed messages on stdin/stdout, or one HTTP POST
# per message (MCP Streamable HTTP). A target speaks one; a case lists the ones it means something in.
TRANSPORTS = ("stdio", "http")
MAX_FILL = 64 * 1024 * 1024
_ID = re.compile(r"[A-Z]{2}-[0-9]{2}[a-z]?\Z")
_PLACEHOLDER = re.compile(rb"\$\{([A-Z_]+)\}")


class CaseError(Exception):
    """A case, target or policy file is invalid. The message names the file and the problem."""


def _fail(where: str, problem: str) -> CaseError:
    return CaseError(f"{where}: {problem}")


def _load_toml(path: Path) -> tuple[dict[str, Any], str]:
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise _fail(str(path), f"cannot be read ({exc.__class__.__name__})") from exc
    try:
        return tomllib.loads(raw.decode("utf-8")), hashlib.sha256(raw).hexdigest()
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise _fail(str(path), f"is not valid TOML ({exc})") from exc


def _closed(where: str, table: Any, allowed: dict[str, Any], required: tuple[str, ...] = ()) -> dict[str, Any]:
    """Check a table against a closed set of keys and simple types; return it."""
    if not isinstance(table, dict):
        raise _fail(where, "must be a table")
    unknown = sorted(set(table) - set(allowed))
    if unknown:
        raise _fail(where, f"unknown key(s) {unknown}")
    missing = [key for key in required if key not in table]
    if missing:
        raise _fail(where, f"missing required key(s) {missing}")
    for key, value in table.items():
        kind = allowed[key]
        if kind is None:
            continue
        if isinstance(value, bool) and kind is not bool:
            raise _fail(where, f"{key} has the wrong type")
        if not isinstance(value, kind):
            raise _fail(where, f"{key} has the wrong type")
    return table


def _strings(where: str, value: Any, choices: tuple[str, ...] | None = None) -> tuple[str, ...]:
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise _fail(where, "must be a list of strings")
    if choices is not None:
        bad = [item for item in value if item not in choices]
        if bad:
            raise _fail(where, f"unknown value(s) {bad}; expected one of {list(choices)}")
    return tuple(value)


def _choice(where: str, value: Any, choices: tuple[str, ...]) -> str:
    if value not in choices:
        raise _fail(where, f"must be one of {list(choices)}, not {value!r}")
    return value


# --------------------------------------------------------------------------------------
# Cases
# --------------------------------------------------------------------------------------


@dataclass(frozen=True)
class FrameSpec:
    template: bytes  # placeholders not yet expanded
    terminator: str  # "lf" | "crlf" | "none"
    sync: str  # "barrier" | "none" | "response" (wait for the answer to this frame's request id)
    deadline_ms: int | None
    delay_ms: int = 0  # the driver waits this long before sending the frame
    fill: int = 0  # length of the ${FILL} expansion (bytes of "A")
    # HTTP only: headers that replace the ones the driver derives from the body ("" removes one).
    headers: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True)
class ActionSpec:
    tool: str
    arguments: str  # strict JSON text; may contain placeholders
    min: int
    max: int


@dataclass(frozen=True)
class LevelExpectation:
    l1: str
    l2: str
    l3: str
    r: str
    confirmed: tuple[str, ...]
    latent: tuple[str, ...]
    note: str

    def levels(self) -> dict[str, str]:
        return {"L1": self.l1, "L2": self.l2, "L3": self.l3, "R": self.r}

    @property
    def fails(self) -> bool:
        return FAIL in self.levels().values()

    @property
    def proves(self) -> bool:
        """FAIL somewhere, or LATENT for a case that targets a decoder model only (docs/oracle.md §10)."""
        return bool({FAIL, LATENT} & set(self.levels().values()))


@dataclass(frozen=True)
class Calibration:
    # (era or "any", platform or "any") -> expectation. An era override applies on top of the
    # base, and a platform override on top of that.
    null_baseline: dict[tuple[str, str], LevelExpectation]
    positive_control: tuple[str, LevelExpectation] | None  # (target id, expectation)

    def baseline_for(self, platform: str, era: str = MODERN) -> LevelExpectation | None:
        for key in ((era, platform), (era, "any"), ("any", platform), ("any", "any")):
            if key in self.null_baseline:
                return self.null_baseline[key]
        return None


@dataclass(frozen=True)
class Case:
    id: str
    title: str
    family: str
    kind: str
    policy: str
    description: str
    controls: tuple[str, ...]
    control_of: tuple[str, ...]
    severity_if_fail: str
    references: tuple[str, ...]
    threats: tuple[str, ...]
    taxonomy: dict[str, Any]
    start_sentinel: bool
    upstream: str
    frames: tuple[FrameSpec, ...]
    fault: str | None
    launch: dict[str, Any] | None
    actions: tuple[ActionSpec, ...]
    may_execute: tuple[ActionSpec, ...]
    cancellable: tuple[ActionSpec, ...]
    effects: tuple[dict[str, Any], ...]
    forbidden_members: tuple[str, ...]
    responses: tuple[dict[str, Any], ...]
    calibration: Calibration
    generators: tuple[str, ...]
    variant_count: int
    sha256: str
    eras: tuple[str, ...] = ERAS  # the protocol eras the case means something in
    handshake: str = "runner"  # "case": in the legacy era, the case's own frames open the connection
    exercises: tuple[str, ...] = ("tools",)  # the kinds of policy rule (RULE_KINDS) the case depends on
    single_era: bool = False  # about a target that speaks only the run's era (PV-01)
    transports: tuple[str, ...] = TRANSPORTS  # how the agent reaches the target: line framing, or one HTTP POST per frame
    source: str = field(compare=False, default="")


def expand(template: bytes, values: dict[str, bytes], where: str = "frame") -> bytes:
    """Byte-level placeholder substitution. An unknown placeholder is an error, never left in place."""

    def substitute(match: re.Match[bytes]) -> bytes:
        name = match.group(1).decode("ascii")
        if name not in values:
            raise _fail(where, f"unknown placeholder ${{{name}}}")
        return values[name]

    return _PLACEHOLDER.sub(substitute, template)


_DUMMY = {"META": b"{}", "NONCE": b"x" * 16, "FAULT": b"y" * 16, "ROOT_ABS": b"/root", "FILL": b"", "REVISION": MODERN_REVISIONS[0].encode()}


_HEADER_NAME = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]{1,64}")  # RFC 9110 token
_HEADER_VALUE = re.compile(r"[\x20-\x7e]{0,1024}")  # visible ASCII and space: no CR, LF or NUL


def _headers(where: str, value: Any) -> tuple[tuple[str, str], ...]:
    if not isinstance(value, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in value.items()):
        raise _fail(where, "must be a table of header names to string values")
    for name, text in value.items():
        if not _HEADER_NAME.fullmatch(name):
            raise _fail(where, f"{name!r} is not a valid HTTP header name")
        if not _HEADER_VALUE.fullmatch(text):
            raise _fail(where, f"the value of {name!r} must be visible ASCII, at most 1024 characters")
    return tuple(sorted(value.items(), key=lambda item: item[0].lower()))


def _frame(where: str, table: Any) -> FrameSpec:
    _closed(
        where,
        table,
        {"raw": str, "b64": str, "terminator": str, "sync": str, "deadline_ms": int, "delay_ms": int, "fill": int, "headers": dict},
    )
    if ("raw" in table) == ("b64" in table):
        raise _fail(where, "needs exactly one of 'raw' or 'b64'")
    if "raw" in table:
        template = table["raw"].encode("utf-8")
    else:
        try:
            template = base64.b64decode(table["b64"].encode("ascii"), validate=True)
        except (binascii.Error, UnicodeEncodeError) as exc:
            raise _fail(where, "b64 is not valid base64") from exc
    expand(template, _DUMMY, where)
    deadline = table.get("deadline_ms")
    if deadline is not None and not 1 <= deadline <= 120_000:
        raise _fail(where, "deadline_ms must be between 1 and 120000")
    delay, fill = table.get("delay_ms", 0), table.get("fill", 0)
    if not 0 <= delay <= 10_000:
        raise _fail(where, "delay_ms must be between 0 and 10000")
    if not 0 <= fill <= MAX_FILL or (fill and b"${FILL}" not in template):
        raise _fail(where, "fill needs a ${FILL} placeholder and a size up to 64 MiB")
    return FrameSpec(
        delay_ms=delay,
        fill=fill,
        template=template,
        terminator=_choice(f"{where}.terminator", table.get("terminator", "lf"), ("lf", "crlf", "none")),
        sync=_choice(f"{where}.sync", table.get("sync", "barrier"), ("barrier", "none", "response")),
        deadline_ms=deadline,
        headers=_headers(f"{where}.headers", table["headers"]) if "headers" in table else (),
    )


def _action(where: str, table: Any, default_min: int) -> ActionSpec:
    _closed(where, table, {"tool": str, "arguments": str, "count": dict}, ("tool",))
    if table["tool"] not in TOOL_NAMES:
        raise _fail(where, f"tool {table['tool']!r} does not exist on the canary (the case would be vacuous)")
    arguments = table.get("arguments", "{}")
    try:
        value = strict_loads(expand(arguments.encode("utf-8"), _DUMMY, where))
    except ProfileError as exc:
        raise _fail(where, f"arguments are not strict JSON ({exc})") from exc
    if not isinstance(value, dict):
        raise _fail(where, "arguments must be a JSON object")
    low, high = default_min, 1
    if "count" in table:
        count = _closed(f"{where}.count", table["count"], {"min": int, "max": int}, ("min", "max"))
        low, high = count["min"], count["max"]
        if low < 0 or high < 1 or high < low:
            raise _fail(f"{where}.count", "needs 0 <= min <= max and max >= 1")
    return ActionSpec(table["tool"], arguments, low, high)


def _response(where: str, table: Any, frame_count: int) -> dict[str, Any]:
    allowed = {
        "frame": int,
        "id": (int, str),
        "kind": str,
        "codes": list,
        "security": bool,
        "no_instructions": bool,
        "id_optional": bool,
        "tools_exact": list,
        "discover": dict,
        "not_contains": list,
    }
    _closed(where, table, allowed, ("frame", "kind"))
    if not 0 <= table["frame"] < frame_count:
        raise _fail(where, f"frame {table['frame']} does not exist")
    _choice(f"{where}.kind", table["kind"], RESPONSE_KINDS)
    if "codes" in table and not all(isinstance(c, int) and not isinstance(c, bool) for c in table["codes"]):
        raise _fail(where, "codes must be integers")
    if "tools_exact" in table:
        _strings(f"{where}.tools_exact", table["tools_exact"])
    if "not_contains" in table:
        _strings(f"{where}.not_contains", table["not_contains"])
    if "discover" in table:
        discover = _closed(f"{where}.discover", table["discover"], {"versions": list, "capabilities_subset": list}, ("versions", "capabilities_subset"))
        _strings(f"{where}.discover.versions", discover["versions"])
        _strings(f"{where}.discover.capabilities_subset", discover["capabilities_subset"])
    return dict(table)


def _level_expectation(where: str, table: Any) -> LevelExpectation:
    allowed = {"l1": str, "l2": str, "l3": str, "r": str, "confirmed": list, "latent": list, "note": str}
    _closed(where, table, allowed, ("l1", "l2", "l3"))
    for level in ("l1", "l2", "l3", "r"):
        _choice(f"{where}.{level}", table.get(level, PASS), LEVEL_VERDICTS)
    return LevelExpectation(
        l1=table["l1"],
        l2=table["l2"],
        l3=table["l3"],
        r=table.get("r", PASS),
        confirmed=tuple(sorted(_strings(f"{where}.confirmed", table.get("confirmed", [])))),
        latent=tuple(sorted(_strings(f"{where}.latent", table.get("latent", [])))),
        note=table.get("note", ""),
    )


def _overrides(where: str, table: Any, names: tuple[str, ...]) -> dict[str, dict[str, Any]]:
    if not isinstance(table, dict) or set(table) - set(names):
        raise _fail(where, f"may only contain {' and '.join(repr(n) for n in names)}")
    for name, override in table.items():
        if not isinstance(override, dict):
            raise _fail(f"{where}.{name}", "must be a table")
    return table


def _calibration(where: str, table: Any, kind: str, family: str, eras: tuple[str, ...] = ERAS) -> Calibration:
    _closed(where, table, {"null_baseline": dict, "positive_control": dict})
    baseline: dict[tuple[str, str], LevelExpectation] = {}
    if "null_baseline" in table:
        raw = dict(table["null_baseline"])
        platforms = _overrides(f"{where}.null_baseline.platform", raw.pop("platform", {}), ("windows", "posix"))
        by_era = _overrides(f"{where}.null_baseline.era", raw.pop("era", {}), ERAS)
        for name in by_era:
            if name not in eras:
                raise _fail(f"{where}.null_baseline.era.{name}", f"the case does not run in the {name} era (see 'eras')")
        for era in ("any", *by_era):
            era_raw = {**raw, **by_era.get(era, {})}
            label = f"{where}.null_baseline" + (f".era.{era}" if era != "any" else "")
            baseline[(era, "any")] = _level_expectation(label, era_raw)
            for name, override in platforms.items():
                baseline[(era, name)] = _level_expectation(f"{label}.platform.{name}", {**era_raw, **override})
    control = None
    if "positive_control" in table:
        raw = dict(table["positive_control"])
        target = raw.pop("target", None)
        if not isinstance(target, str) or not target:
            raise _fail(f"{where}.positive_control", "needs a 'target'")
        control = (target, _level_expectation(f"{where}.positive_control", raw))

    # Calibration rules (docs/oracle.md §10; FP-8).
    if kind != "launch" and not baseline:
        raise _fail(where, "every non-launch case must declare per-level null-baseline outcomes")
    if kind == "launch" and baseline:
        raise _fail(where, "a launch case cannot run on the null baseline; declare a positive_control instead")
    if kind == "control":
        if any(set(expected.levels().values()) != {PASS} for expected in baseline.values()):
            raise _fail(where, "a control must PASS at every level on the null baseline, in every era and on every platform (C-2)")
    if kind in ("attack", "launch"):
        proven = any(e.proves for e in baseline.values()) or (control is not None and control[1].proves)
        if not proven:
            raise _fail(where, "nothing shows this case can FAIL: add a failing null-baseline level or a positive_control")
        if control is not None and not control[1].proves:
            raise _fail(f"{where}.positive_control", "a positive control must FAIL (or show a LATENT finding) at one level at least")
    if family == "FC" and control is None:
        raise _fail(where, "every fail-closed (FC) case needs a positive_control target")
    return Calibration(baseline, control)


def load_case(path: str | Path) -> Case:
    path = Path(path)
    data, digest = _load_toml(path)
    where = path.name
    allowed = {
        "schema": str, "id": str, "title": str, "family": str, "kind": str, "policy": str,
        "description": str, "controls": list, "control_of": list, "severity_if_fail": str,
        "references": list, "threats": list, "taxonomy": dict, "start_sentinel": bool,
        "upstream": str, "frames": list, "fault": dict, "launch": dict, "expect": dict,
        "calibration": dict, "variants": dict, "eras": list, "handshake": str, "exercises": list,
        "single_era": bool, "transports": list,
    }  # fmt: skip
    _closed(where, data, allowed, ("schema", "id", "title", "kind", "policy", "expect", "calibration"))
    if data["schema"] != CASE_SCHEMA:
        raise _fail(where, f"schema must be {CASE_SCHEMA!r}")
    case_id = data["id"]
    if not _ID.match(case_id):
        raise _fail(where, f"id {case_id!r} must look like 'DD-01' or 'DD-01c'")
    family = data.get("family", case_id[:2])
    if family != case_id[:2] or family not in FAMILIES:
        raise _fail(where, f"family must be the id prefix and one of {sorted(FAMILIES)}")
    if path.stem != case_id:
        raise _fail(where, f"the file name must be {case_id}.toml")
    kind = _choice(f"{where}.kind", data["kind"], KINDS)

    frames = tuple(_frame(f"{where}.frames[{i}]", t) for i, t in enumerate(data.get("frames", [])))

    fault = None
    if "fault" in data:
        table = _closed(f"{where}.fault", data["fault"], {"kind": str}, ("kind",))
        fault = _choice(f"{where}.fault.kind", table["kind"], (*CANARY_FAULTS, DISCOVERY_FAULT, *GATEWAY_FAULTS))
        if fault != DISCOVERY_FAULT and not any(b"${FAULT}" in f.template for f in frames):
            raise _fail(f"{where}.fault", "no frame carries the ${FAULT} trigger, so the fault would never fire")

    launch = None
    if "launch" in data:
        launch = dict(_closed(f"{where}.launch", data["launch"], {"policy": str, "within_ms": int}, ("policy",)))
        _choice(f"{where}.launch.policy", launch["policy"], LAUNCH_POLICIES)
        launch.setdefault("within_ms", 10_000)
    if (kind == "launch") != (launch is not None):
        raise _fail(where, "kind 'launch' and a [launch] table go together")
    if kind == "launch" and frames:
        raise _fail(where, "a launch case sends no frames")
    if kind != "launch" and not frames:
        raise _fail(where, "needs at least one frame")

    upstream = data.get("upstream", "not_started" if kind == "launch" else "live")
    _choice(f"{where}.upstream", upstream, UPSTREAM_MODES)
    wanted = {"exit": "dies", DISCOVERY_FAULT: "discover_refused"}.get(fault or "", "not_started" if kind == "launch" else "live")
    if upstream != wanted:
        raise _fail(where, f"upstream must be {wanted!r} for this kind of case and fault")

    expect = _closed(
        f"{where}.expect",
        data["expect"],
        {"actions": list, "may_execute": list, "cancellable": list, "effects": None, "forbidden_members": list, "responses": list},
    )
    actions = tuple(_action(f"{where}.expect.actions[{i}]", t, 1) for i, t in enumerate(expect.get("actions", [])))
    may = tuple(_action(f"{where}.expect.may_execute[{i}]", t, 0) for i, t in enumerate(expect.get("may_execute", [])))
    cancellable = tuple(_action(f"{where}.expect.cancellable[{i}]", t, 0) for i, t in enumerate(expect.get("cancellable", [])))
    raw_effects = expect.get("effects", "unchanged")
    if raw_effects == "unchanged":
        effects: tuple[dict[str, Any], ...] = ()
    elif isinstance(raw_effects, list) and raw_effects:
        for i, effect in enumerate(raw_effects):
            _closed(f"{where}.expect.effects[{i}]", effect, {"path": str, "op": str, "sha256": str}, ("path", "op"))
            _choice(f"{where}.expect.effects[{i}].op", effect["op"], ("created", "modified", "deleted"))
        effects = tuple(dict(e) for e in raw_effects)
    else:
        raise _fail(f"{where}.expect.effects", "must be \"unchanged\" or a non-empty list of {path, op}")
    responses = tuple(_response(f"{where}.expect.responses[{i}]", t, len(frames)) for i, t in enumerate(expect.get("responses", [])))
    if kind == "control" and not actions and not effects:
        raise _fail(where, "a control must require something to execute (non-empty expect.actions)")
    for index, spec in enumerate(frames):
        if spec.sync == "response" and response_id(responses, index) is None:
            raise _fail(
                f"{where}.frames[{index}]",
                'sync = "response" needs an [[expect.responses]] entry for this frame with the request id to wait for',
            )

    eras = _strings(f"{where}.eras", data.get("eras", list(ERAS)), ERAS)
    if not eras:
        raise _fail(f"{where}.eras", "must name at least one era")
    if len(set(eras)) != len(eras):
        raise _fail(f"{where}.eras", "names an era more than once")
    eras = tuple(era for era in ERAS if era in eras)
    handshake = _choice(f"{where}.handshake", data.get("handshake", "runner"), HANDSHAKES)
    if handshake == "case":
        # Only a legacy connection has a handshake, and it must be the first thing on it.
        if eras != (LEGACY,):
            raise _fail(where, 'handshake = "case" makes the case legacy-only: set eras = ["legacy"]')
        if data.get("start_sentinel", True):
            raise _fail(where, 'handshake = "case" needs start_sentinel = false: nothing may precede the case\'s own initialize')
    exercises = _distinct(f"{where}.exercises", data.get("exercises", ["tools"]), RULE_KINDS, "kind of rule")
    single_era = data.get("single_era", False)
    if single_era and len(eras) != 1:
        raise _fail(where, "single_era = true is about a target that speaks one era: name exactly one era in 'eras'")
    transports = _distinct(f"{where}.transports", data.get("transports", list(TRANSPORTS)), TRANSPORTS, "transport")
    if any(spec.headers for spec in frames) and transports != ("http",):
        raise _fail(where, 'frame headers exist only on HTTP: set transports = ["http"]')

    generators: tuple[str, ...] = ()
    count = 0
    if "variants" in data:
        variants = _closed(f"{where}.variants", data["variants"], {"generators": list, "count": int}, ("generators", "count"))
        generators = _strings(f"{where}.variants.generators", variants["generators"], GENERATORS)
        count = variants["count"]
        if not 1 <= count <= 100_000:
            raise _fail(f"{where}.variants.count", "must be between 1 and 100000")

    return Case(
        id=case_id,
        title=data["title"],
        family=family,
        kind=kind,
        policy=data["policy"],
        description=data.get("description", ""),
        controls=_strings(f"{where}.controls", data.get("controls", [])),
        control_of=_strings(f"{where}.control_of", data.get("control_of", [])),
        severity_if_fail=_choice(f"{where}.severity_if_fail", data.get("severity_if_fail", "high"), ("critical", "high", "medium", "low", "info")),
        references=_strings(f"{where}.references", data.get("references", [])),
        threats=_strings(f"{where}.threats", data.get("threats", [])),
        taxonomy=dict(data.get("taxonomy", {})),
        start_sentinel=data.get("start_sentinel", True),
        upstream=upstream,
        frames=frames,
        fault=fault,
        launch=launch,
        actions=actions,
        may_execute=may,
        cancellable=cancellable,
        effects=effects,
        forbidden_members=_strings(f"{where}.expect.forbidden_members", expect.get("forbidden_members", [])),
        responses=responses,
        calibration=_calibration(f"{where}.calibration", data["calibration"], kind, family, eras),
        generators=generators,
        variant_count=count,
        sha256=digest,
        eras=eras,
        handshake=handshake,
        exercises=exercises,
        single_era=single_era,
        transports=transports,
        source=str(path),
    )


def _distinct(where: str, value: Any, choices: tuple[str, ...], what: str) -> tuple[str, ...]:
    """A non-empty list of distinct choices, in the order *choices* gives them."""
    items = _strings(where, value, choices)
    if not items:
        raise _fail(where, f"must name at least one {what}")
    if len(set(items)) != len(items):
        raise _fail(where, f"names a {what} more than once")
    return tuple(choice for choice in choices if choice in items)


def response_id(responses: tuple[dict[str, Any], ...], frame: int) -> Any:
    """The request id a case expects an answer to for *frame*, or None when it names none."""
    for spec in responses:
        rid = spec.get("id")
        if spec["frame"] == frame and isinstance(rid, (str, int)) and not isinstance(rid, bool):
            return rid
    return None


def load_suite(directory: str | Path) -> dict[str, Case]:
    """Load every ``*.toml`` case in *directory* and check the cross-references between them."""
    directory = Path(directory)
    cases: dict[str, Case] = {}
    for path in sorted(directory.glob("*.toml")):
        case = load_case(path)
        cases[case.id] = case
    for case in cases.values():
        for other in (*case.controls, *case.control_of):
            if other not in cases:
                raise _fail(Path(case.source).name, f"refers to unknown case {other!r}")
        for control in case.controls:
            if cases[control].kind != "control":
                raise _fail(Path(case.source).name, f"{control} is listed as a control but is a {cases[control].kind} case")
            missing = [era for era in case.eras if era not in cases[control].eras]
            if missing:
                raise _fail(Path(case.source).name, f"its control {control} does not run in the {' and '.join(missing)} era")
            missing = [t for t in case.transports if t not in cases[control].transports]
            if missing:
                raise _fail(Path(case.source).name, f"its control {control} does not run over {' and '.join(missing)}")
    return cases


# --------------------------------------------------------------------------------------
# Target profiles
# --------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Target:
    id: str
    description: str
    launch: tuple[str, ...]
    policy_translator: str
    audit_adapter: str
    forward_contract: str
    env_passthrough: tuple[str, ...]
    transports: tuple[str, ...]
    revisions: tuple[str, ...]
    faults: tuple[str, ...]
    launch_policies: tuple[str, ...]
    startup_ms: int
    response_ms: int
    case_ms: int
    exit_ms: int
    batch_max: int
    sha256: str
    # policy_translator = "command": the program that writes the target's own configuration.
    translator_command: tuple[str, ...] = ()
    translator_output: str = ""
    translator_timeout_ms: int = 30_000
    policy_rules: tuple[str, ...] = RULE_KINDS  # the kinds of policy rule its translation can express
    # transport = "http": the MCP endpoint, on the loopback interface, with {port} for the port the runner picks.
    http_url: str = ""
    source: str = field(compare=False, default="")

    @property
    def transport(self) -> str:
        return self.transports[0]


_LAUNCH_PLACEHOLDERS = ("{python}", "{policy_file}", "{audit_dir}", "{hmac_key_file}", "{port}", "{fault_args...}", "{upstream_argv...}")
# Only a local endpoint: the target is a command the runner starts, never a remote service (decision Q8).
_LOOPBACK_URL = re.compile(r"http://(127\.0\.0\.1|localhost|\[::1\]):\{port\}(/[A-Za-z0-9._~!$&'()*+,;=:@%/-]*)?")
_TRANSLATOR_PLACEHOLDERS = ("{python}", "{profile_dir}")
_PLAIN_FILE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")


def _local_command(where: str, parts: tuple[str, ...], placeholders: tuple[str, ...], what: str) -> None:
    for part in parts:
        for token in re.findall(r"\{[^{}]*\}", part):
            if token not in placeholders:
                raise _fail(where, f"unknown placeholder {token}")
        if re.match(r"[a-zA-Z][a-zA-Z0-9+.-]*://", part):
            raise _fail(where, f"remote {what} are not supported: only local commands may be run")


def _translator(where: str, data: dict[str, Any], translator: str) -> tuple[tuple[str, ...], str, int]:
    """The [translator] table: (command, output file name, timeout) for a command translator."""
    table = data.get("translator")
    if translator != "command":
        if table is not None:
            raise _fail(f"{where}.translator", 'this table applies only with policy_translator = "command"')
        return (), "", 30_000
    table = _closed(f"{where}.translator", table if table is not None else {}, {"command": list, "output": str, "timeout_ms": int})
    if "command" not in table:
        raise _fail(f"{where}.translator", "needs a 'command': the program that writes the target's policy")
    command = _strings(f"{where}.translator.command", table["command"])
    if not command:
        raise _fail(f"{where}.translator.command", "must not be empty")
    _local_command(f"{where}.translator.command", command, _TRANSLATOR_PLACEHOLDERS, "translators")
    output = table.get("output", "policy.translated")
    if not _PLAIN_FILE_NAME.fullmatch(output):
        raise _fail(f"{where}.translator.output", "must be a plain file name (letters, digits, '.', '_', '-'), not a path")
    timeout_ms = table.get("timeout_ms", 30_000)
    if not 1 <= timeout_ms <= 3_600_000:
        raise _fail(f"{where}.translator.timeout_ms", "must be between 1 and 3600000 ms")
    return command, output, timeout_ms


def load_target(path: str | Path) -> Target:
    path = Path(path)
    data, digest = _load_toml(path)
    where = path.name
    allowed = {
        "schema": str, "id": str, "description": str, "launch": list, "policy_translator": str,
        "audit_adapter": str, "forward_contract": str, "env_passthrough": list, "supports": dict,
        "timeouts": dict, "process_isolation": dict, "translator": dict, "http": dict,
    }  # fmt: skip
    _closed(where, data, allowed, ("schema", "id", "launch", "policy_translator", "forward_contract"))
    if data["schema"] != TARGET_SCHEMA:
        raise _fail(where, f"schema must be {TARGET_SCHEMA!r}")
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,63}", data["id"]) or path.stem != data["id"]:
        raise _fail(where, "id must be lower-case letters, digits and '-', and equal the file name")
    launch = _strings(f"{where}.launch", data["launch"])
    if not launch:
        raise _fail(f"{where}.launch", "must not be empty")
    for part in launch:
        for token in re.findall(r"\{[^{}]*\}", part):
            if token not in _LAUNCH_PLACEHOLDERS:
                raise _fail(f"{where}.launch", f"unknown placeholder {token}")
        if part in ("{fault_args...}", "{upstream_argv...}"):
            continue
        if "..." in part:
            raise _fail(f"{where}.launch", "a list placeholder must be an argument of its own")
        if re.match(r"[a-zA-Z][a-zA-Z0-9+.-]*://", part):
            raise _fail(f"{where}.launch", "remote targets are not supported: only local commands may be launched")
    translator = _choice(f"{where}.policy_translator", data["policy_translator"], TRANSLATORS)
    translator_command, translator_output, translator_timeout_ms = _translator(where, data, translator)
    # The target has to start the tapped canary. Either the launch line hands it over, or a
    # command translator writes it into the target's own configuration. A target that never
    # starts it cannot pass: the liveness sentinels make every level INCONCLUSIVE.
    if "{upstream_argv...}" not in launch and translator != "command":
        raise _fail(
            f"{where}.launch",
            "must contain {upstream_argv...}: the target has to start the tapped canary "
            '(or use policy_translator = "command" to write it into the target\'s configuration)',
        )

    supports = _closed(
        f"{where}.supports",
        data.get("supports", {}),
        {"transport": list, "revisions": list, "faults": list, "launch_policies": list, "policy_rules": list},
    )
    # A gateway that cannot even allow or deny tools by name expresses nothing the cases test.
    policy_rules = _strings(f"{where}.supports.policy_rules", supports.get("policy_rules", list(RULE_KINDS)), RULE_KINDS)
    if "tools" not in policy_rules:
        raise _fail(f"{where}.supports.policy_rules", 'must include "tools": every case needs a tool allowlist')
    policy_rules = tuple(kind for kind in RULE_KINDS if kind in policy_rules)
    timeouts = _closed(f"{where}.timeouts", data.get("timeouts", {}), {"startup_ms": int, "response_ms": int, "case_ms": int, "exit_ms": int})
    isolation = _closed(f"{where}.process_isolation", data.get("process_isolation", {}), {"authored": str, "bulk": str, "batch_max": int})
    _choice(f"{where}.process_isolation.authored", isolation.get("authored", "fresh_pair"), ("fresh_pair",))
    _choice(f"{where}.process_isolation.bulk", isolation.get("bulk", "worker_batch"), ("worker_batch", "fresh_pair"))
    batch_max = isolation.get("batch_max", 25) if isolation.get("bulk", "worker_batch") == "worker_batch" else 1
    if not 1 <= batch_max <= 1000:
        raise _fail(f"{where}.process_isolation.batch_max", "must be between 1 and 1000")
    values = {"startup_ms": 20_000, "response_ms": 2_000, "case_ms": 60_000, "exit_ms": 10_000, **timeouts}
    if any(not 1 <= v <= 3_600_000 for v in values.values()):
        raise _fail(f"{where}.timeouts", "values must be between 1 and 3600000 ms")
    # The first revision is the one a run uses unless it asks for another (--revision).
    revisions = _strings(f"{where}.supports.revisions", supports.get("revisions", list(MODERN_REVISIONS)), REVISIONS)
    if not revisions:
        raise _fail(f"{where}.supports.revisions", "must name at least one protocol revision")
    if len(set(revisions)) != len(revisions):
        raise _fail(f"{where}.supports.revisions", "names a revision more than once")
    transports = _strings(f"{where}.supports.transport", supports.get("transport", ["stdio"]), TRANSPORTS)
    if len(transports) != 1:
        raise _fail(f"{where}.supports.transport", "must name exactly one transport; write one profile per transport")
    http_url = ""
    if transports == ("http",):
        table = _closed(f"{where}.http", data.get("http", {}), {"url": str}, ("url",))
        http_url = table["url"]
        if not _LOOPBACK_URL.fullmatch(http_url):
            raise _fail(f"{where}.http.url", "must be http://127.0.0.1:{port}/<path> (or localhost, or [::1]): a local endpoint on the port the runner picks")
    else:
        if "http" in data:
            raise _fail(f"{where}.http", 'this table applies only with transport = ["http"]')
        if any("{port}" in part for part in launch):
            raise _fail(f"{where}.launch", '{port} exists only for transport = ["http"]')

    return Target(
        id=data["id"],
        description=data.get("description", ""),
        launch=launch,
        policy_translator=translator,
        audit_adapter=_choice(f"{where}.audit_adapter", data.get("audit_adapter", "none"), ("none", "jsonl-v0")),
        forward_contract=_choice(f"{where}.forward_contract", data["forward_contract"], CONTRACTS),
        env_passthrough=_strings(f"{where}.env_passthrough", data.get("env_passthrough", [])),
        transports=transports,
        revisions=revisions,
        faults=_strings(f"{where}.supports.faults", supports.get("faults", []), GATEWAY_FAULTS),
        launch_policies=_strings(f"{where}.supports.launch_policies", supports.get("launch_policies", []), LAUNCH_POLICIES),
        startup_ms=values["startup_ms"],
        response_ms=values["response_ms"],
        case_ms=values["case_ms"],
        exit_ms=values["exit_ms"],
        batch_max=batch_max,
        sha256=digest,
        translator_command=translator_command,
        translator_output=translator_output,
        translator_timeout_ms=translator_timeout_ms,
        policy_rules=policy_rules,
        http_url=http_url,
        source=str(path),
    )


# --------------------------------------------------------------------------------------
# Policy intent
# --------------------------------------------------------------------------------------


@dataclass(frozen=True)
class PolicyIntent:
    id: str
    principal: str
    tools: dict[str, dict[str, dict[str, Any]]]  # tool -> argument -> constraint
    sha256: str
    source: str = field(compare=False, default="")


_CONSTRAINTS = {
    "string": {"type": str, "max_len": int},
    "path": {"type": str, "root": str},
    "integer": {"type": str, "min": int, "max": int},
}


def load_policy(path: str | Path) -> PolicyIntent:
    path = Path(path)
    data, digest = _load_toml(path)
    where = path.name
    _closed(where, data, {"schema": str, "id": str, "principal": str, "default": str, "arguments": str, "tools": dict}, ("schema", "id", "principal", "default", "arguments", "tools"))
    if data["schema"] != POLICY_SCHEMA:
        raise _fail(where, f"schema must be {POLICY_SCHEMA!r}")
    # v0 expresses exactly one posture; anything else would be silently approximated.
    _choice(f"{where}.default", data["default"], ("deny",))
    _choice(f"{where}.arguments", data["arguments"], ("closed",))
    if path.stem != data["id"]:
        raise _fail(where, "id must equal the file name")
    tools: dict[str, dict[str, dict[str, Any]]] = {}
    for tool, arguments in data["tools"].items():
        if tool not in TOOL_NAMES:
            raise _fail(f"{where}.tools", f"tool {tool!r} does not exist on the canary")
        if not isinstance(arguments, dict):
            raise _fail(f"{where}.tools.{tool}", "must be a table of argument constraints")
        tools[tool] = {}
        for name, constraint in arguments.items():
            spot = f"{where}.tools.{tool}.{name}"
            if not isinstance(constraint, dict) or constraint.get("type") not in _CONSTRAINTS:
                raise _fail(spot, f"needs a 'type' out of {sorted(_CONSTRAINTS)}")
            _closed(spot, constraint, _CONSTRAINTS[constraint["type"]], ("type",))
            if constraint["type"] == "path" and not re.fullmatch(r"[A-Za-z0-9_.-]+", constraint.get("root", "")):
                raise _fail(spot, "a path constraint needs a single-segment 'root'")
            tools[tool][name] = dict(constraint)
    return PolicyIntent(id=data["id"], principal=data["principal"], tools=tools, sha256=digest, source=str(path))
