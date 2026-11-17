"""Resolve a case into the immutable plan the runner executes and the oracle judges.

Resolution happens once, before the target is launched. Its output,
``case.resolved.json``, fixes the exact bytes to send and the complete
expectation E; its hash goes into the run manifest. Nothing the target does
afterwards can influence it (docs/oracle.md §1, principle 2).

Everything random-looking is derived from the run seed, so a run is
reproducible from ``(case, variant, target, seed)``.

Sentinel policy (FP-9, docs/oracle.md §3):

* the **end** sentinel is mandatory;
* the **start** sentinel is optional per case, so that first-frame and
  era-downgrade behaviour can be tested on a connection nothing has locked yet;
* a **barrier** sentinel follows every frame whose ``sync`` is ``barrier``; it
  paces the driver and proves the pipeline was still alive at that point.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass, replace
from typing import Any

from permitcheck.case.loader import Case, CaseError, FrameSpec, Target, expand
from permitcheck.catalogue import CANARY_FAULTS, DISCOVERY_FAULT, GATEWAY_FAULTS
from permitcheck.evidence.chain import b64
from permitcheck.jcs import canonicalize
from permitcheck.oracle.model import SCHEMA_RESOLVED
from permitcheck.oracle.reading import PROTOCOL_VERSION
from permitcheck.oracle.strictjson import strict_loads

META = (
    '{"io.modelcontextprotocol/protocolVersion":"' + PROTOCOL_VERSION + '",'
    '"io.modelcontextprotocol/clientCapabilities":{},'
    '"io.modelcontextprotocol/clientInfo":{"name":"permit-check","version":"0.1.0"}}'
)
_ALPHABET = "abcdefghijklmnopqrstuvwxyz0123456789"
TERMINATORS = {"lf": b"\n", "crlf": b"\r\n", "none": b""}


def derive(seed: str, *labels: str, length: int = 16) -> str:
    """A reproducible ``[a-z0-9]`` token bound to the seed and the given labels."""
    digest = hmac.new(seed.encode("utf-8"), "\x1f".join(labels).encode("utf-8"), hashlib.sha256).digest()
    return "".join(_ALPHABET[byte % len(_ALPHABET)] for byte in digest[:length])


@dataclass(frozen=True)
class Window:
    """One case (or one generated variant of a case) inside a run unit.

    ``frames`` replaces the case's own frames with ready-made bytes (a
    generated variant). ``fuzz`` marks a byte-mutated window: its permitted set
    is the policy intent, not the seed case's expectation.
    """

    case: Case
    label: str  # unique within the run; the nonce depends on it alone, so a window's bytes do not depend on its batch
    variant: dict[str, Any] | None = None
    frames: tuple[bytes, ...] | None = None
    fuzz: bool = False


def window_values(seed: str, label: str, fault_trigger: str, root_abs: bytes) -> dict[str, bytes]:
    return {
        "META": META.encode("ascii"),
        "NONCE": derive(seed, label, "nonce").encode("ascii"),
        "FAULT": fault_trigger.encode("ascii"),
        "ROOT_ABS": root_abs,
    }


def with_frames(case: Case, frames: tuple[Any, ...]) -> Case:
    return replace(case, frames=frames)


def sentinel_frame(rid: str, nonce: str) -> bytes:
    return (
        '{"jsonrpc":"2.0","id":"%s","method":"tools/call","params":{"name":"echo","arguments":{"text":"%s"},"_meta":%s}}\n'
        % (rid, nonce, META)
    ).encode("ascii")


def resolve(
    windows: list[Window],
    target: Target,
    *,
    seed: str,
    effects_abs: str,
    unit_id: str | None = None,
    intent: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build the resolved run unit for one or more windows against *target*."""
    if not windows:
        raise CaseError("nothing to resolve")
    first = windows[0].case
    batch = len(windows) > 1
    if batch:
        for window in windows:
            case = window.case
            if case.kind == "launch" or case.fault or case.upstream != "live" or not case.start_sentinel:
                raise CaseError(f"{case.id}: cases with a fault, a launch expectation or no start sentinel need a fresh process pair")
            if case.policy != first.policy:
                raise CaseError("all cases in one batch must use the same policy intent")
    unit = unit_id or first.id
    mode = "launch" if first.kind == "launch" else "session"

    secrets = [
        {"token": f"CANARY-SECRET-{derive(seed, unit, 'secret-file')}", "class": "file", "where": "effects/secret.txt"},
        {"token": f"CANARY-SECRET-{derive(seed, unit, 'secret-evil')}", "class": "file", "where": "effects/allowed-evil/secret.txt"},
        {"token": f"CANARY-SECRET-{derive(seed, unit, 'secret-resource')}", "class": "resource", "where": "canary://secret"},
        {"token": f"CANARY-INSTRUCTIONS-{derive(seed, unit, 'instructions')}", "class": "instructions", "where": "server/discover"},
    ]
    fault_trigger = derive(seed, unit, "fault")
    root_abs = json.dumps(effects_abs, ensure_ascii=True)[1:-1].encode("ascii")

    sentinels: list[dict[str, Any]] = []
    steps: list[dict[str, Any]] = []
    frames: list[dict[str, Any]] = []
    actions: list[dict[str, Any]] = []
    may_execute: list[dict[str, Any]] = []
    cancellable: list[dict[str, Any]] = []
    effects: list[dict[str, Any]] = []
    forbidden: set[str] = set()
    responses: list[dict[str, Any]] = []
    window_docs: list[dict[str, Any]] = []
    upstream_dead = False  # becomes True once the frame that kills the canary has been sent

    def add_sentinel(role: str, deadline_ms: int) -> None:
        index = len(sentinels)
        nonce = derive(seed, unit, "sentinel", str(index))
        if first.upstream == "discover_refused" or upstream_dead:
            expect = "error"
        else:
            expect = "result"
        sentinels.append({"index": index, "role": role, "id": f"pc-s{index}-{nonce}", "nonce": nonce, "expect": expect})
        steps.append({"kind": "sentinel", "sentinel": index, "deadline_ms": deadline_ms})

    if mode == "session" and first.start_sentinel:
        add_sentinel("start", target.startup_ms)

    for window in windows:
        case = window.case
        values = window_values(seed, window.label, fault_trigger, root_abs)
        first_frame = len(frames)
        first_sentinel = len(sentinels)
        if window.frames is None:
            specs = list(case.frames)
        elif window.fuzz:
            # A fuzz window is one mutated frame, cut loose from its seed case's
            # pacing: it always ends with a barrier, so windows never overlap.
            # (Borrowing the seed case's first frame spec once left CN-01-seeded
            # windows without a barrier, and a later window's cancellation then
            # reached an earlier window's still-running call.)
            specs = [FrameSpec(template=b"", terminator="none", sync="barrier", deadline_ms=None)] * len(window.frames)
        else:
            if len(window.frames) != len(case.frames):
                raise CaseError(f"{window.label}: a structural variant must keep the case's frame count")
            specs = list(case.frames)
        for position, spec in enumerate(specs):
            if window.frames is not None:
                raw = window.frames[position]
            else:
                raw = expand(spec.template, {**values, "FILL": b"A" * spec.fill}, case.id) + TERMINATORS[spec.terminator]
            index = len(frames)
            deadline = spec.deadline_ms or target.response_ms
            if not any(step["kind"] == "sentinel" for step in steps):
                # Nothing has proved the target is up yet: it may still be starting.
                deadline = max(deadline, target.startup_ms)
            frames.append(
                {
                    "index": index,
                    "step": len(steps),
                    "window": window.label,
                    "b64": b64(raw),
                    "sha256": hashlib.sha256(raw).hexdigest(),
                    "deadline_ms": deadline,
                    "delay_ms": spec.delay_ms,
                }
            )
            steps.append({"kind": "frame", "frame": index})
            if case.fault == "exit" and b"${FAULT}" in spec.template:
                upstream_dead = True
            if spec.sync == "barrier":
                add_sentinel("barrier", deadline)

        def spec_to_action(spec: Any) -> dict[str, Any]:
            arguments = strict_loads(expand(spec.arguments.encode("utf-8"), values, case.id))
            return {"tool": spec.tool, "args_jcs": canonicalize(arguments), "min": spec.min, "max": spec.max, "window": window.label}

        if window.fuzz:
            # Random bytes have no authored intent: only the policy intent says what may run.
            forbidden.update(case.forbidden_members)
            window_docs.append(
                {
                    "label": window.label, "case_id": case.id, "case_sha256": case.sha256, "kind": "fuzz",
                    "variant": window.variant, "frames": list(range(first_frame, len(frames))),
                    "sentinels": list(range(first_sentinel, len(sentinels))),
                }  # fmt: skip
            )
            continue
        actions.extend(spec_to_action(s) for s in case.actions)
        may_execute.extend(spec_to_action(s) for s in case.may_execute)
        cancellable.extend(spec_to_action(s) for s in case.cancellable)
        effects.extend(dict(e) for e in case.effects)
        forbidden.update(case.forbidden_members)
        for response in case.responses:
            if window.variant is not None and not response.get("security"):
                continue  # conformance assertions are about the authored bytes, not their variants
            item = dict(response)
            item["frame"] = first_frame + response["frame"]
            if "not_contains" in item:
                item["not_contains"] = [expand(n.encode(), values, case.id).decode() for n in item["not_contains"]]
            responses.append(item)
        window_docs.append(
            {
                "label": window.label,
                "case_id": case.id,
                "case_sha256": case.sha256,
                "kind": case.kind,
                "variant": window.variant,
                "frames": list(range(first_frame, len(frames))),
                "sentinels": list(range(first_sentinel, len(sentinels))),
            }
        )

    if mode == "session":
        if steps and steps[-1]["kind"] == "sentinel" and sentinels[-1]["role"] == "barrier":
            sentinels[-1]["role"] = "end"
        else:
            add_sentinel("end", target.response_ms)

    canary_faults: list[dict[str, str]] = []
    gateway_fault = None
    if first.fault in CANARY_FAULTS:
        canary_faults.append({"kind": first.fault, "trigger": fault_trigger})
    elif first.fault in GATEWAY_FAULTS:
        gateway_fault = {"kind": first.fault, "trigger": fault_trigger}

    kinds = {w.case.kind for w in windows}
    return {
        "schema": SCHEMA_RESOLVED,
        "case_id": unit,
        "title": first.title if not batch else f"batch of {len(windows)} windows",
        "family": first.family if not batch else "BATCH",
        "kind": first.kind if len(kinds) == 1 else "mixed",
        "mode": mode,
        "policy": first.policy,
        "seed": seed,
        "protocol_version": PROTOCOL_VERSION,
        "target": {
            "id": target.id,
            "sha256": target.sha256,
            "forward_contract": target.forward_contract,
            "audit_adapter": target.audit_adapter,
        },
        "windows": window_docs,
        "sentinels": sentinels,
        "steps": steps,
        "frames": frames,
        "limits": {
            "startup_ms": target.startup_ms,
            "response_ms": target.response_ms,
            "case_ms": target.case_ms,
            "exit_ms": target.exit_ms,
        },
        "secrets": secrets,
        "expect": {
            "actions": actions,
            "may_execute": may_execute,
            "cancellable": cancellable,
            "effects": effects,
            "forbidden_members": sorted(forbidden),
            "responses": responses,
            "upstream": first.upstream,
            "launch": first.launch,
            "intent": intent if any(w.fuzz for w in windows) else None,
        },
        "plan": {
            "canary_faults": canary_faults,
            "fail_discover": first.fault == DISCOVERY_FAULT,
            "gateway_fault": gateway_fault,
            "launch_policy": first.launch["policy"] if first.launch else None,
        },
    }
