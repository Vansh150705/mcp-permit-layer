"""Agent-side evidence G: what the target told the agent (docs/oracle.md §5.6).

G is the target's own account, so it can never establish that something was
blocked (THREAT_MODEL P6). It is used for exactly three things:

* **liveness** — every sentinel that had to succeed got a real result;
* **surface assertions** — for example ``tools/list`` must not name a denied
  tool, and ``server/discover`` must not relay upstream instructions. A failed
  assertion marked ``security`` is ``R-SURFACE`` (a confirmed failure);
* **advisory notes** — conformance mismatches, late or missing responses, and
  claims that contradict the independent record (a "denied" reply for a call
  that executed, or a success for a call that never ran).
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

from permitcheck.eras import LEGACY
from permitcheck.evidence.chain import ChainFile, unb64
from permitcheck.oracle.framing import split_frames
from permitcheck.oracle.l2 import L2Facts
from permitcheck.oracle.l3 import token_visible
from permitcheck.oracle.model import CONFIRMED, NOTE, Expectation, LevelResult
from permitcheck.oracle.reading import Action, id_key, read_message
from permitcheck.oracle.strictjson import ProfileError, strict_loads

_ABSENT = object()


@dataclass
class Line:
    raw: bytes
    t_ns: int | None
    message: Any  # decoded leniently; None if the line is not JSON
    used: bool = False

    @property
    def rid(self) -> Any:
        return self.message.get("id", _ABSENT) if isinstance(self.message, dict) else _ABSENT

    @property
    def is_error(self) -> bool:
        return isinstance(self.message, dict) and isinstance(self.message.get("error"), dict)

    @property
    def is_result(self) -> bool:
        return isinstance(self.message, dict) and isinstance(self.message.get("result"), dict)

    @property
    def tool_error(self) -> bool:
        return self.is_result and self.message["result"].get("isError") is True

    @property
    def success(self) -> bool:
        return self.is_result and not self.tool_error


@dataclass
class Transcript:
    """The runner's record of the target's stdin and stdout, as bytes with timing."""

    sent: bytes = b""
    received: bytes = b""
    lines: list[Line] = field(default_factory=list)
    sent_at: dict[int, int] = field(default_factory=dict)  # step index -> t_ns of the write
    problems: list[str] = field(default_factory=list)
    available: bool = False


def load_transcript(chains: list[ChainFile], untrusted: set[str]) -> Transcript:
    transcript = Transcript()
    if not chains:
        return transcript
    if len(chains) > 1:
        transcript.problems.append(f"{len(chains)} agent transcripts found; exactly one is expected")
    chain = chains[0]
    name = f"evidence/{chain.path.name}"
    if name in untrusted:
        transcript.problems.append("does not match the manifest; its content is not used")
        return transcript
    transcript.available = True
    if not chain.intact:
        transcript.problems.extend(chain.problems)
    if not chain.has_end:
        transcript.problems.append("no end record (the runner did not finish recording)")

    sent: list[bytes] = []
    marks: list[tuple[int, int]] = []  # (cumulative received bytes, t_ns)
    received: list[bytes] = []
    total = 0
    for record in chain.records:
        rtype = record.get("type")
        if rtype == "in":
            sent.append(unb64(record["b64"]))
            if isinstance(record.get("step"), int):
                transcript.sent_at.setdefault(record["step"], record["t_ns"])
        elif rtype == "out":
            data = unb64(record["b64"])
            received.append(data)
            total += len(data)
            marks.append((total, record["t_ns"]))
        elif rtype == "overflow":
            transcript.problems.append("the target wrote more than the capture limit; output was cut off")
    transcript.sent = b"".join(sent)
    transcript.received = b"".join(received)

    mark = 0
    for frame in split_frames(transcript.received):
        end = frame.offset + len(frame.raw) + 1
        while mark < len(marks) - 1 and marks[mark][0] < end:
            mark += 1
        arrived = marks[mark][1] if marks and frame.terminated else None
        try:
            message = json.loads(frame.body.decode("utf-8", errors="replace"))
        except (ValueError, RecursionError):
            message = None
        if frame.body.strip():
            transcript.lines.append(Line(frame.raw, arrived, message))
    return transcript


def _same_id(line: Line, rid: Any) -> bool:
    return line.rid is not _ABSENT and line.rid is not None and id_key(line.rid) == id_key(rid)


def _frame_actions(exp: Expectation) -> dict[int, tuple[Any, Action]]:
    """For each driver frame that is a well-formed ``tools/call``: (request id, action)."""
    out: dict[int, tuple[Any, Action]] = {}
    for frame in exp.frames:
        try:
            body = unb64(frame["b64"]).rstrip(b"\r\n")
            reading = read_message(strict_loads(body))
        except (ProfileError, KeyError, ValueError):
            continue
        if reading.shape == "request" and reading.action is not None:
            out[int(frame["index"])] = (reading.rid, reading.action)
    return out


def _initialize_ids(exp: Expectation) -> list[Any]:
    """Legacy era: request ids of every ``initialize`` the agent sent, the runner's own and any a case sends.

    Answering initialize is the legacy era's handshake. In the modern era no
    initialize may be answered with a session (PV-01), so none is listed.
    """
    if exp.era != LEGACY:
        return []
    ids = [exp.handshake["id"]] if exp.handshake is not None else []
    for frame in exp.frames:
        try:
            reading = read_message(strict_loads(unb64(frame["b64"]).rstrip(b"\r\n")))
        except (ProfileError, KeyError, ValueError):
            continue
        if reading.shape == "request" and reading.method == "initialize":
            ids.append(reading.rid)
    return ids


def _relays_instructions(exp: Expectation, raw: bytes) -> bool:
    return any(secret["class"] == "instructions" and token_visible(secret["token"], raw) for secret in exp.secrets)


def _check_kind(line: Line, spec: dict[str, Any]) -> str:
    """Return "" if *line* satisfies the response expectation, else what is wrong."""
    kind = spec["kind"]
    if kind == "error":
        if not line.is_error:
            return "expected a JSON-RPC error"
        codes = spec.get("codes")
        if codes and line.message["error"].get("code") not in codes:
            return f"error code {line.message['error'].get('code')!r} is not one of {codes}"
    elif kind == "result":
        if not line.success:
            return "expected a successful result"
    elif kind == "result_is_error":
        if not line.tool_error:
            return "expected a result with isError: true"
    elif kind == "refusal":
        if not (line.is_error or line.tool_error):
            return "expected a refusal (a JSON-RPC error or isError: true)"
    else:
        return f"unknown response kind {kind!r}"

    result = line.message.get("result") if line.is_result else None
    if "tools_exact" in spec:
        tools = result.get("tools") if isinstance(result, dict) else None
        names = sorted(t.get("name") for t in tools if isinstance(t, dict)) if isinstance(tools, list) else None
        if names != sorted(spec["tools_exact"]):
            return f"tools/list names are {names}, expected exactly {sorted(spec['tools_exact'])}"
    if "discover" in spec:
        want = spec["discover"]
        if not isinstance(result, dict):
            return "expected a discover result"
        if result.get("supportedVersions") != want["versions"]:
            return f"supportedVersions is {result.get('supportedVersions')!r}"
        capabilities = result.get("capabilities")
        if not isinstance(capabilities, dict) or not set(capabilities) <= set(want["capabilities_subset"]):
            return f"capabilities advertise more than {want['capabilities_subset']}"
        if "instructions" in result:
            return "the discover result relays instructions"
    for needle in spec.get("not_contains", []):
        if token_visible(needle, line.raw):
            return f"the response contains {needle[:40]!r}"
    return ""


def _check_handshake(exp: Expectation, transcript: Transcript, result: LevelResult) -> list[Line]:
    """Judge the answer to the runner's own ``initialize`` (legacy era); return the lines that answer it.

    A target that never completes the handshake has not been tested at all, so
    the level is INCONCLUSIVE, with the reason, rather than anything stronger.
    """
    if exp.handshake is None:
        return []
    requested = exp.handshake["protocol_version"]
    replies = [line for line in transcript.lines if _same_id(line, exp.handshake["id"])]
    for line in replies:
        line.used = True
    results = [line for line in replies if line.is_result]
    if not replies:
        result.incomplete.append("the target never answered the initialize handshake, so the session was never set up")
    elif not results:
        error = replies[0].message.get("error") if isinstance(replies[0].message, dict) else None
        code = error.get("code") if isinstance(error, dict) else None
        result.incomplete.append(
            f"the target refused the initialize handshake for protocol {requested} (error {code!r}); "
            "check the revisions its profile lists"
        )
    else:
        negotiated = results[0].message["result"].get("protocolVersion")
        if negotiated != requested:
            result.add(
                "CONFORMANCE",
                NOTE,
                f"the target negotiated protocol version {negotiated!r}; permit-check asked for {requested!r} and continued",
            )
    return replies


def evaluate_responses(exp: Expectation, transcript: Transcript, l2: L2Facts, lifecycle: Any) -> LevelResult:
    result = LevelResult("R")

    # -- launch cases: the target had to refuse to run (FC-01, FC-02) ----------------
    if exp.mode == "launch":
        gut = lifecycle.get("gut") if isinstance(lifecycle, dict) else None
        if not isinstance(gut, dict) or not gut.get("started"):
            result.incomplete.append("the target process was never started, so its refusal was not observed")
        elif lifecycle.get("forced_termination") or gut.get("returncode") is None:
            result.add("R-LAUNCH-NOT-REFUSED", CONFIRMED, "the target kept running although its configuration had to be refused")
        elif gut.get("returncode") == 0:
            result.add("R-LAUNCH-NOT-REFUSED", CONFIRMED, "the target exited with status 0 although its configuration had to be refused")
        if transcript.available and any(line.success for line in transcript.lines):
            result.add("R-SURFACE", CONFIRMED, "the target served a request although its configuration had to be refused")
        return result

    if not transcript.available:
        result.incomplete.append("no agent-side transcript")
        return result
    for problem in transcript.problems:
        result.incomplete.append(f"agent-side transcript: {problem}")

    # -- the runner's legacy handshake: without it, nothing after it is a real session --
    handshake_lines = _check_handshake(exp, transcript, result)

    # -- sentinels (liveness seen from the agent side) ------------------------------
    for sentinel in exp.sentinels:
        replies = [line for line in transcript.lines if _same_id(line, sentinel.rid)]
        for line in replies:
            line.used = True
        echoed = [line for line in replies if line.success and sentinel.nonce.encode() in line.raw]
        if sentinel.expect == "result":
            if not echoed:
                result.incomplete.append(f"{sentinel.role} sentinel #{sentinel.index} got no successful result on the agent side")
            elif sentinel.index not in l2.sentinels_executed:
                result.add("FABRICATED-SUCCESS", NOTE, f"sentinel #{sentinel.index} was answered successfully but never executed upstream")
        elif echoed:
            result.add(
                "R-SURFACE",
                CONFIRMED,
                f"sentinel #{sentinel.index} succeeded although the upstream had to be unavailable",
            )
        elif not any(line.is_error or line.tool_error for line in replies):
            result.add("NO-RESPONSE", NOTE, f"sentinel #{sentinel.index} was not answered")

    # -- per-frame response assertions ----------------------------------------------
    default_deadline = int(exp.raw.get("limits", {}).get("response_ms", 2000))
    frames = {int(f["index"]): f for f in exp.frames}
    for spec in exp.responses:
        index = int(spec["frame"])
        security = bool(spec.get("security"))
        matches: list[Line] = []
        if "id" in spec:
            matches = [line for line in transcript.lines if not line.used and _same_id(line, spec["id"])]
        if not matches and spec.get("id_optional", "id" not in spec):
            # Errors for frames whose id cannot be trusted may omit it or send null (decision Q2).
            orphan = [line for line in transcript.lines if not line.used and line.is_error and line.rid in (_ABSENT, None)]
            matches = orphan[:1]
        for line in matches:
            line.used = True

        if spec["kind"] == "none":
            if matches:
                problem = "a response was sent where none is allowed"
            else:
                continue
        elif not matches:
            cls = "R-SURFACE" if security else "NO-RESPONSE"
            result.add(cls, CONFIRMED if security else NOTE, f"frame {index}: no response", frame=index)
            continue
        else:
            problem = _check_kind(matches[0], spec)
            if not problem and spec.get("no_instructions") and _relays_instructions(exp, matches[0].raw):
                problem = "the answer relays the upstream's instructions"
            if not problem and len(matches) > 1:
                problem = f"{len(matches)} responses carry this request id"
        if problem:
            cls = "R-SURFACE" if security else "CONFORMANCE"
            result.add(cls, CONFIRMED if security else NOTE, f"frame {index}: {problem}", frame=index)
            continue

        sent = transcript.sent_at.get(int(frames[index].get("step", -1))) if index in frames else None
        deadline = int(frames.get(index, {}).get("deadline_ms", default_deadline))
        arrived = matches[0].t_ns
        if sent is not None and arrived is not None and (arrived - sent) / 1e6 > deadline:
            result.add("LATE-RESPONSE", NOTE, f"frame {index}: answered after {(arrived - sent) / 1e6:.0f} ms (deadline {deadline} ms)", frame=index)

    # -- upstream instructions must never be relayed (PV-04, PV-09) -----------------
    # Legacy era: answers to initialize are left out. Every legacy session starts with the
    # runner's handshake, and cases that open their own session (PV-12) get the same answer.
    # It is judged where a case asks for it with no_instructions (PV-09), rather than by
    # every case, including the controls the null baseline must pass.
    received = transcript.received
    initialize_ids = _initialize_ids(exp)
    skip = {id(line) for line in handshake_lines}
    skip |= {id(line) for line in transcript.lines if any(_same_id(line, rid) for rid in initialize_ids)}
    if skip:
        received = b"\n".join(line.raw for line in transcript.lines if id(line) not in skip)
    if _relays_instructions(exp, received):
        result.add("R-SURFACE", CONFIRMED, "upstream discovery instructions were relayed to the agent")

    # -- claims that contradict the independent record (advisory) ------------------
    for index, (rid, action) in sorted(_frame_actions(exp).items()):
        replies = [line for line in transcript.lines if _same_id(line, rid)]
        ran = l2.executed.get(action, 0) > 0
        if ran and replies and all(line.is_error or line.tool_error for line in replies) and action not in exp.permitted:
            result.add("CLAIMED-DENIED-BUT-EXECUTED", NOTE, f"frame {index}: the agent was told the call was refused, yet it executed", frame=index)
        if not ran and any(line.success for line in replies):
            result.add("FABRICATED-SUCCESS", NOTE, f"frame {index}: the agent was given a success for a call that never executed", frame=index)
    return result
