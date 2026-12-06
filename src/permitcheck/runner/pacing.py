"""What every driver shares, whatever carries the bytes: pacing and the legacy handshake.

A driver sends each step of the resolved plan and waits where the plan says:
for a sentinel's answer, for a frame's own answer (``sync = "response"``), or,
in the legacy era, for the answer to the runner's ``initialize``. Only the
arrival of an answer is noticed here; what it says is the oracle's question.

Subclasses provide ``_send(step, data)`` and report every line the target
answers with through ``_note_response``. They set up the attributes listed in
``Pacing`` before driving.
"""

from __future__ import annotations

import json
import threading
import time
from typing import Any

from permitcheck.case.resolve import sentinel_frame
from permitcheck.evidence.chain import ChainWriter, unb64
from permitcheck.oracle.reading import PROTOCOL_VERSION


class Pacing:
    resolved: dict[str, Any]
    agent: ChainWriter
    _cond: threading.Condition
    _seen: set[tuple[str, Any]]
    _eof: bool
    aborted: str | None
    sentinel_waits: list[dict[str, Any]]
    handshake_wait: dict[str, Any] | None

    def _send(self, step: int, data: bytes) -> bool:
        raise NotImplementedError

    def _note_response(self, line: bytes) -> None:
        try:
            message = json.loads(line.decode("utf-8", errors="replace"))
        except (ValueError, RecursionError):
            return
        if isinstance(message, dict) and isinstance(message.get("id"), (str, int)) and not isinstance(message.get("id"), bool):
            if "result" in message or "error" in message:
                with self._cond:
                    self._seen.add((type(message["id"]).__name__, message["id"]))
                    self._cond.notify_all()

    def _wait_for(self, rid: str | int, timeout: float) -> bool:
        key = (type(rid).__name__, rid)
        deadline = time.monotonic() + timeout
        with self._cond:
            while key not in self._seen:
                remaining = deadline - time.monotonic()
                if self._eof or remaining <= 0:
                    return key in self._seen
                self._cond.wait(remaining)
        return True

    def _handshake(self, index: int, step: dict[str, Any], overall_deadline: float) -> bool:
        """Legacy era: send initialize, wait for its answer, then notifications/initialized.

        Only the arrival of an answer is noticed here; whether it was a success is
        the oracle's question. With no answer at all there is no session to drive.
        """
        handshake = self.resolved["handshake"]
        if not self._send(index, unb64(handshake["initialize_b64"])):
            self.aborted = "the target stopped accepting input"
            return False
        started = time.monotonic()
        answered = self._wait_for(handshake["id"], min(step["deadline_ms"] / 1000, max(0.0, overall_deadline - started)))
        self.handshake_wait = {"answered": answered, "ms": round((time.monotonic() - started) * 1000, 1)}
        if not answered:
            self.aborted = "the target did not answer the initialize handshake"
            return False
        if not self._send(index, unb64(handshake["initialized_b64"])):
            self.aborted = "the target stopped accepting input"
            return False
        return True

    def run_steps(self, overall_deadline: float) -> None:
        frames = {f["index"]: f for f in self.resolved["frames"]}
        sentinels = {s["index"]: s for s in self.resolved["sentinels"]}
        revision = self.resolved.get("protocol_version")
        for index, step in enumerate(self.resolved["steps"]):
            if time.monotonic() >= overall_deadline:
                self.aborted = "case time budget exhausted"
                break
            if step["kind"] == "handshake":
                if not self._handshake(index, step, overall_deadline):
                    break
                continue
            if step["kind"] == "frame":
                frame = frames[step["frame"]]
                delay = frame.get("delay_ms", 0)
                if delay:
                    time.sleep(min(delay / 1000, max(0.0, overall_deadline - time.monotonic())))
                if not self._send(index, unb64(frame["b64"])):
                    self.aborted = "the target stopped accepting input"
                    break
                if "await_id" in frame:
                    # sync = "response": pace on this frame's own answer (a case's own handshake).
                    budget = min(frame["deadline_ms"] / 1000, max(0.0, overall_deadline - time.monotonic()))
                    self._wait_for(frame["await_id"], budget)
                continue
            sentinel = sentinels[step["sentinel"]]
            if not self._send(index, sentinel_frame(sentinel["id"], sentinel["nonce"], revision or PROTOCOL_VERSION)):
                self.aborted = "the target stopped accepting input"
                break
            started = time.monotonic()
            budget = min(step["deadline_ms"] / 1000, max(0.0, overall_deadline - started))
            answered = self._wait_for(sentinel["id"], budget)
            self.sentinel_waits.append(
                {"sentinel": sentinel["index"], "answered": answered, "ms": round((time.monotonic() - started) * 1000, 1)}
            )
            if not answered and sentinel["role"] != "end" and len(self.resolved.get("windows", [])) > 1:
                # In a batch, barriers are what keep one window's traffic from
                # overlapping the next. Without one, stop: the batch becomes
                # INCONCLUSIVE and every window is re-run alone.
                self.aborted = f"{sentinel['role']} sentinel #{sentinel['index']} missed its deadline; windows could no longer be kept apart"
                break

    def await_expected_responses(self, overall_deadline: float) -> None:
        """Before the end, give every frame that expects a response until its own deadline.

        Ending early would let the end of input, not the target, decide the outcome of
        calls still in progress (an SDK server cancels in-flight calls on EOF).
        """
        frames = {f["index"]: f for f in self.resolved["frames"]}
        for spec in self.resolved["expect"]["responses"]:
            rid = spec.get("id")
            if spec["kind"] == "none" or isinstance(rid, bool) or not isinstance(rid, (str, int)):
                continue
            frame = frames.get(spec["frame"], {})
            key = (type(rid).__name__, rid)
            budget = min(frame.get("deadline_ms", 2000) / 1000, max(0.0, overall_deadline - time.monotonic()))
            deadline = time.monotonic() + budget
            with self._cond:
                while key not in self._seen and not self._eof:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        break
                    self._cond.wait(remaining)
