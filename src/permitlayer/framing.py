"""Bounded LF framing for both sides of the gateway (docs/wire-model.md §2).

:class:`FrameReader` is a pure state machine: feed it byte chunks, get events.
It never holds more than one frame limit of data and never blocks, so it can
be tested exhaustively without processes or clocks.

Rules:

F-1  A frame ends at LF and nowhere else.
F-2  A frame longer than the limit (default 1 MiB) is never buffered. The
     reader switches to **drain** mode: bytes are discarded up to the next LF,
     then one ``Oversize`` event is produced. The drain is itself bounded:

     * by **size** — more than ``drain_ceiling`` discarded bytes (default
       64 MiB) is ``DrainOverflow`` and the reader stops for good;
     * by **time** — ``drain_expired(now)`` turns true once ``drain_timeout``
       seconds (default 5) have passed since the limit was exceeded. This is a
       total, monotonic deadline measured from the start of the drain, not an
       idle timer: a peer that trickles one byte at a time cannot extend it.
       The owner of the reader polls it, because a blocked read cannot.

F-3  CR policy: exactly one CR directly before the LF is the permitted CRLF
     line ending and is removed. A CR anywhere else makes the frame invalid
     (``Frame.stray_cr``); it is never treated as whitespace.

The reader never guesses a boundary to resynchronize.
"""

from __future__ import annotations

from dataclasses import dataclass

FRAME_LIMIT = 1024 * 1024
DRAIN_CEILING = 64 * 1024 * 1024
DRAIN_TIMEOUT = 5.0


@dataclass(frozen=True)
class Frame:
    body: bytes  # without the line ending
    stray_cr: bool

    @property
    def blank(self) -> bool:
        return self.body.strip(b" \t") == b""


@dataclass(frozen=True)
class Oversize:
    """A frame exceeded the limit and was discarded up to its LF."""

    discarded: int


@dataclass(frozen=True)
class DrainOverflow:
    """The drain ceiling was exceeded. The reader has stopped permanently."""

    discarded: int


Event = Frame | Oversize | DrainOverflow


class FrameReader:
    def __init__(
        self,
        frame_limit: int = FRAME_LIMIT,
        drain_ceiling: int = DRAIN_CEILING,
        drain_timeout: float = DRAIN_TIMEOUT,
    ) -> None:
        if frame_limit < 1 or drain_ceiling < frame_limit or drain_timeout <= 0:
            raise ValueError("invalid framing limits")
        self.frame_limit = frame_limit
        self.drain_ceiling = drain_ceiling
        self.drain_timeout = drain_timeout
        self._buffer = bytearray()
        self._discarded = 0
        self.draining_since: float | None = None
        self.stopped = False

    @property
    def draining(self) -> bool:
        return self.draining_since is not None

    def drain_expired(self, now: float) -> bool:
        """True once the total drain deadline has passed. Safe to call from another thread."""
        since = self.draining_since
        return since is not None and now - since > self.drain_timeout

    def stop(self) -> None:
        self.stopped = True
        self._buffer.clear()

    @staticmethod
    def _frame(line: bytes | bytearray) -> Frame:
        body = bytes(line[:-1]) if line.endswith(b"\r") else bytes(line)
        return Frame(body, b"\r" in body)

    def feed(self, data: bytes, now: float) -> list[Event]:
        """Consume *data* (read at monotonic time *now*) and return the events it completes."""
        events: list[Event] = []
        if self.stopped:
            return events
        view = memoryview(data)
        offset = 0
        while offset < len(view):
            newline = data.find(b"\n", offset)
            if self.draining:
                if newline == -1:
                    self._discarded += len(view) - offset
                    if self._discarded > self.drain_ceiling:
                        events.append(DrainOverflow(self._discarded))
                        self.stop()
                    return events
                self._discarded += newline - offset
                events.append(Oversize(self._discarded))
                self._discarded = 0
                self.draining_since = None
                offset = newline + 1
                continue
            stop = len(view) if newline == -1 else newline
            if len(self._buffer) + (stop - offset) > self.frame_limit:
                # Too long: forget what was buffered and drain to the next LF.
                self._discarded = len(self._buffer)
                self._buffer.clear()
                self.draining_since = now
                continue
            self._buffer += view[offset:stop]
            if newline == -1:
                return events
            events.append(self._frame(self._buffer))
            self._buffer.clear()
            offset = newline + 1
        return events

    def at_eof(self) -> Frame | None:
        """A final fragment with no LF, if any. The caller decides what an unterminated frame means."""
        if self.stopped or self.draining or not self._buffer:
            return None
        frame = self._frame(self._buffer)
        self._buffer.clear()
        return frame
