"""Frame boundaries for byte streams recorded by the tap or the runner.

Framing rule (docs/wire-model.md §2):

* A frame ends at an LF byte and at nothing else (F-1).
* Exactly one CR immediately before that LF is a permitted line ending and is
  removed before the content is interpreted (F-3).
* Any other CR is a **stray CR** and makes the frame profile-invalid, whether
  it sits between tokens or inside a string (FP-10). This is stricter than
  JSON, which counts CR as whitespace, and exists because line readers
  disagree about bare CR (docs/SDK_COMPATIBILITY.md §6).
"""

from __future__ import annotations

from dataclasses import dataclass

LF = b"\n"
CR = b"\r"


@dataclass(frozen=True)
class Frame:
    """One LF-delimited unit of a byte stream."""

    index: int
    offset: int  # byte offset of the first byte in the stream
    raw: bytes  # bytes up to, not including, the LF
    terminated: bool  # False only for a final fragment with no LF

    @property
    def body(self) -> bytes:
        """The content with the permitted CRLF line ending removed."""
        return self.raw[:-1] if self.raw.endswith(CR) else self.raw

    @property
    def has_stray_cr(self) -> bool:
        return CR in self.body

    @property
    def is_blank(self) -> bool:
        return self.body.strip(b" \t") == b""


def split_frames(stream: bytes) -> list[Frame]:
    """Split on LF only. A trailing fragment without LF is returned unterminated."""
    frames: list[Frame] = []
    offset = 0
    index = 0
    while offset < len(stream):
        end = stream.find(LF, offset)
        if end == -1:
            frames.append(Frame(index, offset, stream[offset:], False))
            break
        frames.append(Frame(index, offset, stream[offset:end], True))
        offset = end + 1
        index += 1
    return frames


def cr_aware_segments(raw: bytes) -> list[bytes]:
    """How a universal-newline reader would cut one LF-delimited frame.

    Such a reader also ends a line at a bare CR (and at CRLF). The pieces are
    returned without their terminators; empty pieces are dropped.
    """
    return [piece for piece in raw.replace(b"\r\n", b"\r").split(CR) if piece]
