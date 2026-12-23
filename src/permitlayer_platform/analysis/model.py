"""What the language analysers report: handlers, what their code does, and flows from their input to a dangerous call."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass(frozen=True)
class Site:
    file: str  # relative, with forward slashes
    line: int
    text: str = ""

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class Step:
    site: Site
    note: str


@dataclass
class Flow:
    """Input of a handler that reaches a call which must not receive it."""

    kind: str  # "command", "any-command", "argument", "code", "path", "url", "sql", "any-sql", "template", "deserialize", …
    handler: str
    handler_kind: str  # "tool", "resource", "prompt"
    source: str  # the parameter, or "environment", …
    sink: str  # "subprocess.run"
    site: Site
    steps: list[Step] = field(default_factory=list)
    weak: str = ""  # a check exists but does not stop everything
    direct: bool = True  # False when the analyser had to guess part of the way

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Handler:
    name: str
    kind: str
    site: Site
    function: str
    description: str = ""
    parameters: list[str] = field(default_factory=list)
    hints: dict[str, bool] = field(default_factory=dict)  # declared annotations
    effects: dict[str, Site] = field(default_factory=dict)  # effect -> the first place that has it

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Spot:
    """Something wrong at one place, whatever the input: certificate checks off, an open listener."""

    kind: str
    site: Site
    note: str = ""

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Report:
    language: str
    files: int = 0
    lines: int = 0
    unreadable: list[str] = field(default_factory=list)  # files that could not be parsed: the result is partial
    handlers: list[Handler] = field(default_factory=list)
    flows: list[Flow] = field(default_factory=list)
    spots: list[Spot] = field(default_factory=list)
    facts: dict[str, Any] = field(default_factory=dict)  # "http": True when a network transport is started, "auth": True when any check exists

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


# Effects, from harmless to serious. "mutates" lists the ones that contradict readOnlyHint.
EFFECTS = {
    "reads-files": "reads files", "reads-database": "reads a database", "reads-environment": "reads environment variables", "network": "sends network requests",
    "writes-files": "writes files", "writes-database": "changes a database", "mutating-request": "sends changing requests to a service",
    "sends-message": "sends messages", "deletes-files": "deletes files", "runs-programs": "starts programs", "runs-code": "evaluates code",
}  # fmt: skip
MUTATES = ("writes-files", "writes-database", "mutating-request", "sends-message", "deletes-files", "runs-programs", "runs-code")
