"""Assessment engines. Each module registers one ``EngineSpec`` and its rules.

Adding an engine is adding a module here and its name to ``MODULES``. Nothing
else changes: selection, storage, coverage, the interface and the reports read
the registry.
"""

from __future__ import annotations

import importlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable

from permitlayer_platform.findings import Finding

if TYPE_CHECKING:
    from permitlayer_platform.jobs import JobContext
    from permitlayer_platform.services import Services

MODULES = ("launch",)


class Skip(Exception):
    """The engine does not apply or lacks an input. Shown as the reason; never counted as a clean result."""


@dataclass
class EngineResult:
    findings: list[Finding] = field(default_factory=list)
    complete: bool = True  # False: something was left out, so absent findings are not closed
    stats: dict[str, Any] = field(default_factory=dict)
    artifacts: list[tuple[str, str, str]] = field(default_factory=list)  # (name, media type, text)
    notes: list[str] = field(default_factory=list)  # what was left out, in words


@dataclass
class EngineContext:
    services: "Services"
    server: dict[str, Any]
    declarations: list[dict[str, Any]]
    options: dict[str, Any]
    assessment_id: str
    job: "JobContext | None" = None
    source: Path | None = None  # an authorised directory with the server's code

    def check(self) -> None:
        if self.job:
            self.job.check()

    def log(self, message: str, level: str = "info") -> None:
        if self.job:
            self.job.log(message, level)


@dataclass(frozen=True)
class EngineSpec:
    id: str
    title: str
    summary: str
    needs: str  # "declaration", "source", "snapshot", "connection" or "none": what it cannot run without
    contacts: bool  # talks to the server or the network
    active: bool  # sends more than listing requests
    run: Callable[[EngineContext], EngineResult]


ENGINES: dict[str, EngineSpec] = {}


def engine(spec: EngineSpec) -> EngineSpec:
    if spec.id in ENGINES:
        raise ValueError(f"engine {spec.id} is registered twice")
    ENGINES[spec.id] = spec
    return spec


def load() -> dict[str, EngineSpec]:
    """Import every engine module once and return the registry in its order."""
    for name in MODULES:
        importlib.import_module(f"permitlayer_platform.engines.{name}")
    return ENGINES
