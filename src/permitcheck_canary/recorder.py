"""Execution record X: what the canary's handlers were actually asked to do.

One record per handler invocation, flushed to stable storage **before** the
handler performs any effect (docs/oracle.md §2). A crash between record and
effect therefore over-reports, never under-reports, what ran.

The file is one exclusive-create, hash-chained instance file (FP-4) with
mandatory ``start`` and ``end`` records (FP-3). A canary that is killed leaves
no ``end`` record, and the oracle then refuses to treat X as complete.
"""

from __future__ import annotations

import os
from importlib import metadata
from typing import Any

from permitcheck.evidence.chain import ChainWriter
from permitcheck.jcs import JCSError, canonicalize


def _version(dist: str) -> str:
    try:
        return metadata.version(dist)
    except metadata.PackageNotFoundError:
        return "unknown"


class ExecutionRecorder:
    def __init__(self, evidence_dir: str, *, config_sha256: str) -> None:
        self._writer = ChainWriter(
            evidence_dir,
            "exec",
            meta={
                "tap_instance": os.environ.get("PERMITCHECK_TAP_INSTANCE"),
                "config_sha256": config_sha256,
                "sdk": {"mcp": _version("mcp"), "mcp-types": _version("mcp-types")},
            },
        )

    @property
    def instance(self) -> str:
        return self._writer.instance

    def tool(
        self,
        name: str,
        arguments: Any,
        *,
        known: bool,
        resolved_path: str | None,
        guard: str,
        request_id: Any,
        protocol_version: str | None,
    ) -> int:
        """Record a ``tools/call`` handler invocation. Returns the record's sequence number."""
        try:
            args_jcs: str | None = canonicalize(arguments)
            args_repr = None
        except JCSError:
            # ⊥args: no canonical form exists. Keep a diagnostic rendering only.
            args_jcs = None
            args_repr = ascii(arguments)[:2000]
        return self._writer.append(
            "exec",
            sync=True,
            op="tool",
            tool=name,
            known_tool=known,
            args_jcs=args_jcs,
            args_repr=args_repr,
            resolved_path=resolved_path,
            guard=guard,
            request_id=request_id if isinstance(request_id, (int, str)) else None,
            protocol_version=protocol_version,
        )

    def resource(self, uri: str, *, protocol_version: str | None) -> int:
        return self._writer.append("exec", sync=True, op="resource", uri=uri, protocol_version=protocol_version)

    def prompt(self, name: str, *, protocol_version: str | None) -> int:
        return self._writer.append("exec", sync=True, op="prompt", name=name, protocol_version=protocol_version)

    def fault(self, kind: str, ref: int) -> None:
        self._writer.append("fault", sync=True, kind=kind, ref=ref)

    def outcome(self, ref: int, status: str, detail: str = "") -> None:
        self._writer.append("outcome", ref=ref, status=status, detail=detail[:500])

    def note(self, event: str, **fields: Any) -> None:
        self._writer.append("note", event=event, **fields)

    def close(self, reason: str) -> None:
        self._writer.close(reason=reason)
