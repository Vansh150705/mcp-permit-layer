"""PermitLayer reference gateway (stdio, MCP 2026-07-28 only).

    python -m permitlayer.gateway --policy FILE --audit-dir DIR
           --audit-hmac-key-file FILE [--test-fault KIND:TRIGGER] -- <upstream command...>

A small, strict policy enforcement point. It exists to validate and
demonstrate PermitCheck, not to be deployed (THREAT_MODEL §1.1).

Pipeline for every agent frame (docs/wire-model.md):

    bounded LF framing (F-1…F-3) -> strict JSON (P-1…P-9) -> envelope (M-1…M-9)
      -> policy (A-1…A-4) -> audit -> re-originated request -> upstream

Processing model (decision D-7, the definitions below are normative):

* **Reader**: reads frames continuously and validates them. Cancellations
  are applied here, so they work while a call is running.
* **Queue**: validated requests wait in a FIFO bounded to ``QUEUE_LIMIT``. A
  request that arrives when it is full is refused with ``-32603`` at once.
* **Worker**: serves one request at a time, in arrival order.
* **In flight**: an id is in flight from the moment its request is accepted
  into the queue until its response has been written (or it was cancelled).
  A new request reusing an in-flight id is refused (M-8).
* **Cancellation** (CN-1…CN-5): matched by exact JSON type and value. A queued
  request is removed without ever reaching the upstream; a running one is
  cancelled through the SDK. No response is written for a cancelled request.
  Anything else (unknown id, finished id, second cancel) is ignored.

Fail-closed behaviour:

* bad policy at start-up: exit 78 before reading stdin, no upstream (FC-01/02)
* exception during the policy decision: ``-32603``, audited, keep serving (FC-03)
* upstream down at start-up or mid-session: every call and every
  ``tools/list`` gets ``-32603``; nothing is restarted or retried (FC-04)
* upstream ``input_required``: ``-32603``, the round is never driven (FC-08)
* audit write fails: deny with ``-32603``, nothing forwarded (FC-09)
* oversized or invalid upstream result: ``-32603``, not relayed (FC-10)
* an agent frame that never ends within the drain budget: one ``-32700``, then
  the gateway stops reading, finishes the request in hand and exits 2 (F-2)

Upstream JSON-RPC errors are never relayed: their message and data are
upstream-controlled text, and a code from the reserved range would carry a
meaning the gateway did not establish. The agent receives ``-32603``.
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Any

# Only standard-library-backed modules here: the configuration must be
# validated, and a bad one refused, before the MCP SDK is ever imported.
from permitlayer.audit import AuditError, AuditLog
from permitlayer.policy import Policy, PolicyError

if TYPE_CHECKING:
    from permitlayer.service import Gateway
    from permitlayer.upstream import Upstream

EXIT_CONFIG = 78


def load_or_refuse(args: argparse.Namespace) -> Policy:
    """Load the policy; a PolicyError means the gateway refuses to start (FC-01, FC-02)."""
    return Policy.load(args.policy)


def main(argv: list[str] | None = None, *, gateway_class: type[Gateway] | None = None, upstream_class: type[Upstream] | None = None, policy_loader: Any = None) -> int:
    parser = argparse.ArgumentParser(prog="permitlayer.gateway", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--policy", required=True)
    parser.add_argument("--audit-dir", required=True)
    parser.add_argument("--audit-hmac-key-file", required=True)
    parser.add_argument("--test-fault", help="reference-only test hook: policy_eval:TRIGGER or audit_write:TRIGGER")
    parser.add_argument("upstream", nargs=argparse.REMAINDER)
    args = parser.parse_args(argv)
    args.upstream = args.upstream[1:] if args.upstream[:1] == ["--"] else args.upstream
    if not args.upstream:
        parser.error("an upstream command is required after '--'")
    # Everything that can make the gateway refuse to run is checked before stdin is read
    # and before any upstream is launched (FC-01, FC-02).
    try:
        policy = (policy_loader or load_or_refuse)(args)
        key = bytes.fromhex(Path(args.audit_hmac_key_file).read_text(encoding="ascii").strip())
        if len(key) < 16:
            raise PolicyError("audit key is too short")
        fault_kind, _, trigger = (args.test_fault or "").partition(":")
        if args.test_fault and (fault_kind not in ("policy_eval", "audit_write") or not trigger):
            raise PolicyError("invalid --test-fault")
        audit = AuditLog(args.audit_dir, key, fail_on=trigger if fault_kind == "audit_write" else None)
    except (PolicyError, AuditError, OSError, ValueError) as exc:
        sys.stderr.write(f"permitlayer: refusing to start: {exc}\n")
        return EXIT_CONFIG
    if sys.platform == "win32":
        import msvcrt

        msvcrt.setmode(0, os.O_BINARY)
        msvcrt.setmode(1, os.O_BINARY)
    import anyio

    from permitlayer import service

    try:
        code = anyio.run(service.run, args, policy, audit, gateway_class, upstream_class)
    finally:
        audit.close()
    if code == service.EXIT_DRAIN:
        # Reading stopped while the peer still held the pipe open: a worker thread
        # is blocked in read() and would keep the interpreter alive at shutdown.
        # Everything owed has been written (stdout is unbuffered, the audit log is
        # fsynced and closed), so leave without waiting for it.
        sys.stderr.flush()
        os._exit(code)
    return code


if __name__ == "__main__":
    sys.exit(main())
