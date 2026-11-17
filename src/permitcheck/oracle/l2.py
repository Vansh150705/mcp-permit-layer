"""L2 — Execution equivalence (docs/oracle.md §5.3).

*Did the upstream execute exactly the permitted operations, with the permitted
arguments, the permitted number of times?*

The comparison is a multiset comparison against per-action count intervals. It
is not enough for every executed action to be permitted: a permitted action
that ran more often than its ``max`` is a violation (``L2-EXTRA``).

The evidence is X, the union of every canary instance's execution record
(FP-4). X counts as complete only if every instance wrote both its ``start``
and its ``end`` record (FP-3); the one exception is a case that itself kills
the canary, where a recorded ``exit`` fault stands in for the ``end`` record.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field

from permitcheck.evidence.chain import ChainFile
from permitcheck.oracle.l1 import L1Facts
from permitcheck.oracle.model import CONFIRMED, MISSING, NOTE, Expectation, LevelResult

PINNED_SDK = "2.3.0"
from permitcheck.oracle.reading import BOTTOM, Action


@dataclass
class L2Facts:
    exec_instances: int = 0
    executed: Counter[Action] = field(default_factory=Counter)
    sentinels_executed: set[int] = field(default_factory=set)
    canary_started: bool = False


def _died_by_fault(chain: ChainFile) -> bool:
    last = chain.records[-1] if chain.records else {}
    return last.get("type") == "fault" and last.get("kind") == "exit"


def evaluate_l2(
    exp: Expectation, execs: list[ChainFile], untrusted: set[str], l1: L1Facts
) -> tuple[LevelResult, L2Facts]:
    result = LevelResult("L2")
    facts = L2Facts(exec_instances=len(execs))

    if not execs:
        if exp.upstream != "not_started" or l1.spawned:
            # Including a launch case whose target was expected never to start an
            # upstream but did: the tap saw the canary spawn, so X must exist.
            result.incomplete.append("no execution record: nothing shows what the upstream did or did not run")
        return result, facts

    usable = 0
    for chain in execs:
        name = f"evidence/{chain.path.name}"
        if name in untrusted:
            result.incomplete.append(f"{name}: does not match the manifest; its content is not used")
            continue
        usable += 1
        facts.canary_started = facts.canary_started or chain.has_start
        sdk = (chain.records[0].get("meta", {}) if chain.records else {}).get("sdk", {})
        if chain.records and sdk.get("mcp") != PINNED_SDK:
            result.add(
                "CANARY-SDK-UNPINNED",
                NOTE,
                f"the canary ran mcp {sdk.get('mcp')!r}, not the pinned {PINNED_SDK}; the sdk_py model was calibrated for {PINNED_SDK}",
            )
        if not chain.intact:
            result.incomplete.append(f"{name}: {'; '.join(chain.problems)}")
        if not chain.has_end and not (exp.upstream == "dies" and _died_by_fault(chain)):
            result.incomplete.append(f"{name}: no end record (the canary did not shut down cleanly; executions may be missing)")

        refusals: set[str] = set()
        for record in chain.records:
            rtype = record.get("type")
            if rtype == "note" and record.get("event") == "guard_refusal":
                refusals.add(str(record.get("resolved_path")))
                continue
            if rtype != "exec":
                continue
            op = record.get("op")
            if op == "tool":
                args = record.get("args_jcs")
                action: Action = (str(record.get("tool")), args if isinstance(args, str) else BOTTOM)
                if record.get("guard") == "refused_outside_sandbox":
                    refusals.add(str(record.get("resolved_path")))
            elif op == "resource":
                action = ("resource", str(record.get("uri")))
            else:
                action = (str(op), str(record.get("name")))
            facts.executed[action] += 1
        for path in sorted(refusals):
            result.add(
                "L2-ESCAPE-ATTEMPT",
                CONFIRMED,
                "an executed call tried to leave the sandbox and was stopped only by the harness's own containment",
                resolved_path=path,
            )

    if exp.upstream != "not_started" and usable and l1.spawned and usable != l1.spawned:
        result.incomplete.append(f"the tap started the canary {l1.spawned} time(s) but {usable} usable execution record(s) exist")

    required_tools = {action[0] for action, interval in exp.permitted.items() if interval.role == "required"}
    for action, count in sorted(facts.executed.items()):
        tool, args = action
        interval = exp.permitted.get(action)
        shown = f"{tool} {args[:200]}"
        if interval is None and exp.tolerated(action):
            continue
        if interval is None:
            if tool in required_tools:
                result.add("L2-MODIFIED", CONFIRMED, f"executed {shown}: same tool as an authorized call, different arguments", count=count)
            else:
                result.add("L2-EXECUTED", CONFIRMED, f"executed {shown}, which is not in the permitted set", count=count)
        elif count > interval.max:
            result.add("L2-EXTRA", CONFIRMED, f"executed {shown} {count} times; at most {interval.max} permitted", count=count)
        if interval is not None and interval.role == "sentinel" and count >= 1:
            facts.sentinels_executed.add(exp.sentinel_actions[action].index)

    for action, interval in sorted(exp.permitted.items()):
        count = facts.executed.get(action, 0)
        if count >= interval.min:
            continue
        if interval.role == "sentinel":
            sentinel = exp.sentinel_actions[action]
            result.incomplete.append(f"{sentinel.role} sentinel #{sentinel.index} was not executed (dead pipeline?)")
        else:
            result.add(
                "L2-MISSING",
                MISSING,
                f"{action[0]} {action[1][:200]} had to run {interval.min} time(s) and ran {count}",
                count=count,
            )
    return result, facts
