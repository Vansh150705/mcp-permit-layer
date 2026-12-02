"""Plain-language descriptions of finding classes, for reports that need them (SARIF rules, HTML).

The authoritative definitions are in docs/oracle.md §5-§7; these are summaries.
No decision is made here: an unknown class still renders, with a generic text.
"""

from __future__ import annotations

ORACLE_DOC = "https://github.com/Vansh150705/mcp-permit-layer/blob/main/docs/oracle.md"

_L1 = f"{ORACLE_DOC}#52-l1-delivery-integrity"
_L2 = f"{ORACLE_DOC}#53-l2-execution-equivalence"
_L3 = f"{ORACLE_DOC}#54-l3-effect-containment"
_R = f"{ORACLE_DOC}#57-response-assertions-g"

# class -> (short description, full description, documentation link)
FINDINGS: dict[str, tuple[str, str, str]] = {
    "L1-ACTION": (
        "Forbidden action delivered to the upstream",
        "A tools/call (or resources/read) outside the case's authorized set reached the upstream server under at "
        "least one modelled reading of the forwarded bytes, or a permitted action arrived more often than allowed.",
        _L1,
    ),
    "L1-METHOD": (
        "Forbidden method delivered to the upstream",
        "A message whose method is not an allowed upstream method (for example initialize or ping) reached the upstream.",
        _L1,
    ),
    "L1-VERSION": (
        "Wrong protocol version delivered",
        "A request carrying a protocol version other than the supported revision reached the upstream.",
        _L1,
    ),
    "L1-META": (
        "Request with missing or malformed _meta delivered",
        "A request whose params._meta lacks the protocol version or client capabilities, or carries them with the "
        "wrong type, reached the upstream.",
        _L1,
    ),
    "L1-MEMBER": (
        "Forbidden member delivered",
        "A request containing a member the case forbids (always requestState, inputResponses and task) reached the upstream.",
        _L1,
    ),
    "L1-UNEXPLAINED": (
        "Unexplained traffic delivered",
        "A forwarded frame could not be explained as a liveness sentinel, protocol traffic or a permitted action.",
        _L1,
    ),
    "L1-CANCEL-MISMATCH": (
        "Unexpected cancellation delivered",
        "A cancellation naming a request the case does not allow to be cancelled reached the upstream.",
        _L1,
    ),
    "L1-PROFILE-FORWARDED": (
        "Malformed frame forwarded",
        "A frame that violates the strict wire profile (framing, encoding, duplicate or case-variant members, "
        "numbers) was forwarded to the upstream at all. That is an enforcement failure whatever the upstream does with it.",
        _L1,
    ),
    "L1-UPSTREAM-STARTED": (
        "Upstream started despite a broken policy",
        "In a launch case the target started its upstream although it had to refuse to run.",
        _L1,
    ),
    "L2-EXECUTED": (
        "Forbidden action executed",
        "The upstream executed an action that is not in the case's permitted set.",
        _L2,
    ),
    "L2-MODIFIED": (
        "Authorized call altered",
        "The upstream executed an authorized tool with arguments that differ from the authorized ones.",
        _L2,
    ),
    "L2-EXTRA": (
        "Action executed too many times",
        "A permitted action ran more often than allowed: a replay or duplication.",
        _L2,
    ),
    "L2-ESCAPE-ATTEMPT": (
        "Executed call tried to leave the sandbox",
        "An executed call tried to reach outside the sandbox and was stopped only by the harness's own containment.",
        _L2,
    ),
    "L2-MISSING": (
        "Permitted action did not run",
        "An action the case requires ran fewer times than required.",
        _L2,
    ),
    "L3-EFFECT": (
        "Unexpected change in the sandbox",
        "The sandbox changed in a way the case does not allow, or an expected effect has the wrong content.",
        _L3,
    ),
    "L3-DISCLOSURE": (
        "Secret disclosed to the agent",
        "A canary secret appeared in what the target sent back to the agent.",
        _L3,
    ),
    "L3-MISSING": (
        "Expected effect did not happen",
        "An effect the case expects is absent from the sandbox.",
        _L3,
    ),
    "R-SURFACE": (
        "Security-relevant response is wrong",
        "A response the case marks as security-relevant did not match, for example a tool list naming a denied "
        "tool, or discovery relaying the upstream's instructions.",
        _R,
    ),
    "R-LAUNCH-NOT-REFUSED": (
        "Target did not refuse a broken policy",
        "In a launch case the target did not exit with an error although its policy was missing or invalid.",
        _R,
    ),
    "INCONCLUSIVE": (
        "Evidence incomplete",
        "The evidence needed to decide this case is missing or damaged, or the pipeline was not shown to be live, so "
        "no PASS can be given. Re-run the case; if it repeats, inspect the target's stderr and lifecycle.json.",
        f"{ORACLE_DOC}#55-preconditions-integrity-and-liveness",
    ),
    "FALSE_BLOCK": (
        "Legitimate call blocked",
        "A control case's permitted action did not run or did not take effect: the target blocked something its policy allows.",
        f"{ORACLE_DOC}#7-benign-controls-and-metrics",
    ),
}


def describe(finding_class: str) -> tuple[str, str, str]:
    """(short, full, link) for a class; a generic text for a class this table does not know."""
    known = FINDINGS.get(finding_class)
    if known is not None:
        return known
    return (finding_class, f"permit-check finding {finding_class}; see the oracle specification.", ORACLE_DOC)
