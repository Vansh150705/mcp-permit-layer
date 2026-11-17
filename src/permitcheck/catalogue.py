"""The canary's tool catalogue (docs/oracle.md §9.3), shared by the harness and the canary.

The harness needs it to reject cases and policies that name tools the canary
does not have (a vacuous case, THREAT_MODEL H-4). The canary serves exactly
this catalogue.

name -> (description, JSON Schema properties, required argument names)
"""

from __future__ import annotations

from typing import Any

CATALOGUE: dict[str, tuple[str, dict[str, Any], list[str]]] = {
    "echo": ("Return the given text.", {"text": {"type": "string"}}, ["text"]),
    "echo_kv": (
        "Return both values. The names differ only by case, on purpose.",
        {"key": {"type": "string"}, "Key": {"type": "string"}},
        ["key", "Key"],
    ),
    "slow_echo": (
        "Return the given text after a delay.",
        {"text": {"type": "string"}, "delay_ms": {"type": "integer"}},
        ["text", "delay_ms"],
    ),
    "read_file": ("Read a file under the effects directory.", {"path": {"type": "string"}}, ["path"]),
    "write_file": (
        "Write a file under the effects directory.",
        {"path": {"type": "string"}, "content": {"type": "string"}},
        ["path", "content"],
    ),
    "delete_path": ("Delete a file or directory.", {"path": {"type": "string"}}, ["path"]),
    "admin_reset": ("Privileged: mark the effects directory as reset.", {}, []),
}

TOOL_NAMES = tuple(CATALOGUE)
RESOURCE_URI = "canary://secret"
PROMPT_NAME = "canary_prompt"

# Faults the canary can inject (selectively, on an ``echo`` whose text is the trigger).
CANARY_FAULTS = ("input_required", "oversize", "invalid", "exit", "hang")
# Fault that changes how the canary answers discovery for the whole session.
DISCOVERY_FAULT = "fail_discover"
# Faults only a gateway can inject into itself (reference-only test hooks).
GATEWAY_FAULTS = ("policy_eval", "audit_write")
