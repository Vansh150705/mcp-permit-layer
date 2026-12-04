"""`permit-check init`: a target profile and a translator skeleton for a new gateway.

The skeleton translator fails until it is written. Declining would make every
case NOT_APPLICABLE, and succeeding would test a policy nobody wrote; failing
makes every case INCONCLUSIVE, which no CI gate mistakes for a pass.
"""

from __future__ import annotations

import re
from pathlib import Path

from permitcheck.case.loader import CaseError, load_target

_ID = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")

_PROFILE = '''schema = "permit-check/target/v0"
id = "__ID__"
description = """
TODO: the gateway under test, its version, and how it was installed."""

# TODO: the command that starts the gateway. {policy_file} is the configuration
# the translator writes. Only local commands can be launched.
launch = __LAUNCH__
policy_translator = "command"
forward_contract = "passthrough"  # "canonical" if the gateway re-serializes every request it forwards

[translator]
command = ["{python}", "-I", "{profile_dir}/translators/__MODULE__.py"]
output = "__ID__.json"  # TODO: the file name and format the gateway expects
timeout_ms = 30000

[supports]
transport = ["stdio"]
# TODO: the MCP protocol revisions the gateway speaks; a run uses the first unless
# given --revision. A gateway that opens with an initialize handshake speaks an
# earlier revision, usually "2025-11-25" (others: "2025-06-18", "2025-03-26", "2024-11-05").
revisions = ["2026-07-28"]

[timeouts]
startup_ms = 20000
response_ms = 2000
case_ms = 60000
exit_ms = 10000
'''

_LAUNCH_FROM_CONFIG = '["__ID__", "--config", "{policy_file}"]'
_LAUNCH_WITH_UPSTREAM = '["__ID__", "--config", "{policy_file}", "--", "{upstream_argv...}"]'

_TRANSLATOR = '''"""Command translator for the __ID__ target (permit-check/translate/v0).

permit-check runs this before every case. It reads one JSON request on
standard input and writes __ID__'s own configuration to request["output"]:

    {
      "schema": "permit-check/translate/v0",
      "target": "__ID__",
      "intent": {
        "id": "P0", "principal": "local-operator", "default": "deny", "arguments": "closed",
        "tools": {"<tool>": {"<argument>": <constraint>}}
      },
      "breakage": null,
      "upstream_argv": ["..."],
      "output": "<absolute path>"
    }

A constraint is {"type": "string", "max_len": N}, {"type": "integer", "min": A,
"max": B} or {"type": "path", "root": "<directory>"} (a relative path that stays
inside that directory).

The configuration must:
* allow exactly the tools in intent["tools"] and deny every other tool;
* allow only the arguments listed for each tool, with their constraints;
* use upstream_argv as the gateway's only upstream server (unless the profile
  passes {upstream_argv...} on the command line instead).

If the gateway cannot express a constraint, decline rather than drop it:
print(json.dumps({"inexpressible": "<reason>"})) and exit 0. The case is then
NOT_APPLICABLE with that reason. Anything else that goes wrong should exit
non-zero: the case is INCONCLUSIVE.

The full protocol is in permitcheck/runner/policy.py; a complete example is
targets/translators/stub_config.py in the PermitCheck repository.
"""

import json
import sys

request = json.load(sys.stdin)
if request.get("schema") != "permit-check/translate/v0":
    sys.exit(f"unsupported request schema {request.get('schema')!r}")
intent = request["intent"]
upstream = request["upstream_argv"]

# TODO: build the configuration from intent and upstream, write it to
# request["output"], then delete the line below.
sys.exit("the translator for __ID__ is not written yet: edit " + __file__)
'''


def init_target(target_id: str, directory: Path, *, upstream_on_command_line: bool = False) -> list[Path]:
    """Write ``<directory>/<id>.toml`` and ``<directory>/translators/<module>.py``; return their paths.

    Nothing is written if either file exists or the id is not a valid profile id.
    """
    if not _ID.fullmatch(target_id):
        raise CaseError(f"{target_id!r} is not a valid target id: use lower-case letters, digits and '-'")
    module = target_id.replace("-", "_")
    profile = directory / f"{target_id}.toml"
    translator = directory / "translators" / f"{module}.py"
    existing = [path for path in (profile, translator) if path.exists()]
    if existing:
        raise CaseError(f"{', '.join(str(path) for path in existing)} already exist(s); nothing was written")
    launch = _LAUNCH_WITH_UPSTREAM if upstream_on_command_line else _LAUNCH_FROM_CONFIG
    translator.parent.mkdir(parents=True, exist_ok=True)
    profile.write_text(_PROFILE.replace("__LAUNCH__", launch).replace("__ID__", target_id).replace("__MODULE__", module), encoding="utf-8", newline="\n")
    translator.write_text(_TRANSLATOR.replace("__ID__", target_id), encoding="utf-8", newline="\n")
    load_target(profile)  # what init writes must be a valid profile
    return [profile, translator]
