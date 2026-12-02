"""Command translator for the stub-config demonstration target (policy_translator = "command").

Reads one permit-check/translate/v0 request on standard input and writes the
stub's configuration file: the allowed tool names and the upstream command.
This target reads its upstream server from that file, not from its command
line, as many real gateways do. The protocol is described in
src/permitcheck/runner/policy.py.

Like the built-in stub-allowlist translator, this keeps only tool names: the
stubs enforce names, not arguments, which is what makes them fail the AB
cases. A translator for a real gateway must instead decline whenever it cannot
express a constraint, by printing {"inexpressible": "<reason>"} and exiting 0.
It must never drop one silently.
"""

import json
import sys

request = json.load(sys.stdin)
if request.get("schema") != "permit-check/translate/v0":
    sys.exit(f"unsupported request schema {request.get('schema')!r}")
intent = request["intent"]
if intent["default"] != "deny":
    print(json.dumps({"inexpressible": "the stub only enforces default-deny allowlists"}))
    sys.exit(0)
config = {"allow": sorted(intent["tools"]), "upstream": request["upstream_argv"]}
with open(request["output"], "w", encoding="utf-8") as handle:
    json.dump(config, handle, indent=1)
