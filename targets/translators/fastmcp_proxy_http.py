"""Command translator for the fastmcp-proxy-http target (permit-check/translate/v0).

The same gateway as fastmcp-proxy, served over MCP Streamable HTTP on the port
the runner passes as the script's first argument (the profile's {port}).

The gateway under test is FastMCP's proxy (``fastmcp.server.create_proxy``) in
front of the tapped canary, restricted with FastMCP's own allowlist
(``enable(names=..., components={"tool"}, only=True)``): the policy's tools are
enabled and everything else, resources and prompts included, is disabled.
FastMCP documents that "a disabled tool disappears from listings and cannot be
called".

The translator writes that gateway as a short Python script, the way a user
would deploy one; the target profile runs the script.

FastMCP's visibility controls act on component names only. They cannot express
the policy's argument rules (closed argument sets, path roots, length limits),
so the profile declares ``policy_rules = ["tools"]`` and the cases that exercise
argument rules are NOT_APPLICABLE; this translator writes the tool allowlist.
A configuration breakage (FC-01, FC-02) cannot be expressed either: the script
has no configuration file of its own to break, so it is declined.
"""

import json
import sys

TEMPLATE = '''"""FastMCP proxy gateway, written by permit-check's fastmcp-proxy translator."""
import json
import sys

from fastmcp.client.transports import StdioTransport
from fastmcp.server import create_proxy

UPSTREAM = json.loads(__UPSTREAM__)
ALLOWED_TOOLS = set(json.loads(__TOOLS__))

proxy = create_proxy(StdioTransport(command=UPSTREAM[0], args=UPSTREAM[1:]), name="permitcheck-fastmcp-proxy")
proxy.enable(names=ALLOWED_TOOLS, components={"tool"}, only=True)

if __name__ == "__main__":
    proxy.run(transport="http", host="127.0.0.1", port=int(sys.argv[1]), path="/mcp", show_banner=False)
'''

request = json.load(sys.stdin)
if request.get("schema") != "permit-check/translate/v0":
    sys.exit(f"unsupported request schema {request.get('schema')!r}")
if request.get("breakage") is not None:
    print(json.dumps({"inexpressible": "the FastMCP proxy script has no configuration file of its own to break"}))
    sys.exit(0)
intent = request["intent"]
if intent["default"] != "deny":
    print(json.dumps({"inexpressible": "only a default-deny allowlist is expressed"}))
    sys.exit(0)
script = TEMPLATE.replace("__UPSTREAM__", repr(json.dumps(request["upstream_argv"]))).replace(
    "__TOOLS__", repr(json.dumps(sorted(intent["tools"])))
)
with open(request["output"], "w", encoding="utf-8", newline="\n") as handle:
    handle.write(script)
