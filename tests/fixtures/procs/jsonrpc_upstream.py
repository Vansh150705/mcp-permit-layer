"""Test helper: a JSON-RPC upstream on stdio that logs every line it receives.

    jsonrpc_upstream.py LOG

A request gets {"result": {"echo": <its params>}}; a line that is not JSON gets
an error with id null; notifications get nothing. Every received line is
appended to LOG. It exits 0 when its stdin ends.
"""

import json
import sys

log_path = sys.argv[1]
for raw in sys.stdin.buffer:
    with open(log_path, "ab") as log:
        log.write(raw)
    try:
        message = json.loads(raw)
    except ValueError:
        reply = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}
    else:
        if not isinstance(message, dict) or "id" not in message:
            continue
        reply = {"jsonrpc": "2.0", "id": message["id"], "result": {"echo": message.get("params")}}
    sys.stdout.write(json.dumps(reply) + "\n")
    sys.stdout.flush()
sys.exit(0)
