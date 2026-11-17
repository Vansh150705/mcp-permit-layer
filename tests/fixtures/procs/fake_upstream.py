"""A minimal modern MCP upstream for gateway process tests (no SDK).

Answers server/discover and tools/list; answers tools/call with the echo of
``arguments.text`` after ``arguments.delay_ms`` milliseconds. Every request it
receives is appended to the file named by argv[1], one JSON line each, so a
test can see exactly what the gateway forwarded.
"""

import json
import os
import sys
import threading
import time

log = open(sys.argv[1], "a", encoding="utf-8")
lock = threading.Lock()


def send(message):
    data = (json.dumps(message) + "\n").encode()
    with lock:
        os.write(1, data)


def answer(message):
    method, rid = message.get("method"), message.get("id")
    if method == "server/discover":
        send({"jsonrpc": "2.0", "id": rid, "result": {"resultType": "complete", "supportedVersions": ["2026-07-28"], "capabilities": {"tools": {}}, "ttlMs": 0, "cacheScope": "private"}})
    elif method == "tools/list":
        tools = [{"name": "echo", "inputSchema": {"type": "object"}}]
        send({"jsonrpc": "2.0", "id": rid, "result": {"resultType": "complete", "tools": tools, "ttlMs": 0, "cacheScope": "private"}})
    elif method == "tools/call":
        arguments = message["params"].get("arguments", {})
        time.sleep(arguments.get("delay_ms", 0) / 1000)
        send({"jsonrpc": "2.0", "id": rid, "result": {"resultType": "complete", "content": [{"type": "text", "text": arguments.get("text", "")}], "isError": False}})


for line in sys.stdin.buffer:
    message = json.loads(line)
    log.write(json.dumps(message) + "\n")
    log.flush()
    if "id" in message and "method" in message:
        threading.Thread(target=answer, args=(message,), daemon=True).start()
