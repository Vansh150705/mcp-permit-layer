"""A command translator with scripted behaviour, for tests/integration/test_command_translator.py.

    python translator.py MODE   (the translation request arrives on stdin)

record           write the request itself to the requested output path
inexpressible    decline: print {"inexpressible": ...} and exit 0
claim-and-crash  print the decline, then exit 1 (a crash must not count as a decline)
crash            raise, exit 1
silent           exit 0 without writing anything
hang             never finish
"""

import json
import sys
import time

mode = sys.argv[1]
raw = sys.stdin.buffer.read()
request = json.loads(raw)
if mode == "record":
    with open(request["output"], "wb") as handle:
        handle.write(raw)
elif mode == "inexpressible":
    print(json.dumps({"inexpressible": "argument constraints are not supported"}))
elif mode == "claim-and-crash":
    print(json.dumps({"inexpressible": "argument constraints are not supported"}))
    sys.exit(1)
elif mode == "crash":
    raise RuntimeError("the translator broke")
elif mode == "hang":
    time.sleep(600)
elif mode != "silent":
    sys.exit(f"unknown mode {mode}")
