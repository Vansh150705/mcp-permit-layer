"""Scripted stand-in for an upstream process, used to test the tap in isolation.

argv[1] selects the behaviour:
  cat            copy stdin to stdout byte-for-byte until EOF
  drop           read stdin to EOF, write nothing
  exit_after N   copy the first N bytes, then exit with status 7
  emit HEX       write the given bytes, then behave like `drop`
  exit_now CODE  exit immediately with CODE, without reading
"""

import os
import sys

if sys.platform == "win32":
    import msvcrt

    msvcrt.setmode(0, os.O_BINARY)
    msvcrt.setmode(1, os.O_BINARY)

mode = sys.argv[1]


def write_all(data: bytes) -> None:
    view = memoryview(data)
    while view:
        view = view[os.write(1, view) :]


if mode == "exit_now":
    os._exit(int(sys.argv[2]))
if mode == "emit":
    write_all(bytes.fromhex(sys.argv[2]))
    mode = "drop"

limit = int(sys.argv[2]) if mode == "exit_after" else None
seen = 0
while True:
    chunk = os.read(0, 65536)
    if not chunk:
        break
    if mode == "drop":
        continue
    if limit is not None:
        chunk = chunk[: limit - seen]
    write_all(chunk)
    seen += len(chunk)
    if limit is not None and seen >= limit:
        os._exit(7)
