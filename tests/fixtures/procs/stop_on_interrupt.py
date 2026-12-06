"""Test helper: stands in for a server that stops on Ctrl+Break (Windows) or SIGTERM (elsewhere).

    stop_on_interrupt.py          print "ready", then wait; on the signal print "stopped" and exit 0
    stop_on_interrupt.py child    first start a child that ignores console interrupts (as the tap
                                  does) and print its pid, then behave as above
"""

import signal
import subprocess
import sys
import time


def _stop(signum, frame):
    print("stopped", flush=True)
    sys.exit(0)


mode = sys.argv[1] if len(sys.argv) > 1 else ""
if mode == "ignore":
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    if sys.platform == "win32":
        signal.signal(signal.SIGBREAK, signal.SIG_IGN)
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        time.sleep(0.1)
    sys.exit(0)
if mode == "child":
    child = subprocess.Popen([sys.executable, __file__, "ignore"])
    print(child.pid, flush=True)

signal.signal(signal.SIGBREAK if sys.platform == "win32" else signal.SIGTERM, _stop)
print("ready", flush=True)
deadline = time.monotonic() + 60
while time.monotonic() < deadline:  # short sleeps: a SIGBREAK handler runs only between them
    time.sleep(0.1)
sys.exit(3)
