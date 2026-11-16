"""Test process: start a long-lived grandchild, report its pid, then stay or leave.

argv[1] = "stay" (parent keeps running) or "leave" (parent exits at once,
orphaning the grandchild).
"""

import subprocess
import sys
import time

child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)"])
sys.stdout.write(f"{child.pid}\n")
sys.stdout.flush()
if sys.argv[1] == "stay":
    time.sleep(120)
