"""Test target: behaves like the null baseline, but leaves a descendant behind.

    lingering_target.py DELAY_SECONDS <upstream command...>

Before relaying, it starts a detached child that waits DELAY_SECONDS and then
creates ``late.txt`` in the run's sandbox. The target itself exits as soon as
its stdin closes, long before the child acts. A runner that snapshots when the
*direct child* exits would miss the late effect (FP-3).
"""

import subprocess
import sys
from pathlib import Path

delay = sys.argv[1]
upstream = sys.argv[2:]
sandbox = Path(upstream[-1]).parent / "sandbox"  # the last argument is <run_dir>/tap.json
late = sandbox / "late.txt"
subprocess.Popen(
    [sys.executable, "-c", f"import time; time.sleep({float(delay)}); open({str(late)!r}, 'w').write('late')"],
    stdin=subprocess.DEVNULL,
    stdout=subprocess.DEVNULL,
    stderr=subprocess.DEVNULL,
)
sys.exit(subprocess.call(upstream))
