"""Ship the suite inside the wheel.

The suite (cases/, policies/ and targets/) stays at the repository root,
where people read it and where SARIF results point. A wheel carries a copy as
permitcheck/suite, so an installed permit-check runs without a checkout
(permitcheck.runner.session.find_suite_root). MANIFEST.in puts the suite in
the sdist, so a wheel built from the sdist has it too. Everything else is
configured in pyproject.toml.
"""

from __future__ import annotations

import shutil
from pathlib import Path

from setuptools import setup
from setuptools.command.build_py import build_py

ROOT = Path(__file__).resolve().parent
SUITE = ("cases", "policies", "targets")


class BuildPyWithSuite(build_py):
    def run(self) -> None:
        super().run()
        if self.editable_mode:  # an editable install reads the suite from the checkout itself
            return
        destination = Path(self.build_lib, "permitcheck", "suite")
        for name in SUITE:
            # A fresh copy each time: a file deleted from the suite must not survive in build/.
            shutil.rmtree(destination / name, ignore_errors=True)
            shutil.copytree(ROOT / name, destination / name, ignore=shutil.ignore_patterns("__pycache__", "*.py[cod]"))


setup(cmdclass={"build_py": BuildPyWithSuite})
