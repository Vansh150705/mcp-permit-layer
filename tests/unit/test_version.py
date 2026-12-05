"""The version permit-check reports, and records in every run's evidence, is the one it is built with."""

from __future__ import annotations

import tomllib

from permitcheck import __version__
from tests.conftest import REPO


def test_the_package_reports_the_version_it_is_built_with() -> None:
    project = tomllib.loads((REPO / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    assert __version__ == project["version"]
