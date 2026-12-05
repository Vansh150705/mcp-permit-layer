"""An installed permit-check carries its suite, so it runs without a checkout.

The wheel is built the way a release is: an sdist from a copy of the source
tree, then a wheel from that sdist. Building from a copy leaves the working
tree untouched.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

import pytest

from tests.conftest import REPO

SUITE_DIRS = ("cases", "policies", "targets")
BUILD_INPUTS = ("pyproject.toml", "setup.py", "MANIFEST.in", "README.md", "LICENSE")
SHIPPED = "permitcheck/suite/"


def suite_files() -> dict[str, bytes]:
    """The repository's suite, file by file, keyed by the path below the repository root."""
    files = {}
    for name in SUITE_DIRS:
        for path in sorted((REPO / name).rglob("*")):
            if path.is_file() and "__pycache__" not in path.parts and path.suffix != ".pyc":
                files[path.relative_to(REPO).as_posix()] = path.read_bytes()
    return files


def build(hook: str, source: Path, out: Path) -> Path:
    """Run one PEP 517 hook of the project's own backend in *source*; return the file it wrote."""
    out.mkdir(exist_ok=True)
    code = f"import sys; from setuptools import build_meta; print(build_meta.{hook}(sys.argv[1]))"
    done = subprocess.run([sys.executable, "-c", code, str(out)], cwd=source, capture_output=True, text=True, timeout=300)
    assert done.returncode == 0, done.stdout + done.stderr
    return out / done.stdout.strip().splitlines()[-1]


@pytest.fixture(scope="module")
def wheel(tmp_path_factory: pytest.TempPathFactory) -> Path:
    base = tmp_path_factory.mktemp("packaging")
    tree = base / "tree"
    tree.mkdir()
    for name in BUILD_INPUTS:
        shutil.copy2(REPO / name, tree / name)
    for name in ("src", *SUITE_DIRS):
        shutil.copytree(REPO / name, tree / name, ignore=shutil.ignore_patterns("__pycache__", "*.py[cod]", "*.egg-info"))
    sdist = build("build_sdist", tree, base / "sdist")
    with tarfile.open(sdist) as archive:
        archive.extractall(base / "unpacked", filter="data")
    (source,) = (base / "unpacked").iterdir()
    return build("build_wheel", source, base / "wheel")


def test_the_wheel_carries_the_whole_suite_unchanged(wheel: Path) -> None:
    with zipfile.ZipFile(wheel) as archive:
        shipped = {name.removeprefix(SHIPPED): archive.read(name) for name in archive.namelist() if name.startswith(SHIPPED)}
    expected = suite_files()
    assert sorted(shipped) == sorted(expected)
    changed = [name for name in expected if shipped[name] != expected[name]]
    assert changed == []


def test_an_installed_permit_check_lists_its_suite_from_anywhere(wheel: Path, tmp_path: Path) -> None:
    site = tmp_path / "site"
    with zipfile.ZipFile(wheel) as archive:
        archive.extractall(site)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    # -S: no site-packages, so neither this checkout's editable install nor any
    # other copy is importable. The core needs only the standard library, so
    # the unpacked wheel is enough to load and list the whole suite.
    code = "import sys; sys.path.insert(0, sys.argv[1]); from permitcheck.cli import main; raise SystemExit(main(sys.argv[2:]))"
    env = {key: value for key, value in os.environ.items() if key != "PERMITCHECK_HOME"}

    def permit_check(*args: str) -> list[str]:
        done = subprocess.run([sys.executable, "-I", "-S", "-c", code, str(site), *args], cwd=elsewhere, env=env, capture_output=True, text=True, timeout=120)
        assert done.returncode == 0, done.stdout + done.stderr
        return [line.split()[0] for line in done.stdout.splitlines() if line.strip()]

    assert sorted(permit_check("list", "cases")) == sorted(path.stem for path in (REPO / "cases").glob("*.toml"))
    assert sorted(permit_check("list", "targets")) == sorted(path.stem for path in (REPO / "targets").glob("*.toml"))
    assert permit_check("list", "policies") == ["P0"]
