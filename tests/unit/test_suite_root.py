"""Where permit-check finds its suite: the directory holding cases/, targets/ and policies/."""

from __future__ import annotations

from pathlib import Path

import pytest

from permitcheck.case.loader import CaseError
from permitcheck.runner import session
from permitcheck.runner.session import find_suite_root
from tests.conftest import REPO


def make_suite(root: Path) -> Path:
    (root / "cases").mkdir(parents=True)
    (root / "targets").mkdir()
    return root


@pytest.fixture
def nowhere(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """No suite in the current directory, no source checkout, no installed copy and no PERMITCHECK_HOME."""
    empty = tmp_path / "empty"
    empty.mkdir()
    monkeypatch.chdir(empty)
    monkeypatch.delenv("PERMITCHECK_HOME", raising=False)
    monkeypatch.setattr(session, "CHECKOUT_ROOT", tmp_path / "no-checkout")
    monkeypatch.setattr(session, "INSTALLED_SUITE", tmp_path / "no-installed-copy")
    return tmp_path


def test_an_installed_permit_check_uses_the_suite_it_carries(nowhere: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    installed = make_suite(nowhere / "site-packages" / "permitcheck" / "suite")
    monkeypatch.setattr(session, "INSTALLED_SUITE", installed)
    assert find_suite_root() == installed.resolve()


def test_with_no_suite_anywhere_the_error_says_how_to_name_one(nowhere: Path) -> None:
    with pytest.raises(CaseError, match="--suite-dir"):
        find_suite_root()


def test_a_suite_in_the_current_directory_is_never_picked_up_on_its_own(nowhere: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Run from inside someone else's repository (a gateway vendor's, say) that
    # ships cases/ and targets/: those must not replace the catalogue, nor the
    # target profiles and the commands they launch, without being asked for.
    installed = make_suite(nowhere / "installed")
    monkeypatch.setattr(session, "INSTALLED_SUITE", installed)
    planted = make_suite(nowhere / "vendor-repo")
    monkeypatch.chdir(planted)
    assert find_suite_root() == installed.resolve()
    assert find_suite_root(str(planted)) == planted.resolve()  # named explicitly, it is used


def test_a_suite_in_the_current_directory_does_not_stand_in_for_a_missing_one(nowhere: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(make_suite(nowhere / "vendor-repo"))
    with pytest.raises(CaseError, match="--suite-dir"):
        find_suite_root()


def test_permitcheck_home_comes_before_the_installed_copy(nowhere: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(session, "INSTALLED_SUITE", make_suite(nowhere / "installed"))
    home = make_suite(nowhere / "home")
    monkeypatch.setenv("PERMITCHECK_HOME", str(home))
    assert find_suite_root() == home.resolve()


def test_a_permitcheck_home_that_is_not_a_suite_is_an_error_not_a_fallback(nowhere: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(session, "INSTALLED_SUITE", make_suite(nowhere / "installed"))
    monkeypatch.setenv("PERMITCHECK_HOME", str(nowhere / "empty"))
    with pytest.raises(CaseError, match="PERMITCHECK_HOME"):
        find_suite_root()


def test_an_explicit_directory_that_is_not_a_suite_is_an_error_not_a_fallback(nowhere: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(session, "INSTALLED_SUITE", make_suite(nowhere / "installed"))
    with pytest.raises(CaseError, match="not a suite directory"):
        find_suite_root(str(nowhere / "empty"))


def test_a_source_checkout_uses_its_own_suite_and_holds_no_installed_copy(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("PERMITCHECK_HOME", raising=False)
    monkeypatch.chdir(tmp_path)
    assert session.CHECKOUT_ROOT == REPO
    assert find_suite_root() == REPO
    # setup.py copies the suite into the build directory, never into src/.
    assert session.INSTALLED_SUITE == REPO / "src" / "permitcheck" / "suite"
    assert not session.INSTALLED_SUITE.exists()
