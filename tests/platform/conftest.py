"""Fixtures for the platform tests: a data directory and the core services on it."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from permitlayer_platform.audit import AuditTrail
from permitlayer_platform.auth import Accounts, Principal
from permitlayer_platform.clients import Places
from permitlayer_platform.db import Database
from permitlayer_platform.findings import Findings
from permitlayer_platform.inventory import Inventory
from permitlayer_platform.jobs import Jobs
from permitlayer_platform.scopes import Scopes
from permitlayer_platform.vault import Vault

ADMIN = Principal("usr_admin", "ada", "admin")
AUDIT_KEY = b"k" * 32


@pytest.fixture
def db(tmp_path):
    database = Database(tmp_path / "platform.db", lambda new: AuditTrail(new, AUDIT_KEY).start())
    yield database
    database.close()


@pytest.fixture
def places(tmp_path):
    """A home directory of its own: no test reads the real one."""
    home = tmp_path / "home"
    (home / "config").mkdir(parents=True)
    return Places(home, home / "config")


@pytest.fixture
def core(db, places):
    audit = AuditTrail(db, AUDIT_KEY)
    scopes, vault = Scopes(db, audit, places), Vault(db, b"v" * 32)
    return SimpleNamespace(
        db=db, audit=audit, accounts=Accounts(db, audit), scopes=scopes, jobs=Jobs(db), findings=Findings(db), vault=vault,
        inventory=Inventory(db, audit, scopes, vault, b"d" * 32), admin=ADMIN, places=places,
    )  # fmt: skip
