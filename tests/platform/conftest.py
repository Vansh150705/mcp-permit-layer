"""Fixtures for the platform tests: a data directory and the core services on it."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from permitlayer_platform.audit import AuditTrail
from permitlayer_platform.auth import Accounts, Principal
from permitlayer_platform.db import Database
from permitlayer_platform.findings import Findings
from permitlayer_platform.jobs import Jobs
from permitlayer_platform.scopes import Scopes

ADMIN = Principal("usr_admin", "ada", "admin")


@pytest.fixture
def db(tmp_path):
    database = Database(tmp_path / "platform.db")
    yield database
    database.close()


@pytest.fixture
def core(db):
    audit = AuditTrail(db, b"k" * 32)
    return SimpleNamespace(
        db=db, audit=audit, accounts=Accounts(db, audit), scopes=Scopes(db, audit), jobs=Jobs(db), findings=Findings(db), admin=ADMIN
    )
