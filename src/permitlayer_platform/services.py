"""Builds the platform's services once, in dependency order. The API, the command line and the tests all start here."""

from __future__ import annotations

import logging
import traceback
from typing import Any

from permitlayer_platform import discovery, keys
from permitlayer_platform.assessments import Assessments
from permitlayer_platform.audit import AuditTrail
from permitlayer_platform.auth import Accounts
from permitlayer_platform.clients import Places
from permitlayer_platform.config import Settings
from permitlayer_platform.db import Database
from permitlayer_platform.findings import Findings
from permitlayer_platform.inventory import Inventory
from permitlayer_platform.jobs import JobContext, Jobs
from permitlayer_platform.redact import redact
from permitlayer_platform.scopes import Scopes
from permitlayer_platform.vault import Vault

log = logging.getLogger("permitlayer")


class Services:
    def __init__(self, settings: Settings, places: Places | None = None) -> None:
        settings.prepare()
        self.settings = settings
        audit_key = keys.load_key(settings.home, "audit")
        self.db = Database(settings.database, lambda db: AuditTrail(db, audit_key).start())
        self.audit = AuditTrail(self.db, audit_key)
        self._digest_key = keys.load_key(settings.home, "digest")
        self.vault = Vault(self.db, keys.load_key(settings.home, "vault"))
        self.accounts = Accounts(self.db, self.audit)
        self.scopes = Scopes(self.db, self.audit, places)
        self.findings = Findings(self.db)
        self.inventory = Inventory(self.db, self.audit, self.scopes, self.vault, self._digest_key)
        self.jobs = Jobs(self.db)
        self.jobs.register("discover", self._discover)
        self.assessments = Assessments(self)

    def close(self) -> None:
        self.jobs.stop()
        self.db.close()

    def log_exception(self, where: str) -> None:
        log.error("%s failed\n%s", where, redact(traceback.format_exc()))

    # -- discovery -------------------------------------------------------------------

    def _discover(self, job: JobContext) -> dict[str, Any]:
        return self.discover(job.actor, job)

    def discover(self, actor: str, job: JobContext | None = None) -> dict[str, Any]:
        return discovery.discover(self.inventory, self._digest_key, actor, job)

    def config_files(self) -> list[dict[str, Any]]:
        return discovery.config_files(self.inventory)
