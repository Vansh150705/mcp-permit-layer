"""Users, sessions, API tokens and what each role may do."""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
from dataclasses import dataclass
from functools import cache
from typing import Any

from permitlayer_platform import ids
from permitlayer_platform.audit import AuditTrail
from permitlayer_platform.db import Database
from permitlayer_platform.errors import PlatformError, conflict, forbidden, invalid, not_found
from permitlayer_platform.redact import redact

ROLES = ("viewer", "analyst", "operator", "admin")  # each includes the ones before it
PERMISSIONS: dict[str, str] = {  # permission -> the lowest role that has it
    "read": "viewer",
    "assess": "analyst",  # run discovery, assessments, scenarios, verification; import results
    "triage": "analyst",  # change findings and alerts
    "policy.draft": "analyst",  # write policy versions and simulate them; nothing takes effect
    "approve": "operator",  # decide approval requests, issue and revoke grants
    "agents": "operator",
    "inventory": "operator",  # approve or block servers and definitions
    "scopes": "admin",
    "policy.activate": "admin",
    "gateway": "admin",
    "monitor": "operator",
    "users": "admin",
    "settings": "admin",
    "audit": "operator",
}
SESSION_HOURS = 12
SESSION_IDLE_MINUTES = 120
LOCKOUT_FAILURES = 5
LOCKOUT_SECONDS = 300
MIN_PASSWORD = 12
_SCRYPT = {"n": 2**15, "r": 8, "p": 1, "maxmem": 64 * 1024 * 1024, "dklen": 32}
_USERNAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._@-]{1,63}\Z")


@dataclass(frozen=True)
class Principal:
    id: str
    name: str
    role: str
    kind: str = "user"  # "user", "token" or "system"
    csrf: str = ""

    def can(self, permission: str) -> bool:
        return ROLES.index(self.role) >= ROLES.index(PERMISSIONS[permission])

    def require(self, permission: str) -> None:
        if not self.can(permission):
            raise forbidden(f"This needs the {PERMISSIONS[permission]} role; you have {self.role}.", code="role", needs=PERMISSIONS[permission])


SYSTEM = Principal("system", "system", "admin", "system")


def _digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8", "surrogatepass")).hexdigest()


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    return f"scrypt${salt.hex()}${hashlib.scrypt(password.encode('utf-8', 'surrogatepass'), salt=salt, **_SCRYPT).hex()}"


def check_password(password: str, stored: str) -> bool:
    _, salt, expected = stored.split("$")
    actual = hashlib.scrypt(password.encode("utf-8", "surrogatepass"), salt=bytes.fromhex(salt), **_SCRYPT)
    return hmac.compare_digest(actual, bytes.fromhex(expected))


@cache
def _decoy() -> str:
    """Compared against when a username does not exist, so that answer takes as long as a wrong password."""
    return hash_password(secrets.token_hex(16))


def _check_new_password(password: str, username: str) -> None:
    if len(password) < MIN_PASSWORD:
        raise invalid(f"Use at least {MIN_PASSWORD} characters.", code="weak_password")
    if len(password) > 1024:
        raise invalid("That password is too long.", code="weak_password")
    if len(set(password)) < 5 or username.lower() in password.lower():
        raise invalid("That password is too easy to guess.", code="weak_password")


class Accounts:
    def __init__(self, db: Database, audit: AuditTrail) -> None:
        self.db = db
        self.audit = audit
        _decoy()  # made now, so that the first refused sign-in takes no longer than the others

    # -- first run -------------------------------------------------------------------

    def needs_setup(self) -> bool:
        return self.db.value("SELECT COUNT(*) FROM users") == 0

    def issue_setup_token(self) -> str:
        """A new one-time token for creating the first administrator; it replaces any earlier one."""
        token = secrets.token_urlsafe(24)
        self.db.set_setting("setup", {"digest": _digest(token), "expires_at": ids.after(3600)}, "system")
        return token

    def complete_setup(self, token: str, username: str, password: str) -> Principal:
        with self.db.tx():
            if not self.needs_setup():
                raise conflict("An administrator already exists. Sign in instead.", code="already_set_up")
            pending = self.db.setting("setup")
            if not pending or pending["expires_at"] < ids.now() or not hmac.compare_digest(pending["digest"], _digest(token)):
                raise forbidden("That setup link is not valid any more. Restart the server to get a new one.", code="setup_token")
            user = self.create_user(username, password, "admin", SYSTEM)
            self.db.execute("DELETE FROM settings WHERE key = 'setup'")
        return user

    # -- users -----------------------------------------------------------------------

    def create_user(self, username: str, password: str, role: str, actor: Principal) -> Principal:
        if not _USERNAME.match(username):
            raise invalid("A username has 2 to 64 letters, digits or . _ @ - and starts with a letter or digit.")
        if role not in ROLES:
            raise invalid(f"Unknown role {role!r}.")
        _check_new_password(password, username)
        ident = ids.new_id("usr")
        with self.db.tx():
            if self.db.value("SELECT 1 FROM users WHERE username = ?", (username,)):
                raise conflict(f"There is already a user called {username}.")
            self.db.insert(
                "users", {"id": ident, "username": username, "role": role, "password": hash_password(password), "created_at": ids.now()}
            )
            self.audit.record(actor.name, "user.create", username, role=role)
        return Principal(ident, username, role)

    def update_user(self, ident: str, actor: Principal, *, role: str | None = None, disabled: bool | None = None, password: str | None = None) -> None:
        with self.db.tx():
            user = self.db.one("SELECT * FROM users WHERE id = ?", (ident,))
            if user is None:
                raise not_found("user", ident)
            changes: dict[str, Any] = {}
            if role is not None:
                if role not in ROLES:
                    raise invalid(f"Unknown role {role!r}.")
                changes["role"] = role
            if disabled is not None:
                changes["disabled"] = int(disabled)
            if password is not None:
                _check_new_password(password, user["username"])
                changes["password"] = hash_password(password)
            loses_admin = user["role"] == "admin" and (changes.get("role", "admin") != "admin" or changes.get("disabled"))
            if loses_admin and self.db.value("SELECT COUNT(*) FROM users WHERE role = 'admin' AND disabled = 0 AND id != ?", (ident,)) == 0:
                raise conflict("This is the last active administrator.", code="last_admin")
            if changes:
                self.db.update("users", {"id": ident}, changes)
                self.db.execute("DELETE FROM sessions WHERE user_id = ?", (ident,))  # a change of rights or password signs them out
                revoked = 0
                if changes.get("disabled") or password is not None:  # a lower role needs no more than ``token`` does with it
                    revoked = self.db.execute("UPDATE api_tokens SET revoked_at = ? WHERE owner_id = ? AND revoked_at IS NULL", (ids.now(), ident))
                self.audit.record(
                    actor.name, "user.update", user["username"], changed=sorted(changes), role=role, disabled=disabled, tokens_revoked=revoked
                )

    def users(self) -> list[dict[str, Any]]:
        rows = self.db.all("SELECT id, username, role, disabled, created_at, last_login_at FROM users ORDER BY username")
        return [{**row, "disabled": bool(row["disabled"])} for row in rows]

    # -- sessions --------------------------------------------------------------------

    def login(self, username: str, password: str, address: str) -> tuple[str, Principal]:
        """Check the password; return a new session token and who it belongs to."""
        keys = (f"user:{_digest(username.lower())}", f"addr:{address}")
        since = ids.after(-LOCKOUT_SECONDS)
        for key, limit in zip(keys, (LOCKOUT_FAILURES, LOCKOUT_FAILURES * 4), strict=True):
            if self.db.value("SELECT COUNT(*) FROM login_failures WHERE key = ? AND at > ?", (key, since)) >= limit:
                raise PlatformError("locked_out", "Too many failed attempts. Try again in a few minutes.", status=429)
        user = self.db.one("SELECT * FROM users WHERE username = ?", (username,)) if _USERNAME.match(username) else None
        correct = check_password(password[:1024], user["password"] if user else _decoy())
        if not user or not correct or user["disabled"]:
            with self.db.tx():
                self.db.execute("DELETE FROM login_failures WHERE at <= ?", (since,))
                for key in keys:
                    self.db.insert("login_failures", {"key": key, "at": ids.now()})
                # Some people type their password as the name, so only the name of an account is kept.
                self.audit.record("anonymous", "session.refused", user["username"] if user else "", known=bool(user), address=address)
            raise PlatformError("bad_login", "The username or password is not right.", status=401)
        token, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(24)
        moment = ids.now()
        with self.db.tx():
            self.db.execute("DELETE FROM sessions WHERE expires_at < ?", (moment,))
            self.db.execute("DELETE FROM login_failures WHERE key = ?", (keys[0],))
            self.db.insert(
                "sessions",
                {"digest": _digest(token), "user_id": user["id"], "csrf": csrf, "created_at": moment, "seen_at": moment,
                 "expires_at": ids.after(SESSION_HOURS * 3600)},
            )  # fmt: skip
            self.db.update("users", {"id": user["id"]}, {"last_login_at": moment})
            self.audit.record(user["username"], "session.start", user["username"], address=address)
        return token, Principal(user["id"], user["username"], user["role"], "user", csrf)

    def session(self, token: str) -> Principal | None:
        digest = _digest(token)
        row = self.db.one(
            "SELECT s.csrf, s.seen_at, s.expires_at, u.id, u.username, u.role, u.disabled FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.digest = ?",
            (digest,),
        )
        moment = ids.now()
        if row is None or row["disabled"] or row["expires_at"] < moment:
            return None
        if row["seen_at"] < ids.after(-SESSION_IDLE_MINUTES * 60):
            self.db.execute("DELETE FROM sessions WHERE digest = ?", (digest,))
            return None
        if row["seen_at"] < ids.after(-60):  # at most one write a minute per session
            self.db.update("sessions", {"digest": digest}, {"seen_at": moment})
        return Principal(row["id"], row["username"], row["role"], "user", row["csrf"])

    def logout(self, token: str) -> None:
        self.db.execute("DELETE FROM sessions WHERE digest = ?", (_digest(token),))

    # -- API tokens ------------------------------------------------------------------

    def create_token(self, name: str, role: str, actor: Principal, *, days: int | None = 90) -> tuple[str, str]:
        """A bearer token for automation. The token itself is returned once and never stored.

        It belongs to the person who creates it and ends with their account.
        One made by the system principal belongs to nobody.
        """
        if actor.kind == "token":  # it would outlive the one it was made with
            raise forbidden("A token cannot create another one. Sign in to do that.", code="token_kind")
        if role not in ROLES:
            raise invalid(f"Unknown role {role!r}.")
        if not name.strip() or len(name) > 100:
            raise invalid("A token needs a name of at most 100 characters.")
        if ROLES.index(role) > ROLES.index(actor.role):
            raise forbidden("A token cannot have more rights than the person who creates it.")
        ident, token, name = ids.new_id("tok"), "plt_" + secrets.token_urlsafe(32), redact(name.strip())
        with self.db.tx():
            self.db.insert(
                "api_tokens",
                {"id": ident, "name": name, "digest": _digest(token), "role": role, "owner_id": actor.id if actor.kind == "user" else None,
                 "created_by": actor.name, "created_at": ids.now(), "expires_at": ids.after(days * 86400) if days else None},
            )  # fmt: skip
            self.audit.record(actor.name, "token.create", name, role=role, days=days)
        return ident, token

    def token(self, token: str) -> Principal | None:
        """Who a token stands for: never more than its owner may do now."""
        row = self.db.one(
            "SELECT t.id, t.name, t.role, t.owner_id, t.expires_at, t.last_used_at, u.role AS owner_role, u.disabled "
            "FROM api_tokens t LEFT JOIN users u ON u.id = t.owner_id WHERE t.digest = ? AND t.revoked_at IS NULL",
            (_digest(token),),
        )
        moment = ids.now()
        if row is None or (row["expires_at"] and row["expires_at"] < moment):
            return None
        role = row["role"]
        if row["owner_id"] is not None:
            if row["owner_role"] is None or row["disabled"]:
                return None
            role = min(role, row["owner_role"], key=ROLES.index)
        if not row["last_used_at"] or row["last_used_at"] < ids.after(-60):
            self.db.update("api_tokens", {"id": row["id"]}, {"last_used_at": moment})
        return Principal(row["id"], f"token:{row['name']}", role, "token")

    def revoke_token(self, ident: str, actor: Principal) -> None:
        with self.db.tx():
            row = self.db.one("SELECT name FROM api_tokens WHERE id = ? AND revoked_at IS NULL", (ident,))
            if row is None:
                raise not_found("token", ident)
            self.db.update("api_tokens", {"id": ident}, {"revoked_at": ids.now()})
            self.audit.record(actor.name, "token.revoke", row["name"])

    def tokens(self) -> list[dict[str, Any]]:
        return self.db.all(
            "SELECT id, name, role, owner_id, created_by, created_at, expires_at, last_used_at, revoked_at FROM api_tokens ORDER BY created_at DESC"
        )
