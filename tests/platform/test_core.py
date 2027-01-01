"""Storage, the audit chain, keys, the vault, accounts and scopes."""

from __future__ import annotations

import sqlite3
import sys
import threading

import pytest

from permitlayer_platform import audit as auditing
from permitlayer_platform import auth, ids, keys, scopes
from permitlayer_platform.auth import Principal
from permitlayer_platform.config import Settings, default_home
from permitlayer_platform.db import Database, like
from permitlayer_platform.errors import PlatformError
from permitlayer_platform.schema import MIGRATIONS
from permitlayer_platform.vault import Vault

PASSWORD = "correct horse battery"


def refused(code):
    return pytest.raises(PlatformError, match="") if code is None else pytest.raises(PlatformError, check=lambda e: e.code == code)


# -- database ----------------------------------------------------------------------------------


def test_the_schema_is_created_once_and_a_newer_one_is_refused(tmp_path):
    path = tmp_path / "x.db"
    Database(path).close()
    Database(path).close()
    raw = sqlite3.connect(path)
    assert raw.execute("PRAGMA user_version").fetchone()[0] == len(MIGRATIONS)
    raw.execute("PRAGMA user_version=99")
    raw.close()
    with refused("database_newer"):
        Database(path)


def test_a_failed_transaction_leaves_nothing_behind(db):
    with pytest.raises(RuntimeError), db.tx():
        db.set_setting("a", 1, "x")
        with db.tx():  # nested: joins the outer one
            db.set_setting("b", 2, "x")
        raise RuntimeError
    assert db.setting("a") is None and db.setting("b") is None


def test_only_plain_names_reach_a_statement(db):
    with pytest.raises(ValueError):
        db.insert("settings", {"key) --": 1})
    with pytest.raises(ValueError):
        db.update("settings; DROP TABLE users", {"key": 1}, {"value": 2})


def test_like_finds_wildcards_literally(db):
    assert db.value("SELECT '100% sure' LIKE ? ESCAPE '\\'", (like("0% s"),)) == 1
    assert db.value("SELECT '100x sure' LIKE ? ESCAPE '\\'", (like("0% s"),)) == 0


# -- time and identifiers ------------------------------------------------------------------------


def test_ids_sort_by_creation_and_times_need_an_offset():
    made = [ids.new_id("x") for _ in range(50)]
    assert len(set(made)) == 50 and [m[:11] for m in made] == sorted(m[:11] for m in made)
    assert ids.after(-5) < ids.now() < ids.after(5)
    assert ids.iso(ids.parse("2026-12-31T05:30:00+05:30")) == "2026-12-31T00:00:00.000Z"
    with pytest.raises(ValueError):
        ids.parse("2026-12-31T00:00:00")


# -- audit chain -------------------------------------------------------------------------------


def test_the_chain_accepts_its_own_rows_and_redacts_detail(core):
    assert core.audit.verify()["ok"]
    for n in range(4):
        core.audit.record("ada", "test.step", f"t{n}", password="hunter2222", n=n)
    assert core.audit.verify() == {"ok": True, "rows": 5, "at": 5, "problem": None}
    (row,) = core.audit.page(limit=1)
    assert row["detail"] == {"n": 3, "password": "[redacted value, 10 chars]"}
    assert [(r["action"], r["target"]) for r in core.audit.page(before=4)] == [("test.step", "t1"), ("test.step", "t0"), ("audit.start", "")]


@pytest.mark.parametrize(
    "tamper",
    [
        "UPDATE audit SET actor = 'mallory' WHERE seq = 2",
        "DELETE FROM audit WHERE seq = 2",
        "DELETE FROM audit WHERE seq = 5",  # the end is cut off
        "DELETE FROM audit",
        "UPDATE audit SET at = '2020-01-01T00:00:00.000Z' WHERE seq = 4",
        "UPDATE audit SET mac = 'é' WHERE seq = 2",  # nothing of the right type or form
        "UPDATE audit SET actor = x'00ff' WHERE seq = 2",
        "UPDATE settings SET value = '[]' WHERE key = 'chain.audit'",
        "UPDATE settings SET value = 'no json' WHERE key = 'chain.audit'",
    ],
)
def test_any_change_to_the_trail_is_noticed(core, tamper):
    for n in range(4):
        core.audit.record("ada", "test.step", f"t{n}")
    core.db.execute(tamper)
    assert not core.audit.verify()["ok"]


@pytest.mark.parametrize("cut", ["seq > 2", "seq = 5", "seq > 1"])
def test_a_cut_trail_stays_broken_when_work_goes_on(core, cut):
    for n in range(4):
        core.audit.record("ada", "test.step", f"t{n}")
    core.db.execute(f"DELETE FROM audit WHERE {cut}")
    core.audit.record("ada", "test.step", "later")
    assert not core.audit.verify()["ok"]


@pytest.mark.parametrize("later", [0, 3])
def test_deleting_the_whole_trail_is_noticed(core, later):
    for n in range(4):
        core.audit.record("ada", "test.step", f"t{n}")
    core.db.execute("DELETE FROM audit")
    core.db.execute("DELETE FROM settings WHERE key = 'chain.audit'")
    core.db.execute("DELETE FROM sqlite_sequence")
    for n in range(later):  # work goes on, in a chain that is sound in itself
        core.audit.record("ada", "test.step", f"u{n}")
    assert not core.audit.verify()["ok"]


def test_concurrent_writers_keep_one_chain(core):
    threads = [threading.Thread(target=lambda: [core.audit.record("t", "x") for _ in range(15)]) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert core.audit.verify() == {"ok": True, "rows": 61, "at": 61, "problem": None}


def test_the_trail_starts_with_the_database_and_only_then(tmp_path):
    path, start = tmp_path / "x.db", lambda db: auditing.AuditTrail(db, b"k" * 32).start()
    first = Database(path, start)
    assert auditing.AuditTrail(first, b"k" * 32).verify() == {"ok": True, "rows": 1, "at": 1, "problem": None}
    first.execute("DELETE FROM audit")
    first.close()
    again = Database(path, start)
    assert auditing.AuditTrail(again, b"k" * 32).verify()["problem"] == "every row was removed"
    again.close()

    def fail(db):
        start(db)
        raise RuntimeError

    with pytest.raises(RuntimeError):
        Database(tmp_path / "y.db", fail)
    second = Database(tmp_path / "y.db", start)  # nothing of the failed attempt is left
    assert auditing.AuditTrail(second, b"k" * 32).verify()["ok"]
    second.close()


# -- keys and vault ------------------------------------------------------------------------------


def test_keys_are_created_once_and_wrapped_on_windows(tmp_path):
    first = keys.load_key(tmp_path, "vault")
    assert len(first) == 32 and keys.load_key(tmp_path, "vault") == first != keys.load_key(tmp_path, "audit")
    stored = (tmp_path / "vault.key").read_bytes()
    assert (first in stored) == (sys.platform != "win32")
    assert not list(tmp_path.glob(".*.key"))
    (tmp_path / "vault.key").write_bytes(b"short")
    with refused("key_unusable"):
        keys.load_key(tmp_path, "vault")


def test_the_vault_seals_values_to_their_name(db):
    vault = Vault(db, b"v" * 32)
    vault.put("ai.key", "s3cret-value", "ada")
    assert vault.reveal("ai.key") == "s3cret-value" and vault.has("ai.key")
    assert "s3cret" not in str(vault.listing())
    assert b"s3cret" not in db.one("SELECT sealed FROM vault")["sealed"]
    db.execute("UPDATE vault SET name = 'other'")
    with refused("vault_damaged"):
        vault.reveal("other")
    with refused("vault_damaged"):
        Vault(db, b"w" * 32).reveal("other")


# -- accounts ----------------------------------------------------------------------------------


def test_the_first_administrator_needs_the_setup_token(core):
    token = core.accounts.issue_setup_token()
    with refused("setup_token"):
        core.accounts.complete_setup("wrong", "ada", PASSWORD)
    core.accounts.complete_setup(token, "ada", PASSWORD)
    with refused("already_set_up"):
        core.accounts.complete_setup(token, "eve", PASSWORD)


def test_sessions_carry_the_role_and_end_when_rights_change(core):
    core.accounts.create_user("ada", PASSWORD, "admin", core.admin)
    bob = core.accounts.create_user("bob", PASSWORD, "analyst", core.admin)
    token, who = core.accounts.login("BOB", PASSWORD, "127.0.0.1")
    assert core.accounts.session(token) == who and who.can("assess") and not who.can("approve")
    core.accounts.update_user(bob.id, core.admin, role="viewer")
    assert core.accounts.session(token) is None
    token, who = core.accounts.login("bob", PASSWORD, "127.0.0.1")
    assert who.role == "viewer"
    core.accounts.logout(token)
    assert core.accounts.session(token) is None
    assert token not in str(core.db.all("SELECT * FROM sessions"))


def test_a_wrong_password_and_an_unknown_user_look_the_same_and_lock_out(core):
    core.accounts.create_user("ada", PASSWORD, "admin", core.admin)
    for name in ("ada", "nobody"):
        with refused("bad_login"):
            core.accounts.login(name, "wrong", "10.0.0.1")
    for _ in range(auth.LOCKOUT_FAILURES - 1):
        with refused("bad_login"):
            core.accounts.login("ada", "wrong", "10.0.0.1")
    with refused("locked_out"):
        core.accounts.login("ada", PASSWORD, "10.0.0.2")
    core.db.execute("UPDATE login_failures SET at = ?", (ids.after(-auth.LOCKOUT_SECONDS - 5),))
    assert core.accounts.login("ada", PASSWORD, "10.0.0.2")


def test_what_was_typed_as_a_name_is_kept_only_if_it_is_one(core):
    """People type their password there, and the audit trail is for good."""
    core.accounts.create_user("ada", PASSWORD, "admin", core.admin)
    for typed in (PASSWORD, PASSWORD * 1000, "ADA", "\ud800"):
        with refused("bad_login"):
            core.accounts.login(typed, "wrong", "10.0.0.1")
    assert [(row["target"], row["detail"]["known"]) for row in core.audit.page(action="session.refused")] == [("", False), ("ada", True), ("", False), ("", False)]
    kept = str([core.db.all(f"SELECT * FROM {table}") for table in ("audit", "login_failures", "settings")])
    assert PASSWORD not in kept and PASSWORD.lower() not in kept


def test_what_is_not_text_is_a_wrong_password_or_token(core):
    core.accounts.create_user("ada", PASSWORD, "admin", core.admin)
    with refused("bad_login"):
        core.accounts.login("ada", "\ud800", "10.0.0.1")
    assert core.db.value("SELECT COUNT(*) FROM login_failures") == 2
    assert core.accounts.token("\ud800") is None and core.accounts.session("\ud800") is None


def test_a_token_named_after_a_credential_does_not_keep_it(core):
    ada, secret = core.accounts.create_user("ada", PASSWORD, "admin", core.admin), "ghp_" + "a1B2" * 9
    _, token = core.accounts.create_token(f"for {secret}", "viewer", ada)
    assert core.accounts.token(token).name.startswith("token:for [redacted")
    assert secret not in str([core.db.all(f"SELECT * FROM {table}") for table in ("audit", "api_tokens")])


def test_the_last_administrator_cannot_be_removed(core):
    ada = core.accounts.create_user("ada", PASSWORD, "admin", core.admin)
    for change in ({"role": "viewer"}, {"disabled": True}):
        with refused("last_admin"):
            core.accounts.update_user(ada.id, core.admin, **change)


def test_weak_passwords_are_refused(core):
    for password in ("short", "aaaaaaaaaaaaaaaa", "adalovelace-ada1"):
        with refused("weak_password"):
            core.accounts.create_user("ada", password, "admin", core.admin)


def test_a_token_never_outlives_the_rights_of_its_owner(core):
    core.accounts.create_user("ada", PASSWORD, "admin", core.admin)
    bob = core.accounts.create_user("bob", PASSWORD, "operator", core.admin)
    _, token = core.accounts.create_token("ci", "operator", bob)
    core.accounts.update_user(bob.id, core.admin, role="viewer")
    assert core.accounts.token(token).role == "viewer"
    core.accounts.update_user(bob.id, core.admin, role="admin")
    assert core.accounts.token(token).role == "operator", "never more than it was made with"
    core.accounts.update_user(bob.id, core.admin, disabled=True)
    assert core.accounts.token(token) is None
    core.accounts.update_user(bob.id, core.admin, disabled=False)
    assert core.accounts.token(token) is None, "coming back does not revive it"


def test_a_new_password_ends_sessions_and_tokens(core):
    bob = core.accounts.create_user("bob", PASSWORD, "operator", core.admin)
    session, _ = core.accounts.login("bob", PASSWORD, "10.0.0.1")
    _, token = core.accounts.create_token("ci", "viewer", bob)
    core.accounts.update_user(bob.id, core.admin, password="another horse battery")
    assert core.accounts.session(session) is None and core.accounts.token(token) is None
    assert core.audit.page(action="user.update")[0]["detail"]["tokens_revoked"] == 1
    assert core.accounts.tokens()[0]["revoked_at"]


def test_a_token_of_the_system_belongs_to_nobody(core):
    _, token = core.accounts.create_token("installer", "operator", auth.SYSTEM)
    assert core.accounts.token(token).role == "operator" and core.accounts.tokens()[0]["owner_id"] is None


def test_a_token_cannot_make_another_one(core):
    ada = core.accounts.create_user("ada", PASSWORD, "admin", core.admin)
    _, token = core.accounts.create_token("ci", "admin", ada)
    with refused("token_kind"):
        core.accounts.create_token("spare", "viewer", core.accounts.token(token))


def test_tokens_are_scoped_expire_and_can_be_revoked(core):
    analyst = core.accounts.create_user("bob", PASSWORD, "analyst", core.admin)
    with refused("forbidden"):
        core.accounts.create_token("ci", "admin", analyst)
    ident, token = core.accounts.create_token("ci", "analyst", analyst)
    assert core.accounts.token(token).name == "token:ci"
    assert token not in str(core.db.all("SELECT * FROM api_tokens"))
    core.db.update("api_tokens", {"id": ident}, {"expires_at": ids.after(-1)})
    assert core.accounts.token(token) is None
    ident, token = core.accounts.create_token("ci", "viewer", analyst)
    core.accounts.revoke_token(ident, core.admin)
    assert core.accounts.token(token) is None


def test_every_role_includes_the_ones_below_it():
    ladder = [Principal("x", "x", role) for role in auth.ROLES]
    for permission in auth.PERMISSIONS:
        allowed = [p.can(permission) for p in ladder]
        assert allowed == sorted(allowed) and allowed[-1], permission


# -- scopes ------------------------------------------------------------------------------------


def test_paths_are_compared_after_resolution(core, tmp_path):
    inside, outside = tmp_path / "in", tmp_path / "in-sibling"
    (inside / "deep").mkdir(parents=True)
    outside.mkdir()
    ident = core.scopes.create("source", str(inside), {}, core.admin)
    assert core.scopes.require_path("source", inside / "deep")
    for bad in (outside, inside / ".." / "in-sibling", tmp_path):
        with refused("scope"):
            core.scopes.require_path("source", bad)
    with refused("scope"):
        core.scopes.require_path("config", inside)
    core.scopes.revoke(ident, core.admin)
    with refused("scope"):
        core.scopes.require_path("source", inside)


def test_a_scope_must_be_specific_and_expires(core, tmp_path):
    with refused("invalid"):
        core.scopes.create("source", tmp_path.anchor, {}, core.admin)
    with refused("invalid"):
        core.scopes.create("source", str(tmp_path / "missing"), {}, core.admin)
    with refused("invalid"):
        core.scopes.create("network", "https://x.example", {"nonsense": True}, core.admin)
    ident = core.scopes.create("source", str(tmp_path), {}, core.admin, expires_at=ids.after(60))
    assert core.scopes.allows_path("source", tmp_path)
    core.db.update("scopes", {"id": ident}, {"expires_at": ids.after(-1)})
    assert not core.scopes.allows_path("source", tmp_path) and core.scopes.listing()[0]["expired"]


@pytest.mark.parametrize(
    ("address", "expected"),
    [
        ("8.8.8.8", "public"), ("2606:4700::1111", "public"), ("127.0.0.1", "loopback"), ("::1", "loopback"), ("127.8.8.8", "loopback"),
        ("10.1.2.3", "private"), ("172.16.0.1", "private"), ("192.168.1.1", "private"), ("100.64.0.1", "private"), ("fd12::1", "private"),
        ("169.254.169.254", "forbidden"), ("169.254.1.1", "forbidden"), ("fe80::1", "forbidden"), ("0.0.0.0", "forbidden"), ("224.0.0.1", "forbidden"),
        ("fd00:ec2::254", "forbidden"), ("100.100.100.200", "forbidden"), ("168.63.129.16", "forbidden"),
        ("::ffff:169.254.169.254", "forbidden"), ("::ffff:10.0.0.1", "private"), ("::ffff:127.0.0.1", "loopback"),
        ("64:ff9b::a9fe:a9fe", "forbidden"), ("2002:a9fe:a9fe::", "forbidden"), ("2002:0a00:0001::", "private"),
    ],
)  # fmt: skip
def test_addresses_are_judged_by_what_they_reach(address, expected):
    assert scopes.address_class(address) == expected


def resolves_to(monkeypatch, *addresses):
    monkeypatch.setattr(scopes.socket, "getaddrinfo", lambda host, port, **kw: [(2, 1, 6, "", (a, port)) for a in addresses])


def test_an_endpoint_is_checked_by_origin_then_by_address(core, monkeypatch):
    core.scopes.create("network", "https://mcp.example.com/some/path", {}, core.admin)
    resolves_to(monkeypatch, "93.184.216.34")
    assert core.scopes.resolve("https://MCP.example.com/mcp") == ("93.184.216.34", ("https", "mcp.example.com", 443))
    for other in ("http://mcp.example.com/mcp", "https://mcp.example.com:8443/", "https://evil.example.com/"):
        with refused("scope"):
            core.scopes.resolve(other)
    with refused("scope_active"):
        core.scopes.resolve("https://mcp.example.com/mcp", active=True)
    for address, code in (("169.254.169.254", "address_forbidden"), ("10.0.0.5", "address_private"), ("127.0.0.1", "address_private")):
        resolves_to(monkeypatch, "93.184.216.34", address)  # one bad address among good ones is enough
        with refused(code):
            core.scopes.resolve("https://mcp.example.com/mcp")


def test_plaintext_is_refused_unless_local_or_accepted(core, monkeypatch):
    core.scopes.create("network", "http://intranet.example", {"allow_private": True}, core.admin)
    resolves_to(monkeypatch, "10.0.0.5")
    with refused("plaintext"):
        core.scopes.resolve("http://intranet.example/mcp")
    core.scopes.create("network", "http://intranet.example", {"allow_private": True, "allow_plaintext": True}, core.admin)
    assert core.scopes.resolve("http://intranet.example/mcp")[0] == "10.0.0.5"
    core.scopes.create("network", "http://localhost:9000", {}, core.admin)
    resolves_to(monkeypatch, "::1", "127.0.0.1")
    assert core.scopes.resolve("http://localhost:9000/mcp")[0] == "127.0.0.1"


@pytest.mark.parametrize("url", ["ftp://x.example", "https://user:pw@x.example", "https://", "https://x.example:99999", "javascript:alert(1)"])
def test_odd_urls_are_refused(core, url):
    with refused("invalid"):
        core.scopes.create("network", url, {}, core.admin)


def test_a_launch_scope_is_one_exact_command(core):
    digest = "ab" * 32
    core.scopes.create("launch", digest, {"isolation": "host"}, core.admin)
    assert core.scopes.launch(digest).options["isolation"] == "host"
    with refused("scope"):
        core.scopes.launch("cd" * 32)
    with refused("scope_active"):
        core.scopes.launch(digest, active=True)
    with refused("invalid"):
        core.scopes.create("launch", digest, {"isolation": "none"}, core.admin)


# -- configuration ------------------------------------------------------------------------------


def test_the_data_directory_follows_the_platform(tmp_path):
    assert default_home({"PERMITLAYER_HOME": str(tmp_path)}) == tmp_path
    assert default_home({"LOCALAPPDATA": "C:/L"}, "win32").name == "PermitLayer"
    assert default_home({"XDG_DATA_HOME": "/x"}, "linux").parts[-2:] == ("x", "permitlayer")


def test_listening_beyond_loopback_must_be_deliberate(tmp_path):
    Settings(tmp_path).check_exposure()
    with refused("exposed_without_hosts"):
        Settings(tmp_path, host="0.0.0.0").check_exposure()
    with refused("exposed_without_tls"):
        Settings(tmp_path, host="0.0.0.0", allowed_hosts=("p.example",)).check_exposure()
    Settings(tmp_path, host="0.0.0.0", allowed_hosts=("p.example",), tls=True).check_exposure()
