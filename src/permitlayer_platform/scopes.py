"""What the platform has been allowed to touch.

Nothing on this machine is read, launched or contacted without a scope that a
person created. There are four kinds:

    config    a client configuration file, a directory holding them, or
              ``@this-user``: the files the known clients read for this account
    source    a directory that scanners may read
    network   an origin (scheme, host, port) the platform may connect to
    launch    one exact command, by digest, that may be started

``network`` and ``launch`` scopes carry ``active``: without it the platform
only lists what a server offers. Only ``require`` and its helpers decide; every
engine goes through them.
"""

from __future__ import annotations

import ipaddress
import os
import socket
import urllib.parse
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from permitlayer_platform import ids
from permitlayer_platform.audit import AuditTrail
from permitlayer_platform.auth import Principal
from permitlayer_platform.clients import Places, known_files, known_trees
from permitlayer_platform.db import Database, dumps, loads
from permitlayer_platform.errors import PlatformError, forbidden, invalid, not_found
from permitlayer_platform.redact import redact, redact_obj

KINDS = ("config", "source", "network", "launch")
THIS_USER = "@this-user"
ISOLATION = ("container", "host")
_OPTIONS: dict[str, dict[str, type]] = {
    "config": {},
    "source": {},
    "network": {"active": bool, "allow_private": bool, "allow_plaintext": bool},
    "launch": {"active": bool, "isolation": str, "label": str, "command": str},
}
# Never reachable, whatever a scope says: cloud metadata services and other link-local addresses.
_METADATA = {ipaddress.ip_address(a) for a in ("169.254.169.254", "fd00:ec2::254", "100.100.100.200", "168.63.129.16")}


@dataclass(frozen=True)
class Scope:
    id: str
    kind: str
    target: str
    options: dict[str, Any]


def real_path(path: str | Path) -> Path:
    """*path* with links and ``..`` resolved, so that comparing two of them means something. Raises only PlatformError."""
    if str(path)[:2].replace("\\", "/") == "//":  # looking at \\server\share makes Windows sign in to that server
        raise invalid("Network paths are not supported. Copy the files to this machine first.")
    path = Path(path)
    if not path.is_absolute():
        raise invalid("Give an absolute path.")
    try:
        path = path.resolve()
        str(path).encode("utf-8")
    except (OSError, RuntimeError, ValueError) as exc:
        raise invalid("The path cannot be used: it is a loop of links, or its name is not valid text.") from exc
    return path


def normal_path(text: str) -> Path:
    """The same for a path that a person typed, where ``~`` and variables have a meaning."""
    try:
        return real_path(Path(os.path.expandvars(text.strip())).expanduser())
    except RuntimeError as exc:
        raise invalid("There is no home directory of that name.") from exc


def origin_of(url: str) -> tuple[str, str, int]:
    """(scheme, host, port) of an http(s) URL. Refuses credentials and anything else in the authority."""
    try:
        parts = urllib.parse.urlsplit(url.strip())
        port = parts.port
    except ValueError as exc:
        raise invalid("That is not a valid URL.") from exc
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise invalid("Give an http:// or https:// URL.")
    if parts.username is not None or parts.password is not None:
        raise invalid("Leave credentials out of the URL.")
    return parts.scheme, parts.hostname.rstrip(".").lower(), port or (443 if parts.scheme == "https" else 80)


def format_origin(origin: tuple[str, str, int]) -> str:
    scheme, host, port = origin
    shown = f"[{host}]" if ":" in host else host
    return f"{scheme}://{shown}" + ("" if port == (443 if scheme == "https" else 80) else f":{port}")


def address_class(address: str) -> str:
    """"public", "loopback", "private" or "forbidden", for one resolved address."""
    ip = ipaddress.ip_address(address.split("%", 1)[0])
    if isinstance(ip, ipaddress.IPv6Address):
        inner = ip.ipv4_mapped or ip.sixtofour or (ip.teredo[1] if ip.teredo else None)
        if inner is not None:
            ip = inner  # an IPv4 address in IPv6 clothing is judged as what it reaches
        elif ip in ipaddress.ip_network("64:ff9b::/96"):
            ip = ipaddress.ip_address(int(ip) & 0xFFFFFFFF)
    if ip in _METADATA or ip.is_link_local or ip.is_multicast or ip.is_unspecified:
        return "forbidden"
    if ip.is_loopback:
        return "loopback"
    if ip.is_private or ip.is_reserved or not ip.is_global:
        return "private"
    return "public"


class Scopes:
    def __init__(self, db: Database, audit: AuditTrail, places: Places | None = None) -> None:
        self.db = db
        self.audit = audit
        self.places = places or Places.current()

    # -- management ------------------------------------------------------------------

    def create(self, kind: str, target: str, options: dict[str, Any], actor: Principal, *, note: str = "", expires_at: str | None = None) -> str:
        if kind not in KINDS:
            raise invalid(f"Unknown kind of scope {kind!r}.")
        allowed = _OPTIONS[kind]
        for name, value in options.items():
            if name not in allowed or not isinstance(value, allowed[name]):
                raise invalid(f"A {kind} scope does not take {name}={value!r}.")
        if kind == "config" and target == THIS_USER:
            pass
        elif kind in ("config", "source"):
            path = normal_path(target)
            if not path.exists():
                raise invalid(f"{path} does not exist.")
            if kind == "source" and not path.is_dir():
                raise invalid("A source scope is a directory.")
            if path == Path(path.anchor):
                raise invalid("A whole drive is too wide. Name the directory you mean.")
            target = str(path)
        elif kind == "network":
            target = format_origin(origin_of(target))
        elif len(target) != 64 or options.get("isolation") not in ISOLATION:
            raise invalid("A launch scope needs the digest of the command and how to isolate it.")
        if expires_at is not None:
            try:
                expires_at = ids.iso(ids.parse(expires_at))
            except ValueError as exc:
                raise invalid(f"The expiry is not a time: {exc}.") from exc
            if expires_at <= ids.now():
                raise invalid("The expiry is in the past.")
        ident, note, options = ids.new_id("scp"), redact(note)[:500], redact_obj(options)
        with self.db.tx():
            self.db.execute("UPDATE scopes SET revoked_at = ? WHERE kind = ? AND target = ? AND revoked_at IS NULL", (ids.now(), kind, target))
            self.db.insert(
                "scopes",
                {"id": ident, "kind": kind, "target": target, "options": dumps(options), "note": note,
                 "created_by": actor.name, "created_at": ids.now(), "expires_at": expires_at},
            )  # fmt: skip
            self.audit.record(actor.name, "scope.create", target, kind=kind, options=options, expires_at=expires_at, note=note)
        return ident

    def revoke(self, ident: str, actor: Principal) -> None:
        with self.db.tx():
            row = self.db.one("SELECT * FROM scopes WHERE id = ? AND revoked_at IS NULL", (ident,))
            if row is None:
                raise not_found("scope", ident)
            self.db.update("scopes", {"id": ident}, {"revoked_at": ids.now()})
            self.audit.record(actor.name, "scope.revoke", row["target"], kind=row["kind"])

    def active(self, kind: str | None = None) -> list[Scope]:
        rows = self.db.all(
            "SELECT id, kind, target, options FROM scopes WHERE revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?) AND (? IS NULL OR kind = ?) "
            "ORDER BY created_at",
            (ids.now(), kind, kind),
        )
        return [Scope(r["id"], r["kind"], r["target"], loads(r["options"])) for r in rows]

    def listing(self) -> list[dict[str, Any]]:
        rows = self.db.all("SELECT * FROM scopes WHERE revoked_at IS NULL ORDER BY kind, target")
        moment = ids.now()
        return [{**r, "options": loads(r["options"]), "expired": bool(r["expires_at"] and r["expires_at"] <= moment)} for r in rows]

    # -- decisions -------------------------------------------------------------------

    def _of_this_user(self, target: Path) -> bool:
        """Is *target* a file that a known client reads for this account? Such a file may itself be a link, into a dotfiles repository for example."""

        def found(known: Path) -> Path | None:
            try:
                return real_path(known)
            except PlatformError:
                return None

        trees = (tree for _, tree, name in known_trees(self.places) if os.path.normcase(name) == os.path.normcase(target.name))
        return any(found(tree) in target.parents for tree in trees) or any(found(known) == target for _, known in known_files(self.places))

    def allows_path(self, kind: str, path: str | Path) -> bool:
        target = real_path(path)
        targets = {scope.target for scope in self.active(kind)}
        if any(Path(allowed) in (target, *target.parents) for allowed in targets - {THIS_USER}):
            return True
        return THIS_USER in targets and self._of_this_user(target)

    def require_path(self, kind: str, path: str | Path) -> Path:
        target = real_path(path)
        if not self.allows_path(kind, target):
            raise forbidden(f"{target} is outside every authorised {kind} scope.", code="scope", kind=kind, target=str(target))
        return target

    def network(self, url: str, *, active: bool = False) -> tuple[Scope, tuple[str, str, int]]:
        origin = origin_of(url)
        shown = format_origin(origin)
        for scope in self.active("network"):
            if scope.target == shown:
                if active and not scope.options.get("active"):
                    raise forbidden(f"The scope for {shown} allows listing only, not active tests.", code="scope_active", kind="network", target=shown)
                return scope, origin
        raise forbidden(f"{shown} is not in an authorised network scope.", code="scope", kind="network", target=shown)

    def resolve(self, url: str, *, active: bool = False) -> tuple[str, tuple[str, str, int]]:
        """Authorise *url* and return the one address to connect to.

        The caller connects to that address, not to the name, so a name that
        resolves differently a moment later (DNS rebinding) changes nothing.
        """
        scope, origin = self.network(url, active=active)
        scheme, host, port = origin
        try:
            found = [str(info[4][0]) for info in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)]
        except (OSError, UnicodeError) as exc:
            raise PlatformError("unresolvable", f"{host} does not resolve.", status=502) from exc
        classes = {address: address_class(address) for address in found}
        if any(kind == "forbidden" for kind in classes.values()):
            raise forbidden(f"{host} resolves to a link-local, multicast or metadata address.", code="address_forbidden", target=host)
        if any(kind == "private" for kind in classes.values()) and not scope.options.get("allow_private"):
            raise forbidden(f"{host} is on a private network and its scope does not say so.", code="address_private", target=host)
        loopback = all(kind == "loopback" for kind in classes.values())
        if any(kind == "loopback" for kind in classes.values()) and host not in ("localhost", "127.0.0.1", "::1") and not scope.options.get("allow_private"):
            raise forbidden(f"{host} resolves to this machine and its scope does not say so.", code="address_private", target=host)
        if scheme == "http" and not loopback and not scope.options.get("allow_plaintext"):
            raise forbidden(f"{format_origin(origin)} is not encrypted and its scope does not accept that.", code="plaintext", target=host)
        ipv4_first = sorted(found, key=lambda a: ":" in a)
        return ipv4_first[0], origin

    def launch(self, digest: str, *, active: bool = False) -> Scope:
        for scope in self.active("launch"):
            if scope.target == digest:
                if active and not scope.options.get("active"):
                    raise forbidden("This server may be started to list what it offers, not for active tests.", code="scope_active", kind="launch", target=digest)
                return scope
        raise forbidden("This exact command has not been approved to run.", code="scope", kind="launch", target=digest)
