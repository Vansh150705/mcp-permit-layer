"""Where the platform keeps its data and how the server listens."""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping

from permitlayer_platform.errors import PlatformError

DEFAULT_PORT = 8765
LOOPBACK = ("127.0.0.1", "::1", "localhost")


def default_home(env: Mapping[str, str] | None = None, platform: str | None = None) -> Path:
    env = os.environ if env is None else env
    platform = sys.platform if platform is None else platform
    if env.get("PERMITLAYER_HOME"):
        return Path(env["PERMITLAYER_HOME"]).expanduser()
    if platform == "win32":
        base = env.get("LOCALAPPDATA")
        return Path(base) / "PermitLayer" if base else Path.home() / "AppData" / "Local" / "PermitLayer"
    if platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "PermitLayer"
    base = env.get("XDG_DATA_HOME")
    return Path(base) / "permitlayer" if base else Path.home() / ".local" / "share" / "permitlayer"


@dataclass(frozen=True)
class Settings:
    home: Path
    host: str = "127.0.0.1"
    port: int = DEFAULT_PORT
    # Names the server answers to besides loopback (DNS rebinding protection compares Host with this list).
    allowed_hosts: tuple[str, ...] = ()
    workers: int = 2
    tls: bool = False  # a TLS terminator is in front: cookies are marked Secure

    @property
    def database(self) -> Path:
        return self.home / "platform.db"

    @property
    def work(self) -> Path:
        """Scratch space for child processes; safe to delete while the server is stopped."""
        return self.home / "work"

    def prepare(self) -> None:
        try:
            self.home.mkdir(parents=True, exist_ok=True)
            self.work.mkdir(exist_ok=True)
            if sys.platform != "win32":
                self.home.chmod(0o700)
        except OSError as exc:
            raise PlatformError("home_unusable", f"The data directory {self.home} cannot be used: {exc.strerror}.", status=500) from exc

    def check_exposure(self) -> None:
        """Listening beyond loopback has to be deliberate: name the hosts, and put TLS in front."""
        if self.host in LOOPBACK:
            return
        if not self.allowed_hosts:
            raise PlatformError(
                "exposed_without_hosts",
                f"Listening on {self.host} needs --allowed-host for every name clients use. Without it any web page could reach the server.",
            )
        if not self.tls:
            raise PlatformError(
                "exposed_without_tls",
                f"Listening on {self.host} would send passwords and session cookies in the clear. "
                "Put a TLS terminator in front and pass --behind-tls, or listen on 127.0.0.1.",
            )
