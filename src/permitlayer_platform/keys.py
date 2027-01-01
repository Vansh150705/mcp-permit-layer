"""The data directory's keys: one file per purpose, 32 random bytes each.

On Windows the file holds the key wrapped with DPAPI, so another account (or a
copy of the disk) cannot use it. Elsewhere it is a file only its owner can
read. Anyone who can run code as the same user can read the keys either way.
"""

from __future__ import annotations

import ctypes
import os
import secrets
import sys
from pathlib import Path

from permitlayer_platform.errors import PlatformError

PURPOSES = ("audit", "vault", "digest")
_MAGIC = b"dpapi1:"


def _dpapi(data: bytes, protect: bool) -> bytes:
    from ctypes import wintypes

    class Blob(ctypes.Structure):
        _fields_ = [("size", wintypes.DWORD), ("data", ctypes.POINTER(ctypes.c_char))]

    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    buffer = ctypes.create_string_buffer(data, len(data))
    source, target = Blob(len(data), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_char))), Blob()
    function = crypt32.CryptProtectData if protect else crypt32.CryptUnprotectData
    no_prompts = 0x1  # CRYPTPROTECT_UI_FORBIDDEN
    if not function(ctypes.byref(source), None, None, None, None, no_prompts, ctypes.byref(target)):
        raise PlatformError("key_unusable", "Windows could not unwrap a key. It belongs to another account or another machine.", status=500)
    try:
        return ctypes.string_at(target.data, target.size)
    finally:
        kernel32.LocalFree(target.data)


def load_key(home: Path, purpose: str) -> bytes:
    """The key for *purpose*, created on first use."""
    if purpose not in PURPOSES:
        raise ValueError(purpose)
    path = home / f"{purpose}.key"
    windows = sys.platform == "win32"
    if not path.exists():
        key = secrets.token_bytes(32)
        content = _MAGIC + _dpapi(key, True) if windows else key
        # Written in full under another name first: a second process never sees a half-written key.
        draft = home / f".{purpose}.{secrets.token_hex(8)}.key"
        with os.fdopen(os.open(draft, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600), "wb") as handle:
            handle.write(content)
        try:
            os.link(draft, path)  # fails if another process got there first, on every platform
        except FileExistsError:
            return load_key(home, purpose)
        finally:
            draft.unlink(missing_ok=True)
        return key
    content = path.read_bytes()
    if content.startswith(_MAGIC):
        if not windows:
            raise PlatformError("key_unusable", f"{path.name} was wrapped on Windows and cannot be used here.", status=500)
        content = _dpapi(content[len(_MAGIC) :], False)
    if len(content) != 32:
        raise PlatformError("key_unusable", f"{path.name} is damaged: expected a 32-byte key.", status=500)
    return content
