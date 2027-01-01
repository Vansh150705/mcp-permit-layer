"""One exception type for everything a caller can be told about."""

from __future__ import annotations

from typing import Any


class PlatformError(Exception):
    """A refusal or failure with a stable code. ``status`` is the HTTP status the API answers with."""

    def __init__(self, code: str, message: str, *, status: int = 400, detail: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status = status
        self.detail = detail or {}


def not_found(what: str, ident: str) -> PlatformError:
    return PlatformError("not_found", f"No {what} {ident!r}.", status=404)


def forbidden(message: str, code: str = "forbidden", **detail: Any) -> PlatformError:
    return PlatformError(code, message, status=403, detail=detail)


def conflict(message: str, code: str = "conflict", **detail: Any) -> PlatformError:
    return PlatformError(code, message, status=409, detail=detail)


def invalid(message: str, code: str = "invalid", **detail: Any) -> PlatformError:
    return PlatformError(code, message, status=422, detail=detail)
