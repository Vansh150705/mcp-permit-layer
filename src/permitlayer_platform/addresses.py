"""One reading of an address.

Programs do not agree on unusual addresses. For ``http://evil.example\\@localhost/``
Node connects to evil.example and Python to localhost; ``http:/evil.example`` is
an address for one and none for the other. What is shown, compared and judged
here has to be what a client connects to, and the client is not known. So such
an address is not read in one of the ways: it has a ``fault``, and every place
that takes addresses refuses it with that reason.
"""

from __future__ import annotations

import hashlib
import re
import unicodedata
import urllib.parse

from permitlayer_platform.redact import is_generated

PERCENT_NAME = r"%(?![0-9A-Fa-f]{2}%)([A-Za-z_][A-Za-z0-9_]*)%"  # "%HOST%", and not the characters in "%C3%A9"
_REFERENCE = re.compile(rf"\$\{{([^{{}}]*)\}}|\{{\{{[^{{}}]*\}}\}}|\$\w+|{PERCENT_NAME}|<[^<>]*>")
_WEB = re.compile(r"(?i)(?:git\+)?(?:https?|wss?|ftp):")
_OUTER = "".join(map(chr, range(0x21)))  # what every program cuts off at both ends
DOTS = re.compile(r"(?i)/(?:\.|%2e){1,2}(?:[/?#]|\Z)")  # a step in a path


def _filled(text: str) -> str:
    """*text* with its own default, or something ordinary, in place of all that is filled in later."""
    for _ in range(5):  # a default can hold another reference
        text, count = _REFERENCE.subn(lambda match: (match[1] or "").partition(":-")[2] or "1", text)
        if not count:
            break
    return text


def fault(text: str, *, exact: bool = False) -> str | None:
    """Why programs would not read the address *text* in the same way, or None. The reason repeats nothing of the address.

    What is filled in later is taken for something ordinary, unless the text is *exact*.
    """
    text = (text if exact else _filled(text)).strip(_OUTER)
    head = re.match(r"[^?#]*", text)[0]
    if re.search(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]", text):
        return "it holds a control character"
    if "\\" in head:
        return "it holds a backslash, which some programs take for a slash"
    if re.match(r"[^/]*//[^/]*\s", head):
        return "there is a blank in its host"
    web = _WEB.match(text)
    if web and not text.startswith("//", web.end()):
        return "two slashes are missing in front of its host"
    if web and DOTS.search(head, web.end() + 2):
        return "its path has a step in it, which some programs take and others send as it is"
    try:
        parts = urllib.parse.urlsplit(text)
        host, _ = parts.hostname or "", parts.port
    except ValueError:  # the message of this error repeats the address, with any password in it
        return "its host or port is not valid"
    if web and not host:
        return "it names no host"
    plain = all(char.isalnum() or char in ".-_:" for char in host) and unicodedata.normalize("NFKC", host) == host
    return None if plain or not web else "its host holds a character that host names do not have"


def split(url: str) -> urllib.parse.SplitResult:
    """An exact address in its parts. Raises ValueError with the reason if programs would not read it in the same way."""
    if reason := fault(url, exact=True):
        raise ValueError(reason)
    return urllib.parse.urlsplit(url.strip(_OUTER))


def bare(address: str) -> str:
    """An address without credentials, query and fragment. Takes any text."""
    scheme, mark, rest = address.partition("://")
    if not mark:
        return address
    authority, path = re.match(r"([^/\\?#]*)([^?#]*)", rest).groups()
    return f"{scheme}{mark}{authority.rpartition('@')[2]}{path}"


def normal_url(url: str) -> str:
    """A URL as an identity: no credentials, query, fragment or default port; lower-case host. Takes any text.

    A random path segment stands for an account and is as good as a password.
    Its digest takes its place, so that two accounts stay two servers.
    """
    url = url.strip(_OUTER)
    try:
        parts = split(url)
    except ValueError:  # also "https://h.example:${PORT}/"
        return bare(url)
    host, port, scheme = (parts.hostname or "").rstrip(".").lower(), parts.port, parts.scheme.lower()
    if not host:  # "${MCP_URL}"
        return bare(url)
    if ":" in host:
        host = f"[{host}]"
    path = "/".join(f"~{hashlib.sha256(part.encode()).hexdigest()[:12]}" if is_generated(part) else part for part in parts.path.rstrip("/").split("/"))
    return f"{scheme}://{host}{'' if port in (None, {'https': 443, 'http': 80}.get(scheme)) else f':{port}'}{path}"
