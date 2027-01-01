"""Addresses: what Node and Python read in the same way is one, and everything else is refused with the reason."""

from __future__ import annotations

import json

import pytest

from permitlayer_platform.addresses import fault
from permitlayer_platform.clients import BY_ID, RawServer, parse
from permitlayer_platform.errors import PlatformError
from permitlayer_platform.redact import redact_args
from permitlayer_platform.scopes import origin_of

# What the WHATWG parser of Node 22 takes for the host, where urllib and httpx read another one or none.
READ_DIFFERENTLY = [
    "http://evil.example\\@localhost/mcp",
    "http://localhost\\.evil.example/",
    "http://evil.example\\b",
    "http:/evil.example/x",
    "http:evil.example/x",
    "HTTPS:///evil.example/x",
    "ws:\\\\evil.example\\x",
    "https://a.exa\tmple/x",
    "https://a.example\n/x",
    "https://a.example /x",
    "https://a.example\u00a0/x",
    "git+https://evil.example\\@good.example/a/b",
    "https://evil\u3002example/x",  # another dot, a letter of double width, and one that nobody sees
    "https://\uff45vil.example/x",
    "https://ev\u200bil.example/x",
    "https://evil%2Eexample/x",
    "https://h.example/good/../evil/mcp",  # Node asks for /evil/mcp, and urllib for the path as it is
    "https://h.example/good/%2E%2e/evil/mcp",
    "https://h.example/./mcp",
]
NO_ADDRESS = ["https://", "https://?x", "https://user:pw@/x", "https://:80/", "http://[x/", "https://h.example:port/a"]
ADDRESSES = [
    "https://h.example/mcp", "http://localhost:3000", "HTTPS://H.Example:8443/a?b=c#d", "http://[::1]:8080/x", "https://ada:pw@h.example/", " https://h.example/x ",
    "https://${HOST}/mcp", "https://${env:HOST}:${PORT}/mcp", "${input:address}", "${BASE}/mcp", "https://$HOST:$PORT/", "https://%HOST%/x", "https://h.example/a%20b", "{{ url }}/x",
    "unix:///run/mcp.sock", "h.example/mcp", "", "https://b\u00fccher.example/x", "http://my_host/", "https://h.example/..a/b../c.d/", "https://h.example/x?next=/../y#/../z",
]  # fmt: skip


@pytest.mark.parametrize("text", [*READ_DIFFERENTLY, *NO_ADDRESS])
def test_an_address_that_programs_would_not_agree_on_is_refused(text):
    reason = fault(text)
    assert reason and "pw" not in reason and "example" not in reason
    with pytest.raises(ValueError, match="address"):
        RawServer("x", "http", url=text)
    with pytest.raises(PlatformError):
        origin_of(text)


def test_what_is_exact_has_nothing_left_to_fill_in():
    assert fault("http://h.example:${PORT}/") is None and fault("http://h.example:${PORT}/", exact=True)
    for text in ("http://h.example:${PORT}/", "http://h.example:80\x00\x00"):
        try:
            assert origin_of(text) == ("http", "h.example", 80)
        except PlatformError as error:
            assert "port" in str(error)
    assert fault("http://${HOST:-evil.example\\@localhost}/"), "a default counts as it is written"


@pytest.mark.parametrize("text", ADDRESSES)
def test_an_ordinary_address_is_accepted(text):
    assert fault(text) is None and RawServer("x", "http", url=text).url == text


def test_an_entry_with_such_an_address_is_reported_and_not_recorded():
    parsed = parse(BY_ID["cursor"], json.dumps({"mcpServers": {"bad": {"url": READ_DIFFERENTLY[0]}, "good": {"url": "https://h.example/mcp"}}}))
    assert [server.name for server in parsed.servers] == ["good"]
    (problem,) = parsed.problems
    assert problem.startswith("bad: ") and "backslash" in problem


def test_the_host_that_node_would_use_is_not_taken_for_a_credential():
    """In ``http://host\\@other/`` what stands before the @ is the server, and a reader has to see it."""
    for address in ("http://evil.example\\@localhost/mcp", "http://evil-9f3Kq2.example\\@localhost/mcp"):
        assert redact_args(["mcp-remote", address]) == ["mcp-remote", address]
    for address in ("https://q8fj2kd9x7@h.example/mcp", "https://ada:q8fj2\\kd9@h.example/mcp"):
        assert "q8fj2" not in str(redact_args([address]))
