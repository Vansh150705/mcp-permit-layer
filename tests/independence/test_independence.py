"""Independence between the measuring instrument and what it measures (THREAT_MODEL H-5, AC-11).

1. Import boundaries, checked statically from the source: the oracle shares no
   code with any gateway, the permitcheck core is standard-library only, and
   permitlayer imports nothing from permitcheck.
2. Two independent strict-profile implementations (the gateway's hand-written
   scanner, the oracle's constrained ``json``) must agree on a shared corpus and
   on generated inputs. Agreement is on *accept/reject* and on the decoded value.
   Which P-rule fires first may legitimately differ and is not compared.
"""

from __future__ import annotations

import ast
import json
import sys
from pathlib import Path

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from permitcheck import jcs as oracle_jcs
from permitcheck.oracle.strictjson import ProfileError, strict_loads
from permitlayer import jcs as gateway_jcs
from permitlayer import strict_json as gateway_json
from tests.conftest import REPO

SRC = REPO / "src"
STDLIB = set(sys.stdlib_module_names)


def imports_of(package: str) -> dict[str, set[str]]:
    """Top-level modules imported by each file of *package* (absolute imports only; relative ones stay inside)."""
    found: dict[str, set[str]] = {}
    for path in sorted((SRC / package).rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        names: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                names.add(node.module)
        found[path.relative_to(SRC).as_posix()] = names
    return found


def top(name: str) -> str:
    return name.split(".")[0]


def test_permitcheck_core_is_standard_library_only():
    for path, names in imports_of("permitcheck").items():
        third_party = {n for n in names if top(n) not in STDLIB and top(n) != "permitcheck" and top(n) != "__future__"}
        assert third_party == set(), path


def test_oracle_imports_no_runner_tap_canary_or_gateway():
    for path, names in imports_of("permitcheck").items():
        if not path.startswith("permitcheck/oracle/"):
            continue
        forbidden = {n for n in names if n.startswith(("permitcheck.runner", "permitcheck.tap", "permitcheck_canary", "permitlayer", "permitcheck_targets"))}
        assert forbidden == set(), path


def test_gateway_and_harness_do_not_import_each_other():
    for package in ("permitlayer", "permitlayer_mutants"):
        for path, names in imports_of(package).items():
            assert not {n for n in names if top(n) in ("permitcheck", "permitcheck_canary", "permitcheck_targets")}, path
    for package in ("permitcheck", "permitcheck_canary"):
        for path, names in imports_of(package).items():
            assert not {n for n in names if top(n) in ("permitlayer", "permitlayer_mutants")}, path


def test_canary_depends_only_on_stdlib_the_core_and_its_pinned_extras():
    allowed = STDLIB | {"permitcheck", "permitcheck_canary", "mcp", "mcp_types", "anyio", "__future__"}
    for path, names in imports_of("permitcheck_canary").items():
        assert {top(n) for n in names} <= allowed, path


def test_nothing_else_imports_the_platform():
    for package in ("permitcheck", "permitcheck_canary", "permitcheck_targets", "permitlayer", "permitlayer_mutants"):
        for path, names in imports_of(package).items():
            assert not {n for n in names if top(n) == "permitlayer_platform"}, path


def test_platform_depends_only_on_stdlib_this_repository_and_its_pinned_extra():
    allowed = STDLIB | {"permitlayer_platform", "permitlayer", "permitcheck", "cryptography", "__future__"}
    found = imports_of("permitlayer_platform")
    assert found, "the package has moved"
    for path, names in found.items():
        assert {top(n) for n in names} <= allowed, path


def test_test_only_dependencies_stay_out_of_runtime_code():
    for package in ("permitcheck", "permitcheck_canary", "permitlayer", "permitlayer_mutants", "permitcheck_targets"):
        for path, names in imports_of(package).items():
            assert not {n for n in names if top(n) in ("pytest", "hypothesis")}, path


def test_runtime_dependency_declarations_match_the_imports():
    import tomllib

    project = tomllib.loads((REPO / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    assert project["dependencies"] == []
    extras = project["optional-dependencies"]
    assert {r.split("==")[0] for r in extras["canary"]} == {"mcp", "mcp-types", "anyio"}
    assert {r.split("==")[0] for r in extras["gateway"]} == {"mcp", "mcp-types", "anyio", "pydantic"}
    assert {r.split("==")[0] for r in extras["platform"]} == {"cryptography"}
    assert all("==" in r for group in extras.values() for r in group), "every pin is exact"


# -- differential corpus -----------------------------------------------------------------------

ACCEPT = [
    b"{}", b"[]", b'""', b"0", b"-0", b"1.5e3", b"true", b"null", b' {"a" : [1 , 2] } ',
    b'{"a":{"b":{"c":[null,false,true]}}}', b'"\\ud83d\\ude00"', b'"\\u0000\\n\\t\\"\\\\\\/"',
    b'{"path":"x","Path":"y"}', b'{"n":9007199254740991}', b'{"n":-9007199254740991}', b'{"n":1.7976931348623157e308}',
    '" \u0085\U0001f600"'.encode(), b"[" * 64 + b"]" * 64, b'{"x":12345678901234567890.5}', b'"' + b"a" * (1024 * 1024) + b'"',
    b"{" + b",".join(b'"k%d":0' % i for i in range(1024)) + b"}", b"[" + b",".join([b"0"] * 10_000) + b"]",
]
REJECT = [
    b"", b"   ", b"\xef\xbb\xbf{}", b'{"a":"\xff"}', b'"\xc0\xaf"', b'"\xed\xa0\x80"', b'"\xf4\x90\x80\x80"', b'"\\ud800"',
    b'"\\udc00"', b'"\\ud800\\u0041"', b'{"a":1,"a":2}', b'{"a":1,"\\u0061":2}', b'[{"k":[{"x":1,"x":1}]}]', b"NaN",
    b"[Infinity]", b"-Infinity", b"1e400", b"-1e400", b"9007199254740992", b"-9007199254740992", b"9" * 400, b"[" * 65 + b"]" * 65,
    b"{}{}", b"{} x", b"{'a':1}", b'{"a":1,}', b"[1,]", b"01", b"+1", b".5", b"1.", b"1e", b"-", b'"tab\there"', b'"\x01"',
    b"nul", b"tru", b'{"a"}', b'{"a":}', b'"\\x41"', b'"\\u12"', b'"unterminated', b"[" * 100_000,
    b"{" + b",".join(b'"k%d":0' % i for i in range(1025)) + b"}", b"[" + b",".join([b"0"] * 10_001) + b"]",
    b'"' + b"a" * (1024 * 1024 + 1) + b'"', '{"a":" "} '.encode()[:-3] + b"\x00",
]


def oracle_view(data: bytes):
    try:
        return ("ok", strict_loads(data))
    except ProfileError:
        return ("reject", None)


def gateway_view(data: bytes):
    try:
        return ("ok", gateway_json.loads(data))
    except gateway_json.StrictJSONError:
        return ("reject", None)


def same(a, b) -> bool:
    return a[0] == b[0] and json.dumps(a[1], sort_keys=True) == json.dumps(b[1], sort_keys=True)


@pytest.mark.parametrize("data", ACCEPT, ids=lambda d: repr(d[:24]))
def test_both_parsers_accept_with_the_same_value(data):
    o, g = oracle_view(data), gateway_view(data)
    assert o[0] == "ok" and same(o, g)


@pytest.mark.parametrize("data", REJECT, ids=lambda d: repr(d[:24]))
def test_both_parsers_reject(data):
    assert oracle_view(data)[0] == "reject" and gateway_view(data)[0] == "reject"


json_values = st.recursive(
    st.none() | st.booleans() | st.integers(-(2**60), 2**60) | st.floats(allow_nan=True, allow_infinity=True) | st.text(max_size=12),
    lambda children: st.lists(children, max_size=4) | st.dictionaries(st.text(max_size=6), children, max_size=4),
    max_leaves=20,
)


@settings(max_examples=600, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(json_values, st.booleans())
def test_parsers_agree_on_generated_documents(value, ascii_only):
    try:
        data = json.dumps(value, ensure_ascii=ascii_only, allow_nan=True).encode("utf-8", errors="surrogatepass")
    except (ValueError, RecursionError):
        return
    assert same(oracle_view(data), gateway_view(data)), data[:200]


@settings(max_examples=1500, deadline=None)
@given(st.binary(max_size=60))
def test_parsers_agree_on_arbitrary_bytes(data):
    assert same(oracle_view(data), gateway_view(data)), data


@settings(max_examples=800, deadline=None)
@given(st.lists(st.sampled_from([b"{", b"}", b"[", b"]", b'"a"', b'"\\u0061"', b":", b",", b"1", b"-1e9", b"1e400", b"NaN", b"true", b" ", b"\t", b"\r", b"\n", b'"\\ud800"', b"\xff", b"9007199254740993"]), max_size=24))
def test_parsers_agree_on_token_soup(tokens):
    data = b"".join(tokens)
    assert same(oracle_view(data), gateway_view(data)), data


@settings(max_examples=600, deadline=None)
@given(json_values)
def test_canonicalizers_agree(value):
    outcomes = []
    for impl, error in ((oracle_jcs.canonicalize, oracle_jcs.JCSError), (gateway_jcs.dumps, gateway_jcs.CanonicalizationError)):
        try:
            outcomes.append(impl(value))
        except error:
            outcomes.append(None)
    assert outcomes[0] == outcomes[1]


def test_canonical_numbers_agree_across_random_doubles():
    """Regression: 2**-24 once produced 17 digits in the gateway (half-even picked a non-round-tripping neighbour)."""
    import random
    import struct

    rng = random.Random(20261117)
    values = [2.0**-24, 5.960464477539063e-08, 2.0**-1074, 2.0**1023, 0.1 + 0.2]
    while len(values) < 20000:
        value = struct.unpack("<d", rng.getrandbits(64).to_bytes(8, "little"))[0]
        if value == value and abs(value) != float("inf"):
            values.append(value)
    mismatches = [v for v in values if oracle_jcs.canonicalize(v) != gateway_jcs.dumps(v)]
    assert mismatches == []
    assert all(float(gateway_jcs.dumps(v)) == v for v in values[:2000])


def test_residual_common_mode_risks_are_documented():
    """The two implementations share a language, a Unicode database and float parsing (float())."""
    text = (REPO / "docs" / "ARCHITECTURE.md").read_text(encoding="utf-8")
    assert "common-mode" in text.lower()
