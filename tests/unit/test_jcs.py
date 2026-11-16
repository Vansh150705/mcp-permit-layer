"""RFC 8785 (JCS) canonicalization used for action identity (oracle §5.1)."""

import math

import pytest

from permitcheck.jcs import JCSError, canonicalize


def test_members_are_sorted_by_utf16_code_units():
    # RFC 8785 §3.2.3 sorting example.
    value = {
        "€": "Euro Sign",
        "\r": "Carriage Return",
        "דּ": "Hebrew Letter Dalet With Dagesh",
        "1": "One",
        "\U0001f600": "Emoji: Grinning Face",
        "\u0080": "Control",
        "ö": "Latin Small Letter O With Diaeresis",
    }
    out = canonicalize(value)
    order = [out.index(k) for k in ['"\\r"', '"1"', '"\u0080"', '"ö"', '"€"', '"\U0001f600"', '"דּ"']]
    assert order == sorted(order)


@pytest.mark.parametrize(
    "number,expected",
    [
        (0.0, "0"),
        (-0.0, "0"),
        (1.0, "1"),
        (4.5, "4.5"),
        (2**53 - 1, "9007199254740991"),
        (-(2**53 - 1), "-9007199254740991"),
        (5e-324, "5e-324"),
        (1.7976931348623157e308, "1.7976931348623157e+308"),
        (9007199254740992.0, "9007199254740992"),
        (295147905179352830000.0, "295147905179352830000"),
        (9.999999999999997e22, "9.999999999999997e+22"),
        (1e23, "1e+23"),
        (1.0000000000000001e23, "1.0000000000000001e+23"),
        (999999999999999700000.0, "999999999999999700000"),
        (1e21, "1e+21"),
        (9.999999999999997e-7, "9.999999999999997e-7"),
        (0.000001, "0.000001"),
        (333333333.3333332, "333333333.3333332"),
        (-1e-7, "-1e-7"),
        (123.456, "123.456"),
    ],
)
def test_numbers_use_ecmascript_shortest_form(number, expected):
    assert canonicalize(number) == expected


def test_integer_and_integral_float_canonicalize_identically():
    assert canonicalize({"n": 1}) == canonicalize({"n": 1.0})


def test_strings_use_minimal_json_escapes():
    assert canonicalize('a"b\\c') == '"a\\"b\\\\c"'
    assert canonicalize("\b\t\n\f\r") == '"\\b\\t\\n\\f\\r"'
    assert canonicalize("\x00\x1f") == '"\\u0000\\u001f"'
    # Non-ASCII, including U+2028, stays literal.
    assert canonicalize("€ ") == '"€ "'


def test_literals_and_nesting():
    assert canonicalize({"b": [True, False, None], "a": {"z": 1, "y": "x"}}) == (
        '{"a":{"y":"x","z":1},"b":[true,false,null]}'
    )
    assert canonicalize({}) == "{}"
    assert canonicalize([]) == "[]"


@pytest.mark.parametrize(
    "bad",
    [
        math.nan,
        math.inf,
        -math.inf,
        "\ud800",
        {"\udc00": 1},
        2**53,
        -(2**53),
        {"k": {1, 2}},
        {1: "non-string key"},
        b"bytes",
    ],
)
def test_uncanonicalizable_values_raise(bad):
    with pytest.raises(JCSError):
        canonicalize(bad)


def test_distinct_values_have_distinct_canonical_forms():
    assert canonicalize({"path": "a"}) != canonicalize({"Path": "a"})
    assert canonicalize({"n": "1"}) != canonicalize({"n": 1})
    assert canonicalize([1, 2]) != canonicalize([2, 1])
