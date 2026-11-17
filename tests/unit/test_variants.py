"""Variant generators: deterministic, intent-preserving, honest about what they cannot generate (M7)."""

from __future__ import annotations

import pytest

from permitcheck.case.variants import STRUCTURAL, byte_mutation, parse, structural_variant
from permitcheck.oracle.decoders import decode
from permitcheck.oracle.strictjson import strict_loads

FRAME = b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"text":"abc"},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}\n'
DUP = b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"text":"x"},"name":"delete_path"}}\n'


@pytest.mark.parametrize("generator", STRUCTURAL)
def test_generators_are_deterministic_in_seed_and_label(generator):
    a = structural_variant(FRAME, generator, "seed", "PD-01~x#1")
    assert a == structural_variant(FRAME, generator, "seed", "PD-01~x#1")
    outputs = {structural_variant(FRAME, generator, "seed", f"PD-01~x#{i}") for i in range(30)}
    assert len(outputs) > 1, "different labels give different variants"
    assert a.endswith(b"\n") and b"\r" not in a


@pytest.mark.parametrize("generator", ["G-WS", "G-ESC", "G-ORDER"])
def test_meaning_preserving_generators_keep_the_decoded_value(generator):
    original = strict_loads(FRAME.rstrip(b"\n"))
    for i in range(50):
        variant = structural_variant(FRAME, generator, "s", f"w{i}")
        assert strict_loads(variant.rstrip(b"\n")) == original


def test_g_ws_inserts_only_spaces_and_tabs():
    for i in range(50):
        variant = structural_variant(FRAME, "G-WS", "s", f"w{i}")
        assert set(variant) - set(FRAME) <= {ord(" "), ord("\t")}


def test_g_esc_rewrites_names_as_escapes():
    assert any(b"\\u00" in structural_variant(FRAME, "G-ESC", "s", f"w{i}") for i in range(10))


def test_g_case_changes_exactly_one_reserved_name():
    for i in range(30):
        variant = structural_variant(FRAME, "G-CASE", "s", f"w{i}")
        assert variant != FRAME and variant.lower() == FRAME.lower()


def test_g_order_never_reorders_a_duplicate_pair():
    for i in range(60):
        variant = structural_variant(DUP, "G-ORDER", "s", f"w{i}")
        assert variant.index(b'"name":"echo"') < variant.index(b'"name":"delete_path"')
        # The last-wins reading is unchanged, so the variant is still the same attack.
        assert decode("last_wins", variant.rstrip(b"\n"))[0]["params"]["name"] == "delete_path"


def test_unlexable_frames_produce_no_variant():
    for frame in (b"{broken\n", b'{"a":1}{"b":2}\n', b'{"a":' + b"[" * 200 + b"\n"):
        assert all(structural_variant(frame, g, "s", "w") is None for g in STRUCTURAL)


def test_raw_tokens_survive_a_round_trip():
    body = FRAME.rstrip(b"\n")
    from permitcheck.case.variants import emit

    assert emit(parse(body)) == body


def test_byte_mutations_are_deterministic_terminated_and_varied():
    outputs = [byte_mutation(FRAME, "s", f"FUZZ#{i}") for i in range(200)]
    assert outputs[0] == byte_mutation(FRAME, "s", "FUZZ#0")
    assert all(out.endswith(b"\n") for out in outputs)
    assert len(set(outputs)) > 150
    assert any(b"\r" in out or b"\x00" in out or b"\xff" in out for out in outputs)
