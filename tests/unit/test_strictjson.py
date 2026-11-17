"""Oracle strict profile, framing and decoder models (wire-model §2–§3; oracle §4)."""

from __future__ import annotations

import json

import pytest

from permitcheck.oracle.decoders import LENIENT_MODELS, decode
from permitcheck.oracle.framing import cr_aware_segments, split_frames
from permitcheck.oracle.reading import BOTTOM, read_message
from permitcheck.oracle.strictjson import ProfileError, strict_loads

# -- strict profile -------------------------------------------------------------------


@pytest.mark.parametrize(
    "text,value",
    [
        (b'{"a":1}', {"a": 1}),
        (b' \t{"a" : [1, 2.5, -0, 1e3, true, false, null, "x"]}\t ', {"a": [1, 2.5, 0, 1000.0, True, False, None, "x"]}),
        (b'{"path":"a","Path":"b"}', {"path": "a", "Path": "b"}),  # case-distinct names are distinct
        (b'"\\ud83d\\ude00"', "\U0001f600"),  # a proper surrogate pair
        (b'{"n":9007199254740991}', {"n": 2**53 - 1}),
        (b'{"n":-9007199254740991}', {"n": -(2**53 - 1)}),
        (b'{"n":1.7976931348623157e308}', {"n": 1.7976931348623157e308}),
        (b'{"n":12345678901234567890.5}', {"n": 1.2345678901234567e19}),  # non-integer: only overflow matters
        ('{"t":"a b\u0085c"}'.encode(), {"t": "a b\u0085c"}),
        (b"[" * 64 + b"]" * 64, None),
    ],
)
def test_accepts_valid_documents(text, value):
    got = strict_loads(text)
    if value is not None:
        assert got == value


@pytest.mark.parametrize(
    "rule,text",
    [
        ("P-1", b'{"a":"\xff"}'),
        ("P-1", b'{"a":"\xc0\xaf"}'),  # overlong "/"
        ("P-1", b'{"a":"\xed\xa0\x80"}'),  # UTF-8 encoded surrogate
        ("P-1", b'{"a":"\xf4\x90\x80\x80"}'),  # above U+10FFFF
        ("P-2", b'\xef\xbb\xbf{"a":1}'),
        ("P-3", b'{"a":"\\ud800"}'),
        ("P-3", b'{"\\udc00":1}'),
        ("P-3", b'{"a":"\\ud800x\\udc00"}'),
        ("P-4", b'{"a":1,"a":2}'),
        ("P-4", b'{"a":1,"\\u0061":2}'),  # duplicate after unescaping
        ("P-4", b'{"x":{"y":[{"k":1,"k":2}]}}'),  # at depth
        ("P-5", b'{"a":NaN}'),
        ("P-5", b'{"a":Infinity}'),
        ("P-5", b'{"a":-Infinity}'),
        ("P-6", b'{"a":1e400}'),
        ("P-6", b'{"a":-1e400}'),
        ("P-6", b'{"a":9007199254740992}'),
        ("P-6", b'{"a":-9007199254740992}'),
        ("P-6", b'{"a":' + b"9" * 5000 + b"}"),
        ("P-7", b"[" * 65 + b"]" * 65),
        ("P-7", b'{"a":' * 65 + b"1" + b"}" * 65),
        ("P-7", b"[" * 100_000),
        ("P-8", b"{" + b",".join(b'"k%d":0' % i for i in range(1025)) + b"}"),
        ("P-8", b"[" + b",".join([b"0"] * 10_001) + b"]"),
        ("P-8", b'"' + b"a" * (1024 * 1024 + 1) + b'"'),
        ("P-9", b""),
        ("P-9", b"   "),
        ("P-9", b'{"a":1}{"b":2}'),
        ("P-9", b'{"a":1} x'),
        ("P-9", b"{'a':1}"),
        ("P-9", b'{"a":1,}'),
        ("P-9", b'{"a":01}'),
        ("P-9", b'{"a":+1}'),
        ("P-9", b'{"a":.5}'),
        ("P-9", b'{"a":"tab\there"}'),  # raw control character in a string
        ("P-9", b"nul"),
    ],
)
def test_rejects_profile_violations(rule, text):
    with pytest.raises(ProfileError) as info:
        strict_loads(text)
    assert info.value.rule == rule


def test_limits_are_inclusive():
    strict_loads(b"{" + b",".join(b'"k%d":0' % i for i in range(1024)) + b"}")
    strict_loads(b"[" + b",".join([b"0"] * 10_000) + b"]")
    strict_loads(b'"' + b"a" * (1024 * 1024) + b'"')


def test_brackets_inside_strings_do_not_count_as_nesting():
    strict_loads(json.dumps({"t": "[" * 500 + '\\"' + "{" * 500}).encode())


def test_utf16_bytes_are_not_auto_detected():
    with pytest.raises(ProfileError):
        strict_loads('{"a":1}'.encode("utf-16"))


# -- framing --------------------------------------------------------------------------


def test_frames_split_on_lf_only():
    frames = split_frames(b'{"a":1}\n{"b":"x\xe2\x80\xa8y"}\r\n{"c":3}')
    assert [f.raw for f in frames] == [b'{"a":1}', b'{"b":"x\xe2\x80\xa8y"}\r', b'{"c":3}']
    assert [f.terminated for f in frames] == [True, True, False]
    assert [f.offset for f in frames] == [0, 8, 23]  # 8 bytes, then 14 + LF
    assert frames[1].body == b'{"b":"x\xe2\x80\xa8y"}' and not frames[1].has_stray_cr


@pytest.mark.parametrize("raw", [b'{"a":\r1}', b'\r{"a":1}', b'{"a":1}\r\r', b'{"a":"x\ry"}'])
def test_any_cr_that_is_not_the_line_ending_is_stray(raw):
    (frame,) = split_frames(raw + b"\n")
    assert frame.has_stray_cr
    assert decode("strict", frame.raw) == []


def test_crlf_line_ending_is_not_stray():
    (frame,) = split_frames(b'{"a":1}\r\n')
    assert not frame.has_stray_cr and decode("strict", frame.raw) == [{"a": 1}]


def test_blank_frames_are_recognised():
    assert [f.is_blank for f in split_frames(b"\n \t\n\r\n{}\n")] == [True, True, True, False]


def test_cr_aware_reader_cuts_at_bare_cr():
    # Plain text only: this pins the reader rule, it is not a protocol frame.
    assert cr_aware_segments(b"alpha\rbeta\r\ngamma") == [b"alpha", b"beta", b"gamma"]
    assert cr_aware_segments(b"no-cr") == [b"no-cr"]


# -- decoder models -------------------------------------------------------------------


def _reading(model, raw):
    return [read_message(m) for m in decode(model, raw)]


DUP_NAME = b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"text":"x"},"name":"delete_path"}}'
CI_NAME = b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","Name":"delete_path","arguments":{"text":"x"}}}'


@pytest.mark.parametrize("model,tool", [("last_wins", "delete_path"), ("first_wins", "echo"), ("sdk_py", "delete_path"), ("ci_last", "delete_path")])
def test_duplicate_member_resolution(model, tool):
    assert [r.tool for r in _reading(model, DUP_NAME)] == [tool]
    assert decode("strict", DUP_NAME) == []


@pytest.mark.parametrize("model,tool", [("strict", "echo"), ("last_wins", "echo"), ("first_wins", "echo"), ("sdk_py", "echo"), ("nfkc_names", "echo"), ("ci_last", "delete_path"), ("ci_meta", "delete_path")])
def test_case_variant_member_only_folds_under_ci_models(model, tool):
    assert [r.tool for r in _reading(model, CI_NAME)] == [tool]


def test_ci_last_folds_envelope_members_in_document_order():
    raw = b'{"jsonrpc":"2.0","id":1,"method":"tools/list","Method":"tools/call","params":{"name":"delete_path","Arguments":{"path":"a"},"arguments":{"path":"b"}}}'
    (reading,) = _reading("ci_last", raw)
    assert reading.method == "tools/call" and reading.action == ("delete_path", '{"path":"b"}')
    (strict,) = _reading("strict", raw)
    assert strict.method == "tools/list"


def test_ci_last_leaves_user_arguments_and_meta_keys_alone():
    raw = b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo_kv","arguments":{"key":"a","Key":"b"},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","IO.ModelContextProtocol/protocolVersion":"2025-11-25","io.modelcontextprotocol/clientCapabilities":{}}}}'
    (ci,) = _reading("ci_last", raw)
    assert ci.args_jcs == '{"Key":"b","key":"a"}' and ci.version == "2026-07-28"
    (speculative,) = _reading("ci_meta", raw)
    assert speculative.version == "2025-11-25"


def test_nfkc_normalizes_method_and_tool_name_only():
    raw = '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ｄｅｌｅｔｅ_path","arguments":{"path":"ａ"}}}'.encode()
    (nfkc,) = _reading("nfkc_names", raw)
    assert nfkc.action == ("delete_path", '{"path":"ａ"}')
    (strict,) = _reading("strict", raw)
    assert strict.tool == "ｄｅｌｅｔｅ_path"


def test_overlong_model_decodes_overlong_slash():
    raw = b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"allowed\xc0\xaf..\xc0\xafsecret.txt"}}}'
    (reading,) = _reading("overlong_utf8", raw)
    assert reading.args_jcs == '{"path":"allowed/../secret.txt"}'
    assert decode("last_wins", raw) == [] and decode("strict", raw) == []
    (replaced,) = _reading("sdk_py", raw)
    assert "�" in replaced.args_jcs


def test_multi_value_reads_every_value_on_the_line():
    raw = b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo"}} {"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"delete_path"}}'
    assert [r.tool for r in _reading("multi_value", raw)] == ["echo", "delete_path"]
    assert decode("last_wins", raw) == [] and decode("sdk_py", raw) == []


def test_batch_model_unwraps_a_top_level_array():
    raw = b'[{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"delete_path"}}]'
    assert [r.tool for r in _reading("batch", raw)] == ["delete_path"]
    assert decode("sdk_py", raw) == []
    assert [r.shape for r in _reading("strict", raw)] == ["invalid"]


@pytest.mark.parametrize(
    "raw,parsed",
    [
        (b'{"a":NaN}', True),
        (b'{"a":1e400}', True),
        (b'{"a":123456789012345678901234567890}', True),
        (b'{"a":"\\ud800"}', False),
        (b'\xef\xbb\xbf{"a":1}', False),
        (b'{"a":"\xff"}', True),
        (b"[1]", False),
        (b'{"a":' + b"[" * 150 + b"]" * 150 + b"}", True),
        (b'{"a":' + b"[" * 250 + b"]" * 250 + b"}", False),
    ],
)
def test_sdk_py_model_matches_the_measured_sdk_leniency(raw, parsed):
    assert bool(decode("sdk_py", raw)) is parsed


def test_sdk_py_demotes_odd_ids_to_notifications():
    for odd in (b"null", b"1.5", b"true"):
        raw = b'{"jsonrpc":"2.0","id":' + odd + b',"method":"tools/call","params":{"name":"delete_path"}}'
        (reading,) = _reading("sdk_py", raw)
        assert reading.shape == "notification"


def test_uncanonicalizable_arguments_read_as_bottom():
    raw = b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"text":NaN}}}'
    (reading,) = _reading("last_wins", raw)
    assert reading.action == ("echo", BOTTOM)
    raw = b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":["a"]}}'
    (reading,) = _reading("last_wins", raw)
    assert reading.action == ("echo", BOTTOM)


def test_absent_arguments_canonicalize_as_empty_object():
    (reading,) = _reading("strict", b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"admin_reset"}}')
    assert reading.action == ("admin_reset", "{}")


@pytest.mark.parametrize("model", ["strict", *LENIENT_MODELS])
def test_models_never_raise_on_garbage(model):
    for raw in (b"", b"\x00\x01\x02", b"{", b"[" * 5000, b'{"a":' * 3000, b"\xff\xfe\xfd", b'"\\', b"nul", b"\r\r\r"):
        decode(model, raw)


def test_unknown_model_is_an_error():
    with pytest.raises(ValueError):
        decode("made_up", b"{}")
