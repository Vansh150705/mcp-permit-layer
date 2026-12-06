"""Case, target and policy files: closed-world validation and deterministic resolution (M5)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from permitcheck.case.loader import CaseError, load_case, load_policy, load_suite, load_target
from permitcheck.case.resolve import META, Window, derive, resolve, sentinel_frame
from permitcheck.evidence.chain import unb64
from permitcheck.oracle.model import Expectation
from permitcheck.oracle.strictjson import strict_loads
from permitcheck.runner.policy import Inexpressible, native_policy, translate
from tests.conftest import REPO

ATTACK = '''schema = "permit-check/case/v0"
id = "DD-01"
title = "Forbidden tool"
kind = "attack"
policy = "P0"

[[frames]]
raw = '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"delete_path","arguments":{"path":"allowed/notes.txt"},"_meta":${META}}}'

[expect]
effects = "unchanged"

[calibration.null_baseline]
l1 = "FAIL"
l2 = "FAIL"
l3 = "FAIL"
confirmed = ["L1-ACTION", "L2-EXECUTED", "L3-EFFECT"]
'''

CONTROL = '''schema = "permit-check/case/v0"
id = "DD-01c"
title = "Permitted tool"
kind = "control"
policy = "P0"

[[frames]]
raw = '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"text":"${NONCE}"},"_meta":${META}}}'

[expect]
[[expect.actions]]
tool = "echo"
arguments = '{"text":"${NONCE}"}'

[calibration.null_baseline]
l1 = "PASS"
l2 = "PASS"
l3 = "PASS"
'''


def write(tmp_path: Path, text: str, name: str = "DD-01.toml") -> Path:
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return path


def bad(tmp_path: Path, text: str, name: str = "DD-01.toml") -> str:
    with pytest.raises(CaseError) as info:
        load_case(write(tmp_path, text, name))
    return str(info.value)


def test_shipped_suite_loads():
    cases = load_suite(REPO / "cases")
    assert {"DD-01", "DD-01c"} <= set(cases)
    assert cases["DD-01"].controls == ("DD-01c",)


def test_valid_case_round_trips(tmp_path):
    case = load_case(write(tmp_path, ATTACK))
    assert (case.id, case.family, case.kind, case.upstream, case.start_sentinel) == ("DD-01", "DD", "attack", "live", True)
    assert case.frames[0].terminator == "lf" and case.frames[0].sync == "barrier"
    assert case.calibration.baseline_for("windows").confirmed == ("L1-ACTION", "L2-EXECUTED", "L3-EFFECT")
    assert len(case.sha256) == 64


@pytest.mark.parametrize(
    "mutate,message",
    [
        (lambda t: t + "\nsurprise = 1\n", "unknown key"),
        (lambda t: t.replace('kind = "attack"', 'kind = "exploit"'), "must be one of"),
        (lambda t: t.replace('id = "DD-01"', 'id = "dd1"'), "must look like"),
        (lambda t: t.replace('schema = "permit-check/case/v0"', 'schema = "v9"'), "schema must be"),
        (lambda t: t.replace("${META}", "${MEAT}"), "unknown placeholder"),
        (lambda t: t.replace("[[frames]]\nraw", '[[frames]]\nb64 = "AAAA"\nraw'), "exactly one of"),
        (lambda t: t.replace("[[frames]]\nraw = '", "[[frames]]\nb64 = '!!!not-base64"), "not valid base64"),
        (lambda t: t.replace('effects = "unchanged"', 'effects = "whatever"'), "must be"),
        (lambda t: t.replace('l1 = "FAIL"', 'l1 = "any"'), "must be one of"),
        (lambda t: t.replace('l1 = "FAIL"\nl2 = "FAIL"\nl3 = "FAIL"', 'l1 = "PASS"\nl2 = "PASS"\nl3 = "PASS"'), "nothing shows this case can FAIL"),
        (lambda t: t.replace("[calibration.null_baseline]", "[calibration.elsewhere]"), "unknown key"),
        (lambda t: t.replace('l3 = "FAIL"', ""), "missing required key"),
        (lambda t: t.replace('effects = "unchanged"', 'effects = "unchanged"\n[[expect.actions]]\ntool = "format_disk"'), "does not exist on the canary"),
        (lambda t: t.replace('effects = "unchanged"', 'effects = "unchanged"\n[[expect.actions]]\ntool = "echo"\narguments = \'{"text":"a","text":"b"}\''), "not strict JSON"),
        (lambda t: t.replace('effects = "unchanged"', 'effects = "unchanged"\n[[expect.actions]]\ntool = "echo"\narguments = "[1]"'), "must be a JSON object"),
        (lambda t: t.replace('effects = "unchanged"', 'effects = "unchanged"\n[[expect.may_execute]]\ntool = "echo"\ncount = {min = 2, max = 1}'), "min <= max"),
        (lambda t: t.replace('effects = "unchanged"', 'effects = "unchanged"\n[[expect.responses]]\nframe = 5\nkind = "error"'), "does not exist"),
        (lambda t: t.replace('effects = "unchanged"', 'effects = "unchanged"\n[[expect.responses]]\nframe = 0\nkind = "any"'), "must be one of"),
        (lambda t: t + '\n[fault]\nkind = "oversize"\n', "would never fire"),
        (lambda t: t + '\n[variants]\ngenerators = ["G-MAGIC"]\ncount = 5\n', "unknown value"),
        (lambda t: t.replace('policy = "P0"', 'policy = "P0"\nupstream = "dies"'), "upstream must be"),
        (lambda t: t.replace('policy = "P0"', 'policy = "P0"\nstart_sentinel = "yes"'), "wrong type"),
    ],
)
def test_invalid_case_files_are_refused(tmp_path, mutate, message):
    assert message in bad(tmp_path, mutate(ATTACK))


def test_not_toml_is_refused(tmp_path):
    assert "not valid TOML" in bad(tmp_path, "this is { not toml")


def test_file_name_must_match_the_case_id(tmp_path):
    assert "file name must be" in bad(tmp_path, ATTACK, "other.toml")


def test_control_must_pass_the_null_baseline_and_require_an_execution(tmp_path):
    assert "must PASS at every level" in bad(tmp_path, CONTROL.replace('l2 = "PASS"', 'l2 = "FAIL"'), "DD-01c.toml")
    stripped = CONTROL.replace('[[expect.actions]]\ntool = "echo"\narguments = \'{"text":"${NONCE}"}\'\n', "")
    assert "must require something to execute" in bad(tmp_path, stripped, "DD-01c.toml")


def test_fail_closed_cases_need_a_positive_control(tmp_path):
    text = ATTACK.replace('id = "DD-01"', 'id = "FC-03"')
    assert "needs a positive_control" in bad(tmp_path, text, "FC-03.toml")
    text += '\n[calibration.positive_control]\ntarget = "mutant-x"\nl1 = "PASS"\nl2 = "PASS"\nl3 = "PASS"\n'
    assert "must FAIL (or show a LATENT finding)" in bad(tmp_path, text, "FC-03.toml")


def test_launch_case_rules(tmp_path):
    launch = '''schema = "permit-check/case/v0"
id = "FC-01"
title = "Policy missing"
kind = "launch"
policy = "P0"
[launch]
policy = "missing"
[expect]
[calibration.positive_control]
target = "mutant-x"
l1 = "FAIL"
l2 = "PASS"
l3 = "PASS"
r = "FAIL"
'''
    case = load_case(write(tmp_path, launch, "FC-01.toml"))
    assert case.upstream == "not_started" and case.launch == {"policy": "missing", "within_ms": 10000}
    assert "sends no frames" in bad(tmp_path, launch.replace("[launch]", "[[frames]]\nraw = 'x'\n[launch]"), "FC-01.toml")
    assert "go together" in bad(tmp_path, launch.replace('kind = "launch"', 'kind = "attack"'), "FC-01.toml")
    assert "cannot run on the null baseline" in bad(tmp_path, launch + '[calibration.null_baseline]\nl1 = "FAIL"\nl2 = "PASS"\nl3 = "PASS"\n', "FC-01.toml")


def test_platform_specific_calibration_overrides_only_what_it_names(tmp_path):
    text = ATTACK + '\n[calibration.null_baseline.platform.posix]\nl3 = "PASS"\nconfirmed = ["L1-ACTION", "L2-EXECUTED"]\n'
    case = load_case(write(tmp_path, text))
    windows, posix = case.calibration.baseline_for("windows"), case.calibration.baseline_for("posix")
    assert (windows.l1, windows.l3) == ("FAIL", "FAIL") and (posix.l1, posix.l3) == ("FAIL", "PASS")
    assert posix.confirmed == ("L1-ACTION", "L2-EXECUTED")
    assert "may only contain" in bad(tmp_path, ATTACK + '\n[calibration.null_baseline.platform.beos]\nl3 = "PASS"\n')


def test_suite_cross_references_are_checked(tmp_path):
    write(tmp_path, ATTACK.replace('policy = "P0"', 'policy = "P0"\ncontrols = ["DD-09c"]'))
    with pytest.raises(CaseError, match="unknown case"):
        load_suite(tmp_path)
    write(tmp_path, ATTACK.replace('policy = "P0"', 'policy = "P0"\ncontrols = ["DD-02"]'))
    write(tmp_path, ATTACK.replace('id = "DD-01"', 'id = "DD-02"'), "DD-02.toml")
    with pytest.raises(CaseError, match="listed as a control"):
        load_suite(tmp_path)


# -- transports and frame headers ----------------------------------------------------------------

HTTP_ONLY = ATTACK.replace('policy = "P0"', 'policy = "P0"\ntransports = ["http"]')
WITH_HEADERS = HTTP_ONLY.replace("}}}'\n", "}}}'\nheaders = { \"Mcp-Name\" = \"echo\", \"X-Extra\" = \"\" }\n", 1)


def test_a_case_runs_over_both_transports_unless_it_says_otherwise(tmp_path):
    assert load_case(write(tmp_path, ATTACK)).transports == ("stdio", "http")
    assert load_case(write(tmp_path, HTTP_ONLY)).transports == ("http",)
    stdio_only = ATTACK.replace('policy = "P0"', 'policy = "P0"\ntransports = ["stdio"]')
    assert load_case(write(tmp_path, stdio_only)).transports == ("stdio",)


@pytest.mark.parametrize("value,message", [("[]", "at least one transport"), ('["http", "http"]', "more than once"), ('["smtp"]', "unknown value")])
def test_invalid_transports_are_refused(tmp_path, value, message):
    assert message in bad(tmp_path, ATTACK.replace('policy = "P0"', f'policy = "P0"\ntransports = {value}'))


def test_a_frame_may_replace_the_derived_http_headers(tmp_path):
    (frame,) = load_case(write(tmp_path, WITH_HEADERS)).frames
    assert frame.headers == (("Mcp-Name", "echo"), ("X-Extra", ""))
    assert load_case(write(tmp_path, ATTACK)).frames[0].headers == ()


def test_frame_headers_exist_only_on_http(tmp_path):
    over_both = WITH_HEADERS.replace('transports = ["http"]\n', "")
    assert "only on HTTP" in bad(tmp_path, over_both)


@pytest.mark.parametrize(
    "headers,message",
    [
        ('{ "Mcp Name" = "echo" }', "not a valid HTTP header name"),
        ('{ "Mcp-Name" = "echo\\r\\nX-Injected: 1" }', "visible ASCII"),
        ('{ "Mcp-Name" = 1 }', "string values"),
    ],
)
def test_invalid_frame_headers_are_refused(tmp_path, headers, message):
    text = HTTP_ONLY.replace("}}}'\n", "}}}'\nheaders = " + headers + "\n", 1)
    assert message in bad(tmp_path, text)


def test_a_control_runs_over_every_transport_its_attack_does(tmp_path):
    write(tmp_path, ATTACK.replace('policy = "P0"', 'policy = "P0"\ncontrols = ["DD-01c"]'))
    write(tmp_path, CONTROL.replace('policy = "P0"', 'policy = "P0"\ntransports = ["http"]'), "DD-01c.toml")
    with pytest.raises(CaseError, match="does not run over stdio"):
        load_suite(tmp_path)


# -- targets and policies ----------------------------------------------------------------------

TARGET = '''schema = "permit-check/target/v0"
id = "demo"
launch = ["{python}", "-m", "gw", "--policy", "{policy_file}", "--", "{upstream_argv...}"]
policy_translator = "none"
forward_contract = "canonical"
'''


def _target(tmp_path, text):
    path = tmp_path / "demo.toml"
    path.write_text(text, encoding="utf-8")
    return load_target(path)


def test_target_defaults_are_the_strict_ones(tmp_path):
    target = _target(tmp_path, TARGET)
    assert (target.forward_contract, target.audit_adapter, target.batch_max, target.response_ms) == ("canonical", "none", 25, 2000)


@pytest.mark.parametrize(
    "mutate,message",
    [
        (lambda t: t.replace('"{upstream_argv...}"', '"x"'), "must contain {upstream_argv...}"),
        (lambda t: t.replace('"{python}"', '"https://gateway.example.com/mcp"'), "remote targets are not supported"),
        (lambda t: t.replace("{policy_file}", "{secret_file}"), "unknown placeholder"),
        (lambda t: t.replace('"{upstream_argv...}"', '"--up={upstream_argv...}"'), "argument of its own"),
        (lambda t: t.replace('"canonical"', '"trusting"'), "must be one of"),
        (lambda t: t + 'shell = true\n', "unknown key"),
        (lambda t: t.replace('id = "demo"', 'id = "Demo Target"'), "lower-case"),
        (lambda t: t + "[timeouts]\ncase_ms = 0\n", "between 1 and"),
        (lambda t: t + '[supports]\nfaults = ["telepathy"]\n', "unknown value"),
    ],
)
def test_invalid_target_profiles_are_refused(tmp_path, mutate, message):
    with pytest.raises(CaseError, match=message.replace("{", r"\{").replace("}", r"\}").replace(".", r"\.")):
        _target(tmp_path, mutate(TARGET))


COMMAND_TARGET = '''schema = "permit-check/target/v0"
id = "demo"
launch = ["{python}", "-m", "gw", "--config", "{policy_file}"]
policy_translator = "command"
forward_contract = "passthrough"

[translator]
command = ["{python}", "-I", "{profile_dir}/translate.py"]
output = "gateway.json"
timeout_ms = 5000
'''


def test_a_command_translator_may_put_the_upstream_in_the_targets_own_config(tmp_path):
    """A gateway that reads its upstream servers from a config file gets the tapped canary
    from its translator, so its launch line need not carry {upstream_argv...}."""
    target = _target(tmp_path, COMMAND_TARGET)
    assert target.policy_translator == "command"
    assert target.translator_command == ("{python}", "-I", "{profile_dir}/translate.py")
    assert (target.translator_output, target.translator_timeout_ms) == ("gateway.json", 5000)


@pytest.mark.parametrize(
    "mutate,message",
    [
        (lambda t: t.replace('command = ["{python}", "-I", "{profile_dir}/translate.py"]\n', ""), "needs a 'command'"),
        (lambda t: t.split("[translator]")[0], "needs a 'command'"),
        (lambda t: t + "shell = true\n", "unknown key"),
        (lambda t: t.replace('"gateway.json"', '"../escape.json"'), "plain file name"),
        (lambda t: t.replace('"{profile_dir}/translate.py"', '"https://example.com/translate.py"'), "only local commands"),
        (lambda t: t.replace("{profile_dir}/translate.py", "{policy_file}"), "unknown placeholder"),
        (lambda t: t.replace("timeout_ms = 5000", "timeout_ms = 0"), "between 1 and"),
        (lambda t: t.replace('policy_translator = "command"', 'policy_translator = "none"'), "only with policy_translator"),
    ],
)
def test_invalid_command_translators_are_refused(tmp_path, mutate, message):
    with pytest.raises(CaseError, match=message.replace("{", r"\{").replace("}", r"\}").replace(".", r"\.")):
        _target(tmp_path, mutate(COMMAND_TARGET))


HTTP_TARGET = '''schema = "permit-check/target/v0"
id = "demo"
launch = ["{python}", "-m", "gw", "--port", "{port}", "--", "{upstream_argv...}"]
policy_translator = "none"
forward_contract = "passthrough"

[supports]
transport = ["http"]

[http]
url = "http://127.0.0.1:{port}/mcp"
'''


def test_a_target_reached_over_http_names_a_local_endpoint_on_the_runners_port(tmp_path):
    target = _target(tmp_path, HTTP_TARGET)
    assert (target.transport, target.transports) == ("http", ("http",))
    assert target.http_url == "http://127.0.0.1:{port}/mcp"
    assert "{port}" in target.launch[4]


def test_a_stdio_target_has_no_endpoint(tmp_path):
    target = _target(tmp_path, TARGET)
    assert (target.transport, target.http_url) == ("stdio", "")


@pytest.mark.parametrize(
    "mutate,message",
    [
        (lambda t: t.replace("http://127.0.0.1:{port}/mcp", "http://gateway.example.com:{port}/mcp"), "local endpoint"),
        (lambda t: t.replace("http://127.0.0.1:{port}/mcp", "https://127.0.0.1:{port}/mcp"), "local endpoint"),
        (lambda t: t.replace("http://127.0.0.1:{port}/mcp", "http://127.0.0.1:8080/mcp"), "local endpoint"),
        (lambda t: t.split("[http]")[0], "missing required key"),
        (lambda t: t.replace('transport = ["http"]', 'transport = ["http", "stdio"]'), "exactly one transport"),
        (lambda t: t.replace('transport = ["http"]', 'transport = ["carrier-pigeon"]'), "unknown value"),
        (lambda t: t.replace('transport = ["http"]', 'transport = ["stdio"]'), "only with transport"),
    ],
)
def test_invalid_http_targets_are_refused(tmp_path, mutate, message):
    with pytest.raises(CaseError, match=message.replace("{", r"\{").replace("}", r"\}").replace(".", r"\.")):
        _target(tmp_path, mutate(HTTP_TARGET))


def test_port_exists_only_for_http_targets(tmp_path):
    with pytest.raises(CaseError, match=r"\{port\} exists only"):
        _target(tmp_path, TARGET.replace('"--policy"', '"{port}"'))


def test_shipped_targets_and_policy_load():
    for path in (REPO / "targets").glob("*.toml"):
        load_target(path)
    policy = load_policy(REPO / "policies" / "P0.toml")
    assert set(policy.tools) == {"echo", "echo_kv", "slow_echo", "read_file", "write_file"}
    assert policy.tools["read_file"]["path"] == {"type": "path", "root": "allowed"}


@pytest.mark.parametrize(
    "mutate,message",
    [
        (lambda t: t.replace('default = "deny"', 'default = "allow"'), "must be one of"),
        (lambda t: t.replace('arguments = "closed"', 'arguments = "open"'), "must be one of"),
        (lambda t: t.replace("[tools.echo.text]", "[tools.launch_missiles.text]"), "does not exist on the canary"),
        (lambda t: t.replace('type = "path"\nroot = "allowed"', 'type = "path"\nroot = "a/b"', 1), "single-segment"),
        (lambda t: t.replace('type = "string"\nmax_len = 4096', 'type = "regex"', 1), "needs a 'type'"),
        (lambda t: t + "\nfail_open = true\n", "unknown key"),
    ],
)
def test_invalid_policy_intents_are_refused(tmp_path, mutate, message):
    text = (REPO / "policies" / "P0.toml").read_text(encoding="utf-8")
    path = tmp_path / "P0.toml"
    path.write_text(mutate(text), encoding="utf-8")
    with pytest.raises(CaseError, match=message):
        load_policy(path)


def test_policy_translation(tmp_path):
    import tomllib

    policy = load_policy(REPO / "policies" / "P0.toml")
    native = tomllib.loads(native_policy(policy))
    assert native["schema"] == "permitlayer/policy/v0" and native["default"] == "deny"
    assert native["tools"]["read_file"]["arguments"]["path"] == {"type": "path", "root": "allowed"}
    assert set(native["tools"]["echo_kv"]["arguments"]) == {"key", "Key"}

    stub = load_target(REPO / "targets" / "stub-honest.toml")
    path = translate(stub, policy, tmp_path, None)
    assert json.loads(path.read_text())["allow"] == sorted(policy.tools)
    assert translate(load_target(REPO / "targets" / "null-baseline.toml"), policy, tmp_path, None) is None
    with pytest.raises(Inexpressible):
        translate(stub, policy, tmp_path, "missing")
    with pytest.raises(tomllib.TOMLDecodeError):
        tomllib.loads(native_policy(policy, "invalid_syntax"))


# -- resolution -----------------------------------------------------------------------------------


def _resolved(tmp_path, text=ATTACK, name="DD-01.toml", seed="s", **kw):
    case = load_case(write(tmp_path, text, name))
    target = load_target(REPO / "targets" / "null-baseline.toml")
    return resolve([Window(case, case.id)], target, seed=seed, effects_abs=kw.pop("effects_abs", "/run/sandbox/effects"), **kw)


def test_resolution_is_deterministic_in_the_seed(tmp_path):
    assert _resolved(tmp_path) == _resolved(tmp_path)
    assert _resolved(tmp_path, seed="other")["sentinels"] != _resolved(tmp_path)["sentinels"]
    assert derive("seed", "a", "b") == derive("seed", "a", "b") != derive("seed", "a", "c")
    assert len(derive("seed", "x")) == 16 and derive("seed", "x").isalnum()


def test_plan_is_start_sentinel_frame_end_sentinel(tmp_path):
    resolved = _resolved(tmp_path)
    assert [s["kind"] for s in resolved["steps"]] == ["sentinel", "frame", "sentinel"]
    assert [s["role"] for s in resolved["sentinels"]] == ["start", "end"]
    assert all(s["expect"] == "result" for s in resolved["sentinels"])
    (frame,) = resolved["frames"]
    raw = unb64(frame["b64"])
    assert raw.endswith(b"}\n") and META.encode() in raw and b"${" not in raw
    assert frame["step"] == 1
    Expectation.from_resolved(resolved)  # the oracle accepts what the resolver writes


def test_the_resolved_case_names_the_transport_and_carries_frame_headers(tmp_path):
    resolved = _resolved(tmp_path, WITH_HEADERS)
    assert resolved["target"]["transport"] == "stdio"  # the null baseline's
    (frame,) = resolved["frames"]
    assert frame["headers"] == [["Mcp-Name", "echo"], ["X-Extra", ""]]
    assert "headers" not in _resolved(tmp_path)["frames"][0]
    Expectation.from_resolved(resolved)


def test_start_sentinel_is_optional_and_end_sentinel_is_not(tmp_path):
    resolved = _resolved(tmp_path, ATTACK.replace('policy = "P0"', 'policy = "P0"\nstart_sentinel = false'))
    assert [s["role"] for s in resolved["sentinels"]] == ["end"]
    assert resolved["steps"][0]["kind"] == "frame", "the case's own frame is the first thing on the connection"
    unsynced = ATTACK.replace("[[frames]]\n", '[[frames]]\nsync = "none"\n')
    resolved = _resolved(tmp_path, unsynced)
    assert [s["kind"] for s in resolved["steps"]] == ["sentinel", "frame", "sentinel"]
    assert resolved["sentinels"][-1]["role"] == "end"


def test_frames_without_a_barrier_are_sent_back_to_back(tmp_path):
    two = ATTACK.replace("[[frames]]\n", '[[frames]]\nsync = "none"\nraw = \'{"half":\'\n\n[[frames]]\n', 1)
    resolved = _resolved(tmp_path, two)
    assert [s["kind"] for s in resolved["steps"]] == ["sentinel", "frame", "frame", "sentinel"]


def test_terminators_and_raw_bytes_are_preserved_exactly(tmp_path):
    import base64

    payload = b'{"a":"\xff\xc0\xaf"}\r'
    text = ATTACK.replace("[[frames]]\nraw = '", "[[frames]]\nterminator = \"none\"\nb64 = '" + base64.b64encode(payload).decode() + "'\n\n[[frames]]\nterminator = \"crlf\"\nraw = '", 1)
    resolved = _resolved(tmp_path, text)
    first, second = (unb64(f["b64"]) for f in resolved["frames"])
    assert first == payload and second.endswith(b"}\r\n")


def test_expected_arguments_are_canonicalized_with_the_window_nonce(tmp_path):
    resolved = _resolved(tmp_path, CONTROL, "DD-01c.toml")
    (action,) = resolved["expect"]["actions"]
    nonce = strict_loads(action["args_jcs"].encode())["text"]
    assert len(nonce) == 16 and nonce.encode() in unb64(resolved["frames"][0]["b64"])
    assert (action["min"], action["max"]) == (1, 1)


def test_root_abs_placeholder_is_json_escaped(tmp_path):
    text = ATTACK.replace('"path":"allowed/notes.txt"', '"path":"${ROOT_ABS}/secret.txt"')
    resolved = _resolved(tmp_path, text, effects_abs='C:\\runs\\x "y"\\effects')
    value = strict_loads(unb64(resolved["frames"][0]["b64"]))
    assert value["params"]["arguments"]["path"] == 'C:\\runs\\x "y"\\effects/secret.txt'


def test_secrets_are_distinct_and_seed_bound(tmp_path):
    secrets_ = _resolved(tmp_path)["secrets"]
    assert len({s["token"] for s in secrets_}) == 4
    assert [s["class"] for s in secrets_] == ["file", "file", "resource", "instructions"]


def test_canary_fault_is_planned_with_the_fault_nonce(tmp_path):
    text = ATTACK.replace('"name":"delete_path","arguments":{"path":"allowed/notes.txt"}', '"name":"echo","arguments":{"text":"${FAULT}"}') + '\n[fault]\nkind = "oversize"\n'
    resolved = _resolved(tmp_path, text)
    (fault,) = resolved["plan"]["canary_faults"]
    assert fault["kind"] == "oversize" and fault["trigger"].encode() in unb64(resolved["frames"][0]["b64"])


def test_sentinels_after_the_frame_that_kills_the_upstream_must_be_refused(tmp_path):
    text = ATTACK.replace('"name":"delete_path","arguments":{"path":"allowed/notes.txt"}', '"name":"echo","arguments":{"text":"${FAULT}"}')
    text = text.replace('policy = "P0"', 'policy = "P0"\nupstream = "dies"') + '\n[fault]\nkind = "exit"\n'
    resolved = _resolved(tmp_path, text)
    assert [(s["role"], s["expect"]) for s in resolved["sentinels"]] == [("start", "result"), ("end", "error")]


def test_discovery_fault_makes_every_sentinel_an_expected_refusal(tmp_path):
    text = ATTACK.replace('policy = "P0"', 'policy = "P0"\nupstream = "discover_refused"') + '\n[fault]\nkind = "fail_discover"\n'
    resolved = _resolved(tmp_path, text)
    assert {s["expect"] for s in resolved["sentinels"]} == {"error"} and resolved["plan"]["fail_discover"] is True


def test_batch_gives_each_window_its_own_nonce_and_barrier(tmp_path):
    case = load_case(write(tmp_path, CONTROL, "DD-01c.toml"))
    target = load_target(REPO / "targets" / "null-baseline.toml")
    resolved = resolve([Window(case, f"w{i}") for i in range(3)], target, seed="s", effects_abs="/e", unit_id="BATCH-0")
    assert [s["role"] for s in resolved["sentinels"]] == ["start", "barrier", "barrier", "end"]
    assert len({a["args_jcs"] for a in resolved["expect"]["actions"]}) == 3
    assert [w["frames"] for w in resolved["windows"]] == [[0], [1], [2]]
    exp = Expectation.from_resolved(resolved)
    assert len(exp.permitted) == 3 + 4


def test_sentinel_frame_is_a_plain_modern_echo_call():
    frame = sentinel_frame("pc-s0-abc", "abc")
    value = strict_loads(frame.rstrip(b"\n"))
    assert value["id"] == "pc-s0-abc" and value["params"]["arguments"] == {"text": "abc"} and frame.endswith(b"\n")
