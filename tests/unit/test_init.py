"""`permit-check init`: a starting point for testing a new gateway (a profile and a translator)."""

from __future__ import annotations

import json
import subprocess
import sys

from permitcheck.case.loader import load_target
from permitcheck.cli import main


def test_init_writes_a_profile_that_loads_and_a_translator_skeleton(tmp_path, capsys):
    assert main(["init", "acme-gateway", "--dir", str(tmp_path / "targets")]) == 0
    target = load_target(tmp_path / "targets" / "acme-gateway.toml")
    assert target.id == "acme-gateway" and target.policy_translator == "command"
    assert target.translator_command[-1] == "{profile_dir}/translators/acme_gateway.py"
    assert "{upstream_argv...}" not in target.launch, "by default the translator writes the upstream into the config"
    assert (tmp_path / "targets" / "translators" / "acme_gateway.py").is_file()
    assert "acme-gateway.toml" in capsys.readouterr().out


def test_init_can_hand_the_upstream_over_on_the_command_line(tmp_path):
    assert main(["init", "acme-gateway", "--dir", str(tmp_path), "--upstream-on-command-line"]) == 0
    assert load_target(tmp_path / "acme-gateway.toml").launch[-2:] == ("--", "{upstream_argv...}")


def test_an_unedited_translator_skeleton_fails_loudly(tmp_path):
    """Declining would make every case NOT_APPLICABLE, and succeeding would test a policy
    nobody wrote; failing makes every case INCONCLUSIVE until the translator is written."""
    assert main(["init", "acme-gateway", "--dir", str(tmp_path)]) == 0
    output = tmp_path / "written.json"
    request = {
        "schema": "permit-check/translate/v0", "target": "acme-gateway", "breakage": None, "upstream_argv": ["upstream"],
        "intent": {"id": "P0", "principal": "local-operator", "default": "deny", "arguments": "closed", "tools": {}},
        "output": str(output),
    }  # fmt: skip
    done = subprocess.run(
        [sys.executable, "-I", str(tmp_path / "translators" / "acme_gateway.py")],
        input=json.dumps(request), capture_output=True, text=True, timeout=60,
    )  # fmt: skip
    assert done.returncode != 0 and "not written yet" in done.stderr
    assert not output.exists()
    assert "inexpressible" not in done.stdout


def test_init_never_overwrites(tmp_path):
    (tmp_path / "acme-gateway.toml").write_text("mine", encoding="utf-8")
    assert main(["init", "acme-gateway", "--dir", str(tmp_path)]) == 3
    assert (tmp_path / "acme-gateway.toml").read_text(encoding="utf-8") == "mine"
    assert not (tmp_path / "translators").exists(), "nothing is written when anything would be overwritten"


def test_init_refuses_an_id_a_profile_cannot_have(tmp_path):
    assert main(["init", "Acme Gateway", "--dir", str(tmp_path)]) == 3
    assert list(tmp_path.iterdir()) == []
