"""Secrets are found by format or by name, described without their content, and removed."""

from __future__ import annotations

import json
import time

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from permitlayer_platform.redact import describe_value, find_secrets, is_reference, is_secret_name, redact, redact_args, redact_obj

# Built at run time so that no scanner mistakes this file for a leak.
GITHUB = "ghp_" + "a1B2" * 9
AWS = "AKIA" + "ABCDEFGHIJKLMNOP"
SLACK = "xoxb-" + "1234567890-abcdefghij"
ANTHROPIC = "sk-ant-" + "api03-" + "Zx9" * 12
JWT = "eyJhbGciOiJIUzI1NiJ9" + "." + "eyJzdWIiOiIxMjM0NTY3ODkwIn0" + "." + "dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1gFWFOEjXk"
PEM = "-----BEGIN RSA PRIVATE KEY-----\n" + "MIIEowIBAAKCAQEA" * 4 + "\n-----END RSA PRIVATE KEY-----"


@pytest.mark.parametrize(
    ("secret", "kind"),
    [(GITHUB, "GitHub token"), (AWS, "AWS access key ID"), (SLACK, "Slack token"), (ANTHROPIC, "Anthropic API key"), (JWT, "JWT"), (PEM, "private key")],
)
def test_known_formats_are_found_and_removed(secret, kind):
    text = f"before {secret} after"
    (match,) = find_secrets(text)
    assert (match.kind, match.certain) == (kind, True)
    cleaned = redact(text)
    assert secret not in cleaned and cleaned.startswith("before [redacted ") and cleaned.endswith(" after")
    assert not any(secret[i : i + 8] in cleaned for i in range(4, len(secret) - 8))


def test_a_password_in_a_url_and_a_bearer_header():
    assert redact("postgres://app:hunter22x@db:5432/x") == "postgres://app:[redacted password in a URL, 9 chars]@db:5432/x"
    assert "abcdef0123456789xyz" not in redact("Authorization: Bearer abcdef0123456789xyz")


def test_assignments_are_judged_by_name_and_by_value():
    for assigned in ("db_password = 'Tr0ub4dor&3x'", 'password: "Tr0ub4dor&3x"', '{"password": "Tr0ub4dor&3x"}', "DB_PASSWORD=Tr0ub4dor&3x", "export APP_SECRET=Tr0ub4dor&3x"):
        assert "Tr0ub4dor" not in redact(assigned) and "3x" not in redact(assigned), assigned
    assert redact("https://x.example/?token=q8fj2kd9x7&page=2") == "https://x.example/?token=[redacted secret assignment, 10 chars]&page=2"
    for harmless in ("token = get_token()", "password: string", "api_key = os.environ['KEY']", "secret=${SECRET}", "token: <your-token>", "max_tokens = 4096"):
        assert redact(harmless) == harmless, harmless


def test_references_are_not_secrets():
    for text in ("${GITHUB_TOKEN}", "${env:TOKEN}", "${input:api-key}", "$TOKEN", "%TOKEN%", "{{ token }}", "<token>"):
        assert is_reference(text), text
    assert not is_reference(GITHUB)


def test_secret_names_are_matched_by_word():
    for name in ("GITHUB_TOKEN", "apiKey", "X-Api-Key", "clientSecret", "DB_PASSWORD", "Authorization", "PAT"):
        assert is_secret_name(name), name
    for name in ("PATH", "author", "MAX_TOKENIZER", "keyboard", "compass", "path"):
        assert not is_secret_name(name), name


def test_values_are_described_without_being_kept():
    assert describe_value("GITHUB_TOKEN", GITHUB).as_dict() == {"given_as": "literal", "secret_kind": "GitHub token", "length": 40}
    assert describe_value("GITHUB_TOKEN", "${GITHUB_TOKEN}").given_as == "reference"
    assert describe_value("Authorization", "Bearer ${TOKEN}").given_as == "reference"
    assert describe_value("API_KEY", "your-api-key").given_as == "placeholder"
    assert describe_value("API_KEY", "q8fj2kd9").secret_kind == "credential"
    assert describe_value("PORT", "3000").as_dict() == {"given_as": "literal", "secret_kind": None, "length": 4}
    assert describe_value("SESSION_TIMEOUT", "3600").secret_kind is None
    assert describe_value("TOKEN_FILE", "/run/secrets/token").secret_kind is None


def test_objects_are_redacted_by_key_and_by_content():
    cleaned = redact_obj({"headers": {"Authorization": "abc123def456", "Accept": "json"}, "args": ["--x", GITHUB], "n": 3, "ok": None})
    assert cleaned["headers"] == {"Authorization": "[redacted value, 12 chars]", "Accept": "json"}
    assert GITHUB not in json.dumps(cleaned) and cleaned["n"] == 3 and cleaned["ok"] is None


def test_arguments_with_secrets():
    assert redact_args(["-y", "server", "--api-key", "q8fj2kd9x", "--port", "80"]) == ["-y", "server", "--api-key", "[redacted credential, 9 chars]", "--port", "80"]
    assert redact_args(["--token=q8fj2kd9x"]) == ["--token=[redacted credential, 9 chars]"]
    assert redact_args(["--token", "${TOKEN}"]) == ["--token", "${TOKEN}"]


@settings(max_examples=300, deadline=None)
@given(st.text(max_size=300))
def test_redaction_is_total_and_stable(text):
    once = redact(text)
    assert redact(once) == once


def test_hostile_input_stays_fast():
    started = time.perf_counter()
    for text in ("a" * 200_000, "token=" * 40_000, "eyJ" + "A" * 200_000, "-----BEGIN PRIVATE KEY-----" * 5_000, "x://" + "a:" * 80_000, "password " * 30_000):
        redact(text)
    assert time.perf_counter() - started < 10
