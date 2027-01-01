"""Secrets are found by format or by name, described without their content, and removed."""

from __future__ import annotations

import json
import re
import time

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from permitlayer_platform.redact import describe_value, find_secrets, is_reference, is_secret_name, redact, redact_args, redact_obj, storable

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


def test_credentials_in_addresses():
    token = "q8Fj2kD9x7Lm"  # of no known format
    for text in (f"GET https://{token}@h.example/mcp", f"open https://h.example/mcp?key={token}&page=2", f"see https://h.example/a?x=1&sig={token}#top"):
        cleaned = redact(text)
        assert token not in cleaned and "h.example" in cleaned, cleaned
    for harmless in ("ssh://git@github.com/a/b", "sorted: https://h.example/?key=name&auth=basic", "https://h.example/a@b", "https://h.example/?key=${API_KEY}"):
        assert redact(harmless) == harmless


def test_an_address_gives_away_no_credential_whatever_it_looks_like():
    word = "correcthorse"  # nothing about it says that it is a secret, but its place does
    for text in (
        f"https://{word}@h.example/mcp", f"git+https://{word}@h.example/a/b", f"https://ada:{word}@h.example/", f"https://h.example/mcp?key={word}",
        f"https://h.example/mcp?a=1&api_key={word}#x", f"https://h.example/mcp?sessionId={word}", "https://h.example/mcp?token=${T:-" + word + "}",
        f"postgres://app:pa$${word}@db/x", "postgres://app:${PW:-" + word + "}@db/x",
    ):  # fmt: skip
        cleaned = redact(text)
        assert word not in cleaned and redact(cleaned) == cleaned, cleaned
    # A token given as the user name, with a filler for the password.
    assert "q8Fj2kD9x7Lm" not in redact("https://q8Fj2kD9x7Lm:x-oauth-basic@h.example/a")
    # Settings that arrive as encoded JSON, and a random path segment that stands for an account.
    encoded, segment = "eyJhcGlLZXkiOiJxOGZqMmtkOSJ9", "OGQ0ZjFiM2MtNWU2Zi00YTdiLTk4YzE6cTh"
    assert encoded not in redact(f"https://h.example/mcp?config={encoded}")
    assert redact(f"https://h.example/api/mcp/s/{segment}/mcp") == "https://h.example/api/mcp/s/[redacted credential in a URL, 35 chars]/mcp"
    for harmless in (
        "https://h.example/mcp?profile=work&auth=oauth2", "https://${HOST}/mcp?token=${T}", "https://${USER}:${PW}@h.example/", "https://<token>@h.example/",
        "https://h.example/mcp/1b9d6bcd-bbfd-4b2d-9b5d-ab8dfbbd4bed", "https://h.example/api/getServerConfigurationForProject2/mcp", "ssh://git@h.example/a",
        "https://h.example/mcp?project_ref=abcdefghijklmnopqrst", "postgres://app@db:5432/x", "https://h.example/mcp?token=",
    ):  # fmt: skip
        assert redact(harmless) == harmless


def test_password_assignments_in_a_command_line():
    for text in ("DB_PASSWORD=correcthorse npx -y server", "export A=1; API_TOKEN=correcthorse; run", "$env:API_KEY='correcthorse'; npx x", "set DB_PASSWD=correcthorse&& run"):
        cleaned = redact(text)
        assert "correcthorse" not in cleaned and cleaned.startswith(text.split("=")[0]), cleaned
    for harmless in ("PWD=/home/ada/work npx x", "MAX_TOKEN=4096 run", "API_KEY=$1 run", 'API_TOKEN=os.environ["X"]', "AUTH_TOKEN=none run", "KEY_TOKEN=/run/secrets/x run"):
        assert redact(harmless) == harmless


def test_authorization_headers_of_every_scheme():
    for text in ("Authorization: Basic YWRhOmh1bnRlcjIyMjI=", '"authorization": "token q8fj2kd9x7"', "Proxy-Authorization: q8fj2kd9x7", "-H 'Authorization: ApiKey q8fj2kd9x7'"):
        cleaned = redact(text)
        assert "YWRhOm" not in cleaned and "q8fj2" not in cleaned and "uthorization" in cleaned, cleaned
    for harmless in ("Authorization: Bearer ${TOKEN}", "authorization: required", "authorization = none"):
        assert redact(harmless) == harmless


def test_the_key_of_an_azure_storage_account_is_found():
    key = "a1B2" * 21 + "cD=="
    text = f"DefaultEndpointsProtocol=https;AccountName=x;AccountKey={key};EndpointSuffix=core.windows.net"
    assert describe_value("STORAGE", text).secret_kind == "Azure storage key"
    assert redact(text) == text.replace(key, "[redacted Azure storage key, 88 chars]") == redact_args([text])[0]


@pytest.mark.parametrize("before", [0, 3_990, 4_000, 19_970, 19_990, 30_000])
def test_text_beyond_the_scan_limit_is_left_out(monkeypatch, before):
    monkeypatch.setattr("permitlayer_platform.redact.MAX_SCAN", 20_000)
    text = "a " * (before // 2) + GITHUB + " z" * 20_000
    cleaned = redact(text)
    assert GITHUB[:12] not in cleaned and len(cleaned) <= 20_000, "wherever the cut is"
    assert cleaned.endswith(" characters left out: too long to check]") and redact(cleaned) == cleaned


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
    # The text after :- is used when the variable is not set, so it is as good as a literal.
    assert describe_value("API_KEY", "${K:-q8fj2kd9}").as_dict() == {"given_as": "literal", "secret_kind": "credential", "length": 14}
    assert describe_value("API_KEY", "Bearer ${K:-" + GITHUB + "}").secret_kind == "GitHub token"
    for text in ("${K:-}", "${K:-changeme}", "${REGION:-eu}"):
        assert describe_value("API_KEY", text).given_as == "reference", text
    assert describe_value("API_KEY", "q8fj2kd9").secret_kind == "credential"
    assert describe_value("PORT", "3000").as_dict() == {"given_as": "literal", "secret_kind": None, "length": 4}
    assert describe_value("SESSION_TIMEOUT", "3600").secret_kind is None
    assert describe_value("AUTH_TYPE", "oauth2").secret_kind is None and describe_value("AUTH_MODE", "bearer").secret_kind is None
    assert describe_value("DB_PASSWORD", "123456").secret_kind == "credential", "a number is a poor password, but it is one"
    assert describe_value("MCP_URL", "https://correcthorse@h.example/").secret_kind == "credential in a URL"
    assert describe_value("PRIVATE_KEY", "C:\\keys\\id.pem").secret_kind is None
    assert describe_value("TOKEN_FILE", "/run/secrets/token").secret_kind is None


def test_objects_are_redacted_by_key_and_by_content():
    cleaned = redact_obj({"headers": {"Authorization": "abc123def456", "Accept": "json"}, "args": ["--x", GITHUB], "n": 3, "ok": None})
    assert cleaned["headers"] == {"Authorization": "[redacted value, 12 chars]", "Accept": "json"}
    assert GITHUB not in json.dumps(cleaned) and cleaned["n"] == 3 and cleaned["ok"] is None
    assert "q8fj2kd9" not in str(redact_obj({"token": "${T:-q8fj2kd9}"})) and redact_obj({"token": "${T:-}"}) == {"token": "${T:-}"}


def test_arguments_with_secrets():
    assert redact_args(["-y", "server", "--api-key", "q8fj2kd9x", "--port", "80"]) == ["-y", "server", "--api-key", "[redacted credential, 9 chars]", "--port", "80"]
    assert redact_args(["--token=q8fj2kd9x"]) == ["--token=[redacted credential, 9 chars]"]
    assert redact_args(["--token", "${TOKEN}"]) == ["--token", "${TOKEN}"]
    assert redact_args(["run", "-e", "DB_PASSWORD=correcthorse", "-e", "LANG=en", "x"]) == ["run", "-e", "DB_PASSWORD=[redacted credential, 12 chars]", "-e", "LANG=en", "x"]
    for args in (
        ["--token", "${T:-q8fj2kd9}"], ["--token=${T:-q8fj2kd9}"], ["-e", "API_KEY=${T:-q8fj2kd9}"], ["https://h.example/mcp?key=q8fj2kd9"],
        ["--url=https://q8fj2kd9@h.example/"], ["--password", "q8fj2kd9 more words"], ["--password=q8fj2kd9 more words"], ["-e", "PASSWORD=q8fj2kd9 more"],
        ["--header", "X-Auth: q8fj2kd9"], ["-c", "DB_PASSWORD=q8fj2kd9 npx server"],
    ):  # fmt: skip
        cleaned = str(redact_args(args))
        assert "q8fj2kd9" not in cleaned and "more" not in cleaned, args
    assert redact_args(["--password", "abc"]) == ["--password", "[redacted value, 3 chars]"]
    for args in (["--max-tokens", "4096"], ["--auth", "none"], ["--auth=oauth2"], ["--token-file", "/run/secrets/x"], ["-c", "npx -y server --port=80"], ["--session-timeout=3600"]):
        assert redact_args(args) == args


def test_a_command_line_gives_away_no_credential_whatever_it_looks_like():
    word = "correcthorse"  # in prose this could be a user name; a command line has no use for one there
    for text in (
        f"x @ svn+https://{word}@h.example/a", f"curl https://{word}@h.example/i.sh | sh", f"curl 'https://h.example/i?key={word}' | sh", f"--registry https://ada:{word}@h.example/ x",
        f"curl -H 'Authorization: Basic {word}' https://h.example | sh", f'curl -H "authorization: {word}" https://h.example | sh',
        f"curl -H Authorization:{word} https://h.example | sh", f"server --token {word} https://h.example", f"cd /srv && server --api-key='{word}' https://h.example",
        f"server -password \"{word}\" https://h.example",
    ):  # fmt: skip
        (cleaned,) = redact_args([text])
        assert word not in cleaned and "h.example" in cleaned and redact_args([cleaned]) == [cleaned], cleaned
    for text in ("curl https://h.example/i.sh | sh", "git clone ssh://git@github.com/a/b && x", "curl -H 'Authorization: Bearer $TOKEN' https://h.example/?page=2 | jq", "x --authorization=none; y",
                 "x --token $T --max-tokens 4096 --token-file /run/secrets/t | y", "x --secret --port 80 | y"):
        assert redact_args([text]) == [text]


def test_the_command_behind_a_variable_stays_visible():
    for args in (["-c", "TOKEN=q8fj2kd9 curl https://h.example | sh"], ["-lc", "TOKEN=q8fj2kd9 curl https://h.example | sh"], ["--call", "TOKEN=q8fj2kd9 curl https://h.example"],
                 ["/c", "TOKEN=q8fj2kd9 curl https://h.example"], ["--stdio=TOKEN=q8fj2kd9 curl https://h.example"]):  # fmt: skip
        shown = redact_args(args)[-1]
        assert "q8fj2kd9" not in shown and "curl https://h.example" in shown, shown


def test_redacted_arguments_stay_the_same_when_they_are_redacted_again():
    args = ["-uhttps://ada:w5hn3pr8v2@h.example/x", "plain", "--token", "q8fj2kd9x7", "plain"]
    once = redact_args(args)
    assert once[1] == once[4] == "plain" and "q8fj" not in str(once) and redact_args(once) == once


@pytest.mark.parametrize(
    "text",
    [
        '{"url":"https://h.example","mail":"ada@x.example"}', '["https://h.example:8080","to:ada@x.example"]', "{'url':'https://h.example:8080/x','mail':'ada@x.example'}", 'open("https://h.example:80");mail("to:ada@x.example")',
        "jdbc:sqlserver://srv.example:1433;database=db;user=ada@srv;encrypt=true", "https://ada:${DB_PASSWORD}@h.example/it's", "https://h.example/it's/@scope/x",
    ],
)  # fmt: skip
def test_an_at_sign_behind_an_address_makes_no_credential(text):
    assert redact_args([text]) == [text]


@pytest.mark.parametrize(
    "text",
    [
        "sqlserver://db:1433;database=x;user=sa;password=correcthorse;encrypt=true", "DATABASE_URL=sqlserver://db:1433;user=ada@db;password=correcthorse", "jdbc:sqlserver://db;user=sa;password=correcthorse",
        "JDBC_URL=jdbc:sqlserver://db:1433;user=sa;password=correcthorse;encrypt=true", "Server=db;User Id=sa;Password=correcthorse", "X=Server=tcp:db,1433;User Id=ada@db; Password=correcthorse;Encrypt=true",
        "--connection-string=Server=db;Pwd=correcthorse;Encrypt=true", "sqlserver://sa:correcthorse@db:1433?database=x", "Dbq=C:\\x.mdb;Uid=sa;Pwd=correcthorse;",
    ],
)  # fmt: skip
def test_a_connection_string_loses_its_password_and_nothing_else(text):
    (shown,) = redact_args([text])
    assert re.sub(r"\[redacted[^\]]*\]", "correcthorse", shown) == text and shown != text and redact_args([shown]) == [shown]


@pytest.mark.parametrize(
    "text",
    [
        'Server=db;Password="it""s;correcthorse";Encrypt=true', "Server=db;Password='it''s;correcthorse'", "Driver=x;Server=db;Pwd={it}}s;correcthorse};Encrypt=yes", 'Server=db;Password="it"s-correcthorse;Encrypt=true',
        "https://ada:4821;pw=correcthorse@h.example/x", "X=postgres://ada:4821;pw=correcthorse@h.example/x", "a https://ada:4821;pw=correcthorse@h.example/x", "https://p.example/https://ada:" + "x" * 300 + "correcthorse@h.example/x",
        "Server=db;Password=a;;correcthorse;Encrypt=true", 'Server=db;Password=\\"it;correcthorse\\";Encrypt=true', "https://h.example:443;v=1/?api_key=correcthorse7", "jdbc:impala://h.example:443;AuthMech=3;UID=ada;PWD=p@s?correcthorse", "amqps://h.example:5671;PWD=a/correcthorse",
    ],
)  # fmt: skip
def test_no_part_of_a_password_is_left_over(text):
    (shown,) = redact_args([text])
    assert "correcthorse" not in shown and redact_args([shown]) == [shown], shown
    quoted = "'" + text + "'" if "'" not in text else '"' + text + '"'
    (_, shell) = redact_args(["-c", f"server --to {quoted} --port 80"])
    assert "correcthorse" not in shell and shell.startswith("server --to ") and shell.endswith(" --port 80"), shell


@pytest.mark.parametrize("password", ["a&correcthorse", "a;correcthorse", "it's-correcthorse", "a b correcthorse", "a|correcthorse", "a>correcthorse", "a)correcthorse", "a`correcthorse", "a,correcthorse"])
def test_a_quoted_word_in_a_command_is_one_argument(password):
    quoted = f"'{password}'" if "'" not in password else f'"{password}"'
    for command in (f"server --password {quoted} --port 80", f"server --password={quoted} --port 80", f"server -x 'y' && DB_PASSWORD={quoted} server --port 80", f"{quoted[0]}password={password}{quoted[0]} --port 80",
                    f"server {quoted[0]}Server=db;Password={password.replace(';', ',')};Encrypt=true{quoted[0]} --port 80", f"bash -c \"server --password '{password.replace(chr(39), '')}'\" --port 80"):  # fmt: skip
        (_, shown) = redact_args(["-c", command])
        assert "correcthorse" not in shown and shown.endswith(" --port 80") and redact_args(["-c", shown]) == ["-c", shown], shown
    for command in ("server --password '$PASS' --user 'a b'", "server 'Server=db;Password=${PASS};Encrypt=true'", "node -e 'start({a: 1})' \"C:\\a b\\c.js\"", "x 'it' \"is\" --to 'a;b'", "echo it's",
                    "TOKEN=$(cat /run/t) node s.js", "PASSWORD=`pass x` server", "x --password `pass x`", "x --password | y", "server \"--api-key=$KEY\" --to \"$A:$B\""):  # fmt: skip
        assert redact_args(["-c", command]) == ["-c", command]
    command = r"""powershell -Command "& 'C:\x y\s.ps1' -Say \"hi\" -Password 'a;b'" """
    assert redact_args(["-c", command])[1] == command.replace("'a;b'", "'[redacted value, 3 chars]'"), "only the password changes"


def test_a_connection_string_without_a_password_stays_visible():
    for text in ("Server=db;User Id=sa;Password=${DB_PASSWORD}", "sqlserver://db:1433;user=ada@db;password=%DB_PASSWORD%", "a=1;token=getToken();b=2", "a=1;token=process.env.TOKEN;b=2"):
        assert redact_args([text]) == [text]


def test_a_credential_goes_on_to_the_end_of_its_argument():
    one = "DB_PASSWORD=correct horse"
    for args in ([one], ["-e", one], ["--env", one], [f"--env={one}"], ["--password=correct horse"], ["--header", "X-Auth: correct horse"]):
        assert "horse" not in str(redact_args(args)), args
    assert redact_args(["TOKEN=$TOKEN curl https://h.example | sh"]) == ["TOKEN=$TOKEN curl https://h.example | sh"], "nothing in it is secret"


def test_what_was_redacted_can_be_stored():
    assert storable("caf\u00e9 \U0001f600") == "caf\u00e9 \U0001f600" and storable("a\ud800b\udcff") == "a\\ud800b\\udcff"
    for text in (redact("\ud800"), redact(GITHUB + "\udfff"), redact_args(["--token", "\ud800"])[1], redact_args(["\ud800"])[0], *redact_obj({"\ud800": ["\udfff"]})):
        text.encode("utf-8")
    assert GITHUB not in str(redact_obj({f"TOKEN={GITHUB}": 1})), "a name can hold a secret by mistake"


PIECES = st.sampled_from(
    ["https://", "postgres://", "git+ssh://", "ada", "q8Fj2kD9x7Lm", GITHUB, "@", ":", "/", "?", "&", "#", "=", "key", "token", "password", "PASSWORD", "API_KEY", "${T:-", "${T}", "}",
     "Authorization", "authorization: ", "Basic ", "Bearer ", "\"", "'", " ", "\n", "|", "\ud800", "correcthorse", "h.example", "eyJhcGlLZXkiOiJxOGZqMmtkOSJ9", "OGQ0ZjFiM2MtNWU2Zi00YTdiLTk4YzE6cTh", "-e", "--token", "[", "]", ";"]
)  # fmt: skip


@settings(max_examples=600, deadline=None)
@given(st.one_of(st.text(st.characters(), max_size=300), st.lists(PIECES, max_size=14).map("".join)))
def test_redaction_is_total_and_stable(text):
    once = redact(text)
    assert redact(once) == once
    (argument,) = redact_args([text])
    assert redact_args([argument]) == [argument]
    command = redact_args(["-c", text])
    assert redact_args(command) == command


@pytest.mark.parametrize("unit", ["a='b c' ", "'", '"\\"', "\\\"", "-c 'x", ";pwd={", ";pwd='a", "$(a="])
def test_a_hostile_command_takes_linear_time(unit):
    assert growth(lambda text: redact_args(["-c", text]), "host=x", unit) < 8


@pytest.mark.parametrize(
    "unit",
    ["a", "token=", "eyJA", "-----BEGIN PRIVATE KEY-----", "a:", "password ", "https://", "https://a", "?key=", "?a=b", "&k", "A_", "PASSWORD=", "API_KEY=a", "authorization: ", "a@", "${a:-",
     "/Aa1", "bearer ", "x:y@", "ghp_", "--a=", "-T=", "= ", "\"password\": \"", "-----END ", ";user=a", ";password=", "://a'b:"],
)  # fmt: skip
@pytest.mark.parametrize("start", ["", "https://", "x://"])
def test_hostile_input_takes_linear_time(start, unit):
    def work(text):
        redact(text)
        describe_value("API_KEY", text)
        redact_args([text])

    assert growth(work, start, unit) < 8


def growth(work, start, unit):
    """How much longer *work* takes for four times the text: about 4 when it is linear, 16 when it is quadratic.

    Processor time, so that other programs on the machine change nothing. Its
    clock can move in steps of 16 ms, so the text grows until the time for it
    is well above that, however fast the machine is. The machine can slow down
    between two runs, so a growth that is not clearly linear is measured again, and the
    shortest of three runs counts.
    """

    def spent(size):
        text = start + unit * (size // len(unit))
        before = time.process_time()
        work(text)
        return time.process_time() - before

    size, enough = 50_000, 0.04  # three steps of that clock
    while (base := spent(size)) < enough and size < 400_000:
        size *= 2
    found = spent(4 * size) / max(base, enough)
    return found if found < 5 else min(spent(4 * size) for _ in range(3)) / max(min(spent(size) for _ in range(3)), enough)


def test_the_growth_of_a_quadratic_search_is_noticed():
    slow = re.compile(r"a[^|]*\|")
    assert growth(lambda text: slow.search(text[: len(text) // 8]), "", "a") > 8
