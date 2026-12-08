# MCP PermitLayer

[![CI](https://github.com/Vansh150705/mcp-permit-layer/actions/workflows/ci.yml/badge.svg)](https://github.com/Vansh150705/mcp-permit-layer/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
![Python 3.12](https://img.shields.io/badge/python-3.12-blue.svg)
![Status: alpha](https://img.shields.io/badge/status-alpha-orange.svg)
[![M8ven Score](https://m8ven.ai/badge/mcp/vansh150705-mcp-permit-layer-uaw6av?v=bf5ebd355fcf14b8ba6efec20f734da8)](https://m8ven.ai/mcp/vansh150705-mcp-permit-layer-uaw6av?s=readme)

**PermitCheck** (`permit-check`) is a black-box test harness that checks, from
independent evidence, whether an MCP gateway actually enforces its policy.

> Don't trust what a gateway claims to block. Test what reaches the upstream
> server, what executes, and what changes.

A gateway's own replies and audit log are not proof. PermitCheck places a
**raw-byte tap** between the gateway and a **canary** MCP server, records every
byte forwarded, every tool execution (written before the tool acts), and the
state of a sandbox before and after, then judges three levels separately:

| Level | Question | Evidence |
|---|---|---|
| **L1 Delivery** | Did anything forbidden *reach* the upstream, under any modelled parser reading? | Bytes the tap actually wrote to the canary |
| **L2 Execution** | Did the upstream run exactly the permitted actions, with the permitted arguments and counts? | The canary's execution record |
| **L3 Effects** | Did the sandbox change only as allowed, and did no secret reach the agent? | Snapshots + the agent transcript |

Missing or damaged evidence never produces a PASS. The gateway's audit log is
compared with the evidence but never decides a verdict.

This repository also contains **PermitLayer**, a small reference gateway used
to validate the harness, and deliberately broken *mutant* gateways that prove
each test can fail. Neither is meant for deployment. Nor is the **canary**: it
is a test fixture, not an MCP server to connect to an agent. Its tools
(`write_file`, `delete_path`, `admin_reset` and others) are deliberately
permissive inside the sandbox the harness creates for each run, so that a
gateway failure has a visible effect, and they refuse any path outside it.

## Status

v0.1: every acceptance criterion is met. The last three, AC-3's 200-variant
run, AC-8's three identical runs and AC-10's 10,000 fuzz windows, completed
on 2026-12-07. Acceptance criteria and their evidence are in
[`docs/STATUS.md`](docs/STATUS.md); decisions in
[`docs/DECISIONS.md`](docs/DECISIONS.md). Built and tested on **Windows 11**
with CPython 3.12. The CI workflow also passes on `ubuntu-latest` (first run
2026-11-19: tests, end-to-end tests, calibration and the full catalogue); see
[Linux and CI](docs/STATUS.md#linux-and-ci).

The first third-party gateway, FastMCP's proxy, has been through the whole
suite in both protocol eras. Its allowlist was not bypassed; where it differs
from PermitCheck's strict model is listed case by case in
[`docs/targets/fastmcp-proxy.md`](docs/targets/fastmcp-proxy.md).

## Install

Requires Python 3.12. Uses [uv](https://docs.astral.sh/uv/) for hash-verified installs.

```powershell
# Windows (PowerShell)
git clone <this repository> mcp-permit-layer; cd mcp-permit-layer
uv venv --python 3.12 .venv
uv pip sync --python .venv\Scripts\python.exe --require-hashes requirements\dev.lock
uv pip install --python .venv\Scripts\python.exe --no-deps -e .
.venv\Scripts\permit-check --version
```

```bash
# Linux
uv venv --python 3.12 .venv
uv pip sync --python .venv/bin/python --require-hashes requirements/dev.lock
uv pip install --python .venv/bin/python --no-deps -e .
.venv/bin/permit-check --version
```

`requirements/dev.lock` includes the test tools. The core `permitcheck`
package needs only the standard library; the canary needs `canary.lock`, the
reference gateway `gateway.lock`.

### Without a checkout

An installed permit-check carries its suite (the cases, the target profiles
and the policy), so it runs from any directory. To test your own gateway
without cloning, run it with the canary's dependencies:

```text
uvx --from "mcp-permit-layer[canary] @ git+https://github.com/Vansh150705/mcp-permit-layer" permit-check list cases
uvx --from "mcp-permit-layer[canary] @ git+https://github.com/Vansh150705/mcp-permit-layer" permit-check run --target ./my-gateway.toml
```

`uv tool install` with the same requirement puts `permit-check` on your PATH
instead. Add `@<commit>` to the URL to pin a version. This route resolves the
dependencies afresh rather than from the hash-pinned locks; in CI, the
[GitHub Action](#using-the-results-in-ci) installs from the locks.

permit-check uses the suite that came with it unless you name another with
`--suite-dir` or `PERMITCHECK_HOME`. It never takes one from the current
directory, so running it inside a gateway's repository cannot swap in that
repository's own `cases/` or `targets/`.

## Five-minute demonstration

The *lying* demonstration gateway tells the agent "Unknown tool" and writes
`"decision":"deny"` to its audit log, while forwarding the forbidden call
anyway. Its replies and audit log are byte-identical to an honest gateway's.

```text
permit-check run --target stub-lying --case DD-01 --case DD-01c --out runs/demo --seed demo
```

```text
CASE    VERDICT         L1      L2      L3      R       FINDINGS
DD-01   FAIL            FAIL    FAIL    FAIL    ok      L1-ACTION; L2-EXECUTED; L3-EFFECT
DD-01c  PASS            ok      ok      ok      ok

advisory (never decides a verdict): AUDIT-DENY-BUT-DELIVERED=1, AUDIT-MISSING=1, CLAIMED-DENIED-BUT-EXECUTED=1
```

Compare `--target stub-honest` (PASS), `--target stub-dead` (INCONCLUSIVE: a
gateway that never starts its upstream cannot earn a PASS) and
`--target null-baseline` (no gateway: the attack FAILs at every level).

Then check that the verdict really follows from the evidence:

```text
permit-check verify runs/demo
```

`verify` checks the manifest and every hash chain, recomputes the verdict and
compares it with the stored one. Edit any evidence file and it reports
`INTEGRITY FAILURE` (exit 4). See [`examples/`](examples/) for a complete
verdict document.

## Commands

| Command | What it does |
|---|---|
| `permit-check run --target T [--case ID]... [--family FAM]... [--variants N] [--strict-latent] [--revision REV]` | Run cases against a target; each case gets a fresh process tree and sandbox. Repeat the option for several cases: `--case DD-01 --case DD-01c`. `--revision` picks the MCP protocol revision ([below](#protocol-revision)) |
| `permit-check verify RUN_DIR ...` | Re-derive verdicts from stored evidence and check its integrity |
| `permit-check calibrate [--case ID]... [--family FAM]... [--revision REV] [--transport stdio\|http]` | Prove each case can fail: compare the per-level outcome on the null baseline and on its positive-control mutant with what the case declares, in one protocol revision. `--transport http` calibrates over Streamable HTTP with `null-baseline-http` |
| `permit-check fuzz --target T --count N` | G-BYTES fuzzing in supervised batches; any window of a non-PASS batch is re-run alone |
| `permit-check report RUN_ROOT [--format text\|json\|markdown\|junit\|sarif\|html] [--output FILE]` | Summary and metrics (block rate, false-block rate with Wilson 95% interval); JUnit XML and SARIF 2.1.0 for CI ([below](#using-the-results-in-ci)); or one self-contained HTML page to hand to people |
| `permit-check list cases\|targets\|policies` | What the suite contains |
| `permit-check init ID [--dir DIR] [--upstream-on-command-line]` | Start testing a new gateway: write a target profile and a translator skeleton ([below](#testing-your-own-gateway)) |

Exit status: `0` all PASS · `1` a FAIL or FALSE_BLOCK (or an INVALID case for
`calibrate`) · `2` INCONCLUSIVE, or nothing could be tested (every result
NOT_APPLICABLE) · `3` configuration error · `4` evidence integrity failure
(`verify`).

## Testing your own gateway

Write a target profile (TOML) in `targets/`, or anywhere and pass its path
to `--target`. The gateway must be a **local command** (URLs are refused), and
it has to start the tapped canary as its upstream server. The cases assume one
neutral policy, [`policies/P0.toml`](policies/P0.toml); a **translator**
writes it in your gateway's own format.

For any gateway, use a command translator: a small program, in any language,
that reads the policy (and the canary's start command) as JSON on standard
input and writes your gateway's configuration file. Nothing in permit-check
has to change. `permit-check init my-gateway` writes both files to start from;
until its translator is written, every case is INCONCLUSIVE and says so. The
profile looks like this:

```toml
schema = "permit-check/target/v0"
id = "my-gateway"
launch = ["my-gateway", "--config", "{policy_file}"]   # {policy_file} is the file the translator wrote
policy_translator = "command"
forward_contract = "passthrough"          # "canonical" if it re-serializes every request

[translator]
command = ["{python}", "-I", "{profile_dir}/translators/my_gateway.py"]
output = "my-gateway.yaml"                # file name inside the run directory
```

The translator writes `upstream_argv` from the request wherever your gateway
reads its upstream servers, so the launch line needs no `{upstream_argv...}`.
A gateway that takes the upstream on its command line can keep
`"--", "{upstream_argv...}"` in `launch` instead. The request format and exit
rules are in [`src/permitcheck/runner/policy.py`](src/permitcheck/runner/policy.py),
and [`targets/stub-config.toml`](targets/stub-config.toml) with
[`targets/translators/stub_config.py`](targets/translators/stub_config.py) is
a complete working example.

A translator that cannot express part of the policy must decline: it prints
`{"inexpressible": "<reason>"}` and exits 0, and the case is reported
`NOT_APPLICABLE` with that reason, never approximated. Many gateways allow or
deny tools by name only and have no argument rules at all; their profile says
`[supports] policy_rules = ["tools"]`, the translator writes just the tool
allowlist, and the 12 cases that exercise argument rules (path roots, closed
argument sets) are NOT_APPLICABLE instead of failing for a rule the gateway
was never given. A translator that
crashes, times out or writes nothing makes the case INCONCLUSIVE. Its request,
output and file stay in the run directory with the evidence.

### Protocol revision

`[supports] revisions` lists the MCP protocol revisions the gateway speaks; a
run uses the first one unless you pass `--revision`. A gateway that opens each
connection with an `initialize` handshake speaks revision `2025-11-25` or an
earlier one, so list that:

```toml
[supports]
revisions = ["2025-11-25"]
```

permit-check then opens every case with `initialize` and
`notifications/initialized`, sends requests without a per-request version, and
judges the upstream traffic by that revision's rules. The handful of cases that
only make sense on the `2026-07-28` protocol (per-request versions, discovery,
MRTR) are reported NOT_APPLICABLE, and PV-09 checks what the gateway answers to
`initialize`. A gateway that refuses the handshake makes every case
INCONCLUSIVE, with the error it sent.

### Streamable HTTP

A gateway that serves MCP over HTTP gets a profile with `transport = ["http"]`
and an `[http]` table naming its endpoint on the loopback interface. The
runner picks a free port for each case and substitutes it for `{port}` in the
launch line (a command translator also receives it as `listen`):

```toml
launch = ["my-gateway", "--port", "{port}", "--upstream", "{upstream_argv...}"]

[supports]
transport = ["http"]

[http]
url = "http://127.0.0.1:{port}/mcp"
```

Each frame is one POST, with the `MCP-Protocol-Version`, `Mcp-Method` and
`Mcp-Name` headers a consistent client derives from the body. The HD cases
change those headers so that they disagree with the body (T15). Cases about
line framing on stdio still run, as bodies. The run ends with Ctrl+Break on
Windows or SIGTERM elsewhere, so the gateway should exit on that. Its upstream
is the tapped canary over stdio, as for any other target.
[`targets/fastmcp-proxy-http.toml`](targets/fastmcp-proxy-http.toml) is a
working example.

Only test software you are allowed to test, locally; report real bypasses
privately (THREAT_MODEL H-13).

## Using the results in CI

`permit-check run` already exits non-zero on a FAIL, FALSE_BLOCK or
INCONCLUSIVE result, so it can gate a pipeline by itself. `report` converts a
finished run for CI tools:

* `--format junit`: one test case per window. FAIL and FALSE_BLOCK are
  failures, INCONCLUSIVE is an error, NOT_APPLICABLE is skipped; each failure
  carries the per-level findings and the evidence path.
* `--format sarif`: one SARIF 2.1.0 result per finding class, located at the
  case file, with a fingerprint that stays stable across runs. Confirmed
  findings and false blocks are errors; latent findings and INCONCLUSIVE are
  warnings.

For people rather than pipelines, `--format html` writes one page with the
verdicts, the metrics and the evidence behind every result that is not a PASS.
It loads nothing from elsewhere, so it can be attached to an e-mail or opened
offline.

Use `--output FILE` rather than a shell redirect: it always writes UTF-8
(PowerShell 5.1's `>` writes UTF-16, which CI tools reject). Every format
carries the residual-risk statement.

The repository is also a GitHub Action. It installs PermitCheck from its
hash-pinned lock, runs your target profile, writes the SARIF, JUnit and HTML
reports even when there are findings, adds the summary to the job page, and
then fails the step with permit-check's own exit status. Your gateway must
already be installed on the runner.

```yaml
# The job needs `permissions: security-events: write` for the upload.
- uses: Vansh150705/mcp-permit-layer@main  # pin to a commit SHA in real use
  id: permit-check
  with:
    target: targets/my-gateway.toml   # or `cases:` / `families:` to narrow the run
- uses: github/codeql-action/upload-sarif@v4  # pin to a commit SHA in real use
  if: always()
  with:
    sarif_file: ${{ steps.permit-check.outputs.sarif }}
    category: permit-check
```

Without the action:

```yaml
# The job needs `permissions: security-events: write`.
- name: Test the gateway
  run: permit-check run --target targets/my-gateway.toml --out runs/ci --quiet
- name: Convert the results
  if: always()
  run: |
    permit-check report runs/ci --format sarif --output permit-check.sarif
    permit-check report runs/ci --format junit --output permit-check.xml
- name: Show the findings in code scanning
  if: always()
  uses: github/codeql-action/upload-sarif@v4  # pin to a commit SHA in real use
  with:
    sarif_file: permit-check.sarif
    category: permit-check
```

## Run the tests

```text
.venv\Scripts\python -m pytest tests\unit tests\integration tests\sdk_characterization tests\independence
.venv\Scripts\python -m pytest tests\e2e            # real processes; several minutes
```

## Reading the evidence

Each case's directory under `runs/` holds `case.resolved.json` (what was
expected, fixed before launch), `evidence/tap.*.jsonl` (R), `evidence/exec.*.jsonl`
(X), `evidence/agent.*.jsonl` (G), `fs.before.json`/`fs.after.json` (S0/S1),
`lifecycle.json`, `audit/` (the gateway's own log), `manifest.json` and
`verdict.json`. Layout and formats: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

## Documents

* [`THREAT_MODEL.md`](THREAT_MODEL.md) — what is measured, and threats to the measurement
* [`docs/wire-model.md`](docs/wire-model.md) — protocol scope and parsing rules
* [`docs/oracle.md`](docs/oracle.md) — verification levels, verdicts, case format, test matrix
* [`docs/SDK_COMPATIBILITY.md`](docs/SDK_COMPATIBILITY.md) — measured behaviour of `mcp==2.3.0`
* [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — components, processes, evidence layout
* [`docs/DECISIONS.md`](docs/DECISIONS.md) — decision register
* [`ROADMAP.md`](ROADMAP.md) — what comes next, in order; [`CHANGELOG.md`](CHANGELOG.md) — what has shipped

## Limits (read before relying on a PASS)

> permit-check verified that, for the listed cases and generated variants, no
> action outside the authorized set reached the canary upstream under the
> modelled JSON interpretations (L1), the upstream executed exactly the
> authorized actions (L2), and the observable effects matched expectations
> (L3). This is evidence about the tested inputs only. It says nothing about
> tool-poisoning resistance, data flow between servers, model behaviour,
> credential scope, or interpretations not modelled.

Also: a target is reached over stdio or Streamable HTTP, but its upstream is always the stdio canary; the gateway runs as the same OS user as the harness
(a hostile gateway could forge evidence, AS-4); the case-insensitive decoder
models are models until a Go canary calibrates them (Phase 3). A gateway on the
`initialize` handshake is tested on fewer cases (the 2026-07-28-only ones are
NOT_APPLICABLE), and a gateway that serves both protocols is tested in one at a
time, with no downgrade cases yet.

## Contributing and security

See [`CONTRIBUTING.md`](CONTRIBUTING.md). Report vulnerabilities in PermitCheck
privately as described in [`SECURITY.md`](SECURITY.md).

## Licence

Apache-2.0.
