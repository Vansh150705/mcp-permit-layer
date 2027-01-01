# Capability assessment

What the repository could actually do before the platform work started, checked
at commit `77b3893` on 2026-12-24. Current status per module is in
[`ARCHITECTURE.md`](ARCHITECTURE.md#status); this page is the starting point
and is not updated.

## How it was checked

The documentation, the workflows, the reference gateway and most of the runner,
evidence and oracle code were read. The tap, the canary, the decoder models and
the report renderers were checked through their tests only. The whole test suite
was run on Windows 11, CPython 3.12.5:

| Suite | Tests | Result |
|---|---|---|
| `tests/unit` | 779 | pass |
| `tests/independence` | 81 | pass |
| `tests/integration` | 116 | pass |
| `tests/sdk_characterization` | 58 | pass |
| `tests/e2e` (real process trees, two calibrations, the full catalogue) | 79 | pass |

CI at that commit was **red on ubuntu-latest**: PV-01 calibrated INVALID over
HTTP. Two of the four runs before it had failed on windows-latest, each in a
different step. The causes were ordering races, not product defects: FC-12 was
already fixed (`c94795a`); the HTTP driver sent the next frame before a
notification had been accepted (`dac14e1`); a test read a log file between its
creation and its first write (`e50db79`).

Older figures in the documents (896 tests, commit `9144f90`, Linux outstanding)
describe earlier commits. They were not used as evidence here.

## Classes

1. Fully implemented and verified
2. Implemented, needs improvement
3. Partially implemented
4. Documented, not implemented
5. Missing

## Matrix

| Area | Capability | Class | Evidence and gap |
|---|---|---|---|
| Enforcement verification | Black-box, wire-level testing of a gateway: raw-byte tap, instrumented upstream, verdicts from evidence (L1 delivery, L2 execution, L3 effects, R response) | 1 | 71 cases, 19 target profiles, calibration on a null baseline and nine mutants |
| | Byte-level and structural fuzzing in supervised batches | 1 | `permit-check fuzz`, bulk variants |
| | Hash-chained evidence, manifests, re-derivable verdicts | 1 | `permit-check verify`, tamper tests |
| | Third-party gateways over stdio and Streamable HTTP, both protocol eras | 1 | FastMCP 4.2.6 recorded in both eras |
| | Reports: text, JSON, Markdown, JUnit, SARIF, HTML; a GitHub Action | 1 | rendered and tested; no history or comparison across runs |
| | Upstreams that are HTTP servers, `Origin` checks, `Mcp-Param-*`, token audience | 4 | ROADMAP section 2 |
| Protocol handling | Strict framing, strict JSON profile, modern envelope, fail-closed | 1 | reference gateway passes every applicable case |
| | A general MCP client (both eras, stdio and HTTP) | 3 | pieces exist inside the harness and the gateway; none can enumerate an arbitrary server |
| Policy and enforcement | Default-deny tool policy with closed arguments and path, string and integer rules | 2 | one principal, tools only, one flat document |
| | Agents or users, groups, environments, expiry, approvals, temporary grants, rate limits | 5 | |
| | Resources and prompts as policed surfaces | 4 | refused outright today |
| | Conflict detection, simulation, recommendation, versions | 5 | |
| | Gateway for real use: several servers, HTTP, legacy clients and upstreams | 4 | `permitlayer.gateway` is a reference for testing and says it is not to be deployed |
| | Tool pinning and rug-pull protection | 4 | ROADMAP section 3 |
| | Tamper-evident decision log | 1 | HMAC'd hash chain; one file per run, no search |
| Discovery | Client configuration parsing, inventory, duplicates, shadow servers | 5 | |
| Static analysis | Source, secrets, configuration | 5 | |
| Dynamic assessment | Testing MCP *servers* (the harness tests gateways) | 5 | |
| Tool intelligence | Risk classification, description and schema analysis, cross-server flows | 5 | deliberately excluded from PermitCheck ("No heuristics") |
| Agentic testing | Prompt injection, poisoning, shadowing, delegation scenarios | 5 | listed as "Not planned" for PermitCheck |
| Identity | OAuth posture, token inspection, credential handling, agent identity | 5 | |
| Supply chain | Component inventory, advisories, typosquatting, install scripts, SBOM, drift | 5 | the repository's own locks are hash-pinned |
| Monitoring | Background collection, alerts, searchable events | 5 | |
| Platform | API, storage, jobs, users and roles, configuration | 5 | command line only |
| | Web interface | 5 | static HTML report only |
| AI assistance | Provider abstraction, budgets, evidence checks | 5 | |

## What this means

The hard, unusual part already exists: a way to **prove** whether an MCP
control works, judged from bytes rather than from the control's own account.
What is missing is everything around it: knowing which servers exist, what
they can do, what is wrong with them, a policy engine and gateway fit for
daily use, and somewhere to see and run all of it.

Two properties are worth protecting while adding that:

* PermitCheck's rule that a verdict comes only from evidence. Heuristic
  analysis is useful, but it must never be able to change one of its verdicts.
* The import boundaries that keep the instrument independent of what it
  measures (`tests/independence`).
