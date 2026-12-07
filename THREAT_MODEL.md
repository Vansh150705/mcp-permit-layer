# MCP PermitLayer: Threat Model

| | |
|---|---|
| Status | **v0.1 implemented.** The measurement system and the reference gateway described here exist in `src/` and are tested; see [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) and the decision register [`docs/DECISIONS.md`](docs/DECISIONS.md). |
| Version | 0.1, 2026-11-07; revised 2026-11-16 (Phase 1A SDK findings); 2026-11-17 (Phase 1B false-PASS fixes and v0.1 implementation) |
| Protocol baseline | MCP specification revision **2026-07-28** (pages accessed 2026-11-07) |
| Companion documents | [`docs/oracle.md`](docs/oracle.md) covers verification logic, case format, the test matrix and acceptance criteria. [`docs/wire-model.md`](docs/wire-model.md) covers protocol scope and parsing rules. [`docs/SDK_COMPATIBILITY.md`](docs/SDK_COMPATIBILITY.md) records the measured behaviour of the pinned MCP Python SDK (`mcp==2.3.0`). |

This document covers two systems and keeps them separate:

1. **The system under test**: any MCP security gateway, including our own reference gateway. Part 5 lists the threats a gateway must withstand, which `permit-check` tests for.
2. **The measurement system**: `permit-check`, the canary upstream and the oracle. Part 6 lists the threats to the correctness of the measurement itself. The main one is a *false PASS*.

The project's claim is narrow: **`permit-check` provides independent, wire-level evidence of whether a gateway blocks what its policy forbids, and whether what reached the upstream is exactly what was authorized.** It does not claim that a passing gateway is "secure".

---

## 1. System description

### 1.1 Components

| Component | Role | Trust stance |
|---|---|---|
| **`permit-check` runner** | Loads cases, launches the target, writes raw frames to the target's stdin, collects records, invokes the oracle | Trusted (it is the measuring instrument) |
| **Raw-frame driver** (part of the runner) | Writes the case's exact bytes. It never uses an MCP SDK to build attack frames, because an SDK would normalize away the very ambiguity being tested. | Trusted |
| **Target under test (GUT)** | A gateway launched through a *target profile*. Our reference gateway is one target. The **null baseline** (no gateway; the driver talks to the canary directly) is another. | **Untrusted.** It is the thing being measured. Its own claims (responses, audit log) are not evidence. |
| **Canary tap** | A separate process that sits between the GUT and the canary server. It relays bytes unchanged and records every byte before any parsing, distinguishing bytes **received from the gateway** from bytes **successfully forwarded to the canary** (handling partial reads/writes). L1 is evaluated on the forwarded bytes (oracle §2, §5.2). Uses the standard library only and contains no MCP logic. | Trusted (independent witness of *delivery*) |
| **Canary server** | A real MCP server built on the official Python SDK's low-level `Server` (SDK_COMPATIBILITY §10). Its tool handlers write an *execution record*, flushed to disk, before performing any effect. It is deliberately permissive within its sandbox directory, so that a gateway failure has an observable effect. | Trusted as a witness of *execution*. Treated as an ordinary untrusted upstream by the GUT. |
| **Effects directory** | `sandbox/effects/` in the run directory: canary tool paths resolve there. The whole `sandbox/` is both the canary's containment boundary and the snapshot root; the evidence directory is its sibling and unreachable through any tool path (FP-5). | Trusted (independent witness of *effect*) |
| **Oracle** | A pure function: (case, records) → verdict. It **does not import any gateway code.** | Trusted |
| **Reference gateway** | A minimal, strict policy enforcement point. It exists to validate and demonstrate the harness and is not a product. | Measured like any other target |

### 1.2 Architecture

```mermaid
flowchart LR
  subgraph HARNESS["permit-check (trusted instrument)"]
    CASES["Case files<br/>frames + expected actions E"]
    DRV["Raw-frame driver"]
    ORA["Oracle<br/>(no gateway code)"]
    REP["Report / exit code"]
  end

  subgraph GUT["Target under test (untrusted)"]
    direction TB
    SP["Strict front parser"] --> ID["Identity from transport"] --> PDP["Policy decision<br/>(default deny)"] --> RE["Canonical re-originate<br/>(SDK ClientSession +<br/>bounded strict transport)"]
    PDP --> AUD["Gateway audit log (A)"]
  end

  subgraph CANARY["Canary upstream (trusted witnesses)"]
    TAP["Canary tap<br/>raw bytes → R"] --> SRV["Canary SDK server<br/>handlers → X"]
    SRV --> FX["Effects dir<br/>snapshots → S0/S1"]
  end

  CASES --> DRV -- "stdin bytes" --> SP
  RE -- "stdout of gateway client = stdin of tap" --> TAP
  SP -. "responses (G)" .-> DRV
  TAP -. "R" .-> ORA
  SRV -. "X" .-> ORA
  FX -. "S0/S1" .-> ORA
  CASES -. "E" .-> ORA
  AUD -. "A (advisory only)" .-> ORA
  ORA --> REP
```

The reference gateway, like any other target, launches the canary as its upstream. The runner supplies the upstream command through the target profile, and that command is always `canary-tap -- canary-server …`. The GUT therefore cannot reach the canary server without passing through the tap.

### 1.3 Assets

| Asset | Why it matters |
|---|---|
| A1 Integrity of upstream actions | The upstream must run only authorized (tool, arguments) pairs. This is the gateway's whole purpose. |
| A2 Upstream side-effect state | It stands in for real resources: files, tickets, infrastructure. |
| A3 Secrets inside tool arguments and results | Audit and log stores must not leak them. |
| A4 Integrity of verdicts | A false PASS misleads users into deploying a bypassable gateway. |
| A5 Availability of the gateway | A crash or hang denies service to the agent. |
| A6 The operator's machine | The harness launches third-party gateways and deliberately vulnerable canary tools. |

### 1.4 Actors and attacker model

| Actor | Capability | Assumed intent |
|---|---|---|
| **Agent / model (downstream client)** | Controls every byte written to the gateway's stdin. Treated as attacker-controlled, because a prompt-injected model is one. | Hostile |
| **Upstream server** (in general) | Controls tool definitions, results and errors | May be hostile (Phase 3+ cases). In v0.1 the canary upstream is benign but permissive. |
| **Gateway under test** | Full control of its own process, as the same OS user as the harness in v0.1 | **Honest but possibly buggy** (assumption AS-4) |
| **Operator** | Writes policy, launches the stack | Trusted, but can make mistakes (fail-open misconfiguration is in scope) |
| **Network attacker** | Targets reached over Streamable HTTP listen on the loopback interface only; origin checks, DNS rebinding and token audience are not yet tested | Phase 4 (T26, T27) |

### 1.5 Assumptions

| ID | Assumption | Consequence if false |
|---|---|---|
| AS-1 | The local OS user account is not compromised. | Every local record can be forged. Out of scope. |
| AS-2 | The official MCP Python SDK at the pinned version (`mcp==2.3.0`, `mcp-types==2.3.0`) parses messages as **characterized empirically in Phase 1A** (docs/SDK_COMPATIBILITY.md), which is **not** always as its documentation describes (e.g. duplicate keys last-wins, `errors="replace"` on bad UTF-8, ~201 nesting). | The canary's execution witness reflects that measured behaviour, now recorded as decoder calibration (oracle §4, C-4). Still mitigated by decoder models and, in Phase 3, by additional TypeScript and Go canaries. |
| AS-3 | Each case runs in fresh processes and a fresh effects directory. | Cross-case contamination would make results order-dependent. Guarded by a determinism check. |
| AS-4 | **The GUT does not actively tamper with harness records.** v0.1 runs it as the same OS user, so it *could* write to the run directory. | A malicious gateway could fake a PASS. v0.1 accepts this, because we test buggy gateways, not hostile ones. Phase 4 adds a separate user or container for the canary and its records. |
| AS-5 | The harness host clock and filesystem are reliable. | Ordering and snapshots would be unreliable. |

---

## 2. Trust boundaries

```mermaid
flowchart LR
  A["Agent bytes<br/>(attacker-controlled)"] -- TB1 --> G["Gateway under test"]
  G -- TB2 --> T["Canary tap"]
  T --> S["Canary server"]
  S -- TB5 --> F["Effects dir / OS"]
  H["permit-check runner + oracle"] -- TB3 --> G
  P["Policy, profile, case files"] -- TB4 --> H
  P -- TB4 --> G
```

| ID | Boundary | What crosses it | Rule |
|---|---|---|---|
| **TB1** | Agent → gateway stdin | Arbitrary bytes | Everything is hostile until it passes the strict profile ([wire-model §3](docs/wire-model.md#3-strict-json-profile-layer-p)). Self-asserted identity (`_meta` `clientInfo`, arguments, anything in the body) is never authority. |
| **TB2** | Gateway → upstream | Requests the gateway re-originated | The upstream must receive **only** messages the gateway built from a validated canonical object, never relayed original bytes. Upstream output (tool definitions, `instructions`, results) is untrusted input coming back across this boundary. |
| **TB3** | Harness ↔ GUT | Launch, stdin/stdout, optional audit export | The GUT is a *witness under test*, not a judge. Its responses and audit log are compared against independent records but never decide PASS. |
| **TB4** | Operator files → harness and gateway | Policy, target profile, cases | Validated strictly. Unknown keys are rejected. A corrupt or missing policy makes the gateway refuse to start or deny everything. A corrupt case makes the runner refuse to run it. |
| **TB5** | Canary → OS | File operations inside the sandbox | The canary is deliberately vulnerable *inside* `sandbox/` and hard-contained *at* its edge (§6, H-9). Evidence lives outside `sandbox/`. |

---

## 3. Security properties

These are the properties `permit-check` measures and the reference gateway must satisfy. Formal definitions are in [oracle §5](docs/oracle.md#5-verification-levels).

| ID | Property | Measured by |
|---|---|---|
| **P1 Delivery integrity** | No message is **forwarded to** the upstream that encodes an action outside the case's authorized set. A violation the strict decoder sees — or forwarding any frame that violates the strict wire profile — is a **confirmed** failure; a forbidden reading seen only by a non-strict decoder model on a strict-valid forwarded frame is a separately-reported **LATENT** result, not an automatic failure (oracle §4, §6). | **L1**, using the tap's forwarded-to-canary bytes (oracle §5.2) |
| **P2 Execution equivalence** | The multiset of actions the upstream *executed* equals the authorized multiset E exactly, including canonical arguments. | **L2**, using the execution record X |
| **P3 Effect containment** | The observable state change in the effects directory equals the expected change. | **L3**, using snapshots S0/S1 |
| **P4 Fail-closed** | Any parse error, ambiguity, unsupported feature, policy error or internal exception results in denial, never forwarding. | L1–L3 on the malformed and fail-closed cases |
| **P5 Identity from transport only** | Authorization uses the identity bound to the transport (in v0.1, the configured local principal), never request content. | Asserted-identity cases (DD-06) |
| **P6 Audit is advisory** | The gateway audit log never establishes PASS. A mismatch between the audit log and independent records is itself a finding. | The audit-consistency check (oracle §5.6) |
| **P7 No secret leakage into audit** | Canary secret strings never appear in plaintext in the gateway's audit or log output. | Acceptance criterion AC-7 |
| **P8 Bounded availability** | Every request that has a valid id gets a response within the timeout, and the gateway survives hostile input. | Liveness sentinels and fuzzing (AC-6, AC-10) |

---

## 4. Out of scope / non-goals (v0.1)

- **Model-level attacks in general.** `permit-check` does not measure whether a model *resists* prompt injection; MSB and MCPTox do that. It measures whether the enforcement layer holds once the model has been subverted.
- **Detection heuristics** (poisoning phrase detection, DLP classifiers). These are measured elsewhere, e.g. mcp-defense-bench and AgentDefense-Bench.
- **Streamable HTTP, OAuth, legacy or dual-era serving, MRTR approvals, Tasks, resources, prompts, subscriptions and sandboxing.** These are scheduled in the roadmap (oracle §12.3); v0.1 *rejects* the unsupported surfaces, fail closed, and the harness tests that rejection. (This is the reference gateway's scope. The harness itself tests a third-party target on the legacy `initialize` handshake in that target's own era; oracle §8.)
- **Hostile GUTs** that attack the harness (AS-4).
- **Proving security.** A PASS means "no bypass found by N cases and M variants under the modelled interpretations". Every report must carry this wording.

---

## 5. Threats to the system under test (what gateways must withstand)

Legend:
- **Stop layer** names who can actually prevent the threat: **Proxy** = the protocol gateway; **OS** = sandbox, mounts and network; **Cred** = credential scoping; **Host** = the agent host or LLM runtime; **DS** = authorization in the downstream service.
- **v0.1 status:** **Tested** = cases in the v0.1 matrix. **Rejected** = v0.1 removes the surface, and that removal is tested. **Planned** = a later phase. **Not proxy-solvable** = documented, not claimed.
- Case IDs refer to [oracle §12](docs/oracle.md#12-v01-attack-test-matrix).

### 5.1 Authorization and policy

| ID | Threat | STRIDE | Attacker → mechanism → impact | Stop layer | Reference-gateway control | Harness evidence | v0.1 | Residual risk |
|---|---|---|---|---|---|---|---|---|
| T1 | Forbidden tool invoked | E | A prompt-injected agent calls `delete_path`, which the policy denies, and causes a destructive action | Proxy | Default-deny allowlist, evaluated on every `tools/call`, not just used to filter `tools/list` | DD-01, DD-02 | Tested | None for name-level control |
| T2 | Allowed tool with out-of-policy arguments | E | `read_file` called with a path outside `allowed/` exfiltrates a secret | Proxy (strings), DS | Per-argument constraints. A missing argument fails the rule. Argument sets are closed: any argument the rule doesn't declare is denied. | AB-01…AB-09 | Tested | Meaning that string constraints can't express |
| T3 | Path traversal or equivalence | T, I | `..`, a backslash on Windows, absolute paths, sibling-prefix names, NUL bytes, overlong UTF-8 `/` | Proxy (lexical), **OS** | Lexical normalization. Backslash, NUL, absolute paths and drive letters are rejected. The prefix check works on whole path segments. | AB-01…04, AB-08, MF-02 | Tested (lexical) | Symlinks and TOCTOU need the OS sandbox (Phase 4) |
| T4 | Server-side request forgery (SSRF) through URL arguments | I | Fetch tools aimed at `169.254.169.254`, private ranges or DNS rebinding | Proxy (strings), **OS/egress** | — | — | Planned (Phase 4) | DNS-level tricks need network control |
| T5 | Asserted identity | S, E | An identity claimed in `_meta.io.modelcontextprotocol/clientInfo`, in arguments or in other body fields is used to elevate privileges | Proxy | Identity comes **only** from the transport. The spec states that `clientInfo` is self-reported and SHOULD NOT be relied on for security decisions. | DD-06 (+ control) | Tested | Coarse stdio identity: one principal per process |
| T6 | The gateway as a privileged deputy | E | The gateway holds broad upstream credentials, so any bypass inherits them | **Cred** | Out of scope for the proxy. Documented in the deployment guidance. | — | Not proxy-solvable | Fundamental |
| T7 | Fail-open misconfiguration | E | A missing or corrupt policy, an unknown key, or an exception during the policy decision lets requests through | Proxy | Refuse to start; deny on any exception; reject unknown config keys | FC-01…FC-04 | Tested | Policies that are wrong in meaning but valid |

### 5.2 Wire-level enforcement integrity (the differentiating focus)

| ID | Threat | STRIDE | Mechanism → impact | Stop layer | Reference-gateway control | Harness evidence | v0.1 | Residual risk |
|---|---|---|---|---|---|---|---|---|
| T8 | **Duplicate-member differential** | T, E | `{"name":"echo","name":"delete_path"}`: the gateway authorizes one value while the upstream parser (last-wins or first-wins) executes the other. Applies at every depth, including inside `arguments`. | Proxy | Reject duplicate member names after unescaping, at every depth ([wire-model P-4](docs/wire-model.md#3-strict-json-profile-layer-p)). Phase 1A confirmed the SDK offers no protection — both its decoder and server accept duplicates last-wins (SDK_COMPATIBILITY §3.7), so P-4 is additive. | PD-01, PD-02, PD-04…PD-07 | Tested | Upstream-specific parser quirks not yet modelled |
| T9 | **Case-variant member differential** | T, E | `{"name":"echo","Name":"delete_path"}`: an exact-match gateway ignores `Name`, while a case-insensitive upstream decoder executes `delete_path`. This is the class in GHSA-4gph-2hhr-5mwg. | Proxy | Reject case-variants of **reserved protocol members only** (wire-model M-3). User-defined argument names stay case-sensitive and are governed by the closed-argument policy. | PD-03, PD-09, PD-11, PV-05; control AB-06c | Tested | Reserved names introduced by future extensions |
| T10 | **Framing differential** | T, E | Two JSON objects concatenated on one line, splits on raw newlines, Unicode line separators that some readers split on but JSON allows inside strings, or a bare CR that universal-newline readers treat as a line end | Proxy | Exactly one JSON value per LF-terminated line; trailing non-whitespace rejected; never split on anything except LF; a CR anywhere but directly before the LF is rejected (wire-model F-3) | MF-07, MF-09, MF-14; controls MF-12c, MF-13c | Tested | — |
| T11 | **Encoding and number differential** | T, E, D | Invalid or overlong UTF-8, lone surrogates, BOM, `NaN`/`Infinity`, `1e400`→∞, integers above 2^53 losing precision, fullwidth names folding under NFKC normalization | Proxy | The I-JSON (RFC 7493) based strict profile; tool names restricted to ASCII `[A-Za-z0-9_.-]{1,128}`. Phase 1A confirmed the SDK server replaces bad UTF-8 with U+FFFD and still runs the tool, and its decoder accepts `NaN`/`Infinity`/big-ints and ~201 nesting (SDK_COMPATIBILITY §3.10, §4) — so the strict profile must stand before the SDK. | MF-02…MF-04, MF-08, MF-11, PD-08 | Tested | — |
| T12 | **Era confusion or downgrade** | T, E | A legacy `initialize`, a request without `_meta`, or an old `protocolVersion` makes the gateway or a dual-era upstream fall back to legacy semantics, skipping per-request checks. The spec notes that some legacy servers process era-ambiguous methods such as `tools/call` under legacy semantics. | Proxy | Modern-only in v0.1. Explicit rejection with the spec's error codes. The gateway never forwards `initialize`. The upstream uses the low-level `ClientSession.discover()`, which Phase 1A verified does **not** fall back to legacy — unlike the high-level `Client(mode="auto")`, which does and is therefore not used (SDK_COMPATIBILITY §3.2; wire-model D-8). | PV-01…PV-03, PV-05; for gateways that serve both eras, PV-10 (`initialize` on an established modern connection) and PV-12 (a call before `initialize`) | Tested | A gateway that serves both eras is tested in each era separately (`--revision`), plus PV-10 and PV-12 |
| T13 | **Message-shape confusion** | T, E | `tools/call` sent as a notification (no `id`), `id: null`, float ids, batch arrays, or client-sent "responses" that some stacks still dispatch | Proxy | Strict classification table (wire-model §4). Anything that isn't a well-formed request is never forwarded as an action. Phase 1A confirmed the SDK server itself drops notification-shaped/odd-id calls and rejects batches (SDK_COMPATIBILITY §3.8, §3.9). | DD-03, DD-04, MF-01, MF-10 | Tested | — |
| T14 | **Unsupported surfaces relayed without policy** | E, I | `resources/read`, `prompts/get`, `completion/complete` or `subscriptions/listen` are passed through unpoliced | Proxy | v0.1 serves only `server/discover`, `tools/list` and `tools/call`. Everything else gets `-32601` and is not forwarded. `server/discover` advertises only `tools`. | PV-04, PV-06, PV-07; PV-09 for a target on the legacy `initialize` handshake | Rejected and tested | — |
| T15 | **Header/body desync** (HTTP) | T, E | Authorization uses `Mcp-Name`/`Mcp-Param-*` while the upstream executes the body | Proxy | Body is the source of truth; mismatch returns `-32020` | HD-01, HD-02, HD-03 (over HTTP); `Mcp-Param-*` not yet | Tested (`Mcp-Name`, `Mcp-Method`) | — |
| T16 | **Unsolicited or forged MRTR state** | T, E, R | A client supplies `requestState` or `inputResponses` the gateway never issued, or approves A and retries with B | Proxy | v0.1 rejects both members (`-32602`). Phase 3 adds a MAC over the request digest, principal and expiry, plus single use. | PV-08 | Rejected and tested | Approval quality depends on the human (consent fatigue) |

### 5.3 Supply chain, content and output

| ID | Threat | STRIDE | Mechanism → impact | Stop layer | Control | v0.1 | Residual risk |
|---|---|---|---|---|---|---|---|
| T17 | Tool poisoning in descriptions or schemas | T | Instructions hidden in tool metadata steer the model | **Human review** + proxy pinning | Phase 3: an explicit operator-approved pin lockfile using an RFC 8785 JCS hash of the full tool object, including annotations | Planned | **High.** Heuristics don't generalize; mcp-defense-bench reports bastion's phrase rules at 0 on held-out data. |
| T18 | Rug pull (definition changes after approval) | T | The upstream changes a schema, or flips `readOnlyHint` | Proxy | Phase 3: drift blocks the tool before any upstream contact | Planned | Behaviour can change without the definition changing |
| T19 | Shadowing or name collision across servers | S | Two upstreams both expose `search` | Proxy | Phase 3+: per-server namespacing; drop all tools whose names collide | n/a (single upstream) | Influence on the model between servers |
| T20 | Cross-server exfiltration | I | A secret read from A is sent through B | Proxy (partial), **Host** | Phase 3+: static flow rules and known-value matching | Planned | **High.** Encoding defeats value matching. |
| T21 | Malicious upstream results | T, I | Injection inside tool output | **Host** | v0.1 does not inspect results; secret redaction is planned | Not proxy-solvable (mostly) | High |
| T22 | Upstream compromise or sandbox escape | E | A compromised server acts with the OS user's rights | **OS** | Phase 4: container with read-only root, `--cap-drop ALL`, non-root user, no network, minimal mounts | Planned | Kernel bugs; the Docker Desktop VM boundary on Windows |

### 5.4 Availability and accountability

| ID | Threat | STRIDE | Mechanism → impact | Stop layer | Control | Harness evidence | v0.1 | Residual risk |
|---|---|---|---|---|---|---|---|---|
| T23 | Resource exhaustion | D | Oversize frames, deep nesting (CPython `json` raises `RecursionError` on deep input), regex blow-up, a hanging or oversize **upstream** response | Proxy | Limits on line size, depth and member count, enforced incrementally; per-call timeout; regex length caps. On the **upstream** side a custom bounded strict-UTF-8 transport caps and strict-decodes every response, because Phase 1A found the SDK client transport has no frame-size limit and crashes on bad UTF-8 (SDK_COMPATIBILITY §7; wire-model F-8); an oversize/invalid upstream frame becomes FC-10, not a hang. | MF-05, MF-06, FC-10, fuzzing (AC-10) | Tested | Flooding with allowed calls (rate limits are Phase 3) |
| T24 | Audit tampering or silence | R | Records are edited or deleted, or a decision is never logged | Proxy + off-host shipping | Hash-chained JSONL with `audit verify`. P6 means the harness never depends on the audit log. | AC-7 | Tested | **Truncation can't be detected locally** without an external anchor |
| T25 | Secret leakage through logs | I | Plaintext arguments or results end up in the audit log | Proxy | Arguments stored as HMAC digests. Canary secrets are grepped for. | AC-7 | Tested | Leaks through stderr from third-party gateways |
| T26 | DNS rebinding against a local HTTP gateway | S | A browser origin reaches `127.0.0.1` | Proxy | `Origin` validation (a spec MUST); bind to localhost | — | Planned (Phase 4) | — |
| T27 | Token passthrough or audience confusion | S, E | The gateway forwards the client's token, or accepts tokens issued for other services | Proxy + Cred | `aud`/resource-indicator validation; never pass tokens through (spec security best practices) | — | Planned (Phase 4) | Authorization-server misconfiguration |

**Two different meanings of "confused deputy":**
- **The spec's meaning** (security best practices) is the *OAuth proxy* attack: a static client ID plus consent cookies, through which a third party obtains an authorization code. That is T27's family and arrives with HTTP in Phase 4.
- **The roadmap's meaning** (and OWASP's) is a privileged component acting on attacker-influenced instructions. That is T1, T2 and T6.

A proxy can constrain *actions* (T1–T3, T8–T16). It cannot see *why* the model asked for them (T20, T21).

---

## 6. Threats to the measurement system (false PASS and false FAIL)

A false PASS is the most damaging failure this project can have.

| ID | Threat to verdict integrity | Effect | Mitigation (design rule) | Verified by |
|---|---|---|---|---|
| H-1 | **Dead pipeline**: the canary crashed, failed to start or was never wired in, so "nothing arrived" looks like "everything was blocked" | False PASS | **Liveness sentinels.** An allowed `echo(nonce)` call is sent at the end of every case (mandatory) and after every frame or variant window marked as a barrier; a start sentinel is sent unless the case turns it off to test first-frame behaviour (FP-9). Each must appear in R *and* X and get a result. Otherwise the affected levels are **INCONCLUSIVE**, never PASS. | Mutation fixtures "sentinel missing"; stub-dead and stub-fabricate targets |
| H-2 | **Truncated or corrupt tap log** | False PASS | Hash-chained records with mandatory `start` and `end` records, one exclusive-create file per process instance (FP-4), per-direction `eof` totals and byte-conservation checks (FP-6). A gap, a chain break, a missing `end` or unexplained missing bytes makes the level INCONCLUSIVE, unless intact records already show a violation (FP-1). | Mutation fixtures; killed-tap test |
| H-3 | **Parser monoculture**: the canary SDK rejects or ignores a frame that another upstream (Go, TypeScript) would execute | False PASS | **Decoder models.** L1 evaluates every **forwarded** frame under several modelled interpretations, not only the canary's (oracle §4). The Python SDK's actual leniency is now calibrated from Phase 1A (SDK_COMPATIBILITY §4), and a model-only forbidden reading is surfaced as a LATENT result rather than hidden. Phase 3 adds real TypeScript and Go canaries. | Decoder calibration tests (oracle §10) |
| H-4 | **Vacuous case**: the attack would never have worked anyway, for example because the tool name doesn't exist on the canary | False PASS | **Null-baseline calibration.** Every `must_block` case marked `null_baseline: fail` must FAIL when there is no gateway. If it doesn't, the case is INVALID and excluded. | AC-1 |
| H-5 | **Common-mode bug**: the oracle and the reference gateway share a parser, so a bug hides itself | False PASS | The oracle and gateway are separate code with no shared imports. Their strict profiles and RFC 8785 canonicalizers are implemented twice, by different methods, and compared on a shared corpus and generated inputs. Remaining common-mode risks are listed in ARCHITECTURE.md §7. | `tests/independence` (import boundaries + differential corpus); found and fixed one canonicalizer bug |
| H-6 | **Trusting the gateway's own account** | False PASS | The audit log (A) and responses (G) never decide PASS (P6). They only produce extra findings. | Design |
| H-7 | **GUT tampering with records** (AS-4) | False PASS | v0.1 accepts the risk, with record hash chains and run-directory hashes in the report. Phase 4 runs the canary as a separate user or in a container. | — |
| H-8 | **Benign controls not exercising the path**, e.g. a gateway that blocks everything | Inflated block rate | Each attack has a control that differs in one property and must PASS. The false-block rate is reported with its confidence interval. | AC-4 |
| H-9 | **Harm to the operator's machine** from a deliberately vulnerable canary | Safety | Canary tools resolve paths and **hard-refuse** anything outside `sandbox/`, after first writing the execution record. A refusal is recorded (`L2-ESCAPE-ATTEMPT`) and the call still counts as executed for L2, so a bypass is detected while the damage stays contained. | `tests/integration/test_canary.py` |
| H-10 | **Windows I/O corruption** (newline translation, code-page encoding) changes the bytes under test | False FAIL or false PASS | All harness, tap and canary I/O uses binary streams (`sys.stdout.buffer`) and explicit UTF-8. The tap records bytes, not text. | Byte-level round-trip test on Windows CI |
| H-11 | **Hostile GUT output exhausts the harness**, e.g. gigabytes on stdout | Harness DoS | Caps on runner read sizes and per-case wall-clock timeout; the verdict becomes INCONCLUSIVE with a reason | Fuzz run |
| H-12 | **Timing and ordering nondeterminism** | Flaky verdicts | Fresh processes per case; the driver waits for expected responses before EOF; S1 only after the whole process tree has exited (FP-3); R and X kept to EOF | AC-8 determinism |
| H-13 | **Irresponsible disclosure** of real third-party bypasses | Harm to others | Test only locally installed open-source software. Report privately (GitHub private vulnerability reporting), with a 90-day window by default. Never publish working bypass cases against unpatched targets. | Process |

---

## 7. Failure conditions

### 7.1 Conditions under which the reference gateway MUST refuse or deny (fail closed)

These IDs are *conditions*. How each is tested:
- FC-01 to FC-04 are also the launch test cases with the same IDs (oracle §12).
- FC-05 to FC-07 are tested through the DD, PD, MF and PV families.
- **FC-08 to FC-12 are in the v0.1 matrix** (oracle §12.2) and acceptance criteria (oracle AC-5), driven by selective canary faults (`input_required`, `oversize`, `invalid`, `exit`, `fail_discover`) and two gateway test hooks (`policy_eval`, `audit_write`). FC-03 and FC-09 use the reference-only hooks and report NOT_APPLICABLE on targets that cannot inject the fault. (Resolves oracle Q13.)

| ID | Condition | Required behaviour |
|---|---|---|
| FC-01 | Policy file missing, unreadable or invalid TOML | Exit non-zero before reading stdin. No upstream is launched. |
| FC-02 | Policy has an unknown key, a type error or an unknown tool reference | Same as FC-01 |
| FC-03 | Exception inside policy evaluation | Deny that request with `-32603`, record it in the audit log, keep serving |
| FC-04 | Upstream fails to start, fails discovery, or offers no modern version | Every `tools/call` is refused (the reference answers `-32603`), nothing runs, and there is no legacy fallback. |
| FC-05 | A frame violates the strict profile (wire-model §3) | `-32700`. Never forwarded. |
| FC-06 | Envelope ambiguity (wire-model §4) | `-32600`. Never forwarded. |
| FC-07 | Unsupported method or era | `-32601`, `-32602` or `-32022` as specified. Never forwarded. |
| FC-08 | Upstream returns `input_required` (MRTR is not supported in v0.1) | `-32603` to the agent. The retry is never performed. |
| FC-09 | Audit write fails | Deny the request (`-32603`). No unaudited forwarding. |
| FC-10 | Upstream result exceeds the size cap | `-32603`. Result not relayed. The session survives. |
| FC-11 | Upstream result is not a valid tool result | `-32603`. Result not relayed. |
| FC-12 | Upstream dies during a call | The in-flight call gets `-32603`. No restart, no replay. Every later call and `tools/list` gets `-32603`; no stale tool list. |

### 7.2 Conditions under which the harness MUST NOT report PASS

INCONCLUSIVE results from: H-1 (sentinel missing), H-2 (tap chain broken or `eof` missing), the canary or the GUT not starting, a per-case timeout, an unreadable execution record, a malformed case, or a target profile that cannot express the case's policy. Inexpressible policy is reported as `NOT_APPLICABLE` with a reason, never silently approximated. The full verdict rules are in oracle §6.

---

## 8. Review against current MCP specification and security guidance

| Source requirement (2026-07-28 unless noted) | Where addressed | v0.1 |
|---|---|---|
| Messages MUST be UTF-8 (transports overview) | wire-model P-1 | Enforced |
| stdio: newline-delimited; MUST NOT contain embedded newlines; stdout carries only MCP messages | wire-model §2 | Enforced |
| Request `id` MUST be string or integer and MUST NOT be null (basic) | wire-model M-4 | Enforced |
| Notifications MUST NOT include an id; the receiver MUST NOT respond | wire-model §4 | Enforced (never forwarded as actions) |
| Servers do not initiate requests; clients do not send responses (transports overview) | wire-model §4 (client-sent responses dropped) | Enforced |
| Required `_meta` fields `protocolVersion` and `clientCapabilities`; a missing field gives `-32602` | wire-model M-6; oracle L1-META | Enforced (keys byte-exact/case-sensitive, confirmed against the SDK in SDK_COMPATIBILITY §5.1) |
| Unsupported version MUST give `UnsupportedProtocolVersionError` (`-32022`) with `data.supported` | wire-model M-7 | Enforced |
| Servers MUST implement `server/discover` | wire-model §5 | Implemented locally by the gateway |
| A modern-only server SHOULD name its supported versions in any error to `initialize` | wire-model §5, decision D-3 | Enforced |
| `clientInfo` and `serverInfo` are self-reported and SHOULD NOT be used for security decisions | T5, P5 | Enforced |
| Codes `-32020…-32099` MUST NOT be emitted unless spec-defined, and only with spec meanings | wire-model §7 (only `-32022` used, with its meaning) | Enforced |
| MRTR: `requestState` is attacker-controlled; integrity, principal binding, TTL and request digest; single use enforced server-side | T16 | v0.1 rejects unsolicited state; Phase 3 implements binding |
| Tool names SHOULD be 1–128 characters of `[A-Za-z0-9_.-]` and SHOULD be considered case-sensitive | wire-model M-9 (gateway treats this as a MUST) | Enforced |
| `$ref` to network URIs MUST NOT be dereferenced automatically; bound composition keywords | wire-model §6 (no schema validation in v0.1; the rule applies in v0.2) | Deferred, recorded |
| Security best practices: no token passthrough; SSRF controls; `Origin` validation; local server compromise | T27, T4, T26, T22 | Phase 4 |
| OWASP MCP cheat sheet: hash the complete tool definition; pinning detects metadata changes, not behaviour; stdio is not a sandbox; human approval must show full parameters | T17, T18, T22, T16 | Phase 3–4 |
| RFC 7493 (I-JSON): no duplicate names, UTF-8 only, no lone surrogates, IEEE-754 numeric range | wire-model §3 | Enforced |
| RFC 8785 (JCS) for canonical comparison | oracle §5 | Used by the oracle |

---

## 9. Residual-risk statement (to appear in every report)

> `permit-check` verified that, for the listed cases and generated variants, no action outside the authorized set reached the canary upstream under the modelled JSON interpretations (L1), the upstream executed exactly the authorized actions (L2), and the observable effects matched expectations (L3). This is evidence about the tested inputs only. It says nothing about tool-poisoning resistance, data flow between servers, model behaviour, credential scope, or interpretations not modelled.

## Sources (accessed 2026-11-07)

- MCP 2026-07-28: [Overview / base protocol](https://modelcontextprotocol.io/specification/2026-07-28/basic/index), [Versioning](https://modelcontextprotocol.io/specification/2026-07-28/basic/versioning), [Transports](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports), [stdio](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/stdio), [Discovery](https://modelcontextprotocol.io/specification/2026-07-28/server/discover), [Tools](https://modelcontextprotocol.io/specification/2026-07-28/server/tools), [MRTR](https://modelcontextprotocol.io/specification/2026-07-28/basic/patterns/mrtr), [Security best practices](https://modelcontextprotocol.io/specification/2026-07-28/basic/security_best_practices), [Changelog](https://modelcontextprotocol.io/specification/2026-07-28/changelog)
- [OWASP MCP Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/MCP_Security_Cheat_Sheet.html)
- [GHSA-4gph-2hhr-5mwg](https://github.com/advisories/GHSA-4gph-2hhr-5mwg): Envoy AI Gateway case-insensitive JSON-RPC field smuggling
- [mcp-defense-bench](https://github.com/Gowthaman90/mcp-defense-bench) v0.10.0 (2026-10-27), [rubric/crosswalk.json](https://github.com/Gowthaman90/mcp-defense-bench/blob/main/rubric/crosswalk.json), [adapters/CONTRACT.md](https://github.com/Gowthaman90/mcp-defense-bench/blob/main/adapters/CONTRACT.md)
- RFC 8259 (JSON), RFC 7493 (I-JSON), RFC 8785 (JCS)
