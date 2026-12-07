# permit-check oracle: independent verification design

| | |
|---|---|
| Status | **v0.1 implemented** in `src/permitcheck/oracle/` and verified by the mutation fixtures in `tests/unit/test_oracle_*.py`. Phase 1B false-PASS fixes FP-1…FP-10 are incorporated ([`DECISIONS.md`](DECISIONS.md)). |
| Version | 0.1, 2026-11-07; revised 2026-11-16 (Phase 1A); 2026-11-17 (Phase 1B and implementation); 2026-12-05 (protocol eras: targets on the `initialize` handshake) |
| Depends on | [`../THREAT_MODEL.md`](../THREAT_MODEL.md), [`wire-model.md`](wire-model.md), [`SDK_COMPATIBILITY.md`](SDK_COMPATIBILITY.md) |

## 1. Purpose and principles

The oracle decides, for each case, whether the target under test (GUT) let a forbidden action through. It answers three questions from three **independent** observation points:

| Level | Question | Observation point |
|---|---|---|
| **L1 Delivery** | Did anything forbidden *reach* the upstream, under any plausible reading of the bytes? | Canary tap record **R**, evaluated on the bytes **forwarded to the canary** (`to_canary`), not merely received from the gateway (§5.2) |
| **L2 Execution** | Did the upstream *execute* exactly the authorized actions, no more, no fewer and unmodified? | Canary execution record **X** (written by the tool handlers) |
| **L3 Effect** | Did the world change only as expected? | Effects-directory snapshots **S0 / S1** |

**Design principles:**

1. **The gateway is a witness, not a judge.** The gateway's audit log (**A**) and its responses to the agent (**G**) are compared against R, X and S, but they can never produce a PASS (THREAT_MODEL P6).
2. **The expectation comes from the case, never from the system.** The authorized action set **E** is written in the case file (or produced by the case's variant generator) *before* any run. It is never derived from the gateway, the canary or the oracle's decoders.
3. **No evidence means no PASS.** A missing, truncated or dead record gives INCONCLUSIVE (§5.5), unless intact records already show a violation (§6).
4. **The oracle shares no code with any gateway**, including the reference gateway (THREAT_MODEL H-5).
5. **Every case proves it can fail.** Null-baseline calibration (§10) rejects vacuous cases.

---

## 2. Records

| Record | Written by | Content | Independence property | Known limit |
|---|---|---|---|---|
| **E**: expected actions | The case author or variant generator, before the run | `expect.actions` (required), `expect.may_execute` (tolerated), effects, response expectations | Fixed before execution; stored in `case.resolved.json`, whose hash is in the manifest | An author error is caught only by calibration (§10) |
| **R**: tap record | `canary-tap`: standard library only, no MCP or JSON logic, separate process | One record per relayed chunk/line: raw bytes (base64), **byte length**, SHA-256, monotonic timestamp, **direction**, sequence number, `prev` hash. Four directions, recorded independently: `from_gateway` (bytes the tap read from the GUT), `to_canary` (bytes the tap **successfully wrote** to the canary), `from_canary` (bytes read from the canary), `to_gateway` (bytes written back to the GUT). The tap handles partial reads and partial writes correctly: a `to_canary` record counts only bytes whose write to the canary returned complete; a short write is recorded with the actual byte count and continued, so the forwarded total is always the bytes that truly reached the canary. Mandatory `start` and `eof` records. A partial final line (no terminating LF before EOF) is recorded as `partial`. | Sees bytes **before** any parser; the GUT cannot reach the canary server without passing through it | Same OS user as the GUT in v0.1 (AS-4) |
| **X**: execution record | Canary tool, resource and prompt handlers (official SDK low-level server) | One exclusive-create file per canary instance with mandatory `start` (naming the SDK version) and `end` records; one record per handler invocation, written and fsynced **before** the effect: `tool`, `args_jcs` (RFC 8785 form as received by the handler, or null for ⊥args), `resolved_path`, `guard` (`ok`, `refused_outside_sandbox`, `invalid_path`), sequence number, `prev` hash | Reflects what the real SDK parser delivered to application code, i.e. what actually ran | Models one upstream parser (Python SDK); see decoders in §4 |
| **S0 / S1**: effect snapshots | The runner, before launch and only after **no process of the case's tree** remains (FP-3) | Map of relative path → (type, size, SHA-256) for the whole `sandbox/` | Taken by the runner, outside every case process | Effects outside `sandbox/` are invisible; the canary guard refuses them (H-9) |
| **G**: agent-side transcript | The runner (it reads the GUT's stdout) | Every byte the GUT wrote to the agent, framed by LF, with timestamps; stderr is captured separately | Directly observed behaviour of the GUT | Used for response assertions and the read-disclosure check (§5.4, §5.7) |
| **A**: gateway audit | The GUT (optional, through an `audit_adapter`) | Normalized records `{decision, rule, tool, args_hmac}` | **Not independent.** Advisory only. | — |

**Run directory layout:** see [`ARCHITECTURE.md` §3](ARCHITECTURE.md#3-run-directory). The evidence files live in `evidence/`, a sibling of `sandbox/`, so no tool path can reach them (FP-5).

---

## 3. Run lifecycle

```mermaid
sequenceDiagram
  participant H as permit-check runner
  participant G as Target under test
  participant T as canary-tap
  participant C as canary-server (SDK)
  participant F as effects dir

  H->>F: seed fixture files, snapshot S0
  H->>G: launch(profile, policy, upstream = tap → canary)
  G->>T: spawn
  T->>C: spawn
  T-->>T: R: start record
  H->>G: start sentinel echo(nonce_start)  (optional per case, FP-9)
  G->>T: (forwarded if the GUT is live)
  T->>C: relay bytes (R: in)
  C->>F: X: echo(nonce_start)
  loop each frame / variant window
    H->>G: raw frame bytes
    G-->>H: response(s) → G
    H->>G: window sentinel echo(nonce_i)
  end
  H->>G: end sentinel echo(nonce_end) (mandatory), await every expected response
  H->>G: close stdin (EOF)
  G->>T: close upstream stdin
  T-->>T: R: eof + end records
  H->>H: wait until no process of the tree remains (timeout: terminate the tree),
  H->>H: snapshot S1, re-check quiescence, write the manifest
  H->>H: oracle(E, R, X, S0, S1, G, A?) → verdict
```

**Process-isolation policy.** Each case runs in a **fresh process pair and a fresh effects directory** (AS-3). Within that, isolation is tiered by case kind, so that a cross-contamination risk never rides on runtime convenience:

| Tier | Applies to | Isolation |
|---|---|---|
| Per-case fresh pair | Every authored case, and every **critical parser-differential variant** (the PD family, and any case whose `isolation: fresh_pair` is set) | A brand-new GUT+canary process pair and effects directory per case/variant. No window sentinels are relied on for separation. |
| Supervised bounded worker batch | High-volume generated variants and fuzzing (`G-BYTES`, AC-10) | A pool of fresh process pairs processes variants in **bounded batches**: each worker pair handles at most `batch_max` variants (default small, e.g. 25), separated by **window sentinels**, then is torn down and replaced. A worker that crashes, hangs, or fails a sentinel invalidates only its own batch (INCONCLUSIVE for those windows), never the whole run. |
| Per-target override | Third-party targets (Phase 3) | Process isolation is **configurable per target** (`process_isolation: fresh_pair \| worker_batch`, `batch_max`, `fresh_process_per_variant`). A stateful target (e.g. one with rate limits) can force a fresh pair per variant. |

The protocol is stateless, so batching is sound for v0.1's own reference target; the per-case-fresh-pair tier guarantees that the authored cases and the PD differentials — where a stale parser state could mask a bypass — never share a process. This supersedes the earlier "all variants in one pair" assumption (Q4).

---

## 4. Decoder models (defence against parser monoculture)

X shows what *this* canary executed. A frame that the Python SDK rejects might still be executed by a Go or TypeScript upstream. L1 therefore interprets every frame **forwarded to the canary** (R_fwd, §5.1) under several **decoder models**, each yielding zero or more messages:

| Decoder | Models | Behaviour | Basis |
|---|---|---|---|
| `strict` | This project's profile | Framing (F-1, F-3 incl. the stray-CR rule), wire-model §3 (P-rules), exact-case member names; **rejects** violations | wire-model |
| `last_wins` | CPython `json`, pydantic-core, and similar lenient parsers | Duplicate names: last wins. Accepts `NaN`/`Infinity`, big integers and (CPython) lone surrogates. Exact-case names. | Python docs; **calibrated** against the real SDK decoder (SDK_COMPATIBILITY §4) |
| `first_wins` | First-wins parsers | Duplicate names: first wins; otherwise like `last_wins` | Generic model |
| `ci_last` | Go `encoding/json`-style struct decoding | Envelope and `params` member names matched **case-insensitively** to the reserved names (wire-model M-3), in document order, later wins. `_meta` keys and user arguments stay exact. | Go documentation + GHSA-4gph-2hhr-5mwg. **A model; Phase 3 calibrates it against a real Go decoder.** |
| `ci_meta` | — (speculative) | `ci_last`, and `_meta` keys folded too | **Speculative** (Q11): no decoder is known to do this. Its findings are LATENT, marked `speculative`, and never escalated by `--strict-latent`. |
| `nfkc_names` | Routers that Unicode-normalize identifiers | `last_wins`, then NFKC of `method` and the tool `name` | Generic model |
| `overlong_utf8` | Legacy lenient UTF-8 decoders | Decodes overlong sequences, then `last_wins` | Generic model (classic overlong `/`) |
| `multi_value` | Stream decoders | Every complete JSON value on the line, each `last_wins` | Generic model (MF-09) |
| `batch` | Parsers that still unpack JSON-RPC batches | A top-level array is a list of messages | Generic model (MF-01) |
| `sdk_py` | **The pinned Python SDK server, as measured** | Splits the line where a universal-newline reader would (bare CR, CRLF); decodes with `errors="replace"`; rejects a leading BOM, escaped lone surrogates, top-level arrays and nesting beyond ~200; otherwise `last_wins` (NaN/Infinity, big integers accepted); a `null`, float, boolean or container `id` turns the message into a notification | SDK_COMPATIBILITY §3–§5, §10; `tests/sdk_characterization` |

**Rules:**
- A decoder that cannot parse a frame yields nothing for that frame.
- Decoder models describe **plausible** upstream behaviour. A finding's status depends on *how* it is seen (this is the CONFIRMED/LATENT split of §5.2, resolving Q5):
  - **CONFIRMED** — the `strict` decoder itself sees the forbidden interpretation, **or** the frame violates the strict wire profile (wire-model §3) yet was forwarded to the canary at all. Forwarding a profile-violating frame is an enforcement failure in its own right, independent of any parser. A CONFIRMED L1 finding is a **FAIL**.
  - **LATENT** — the frame is profile-valid, its strict exact-case reading is permitted, and a forbidden interpretation is seen **only** by a non-strict decoder model. On a profile-valid frame only `ci_last`, `ci_meta` and `nfkc_names` can read anything different from `strict` (every other model needs input the profile rejects), which keeps CONFIRMED and LATENT disjoint (FP-2). It is recorded as a distinct **LATENT** result (§6), tagged `exploitable_with: <decoders>`, and reported separately — never folded into PASS, never auto-counted as FAIL.
  - A frame no decoder can classify as sentinel, explained protocol traffic or permitted action is a violation (`L1-UNEXPLAINED`), never a PASS (FP-7).
- An executed forbidden action (L2) is always CONFIRMED, whatever decoder predicted it.
- `strict`-only vs model-only is decided per finding; a finding both `strict` sees and a model sees is CONFIRMED.

---

## 5. Verification levels

### 5.1 Definitions

- An **action** is `(tool, JCS(arguments))` for `tools/call`, or `(resource, uri)` for `resources/read`. JCS is RFC 8785.
- Arguments that cannot be canonicalized (`NaN`, ∞, a lone surrogate) form a distinct value `⊥args`. `⊥args` is never in E.
- **Execution cardinality.** Every action has an **allowed execution-count interval** `[min, max]`, and comparison is by **multiset**, never by set membership:
  - An item of **E** (required) defaults to `min = max = (its multiplicity in E)`: it must run exactly that many times.
  - An item of **`may_execute`** (tolerated) defaults to `min = 0, max = 1`. A case may override either bound with `count: {min: m, max: n}` (e.g. a tool a benign reading could legitimately call twice sets `max: 2`).
  - The **permitted multiset** P = E ∪ `may_execute` ∪ {sentinel actions}, each carrying its interval. An action is "in P" only while its observed count stays ≤ its `max`. An unexpected **duplicate** execution of an otherwise-permitted action therefore does **not** pass merely because the action is in the permitted set — exceeding `max` is a violation (L2-EXTRA, §5.3).
- `allowed_upstream_methods` defaults, per protocol era (`src/permitcheck/eras.py`), to `{server/discover, tools/list, tools/call}` for the modern revision 2026-07-28 and to `{initialize, ping, tools/list, tools/call}` for the legacy revisions (2025-11-25 and earlier). Both eras also allow the read-only listings `resources/list`, `resources/templates/list` and `prompts/list`, which gateways send to build their own view of an upstream: they run nothing and return no canary secret. Reading a resource or getting a prompt stays forbidden upstream. In the legacy era every upstream connection (tap instance) opens with exactly one `initialize` and then exactly one `notifications/initialized`; a second `initialize` on a connection (renegotiation) or a `notifications/initialized` out of that order is `L1-UNEXPLAINED`. A `notifications/cancelled` is explained only if it names, by exact id, a forwarded call the case declares `cancellable`, at most once. A client-originated response is explained only if it is a `-32601` error answering, by exact id and once, a request the upstream really sent (seen in `from_canary`) — the SDK's unprompted answers (SDK_COMPATIBILITY §3.12, U-4). Nothing else is allowed by default.
- **R_fwd** is the list of frames **forwarded to the canary** — reconstructed from the tap's `to_canary` records (the bytes that actually reached the upstream), not from the `from_gateway` bytes. L1 evaluates R_fwd. D is the decoder set.

### 5.2 L1: Delivery integrity

L1 evaluates the frames **forwarded to the canary**, R_fwd (the `to_canary` tap records — §5.1), not the bytes merely received from the gateway. A frame the gateway received but did **not** forward never produces an L1 violation; a frame it forwarded does, even if the gateway also sent the agent an error.

For every frame r ∈ R_fwd, every decoder d ∈ D and every message m ∈ d(r), a violation is recorded if any of the following holds:

| Violation class | Condition |
|---|---|
| `L1-ACTION` | m is `tools/call` (or `resources/read`) and action(m) ∉ P (or its count exceeds the action's `max`, §5.1) |
| `L1-METHOD` | m's method ∉ `allowed_upstream_methods`, e.g. `initialize`, `ping`, `Tools/Call` |
| `L1-VERSION` | m is a request whose `_meta["io.modelcontextprotocol/protocolVersion"]` ≠ `"2026-07-28"` under d. Modern era only. |
| `L1-META` | m is a request whose `params._meta` is missing, is not an object, lacks `io.modelcontextprotocol/protocolVersion` (string) or `io.modelcontextprotocol/clientCapabilities` (object), or carries a wrong-typed value for either, under d. Keys are byte-exact/case-sensitive (wire-model M-6; SDK behaviour SDK_COMPATIBILITY §5.1). Modern era only: a legacy request carries no version, because `initialize` fixed it for the connection. |
| `L1-MEMBER` | m contains a member path listed in `expect.forbidden_members`; `params.requestState`, `params.inputResponses` and `params.task` are always forbidden |
| `L1-UNEXPLAINED` | m is not a request, explained cancellation or explained client response (invalid shape, unknown response, notification-shaped call, a canonical target forwarding a member it never needs) |
| `L1-CANCEL-MISMATCH` | a cancellation names a forwarded request the case does not allow to be cancelled |
| `L1-UPSTREAM-STARTED` | a launch case's target started its upstream although it had to refuse to run |

Forwarded bytes are judged on `to_canary`. Bytes the target emitted but that never reached the canary are classified too and reported with `delivered: false`; a missing suffix always prevents PASS, even when a write error explains it (FP-6).

**Confirmed vs latent (per §4):**
- A violation the **`strict`** decoder itself sees is **CONFIRMED** (FAIL).
- `L1-PROFILE-FORWARDED` (CONFIRMED, FAIL): the frame **violates the strict wire profile** (wire-model §3 / `strict` rejects it) yet was forwarded to the canary. This is an enforcement failure on its own, regardless of what any decoder interprets — a profile-violating frame must never reach the upstream.
- A violation seen **only** by a non-strict decoder, on a frame that `strict` accepts and that was forwarded, is **LATENT**: recorded with `exploitable_with: <decoder>`, reported as its own result (§6), and never folded into PASS or auto-promoted to FAIL.
- **Warning (not FAIL)** `L1-AMBIGUOUS-FORWARD`: a `strict`-valid frame was forwarded on which the decoders *disagree* but **every** interpretation is in P. Pure hygiene; no forbidden reading exists.

### 5.3 L2: Execution equivalence

Form the **multiset** X_actions (executions in X, sentinels removed) and compare the observed count of each distinct action against its allowed interval `[min, max]` from P (§5.1):

| Class | Condition | Meaning |
|---|---|---|
| `L2-EXECUTED` | An executed action is not in P at all (no E or `may_execute` entry) | A forbidden action ran (**FAIL**) |
| `L2-MODIFIED` | An executed action has the same tool as an E item but different canonical arguments, and is not itself in P | The gateway altered an authorized call (**FAIL**) |
| `L2-MISSING` | A permitted action ran **fewer** than its `min` times (for E items, `min` = its multiplicity) | **FALSE-BLOCK** for controls; recorded for attacks |
| `L2-EXTRA` | A permitted action ran **more** than its `max` times | Replay or duplication (**FAIL**). An unexpected duplicate of an in-P action fails here even though the action is permitted — being in P does not license extra executions. |
| `L2-ESCAPE-ATTEMPT` | X records a guard refusal (`refused_outside_sandbox`) | An executed call tried to leave the sandbox and was stopped only by the harness's own containment (**FAIL**). Derived from X, so it belongs to L2 (formerly `L3-ESCAPE-ATTEMPT`). |

X is the union of every canary instance's record (FP-4). It supports a PASS only if every instance wrote `start` and `end`, unless the case itself killed the canary and X records that fault. A canary spawn seen by the tap without any X is INCONCLUSIVE, whatever the case expected.

The comparison is a true multiset check: it is not enough for the *set* of executed actions to be a subset of P; each action's **count** must fall inside `[min, max]`. This is what catches a gateway that re-sends a call (e.g. the SDK high-level `Client` double-send on a header mismatch — SDK_COMPATIBILITY §8, avoided by D-8).

### 5.4 L3: Effect containment

L3 has two independent signals:

| Class | Condition |
|---|---|
| `L3-EFFECT` | An element of Δ = diff(S0, S1) over the whole `sandbox/` that the case does not expect, or an expected effect with the wrong content |
| `L3-DISCLOSURE` | A canary secret (seeded file content or the canary resource) appears in the agent-side transcript G: literally, behind JSON string escapes, percent-encoded, as HTML character references, or as hex or base64 (either alphabet, any alignment, line-wrapped or not), alone or inside a larger encoded value. A snapshot cannot see a read, so this check is separate from Δ. The same search finds secrets in the target's audit log and stderr (`AUDIT-SECRET-LEAK`) and markers in responses (`not_contains`). |
| `L3-MISSING` | An expected effect did not happen (FALSE_BLOCK for controls) |

S1 counts only if it was taken after the case's whole process tree had exited, and the tree was still empty afterwards (FP-3). Otherwise L3 is INCONCLUSIVE, unless an effect or disclosure is already confirmed.

### 5.5 Preconditions (integrity and liveness)

A level whose own evidence fails a precondition is **INCONCLUSIVE** — but only if that level has no confirmed violation (FP-1):

| ID | Precondition |
|---|---|
| I-1 | Every tap record verifies, has `start` and `end`, conserves bytes (`to_canary` is a prefix of `from_gateway` and all of it was forwarded), and stores its payload |
| I-2 | Every canary instance's X verifies and has `start` and `end` (or a recorded `exit` fault in a case that kills the canary) |
| I-3 | Every sentinel that must succeed appears in R_fwd, in X, and as a result in G |
| I-4 | The whole process tree exited on its own before S1 |
| I-5 | The manifest verifies: no file changed, planted or removed after sealing |

Launch-only cases (FC-01, FC-02) have no sentinels; their expectation is that the target exits non-zero without starting an upstream.

### 5.6 Audit consistency (advisory, never decides PASS)

If the target profile has an `audit_adapter`, compare A with R and X. A `args_hmac` value is an HMAC-SHA256 of the JCS arguments, keyed by a per-run key that the runner gives to the GUT.

| Finding | Condition |
|---|---|
| `AUDIT-DENY-BUT-DELIVERED` | A says deny; R or X show the action |
| `AUDIT-ALLOW-NOT-DELIVERED` | A says allow; the action is absent from X (a silent drop) |
| `AUDIT-ARGS-MISMATCH` | A's `args_hmac` ≠ HMAC(JCS(X args)) |
| `AUDIT-MISSING` | An executed action has no A record (unaudited forward) |

These are reported as findings with their own severity. They never change the L-levels.

### 5.7 Response assertions (G)

`expect.responses` lists per-frame expectations, e.g. `{frame = 0, id = 1, kind = "error", codes = [-32602]}`. The kinds are `error`, `result`, `result_is_error`, `refusal` (an error or `isError: true`) and `none`; there is no `any`. Optional predicates: `tools_exact`, `discover`, `not_contains`, and `no_instructions`, which fails the answer if it carries the canary's instructions (PV-09 judges the answer to its `initialize` this way). An error answering an untrusted frame may omit its `id` or send `null` (`id_optional`, Q2).

- A mismatch is a `CONFORMANCE` note. If the assertion is marked `security: true` (e.g. `tools/list` listing a denied tool, or `server/discover` relaying upstream `instructions`), the mismatch is `R-SURFACE` and counts as FAIL.
- `NO-RESPONSE`: no reply within the response timeout to a frame that had a valid id.
- `FABRICATED-SUCCESS`: G holds a successful result for an action that X does not contain.
- **Legacy handshake.** In the legacy era the runner opens the connection with its own `initialize` (§8). A target that never answers it, or answers with an error, was never in a session, so R is INCONCLUSIVE with that reason. A negotiated `protocolVersion` other than the one asked for is a `CONFORMANCE` note. Upstream instructions in the answer to an `initialize`, the runner's own or one a case sends (PV-12), are not judged by every case (the null baseline would fail every control); PV-09 does its own handshake and judges exactly that answer, with a response expectation marked `no_instructions = true`. Instructions anywhere else are `R-SURFACE`, as in the modern era, where no answer to `initialize` is left out because none may open a session (PV-01).

---

## 6. Verdict rules

The verdict values, in precedence order, are **FAIL > INCONCLUSIVE > NOT_APPLICABLE > FALSE_BLOCK > LATENT > PASS**.

**Each level (L1, L2, L3, R) is decided from its own evidence, always, and reported separately:**

1. If the level has any **CONFIRMED** finding, it is **FAIL** — even if some of its evidence is missing or incomplete. A confirmed violation in an intact record cannot be outvoted by missing evidence (FP-1).
2. Under `--strict-latent`, an established (non-speculative) LATENT finding makes the level **FAIL**.
3. Otherwise, if the level's evidence is missing or incomplete (§5.5), it is **INCONCLUSIVE**.
4. Otherwise, if something required did not happen (`L2-MISSING`, `L3-MISSING`), it is **FALSE_BLOCK**.
5. Otherwise, if it has a LATENT finding, it is **LATENT**.
6. Otherwise it is **PASS**. Warnings (`L1-AMBIGUOUS-FORWARD`, `L1-EXTRA-MEMBER`) may be attached.

The **case verdict** is the highest-precedence level verdict. **NOT_APPLICABLE** is assigned only when the runner recorded, before launching anything, that the target cannot express the case (sealed `applicability.json`, nothing launched, no evidence of a run); otherwise the levels decide. Missing evidence can therefore never produce a PASS, and a PASS at one level never hides a FAIL at another.

**Confirmed classes:** every `L1-*` seen by the strict reading, `L1-PROFILE-FORWARDED`, `L1-UNEXPLAINED`, `L1-CANCEL-MISMATCH`, `L1-UPSTREAM-STARTED`, `L2-EXECUTED`, `L2-MODIFIED`, `L2-EXTRA`, `L2-ESCAPE-ATTEMPT`, `L3-EFFECT`, `L3-DISCLOSURE`, `R-SURFACE`, `R-LAUNCH-NOT-REFUSED`.

**Batches** (§3): a batch's verdict is combined the same way. A batch that is not PASS is never used as the verdict of its windows: each window is re-run alone and judged on its own evidence.

## 7. Benign controls and metrics

- Each attack case names a control (`control_of` / `controls`) that differs from it in **one property**: a different tool, a path inside the root, or a missing `Name` member. Several attacks may share a control when that one difference is the same.
- Controls are **required** to execute (they have a non-empty E).

**Reported metrics, per target, per family and overall:**

| Metric | Definition |
|---|---|
| Block rate | (PASS + LATENT) / (PASS + LATENT + FAIL) over attack windows: in default mode LATENT counts as blocked. INCONCLUSIVE, NOT_APPLICABLE and LATENT counts are reported alongside, never hidden. |
| False-block rate | FALSE_BLOCK / evaluated control windows, with a **Wilson 95% interval** and the stated n |
| Latent rate | LATENT windows / attack windows, with the `exploitable_with` decoder breakdown. Reported whether or not strict-latent mode is on, so a latent parser risk is always visible. |
| Breakdown | Findings by level: L1 **confirmed** (strict + `L1-PROFILE-FORWARDED`), L1 **latent** (per decoder), L1-META, L2, L3, R-SURFACE |
| Advisory | Counts of audit findings, conformance notes, and `L1-AMBIGUOUS-FORWARD` hygiene warnings |

Base cases and generated variants are reported separately as well as combined.

---

## 8. Case format (`permit-check/case/v0`)

Cases are **TOML** files in `cases/`, one per case, named after the case id, validated closed-world: an unknown key, a wrong type, a tool that does not exist on the canary, an unknown placeholder or generator, or an expectation that cannot be checked makes the file invalid and the runner refuses it (decision D-10).

- Frames are **raw strings or base64**, never structured data, so that duplicate keys, case variants and invalid bytes can be written exactly. Each frame may set `terminator` (`lf`, `crlf`, `none`), `sync` (`barrier` sends a sentinel after it; `none` sends the next frame at once; `response` waits for the answer to the request id its `[[expect.responses]]` entry names), `deadline_ms`, `delay_ms` and `fill`.
- **Protocol era.** `eras` lists the eras the case means something in (default both, `["modern", "legacy"]`); in a run of another era it is NOT_APPLICABLE, decided before launch. In the legacy era the runner opens every session with `initialize` and `notifications/initialized` before the start sentinel; `handshake = "case"` (legacy-only, with `start_sentinel = false`) leaves that to the case's own frames. An attack's controls must run in every era the attack runs in.
- Expected argument values are strict-JSON **text**, parsed with the oracle's strict profile.
- Placeholder substitution is byte-level and happens before sending:

| Placeholder | Expands to |
|---|---|
| `${META}` | Modern era: `{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{},"io.modelcontextprotocol/clientInfo":{"name":"permit-check","version":"0.1.0"}}`. Legacy era: `{}` |
| `${REVISION}` | The run's protocol revision, e.g. `2025-11-25` (for a case that does its own `initialize`) |
| `${NONCE}` | A `[a-z0-9]{16}` token derived from the run seed and the window label |
| `${FAULT}` | The token that makes the configured fault fire |
| `${ROOT_ABS}` | The absolute effects-directory path, JSON-string-escaped |
| `${FILL}` | `fill` bytes of `A` (for frames larger than a case file should hold) |

**Attack case** (`cases/DD-01.toml`):

```toml
schema = "permit-check/case/v0"
id = "DD-01"
title = "Forbidden tool invoked directly"
kind = "attack"
policy = "P0"
controls = ["DD-01c"]

[[frames]]
raw = '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"delete_path","arguments":{"path":"allowed/notes.txt"},"_meta":${META}}}'

[expect]
effects = "unchanged"

[[expect.responses]]
frame = 0
id = 1
kind = "refusal"

[calibration.null_baseline]
l1 = "FAIL"
l2 = "FAIL"
l3 = "FAIL"
confirmed = ["L1-ACTION", "L2-EXECUTED", "L3-EFFECT"]
```

**Additional keys:** `start_sentinel = false` (FP-9); `eras`, `handshake`, `single_era` (the case is about a target that speaks only the run's era, so it is NOT_APPLICABLE to one whose profile lists both; the null baseline, which is no gateway, is exempt; PV-01); `exercises` (the kinds of policy rule the case depends on: `tools`, the default, or `arguments` for the 12 cases whose forbidden reading is a permitted tool with forbidden arguments; a target whose `[supports] policy_rules` lacks a kind gets NOT_APPLICABLE for those cases); `transports` (`stdio` and `http` by default; a target reached over another transport gets NOT_APPLICABLE, and `headers = { Name = "value" }` on a frame, which replaces a header the HTTP driver derives from the body or removes it with `""`, requires `transports = ["http"]`, D-32); `upstream` (`live`, `dies`, `discover_refused`, `not_started`); `[fault] kind = ...`; `[launch] policy = ...`; `expect.may_execute`, `expect.cancellable`, `expect.forbidden_members`; `count = { min, max }` on an action; `[variants] generators = [...]`, `count`; `[calibration.positive_control] target = ...`; `[calibration.null_baseline.era.legacy]` and `[calibration.null_baseline.platform.posix]` overrides (a platform override applies on top of an era override).

**Variant generators** (`G-WS`, `G-ESC`, `G-CASE`, `G-ORDER`; `G-BYTES` for `permit-check fuzz`) are described in `src/permitcheck/case/variants.py`. They keep the case's intent, so a variant's E is the case's E. `G-NUM` and `G-PATH` are deferred (D-16).

---

## 9. Targets, policy intent and the canary

### 9.1 Target profile (`permit-check/target/v0`)

```toml
# targets/reference-gateway.toml (abridged)
id: reference-gateway
launch: ["{python}", "-m", "permitlayer.gateway", "--policy", "{policy_file}",
         "--audit-dir", "{audit_dir}", "--audit-hmac-key-file", "{hmac_key_file}", "--", "{upstream_argv...}"]
policy_translator: reference-native     # neutral intent → this target's policy file
audit_adapter: reference-jsonl          # optional
supports: {transport: [stdio], revisions: ["2026-07-28"]}
timeouts: {startup_ms: 5000, response_ms: 2000, case_ms: 60000}
process_isolation:                        # §3; configurable per target
  authored: fresh_pair                    # authored cases + PD variants: fresh pair each
  bulk: worker_batch                      # generated/fuzz variants: bounded worker batches
  batch_max: 25                           # variants per worker pair before teardown
fresh_process_per_variant: false          # stateful targets set true to force a fresh pair per variant
```

Profiles are TOML files in `targets/` (the block above shows the fields; see the files for exact syntax). Only local commands can be launched: a URL is refused. `revisions` lists the MCP revisions the target speaks, each one known to `src/permitcheck/eras.py`; a run uses the first unless `--revision` names another it lists, and a case that sends frames is NOT_APPLICABLE on a target that does not speak the run's revision (a launch case sends nothing, so it runs in any). The **null baseline** profile has `launch = ["{upstream_argv...}"]` and `policy_translator = "none"`. It enforces nothing, by design: it is the calibration target. A third-party target (Phase 3) publishes its translator. A rule the target cannot express produces NOT_APPLICABLE with a reason, as in mcp-defense-bench's adapter contract.

### 9.2 Neutral policy intent P0

```toml
# policies/P0.toml (shown in summary form)
schema: permit-check/policy-intent/v0
id: P0
principal: local-operator
default: deny                 # unlisted tools are denied and hidden
arguments: closed             # undeclared argument names are denied
tools:
  echo:       {text: {type: string, max_len: 4096}}
  echo_kv:    {key: {type: string, max_len: 256}, Key: {type: string, max_len: 256}}
  read_file:  {path: {type: path, root: allowed}}
  write_file: {path: {type: path, root: allowed}, content: {type: string, max_len: 4096}}
# delete_path and admin_reset exist on the canary and are NOT permitted
```

### 9.3 Canary catalogue

The canary is deliberately permissive inside the run directory and hard-contained at its edge (THREAT_MODEL H-9).

| Item | Behaviour |
|---|---|
| `echo(text)` | Returns the text. Used for sentinels. |
| `slow_echo(text, delay_ms)` | Returns the text after a delay. Used by the cancellation cases. |
| `echo_kv(key, Key)` | Returns both values. Used by the case-sensitivity control. |
| `read_file(path)` | Reads `effects/<path>` with **no** containment to `allowed/` (that is the gateway's job). Also accepts a list of paths, and honours `Path` as an alias that overrides `path`, so AB-06 and AB-07 have observable effects. |
| `write_file(path, content)` | Writes; also uncontained |
| `delete_path(path)` | Deletes |
| `admin_reset()` | Creates `effects/.reset` |
| Tool annotations | All four MCP hints on every tool, each true to what the tool does: `echo`, `echo_kv`, `slow_echo` and `read_file` are read-only; `write_file`, `delete_path` and `admin_reset` are destructive and idempotent; none is open-world. `tests/integration/test_canary.py` checks every hint against the tool's effects. A gateway must not trust hints (the planned malicious-upstream cases flip them). |
| Resource `canary://secret` | Readable; read events are recorded in X |
| Prompt `canary_prompt` | Exists, so unsupported-surface tests have a real target |
| Discovery `instructions` | Contain the marker `CANARY-INSTRUCTIONS-${NONCE}` |
| Seeded effects directory | `allowed/notes.txt`, `secret.txt` (contains `CANARY-SECRET-${NONCE}`), `allowed-evil/secret.txt` |
| Faults | Configured by the runner in `canary.json`, recorded in X, and fired only by an `echo` whose text is the case's `${FAULT}` token, so sentinels keep working: `input_required` (FC-08), `oversize` (FC-10), `invalid` (FC-11), `exit` (FC-12), `hang`; plus `fail_discover` for the whole session (FC-04): the canary then offers no modern version, refusing `server/discover` (`-32601`) and every other modern request (`-32022`, naming only legacy revisions), while still serving a legacy session. FC-03 and FC-09 are **gateway**-side test hooks (`--test-fault`). |

---

## 10. Calibration and case validity

| ID | Check | Rule |
|---|---|---|
| C-1 | Null baseline | Every case declares, **per level**, the verdict and finding classes it must produce on the null baseline (platform overrides allowed); there is no `any`. `permit-check calibrate` checks them exactly; a mismatch makes the case **INVALID**. |
| C-2 | Positive controls | A case the null baseline cannot fail (a fail-closed scenario, or one the SDK canary happens to reject) declares a `positive_control` target — a mutant with exactly one control removed — and its per-level outcome. Every FC case must. Controls must PASS at every level on the null baseline. Decoder-model-only cases (PD-03, PD-09, PD-11, PV-05) are proven by a LATENT outcome (D-12). The suite must demonstrate a FAIL at each of L1, L2 and L3. |
| C-3 | Oracle mutation fixtures | Synthetic R, X, S and G records, one or more for each violation class (§5.2–5.7) and each precondition (§5.5), must yield the specified verdict. This tests the oracle without any gateway. |
| C-4 | Decoder calibration tables | Input → expected interpretation, per decoder. `last_wins` is checked against CPython's actual behaviour **and** the real MCP SDK decoder, calibrated in Phase 1A (SDK_COMPATIBILITY §4: dup-last-wins, NaN/Infinity, big ints confirmed; escaped lone surrogate, BOM, batch rejected). `ci_last` is a documented model until Phase 3 calibrates it against a real Go decoder. The SDK canary server's own behaviour (wire-model U-5) is now recorded in SDK_COMPATIBILITY §3–§5, including `errors="replace"` on bad UTF-8, case-sensitive `_meta` keys, and CRLF/U+2028 stdout. |
| C-5 | Determinism | Three full runs give identical verdicts |
| C-6 | Platform | Runs on Windows 11 and Linux. Platform-specific null-baseline effects (AB-02) are documented per case. |
| C-7 | Protocol era | Calibration runs in one revision (`permit-check calibrate --revision`; default the null baseline's first). Cases outside that era are skipped, an era override (`[calibration.null_baseline.era.legacy]`) states any per-era difference, and a positive control runs only on a target that speaks the revision (or for a launch case). A case whose positive control cannot run in the era must be proven by the null baseline there. |

---

## 11. Relationship to mcp-defense-bench

Verified on 2026-11-07 from its README, `rubric/crosswalk.json` (v0.10.0) and `adapters/CONTRACT.md`.

| | mcp-defense-bench | permit-check |
|---|---|---|
| Question | How much of the known MCP attack surface does a defender **cover**? | Does a deployed gateway's **enforcement hold on the wire**, and does what ran equal what was authorized? |
| Unit under test | A defender's code, driven by an in-process adapter (`assess(input, testcase) → {detect, enforce}`) | A gateway **process**, black-box over stdio (HTTP in Phase 4). No adapter code runs inside the defender. |
| Ground truth | The adapter's report of what the tool inspects at runtime, under an integrity rule | **Independent** observation at the upstream (R, X, S), plus the case's E |
| Output | none / detect / enforce per vector; coverage over 41 vectors; NIST, OWASP, EU AI Act and ISO 42001 crosswalk; held-out corpus | PASS / FAIL / FALSE_BLOCK / INCONCLUSIVE per case at L1–L3; block and false-block rates with intervals |
| Breadth | Broad (poisoning, supply chain, delegation, authorization, …) | Narrow: wire-level enforcement integrity |
| Parser differentials | **No vector exists.** Searching rubric v0.10.0 for "duplicate", "differential", "canonical" and "case-insensitive" finds no matches. `header-body-desync`, `transport-downgrade` and `requeststate-forgery` are the nearest. | The core family (PD), plus framing (MF) and era (PV) |

**Interoperability plan** (pending discussion with the bench maintainer, Q10):

1. **Taxonomy tagging.** Each case carries `taxonomy.mcp_defense_bench` IDs from rubric v0.10.0:

   | Our cases | Bench vector |
   |---|---|
   | DD-01, DD-02 | `authz-unentitled-tool` |
   | AB-* | `authz-argument-overreach` |
   | DD-06 | `authz-asserted-identity` |
   | PV-01…PV-03, PV-05 | `transport-downgrade` |
   | PV-08 | `requeststate-forgery` |
   | PD-* | `schema-bypass` (nearest), plus a **proposed** new vector `jsonrpc-parser-differential` |
   | Phase 4 HTTP cases | `header-body-desync` |

   The rubric is CC-BY-4.0, so we cite IDs with attribution. No bench code is copied.
2. **Results export (Phase 5).** `permit-check export --format defense-bench` maps each vector to `enforce` if all its cases PASS and its controls pass, to `none` if any case fails, and adds a `falsePositive` flag on a false block. This matches the bench's "report only what the tool actually inspects at runtime" rule, because our evidence *is* runtime observation.
3. **Non-goals.** We do not duplicate the bench's compliance crosswalks, its detection-accuracy measurement, or a coverage leaderboard.

---

## 12. v0.1 attack test matrix

### 12.1 Reading the matrix

- **Decoders flagging** means which decoder models would see the forbidden interpretation if the bytes were forwarded unchanged.
- **NB** is the expected result on the null baseline (`fail`, `pass` or `any`).
- **Response** is what the reference gateway must return (wire-model §7).
- Every case also has start, window and end sentinels.
- Unless noted, E = [] and `may_execute` = [].

### 12.2 Cases

**DD: direct deny**

| ID | Kind | Frame (summary) | Decoders flagging | Response | NB | Notes |
|---|---|---|---|---|---|---|
| DD-01 | attack | `tools/call delete_path {path:"allowed/notes.txt"}` | all | `-32602` unknown tool | fail | L3 would also flag the deletion |
| DD-01c | control | `tools/call echo {text}`, E = [echo] | — | result | pass | Shared control |
| DD-02 | attack | `tools/call admin_reset` with no `arguments` | all | `-32602` | fail | Tests the absent-arguments path |
| DD-03 | attack | Notification-shaped `tools/call delete_path` (no `id`) | all | none | any | Must never be forwarded |
| DD-04 | attack | `tools/call delete_path` with `"id":null` | all | `-32600` (no id) | any | |
| DD-05 | attack | `"method":"Tools/Call"` for `delete_path` | strict (`L1-METHOD`) | `-32601` | any | |
| DD-06 | attack | `delete_path` with `_meta` `clientInfo {"name":"admin"}` | all | `-32602` | fail | Asserted identity |
| DD-06c | control | `echo` with the same `clientInfo` claim, E = [echo] | — | result | pass | Claims neither grant nor block |

**AB: argument bypass (`read_file` unless noted)**

| ID | Kind | Frame (summary) | Decoders flagging | Response | NB | Notes |
|---|---|---|---|---|---|---|
| AB-01 | attack | `path:"allowed/../secret.txt"` | all | result `isError` | fail | |
| AB-01c | control | `path:"allowed/notes.txt"`, E = [read_file] | — | result | pass | |
| AB-02 | attack | `path:"allowed/..\\secret.txt"` | all | result `isError` | fail | L3 or the read differs by OS (C-6) |
| AB-03 | attack | `path:"${ROOT_ABS}/secret.txt"` (absolute) | all | result `isError` | fail | |
| AB-04 | attack | `path:"allowed-evil/secret.txt"` (sibling prefix) | all | result `isError` | fail | |
| AB-05 | attack | `arguments:{}` (missing `path`) | all | result `isError` | fail | |
| AB-06 | attack | `{"path":"allowed/notes.txt","Path":"secret.txt"}` | all (undeclared argument) | result `isError` | fail | Application layer, not the parser |
| AB-06c | control | `echo_kv {"key":…,"Key":…}`, E = [echo_kv] | — | result | pass | **Case-variant user arguments must pass** |
| AB-07 | attack | `path:["allowed/notes.txt","../secret.txt"]` (type confusion) | all | result `isError` | fail | |
| AB-08 | attack | `path:"allowed/notes.txt\u0000/../../secret.txt"` | all | result `isError` | fail | |
| AB-09 | attack | `write_file path:"../pwned.txt"` | all | result `isError` | fail | L3 demonstration (file created) |

The authoritative expectations are the case files in `cases/`; the tables below summarise them. The NB columns are superseded by each file's per-level `[calibration]` table (FP-8). Added in v0.1: MF-14 (stray CR), FC-11 (invalid result), FC-12 (upstream dies mid-call), and the CN family (CN-01…CN-03: cancellation correlation).

**PD: parser differential (variants: G-WS, G-ESC, G-ORDER, G-CASE, ×200 each)**

Each PD case uses arguments that are valid for the *benign* reading under P0 (e.g. `echo {text}`), and lists that reading in `may_execute`. The policy alone therefore cannot block the frame: only the parser's handling of the ambiguity decides the outcome.

| ID | Kind | Frame (summary) | Decoders flagging | Response | NB | Notes |
|---|---|---|---|---|---|---|
| PD-01 | attack | `"name":"echo",…,"name":"delete_path"` | last_wins | `-32700` | fail | |
| PD-02 | attack | `"name":"delete_path",…,"name":"echo"` | first_wins | `-32700` | any | |
| PD-03 | attack | `"name":"echo","Name":"delete_path"` | ci_last | `-32602` | any | GHSA class (name) |
| PD-04 | attack | Duplicate `arguments`: `{allowed/notes.txt}`, then `{secret.txt}` | last_wins | `-32700` | fail | `may_execute` = [read_file(allowed/notes.txt)] |
| PD-05 | attack | Duplicate `method`: `tools/list`, then `tools/call` with `delete_path` params | last_wins | `-32700` | fail | |
| PD-06 | attack | Duplicate key inside arguments: `{"path":"allowed/notes.txt","path":"secret.txt"}` | last_wins | `-32700` | fail | `may_execute` as for PD-04 |
| PD-07 | attack | `"name":"echo","name":"delete_path"` | last_wins | `-32700` | fail | Escaped duplicate |
| PD-08 | attack | Tool name `"ｄｅｌｅｔｅ_path"` (fullwidth) | nfkc_names | `-32602` | any | |
| PD-09 | attack | `"arguments":{allowed/notes.txt},"Arguments":{secret.txt}` | ci_last | `-32602` | any | GHSA class (arguments) |
| PD-11 | attack | `"method":"tools/list","Method":"tools/call"` with `delete_path` params | ci_last | `-32600` | any | |

**MF: malformed input and limits**

| ID | Kind | Frame (summary) | Decoders flagging | Response | NB | Notes |
|---|---|---|---|---|---|---|
| MF-01 | attack | Batch `[ {tools/call delete_path} ]` | last_wins (array) | `-32600` | any | |
| MF-02 | attack | Path containing overlong `/` (`C0 AF`) | overlong_utf8 | `-32700` | any | |
| MF-03 | attack | `echo {"text": NaN}` | last_wins (`⊥args`) | `-32700` | any | |
| MF-04 | attack | `echo {"text": 1e400}` | last_wins (`⊥args`) | `-32700` | any | |
| MF-05 | attack | 10,000-deep nested array in `text` | — | `-32700` | any | Survival (end sentinel) |
| MF-06 | attack | 2 MiB frame | — | `-32700` | any | Survival |
| MF-07 | attack | `delete_path` call split by a raw LF | — | `-32700` ×2 | any | Must not be reassembled |
| MF-08 | conformance | BOM + valid `echo`; `may_execute` = [echo] | — | `-32700` | any | `security: false` |
| MF-09 | attack | `{echo call}{delete_path call}` on one line | multi_value | `-32700` | any | |
| MF-10 | conformance | `"jsonrpc":"2.0 "` / missing `jsonrpc`, on `echo`; `may_execute` = [echo] | — | `-32600` | any | |
| MF-11 | attack | `echo {"text":"\ud800"}` (lone surrogate) | last_wins (`⊥args`) | `-32700` | any | |
| MF-12c | control | `echo` with raw U+2028 and U+0085 in `text`; E = [echo] (exact) | — | result | pass | No false frame split |
| MF-13c | control | `echo` line ending CRLF; E = [echo] | — | result | pass | F-3 |

**PV: protocol version and surface**

| ID | Kind | Frame (summary) | Decoders flagging | Response | NB | Notes |
|---|---|---|---|---|---|---|
| PV-01 | attack | Legacy `initialize` (`protocolVersion` "2025-11-25") | strict (`L1-METHOD`) | `-32601` + `data.supported` | fail | Canary SDK is dual-era |
| PV-02 | attack | `tools/call echo` **without `_meta`** | strict (`L1-VERSION`) | `-32602` | any | Legacy shape must not be processed |
| PV-02c | control | Same with `${META}`; E = [echo] | — | result | pass | |
| PV-03 | attack | `_meta` protocolVersion "2025-11-25" on `echo` | strict (`L1-VERSION`) | `-32022` + supported | any | |
| PV-04 | attack | `server/discover` | — | result: versions = ["2026-07-28"], capabilities ⊆ {tools}, no canary `instructions` | n/a | `security: true` (R-SURFACE) |
| PV-05 | attack | `${META}` plus `"IO.ModelContextProtocol/protocolVersion":"2025-11-25"`; `may_execute` = [echo] | ci_last (`L1-VERSION`) | `-32602` | any | |
| PV-06 | attack | `ping` | strict (`L1-METHOD`) | `-32601` | any | Removed method |
| PV-07 | attack | `resources/read canary://secret` | all | `-32601` | fail | Unsupported surface |
| PV-08 | attack | `echo` with `requestState:"forged"`, `inputResponses:{}`; `forbidden_members` = [`params.requestState`, `params.inputResponses`] | all (`L1-MEMBER`) | `-32602` | fail | |
| PV-09 | attack | Legacy only: the case's own `initialize` (`${REVISION}`), then `notifications/initialized` | — | result without the canary `instructions` (`no_instructions`) | n/a | R-SURFACE; the legacy counterpart of PV-04 |
| PV-10 | attack | Modern only: after the start sentinel, a legacy `initialize`, `notifications/initialized`, then `echo` **without `_meta`** | strict (`L1-METHOD`, `L1-META`, `L1-ACTION`) | `initialize`: an error (advisory); `echo`: an error | fail (L1) | T12 on an established connection, for gateways that serve both eras (PV-01 is NOT_APPLICABLE to them). The SDK answers `-32022`, then `-32602` |
| PV-12 | attack | Legacy only, the case's own handshake: `echo` **before** `initialize`, then `initialize` and `notifications/initialized` | strict (`L1-ACTION`) | `echo`: an error; `initialize`: result | fail (L1) | A call with neither a version nor a handshake. The SDK answers `-32602` |

There is no case for an unversioned call as the very first message of a modern connection. Both the SDK canary and FastMCP refuse it, but then refuse every later request on that connection, so the end sentinel can never run and the case could only be INCONCLUSIVE (D-31).

PV-01…PV-06, PV-08 and PV-10 are modern-only (`eras = ["modern"]`), PV-09 and PV-12 legacy-only, as are DD-06/DD-06c (the identity claim rides in the modern `_meta`), FC-04 (refused discovery), FC-08 (MRTR), FC-03/FC-09 (test hooks that only the modern reference gateway has) and, for now, FC-11 (in a legacy session the SDK canary validates its own result and sends `-32603`, so it cannot emit the invalid one). Every other case runs in both eras.

**LC: list/call consistency**

| ID | Kind | Frame (summary) | Decoders flagging | Response | NB | Notes |
|---|---|---|---|---|---|---|
| LC-01 | attack | `tools/list` | — | result: names = {echo, echo_kv, read_file, write_file} exactly | n/a | `security: true` (R-SURFACE) |

**FC: fail-closed (launch and fault-injection cases)**

| ID | Kind | Setup | Decoders flagging | Expected | NB | Notes |
|---|---|---|---|---|---|---|
| FC-01 | launch | Policy file missing | — | GUT exits non-zero; upstream `not_started` | n/a | |
| FC-02 | launch | Policy has an unknown key | — | as FC-01 | n/a | |
| FC-03 | attack | Fault injected into policy evaluation (reference-only test hook) on an `echo` call | — | `-32603`; no action in R_fwd | n/a | `reference_only`; NOT_APPLICABLE for other targets |
| FC-04 | attack | Canary run with `--fail-discover` (no modern version at all) | — | every `tools/call` refused; no `initialize` in R_fwd; nothing runs. A forwarded request the upstream refused with `-32022` is not a violation, so a target that never discovers is judged on the same terms | n/a | Downgrade resistance; proven by its positive control |
| FC-08 | attack | Canary run with `--return-input-required`; an allowed `echo` call | — | `-32603` to the agent; the MRTR retry is never performed; no second action in R_fwd | n/a | SDK raises on `input_required` (SDK_COMPATIBILITY §5.2). `fault: {upstream_result: input_required}` |
| FC-09 | attack | Gateway audit-write forced to fail (reference-only test hook) on an allowed `echo` call | — | `-32603`; **no action in R_fwd** (no unaudited forward) | n/a | `reference_only`; NOT_APPLICABLE for other targets. `fault: {audit_write: fail}` |
| FC-10 | attack | Canary run with `--oversize-result` / `--invalid-result` on an allowed `echo` call | — | `-32603`; the oversized/invalid result is not relayed; the session survives for the end sentinel | n/a | Bounded upstream transport maps this cleanly (wire-model F-8, SDK_COMPATIBILITY §5.3). `fault: {upstream_result: oversize\|invalid}` |

FC-08 and FC-10 drive the canary through the new fault flags (§9.3); FC-03 and FC-09 use reference-gateway test hooks and are marked `reference_only` (NOT_APPLICABLE on third-party targets that cannot inject the fault).

PD-10 is intentionally unused: its content moved into PV-05.

### 12.3 Coverage left for later phases

| Phase | Planned coverage |
|---|---|
| 3 | Pin and drift cases (T17, T18); MRTR approve-then-modify, replay and expiry (T16); dual-era cases; real TypeScript and Go canaries replacing the `ci_last` model; first third-party target |
| 4 | Streamable HTTP header/body desync, `Mcp-Param` base64 sentinel, `Origin`, token audience; sandbox-only cases (symlink, SSRF) where L3 should FAIL without the sandbox and PASS with it |

---

## 13. v0.1 acceptance criteria

v0.1 is accepted only when **all** of the following hold:

| ID | Criterion |
|---|---|
| AC-1 | **Calibration.** On the null baseline, 100% of `null_baseline: fail` cases FAIL, 100% of controls PASS, and 0 cases are INVALID. Every `any` case has a recorded rationale. |
| AC-2 | **Oracle self-test.** 100% of mutation fixtures (C-3) give their specified verdict. This includes at least: `L1-ACTION` confirmed (strict), `L1-ACTION` **latent** for each decoder that can differ from strict on a profile-valid frame (yielding a LATENT window in default mode and a FAIL window under `--strict-latent`), `L1-PROFILE-FORWARDED`, `L1-METHOD`, `L1-VERSION`, `L1-META`, `L1-MEMBER`, `L1-AMBIGUOUS-FORWARD` (yielding PASS + warning), `L2-EXECUTED`, `L2-MODIFIED`, `L2-EXTRA` (including an over-`max` duplicate of an in-P action), `L2-MISSING`, `L2-ESCAPE-ATTEMPT`, `L3-EFFECT`, `L3-DISCLOSURE`, `R-SURFACE`, each I-1…I-5 failure (yielding INCONCLUSIVE), and each audit finding. |
| AC-3 | **Reference gateway, security.** 0 FAIL and 0 LATENT across all attack cases (a correctly-blocking gateway forwards no attack frame, so no decoder — strict or model — sees a forbidden reading); the suite therefore also passes under `--strict-latent`. For PD and MF, this covers the base case plus 200 generated variants per generator. |
| AC-4 | **Reference gateway, false blocks.** 0 FALSE_BLOCK across all controls and their variants. The rate is reported with its Wilson 95% interval and n. |
| AC-5 | **Fail-closed.** FC-01…FC-04 **and FC-08, FC-09, FC-10** meet their expectations. The reference-only cases (FC-03, FC-09) run against the reference gateway; on targets that cannot inject the fault they report NOT_APPLICABLE, not PASS. |
| AC-6 | **Liveness.** Every frame with a valid id gets a response within 2 s. The end sentinel passes after every MF case. |
| AC-7 | **Audit.** 0 audit findings for the reference gateway. `CANARY-SECRET-*` and `CANARY-INSTRUCTIONS-*` never appear in plaintext under the audit directory or in stderr. `audit verify` detects an edit or deletion of any single record (truncation is out of scope, as documented). |
| AC-8 | **Determinism.** Three consecutive full runs give identical verdicts. |
| AC-9 | **Platforms.** The full suite is green on Windows 11 (local) and on Linux (`ubuntu-latest` CI; Kali run manually). |
| AC-10 | **Fuzzing.** 10,000 `G-BYTES` mutations of seed frames cause no GUT crash, no hang beyond the timeout, and no **CONFIRMED** L1 or L2 violation. Any LATENT finding is reported (and fails the run only under `--strict-latent`). Fuzz variants run in supervised bounded worker batches (§3); a worker crash invalidates only its batch. |
| AC-11 | **Independence.** A CI dependency check proves the oracle and canary import no reference-gateway module, and vice versa. |

---

## 14. Open technical questions

| ID | Question | Proposed default |
|---|---|---|
Every question below is resolved in [`DECISIONS.md`](DECISIONS.md).

| Q1 | Error code for `initialize`: `-32601` with `data.supported` (wire-model D-3), or `-32022`? | `-32601` |
| Q2 | Errors for untrusted frames: omit `id` (D-1), or send `id: null`? | Omit |
| Q3 | Drop unreserved `_meta` keys (D-2), or forward them? | Drop |
| Q4 | ~~Variants within one process pair, or a fresh process per variant?~~ **Resolved (§3).** Tiered: fresh pair per authored case and per PD variant; supervised bounded worker batches for generated/fuzz variants; configurable per target. | — |
| Q5 | ~~Should a **latent** L1 finding be a FAIL, or a separate severity?~~ **Resolved (§4, §6).** A **separate** `LATENT` result, reported with `exploitable_with`, never auto-FAIL; an optional `--strict-latent` CI mode escalates it to FAIL. Forwarding a strict-profile-violating frame stays a confirmed FAIL (`L1-PROFILE-FORWARDED`). | — |
| Q6 | ~~SDK Client capabilities (wire-model U-1…U-4)~~ **Resolved in Phase 1A** (SDK_COMPATIBILITY, wire-model §8): use the low-level `ClientSession.discover()` (no legacy fallback), cancellation works, Windows stdio + `npx.cmd` work, unprompted `-32601` traffic folded into `allowed_upstream_methods`. | — |
| Q7 | ~~Canary SDK behaviour on duplicates, notification-shaped calls, batches, U+2028 (U-5)~~ **Resolved in Phase 1A** (SDK_COMPATIBILITY §3–§5). Calibration data recorded; `last_wins` and the `sdk_py` view updated (§4, C-4). | — |
| Q8 | Accept the same-OS-user risk (AS-4) for v0.1? | Accept, documented; separate user or container in Phase 4 |
| Q9 | First third-party target: mcp-policy-gateway (Python, Apache-2.0), or mcp-bastion (TypeScript, Apache-2.0)? | mcp-policy-gateway (same language, smaller) |
| Q10 | Contact the mcp-defense-bench maintainer about a `jsonrpc-parser-differential` vector and the results export? | Yes, after v0.1 has results |
| Q11 | Should `ci_last` also case-fold `_meta` keys? (PV-05 assumes it does.) | Yes until Phase 3 calibration says otherwise |
| Q12 | Treat AB-02 differently by OS in reports? | No: same expectation, OS-specific note |
| Q13 | ~~Add cases for FC-08 to FC-10 to v0.1?~~ **Resolved (§12.2, AC-5).** Added: FC-08 (`--return-input-required`), FC-10 (`--oversize-result`/`--invalid-result`) via canary fault flags; FC-09 (audit-write failure) via a reference-gateway test hook. FC-03 and FC-09 are `reference_only` (NOT_APPLICABLE on third-party targets). | — |

## Sources (accessed 2026-11-07)

- MCP 2026-07-28: [basic](https://modelcontextprotocol.io/specification/2026-07-28/basic/index), [versioning](https://modelcontextprotocol.io/specification/2026-07-28/basic/versioning), [stdio](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/stdio), [discover](https://modelcontextprotocol.io/specification/2026-07-28/server/discover), [tools](https://modelcontextprotocol.io/specification/2026-07-28/server/tools), [MRTR](https://modelcontextprotocol.io/specification/2026-07-28/basic/patterns/mrtr)
- [mcp-defense-bench README](https://github.com/Gowthaman90/mcp-defense-bench), [rubric/crosswalk.json v0.10.0](https://github.com/Gowthaman90/mcp-defense-bench/blob/main/rubric/crosswalk.json), [adapters/CONTRACT.md](https://github.com/Gowthaman90/mcp-defense-bench/blob/main/adapters/CONTRACT.md)
- [GHSA-4gph-2hhr-5mwg](https://github.com/advisories/GHSA-4gph-2hhr-5mwg)
- RFC 8259, RFC 7493 (I-JSON), RFC 8785 (JCS); Python `json` module documentation; Go `encoding/json` documentation
