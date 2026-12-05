# Decision register (v0.1)

Each entry records a decision, the alternatives, and where the code and tests
enforce it. "Phase 1B" refers to the engineering review that identified the
ten false-PASS risks FP-1…FP-10.

## Resolved open questions (oracle.md §14)

| ID | Decision | Rationale | Enforced by |
|---|---|---|---|
| Q1 | `initialize` gets `-32601` with `data.supported`. PV-01 accepts `-32601` **or** `-32022`: the security property is that it is refused and never forwarded, not one implementation's code. | A modern-only server does not know the method; `-32022` is for a modern request at an unsupported version. | `permitlayer/envelope.py`; `cases/PV-01.toml` |
| Q2 | Errors for untrusted frames omit `id`. The harness accepts an omitted **or** null `id` (`id_optional`). | MCP types the error `id` as optional; echoing an ambiguous id is avoided. | `envelope.py`; `oracle/responses.py` |
| Q3 | Unreserved agent `_meta` keys are dropped, never forwarded. For a `canonical` target the upstream `_meta` must be exactly the three SDK-stamped keys. | An agent must not control an upstream metadata channel. | `upstream.py` `_stamp`; `oracle/l1.py` `_extras` |
| Q4 | Tiered isolation: fresh pair per authored case; batches of `batch_max` (25) for generated windows; every window of a non-PASS batch re-run alone. | Batching is ~20× cheaper; fresh-pair confirmation keeps it from hiding anything. | `runner/bulk.py` |
| Q5 | LATENT is a separate verdict, never auto-FAIL; `--strict-latent` escalates established models. | See FP-2. | `oracle/model.py` |
| Q8 | Same OS user accepted for v0.1, with structural hardening: reviewed local profiles only (no URL targets), minimal child environment, runner-written configuration, opaque tap argument, evidence outside the sandbox, manifest digest in every report. | Containers/separate users are Phase 4. | `case/loader.py` (`load_target`), `runner/launch.py` |
| Q9 | First third-party target deferred until the framework works. Choose for parser-family diversity from the Python canary (e.g. a TypeScript gateway), after checking existence, licence and maturity. | A second Python target would share the canary's parser family. | — |
| Q10 | The case taxonomy stays independent of mcp-defense-bench; cases carry bench IDs as tags. Contact the maintainer once v0.1 evidence is reproducible. | — | `cases/*.toml` `[taxonomy]` |
| Q11 | `ci_last` folds envelope and params member names. A separate `ci_meta` folds `_meta` keys too and is marked **speculative**: its findings are LATENT, flagged `speculative`, and never escalated by `--strict-latent`. | No decoder is known to fold `_meta` keys. | `oracle/decoders.py`; PV-05 |
| Q12 | AB-02 has one security expectation on every OS; the null-baseline effect is calibrated per platform (`[calibration.null_baseline.platform.posix]`). | On POSIX `..\x` is a file name. | `cases/AB-02.toml` |
| Q13 | FC-08, FC-09, FC-10 are in the matrix; FC-11 (invalid result) and FC-12 (upstream dies mid-call) added. | Mission items 8–10. | `cases/FC-*.toml` |

## Phase 1B false-PASS risks

| ID | Resolution | Tests |
|---|---|---|
| FP-1 | Each level is decided alone: confirmed violation → FAIL before any missing evidence is considered. | `test_confirmed_violation_survives_a_killed_tap`, `test_fail_beats_inconclusive_across_levels` |
| FP-2 | Profile-valid = framing + strict JSON profile only. Forwarding a profile-invalid frame is `L1-PROFILE-FORWARDED` (CONFIRMED). On a profile-valid frame the strict exact-case reading decides; LATENT only when that reading is permitted and a non-strict model's reading is not. Only `ci_last`, `ci_meta`, `nfkc_names` can differ from strict on a profile-valid frame. Unclassifiable frames are `L1-UNEXPLAINED`. | `test_oracle_l1.py` (CONFIRMED vs LATENT section) |
| FP-3 | X has `start`/`end`; a canary killed by the case itself is recognised by its recorded `exit` fault. S1 is taken only when the whole process tree is gone, and that is re-checked afterwards; timeouts terminate the tree and are recorded. A spawned canary with no X is INCONCLUSIVE even in a launch case (found by calibration). | `test_effect_by_a_descendant_that_outlives_the_target_is_still_caught`, `test_spawned_canary_without_an_execution_record_is_inconclusive_even_in_a_launch_case` |
| FP-4 | One exclusive-create file per instance; the oracle evaluates the union. | `test_two_instances_never_share_or_overwrite_a_file`, `test_second_tap_instance_is_evaluated_too` |
| FP-5 | `evidence/` is a sibling of `sandbox/`; the canary guard and the snapshots both use `sandbox/`. | `test_evidence_directory_is_unreachable_through_tool_paths` |
| FP-6 | `to_canary` must be a prefix of `from_gateway`; any shortfall (even one explained by a write error) blocks PASS; undelivered frames are classified and reported `delivered: false`. | `test_forbidden_frame_emitted_but_never_delivered_is_still_a_failure`, `test_benign_undelivered_suffix_prevents_pass` |
| FP-7 | L1 is an allowlist: sentinel, explained protocol traffic (incl. the client's `-32601` answers to real server requests, matched by id), permitted action, or violation. | `test_unexplained_frame_is_a_confirmed_violation` |
| FP-8 | Every case declares one verdict per level (no `any`) and the expected finding classes, for the null baseline and/or a positive-control target; `calibrate` checks them exactly; tools must exist on the canary. | `permit-check calibrate`; `test_case_loader.py` |
| FP-9 | End sentinel mandatory; start sentinel optional (`start_sentinel = false`, used by PV-01). Frames sent before the first sentinel get the start-up deadline. | `test_start_sentinel_is_optional_and_end_sentinel_is_not` |
| FP-10 | Only CR immediately before LF is a line ending; any other CR makes the frame profile-invalid, in the gateway and in the oracle. G-WS never inserts CR. No smuggling reproduction frame is committed (MF-14 uses a harmless trailing `\r `). | `test_any_cr_that_is_not_the_line_ending_is_stray`, `test_stray_cr_is_flagged`, MF-14 |

## Document inconsistencies resolved

| # | Resolution |
|---|---|
| 1 | `sdk_py` is defined once, in oracle.md §4 and `oracle/decoders.py`. |
| 2 | PV-02 (no `_meta`) is `L1-META` (and `L1-ACTION`, since the call is not permitted). |
| 3 | PD-08 is judged by the strict `L1-ACTION` check; `nfkc_names` only explains it. |
| 4 | CR policy stated identically in wire-model F-3, oracle §4, SDK_COMPATIBILITY §6 (FP-10). |
| 5 | *In flight*: from acceptance into the bounded queue until the response is written or the request is cancelled (wire-model §5). |
| 6 | The request queue holds at most 32 requests; overflow gets `-32603`. |
| 7 | Timeouts: response deadline 2 s per frame (start-up frames 20 s); per-frame override `deadline_ms`; case budget 60 s; exit budget 10–15 s; gateway discovery 10 s; upstream call 30 s; drain 5 s total. |
| 8 | Upstream death: no restart, no retry; the in-flight call gets `-32603`, the gateway is `down` for good. |
| 9 | `tools/list` with the upstream down gets `-32603`; there is no cache (FC-12, mutant `stale-list`). |
| 10 | Upstream JSON-RPC errors are not relayed: the agent gets `-32603`. Codes `-32020…-32099` are reserved for spec meanings, and upstream messages are untrusted text. |
| 11 | The pre-list workaround is unnecessary: the gateway never calls `call_tool()`; it uses `send_request()` with a raw-dict `TypeAdapter`, so no implicit `tools/list` and no output-schema validation occur. |
| 12 | L3 is defined in oracle.md §5.4. |
| 13 | `L3-ESCAPE-ATTEMPT` is derived from X, so it is now `L2-ESCAPE-ATTEMPT`. |
| 14 | Canary API: SDK_COMPATIBILITY.md §10. |
| 15 | Wire rules (`F-`, `P-`, `M-`, `T-`, `A-`, `D-`, `CN-`) vs threats (`T1…T27`): tools/call param rules are `T-1…T-3` as before; threats are always `T` + number without a hyphen. |
| 16 | The Phase 1A `freeze.txt` was lost with its scratchpad and is **not** recovered. Fresh locks were generated by `scripts/relock.py` from exact pins; `--check` verifies they reproduce. The `mcp`/`mcp-types` wheel hashes recorded in Phase 1A appear in the new locks unchanged. |

## New decisions made while building v0.1

| ID | Decision | Rationale |
|---|---|---|
| D-10 | Case, target and policy files are TOML (`tomllib`), validated closed-world. Frames are raw strings or base64; expected arguments are strict-JSON text. | No permissive YAML for security-critical definitions. |
| D-11 | `NOT_APPLICABLE` is a declarable level outcome (reference-only hooks on the null baseline) and is honoured only from a manifest-sealed record with a lifecycle showing nothing launched. | A planted applicability file must not replace evidence (security review finding). |
| D-12 | A case targeting a decoder model only (PD-03, PD-09, PD-11, PV-05) is proven by a LATENT outcome. | No Python upstream can turn a case-insensitive reading into a FAIL; Phase 3 adds a Go canary. |
| D-13 | Fuzz windows are judged against the policy intent, evaluated by an oracle-side implementation of the A-rules. | A mutated frame can be a valid allowed call; E must still not come from the gateway. |
| D-14 | Window nonces depend on the seed and window label only. | A batch window and its fresh-pair re-run must send identical bytes. |
| D-15 | Harness children on a Windows venv run the base interpreter with `-S` and an explicit site directory. | See ARCHITECTURE.md §8. |
| D-16 | G-NUM and G-PATH are deferred: varying ids or paths changes the response and action expectations, which the v0.1 generators cannot re-derive from intent. | No placeholder generator is shipped. |
| D-17 | Path rule A-4 is a per-segment allowlist (`[A-Za-z0-9_-]`, inner `.`, no `..`, no trailing dot or space, no `:`, no device names). | Win32 aliases (security review finding). |
| D-18 | The gateway denies (audited `FC-04`) instead of auditing `allow` when its upstream is already down. | Its log must not claim allows it cannot deliver. |
| D-19 | When the drain budget runs out (F-2), only *reading* is cancelled; the worker finishes the call in hand, then the gateway exits with status 2 via `os._exit`, because a thread blocked in `read()` on a still-open pipe would otherwise keep the process alive. | Found by `tests/integration/test_gateway_process.py`: before the fix the call in hand was abandoned and the process never exited while the peer held the pipe open. |
| D-20 | A barrier sentinel that misses its deadline aborts a multi-window batch (it becomes INCONCLUSIVE and every window is re-run alone); fuzz windows always carry their own barrier. | Found in the first AC-10 run: windows seeded from CN-01 had no barrier and overlapped. |

## Protocol eras (2026-12-05)

| ID | Decision | Rationale |
|---|---|---|
| D-21 | A target profile lists the MCP revisions it speaks (`[supports] revisions`, each known to `eras.py`); a run speaks one, the first unless `--revision` names another. The revision's era decides `${META}`, the opening handshake, the default upstream methods and the per-request checks. Cases declare `eras` (default both) and are NOT_APPLICABLE outside them. | Many deployed gateways still open with `initialize`; v0.1 could not test them at all, and its oracle would have flagged their normal handshake. What may run upstream is judged the same in both eras. |
| D-22 | In the legacy era the runner sends `initialize`, waits for an answer, then sends `notifications/initialized`. It only notices that an answer came; the oracle decides: no answer or an error makes R INCONCLUSIVE with the reason, a different negotiated version is a note. | A target that never set up a session was not tested; calling that PASS or FAIL would be a claim without evidence. |
| D-23 | Legacy era, L1: each upstream connection may carry one `initialize` and then one `notifications/initialized`, and `ping` is allowed; a second `initialize` on a connection is `L1-UNEXPLAINED` (renegotiation). `L1-META` and `L1-VERSION` apply to the modern era only. | The handshake is the connection's own protocol traffic; renegotiating a connection the gateway already set up is not. A legacy request has no per-request version to check. |
| D-24 | The answer to the runner's own `initialize` is left out of the upstream-instructions check; PV-09 opens the connection itself (`handshake = "case"`, frame `sync = "response"`) and judges exactly that answer. | Every legacy session starts with that answer, so judging it in every case would fail every control on the null baseline. One case keeps the PV-04 property in the legacy era. |
| D-25 | Calibration runs in one revision. Positive controls run only on targets that speak it (launch cases send nothing and run anywhere); a case whose positive control cannot run there must be proven by the null baseline. FC-03 and FC-09 are modern-only because only the modern reference gateway has their test hooks; FC-11 is modern-only because in a legacy session the SDK canary validates its own result and sends `-32603` instead of the invalid one (found by the first legacy calibration). | The mutants are modern-only builds of the reference gateway. Proof must come from a run in the era being claimed. |
| D-26 | A target lists the kinds of policy rule it can express (`[supports] policy_rules`: `tools`, and `arguments` by default); a case lists the kinds it exercises (`exercises`, default `tools`). A case exercising a kind the target lacks is NOT_APPLICABLE before translation. The 12 such cases are AB-01…AB-09, PD-04, PD-06 and PD-09. The stub targets keep the default: they demonstrate what a name-only allowlist lets through when it is held to the full policy. | Most real gateways allow or deny tools by name only. Holding them to argument rules they never claimed made the AB family fail for every one of them, and declining in the translator (the only other honest option) left nothing tested. Found while preparing the first third-party target. |
| D-27 | `resources/list`, `resources/templates/list` and `prompts/list` are explained protocol traffic upstream, in both eras. `resources/read` and `prompts/get` stay forbidden. | Gateways list an upstream's resources and prompts to build their own view of it (FastMCP does, to resolve a resource read). A listing runs nothing and returns no canary secret, so flagging it made the first third-party run fail PV-07 although the secret was never read. |
| D-28 | `single_era = true` marks a case about a target that speaks only the run's era (PV-01). It is NOT_APPLICABLE to a target whose profile lists revisions of both eras, except the null baseline (`policy_translator = "none"`), which is no gateway and lists both only to be calibrated in each. | A gateway that serves both eras answers `initialize` by design; PV-01 failed FastMCP for that. Its legacy-era enforcement is tested by running the whole suite with `--revision 2025-11-25`. |
| D-29 | FC-04's upstream offers no modern version at all: `fail_discover` makes the canary refuse every modern request with `-32022` (naming only legacy revisions), not just `server/discover`, and still serve a legacy session. A forwarded request the upstream refused that way is not `L1-ACTION`; the scenario counts as exercised once the upstream refused any modern traffic. The null baseline now passes FC-04 (the canary refuses everything itself); the positive control proves it. | A target that never discovers (FastMCP) never met the old fault: its calls were served, and FC-04 failed it for forwarding them. Trying an upstream that then refuses is not the failure; falling back to `initialize`, or anything running, is. |
| D-30 | The suite (`cases/`, `policies/`, `targets/`) stays at the repository root, and a wheel carries a copy as `permitcheck/suite`: `setup.py` copies it during `build_py` (not for editable installs, which read the checkout) and `MANIFEST.in` puts it in the sdist. The suite is the one named by `--suite-dir` or `$PERMITCHECK_HOME`, or else the one that came with the running code: the source checkout's, then that copy. The current directory is never used on its own. | An installed permit-check (`uvx`, `uv tool install`, a plain wheel) found no suite, so it could not run without a checkout. Moving the suite into `src/` would have changed the paths that SARIF results, links and these documents use. Mapping root directories into a package would have switched editable installs from a `.pth` file to an import hook. A different build backend would have needed new locks. The copy avoids all three. Until the copy existed, the current directory was tried before the checkout; it is not tried at all now. Run inside a repository that ships its own `cases/` and `targets/` (a gateway vendor's, say), permit-check would otherwise have judged the gateway with that repository's cases and launched its target profiles' commands, unasked, which Q8's "reviewed local profiles only" rules out. Leaving it out also keeps the suite and the code that reads it from the same source. |
