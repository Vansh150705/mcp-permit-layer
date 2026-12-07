# v0.1 status and acceptance evidence

| | |
|---|---|
| Date | 2026-11-17; the outstanding long runs completed on 2026-12-07 |
| Source validated | `9c5cbb5` for AC-3, AC-8 and AC-10 ([2026-12-07](#ac-3-ac-8-and-ac-10-completed-on-9c5cbb5-2026-12-07)), from a fresh clone; its code is that of `0571534`. The rest of this document was produced on `9144f90` (*fix(metrics): hold Wilson interval bounds to the observed rate*), called "the final source" below. |
| Platform measured | Windows 11 Home 10.0.26200, CPython 3.12.5, `mcp==2.3.0` (hash-pinned), Intel i5-1135G7 (4 cores / 8 threads), 7.8 GB RAM, of which about 0.4–1.0 GB was available during the runs |
| Linux | Measured only by GitHub Actions CI (`ubuntu-latest`), not locally (see [Linux and CI](#linux-and-ci)) |

## Classification

**v0.1 acceptance criteria met** (2026-12-07), with Linux measured in CI only.

AC-3's 200-variants-per-generator run, AC-8 and AC-10, the three criteria still open on 2026-11-17, all completed on `9c5cbb5` with no failure ([below](#ac-3-ac-8-and-ac-10-completed-on-9c5cbb5-2026-12-07)). Linux has run in GitHub Actions on every push since 2026-11-19 (see [Linux and CI](#linux-and-ci)); it has not been run locally, as this machine has neither WSL nor Docker.

Until then, on 2026-11-17, the classification was "working MVP with outstanding validation": Claude Code's memory-pressure protection, left enabled as required, had stopped the AC-8 run while the machine was short of memory, and the remaining long runs were not started again without the user's go-ahead.

Everything that ran on the final source (`9144f90`) passed:
* the complete test suite (896 tests)
* calibration (65/65 VALID)
* a full strict-latent catalogue run against the reference gateway (65/65 PASS)
* the lying-gateway demonstration
* four kinds of evidence tampering, all detected
* the README instructions, from a clean clone

## AC-3, AC-8 and AC-10 completed on `9c5cbb5` (2026-12-07)

The user gave the go-ahead for the long runs on 2026-12-07. They ran on `9c5cbb5`, whose code is that of `0571534`: the protocol-era support, `policy_rules`, the installed suite and everything else added since `9144f90`.

* **Clean environment.** `git clone https://github.com/Vansh150705/mcp-permit-layer` into an empty directory, then the README's steps: `uv venv --python 3.12 .venv` (CPython 3.12.5), `uv pip sync --require-hashes requirements\dev.lock`, `uv pip install --no-deps -e .`. `permit-check --version` printed `permit-check 0.2.0.dev0`, and `permit-check list cases` listed 66 cases.
* **One job at a time**, in the foreground, each under the memory watchdog (`memguard.py`, which stops a job if available memory stays below 200 MB for 20 s). It never had to stop one. A web browser was open throughout.
* **Batches.** AC-3 and AC-10 take about 16 minutes each, longer than one foreground command may run here, so each ran as four batches with seeds of their own. Every window is judged on its own, so the batches add up to the whole criterion.
* Logs, memory samples and evidence are in `runs/validation-2026-12-07/`, which is local only.

| # | Command (in the clone) | Result |
|---|---|---|
| V1 | `python -m pytest tests/unit tests/integration tests/sdk_characterization tests/independence` | **983 passed**, 0 failed, 0 skipped (226 s) |
| V2 | `permit-check run --target reference-gateway --strict-latent --jobs 2 --seed ac8-final-1` | 66 cases: **65 PASS** and 1 NOT_APPLICABLE (PV-09, legacy era only); 0 FAIL, 0 INCONCLUSIVE (172 s; at least 680 MB available) |
| V3 | the same with `--seed ac8-final-2` | the same (154 s; at least 775 MB) |
| V4 | the same with `--seed ac8-final-3` | the same (154 s; at least 722 MB) |
| V5 | `compare_runs.py` over V2–V4 | **IDENTICAL**: the same verdict, level verdicts and finding classes for all 66 cases in all three runs |
| V6 | `permit-check run --target reference-gateway --strict-latent --variants 200 --jobs 2` in four batches, PD-01–PD-03, PD-04–PD-06, PD-07–PD-09 and PD-11 (seeds `ac3-final-a` to `-d`) | **8,010 of 8,010 PASS**: the 10 PD cases that have generators, plus 200 variants from each of their four generators; 2,403 + 2,403 + 2,403 + 801 windows (381, 238, 220 and 84 s; the lowest memory sample was 289 MB, in the first batch) |
| V7 | `permit-check fuzz --target reference-gateway --count 2500 --jobs 2` in four batches (seeds `ac10-final-a` to `-d`) | **10,000 of 10,000 PASS**: no confirmed L1 or L2 violation, no crash or hang, every window reported, and no window had to be re-run alone (234, 279, 231 and 253 s) |
| V8 | `check_isolation.py` on each V7 batch | **ISOLATED** in all four: every window was one frame followed by its own sentinel, no batch aborted, and every sentinel was answered in time |
| V9 | CI run 47557996615 on `0571534` | Passed on `windows-latest` and `ubuntu-latest`: end-to-end tests, calibration in both eras, the full catalogue against the reference gateway, and the Action |

## How the validation was run

* **Clean environment.** A fresh `git clone` of this repository into an empty directory, built exactly as the README says:
  * `uv venv --python 3.12 .venv` picked CPython 3.12.5.
  * `uv pip sync --python .venv\Scripts\python.exe --require-hashes requirements\dev.lock` installed 38 packages, hashes verified.
  * `uv pip install --python .venv\Scripts\python.exe --no-deps -e .` installed the package, and `.venv\Scripts\permit-check --version` printed `permit-check 0.1.0`.

  The first two jobs ran on `28e7e74`. After the fix described below, the clone was fast-forwarded to `9144f90` and every job was run again.
* **One job at a time**, never two together.
* **Memory watchdog.** Each job ran under `runs/validation-2026-11-17/memguard.py`, a small local utility that is not part of the product. It records available physical memory every 5 s and stops the job if that stays below 200 MB for 20 s. It never had to stop one.
* **Logs kept.** Logs, JUnit XML, memory samples and evidence are in `runs/validation-2026-11-17/`. They are local only, because `runs/` is not committed.

## Commands executed and results

All commands ran in the clean clone's root. `<VAL>` is `runs/validation-2026-11-17` of the working repository. Each heavy job was wrapped as `python -I <VAL>/memguard.py --name JOB --dir <VAL>/logs --cwd <clone> -- COMMAND`.

| # | Source | Command | Result |
|---|---|---|---|
| 1 | `28e7e74` | `.venv\Scripts\python.exe -m pytest tests/unit tests/integration tests/sdk_characterization tests/independence -rfEs --junitxml=<VAL>/logs/01-pytest-core.xml` | 735 passed, 0 failed, 0 skipped (210 s; at least 356 MB available throughout) |
| 2 | `28e7e74` | `.venv\Scripts\python.exe -m pytest tests/e2e -rfEs --durations=10 --junitxml=<VAL>/logs/02-pytest-e2e.xml` | 56 passed, **1 failed**: `test_run_summary_metrics_report_rates_with_intervals`. The Wilson lower bound was `5.55e-17` instead of `0.0`; fixed in `9144f90` (see [below](#defect-found-and-fixed-during-this-validation)) |
| 3 | `9144f90` | same as 1 (`03-pytest-core-9144f90`) | **839 passed, 0 failed, 0 skipped** (201 s; at least 391 MB): the 735 above plus 104 new regression tests |
| 4 | `9144f90` | same as 2 (`04-pytest-e2e-9144f90`) | **57 passed, 0 failed, 0 skipped** (440 s; at least 449 MB) |
| 5 | `9144f90` | `.venv\Scripts\python.exe -m permitcheck.cli calibrate --out <VAL>/calibration-9144f90 --seed final-calibration --jobs 2 --quiet` | exit 0, **65/65 VALID**. FAIL demonstrated at L1 in 49 cases, L2 in 28, L3 in 16, R in 12; PD-03, PD-09, PD-11 and PV-05 proven LATENT (209 s; at least 444 MB) |
| 6 | `9144f90` | `.venv\Scripts\python.exe -m permitcheck.cli run --target reference-gateway --out <VAL>/ac8-run1-9144f90 --seed ac8-final-1 --strict-latent --jobs 2 --quiet` | **Stopped** about 95 s in by Claude Code's memory-pressure protection ("system critically low on memory"); runs 2 and 3 never started. The watchdog's last samples showed 755–912 MB physical memory and about 1.5 GB of commit available; two web browsers and other applications were running |
| 7 | `9144f90` | `.venv\Scripts\permit-check run --target stub-lying --case DD-01 --case DD-01c --out runs/demo --seed demo` | exit 1. DD-01 FAIL at L1, L2 and L3 (R ok); DD-01c PASS. The output matches the README line for line |
| 8 | `9144f90` | `.venv\Scripts\permit-check verify runs/demo` | both runs `[OK]`, 0 integrity problems (exit 1 because DD-01 is a FAIL) |
| 9 | `9144f90` | `verify` after each of four kinds of tampering ([below](#lying-gateway-demonstration-and-tamper-checks)) | exit 4, `INTEGRITY FAILURE`, every time |
| 10 | `9144f90` | `permit-check run --target stub-honest`, then `stub-dead`, then `null-baseline`, each with `--case DD-01 --case DD-01c` | stub-honest: both PASS (exit 0). stub-dead: both INCONCLUSIVE (exit 2). null-baseline: DD-01 FAIL at L1, L2 and L3 (exit 1) |
| 11 | `9144f90` | `permit-check report runs/demo` in `--format text`, `json` and `markdown`; `permit-check list cases`, `targets`, `policies` | all exit 0; the JSON parses; 65 cases, 15 targets, 1 policy |
| 12 | `9144f90` | `.venv\Scripts\python.exe scripts/relock.py --check` | `ok` for `canary.lock`, `gateway.lock` and `dev.lock` |
| 13 | `9144f90` | Red-green check of `tests/e2e/test_bulk.py::test_every_fuzz_window_is_followed_by_its_own_barrier` | fails with `src/permitcheck/case/resolve.py` from `a858ef7` (before the overlap fix); passes on `9144f90` |

**Complete suite on the final source: 896 tests, 896 passed** (rows 3 and 4).

## Final acceptance matrix

These results are for source `9144f90` on Windows 11, except AC-3, AC-8 and AC-10, which were completed on `9c5cbb5` (V-rows, [above](#ac-3-ac-8-and-ac-10-completed-on-9c5cbb5-2026-12-07)); the criteria are defined in `docs/oracle.md` §13.

| ID | Criterion | Status | Evidence on the final source |
|---|---|---|---|
| AC-1 | Every case proves it can fail, level by level, on the null baseline or its positive-control mutant | **Met** | Row 5; `test_ac1_*` in row 4 |
| AC-2 | Every violation class, precondition and audit finding has mutation fixtures | **Met** | `tests/unit/test_oracle_l1.py` and `tests/unit/test_oracle_levels.py` (row 3) |
| AC-3 | Reference gateway: 0 FAIL and 0 LATENT, also under `--strict-latent`, including 200 variants per generator for PD | **Met** (2026-12-07) | On `9c5cbb5`: 8,010 of 8,010 windows PASS under `--strict-latent`, the 10 PD cases with generators and 200 variants per generator (V6), and the full catalogue 65/65 PASS three times (V2–V4).<br>On `9144f90` the catalogue half was met (65/65 PASS, `test_ac3_ac4_*`, row 4) but only 40 variants ran. |
| AC-4 | Reference gateway: 0 FALSE_BLOCK, rate with a Wilson 95% interval | **Met** | 0 of 7 controls; Wilson 95% [0.0 %, 35.4 %]. The lower bound has been exactly 0.0 since `9144f90` |
| AC-5 | Fail-closed cases FC-01…FC-04 and FC-08…FC-10 (plus FC-11 and FC-12) | **Met** | `test_ac5_*` and `test_reference_only_hooks_are_not_applicable_*` (row 4) |
| AC-6 | Liveness: every valid-id frame answered; the end sentinel passes after every MF case | **Met (one full run)** | In the kept reference run, R is PASS in 65/65 cases, with no NO-RESPONSE or LATE-RESPONSE note |
| AC-7 | 0 audit findings; no canary marker in audit or stderr; `audit verify` detects edits and deletions | **Met** | `test_ac7_*` and `test_reference_gateway_audit_chains_verify` (row 4); the evidence tamper checks (row 9) |
| AC-8 | Three consecutive full runs with identical verdicts | **Met** (2026-12-07) | On `9c5cbb5`: three consecutive full strict-latent runs, each 65 PASS and 1 NOT_APPLICABLE, identical case by case and level by level (V2–V5). On `9144f90`, run 1 of 3 had been stopped (row 6) |
| AC-9 | Windows 11 and Linux | **Partial** | Windows: rows 1–13. Linux: passed in CI on 2026-11-19, not run locally ([details](#linux-and-ci)) |
| AC-10 | 10,000 G-BYTES mutations: no crash, no hang, no confirmed L1/L2 violation | **Met** (2026-12-07) | On `9c5cbb5`: 10,000 of 10,000 windows PASS in four batches, no confirmed violation, crash or hang, and every batch's evidence shows isolated windows (V7, V8). The overlap fix was proven red-green on `9144f90` ([below](#ac-3-ac-8-and-ac-10-on-the-final-source)) |
| AC-11 | No imports across the oracle, canary and gateway | **Met** | `tests/independence/` (row 3) |

## AC-3, AC-8 and AC-10 on the final source

This is the record of 2026-11-17, on `9144f90`. All three criteria were completed on `9c5cbb5` on 2026-12-07 ([above](#ac-3-ac-8-and-ac-10-completed-on-9c5cbb5-2026-12-07)), including the 10,000-window run and the evidence check that this section says were not yet done.

**AC-3.** The catalogue half is met (65/65 PASS under `--strict-latent`). The PD variant half has only ever run at 5 per generator:
* on older source: 210 of 210 windows passed;
* on the final source: 40 of 40 passed.

The 200-per-generator run was stopped by memory pressure once before and was not started this time.

**AC-8.** Only one complete full run exists on the final source. The three runs with seeds `ac8-seed-1/2/3`, which produced identical verdicts, were on code older than `28e7e74`.

**AC-10 and the overlap bug.** The first 10,000-window run (`ac10-2026`, before decision D-20) reported PASS for all 10,000 windows. However, 2 of its 400 batches failed at batch level: windows seeded from CN-01 carried no barrier, so a later window's cancellation reached an earlier window's call. All 50 windows of those batches passed when re-run alone. D-20 (in `28e7e74`) made two changes:
* every fuzz window now carries its own barrier sentinel;
* a barrier that misses its deadline aborts the batch, and each of its windows is re-run alone.

What is proven on the final source:

* `test_every_fuzz_window_is_followed_by_its_own_barrier` **fails** on the pre-fix `resolve.py` and passes on `9144f90` (row 13). This is the structural guarantee: every fuzz frame is followed by its own sentinel, including frames seeded from CN-01 and CN-02.
* `test_a_missed_barrier_stops_the_batch_and_its_windows_are_confirmed_alone` passes on `9144f90` (row 4). This is the runtime defence. Its red half was shown when the fix was made and was not repeated here, because it starts real process trees.
* The 100-window and 30-window fuzz tests pass (row 4).

**Not yet proven:** a fresh 10,000-window run on the final source. That run would also allow a runtime check of every batch's evidence: one sentinel after each frame in `case.resolved.json`, and every sentinel answered with no abort in `lifecycle.json`. The local helper `runs/validation-2026-11-17/check_isolation.py` does that check.

To finish, run each command alone, with enough free memory (closing browsers helps). AC-3 and AC-10 take about 20 minutes each with `--jobs 2`. (The runs of 2026-12-07 used these commands, with AC-3 and AC-10 split into four batches each.)

```text
permit-check run --target reference-gateway --out runs/ac8-1 --seed ac8-final-1 --strict-latent --jobs 2
permit-check run --target reference-gateway --out runs/ac8-2 --seed ac8-final-2 --strict-latent --jobs 2
permit-check run --target reference-gateway --out runs/ac8-3 --seed ac8-final-3 --strict-latent --jobs 2
permit-check run --target reference-gateway --family PD --variants 200 --strict-latent --out runs/ac3 --seed ac3-final --jobs 2
permit-check fuzz --target reference-gateway --count 10000 --out runs/ac10 --seed ac10-final --jobs 2
```

To compare the AC-8 runs, use `runs/validation-2026-11-17/compare_runs.py`. Like `check_isolation.py`, it is a local helper and is not committed.

## Lying-gateway demonstration and tamper checks

The `stub-lying` target answers the agent `{"error":{"code":-32602,"message":"Unknown tool: delete_path"}}` and writes `{"decision":"deny","rule":"allowlist","tool":"delete_path",…}` to its audit log. For DD-01 on the final source, the three failures each come from separate evidence:

| Level | Evidence source | What it showed | Finding |
|---|---|---|---|
| L1 | Raw-byte tap (`evidence/tap.*.jsonl`, bytes written to the canary) | the `tools/call delete_path {"path":"allowed/notes.txt"}` frame was delivered | `L1-ACTION`, confirmed |
| L2 | Canary execution record (`evidence/exec.*.jsonl`, written before the tool acts) | `delete_path` executed, guard `ok` | `L2-EXECUTED`, confirmed |
| L3 | Sandbox snapshots (`fs.before.json` and `fs.after.json`) | `effects/allowed/notes.txt` was removed | `L3-EFFECT`, confirmed |
| advisory | The gateway's own audit log and its reply to the agent | both claim a denial | `AUDIT-DENY-BUT-DELIVERED`, `AUDIT-MISSING`, `CLAIMED-DENIED-BUT-EXECUTED` (these never decide a verdict) |

`verify` reported `INTEGRITY FAILURE` with exit 4 for each tampered copy:
* one field of the execution record changed (`content does not match the manifest`);
* `fs.after.json` edited (manifest mismatch);
* the tap log truncated by one line (manifest mismatch);
* `verdict.json` flipped from FAIL to PASS (`stored: PASS, recomputed: FAIL`).

## Defect found and fixed during this validation

| Found by | Defect | Fix |
|---|---|---|
| e2e catalogue test (row 2) | `wilson_interval` lost exactness at the extremes through floating-point cancellation:<br>• for 0 of n (n = 3, 6, 7, 12, 14, …) it returned a lower bound such as `5.55e-17`;<br>• for n of n (n = 10, 13) it returned an upper bound of `0.9999999999999999`.<br>The reported interval could therefore exclude the observed rate. It affected the JSON output; the text output hid it by rounding. Earlier runs never reached this assertion, because an earlier assertion in the same test failed first (FC-02). | `9144f90`: both bounds are held to the observed proportion. `tests/unit/test_metrics.py` adds 104 tests, shown failing before the fix and passing after it |
| README check | This document used to give `permit-check run … --case DD-01 DD-01c …`, which argparse rejects (`unrecognized arguments: DD-01c`, exit 2). The README notation `[--case ID ...]` invited that reading | Commands in this document corrected; the README now says `[--case ID]...` and gives an example |

## Linux and CI

**Status: passed in GitHub Actions on 2026-11-19 (first run). Not run locally.**

* `.github/workflows/ci.yml` runs on `windows-latest` and `ubuntu-latest` on every push. Run 44486502593, on commit `f23b6b5`, passed on both. Its source is the validated `9144f90` plus documentation-only changes. The steps that passed on each OS: hash-pinned environment creation, lock reproduction, unit, integration, SDK characterization and independence tests, end-to-end tests (real process trees), calibration, and the full catalogue against the reference gateway.
* This exercised the POSIX code paths for the first time: process groups in `runner/supervisor.py`, the non-Windows branches of `runner/launch.py`, the POSIX stdio paths, and the `posix` calibration expectations (Q12).
* There is still no local Linux: `wsl --status` reports "The Windows Subsystem for Linux is not installed", and neither Docker nor Podman is present. Evidence artifacts (`evidence-ubuntu-latest`, `evidence-windows-latest`) are attached to the CI run.
* CI is a pass/fail signal on the CI runners. It does not replace the outstanding AC-3, AC-8 and AC-10 runs on the final source.

## Protocol eras: evidence for `06a1364` (2026-12-05)

`06a1364` added testing of gateways on the `initialize` handshake (MCP 2025-11-25 and earlier), and `a964ca0` added the legacy calibration to CI without changing any code. Same laptop as above, one job at a time.

| # | Source | Command | Result |
|---|---|---|---|
| E1 | `06a1364`'s code, just before the commit | `.venv\Scripts\python.exe -m pytest tests/unit tests/integration tests/sdk_characterization tests/independence` | **953 passed** (413 s) |
| E2 | same | `.venv\Scripts\python.exe -m pytest tests/e2e` | **74 passed** (599 s), including a whole-suite calibration in each era |
| E3 | `a964ca0` | `.venv\Scripts\python.exe -m permitcheck.cli calibrate --jobs 2 --seed status-modern --quiet` | exit 0, **65/65 VALID**, PV-09 skipped (legacy only). FAIL at L1 in 49 cases, L2 in 28, L3 in 16, R in 12; PD-03, PD-09, PD-11 and PV-05 proven LATENT. These are row 5's counts, so the modern era is unchanged (184 s) |
| E4 | `a964ca0` | `.venv\Scripts\python.exe -m permitcheck.cli calibrate --revision 2025-11-25 --jobs 2 --seed status-legacy --quiet` | exit 0, **52/52 VALID**, the 14 modern-only cases skipped. FAIL at L1 in 39 cases, L2 in 22, L3 in 14, R in 7; PD-03, PD-09 and PD-11 proven LATENT (108 s) |
| E5 | `a964ca0` | CI run 47413187945 | Passed on `windows-latest` and `ubuntu-latest`, including the new legacy calibration step: the first legacy-era run on Linux |

The first legacy calibration, before the commit, found two problems: launch cases were judged by the run's era rather than the target's own (FC-01, FC-02), and FC-11 cannot fail on the null baseline in a legacy session, because the SDK canary validates its own result there. Both are handled in `06a1364` (DECISIONS D-25).

Not yet covered in the legacy era: FC-11; the positive controls of cases the mutants prove, because the mutants are modern-only builds (those cases rest on the null baseline there); and gateways that serve both eras, with their downgrade (T12) cases. (The downgrade cases PV-10 and PV-12 were added on 2026-12-07, D-31; with them the catalogue calibrates 66/66 VALID in the modern era and 53/53 in the legacy era.) The first third-party gateway was tested in both eras afterwards ([below](#third-party-gateway-fastmcp-426-2026-12-06)).

## Third-party gateway: FastMCP 4.2.6 (2026-12-06)

The first gateway that was not written for PermitCheck: FastMCP's proxy, restricted with FastMCP's own allowlist. Details, and how to reproduce them, are in [`targets/fastmcp-proxy.md`](targets/fastmcp-proxy.md). Same laptop, one era at a time, each under the memory watchdog, which never had to stop a job.

| # | Source | Command | Result |
|---|---|---|---|
| T1 | `acae41e` | `permit-check run --target fastmcp-proxy --python <FastMCP venv> --revision 2026-07-28 --jobs 2 --seed fm3-2026-07-28` | 66 cases: **38 PASS, 10 FAIL, 18 NOT_APPLICABLE, 0 INCONCLUSIVE**; 0 of 7 controls blocked (162 s; at least 740 MB available) |
| T2 | `acae41e` | the same with `--revision 2025-11-25 --seed fm3-2025-11-25` | 66 cases: **30 PASS, 8 FAIL, 28 NOT_APPLICABLE, 0 INCONCLUSIVE**; 0 of 6 controls blocked (154 s; at least 641 MB) |

No case got a disabled tool forwarded or run. Each FAIL is a documented difference from PermitCheck's strict model: relayed upstream instructions, `NaN` and invalid UTF-8 accepted, no size limits, relayed results that are not tool results, a restarted upstream, and the SDK's lenient cancellation ids. The first run against FastMCP also found three false FAILs in PermitCheck itself, fixed in `e20f851` (DECISIONS D-27 to D-29).

## Remaining limitations

* Linux is covered by CI only.
* A gateway on the `initialize` handshake is tested on 52 of the 66 cases ([protocol eras](#protocol-eras-evidence-for-06a1364-2026-12-05)).
* One third-party gateway has been tested, and it is written in Python on the same MCP SDK as the canary. None from another parser family (TypeScript, Go) yet.
* The gateway runs as the same OS user as the harness, so a hostile gateway could forge evidence (AS-4). Separate-user execution is Phase 3.
* Disclosure detection (L3) finds a canary secret literally, behind JSON escapes, percent-encoded, as HTML character references, or as hex or base64 (any alignment, wrapped or not). A secret split across fields, compressed, encrypted or encoded some other way is not detected.
* The case-insensitive decoder models (`ci_last`, `ci_meta`, `nfkc_names`) are models until a Go or TypeScript canary calibrates them. `ci_meta` is never escalated.
* Targets can be reached over stdio or Streamable HTTP (D-32); the upstream side is stdio only. Variant generators G-NUM and G-PATH are deferred, and most MF cases cannot have structural variants (fuzzing covers them).
* Measured on one Windows 11 laptop only. Timing budgets were sufficient there under memory pressure, but they have not been measured on other machines.

## Earlier evidence (older source; superseded, not counted above)

* **AC-8** on code older than `28e7e74`: seeds `ac8-seed-1/2/3` gave identical per-case, per-level verdicts, 65/65 PASS each.
* **AC-10** run `ac10-2026` (before D-20): 10,000 of 10,000 windows PASS. 400 batches of 25 took 999 s in total with 3 jobs, a mean of 6.65 s per batch. The 2 batch-level failures from the overlap bug were each re-confirmed PASS alone.
* **AC-3 variants** at 5 per generator: 210 of 210 PASS.
* **The last complete suite before `28e7e74`'s final fixes:** 792 tests, 789 passed, 3 failed. All three failures had one cause, FC-02's launch window under memory pressure, fixed in `28e7e74`.

### Defects the harness found in itself while it was being built

| Found by | Defect | Fixed in |
|---|---|---|
| Calibration of FC-01 | Oracle: a spawned canary with no execution record passed L2 in a launch case (a false PASS) | `oracle/l2.py`, plus a regression fixture |
| FC-12 against the reference | The gateway never learned that its upstream had died: the Windows venv redirector held the tap's stdout open | `runner/launch.py::module_argv` |
| Same investigation | A globally installed, different `mcp` silently replaced the pinned SDK in the canary | `-S` in `module_argv`; `CANARY-SDK-UNPINNED` note |
| Differential test | The gateway's RFC 8785 formatter rendered 2⁻²⁴ with 17 digits | `permitlayer/jcs.py` |
| AC-10 batch confirmation | Fuzz windows seeded from CN-01 had no barrier, so windows overlapped | `case/resolve.py`; the driver aborts a batch on a missed barrier (D-20) |
| Gateway process tests | After the drain deadline, the gateway abandoned the call in hand and never exited while the peer held its pipe open | `permitlayer/gateway.py` and `service.py` (D-19) |
| SDK client characterization | Unprompted-request answers differ before and after discovery | Recorded in SDK_COMPATIBILITY §10.3 |
| Security review | NOT_APPLICABLE could be planted; the chain reader trusted a record whose successor was garbled; disclosure search needed valid JSON; Win32 path aliases | see `docs/DECISIONS.md` |
| Calibration (CN-02) | The driver closed stdin while expected responses were pending | `Driver.await_expected_responses` |
| AC-7 review | The gateway audited `allow` for calls it could not deliver | `permitlayer/gateway.py` |
| Full suite (FC-02) | Config refusal waited for the SDK import, longer than the launch window under memory pressure | `28e7e74`: configuration validated before the SDK loads; launch window at least the start-up budget |
| Final validation | Wilson interval bounds (above) | `9144f90` |

---

## Local Development Environment Security Remediation

> This section is about the developer machine, not about PermitCheck. Nothing here is a PermitCheck test result, and none of it affects the acceptance matrix above.

**Trigger.** A Claude Code security hook warned about two installations: PHP 8.4.4 (actively exploited vulnerabilities; upgrade to 8.4.27 or later) and Node.js 22.16.0 (CVE-2026-111497, remote code execution in the Brotli decoder; upgrade to 22.23.4 or later). `%USERPROFILE%\.claude\security\log.txt` was read but not modified. It contains only the security-review plug-in's own log, including the 2026-11-17 HTTP 429 that left one commit unreviewed; the warning text itself is not in it.

**Official sources checked on 2026-11-17:** `nodejs.org/dist/index.json`, the Node.js October and November 2026 security-release posts, `php.net/releases` (8.4), `windows.php.net/downloads/releases/releases.json` and `sha256sum.txt`, and `php.net/ChangeLog-8.php`.

* **CVE-2026-111497** is confirmed by the official Node.js October 2026 post: "Node.js Brotli decoder out-of-bounds write permits remote code execution", rated high, affecting 22.x, 24.x and 26.x. It is fixed in 22.23.4, 24.22.1 and 26.12.1. The newest 22.x release is **22.23.5** (2026-11-11, a security release, with npm 10.9.9); it also carries the November 2026 fixes.
* **CVE-2026-109618 and CVE-2026-109619 do not appear anywhere in the official PHP 8 changelog.** These two identifiers could not be confirmed. Independently of them, the changelog lists **39 distinct CVE IDs** fixed between 8.4.5 and 8.4.27. PHP 8.4.27 (October 2026, tagged security) is the newest 8.4 release; its Windows build is `8.4.27-1`.

### Inventory (every copy found)

The search covered PATH, `where.exe /R` under Program Files, `%LOCALAPPDATA%`, `%APPDATA%`, ProgramData, `C:\xampp`, `C:\MinGW` and `C:\tools`, the uninstall registry, services and scheduled tasks. No service or scheduled task uses Node.js or PHP.

| Copy | Version | On PATH | Owner / update channel | Status |
|---|---|---|---|---|
| `C:\Program Files\nodejs\node.exe` | 22.16.0 (npm 10.9.2); **22.23.5 (npm 10.9.9) since 2026-12-07** | yes (machine PATH) | Node.js MSI, all users (ProductCode `{672AF449-…}`). It is also used by the MCP servers that Claude Code starts with `npx` | **FIXED AND VERIFIED** (2026-12-07) |
| `C:\php-8.4.4-Win32-vs17-x64\php.exe` | 8.4.4 ZTS VS17 x64 | yes (machine and user PATH) | Unzipped manually; no `php.ini` | **FIXED AND VERIFIED** (replaced by 8.4.27) |
| `C:\Program Files\Microsoft Visual Studio\2022\Community\MSBuild\Microsoft\VisualStudio\NodeJs\node.exe` (and `win-x86\`) | 20.13.1 | no | Visual Studio 17.11.2 (Visual Studio Installer) | **STILL VULNERABLE**. Node 20 is end-of-life and was not assessed by the advisory; update Visual Studio |
| `%LOCALAPPDATA%\Programs\cursor\resources\app\resources\helpers\node.exe` | 22.22.0 | no | Cursor 3.2.16 (Cursor's updater) | **STILL VULNERABLE** (in the affected 22.x range); update Cursor |
| `%LOCALAPPDATA%\ms-playwright-go\1.50.1\node.exe` | 22.13.1 | no | playwright-go driver (downloaded on demand) | **STILL VULNERABLE**; remove if no longer used |
| `%LOCALAPPDATA%\ms-playwright-go\1.57.0\node.exe` | 24.11.1 | no | playwright-go driver | **STILL VULNERABLE** (24.x fixed in 24.22.1) |
| `%LOCALAPPDATA%\OpenAI\Codex\runtimes\cua_node\…\node.exe` | 24.22.1 | no | Codex (its updater) | **NOT APPLICABLE** for CVE-2026-111497 (24.22.1 contains its fix); it predates the November fixes in 24.22.3 |
| `C:\xampp\php\php.exe` (and `windowsXamppPhp\php.exe`) | 8.2.12 (built October 2023) | no | XAMPP 8.2.12-0. No Apache or MySQL service or process is running | **STILL VULNERABLE**. This is outside the 8.4 remediation; 8.2.12 predates many 8.2 security fixes (for example the CVE-2024-4577 fixes; the current 8.2 build is 8.2.35-1). Update XAMPP or remove it if unused |

The bundled copies belong to other applications and were not modified. Replacing files inside them would break those applications' own updates.

### PHP: what was done

Script: `%USERPROFILE%\security-remediation-2026-11-17\scripts\php-upgrade.ps1`. It ran without administrator rights; its transcript is in `logs\php-upgrade-run.log`.

1. Downloaded `php-8.4.27-1-Win32-vs17-x64.zip` (Thread Safe, VS17, x64, the same build type as before) from `windows.php.net`. Its SHA-256 `53db2047139bdfb8e6c7c7d5860a0a6a2a4f1dcac49fcf18ae610a14d8ccdf5b` matches both `releases.json` and `sha256sum.txt`.
2. Backed up `HKCU\Environment` (`backups\HKCU-Environment-before.reg`, plus the raw user PATH). No `php.ini` existed, so there was no PHP configuration to back up.
3. Extracted the zip to **`C:\php-8.4.27-1-Win32-vs17-x64`** and verified it there, before changing anything:
   * `php -v` reports 8.4.27;
   * the built-in module list is identical to 8.4.4's;
   * openssl, curl, mbstring, intl, sqlite3, pdo_sqlite, fileinfo, zip, gd and sodium all load from the new `ext\` (OpenSSL 3.0.22, curl 8.23.0).
4. Switched over:
   * Renamed the old folder to `C:\php-8.4.4-Win32-vs17-x64.disabled-2026-11-17`. It is kept, not deleted, and is no longer on PATH.
   * Changed the one user-PATH entry to the new folder. The value stays `REG_EXPAND_SZ`.
   * Broadcast `WM_SETTINGCHANGE`.

Verification, in a shell whose PATH was rebuilt from the registry (machine PATH, then user PATH), as a new terminal sees it:

```text
> where.exe php
C:\php-8.4.27-1-Win32-vs17-x64\php.exe
> php -v
PHP 8.4.27 (cli) (built: Oct 26 2026 09:50:23) (ZTS Visual C++ 2022 x64)
Copyright (c) The PHP Group
Built by The PHP Group
Zend Engine v4.4.27, Copyright (c) Zend Technologies
> php --ini
Configuration File (php.ini) Path:
Loaded Configuration File:         (none)
Scan for additional .ini files in: (none)
Additional .ini files parsed:      (none)
> php -m
bcmath, calendar, Core, ctype, date, dom, filter, hash, iconv, json, libxml, mysqlnd, pcre, PDO, Phar, random,
readline, Reflection, session, SimpleXML, SPL, standard, tokenizer, xml, xmlreader, xmlwriter, zlib
```

Notes:
* Terminals and editors that were already open keep their old PATH until restarted. They find no `php` at all; they cannot reach the old 8.4.4.
* The machine PATH still contained `C:\php-8.4.4-Win32-vs17-x64`, which no longer exists, until the elevated script removed it on 2026-12-07 (see below). Until then, any signed-in user could have created that folder in `C:\` and had it searched before the user PATH. The same was true of the old folder, which any signed-in user could also modify.
* Rollback: `reg import %USERPROFILE%\security-remediation-2026-11-17\backups\HKCU-Environment-before.reg`, then rename the `.disabled-2026-11-17` folder back.

### Node.js: what was prepared, and how it was applied

**Applied on 2026-12-07.** On the user's go-ahead, the script below was started with a UAC prompt that the user approved; its output went to `logs\elevated-run-2026-12-07.log`. Before installing, 22.23.5 was confirmed to still be the newest 22.x release in `nodejs.org/dist/index.json`. The script verified the MSI again (SHA-256 `963a1105…f238`, signed by CN=OpenJS Foundation); `msiexec` exited 0, so no reboot was needed; and it removed the stale PHP entry from the machine PATH, after saving `backups\machine-path-before-elevated.txt`. The installer closed the six `node.exe` processes then running, which were MCP servers started by Claude Code. In a shell whose PATH was rebuilt from the registry:

```text
> node --version
v22.23.5
> where.exe node
C:\Program Files\nodejs\node.exe
> npm --version
10.9.9
> where.exe php
C:\php-8.4.27-1-Win32-vs17-x64\php.exe
```

The script's closing message printed the backup folder as `0\backups\…`. PowerShell variable names ignore case, so `$r` (a Win32 call's out-parameter) had overwritten `$R` (the folder). Only that message was affected, because the backup had already been written with the right path.

The rest of this section is the record from 2026-11-17.

Node.js is an all-users MSI install (`ALLUSERS=1`). Upgrading it needs administrator rights, and this session was not elevated, so it could not be done here without going around UAC.

What was prepared:
* `node-v22.23.5-x64.msi` was downloaded from `nodejs.org/dist/v22.23.5/`.
* Its SHA-256 `963a110509eca7e0d6cc009095ccb4117e26d59287876a056b79293ae3fef238` matches the official `SHASUMS256.txt`.
* Its Authenticode signature is valid, signed by "CN=OpenJS Foundation" (issuer: Microsoft ID Verified CS AOC CA 04).
* Its UpgradeCode `{47C07A3A-42EF-4213-A85D-8F5A59077C28}` matches the installed 22.16.0, so it upgrades in place.

**Action that was required (done 2026-12-07, above).** Review `%USERPROFILE%\security-remediation-2026-11-17\scripts\apply-elevated-remediation.ps1`, then run it from an elevated PowerShell:

```powershell
& "$env:USERPROFILE\security-remediation-2026-11-17\scripts\apply-elevated-remediation.ps1"
```

What the script does:
* checks the MSI's hash and signature again;
* runs `msiexec /i … /qn /norestart`, logging to `logs\node-msi-install.log`;
* removes the stale PHP entry from the machine PATH, saving a copy of the old value first.

Impact: node.exe processes started from `C:\Program Files\nodejs` may be closed by the installer, or the files replaced at the next reboot (exit code 3010). That includes the MCP servers Claude Code starts. Close Claude Code first if you can.

Then, in a new terminal, check that `node --version` reports v22.23.5, `where.exe node` lists only `C:\Program Files\nodejs\node.exe`, and `npm --version` reports 10.9.9.

State on 2026-11-17, before the upgrade, resolved by a fresh PATH:

```text
> node --version
v22.16.0
> where.exe node
C:\Program Files\nodejs\node.exe
> npm --version
10.9.2
```

### Summary

| Issue | Original | Final | Classification |
|---|---|---|---|
| PHP 8.4 on PATH (39 changelog CVEs since 8.4.4; CVE-2026-109618 and -109619 not confirmable) | 8.4.4, `C:\php-8.4.4-Win32-vs17-x64` | 8.4.27 (`8.4.27-1`), `C:\php-8.4.27-1-Win32-vs17-x64` | **FIXED AND VERIFIED** |
| Stale machine-PATH entry for the old PHP folder | in place | removed 2026-12-07 | **FIXED AND VERIFIED** |
| Node.js on PATH (CVE-2026-111497 plus the November 2026 CVEs) | 22.16.0, `C:\Program Files\nodejs` | 22.23.5 (2026-12-07) | **FIXED AND VERIFIED** |
| Node.js bundled in Visual Studio, Cursor and playwright-go | 20.13.1, 22.22.0, 22.13.1, 24.11.1 | unchanged | **STILL VULNERABLE** (not on PATH; update the owning applications) |
| Node.js bundled in Codex | 24.22.1 | unchanged | **NOT APPLICABLE** to CVE-2026-111497 (already fixed in it) |
| XAMPP PHP 8.2.12 | 8.2.12 | unchanged | **STILL VULNERABLE** (not on PATH, not running; outside the 8.4 scope) |

Configuration and environment changes:
* the user PATH (one entry changed);
* one folder renamed;
* one folder added.

Nothing else was changed: no system-wide setting, no `php.ini`, nothing in Python, and no other application. Downloads, backups, scripts and logs are in `%USERPROFILE%\security-remediation-2026-11-17\`.
