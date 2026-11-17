# v0.1 status and acceptance evidence

| | |
|---|---|
| Date | 2026-11-17 |
| Platform measured | Windows 11 Home 10.0.26200, CPython 3.12.5, `mcp==2.3.0` (hash-pinned), Intel i5-1135G7 (4 cores / 8 threads) |
| Not measured | Linux. The code paths exist (POSIX process sessions, binary stdio) and `.github/workflows/ci.yml` runs everything on `ubuntu-latest`, but no Linux run has been observed yet. |

**Overall: working MVP of v0.1 on Windows.** Most acceptance criteria are met
on Windows by executed commands. Not complete: AC-9 (Linux is wired into CI
but has never run), AC-3's 200-variants-per-generator run (stopped: the
machine ran out of memory), and a final complete test-suite run after the
last fix (same reason; targeted re-verification passed, see below).

## Acceptance criteria (docs/oracle.md §13)

| ID | Criterion | Status | Evidence |
|---|---|---|---|
| AC-1 | Calibration: every case proves itself on the null baseline or its positive-control mutant, level by level | **Met (Windows)** | `permit-check calibrate`: 65/65 VALID; FAIL demonstrated at L1 (49 cases), L2 (28), L3 (16), R (12); 4 decoder-model cases proven LATENT. `tests/e2e/test_catalogue.py::test_ac1_*` |
| AC-2 | Oracle self-test: every violation class, precondition and audit finding has mutation fixtures | **Met** | `tests/unit/test_oracle_l1.py`, `tests/unit/test_oracle_levels.py`; four deliberate source mutations of the oracle were each caught |
| AC-3 | Reference gateway: 0 FAIL, 0 LATENT, also under `--strict-latent`, incl. 200 variants per generator for PD | **Partial** | Full catalogue 65/65 PASS with `--strict-latent`. PD variants verified at **5 per generator only** (210/210 PASS, all confirmed in batch). The 200-per-generator run was started and stopped by Claude Code because the machine was critically low on memory; it has not been repeated. The same machinery FAILs the lenient-relay mutant on every G-WS/G-ESC/G-ORDER variant of PD-01. |
| AC-4 | Reference gateway: 0 FALSE_BLOCK, rate with Wilson 95% interval | **Met** | false-block 0/7 controls (Wilson 95%: 0.0%–35.4%) |
| AC-5 | Fail-closed FC-01…FC-04, FC-08…FC-10 (+ FC-11, FC-12) | **Met (Windows)** | All PASS on the reference; reference-only FC-03/FC-09 are NOT_APPLICABLE on targets without the hooks; each proven by a mutant. FC-02 failed once under memory pressure (4 s launch window vs. SDK import time); fixed, then FC-01/FC-02/FC-12 re-run PASS and FC-01/02/03/12 re-calibrated VALID |
| AC-6 | Liveness: every valid-id frame answered; end sentinel passes after every MF case | **Met** | No NO-RESPONSE or LATE-RESPONSE notes on the reference across the catalogue |
| AC-7 | Audit: 0 findings; no canary marker in audit or stderr; `audit verify` detects edits and deletions | **Met** | 0 advisory findings in three full runs; `tests/unit/test_permitlayer.py` (audit chain); `tests/e2e/test_catalogue.py::test_reference_gateway_audit_chains_verify` |
| AC-8 | Determinism: three consecutive full runs, identical verdicts | **Met (Windows), on the code before the final fixes** | Seeds `ac8-seed-1/2/3`: identical per-case, per-level verdicts, 65/65 PASS each |
| AC-9 | Windows 11 and Linux | **Partial** | Windows: everything above. Linux: CI workflow only, not yet run |
| AC-10 | 10,000 G-BYTES mutations: no crash, no hang, no confirmed L1/L2 violation | **Met (Windows), on the code before the final fixes; not re-run after them** | see "Fuzzing" below |
| AC-11 | Independence: no imports across oracle/canary and gateway | **Met** | `tests/independence/test_independence.py` (static import analysis + differential corpus) |

## Fuzzing (AC-10)

Run `ac10-2026` (before the batch-isolation fix; 3 jobs, while AC-8 ran concurrently):

* 10,000 of 10,000 G-BYTES windows reported; final verdicts: **PASS = 10,000**.
* 400 batches of 25; mean 6.65 s per batch; 999 s in total.
* No confirmed L1/L2 violation, no crash, no hang.
* **2 batches were FAIL at batch level** (`L1-CANCEL-MISMATCH`). Investigation
  found a harness bug: fuzz windows seeded from CN-01 had no barrier, so a
  later window's cancellation reached an earlier window's running call. All
  50 windows of those batches were re-run alone in fresh pairs and PASSed;
  the bug was then fixed (D-20) with a regression test that fails on the old
  code.
* A fresh 10,000-window run after the fix was started and stopped together
  with the AC-3 run (memory); it has not been repeated.

Against the null baseline the same machinery confirmed violations in 49 of
50 windows, each re-run alone in a fresh pair. Measured cost: a fresh
process tree takes about 2.3 s per window, a 25-window batch about 2.5–6.7 s.

## Defects found by the harness while building it

| Found by | Defect | Fixed in |
|---|---|---|
| Calibration of FC-01 | Oracle: a spawned canary with no execution record passed L2 in a launch case (false PASS) | `oracle/l2.py` + regression fixture |
| FC-12 against the reference | The gateway never learned its upstream had died: the Windows venv redirector held the tap's stdout open | `runner/launch.py::module_argv` |
| Same investigation | A globally installed, different `mcp` silently replaced the pinned SDK in the canary | `-S` in `module_argv`; `CANARY-SDK-UNPINNED` note |
| Differential test | Gateway RFC 8785 formatter rendered 2⁻²⁴ with 17 digits | `permitlayer/jcs.py` |
| AC-10 batch confirmation | Fuzz windows seeded from CN-01 had no barrier, so windows overlapped | `case/resolve.py`; driver aborts a batch on a missed barrier |
| Gateway process tests | After the drain deadline the gateway abandoned the call in hand and never exited while the peer held its pipe open | `permitlayer/gateway.py` (D-19) |
| SDK client characterization | The unprompted-request answers differ before and after discovery (`-32600`/ping result vs `-32601`); Phase 1A had only measured the modern session | Recorded in SDK_COMPATIBILITY §10.3 (no code change: the gateway answers upstream requests itself) |
| Security review | NOT_APPLICABLE could be planted; chain reader trusted a record whose successor was garbled; disclosure search needed valid JSON; Win32 path aliases | see `docs/DECISIONS.md` |
| Calibration (CN-02) | Driver closed stdin while expected responses were pending | `Driver.await_expected_responses` |
| AC-7 review | Gateway audited `allow` for calls it could not deliver | `permitlayer/gateway.py` |

## Test suite

Last complete run (Windows 11, `python -m pytest`): **792 tests — 789 passed,
3 failed, 0 skipped, 0 errors** (11 min). The 3 failures had one cause: in the
catalogue run, FC-02 on the reference gateway was killed after its 4 s launch
window while still importing the MCP SDK (the machine was under heavy memory
pressure), and reported `R-LAUNCH-NOT-REFUSED`. Two fixes followed:

* the gateway now validates its configuration **before** importing the SDK
  (refusal time 1.4–1.5 s → 0.2 s, measured);
* the runner never gives a launch case less than the target's start-up budget.

Re-verification after those fixes (the complete suite was not re-run; memory):

| Command | Result |
|---|---|
| `pytest tests/unit tests/independence` | 598 passed |
| `pytest tests/integration/test_gateway_process.py tests/e2e/test_vertical_slice.py` | 33 passed |
| `permit-check run --target reference-gateway --case DD-01 DD-01c FC-01 FC-02 FC-12 CN-02 PD-01` | 7/7 PASS (FC-02 refused in 0.2 s) |
| `permit-check calibrate --case FC-01 FC-02 FC-03 FC-12` | 4/4 VALID |
| `python scripts/relock.py --check` | all three locks reproduce |

Earlier full-catalogue evidence (before the last two fixes): calibration
65/65 VALID (also inside the 792-test run); reference gateway 65/65 PASS in
three separate runs (AC-8).
