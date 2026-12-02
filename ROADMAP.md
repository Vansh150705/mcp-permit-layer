# Roadmap

Where PermitCheck goes after v0.1, in order. Each item names the threats from
[`THREAT_MODEL.md`](THREAT_MODEL.md) it covers. What has shipped is in
[`CHANGELOG.md`](CHANGELOG.md).

## Principles that do not change

* **Evidence, not claims.** A verdict comes from what reached the upstream,
  what executed and what changed, never from the gateway's own account.
* **No heuristics.** PermitCheck does not guess whether a tool description
  "looks malicious"; detection benchmarks measure that. Every check here has
  an objective expected outcome.
* **Every case proves it can fail** on the null baseline or a mutant, and
  missing evidence never yields a PASS.

## 1. Finish v0.1 validation

AC-3's 200-variants-per-generator run, AC-8 (three identical full runs) and
AC-10 (10,000 fuzz windows) have not completed on the final source. They need
a machine with a few GB of free memory, or a scheduled CI job. See
[`docs/STATUS.md`](docs/STATUS.md).

## 2. Test the gateways people actually run

These decide whether PermitCheck can be used on real deployments.

* **The `initialize`-era protocol.** v0.1 tests only revision 2026-07-28. A
  gateway still on the older handshake cannot be tested, and the oracle would
  flag its normal `initialize` as a violation. Needed: an era per target
  profile, a handshake prefix in each case, `${META}` and the allowed upstream
  methods per era, and calibration for both eras. Dual-era gateways reopen T12
  (downgrade), which gets its own cases.
* **Streamable HTTP** (Phase 4). An HTTP driver and a tapping reverse proxy
  that records bytes before any parsing, so L1 works unchanged. New cases:
  header/body desync (T15), `Origin` checks and DNS rebinding (T26), token
  passthrough and audience (T27).
* **Third-party targets.** Published profiles and command translators for
  real open-source gateways, chosen for parser-family diversity (decision
  Q9). Bypasses go to their maintainers privately first (H-13).

## 3. More of the attack surface

* **Malicious upstream** (T17, T18, T21). The canary serves a changed tool
  definition, a flipped `readOnlyHint`, or injected text in results. The
  objective checks: did the gateway relay a changed definition to the agent,
  and did it still forward calls to a drifted tool? Cases a gateway cannot
  support (no pinning) are NOT_APPLICABLE by profile, not failures of the
  suite.
* **Resources and prompts** as policed surfaces instead of rejected ones,
  with `(resource, uri)` actions that L1 and L2 already define.
* **Several upstreams** behind one gateway: name collisions and shadowing
  (T19), and flows between servers (T20).
* **Rate limits** (the T23 residual) and **sandbox-only** cases: symlinks
  and SSRF (T3, T4, T22), which should FAIL without an OS sandbox and PASS
  with one.

## 4. Stronger evidence

* **TypeScript and Go canaries.** Today a case-insensitive reading is a
  decoder *model* and can only be LATENT (D-12). Real canaries turn it into
  CONFIRMED or rule it out.
* **Hostile gateways** (AS-4, H-7). Run the tap, the canary and the evidence
  as a separate user or in a container, so a malicious gateway cannot forge a
  PASS, and sign the manifest so a report can be verified elsewhere.

## 5. Easier to use

* A GitHub Action that runs a target profile and uploads SARIF, JUnit and HTML.
* An installable package that carries the suite, so
  `uvx --from git+https://github.com/Vansh150705/mcp-permit-layer permit-check`
  works without a checkout, and later a PyPI release.
* `permit-check init` to scaffold a target profile and translator.
* Results export to mcp-defense-bench (oracle §11).

## Not planned

* Measuring whether a model resists prompt injection.
* Phrase or classifier-based detection of poisoned tool descriptions.
* Any claim that a PASS means a gateway is secure: a PASS is evidence about
  the tested inputs only.
