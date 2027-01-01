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

## 1. Finish v0.1 validation (done)

AC-3's 200-variants-per-generator run, AC-8 (three identical full runs) and
AC-10 (10,000 fuzz windows) completed on 2026-12-07, so every v0.1 acceptance
criterion is met; Linux is measured in CI only. See
[`docs/STATUS.md`](docs/STATUS.md).

## 2. Test the gateways people actually run

These decide whether PermitCheck can be used on real deployments.

* **Dual-era gateways.** A gateway that speaks one era, 2026-07-28 or the
  older `initialize` handshake, can be tested now. One that serves both is
  tested in each era separately, plus the downgrade cases PV-10 and PV-12
  (D-31). Two gaps remain in the legacy era: the mutant positive controls are modern-only builds, so the
  cases they prove rely on the null baseline there, and FC-11 needs a canary
  that can send an invalid result in a legacy session.
* **Streamable HTTP.** Targets reached over HTTP can be tested (D-32), with
  the header/body desync cases HD-01 to HD-03 (T15). Still to come: a tapping
  reverse proxy for upstreams that are HTTP servers themselves, `Mcp-Param-*`
  headers, `Origin` checks and DNS rebinding (T26), token passthrough and
  audience (T27), and a check that the port's listener belongs to the target.
* **Third-party targets.** Published profiles and command translators for
  real open-source gateways. The first is `fastmcp-proxy` (FastMCP, Python;
  [results](docs/targets/fastmcp-proxy.md)); the next should come from
  another parser family, a TypeScript or Go gateway (decision Q9). Bypasses
  go to their maintainers privately first (H-13).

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

* A PyPI release. An install from the repository already carries the suite
  and runs without a checkout (README, "Without a checkout").
* Results export to mcp-defense-bench (oracle §11).

## The platform around it

Finding MCP servers, assessing them, a policy engine and a gateway for daily
use are built around PermitCheck, not into it. Their design and the status of
each part are in [`docs/platform/ARCHITECTURE.md`](docs/platform/ARCHITECTURE.md).
Heuristic checks belong there, and none of them can change a PermitCheck
verdict.

## Not planned for PermitCheck

* Measuring whether a model resists prompt injection.
* Phrase or classifier-based detection of poisoned tool descriptions.
* Any claim that a PASS means a gateway is secure: a PASS is evidence about
  the tested inputs only.
