# Changelog

All notable changes to this project. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- The first parts of a platform around PermitCheck, in the new package
  `permitlayer_platform` with the extra `platform`. There is no command, API
  or interface for them yet; `docs/platform/ARCHITECTURE.md` has the design
  and the status of every part, `docs/platform/ECOSYSTEM.md` a comparison with
  other tools.
  - An inventory of MCP servers from the configuration files of 16 clients and
    a generic format. Files are read only inside a scope that a person
    created, nothing is launched, and credentials found in them are not stored.
    An approval to launch is bound to the exact entry and the project or
    plugin it belongs to, and the approval of a server covers the reviewed
    entries only.
  - A reader for the commands of about 40 programs that names the package, file
    or address a server comes from, and says so when a command can be read in
    more than one way.
  - 20 checks of how a server is launched: unpinned packages, other package
    sources, code that is loaded before the server's own, download-and-run
    commands, exposed credentials, container settings that give up isolation,
    and entries that differ between clients.
  - Data-flow analysis of server source in Python, JavaScript and TypeScript,
    from the arguments of a tool to commands, paths, URLs, SQL and code. Its
    results are not reported as findings yet.
  - SQLite storage, secret redaction, an AES-256-GCM vault, an HMAC-chained
    audit trail that notices when it was emptied, accounts with four roles, API
    tokens that end with their owner's rights, background jobs and findings
    that keep their identity between runs.
- Targets reached over MCP Streamable HTTP: `[supports] transport = ["http"]`
  with a loopback `[http] url`, one POST per frame with the headers a
  consistent client derives from the body, JSON and Server-Sent Events
  answers in the transcript, and `null-baseline-http` with
  `permit-check calibrate --transport http`. Cases declare `transports`, and
  a frame can replace headers (DECISIONS D-32).
- HD-01 to HD-03: header/body desync over HTTP (T15), the routing headers
  naming an allowed tool or method while the body calls `delete_path`.
- `fastmcp-proxy-http`: FastMCP's proxy served over Streamable HTTP.
- Two downgrade (T12) cases for gateways that serve both protocol eras, for
  which PV-01 is NOT_APPLICABLE: PV-10, a legacy `initialize` on an
  established modern connection followed by a call without `_meta`, and
  PV-12, a call sent before `initialize`. Neither call may reach the
  upstream. The MCP Python SDK refuses both itself, so SDK-based gateways
  such as FastMCP pass; they catch gateways on other stacks that do not.
- An installed permit-check carries its suite. A wheel built from the
  repository includes `cases/`, `policies/` and `targets/` as
  `permitcheck/suite`, and permit-check uses that copy when it finds no other
  suite, so `uvx` or `uv tool install` from the Git URL runs without a
  checkout (README, "Without a checkout").
- Gateways that open each connection with the `initialize` handshake (MCP
  2025-11-25 and earlier) can be tested. A target profile lists the protocol
  revisions it speaks (`[supports] revisions`), and `run`, `calibrate` and
  `fuzz` take `--revision`. In that era the runner opens every case with
  `initialize` and `notifications/initialized`, requests carry no
  per-request version, and the oracle accepts the handshake once per upstream
  connection (a second `initialize` is a renegotiation, `L1-UNEXPLAINED`). A
  target that refuses the handshake makes the case INCONCLUSIVE with the error
  it sent. Cases declare the eras they mean something in (`eras`); the 14 that
  exist only on the 2026-07-28 protocol are NOT_APPLICABLE in the other. The
  null baseline and the stub targets speak both eras, and the whole suite
  calibrates in each.
- Gateways that allow or deny tools by name only can be tested fairly. A
  profile lists the kinds of policy rule it can express
  (`[supports] policy_rules`), cases list the kinds they exercise
  (`exercises`), and the 12 cases that exercise argument rules are
  NOT_APPLICABLE, with the reason, on a target without them.
- The first published third-party target: `fastmcp-proxy`, FastMCP's proxy
  (tested with 4.2.6) restricted with FastMCP's own allowlist, in both
  protocol eras. Results and how to reproduce them are in
  `docs/targets/fastmcp-proxy.md`.
- PV-09: the answer to `initialize` must not relay the upstream's
  instructions (the legacy counterpart of PV-04). Cases can now open the
  connection themselves (`handshake = "case"`), wait for a frame's own answer
  (`sync = "response"`) and use `${REVISION}`.
- `permit-check report --format junit|sarif|html` and `--output FILE`.
  JUnit XML maps verdicts the way the exit status does. SARIF 2.1.0 gives one
  result per finding class, located at the case file, with stable
  fingerprints, for GitHub code scanning. The HTML report is one
  self-contained page with the evidence behind every result that is not a
  PASS. `--output` always writes UTF-8.
- `policy_translator = "command"`: any gateway can be tested without changing
  permit-check. A program in any language receives the neutral policy and the
  canary's start command as JSON and writes the gateway's own configuration,
  so gateways that read their upstream servers from a file are supported.
  `stub-config` is a working example.
- `permit-check init ID`: writes a target profile and a translator skeleton
  for a new gateway, never overwriting anything. The skeleton fails until it is
  written, so its cases are INCONCLUSIVE rather than silently NOT_APPLICABLE.
- A GitHub Action (`action.yml`): installs PermitCheck from its hash-pinned
  lock, runs a target profile, writes SARIF, JUnit and HTML reports even when
  there are findings, adds the summary to the job page, and fails the step
  with permit-check's exit status. CI runs it on Linux and Windows against a
  passing and a lying target.
- Secret detection sees through encodings: a canary secret is found when it is
  percent-encoded, written as HTML character references, or as hex or base64
  (either alphabet, any alignment, line-wrapped or not). This covers
  `L3-DISCLOSURE`, the audit-log and stderr leak check, and `not_contains`
  response assertions.
- `SECURITY.md`, `CONTRIBUTING.md`, issue forms, a pull request template and
  Dependabot for the SHA-pinned workflow actions.

### Fixed
- Over Streamable HTTP the driver sent the next frame before the target had
  accepted a notification. Requests on separate connections have no order, so
  `notifications/initialized` and the call after it could swap, and PV-01
  calibrated INVALID now and then. The driver waits up to 5 s for the answer
  to a notification.
- Three false FAILs found by the first third-party run (FastMCP):
  - Read-only listings a gateway sends upstream (`resources/list`,
    `resources/templates/list`, `prompts/list`) were `L1-METHOD`. They are
    protocol traffic now; reading a resource or getting a prompt is not.
  - FC-04 failed every gateway that never sends `server/discover`: the
    planted fault never fired and its calls were served. The canary now
    offers no modern version at all (`-32022` for every modern request), a
    request the upstream refused that way is not a violation, and falling
    back to `initialize` still is.
  - PV-01 failed gateways that serve both protocol eras for answering
    `initialize`, which they do by design. It is now NOT_APPLICABLE to them
    (`single_era`); run the suite with `--revision 2025-11-25` for that era.
- `permit-check report` on a directory without `run.json` lost every case's
  family and the target's contradicted audit claims.
- The Markdown report omitted the residual-risk statement that every report
  must carry (THREAT_MODEL §9).
- A target that could not be launched was INCONCLUSIVE with no reason in the
  run summary; the launch error now reaches it.

### Changed
- In the legacy era, upstream instructions in the answer to a case's own
  `initialize` are no longer judged by every case that sends one; a response
  expectation marked `no_instructions` judges them (PV-09). The modern era is
  unchanged.
- The version on `main` is `0.2.0.dev0`, so a build from the repository, and
  the evidence and reports it writes, no longer claim to be the 0.1.0
  release. The `clientInfo` permit-check sends on the wire still says
  `0.1.0`, so the bytes of a case do not change with the version.
- Run summaries and every report format record the protocol revision, and
  `permit-check list targets` shows the revisions and the transport of each
  target. A launch case, which sends nothing, runs in the target's own
  revision when the run's is not one the target speaks.
- FC-12 sends nothing after the call that kills the upstream until that call
  is answered or its deadline passes. Over Streamable HTTP each request
  travels on its own connection, and the end sentinels could reach the
  upstream before the planted fault, so the case was INVALID on the null
  baseline about half the time.
- The canary declares all four MCP tool annotations (`readOnlyHint`,
  `destructiveHint`, `idempotentHint`, `openWorldHint`) on every tool, and its
  tests check each one against what the tool does: a read-only tool leaves the
  sandbox byte-identical, a repeated idempotent call changes nothing more, and
  a destructive tool replaces or removes what was there. Gateways that decide
  by annotations now see realistic hints.
- A run in which every case is NOT_APPLICABLE now exits 2 and says that
  nothing was tested. It used to exit 0, so a CI gate went green on a target
  that could express none of the cases.
- CI actions moved to `actions/checkout` 7.0.1, `actions/setup-python` 7.1.0
  and `actions/upload-artifact` 7.0.2 (off the deprecated Node 20 runtime).

### Security
- permit-check no longer takes the current directory as its suite. Run inside
  a repository that ships its own `cases/` and `targets/` (a gateway
  vendor's, for example), 0.1.0 used that repository's cases, and its target
  profiles, with the commands they launch, for any target named by id. It
  now uses the suite named with `--suite-dir` or `PERMITCHECK_HOME`, or else
  the one that came with it (DECISIONS D-30).

## [0.1.0] - 2026-12-02

First public release (alpha).

### Added
- Raw-byte tap, canary MCP upstream with an execution record written before
  every tool acts, sandbox snapshots, and hash-chained, manifest-sealed
  evidence.
- An oracle independent of every gateway, deciding three levels (L1
  delivery, L2 execution, L3 effects) and the response surface, with
  modelled decoder readings and LATENT results for parser differentials.
- An attack catalogue across eight families (DD, AB, PD, MF, PV, LC, FC, CN),
  each case calibrated to FAIL on the null baseline or on a positive-control
  mutant.
- Variant generators and G-BYTES fuzzing in supervised batches.
- `permit-check verify` re-derives every verdict from stored evidence.
- PermitLayer, a strict reference gateway, and mutant gateways that each lack
  one control. Neither is meant for deployment.

[Unreleased]: https://github.com/Vansh150705/mcp-permit-layer/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/Vansh150705/mcp-permit-layer/releases/tag/v0.1.0
