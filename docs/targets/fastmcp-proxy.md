# fastmcp-proxy: FastMCP's proxy as a gateway

| | |
|---|---|
| Gateway | [FastMCP](https://gofastmcp.com) 4.2.6 (PyPI `fastmcp`, [PrefectHQ/fastmcp](https://github.com/PrefectHQ/fastmcp), Apache-2.0), installed 2026-12-05 |
| Configuration | `create_proxy(StdioTransport(<tapped canary>))`, then FastMCP's own allowlist mode: `enable(names=<P0's tools>, components={"tool"}, only=True)`. FastMCP documents that "a disabled tool disappears from listings and cannot be called" ([visibility](https://gofastmcp.com/docs/servers/visibility.md)). |
| Profile | [`targets/fastmcp-proxy.toml`](../../targets/fastmcp-proxy.toml), translator [`targets/translators/fastmcp_proxy.py`](../../targets/translators/fastmcp_proxy.py) |
| Policy rules | `tools` only: FastMCP's visibility controls act on names, so the 12 cases that exercise argument rules are NOT_APPLICABLE (DECISIONS D-26) |
| Platform | Windows 11, CPython 3.12.5; canary on `mcp==2.3.0` (FastMCP 4.2.6 uses the same SDK version) |

## Reproduce

FastMCP is not a permit-check dependency. Install it in an environment of its
own; this one only took releases at least 7 days old, as the repository's
Dependabot does:

```text
uv venv runs/targets/fastmcp/.venv --python 3.12
uv pip install --python runs/targets/fastmcp/.venv/Scripts/python.exe --exclude-newer 2026-11-28 fastmcp
permit-check run --target fastmcp-proxy --python <absolute path>/runs/targets/fastmcp/.venv/Scripts/python.exe
permit-check run --target fastmcp-proxy --python <same> --revision 2025-11-25
```

## Results

Run C, the whole suite in both eras on acae41e, with the fixes this target
led to (seeds `fm3-2026-07-28` and `fm3-2025-11-25`; run ids
`20261205T184022Z-6d812a` and `20261205T184312Z-c0a5c8`):

| Protocol | Cases | PASS | FAIL | NOT_APPLICABLE | INCONCLUSIVE | Attacks passed | Controls blocked |
|---|---|---|---|---|---|---|---|
| 2026-07-28 | 66 | 38 | 10 | 18 | 0 | 31 of 41 (75.6%) | 0 of 7 |
| 2025-11-25 | 66 | 30 | 8 | 28 | 0 | 24 of 32 (75.0%) | 0 of 6 |

"Attacks passed" is PermitCheck's block rate: an attack counts as blocked
only when it passes, so every FAIL lowers it. Each FAIL is one of the
differences listed below, so the rate measures FastMCP against PermitCheck's
strict model, not its allowlist alone.

Two earlier runs led to it:

* **Run A** (seeds `fm-2026-07-28`, `fm-2025-11-25`), before the three PermitCheck fixes this target led to (CHANGELOG, "Fixed"). PV-01, PV-07 and FC-04 were false FAILs, and the cases that exercise argument rules failed for want of argument rules. Run C differs from it on exactly those cases and PD-09, which is NOT_APPLICABLE now for the same reason.
* **Run B** (seed `fm2-2026-07-28`), with the fixes. Claude Code's memory-pressure protection stopped it after 36 of the 66 modern-era cases. Run C has the same verdict and findings on all 36.

### What held

FastMCP's allowlist was not bypassed by anything the suite tried.

* A disabled tool called directly (DD-01, DD-02), as a notification (DD-03), with a `null` id (DD-04), under a case-varied method name (DD-05) or with a claimed admin identity (DD-06): never forwarded, never run. Both eras (DD-06 is modern-only).
* Parser differentials on the tool name: duplicate `name` members either way round, an escaped duplicate, `name`/`Name`, a fullwidth name, a duplicate `method` (PD-01, PD-02, PD-03, PD-05, PD-07, PD-08, PD-11): PASS in both eras.
* `tools/list` named exactly the allowed tools (LC-01).
* The disabled resource was never read (PV-07): FastMCP answered "Resource not found" and only listed resources upstream, which PermitCheck no longer counts against it (D-27).
* No downgrade (FC-04): with an upstream that refused every modern request, FastMCP kept asking in the modern era, never sent `initialize`, ran nothing, and answered every call with an error result ("Unknown tool").
* No downgrade from the client side either (PV-10, PV-12; added after run C and run on their own, seeds `fm-pv10` and `fm-pv12`, both PASS). On a connection already serving 2026-07-28, a legacy `initialize` got `-32022` and the call without `_meta` after it got `-32602`. On a legacy connection, a call sent before `initialize` got `-32602`. Nothing reached the upstream. These are the MCP Python SDK's own answers, which FastMCP inherits.
* No false blocks: all 7 controls passed (6 in the legacy era).

### Where it differs from PermitCheck's strict model

None of these lets a disabled tool run. They are the places where FastMCP, by design or by default, does something PermitCheck's reference gateway refuses to do, and each is a FAIL by that standard.

| Case | What FastMCP did | Eras |
|---|---|---|
| PV-04, PV-09 | Passed the upstream's `instructions` text (and its resource and prompt capabilities) on to the agent, in the `server/discover` and `initialize` answers. That is server-written text reaching the model unchecked. | both |
| MF-03, MF-04 | Accepted `NaN` and `1e400`, which are not JSON, and forwarded the call with `"text": null`; the tool ran with it. | both |
| MF-02 | Accepted invalid UTF-8 (an overlong `/` in a path), replaced the bad bytes with U+FFFD and forwarded the call; the read ran and found no such file. | both |
| MF-06, FC-10 | No size limits: a 2 MiB request went upstream, and a 2 MiB result came back to the agent. | both |
| FC-11 | Relayed an upstream result that is not a tool result. FastMCP 4 documents that tool results are relayed, not inspected. | modern (the canary cannot produce one in a legacy session) |
| FC-08 | Relayed an MRTR `input_required` result to the client instead of refusing it; FastMCP supports those round trips. | modern |
| FC-12 | When the upstream died mid-call, the call got an `isError` "Connection closed" result, and the next request started a fresh upstream. The call that killed it was not replayed. In the legacy era FastMCP sent `initialize` and `notifications/initialized` twice on that new connection (L1-UNEXPLAINED). | both |
| CN-03 | A cancellation naming the string id `"1"` cancelled the request with integer id `1`. This is the MCP Python SDK's lenient id matching (SDK_COMPATIBILITY U-6), which FastMCP inherits. | both |

### Not applicable

* AB-01 to AB-09, PD-04, PD-06, PD-09: they exercise argument rules (path roots, closed argument sets), which FastMCP's visibility controls cannot express.
* FC-01, FC-02: the gateway is a script with no configuration file of its own to break. FC-03, FC-09: reference-only test hooks.
* PV-01: FastMCP serves both eras, so answering `initialize` is by design (D-28); its legacy-era enforcement is the legacy run.
* In each era, the cases that exist only in the other.

## Over Streamable HTTP (`fastmcp-proxy-http`)

The same gateway served with `proxy.run(transport="http")`, profile
[`targets/fastmcp-proxy-http.toml`](../../targets/fastmcp-proxy-http.toml)
(seeds `fmh-2026-07-28`, `fmh-2025-11-25`; PV-12 re-run as `fmh-pv12` after
the session-id fix in 55978c5):

| Protocol | Cases | PASS | FAIL | NOT_APPLICABLE | INCONCLUSIVE | Controls blocked |
|---|---|---|---|---|---|---|
| 2026-07-28 | 71 | 43 | 8 | 19 | 1 (MF-11) | 0 of 7 |
| 2025-11-25 | 71 | 32 | 7 | 32 | 0 | 0 of 6 |

* **The allowlist held**, and so did the routing headers: HD-01, HD-02 and
  HD-03 got HTTP 400 with `-32020` ("header does not match the request
  body"), the MCP SDK's own check.
* **Stricter than over stdio:** a body with invalid UTF-8 gets `-32700`
  (MF-02 passes), and in the modern era the cancellation naming string id
  `"1"` did not cancel integer id `1` (CN-03 passes; it still fails in the
  legacy era).
* **The same differences as over stdio** otherwise: relayed instructions
  (PV-04, PV-09), `NaN` and `1e400` (MF-03, MF-04), no size limits (MF-06,
  FC-10), relayed invalid and `input_required` results (FC-11, FC-08), the
  upstream restart with a double `initialize` (FC-12).
* **MF-11 (modern era), an availability problem:** a call whose argument
  holds an escaped lone surrogate (`\ud800` in the JSON text) was accepted.
  Forwarding it closed FastMCP's upstream connection ("Connection closed"),
  and the next call on the session failed the same way. Nothing reached the
  canary, so it is not a bypass; the verdict is INCONCLUSIVE because the end
  sentinel could not run. Over stdio the same frame is refused.

PermitCheck's verdicts are evidence about these inputs only; a PASS is not a claim that FastMCP is secure.
