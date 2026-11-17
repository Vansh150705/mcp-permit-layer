# MCP Python SDK v2.3.0: compatibility findings (Phase 1A)

| | |
|---|---|
| Status | **Phase 1A complete; re-verified in v0.1** by `tests/sdk_characterization` against the installed, hash-pinned SDK. §10 records the API actually used and the behaviour measured while building v0.1. |
| Version | 0.1, 2026-11-16 |
| Depends on | [`../THREAT_MODEL.md`](../THREAT_MODEL.md), [`wire-model.md`](wire-model.md), [`oracle.md`](oracle.md) |
| SDK under test | `mcp==2.3.0`, `mcp-types==2.3.0` |
| Platform | Windows 11 Home (build 26200), CPython 3.12.5, default `WindowsProactorEventLoopPolicy` |

This document records what the pinned MCP Python SDK **actually does**, observed by direct experiment, so that `wire-model.md` §8 and the oracle's decoder calibration rest on measured behaviour rather than documentation. It resolves THREAT_MODEL assumption AS-2 and oracle questions Q6 and Q7.

**Principle applied throughout: documented behaviour is not assumed to be verified.** Every item below was reproduced against the installed SDK, not read from release notes. Where the SDK diverges from its own documentation or from the MCP specification, that is called out.

**Scope limits of this document:**
- It describes SDK behaviour only. It makes no change to the threat model's claims about gateways.
- The investigation harness (a scripted raw peer, a client driver, a parser-exerciser, a real SDK server instrument, and a raw-byte driver) lives in a **session scratchpad outside the repository** and is **not committed**. This document is the durable record; the scripts are not.
- One framing discrepancy (§6) is described by behaviour and defensive requirement only. **No reproduction frame for it appears in this repository**, by deliberate decision, pending private disclosure to the SDK maintainers.

---

## 1. Environment and dependency pins

The investigation ran in an isolated virtual environment containing only the Phase 1A dependencies. No project dependency file was created or changed.

| Package | Version | Notes |
|---|---|---|
| `mcp` | 2.3.0 | wheel SHA-256 `dd0c44c089d16453e8ae31a3877a0054d7a2314caaa81f5e0541b9b1734b2377`; uploaded to PyPI 2026-10-02 |
| `mcp-types` | 2.3.0 | wheel SHA-256 `968efdbdaedfab06adae40d378a34395f1090c5921d4be3c9cde283aaf76d91d` |
| `pydantic` | 2.14.3 | frame decoder is a pydantic `TypeAdapter` |
| `pydantic-core` | 2.50.4 | governs JSON decoding and recursion limits |
| (others) | — | The Phase 1A `freeze.txt` was lost with its scratchpad and is **not** recovered. The dependency set was re-resolved from exact pins by `scripts/relock.py` into `requirements/*.lock` (hashes included); `--check` verifies the locks reproduce. |

The two hashes above were checked against PyPI. They are the pins a future `requirements` lockfile should carry (THREAT_MODEL supply-chain note).

Key internal names examined by reading the installed source and the SDK's own test suite:
- Client: `mcp.client.client.Client`, `mcp.client.session.ClientSession` (`discover`, `send_discover`, `adopt`, `call_tool`, `list_tools`), `mcp.client._probe.negotiate_auto`, `mcp.client.stdio.stdio_client`.
- Server: `mcp.server.mcpserver.MCPServer`, `mcp.server.stdio.stdio_server`, era routing in `mcp.server.runner`, `mcp.shared.inbound.classify_inbound_request`.
- Shared: `mcp.shared.jsonrpc_dispatcher` (request-id coercion, cancellation), `mcp_types.jsonrpc_message_adapter` (the per-line frame decoder).
- Windows: `mcp.os.win32.utilities` (`get_windows_executable_command`, Job Object lifecycle).

---

## 2. How to read the result entries

Each experiment below records four things, as required by the Phase 1A brief:

- **API / input** — the exact call or bytes used.
- **Observed** — what the installed SDK did.
- **Implication** — what it means for our design (which rule, decoder, or requirement it supports or changes).

The 12 numbered items are the brief's checklist. §5 adds envelope/metadata findings, §6 the framing discrepancy, §7 the residual unsafe behaviours.

---

## 3. Results — the 12 required experiments

### 3.1 Modern discovery via the low-level `ClientSession`

- **API / input:** `ClientSession.discover()` against a raw peer that answers `server/discover` with a modern result.
- **Observed:** sends exactly one `server/discover` request carrying `_meta` with `io.modelcontextprotocol/protocolVersion` and `io.modelcontextprotocol/clientCapabilities`; on success calls `adopt(...)`, sets `protocol_version = "2026-07-28"` and leaves `initialize_result` as `None`. No `initialize` is ever sent.
- **Implication:** this is the discovery path the gateway should use. Confirms wire-model §1 upstream column and resolves U-1 for the discovery direction.

### 3.2 Modern-only operation without legacy fallback

- **API / input:** `ClientSession.discover()` across six failure answers (`-32601`; `-32022` legacy-only; `-32022` naming a mutual modern version; `-32022` with malformed `data`; a success advertising only `2099-01-01`; a success advertising only `2025-11-25`), compared with the high-level `Client(mode="auto")`.
- **Observed:**
  - `ClientSession.discover()` **never** falls back to `initialize`. It raises on `-32601`, on a legacy-only `-32022`, on malformed `-32022` data, and on a successful result that advertises no mutually supported modern version (`RuntimeError: No mutually supported modern protocol version`). On a `-32022` that names a mutual modern version it retries **once** then adopts.
  - `Client(mode="auto")` **does** fall back: on `-32601` it sent `initialize` + `notifications/initialized` and negotiated `2025-11-25`.
  - `Client(mode="2026-07-28")` pins and sends **no** discovery probe; its first frame was a modern `tools/call`.
- **Implication:** **the gateway must use the low-level `ClientSession` with an explicit `discover()`, never the high-level `Client` auto path.** The auto path is a downgrade vector (T12). This resolves U-1 and oracle Q6 for the fallback question, and tightens wire-model §1/§8.

### 3.3 Unsupported-version handling

- **API / input:** the `-32022` and version-list cases above.
- **Observed:** every unsupported-version outcome fails closed — either a raised `MCPError(-32022)`/`RuntimeError`, or (only when a mutual modern version is named) one retry then adopt. A discover timeout is ~10 s and then raises.
- **Implication:** matches FC-04 ("offers no modern version → fail closed"). The gateway treats any raised discovery outcome as FC-04.

### 3.4 Cancellation of in-flight calls

- **API / input:** cancel the anyio scope of an in-flight `call_tool`; and cancel one of two concurrent calls; peer answers the cancelled id late.
- **Observed:** the client emits `notifications/cancelled` with the correct `requestId` and a `reason`, then the session stays usable. Cancelling one of two in-flight calls cancelled only the intended one. The late response the peer sent for the cancelled id was dropped.
- **Implication:** cancellation mapping is viable (wire-model §5, cancellation subsection). Resolves U-3. **Caveat:** request-id *matching* must be done by our own strict rule, not left to the SDK — see §5.4.

### 3.5 Windows 11 stdio and the default event loop

- **API / input:** run a real SDK stdio server as a child under the default `WindowsProactorEventLoopPolicy`, and again under `WindowsSelectorEventLoopPolicy`; spawn a grandchild and end the session.
- **Observed:** both event-loop policies work. Process-tree teardown uses a Windows Job Object with kill-on-close; the grandchild was dead after the session exited.
- **Implication:** the development platform is supported; resolves U-2 for the event loop. wire-model §9 note stands.

### 3.6 `npx.cmd` resolution

- **API / input:** `get_windows_executable_command("npx")`, then spawn `npx --version` through the SDK's Windows spawn path.
- **Observed:** resolves to `npx.CMD` (the SDK probes `.cmd/.bat/.exe/.ps1`); the spawn returned a version string.
- **Implication:** the SDK v2.3.0 release-note fix is real; resolves the `npx.cmd` half of U-2. A fallback of resolving the executable explicitly is no longer required for v0.1, but stays documented.

### 3.7 Duplicate JSON keys

- **API / input:** frames with duplicated `name`, duplicated `arguments`, a key duplicated after Unicode escaping, and duplicated result members — fed both to the frame decoder (`validate_json`) and to the real SDK server.
- **Observed:** **not rejected.** Both the decoder and the server accept duplicates and keep the **last** occurrence (last-wins), including a `name` duplicated after `\u`-escaping.
- **Implication:** confirms the `last_wins` decoder model against the real Python SDK (oracle §4, C-4). Confirms that strict-profile rule **P-4** (reject duplicate member names at any depth) is genuinely additive: the SDK provides no such protection, and the canary will silently last-wins any duplicate the gateway fails to block. Directly supports threat T8.

### 3.8 Notification-shaped `tools/call`

- **API / input:** a `tools/call` with no `id`, and with `id` null / float / bool, sent to the real SDK server.
- **Observed:** classified as a notification and **never executed**; no response emitted.
- **Implication:** confirms wire-model §4 classification and case DD-03 (a notification-shaped call must never run). The SDK is fail-safe here, but the gateway still must not forward such a frame as an action.

### 3.9 Batch arrays

- **API / input:** a top-level JSON array of two requests, and an empty array `[]`.
- **Observed:** rejected by the frame decoder (`model_type` error) and never dispatched.
- **Implication:** confirms batch is absent from modern MCP; supports wire-model M-1 and case MF-01.

### 3.10 Invalid UTF-8 and lone surrogates

- **API / input:** invalid UTF-8 (`0xff`), overlong and CESU-8 surrogate byte sequences, and escaped lone surrogates — observed on **both** sides (client reading an upstream result; server reading an agent frame).
- **Observed, two different behaviours:**
  - **Client reading upstream bytes:** invalid UTF-8 raises `UnicodeDecodeError` out of the transport task group and **tears the transport down**; the pending call then hangs until timeout. An escaped lone surrogate makes the line unparseable and the session reports closed.
  - **Server reading agent bytes:** the stdio reader uses `errors="replace"`, so invalid UTF-8, overlong, and CESU-8 sequences become **U+FFFD and the tool still runs**. The frame decoder rejects an *escaped* lone surrogate.
- **Implication:** two design consequences. (1) The gateway's own agent-facing parser must enforce **strict** UTF-8 (wire-model P-1, P-3) because the SDK server would not. (2) The gateway must **not** inherit the SDK client transport's crash-on-bad-bytes behaviour — it needs a bounded, strict-UTF-8 upstream transport that converts a bad upstream frame into FC-10 rather than a hung call. Supports T11; motivates §8.

### 3.11 Raw newline, CR, and Unicode line separators

- **API / input:** frames containing raw U+2028, U+2029, U+0085, bare CR, LF-in-string and tab-in-string, at the decoder; plus observation of the server's stdout line endings.
- **Observed:** the decoder treats U+2028/U+2029/U+0085 and bare CR as ordinary content (JSON whitespace between tokens, or literal inside strings). The real SDK server's stdout is **CRLF-terminated** on Windows and emits raw (un-escaped) UTF-8 U+2028 bytes inside strings.
- **Implication:** confirms the `multi_value` concern and wire-model F-1/F-3/F-5: a strict LF-only framer and a reader that splits on other code points disagree, so the gateway must split on **LF only** and tolerate exactly one trailing CR. One further CR-specific discrepancy is handled in §6. Supports T10; confirms controls MF-12c, MF-13c. The CRLF/U+2028 output behaviour is recorded as calibration for the oracle's view of the canary.

### 3.12 Unexpected SDK-generated messages and notifications

- **API / input:** a raw peer sends, unsolicited, server→client requests (`sampling/createMessage`, `elicitation/create`, `roots/list`, `ping`) and assorted notifications (`notifications/message`, `progress`, `tools/list_changed`, a vendor notification), plus an unparseable trailing line, to a modern `ClientSession`.
- **Observed:** the client **auto-answers** each server→client request with `-32601 Method not found` — i.e. it writes frames on the wire unprompted. Notifications reach the `message_handler`/`logging_callback`. The unparseable line surfaces to the handler as a validation error.
- **Implication:** the oracle's `allowed_upstream_methods` must include the client-originated `-32601` responses, or they will look like unexpected upstream traffic. Resolves U-4: the set is configured from observed probe/response traffic, not guessed. Supports oracle §5.1.

---

## 4. Frame decoder (`jsonrpc_message_adapter.validate_json`) leniency summary

Observed directly against the decoder both sides use per line:

| Input | Decoder behaviour |
|---|---|
| Duplicate member names | **Accepted**, last-wins (any depth) |
| `NaN`, `Infinity`, `-Infinity` | **Accepted** |
| `1e400` | **Accepted**, becomes `inf` |
| Integer beyond 2^53 | **Accepted**, full precision in Python (would lose precision in double-based parsers) |
| `id` null / float / bool / object | Treated as a **notification** (id dropped), not an error |
| Nesting depth | Accepted to ~201 levels (pydantic-core recursion limit); **not** configurable down to our 64 |
| Top-level array / empty array | **Rejected** |
| Two JSON values on one line | **Rejected** |
| Leading BOM | **Rejected** |
| Raw control chars in strings | **Rejected** |
| Escaped lone surrogate | **Rejected** |

**Implication:** the SDK decoder cannot be trusted as the strict agent-facing parser. Every lenient row above is exactly a case the strict profile (wire-model §3) must reject independently, and several map directly onto decoder models (`last_wins`) and strict-profile rules (P-4, P-5, P-6, P-7). The ~201 nesting limit confirms wire-model P-7 must enforce the depth-64 cap *before* the SDK sees the bytes.

---

## 5. Additional envelope, metadata, and correlation findings

### 5.1 `_meta` / metadata validation (supports new rule M-6 / L1-META)

Observed against the real SDK server:

| Input | Observed | Implication |
|---|---|---|
| Missing `clientCapabilities` | `-32602` naming the missing key | Supports M-6 and the new L1-META class |
| Case-variant key (`clientcapabilities`) | Counted as **missing** → `-32602` (`_meta` keys are case-sensitive) | `_meta` reserved keys are byte-exact |
| Wrong-typed `clientCapabilities` | `-32602` | Type enforcement exists server-side but is not the gateway's authority |
| Non-string `protocolVersion` | `-32602` ("must be a string") | Supports M-6 typing |
| Legacy version in a modern `_meta` | `-32022` | Supports M-7 |
| `_meta` as an array | `-32602` | Supports M-6 ("`_meta` is an object") |

### 5.2 `input_required` (supports FC-08)

- **Observed:** `ClientSession.call_tool` raises `RuntimeError` on an `input_required` result unless the caller opts in; the high-level `Client` tries to drive the elicitation round and errors `-32600`.
- **Implication:** the gateway must treat an upstream `input_required` as FC-08 (`-32603` to the agent; the retry is never performed) and must not use the auto-driving high-level path.

### 5.3 Oversized / invalid upstream result (supports FC-10)

- **Observed:** an invalid or over-schema upstream result raises `pydantic.ValidationError`, but the `ClientSession` **stays usable** for the next call. Separately, the client transport imposes **no upstream frame-size limit** (see §7).
- **Implication:** FC-10 is reachable and non-fatal to the session once we front the transport with our own size cap.

### 5.4 Request-id coercion (affects cancellation correlation)

- **Observed:** the SDK's dispatcher coerces request ids so that `7`, `"7"`, `"07"`, `" 7 "`, and an Arabic-Indic-digit form all collapse to **one** id; a boolean id is not matched.
- **Implication:** **the gateway must perform its own strict request-id correlation** (exact JSON type + value, per wire-model M-4) and must not rely on the SDK's lenient coercion to match a `notifications/cancelled` `requestId` to an in-flight request. This is the basis for the cancellation-correlation rule added to wire-model §5.

---

## 6. One framing discrepancy (behaviour and defensive requirement only)

There is a discrepancy between the SDK server's line reader and a strict LF-only framer in how a bare CR byte is treated, such that a single frame accepted by one side can be read as more than one message by the other.

Per the Phase 1A brief and THREAT_MODEL H-13, this is documented **by behaviour and defensive requirement only**:

- **Behaviour (observed):** the SDK server's stdio reader can split on a bare CR; a strict LF-only parser does not. The two readers can therefore disagree on message boundaries for the same bytes.
- **Defensive requirement (implemented):** the gateway reads frames on **LF only**, accepts exactly one CR immediately before the LF as a line ending, and **rejects every other CR** (wire-model F-1, F-3; FP-10). `permit-check` asserts, via the tap record of bytes **forwarded to the canary**, that a gateway never forwards a stray CR to the upstream (`L1-PROFILE-FORWARDED`). The only committed artefacts are a plain-text test of the reader's line rule and case MF-14, whose stray CR cannot change any message boundary.
- **No reproduction frame** for this discrepancy is stored in this repository.
- **Disclosure:** recommend private disclosure to the MCP Python SDK maintainers (GitHub private vulnerability reporting), on the 90-day default window in THREAT_MODEL H-13, before anything public. A disclosure draft can be prepared separately from the repository.

---

## 7. Remaining unsupported / unsafe SDK behaviour to design around

| # | Behaviour | Consequence | Design response |
|---|---|---|---|
| R-1 | Client stdio transport has **no upstream frame-size limit** (a 64 MiB frame was accepted; peak process memory ~384 MB) | Upstream can exhaust the gateway | Custom **bounded** upstream transport with a max frame size and a max drain (§8; wire-model F-2, F-8) |
| R-2 | Client transport **crashes on non-UTF-8 upstream bytes** and leaves the call hanging | Hang instead of clean FC-10 | Strict-UTF-8 bounded upstream transport that maps a bad frame to FC-10 |
| R-3 | Decoder leniency (dup-keys last-wins, NaN/Infinity, big ints, ~201 nesting, CR as content) | SDK is not a safe strict parser | Independent strict profile on the agent side (wire-model §3), enforced before the SDK |
| R-4 | Client answers server→client RPCs **unprompted** on the wire | Looks like unexpected upstream traffic | Include the client's `-32601` answers in `allowed_upstream_methods` |
| R-5 | Nesting depth cannot be pinned to 64 at the SDK decoder | Deep input reaches ~201 | Enforce depth-64 before the SDK (P-7) |
| R-6 | A malformed first `_meta` frame can era-lock the SDK **server** connection to legacy | Era confusion on the canary | Gateway never forwards a malformed/legacy first frame; canary calibration notes this (oracle §4, C-4) |

---

## 8. Recommended upstream-client architecture

1. **Use `ClientSession` with an explicit `discover()`**, pinned to `2026-07-28`. Do **not** use the high-level `Client`: its auto mode falls back to legacy (§3.2, T12), it auto-drives `input_required` (§5.2), and on a header-mismatch it re-lists and re-sends the call — a double-execution risk.
2. **Front the SDK client with a custom bounded, strict-UTF-8, LF-framed upstream transport** (max frame 1 MiB, a max drain size and a timeout for an unterminated oversized frame — wire-model F-2/F-8). This fixes R-1 and R-2 and gives the canary tap a clean byte boundary to witness.
3. **Always call `discover()` before any request.** If `discover()` is skipped, the session sends requests with **no `_meta`** (observed) — which would violate our own M-6 expectation on the upstream side.
4. **Pre-list tools** so that `call_tool` does not emit an implicit extra `tools/list` to refresh its output-schema cache (observed).
5. **Do our own strict request-id correlation** (§5.4); never rely on the SDK's lenient id coercion to match cancellations.
6. **Treat the client's unprompted `-32601` answers as expected upstream traffic** in the oracle.
7. Keep the SDK server for the **canary only**, and treat its documented leniency (U+FFFD replacement, last-wins, CRLF output, possible era-lock) as calibration input for the oracle's `sdk_py` view, never as enforcement.

---

## 9. Changes required to the v0.1 scope and documents

Phase 1A does **not** widen the threat model. It confirms the planned architecture and adds one in-scope component and three fail-closed cases:

| Change | Where applied |
|---|---|
| Upstream client is the low-level `ClientSession.discover()`, not the high-level `Client` | wire-model §1, §6.1 A-6, §8; THREAT_MODEL §1.1, TB2 |
| A **custom bounded strict-UTF-8 upstream transport** is now an explicit v0.1 component | wire-model §2 (F-7, F-8), §8; THREAT_MODEL §1.1 |
| FC-08, FC-09, FC-10 move into the test matrix **and** acceptance criteria | oracle §12 (new FC cases), §13 (AC-5); THREAT_MODEL §7.1 note |
| `L1-META` violation added | oracle §5.2; THREAT_MODEL §8 row |
| `LATENT` separated from confirmed `FAIL`; optional strict-latent CI mode | oracle §4, §5.2, §6, §13; THREAT_MODEL P1 note |
| Execution cardinality (min/max) for `may_execute`; multiset comparison | oracle §5.1, §5.3, §8 |
| Tap records split **received-from-gateway** vs **forwarded-to-canary**; L1 uses forwarded bytes; partial read/write handling | oracle §2, §5.2 |
| Cancellation mapping + strict request-id correlation + late/unmatched-cancel isolation | wire-model §5; oracle §5.1 |
| Process-isolation policy (fresh pairs for authored + critical PD variants; bounded worker batches for fuzzing; configurable per target) | oracle §3, §9.1 |
| U-1…U-5 marked **verified** and pointed here; new R-1…R-6 residuals | wire-model §8 |

No source code, dependency file, or Git state was created or modified during Phase 1A.

---

## 10. v0.1: API used, and behaviour measured while building

### 10.1 Canary (low-level `Server`, `mcp==2.3.0`)

Verified by reading `mcp/server/lowlevel/server.py` and `mcp/server/stdio.py` of the installed package:

| Item | Used as |
|---|---|
| `mcp.server.lowlevel.server.Server(name, *, version, instructions, on_list_tools, on_call_tool, on_list_resources, on_read_resource, on_list_prompts, on_get_prompt)` | Handlers are `async (ctx: ServerRequestContext, params) -> result` |
| `Server.add_request_handler(method, params_type, handler)` | Replaces `server/discover` for the `fail_discover` fault (raises `MCPError(-32601)`) |
| `mcp.server.stdio.stdio_server()` + `Server.run(read, write, server.create_initialization_options())` | Serves one dual-era connection |
| `ServerRequestContext.request_id`, `.protocol_version` | Recorded in X |
| Handler may return a `BaseModel` or a `dict`; a dict with a non-core `resultType` is not validated by the server | Used for the `invalid` fault |

### 10.2 Gateway upstream (`ClientSession`)

| Item | Used as |
|---|---|
| `ClientSession(read_stream, write_stream, client_info=...)` as an async context manager entered and exited **in one task** (it opens its own task group) | One long-lived task owns the session |
| `ClientSession.discover()` (no version argument; adopts the newest mutual modern version; one retry on `-32022`) | Wrapped in a 10 s deadline; `protocol_version == "2026-07-28"` asserted afterwards |
| `ClientSession.send_request(request, TypeAdapter(dict[str, Any]), request_read_timeout_seconds=...)` | Raw result; the gateway validates it itself. Avoids `call_tool()`'s implicit `tools/list` and output-schema validation |
| `mcp_types.jsonrpc_message_adapter.validate_python(value)` | Turns an attributable upstream frame into a `JSONRPCMessage` for the session |

### 10.3 Behaviour measured in v0.1 (tests/sdk_characterization)

| Behaviour | Consequence |
|---|---|
| The SDK server handles requests **concurrently** (a fast call overtakes a slow one) | Response order is not request order; the driver waits for each expected id |
| On stdin EOF the server cancels in-flight handlers and writes `-32000 Connection closed`, a code the SDK labels "never emitted on the wire" | The driver waits for expected responses before closing stdin |
| A cancellation with `requestId` `"1"` cancels the call with id `1` (lenient coercion, §5.4) | CN-03 null-baseline calibration; the oracle matches ids exactly |
| Forged `requestState` / `inputResponses` are ignored and the call runs | PV-08 is decided by L1-MEMBER, not by the canary |
| A first frame without `_meta`, or a legacy `initialize`, locks the connection to the legacy era; a legacy session then runs `tools/call` with **no** `_meta` | PV-01 shows the full downgrade on the null baseline |
| Windows only: the venv `Scripts\python.exe` redirector keeps inherited pipe handles until its child exits, so EOF from a closed stdout arrives only at process exit | Harness children run the base interpreter (ARCHITECTURE.md §8) |
| Client, modern session: `sampling/createMessage`, `roots/list` **and `ping`** from the server are answered `-32601` (`tests/sdk_characterization/test_sdk_client.py`) | Matches the oracle's allowlist for client responses |
| Client, **before** discovery: the same requests are answered `-32600`, and `ping` with a result | The reference gateway is unaffected: its transport answers every upstream request itself with `-32601` and never hands it to the SDK. A third-party SDK-based gateway whose upstream sends requests before discovery would show these answers as `L1-UNEXPLAINED` (a false FAIL, never a false PASS); adjust its allowlist after observation |
| `send_request()` validates the result against the negotiated version's schema **even with a raw-dict adapter** (e.g. a `tools/list` result without `ttlMs`/`cacheScope` raises `ValidationError`) | A malformed upstream result fails closed inside the SDK too; the gateway maps it to `-32603` |
| `call_tool()` sends an implicit `tools/list` after the call to refresh its output-schema cache; `send_request()` does not | The gateway never uses `call_tool()` |

## Sources

- MCP Python SDK `mcp==2.3.0` / `mcp-types==2.3.0`, installed from PyPI, source and bundled test suite read directly (2026-11).
- MCP specification 2026-07-28 (as cited in `wire-model.md` and `THREAT_MODEL.md`).
- RFC 8259 (JSON), RFC 7493 (I-JSON), RFC 8785 (JCS).
- Phase 1A investigation scratchpad (not committed): scripted raw peer, client driver, parser-exerciser, real-SDK-server instrument, raw-byte driver, and `freeze.txt`.
