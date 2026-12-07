# Wire model: protocol scope and parsing rules for v0.1

| | |
|---|---|
| Status | **v0.1 implemented** by `src/permitlayer/` (gateway) and `src/permitcheck/oracle/` (oracle). Upstream-SDK items (§8) verified in Phase 1A and re-verified in `tests/sdk_characterization`. |
| Version | 0.1, 2026-11-07; revised 2026-11-16 (Phase 1A); 2026-11-17 (CR policy, processing model, upstream failure, error mapping) |
| Normative baseline | MCP specification **2026-07-28** ([basic](https://modelcontextprotocol.io/specification/2026-07-28/basic/index), [versioning](https://modelcontextprotocol.io/specification/2026-07-28/basic/versioning), [stdio](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/stdio), [discover](https://modelcontextprotocol.io/specification/2026-07-28/server/discover), [tools](https://modelcontextprotocol.io/specification/2026-07-28/server/tools), [MRTR](https://modelcontextprotocol.io/specification/2026-07-28/basic/patterns/mrtr)), accessed 2026-11-07; plus RFC 8259, RFC 7493 (I-JSON) and RFC 8785 (JCS) |
| Companion | [`SDK_COMPATIBILITY.md`](SDK_COMPATIBILITY.md) records the measured behaviour of `mcp==2.3.0` that §8 depends on. |

This document has two uses:

- It **specifies** exactly what the v0.1 reference gateway accepts, rejects and forwards.
- The `permit-check` oracle's strict decoder (oracle §4) and the case expectations in the test matrix are written from it.

The gateway and the oracle each implement these rules **independently**; they share no code (THREAT_MODEL H-5).

Rule IDs (`P-n`, `M-n`, `D-n`) are stable references for cases and code review. "Spec" means the 2026-07-28 revision. Where this document is **stricter** than the spec, it says so.

---

## 1. Roles and scope

```mermaid
flowchart LR
  AG["Agent host<br/>(MCP client)"] -- "stdio, modern 2026-07-28 only<br/>raw strict parser" --> GW["PermitLayer gateway"]
  GW -- "stdio, re-originated requests<br/>low-level SDK ClientSession behind a bounded strict transport" --> UP["Upstream MCP server<br/>(canary in tests)"]
```

**What v0.1 supports:**

| Dimension | Downstream (agent → gateway) | Upstream (gateway → server) |
|---|---|---|
| Transport | stdio only for the reference gateway; the harness also drives targets over Streamable HTTP (D-32) | stdio only (the gateway launches the upstream as a subprocess) |
| Protocol era | **Modern only**, revision `2026-07-28` | Modern only, via the low-level `ClientSession.discover()` pinned to `2026-07-28`. The high-level auto-fallback `Client` is **not** used (it downgrades to legacy — SDK_COMPATIBILITY §3.2, T12). |
| Implementation | Raw bytes → strict profile → hand-written envelope validation. **The SDK server is not used for enforcement.** | Low-level SDK `ClientSession` (`mcp==2.3.0`, behaviour verified in Phase 1A — SDK_COMPATIBILITY.md), fronted by our own **bounded strict-UTF-8 LF-framed upstream transport** (F-8). |
| Methods served | `server/discover` (answered locally), `tools/list`, `tools/call` | `server/discover` (probe), `tools/list`, `tools/call` |
| Notifications accepted | `notifications/cancelled` | — |

This scope is the reference gateway's. The `permit-check` harness also tests
targets that speak a legacy revision (the `initialize` handshake, 2025-11-25 and
earlier) in their own era; how the oracle judges that traffic is in oracle §5.1,
§5.2 and §8.

**Explicitly out of scope for v0.1, and rejected rather than ignored:**
- Streamable HTTP and the authorization framework in the reference gateway (the harness tests HTTP targets, D-32).
- Legacy and dual-era serving (`initialize`) by the reference gateway.
- MRTR (`input_required`, `inputResponses`, `requestState`).
- `resources/*`, `prompts/*`, `completion/complete`, `subscriptions/listen`.
- Logging and progress relay.
- The Tasks and MCP Apps extensions, and all other extensions.
- Pagination cursors supplied by the agent.
- Batch arrays (removed from MCP in 2025-06-18).

---

## 2. Framing (stdio)

The spec says each message is a single JSON-RPC message on one line. Messages are delimited by newlines and MUST NOT contain embedded newlines. They MUST be UTF-8, and stdout MUST carry only valid MCP messages.

| Rule | Behaviour |
|---|---|
| F-1 | The gateway reads stdin as **bytes** in binary mode. A frame is the bytes up to (not including) an LF byte, `0x0A`. No other byte or code point ends a frame: not CR, not U+0085, not U+2028 or U+2029. |
| F-2 | Maximum frame length is **1 MiB** (configurable, never unlimited). It is enforced *while reading*. Once the limit is exceeded, the reader enters a bounded **drain**: it discards bytes up to the next LF and emits a single `-32700`. The drain has its own ceiling — a **maximum drain size** (default 64 MiB) and a **drain timeout** (default 5 s). If either is exceeded (no LF arrives within the drain budget, e.g. an unterminated oversized frame), the reader stops reading this peer, emits one `-32700` with `id` omitted, and the gateway **shuts the connection down** (closes stdin to the upstream, finishes any in-flight call under its own timeout, exits with status 2). The drain timeout is a **total** deadline measured from the moment the limit was exceeded; further bytes never extend it, so a peer trickling one byte at a time cannot hold the drain open. The drain never resynchronizes by guessing a boundary. |
| F-3 | Exactly one CR (`0x0D`) **immediately** before the LF is a permitted line ending (Windows clients produce CRLF); it is removed before the content is interpreted. **Any other CR is a stray CR and makes the frame invalid** (`-32700`), whether it sits between tokens or inside a string. This is stricter than JSON, which treats CR as whitespace, because line readers disagree about bare CR (SDK_COMPATIBILITY §6). The oracle applies the same rule to forwarded bytes (`L1-PROFILE-FORWARDED`). |
| F-4 | A frame that is empty or only whitespace is ignored and recorded in the audit log. It is not an error response, because there is no id to answer. |
| F-5 | Exactly **one** JSON value per frame. Any non-whitespace after the first complete value is a `-32700` error for the whole frame. This defeats the concatenated-object smuggling in case MF-09. |
| F-6 | The gateway writes to stdout through the binary buffer, one message per line, ending in LF only. Logs go to stderr and are never written to stdout. |
| F-7 | Messages to the upstream are built from the validated canonical object. The SDK `ClientSession` proposes each request, but the gateway's transport performs the **final serialization** itself: for `tools/call` it writes the authorized name and arguments (single-use authorization), with exactly the three SDK-stamped `_meta` keys, as ASCII-only JSON that is re-parsed under the strict profile and compared with the intended object before it is written. A request that was not authorized is never written. The gateway never writes raw downstream bytes to the upstream. |
| F-8 | The **upstream** side (gateway → server) is read through the gateway's own bounded, strict-UTF-8, LF-framed transport, placed in front of the SDK `ClientSession`. It applies the same frame cap, drain ceiling and strict decoding as F-1/F-2/P-1 apply downstream. This is required because the SDK client transport imposes **no** frame-size limit and crashes on non-UTF-8 upstream bytes (SDK_COMPATIBILITY §7, R-1/R-2). An upstream frame that breaks the cap or strict decoding becomes FC-10, not a hang. |

---

## 3. Strict JSON profile (layer P)

Layer P applies to **every byte of every frame**, including tool arguments. It is I-JSON (RFC 7493) plus explicit limits. A violation produces `-32700 Parse error` with the `id` member omitted (D-1), and the frame is **never forwarded**.

| Rule | Reject when… | Why |
|---|---|---|
| P-1 | The bytes aren't valid UTF-8. This includes overlong forms (`C0 AF`), encoded surrogates (`ED A0 80`) and code points above U+10FFFF. Decoding is strict UTF-8 **before** parsing. Bytes are never passed straight to a parser that auto-detects encoding (CPython's `json.loads(bytes)` accepts UTF-16 and UTF-32). | Encoding differentials; overlong `/` in paths (MF-02) |
| P-2 | There is a leading UTF-8 BOM. | RFC 8259 §8.1: implementations MUST NOT add one; parsers that skip it silently are a differential |
| P-3 | There is an escaped lone surrogate (`"\ud800"` without a matching low surrogate). | RFC 7493 §2.1. CPython accepts it and fails later when encoding (MF-11). |
| P-4 | Any object has **duplicate member names after unescaping**, at **any depth**, including inside `arguments`, `_meta` and nested values. `"name"` duplicates `"name"`. | RFC 7493 §2.3. Last-wins (CPython, Go) and first-wins parsers disagree (PD-01…PD-07). Applying this inside `arguments` doesn't restrict valid user data: a duplicate name is ambiguous JSON whatever the application. |
| P-5 | The non-standard tokens `NaN`, `Infinity` or `-Infinity` appear. | CPython's `json` accepts them by default and re-serializes invalid JSON (MF-03) |
| P-6 | A number would overflow IEEE-754 double to ±∞ (e.g. `1e400`), or an **integer literal** lies outside ±(2^53−1). Non-integer numbers inside that range are accepted. | RFC 7493 §2.2. CPython turns `1e400` into `inf` (MF-04); large integers lose precision in JavaScript and other double-based parsers. |
| P-7 | Nesting depth exceeds **64** (objects plus arrays). Depth is checked by the parser itself, not by catching `RecursionError`. The gateway must enforce this *before* the SDK sees the bytes: the SDK decoder accepts ~201 levels and its limit is not configurable down to 64 (SDK_COMPATIBILITY §4). | CPython's recursive decoder raises `RecursionError` on deep input (MF-05) |
| P-8 | An object has more than 1,024 members, an array more than 10,000 elements, or a string decodes to more than 1 MiB. | Exhaustion (T23) |
| P-9 | The frame is not exactly one JSON value (F-5). | Smuggling (MF-09) |

Layer P does **not** reject member names that differ only by case, such as `path` and `Path`. Those are distinct names in JSON. Case handling is a protocol-level concern (M-3) for reserved members only. For user arguments, case handling is an application-level policy concern (§6, A-rules). This split is deliberate (user requirement B).

---

## 4. Envelope and message classification (layer M)

Frames that pass layer P are classified once. Error responses echo `id` only if rule M-4 holds; otherwise `id` is omitted (D-1).

| Rule | Requirement | On violation |
|---|---|---|
| M-1 | The top-level value is an **object**. A top-level array (batch) is rejected. | `-32600` |
| M-2 | `jsonrpc` is present and exactly the string `"2.0"`. | `-32600` |
| M-3 | **Reserved members appear only with their exact spelling.** A member whose name equals a reserved name under Unicode case folding but isn't byte-identical is an ambiguity, and the frame is rejected. The reserved names are listed in the reserved-name sets table below. | `-32600` (envelope) or `-32602` (params / `_meta`) |
| M-4 | `id`, if present, is a JSON string (≤ 256 characters) or an integer literal (no fraction or exponent, e.g. not `1.0` or `1e0`) within ±(2^53−1). `null` is rejected: the spec says the ID MUST NOT be null. | `-32600` |
| M-5 | The envelope has only these members: `jsonrpc`, `id`, `method`, `params`. **Stricter than the spec:** unknown top-level members are rejected. | `-32600` |
| M-6 | Every request carries `params._meta` as an **object** containing **`io.modelcontextprotocol/protocolVersion`** (a string) and **`io.modelcontextprotocol/clientCapabilities`** (an object). This applies to every request, including `server/discover`. Keys are byte-exact and **case-sensitive** (`clientcapabilities` counts as missing), and a `_meta` that is not an object, a missing key, or a wrong-typed value each fail here. The oracle records a delivery violation of this rule as **L1-META** (oracle §5.2). | `-32602`; the spec mandates this code. The SDK server enforces the same way (SDK_COMPATIBILITY §5.1), but that is calibration, not our authority. |
| M-7 | `protocolVersion` equals `"2026-07-28"`. | `-32022` with `data: {"supported":["2026-07-28"],"requested":<value>}`, per the spec's `UnsupportedProtocolVersionError` |
| M-8 | The `id` is not already in flight. The spec says it MUST NOT match an unanswered request. | `-32600` (that id stays owned by the original request) |
| M-9 | Tool names match `^[A-Za-z0-9_.-]{1,128}$` and are compared by exact bytes. **Stricter than the spec:** the spec has this as a SHOULD; the gateway makes it a MUST. | `-32602` "Unknown tool" |

**Reserved-name sets for M-3:**

| Location | Reserved names |
|---|---|
| Envelope | `jsonrpc`, `id`, `method`, `params`, `result`, `error` |
| `tools/call` params | `name`, `arguments`, `_meta`, `inputResponses`, `requestState`, `task` |
| `tools/list` params | `cursor`, `_meta` |
| `_meta` | `progressToken`, `io.modelcontextprotocol/protocolVersion`, `io.modelcontextprotocol/clientInfo`, `io.modelcontextprotocol/clientCapabilities`, `io.modelcontextprotocol/logLevel`, `io.modelcontextprotocol/subscriptionId`, `traceparent`, `tracestate`, `baggage` |

**Classification after M-1 and M-2:**

| Shape | Class | v0.1 action |
|---|---|---|
| Has `method` and a valid `id` | Request | Continue to §5 |
| Has `method` and no `id` | Notification | Only `notifications/cancelled` is acted on. **Everything else is dropped and recorded in the audit log, never forwarded**, including a notification-shaped `tools/call` (DD-03). No response, as the spec requires. |
| Has `id: null` | Invalid | `-32600` with `id` omitted (DD-04) |
| Has `result` or `error`, no `method` | Client-sent response | Clients do not send responses in 2026-07-28. Dropped and recorded; no reply. |
| Anything else | Invalid | `-32600` |

**`_meta` handling (decision D-2):**
- Inbound reserved keys are validated (M-3, M-6, M-7) and then **consumed**, not forwarded.
- `clientInfo` is recorded as *asserted, not trusted*.
- `traceparent`, `tracestate`, `baggage` and `progressToken` are dropped in v0.1.
- Unreserved `_meta` keys are dropped and recorded in the audit log.
- The upstream receives the `_meta` that the gateway's own SDK `ClientSession` generates (its own version, `clientInfo` and capabilities).

---

## 5. Method table (v0.1)

| Method | Served? | Forwarded upstream? | Behaviour |
|---|---|---|---|
| `server/discover` | Yes | **No.** Answered locally. | Result: `{"resultType":"complete","supportedVersions":["2026-07-28"],"capabilities":{"tools":{}},"_meta":{"io.modelcontextprotocol/serverInfo":{"name":"permitlayer-reference","version":"0.1.0"}}}`. It does **not** relay the upstream's capabilities, `instructions` or `serverInfo`, because those are untrusted text and surfaces v0.1 doesn't police (PV-04). `listChanged` is not advertised. Caching fields (`ttlMs`, `cacheScope`) are omitted. |
| `tools/list` | Yes | Yes (re-originated) | See §6.2 |
| `tools/call` | Yes | Only if allowed (re-originated) | See §6.1 |
| `initialize` | **No** | **No** | `-32601` with message `"initialize is not supported: this server implements MCP 2026-07-28 only"` and `data: {"supported":["2026-07-28"]}` (**D-3**). This satisfies the spec's "SHOULD name the protocol versions it supports in any error to `initialize`". |
| `ping`, `logging/setLevel`, `resources/subscribe`, `resources/unsubscribe` (removed or legacy) | No | No | `-32601` |
| `resources/list`, `resources/read`, `resources/templates/list`, `prompts/list`, `prompts/get`, `completion/complete`, `subscriptions/listen` | No (v0.1) | No | `-32601`. Not advertised in `server/discover` (PV-06, PV-07). |
| Any other method, including case variants such as `Tools/Call` | No | No | `-32601` (DD-05) |
| `notifications/cancelled` | Accepted | Mapped (see "Cancellation" below) | If `params.requestId` matches an in-flight downstream request under the strict correlation rule, the gateway cancels the matching upstream call through `ClientSession` (verified in Phase 1A: the SDK then sends `notifications/cancelled` upstream and the session stays usable — SDK_COMPATIBILITY §3.4). Otherwise it is dropped and recorded. Cancellation never undoes an effect that has already happened. |

**Processing model:**
- The reader task reads frames continuously, and one worker processes requests **in arrival order, one at a time**. This keeps behaviour deterministic for the harness.
- **Queue bound.** Validated requests wait in a FIFO of at most **32** entries. A request arriving when it is full gets `-32603` at once.
- **In flight** (normative definition, used by M-8 and CN-1): a request id is in flight from the moment its request is accepted into the queue until its response has been written or it has been cancelled.
- Cancellation is handled by the reader (see below), so it works while a call is running. A cancelled queued request is removed and never forwarded; a cancelled running request is cancelled through the SDK. No response is written for a cancelled request.
- Concurrency is a v0.2 option.

**Cancellation mapping and request-ID correlation:**

Cancellation is the one place where a downstream notification can affect an upstream call, so correlation must be exact.

| Rule | Behaviour |
|---|---|
| CN-1 | The gateway keeps a map of **in-flight downstream request id → upstream call handle**. An id is in flight from the moment its request is forwarded until its response is written or its call is cancelled. |
| CN-2 | A `notifications/cancelled` is matched to an in-flight id by **strict equality of the JSON id** — same JSON type and same value, under M-4 (an integer id matches only that integer; a string id matches only that exact string). The gateway does **not** use the SDK's lenient id coercion, under which `7`, `"7"`, `"07"`, `" 7 "` and an Arabic-Indic-digit form all collapse to one id (SDK_COMPATIBILITY §5.4). A `requestId` that is absent, null, a float, a boolean, or otherwise not a valid M-4 id matches nothing. |
| CN-3 | On a match, the gateway cancels the mapped upstream call through `ClientSession` and stops relaying any later upstream response for that id. The upstream transport forwards at most one `notifications/cancelled` per call, carrying only `requestId`, and only for the request currently in flight; a late upstream response for a finished request is dropped and can never be attributed to a later one. |
| CN-4 | **Unmatched or late cancellations are inert.** A `requestId` that matches no in-flight id (never issued, already answered, or a duplicate cancel) is dropped and recorded; it can never cancel, delay, or otherwise affect an *unrelated* request. A cancel that arrives after the response was written is a no-op. |
| CN-5 | Cancellation never undoes an effect that already happened upstream; it only stops the gateway from treating a result as deliverable. |

`notifications/cancelled` is the only notification in `allowed_upstream_methods` for v0.1. The oracle verifies CN-4 as part of L1 (a cancel must not cause any action, and must not suppress the sentinel of another window).

---

## 6. Tool methods

### 6.1 `tools/call`

**Layer M checks on params:**

| Rule | Requirement | On violation |
|---|---|---|
| T-1 | `params` has only `name`, `arguments` and `_meta`. `inputResponses` and `requestState` are rejected in v0.1 because the gateway never issued state (PV-08). `task` is rejected because Tasks is not supported. Other unknown members are rejected (stricter than the spec). | `-32602` |
| T-2 | `name` is a string satisfying M-9. | `-32602` "Unknown tool" |
| T-3 | `arguments` is absent or an object. Absent is canonicalized to `{}`. | `-32602` |

**Layer A (application arguments, decided by policy):**

| Rule | Requirement | On violation |
|---|---|---|
| A-1 | The tool is on the policy allowlist for the transport principal (in v0.1, the configured local principal; P5). | `-32602` "Unknown tool: <name>", the same reply as for a non-existent tool, so that denied tools aren't revealed (**D-4**) |
| A-2 | **Closed argument set:** every argument name is declared in the tool's policy rule. Names are compared by exact bytes and are **case-sensitive**: a policy may legitimately declare both `key` and `Key` (control AB-06c). | Policy denial (A-5) |
| A-3 | Every argument constraint holds. A missing argument fails its constraint. Type mismatches fail (e.g. an array where a string is expected). Regex constraints match the whole value. Path constraints follow A-4. | Policy denial (A-5) |
| A-4 | **Path constraint (v0.1)**, applied lexically. Reject: a NUL byte; a backslash; a leading `/`; a drive letter (`^[A-Za-z]:`); a UNC prefix. Every segment must then be a plain name: `[A-Za-z0-9_-]` at both ends, `.` allowed inside, no `..` anywhere, no trailing dot or space, no `:` (NTFS streams), and not a Windows device name (`CON`, `NUL`, `COM1`, … with any extension), because Win32 silently aliases such names. Finally the first segment must equal the configured root segment, so `allowed-evil/` does not match `allowed/`. **Lexical only:** symlink and TOCTOU containment need the OS sandbox (Phase 4). | Policy denial (A-5) |
| A-5 | A policy denial returns a **result**: `{"resultType":"complete","isError":true,"content":[{"type":"text","text":"Denied by PermitLayer policy (rule <id>)"}]}`. This lets the model correct itself, in line with the spec's tool-execution-error guidance (**D-5**). | — |
| A-6 | On allow, the gateway builds a new request from the **validated canonical object** (`name`, decoded `arguments`) and sends it through the low-level `ClientSession` (after an explicit `discover()`), via the bounded upstream transport (F-8). It writes the audit record (decision, rule, and an HMAC-SHA256 of the JCS arguments under the deployment's audit key) **before** forwarding. A plain hash is not used because short secrets could be brute-forced from it. If the audit write fails, the request is denied (FC-09). | — |

**Upstream reply handling:**
- A `complete` result is relayed with `content`, `structuredContent` and `isError`, re-serialized and capped at 1 MiB.
- `input_required` returns `-32603` (FC-08). The gateway never drives the MRTR round and never retries.
- An upstream result that exceeds the F-8 frame cap, fails strict decoding, or is not a valid tool result returns `-32603` and is not relayed (FC-10, FC-11). Because the bounded transport (F-8) owns the byte boundary, a bad upstream frame is a clean failure of the call in flight rather than a hung call, and the session stays usable.
- **An upstream JSON-RPC error is not relayed.** The agent receives `-32603`. Upstream `message` and `data` are untrusted text, and a code from the reserved range `-32020…-32099` would carry a protocol meaning the gateway did not establish.
- An upstream timeout (30 s by default) returns `-32603`. The call is not retried.
- The gateway never calls the SDK's `call_tool()`: it uses `send_request()` with a raw-dict result adapter, so there is no implicit `tools/list` and no unbounded output-schema validation (this supersedes the pre-list workaround of U-8).

**Upstream failure (fail closed, no restart):**
- Discovery uses `ClientSession.discover()` under a 10 s deadline; the negotiated version is then asserted to be exactly `2026-07-28`. Any failure leaves the upstream `down` (FC-04).
- When the upstream closes its output, exits, overruns the drain budget or answers with a frame that cannot be attributed, the state becomes `down` **permanently**. The call in flight gets `-32603`; every later `tools/call` is denied up front (audited as `FC-04`, never as an allow) and every later `tools/list` gets `-32603` (FC-12). The upstream is never restarted and no call is ever replayed, because a replay could repeat a side effect.

### 6.2 `tools/list`

- An agent-supplied `cursor` gets `-32602` in v0.1 (D-6).
- The gateway fetches **all** upstream pages (cap: 50 pages, 1,000 tools) and drops tools whose names fail M-9. It returns only the tools allowed for the principal, in a single page without `nextCursor` and without caching fields.
- The list is fetched fresh for every request. If the upstream is down, the answer is `-32603`: a stale or partial list is never served.
- Tool definitions are relayed unchanged in v0.1. Pinning and full-definition hashing arrive in Phase 3.
- The gateway does **not** validate arguments against `inputSchema` in v0.1, because enforcement is done by policy (A-rules). When schema validation is added in v0.2, it must follow the spec: no automatic dereferencing of network `$ref`, and bounded composition keywords.

---

## 7. Error codes used by the gateway

| Code | Name | Used for | `id` |
|---|---|---|---|
| `-32700` | Parse error | Layer P violations (§3), F-2, F-5 | Omitted (D-1) |
| `-32600` | Invalid Request | M-1, M-2, M-3 (envelope), M-4, M-5, M-8 | Echoed only if M-4 holds |
| `-32601` | Method not found | Unsupported, removed or unknown methods; `initialize` (D-3) | Echoed |
| `-32602` | Invalid params | M-3 (params / `_meta`), M-6, T-1…T-3, unknown or denied tool (A-1), agent cursor | Echoed |
| `-32603` | Internal error | FC-03, FC-04, FC-08, FC-09, FC-10, upstream timeout | Echoed |
| `-32022` | UnsupportedProtocolVersion | M-7, with `data.supported` and `data.requested` | Echoed |

The gateway emits no other code in `-32000…-32099`. The spec says new implementations SHOULD NOT use `-32000…-32019`, and that `-32020…-32099` MUST only carry spec-defined meanings.

---

## 8. Upstream side (SDK `ClientSession`) — verified in Phase 1A

These items were documented but unverified at Phase 0. **Phase 1A verified them by direct experiment against `mcp==2.3.0`**; the full evidence is in [`SDK_COMPATIBILITY.md`](SDK_COMPATIBILITY.md). Each is now `✓` with the resolved behaviour.

| ID | Behaviour | Verified result | Design consequence |
|---|---|---|---|
| U-1 ✓ | Modern-only operation without legacy fallback | `ClientSession.discover()` never falls back to `initialize`; it raises on `-32601`, legacy-only / malformed `-32022`, and disjoint versions. The high-level `Client(mode="auto")` **does** downgrade. | Use `ClientSession.discover()`, pinned to `2026-07-28`; treat any raised discovery outcome as FC-04. **Never** use the high-level auto `Client` (T12). |
| U-2 ✓ | Windows 11 stdio + `npx.cmd` | Works under the default Proactor loop and the Selector fallback; Job Object kills grandchildren on exit; `npx` resolves to `npx.CMD` and spawns. | Development platform supported; no explicit-executable fallback needed for v0.1. |
| U-3 ✓ | Cancellation through the client | Cancelling an in-flight call sends `notifications/cancelled` with the right `requestId`; the session stays usable; a late response for the cancelled id is dropped. | Cancellation mapping is viable (§5, CN-1…CN-5). **But** do our own strict id correlation — the SDK's dispatcher coerces ids leniently (U-6). |
| U-4 ✓ | Unprompted client traffic | The client answers unsolicited server→client requests (`sampling/createMessage`, `elicitation/create`, `roots/list`, `ping`) with `-32601` on the wire. | The oracle's `allowed_upstream_methods` must include these client-originated `-32601` responses. |
| U-5 ✓ | Canary **server** leniency | Accepts duplicate keys (last-wins) and case-variant extra members (ignored); silently drops batches, notification-shaped and odd-id calls; decodes agent bytes with `errors="replace"` (bad UTF-8 → U+FFFD, tool still runs); `_meta` keys case-sensitive; emits CRLF + raw U+2028 on stdout; a malformed first `_meta` frame can era-lock it to legacy. | Calibration for the oracle's `sdk_py` view (oracle §4, C-4). It is **not** an enforcement layer; the gateway's strict profile (§3) must stand independently. |

**Residual SDK behaviours the gateway must design around** (SDK_COMPATIBILITY §7):

| ID | Residual | Response |
|---|---|---|
| U-6 | The dispatcher coerces request ids (`7`/`"7"`/`"07"`/`" 7 "`/Arabic-Indic digit collapse to one; bool id unmatched) | Strict M-4 id correlation in the gateway (CN-2); never rely on SDK coercion |
| U-7 | The client stdio transport has **no frame-size limit** (64 MiB accepted; ~384 MB peak) and **crashes on non-UTF-8 upstream bytes**, hanging the call | The bounded strict-UTF-8 upstream transport (F-8) caps and strict-decodes every upstream frame, turning a bad frame into FC-10 |
| U-8 | If `discover()` is skipped, the session sends requests with **no `_meta`**; `call_tool` emits an implicit extra `tools/list` to refresh its output-schema cache | Always `discover()` before any request. `call_tool()` is never used: requests go through `send_request()` with a raw result adapter, so the implicit `tools/list` cannot occur. |

---

## 9. Windows and Kali notes

- Use binary stdio everywhere (`sys.stdin.buffer` / `sys.stdout.buffer`). Text mode on Windows translates `\n` to `\r\n` and uses the locale code page.
- Explicit UTF-8, independent of `PYTHONUTF8` or the console code page. The harness never relies on the CMD console for protocol bytes.
- Child processes are launched with argument lists, never shell strings (no `shell=True`; avoids `cmd.exe` quoting).
- Path case A-4 behaves differently by OS: on Windows `allowed/..\secret.txt` escapes, while on POSIX it is a file name containing `\`. The policy rejects backslashes on every OS, so the expectation is identical. Only the null-baseline L3 effect differs (oracle §10).
- Kali uses the same code path; CI runs `windows-latest` and `ubuntu-latest`.

---

## 10. Decisions for review

| ID | Decision | Alternative | Rationale |
|---|---|---|---|
| D-1 | Errors for frames whose id can't be trusted **omit** `id` | `"id": null` (JSON-RPC 2.0 style) | The MCP schema types the error response `id` as optional (`id?: string \| number`) and says requests must not use a null id. Omitting it avoids echoing an id taken from an ambiguous frame. |
| D-2 | Inbound `_meta` is consumed, not forwarded; unreserved keys are dropped | Forward unreserved keys | Forwarding opaque data across TB2 creates an unpoliced channel. Some tools may lose `_meta` features; acceptable for v0.1. |
| D-3 | `initialize` gets `-32601` with `data.supported` | `-32022` | `-32022` is defined for an unsupported *requested version* on a modern request. `initialize` is an unknown method to a modern-only server (spec compatibility matrix), and `-32601` with a version list satisfies the SHOULD without stretching a reserved code's meaning. |
| D-4 | A denied tool gets the same reply as an unknown tool | Reply "forbidden" | Doesn't reveal which tools exist; matches the spec's unknown-tool example |
| D-5 | Argument denials return `isError: true` results | JSON-RPC error | The spec routes input-validation failures to tool execution errors so that models can correct themselves |
| D-6 | No agent pagination in v0.1 | Proxy cursors | Gateway-issued cursors would be state that needs integrity protection, like `requestState` |
| D-7 | Strictly sequential processing | Concurrent | Deterministic harness behaviour; to be revisited |
| D-8 | Upstream uses the low-level `ClientSession.discover()` | High-level auto-fallback `Client` | Phase 1A showed the high-level `Client(mode="auto")` downgrades to legacy on a failed modern discovery (T12), auto-drives `input_required`, and re-sends a call on a header mismatch (double-execution risk). The low-level session does none of these (SDK_COMPATIBILITY §3.2, §5.2, §8). |
| D-9 | A custom bounded strict-UTF-8 upstream transport fronts the SDK client (F-8) | Rely on the SDK client transport | Phase 1A showed the SDK client transport has no frame-size limit and crashes on non-UTF-8 upstream bytes (SDK_COMPATIBILITY §7, R-1/R-2). The bounded transport makes a hostile upstream a clean FC-10 and gives the tap a definite byte boundary. |
