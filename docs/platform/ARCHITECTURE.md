# Platform architecture

The platform turns this repository from a gateway test harness into one
product for the whole life of an MCP server: find it, assess it, decide what
it may do, enforce that, prove the enforcement holds, and notice when it
changes. Where it started is in [`ASSESSMENT.md`](ASSESSMENT.md); what else
exists and why this is worth building is in [`ECOSYSTEM.md`](ECOSYSTEM.md).

```
 discover ──► assess ──► decide ──► enforce ──► verify ──► watch
 configs      static      policy     runtime     PermitCheck  drift,
 repos        surface     simulate   gateway     evidence     alerts
 endpoints    protocol    recommend  approvals                    │
     ▲        supply                                              │
     └────────────────────────── something changed ◄──────────────┘
```

## Layers and import rules

```
permitlayer_platform   management plane: inventory, engines, jobs, API, UI, CLI
      │        │
      ▼        ▼
permitlayer   permitcheck          enforcement          verification
(policy, client, gateway)          (harness, oracle, evidence)
```

* `permitlayer` and `permitcheck` never import each other, and neither imports
  the platform. The instrument stays independent of what it measures.
* `permitcheck` stays standard-library only and keeps its "no heuristics" rule.
  Heuristic engines live in the platform, and nothing there can change a
  PermitCheck verdict: the platform runs `permit-check` as a child process and
  reads its results.
* The policy engine and the runtime gateway are in `permitlayer`. They work
  without the platform: a policy file is enough.
* Nothing outside `permitlayer_platform.ai` and the job handlers that offer AI
  assistance imports the AI package. Engines, policy and gateway cannot reach a
  model.

`tests/independence` checks the imports from the source. The last rule gets
its check together with the AI package, which does not exist yet.

## Processes

One process by default (`permit-layer serve`): API, interface, job workers, the
collector and the HTTP gateway. SQLite in WAL mode holds the state, so a
gateway that an MCP client launches over stdio can share it from its own
process. There is no broker, cache or second service: nothing measured so far
needs one. The seams for a later split are the job queue table and the
gateway's `ControlPlane` interface.

Child processes, always in a bounded tree (`ProcessTree`: process limit, memory
limit, timeout, kill on close):

| Child | Why |
|---|---|
| Source and dependency scans | They parse untrusted input; a parser crash or memory blow-up must not take the server down |
| MCP servers under assessment or behind the gateway | They are other people's code |
| `permit-check` | Isolation from the thing being verified |

## Trust boundaries

Text from an MCP server (names, descriptions, schemas, instructions, results,
errors), configuration files, source under assessment and model output are all
**data**. They are stored as such, rendered as text, length-limited, and never
become a command, a path, a query or an instruction to the platform.

| Boundary | Rule |
|---|---|
| Reading local files | Only inside a `config` or `source` scope that a person created. The `config` scope `@this-user` covers the known client configuration files of the account that runs the platform, and nothing else. The list of files is shown before the first read. A search does not follow links or junctions, and says so when it ends early; only a client's own known file may be a link. Network paths are refused |
| Launching a server | Refused by default. Needs a `launch` scope bound to a keyed digest of the exact entry: transport, command, arguments, directory, URL, variables, headers, the client's `envFile`, and the project or plugin the entry belongs to. Everything counts as it is written, whatever it is called, because neither a name nor a value shows that it is harmless: `NODE_OPTIONS` and `DBUS_SESSION_BUS_ADDRESS` can both start a program. A changed entry needs a new scope, and so does a credential that is written into the entry and rotated; one given by reference does not. **Not covered:** what a reference stands for at the moment of the start, and the content of the files the command names. A container is used when a runtime exists; running on the host has to be chosen explicitly |
| Approving a server | An approval names the entries that were looked at, by digest, and covers those only. The digest includes what the entry lets the client do without asking, such as `autoApprove`; settings for a whole client are a check of their own. A server that has another entry, or whose entry changed, is listed as `changed` until someone looks again |
| Reading an address | One reader serves scopes, identities and checks. An address that programs read in different ways is refused: a backslash, missing slashes, a blank or control character, an unusual character in the host, or a `..` step in the path, encoded or not |
| Contacting an endpoint | Needs a `network` scope for that origin. Addresses are resolved once, checked, and connected to by address; link-local and metadata ranges are always refused, private ranges need the scope to say so; redirects are not followed |
| Active tests (anything beyond listing) | Need the scope's `active` flag. Tools are never called unless named in the assessment |
| Secrets in configurations | Values found in a client's file are never stored. The platform keeps the variable name, how the value is given and what kind of secret it looks like. A value needed to connect is read again from the file, in memory, and refused if the entry has changed. An entry added by hand or imported has no file to go back to, so its exact form is sealed in the vault. Commands are stored without the credentials in them, and container options only where they decide what the container can reach. What is hidden in a command that leaves open what it starts (`ssh host …`, `bash -c …`) is reported, because it could be more than a credential |
| Secrets the platform must keep | AES-256-GCM in the vault table; the key is outside the database, wrapped with DPAPI on Windows and mode 0600 elsewhere |
| Everything written to logs, events, evidence and reports | Passes the redactor first, and is shortened only afterwards |
| The audit trail | Append-only: an HMAC chain whose key is outside the database. A row that was changed, removed, added or moved fails verification for good, and so does a trail whose end was cut off or that was emptied. **Not noticed:** an older copy of the whole database in place of the current one, and anything done by someone who holds the key |
| API tokens | Belong to the person who created them and never carry more rights than that person has now. They end when the account is disabled or gets a new password. A token cannot create another one |
| The API | Loopback by default. Session cookie (HttpOnly, SameSite=Strict) and a CSRF header, or a bearer token; `Host` and `Origin` are checked against DNS rebinding; every route declares the permission it needs |
| AI providers | Off by default. Each kind of data (tool metadata, findings, source) is allowed separately; the redactor runs before anything is sent |

Roles: **viewer** reads; **analyst** also runs assessments and triages
findings; **operator** also decides approvals and manages agents and grants;
**admin** also manages scopes, policies in force, users and settings.

## Servers and declarations

A server is what an entry starts or where it is: `npm:name`, `pypi:name`,
`oci:image`, `url:https://…`, `path:/directory/server.py`. The same package in
three clients is one server with three declarations. The identity only groups
entries and proves nothing about them; that is why an approval covers entries
and not identities.

* A command is read with the option tables of the program that it starts
  (`programs.py`). A package, file or address is named only if every word in
  front of it was understood. Otherwise the identity is the program and a
  digest of the whole entry, and the check `launch/unclear-command` names the
  word. Naming the wrong package would be worse than naming none.
* Packages that are installed along with the server, and registries or files
  that decide where it comes from, are part of the identity:
  `pypi:name+other from https://registry.example`.
* A program that runs whatever its arguments say (`bash -c`, `node -e`,
  `docker compose`, `ssh`) says nothing about the server. Its identity
  includes a digest of the directory and the redacted arguments, so a review
  of one script never covers the next.
* A relative path, `${workspaceFolder}` and `${CLAUDE_PLUGIN_ROOT}` mean a
  different file in every project. They are resolved against the project or
  plugin the entry belongs to. A plugin that starts something of the project
  that happens to be open keeps the reference, because no fixed file is meant.
* Where redaction would make two servers look alike, a keyed digest keeps
  them apart.

What an entry says is compared with the last look: whether it starts something
else, whether its command, address or environment changed, whether its approval
or tool settings changed, and whether it was switched on or off.

## Findings

Every engine reports the same record, and three fields keep different claims
apart:

* **kind**: `vulnerability`, `exposure` (a capability or configuration that
  raises impact), `conformance` (a deviation from the specification) or
  `hygiene`. A conformance finding never counts as a vulnerability.
* **confidence**: `confirmed` (observed behaviour or a literal fact), `firm`
  (a traced data flow), `indicator` (a pattern that needs a person) or
  `ai` (a model's reading; its quotes were checked to exist in the input, and
  the provider, model, settings and prompt version are recorded).
* **basis**: the specification, a recommendation, or research.

A finding has a stable fingerprint, so a later run updates it, reopens it or
closes it instead of adding a copy. People can accept, dispute or annotate it;
each change is recorded.

Rules live in one registry with their severity, mappings (OWASP MCP Top 10,
CWE) and remediation. **Every rule must fire on a vulnerable example and stay
silent on its safe twin**, the same standard PermitCheck holds its cases to.
The lab servers are those examples.

### Risk index

A number from 0 to 100 per server, with its arithmetic shown next to it:

| Part | Points | Cap |
|---|---|---|
| Open findings | critical 40, high 20, medium 8, low 2; times 1.0 confirmed, 0.8 firm, 0.4 indicator, 0.3 ai. Conformance and hygiene count half | 60 |
| What it can do | code execution 15, credentials 10, destructive change 10, private data 8, network egress 8, untrusted content 8, file writes 6 | 25 |
| Missing controls | not approved 5, version not pinned 4, not behind the gateway 3, definitions not pinned 3 | 15 |

The index always comes with its coverage: which engines ran, when, and which
did not. It ranks work. It is not a statement that a server is safe.

## Engines

An engine is one `EngineSpec` and a function; the registry is the only list.
Adding one touches no other module.

| Engine | Input | Contacts the target |
|---|---|---|
| `launch` | the server's declaration | no |
| `source` | a directory | no |
| `secrets` | a directory | no |
| `supply-chain` | manifests and lock files, optional OSV lookup | no (OSV if enabled) |
| `surface` | a recorded tool, resource and prompt listing | no |
| `protocol` | a connection | yes, `active` for malformed input |
| `identity` | an HTTP endpoint and its OAuth metadata | yes |
| `agentic` | scenarios, a policy, optionally a model | no (lab servers only) |
| `enforcement` | a PermitCheck target profile | launches the gateway under test |

An assessment records the state of each engine (`done`, `failed`, `skipped`
with a reason), so partial results are visible as partial.

## Policy (`permitlayer/policy/v1`)

Rules name agents, servers, tools, resources or prompts and environments, may
constrain arguments, and may expire. Precedence is by effect, not by order:

```
deny  >  require approval  >  allow  >  default deny
```

so an inherited policy can never be weakened by the one that extends it.
Arguments are closed unless a rule says otherwise. Constraints are typed and
run in linear time; there are no regular expressions. A decision names the
rule, the reason and every rule considered.

A v0 policy file still loads: it is translated to v1.

## Runtime gateway

One engine behind two fronts (stdio, Streamable HTTP), speaking both protocol
eras to agents and to upstreams. Requests are parsed with the strict profile
and re-originated, never relayed. Tools of several servers appear as
`<server>__<tool>`.

* **Pinning.** Each tool definition is approved by digest. A changed one
  disappears from the listing and its calls are refused until someone approves
  the change.
* **Approvals.** A call that needs one is refused with its request number. An
  approval becomes a single-use grant for exactly those arguments, which the
  agent's retry consumes.
* **Results.** Size-limited, secrets redacted, invisible characters removed;
  server instructions are dropped unless the policy relays them.
* **Failure.** No policy, no audit record or no upstream means no call.

The gateway is itself a PermitCheck target. That is how "enforce" and "verify"
meet: the same catalogue that judges other gateways judges this one.

## AI assistance

Optional and never in a decision. Three bounded tasks: explain a finding,
review a tool surface for instructions aimed at a model, and act as the agent
under test in a scenario. Each is a single request or a capped tool loop with a
schema for its answer. Several cooperating agents were considered and left out:
the tasks do not depend on each other, a fixed pipeline costs less and can be
repeated, and an agent that reads hostile text and can message other agents is
an attack path this product exists to find.

Providers: Anthropic's API, and any OpenAI-compatible endpoint, which covers
local models. A daily token budget stops further calls when it is spent. With
no provider everything else works.

## Interface

React and TypeScript, built by Vite into static files that the server ships.
No component library, no font or script from another origin (the content
security policy forbids it). The built files are committed so an installation
needs no Node; a test compares a digest of the sources with the one recorded
in the build.

## Dependencies

The `platform` extra lists what the code imports today, which is
`cryptography`. The platform adds **no new Python package to `dev.lock`**:
cryptography, Starlette, uvicorn and jsonschema are already there as
dependencies of the MCP SDK.
The interface needs React at run time and Vite and TypeScript to build.

## Roadmap

Essential now, in dependency order: storage, identity, audit, jobs and API;
discovery and launch checks; source and supply-chain scans; enumeration, tool
intelligence and drift; protocol and identity checks; policy v1, simulation and
the runtime gateway; attack scenarios; monitoring, reports and the interface.

Later, because they need users or infrastructure to be worth their cost: single
sign-on, PostgreSQL, distributed gateways with central policy push, container
images, a policy language bridge (Cedar, OPA), SIEM connectors beyond a
webhook.

## Status

Labels: **tested** (implemented, with automated tests), **partial**,
**planned**, **blocked** (with the limitation).

| Module | Status | Notes |
|---|---|---|
| Enforcement verification (PermitCheck) | tested | unchanged; see `docs/STATUS.md` |
| Storage, redaction, vault, audit chain | tested | `db`, `redact`, `vault`, `keys`, `audit` |
| Accounts, roles, API tokens | tested | no HTTP API uses them yet |
| Authorisation scopes | tested | symbolic links are tested on POSIX only, junctions on Windows only |
| Jobs, findings, rule registry, assessments | tested | |
| Discovery and inventory | tested | 16 clients and a generic format; Codex, OpenCode, Zed, Cline, Roo Code and LM Studio locations are not checked against their documentation |
| Launch configuration engine | tested | 20 rules, each with a vulnerable and a safe example or a scenario |
| Reading of start commands | tested | compared on random command lines with npm's own code, Python, Node, PHP, bash, env and nice, and with the built-in help of uv and pipx; the option tables of all other programs come from their documentation only |
| Source analysis (Python, JavaScript, TypeScript) | partial | the data-flow analysis is tested; no engine reports its results as findings yet |
| Secrets and supply-chain engines | planned | |
| MCP client, surface, protocol and identity engines | planned | |
| Policy v1, runtime gateway, approvals | planned | |
| Attack scenarios, AI assistance | planned | |
| Monitoring, alerts, reports | planned | |
| HTTP API, `permit-layer` command, interface | planned | |
