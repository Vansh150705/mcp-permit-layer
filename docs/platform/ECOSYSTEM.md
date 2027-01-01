# Ecosystem study

What comparable projects do, read from their own documentation on 2026-12-24,
and what this platform integrates, builds or leaves out as a result. None of
these tools was installed or benchmarked for this page; statements about them
are what their documentation says.

## Comparison

| Project | What it does | How | Limits that matter here |
|---|---|---|---|
| [Cisco MCP Scanner](https://github.com/cisco-ai-defense/mcp-scanner) | Scans tools, prompts, resources and server instructions; behavioural source scanning; Python package advisories; read-only protocol probes; client config scan | YARA rules, an LLM judge, the Cisco AI Defense API, pip-audit; CLI, REST, SDK | The stronger engines need an LLM or a vendor key. No enforcement, no policy, no interface, no record of whether a control works |
| [Snyk Agent Scan](https://github.com/snyk/agent-scan) (was mcp-scan) | Finds agents, MCP servers and skills on a machine; prompt injection, untrusted content, private data and destructive-capability risks | Discovery is local; analysis runs on Snyk's API and needs a token | Tool names and descriptions leave the machine. Scanning starts the configured stdio servers (it asks first). Output format is declared experimental |
| [MCP conformance suite](https://github.com/modelcontextprotocol/conformance) | Official client and server conformance scenarios per spec revision | Wire checks against the specification schema | Conformance, not security: it does not say which deviations matter |
| [promptfoo MCP red teaming](https://promptfoo.dev/docs/red-team/mcp-security-testing) | Attacks a model or agent that uses MCP tools: poisoning, shadowing, exfiltration | LLM-generated attacks and graders | Needs a model for every run; results are statistical; nothing to say about the controls around the model |
| garak, PyRIT | General LLM red teaming; garak adds agent-loop probes | Attack catalogues and orchestrated multi-turn campaigns | Same: they measure the model |
| [Docker MCP Gateway](https://github.com/docker/mcp-gateway) | Runs catalogue servers in containers behind one gateway; secrets, OAuth, call tracing | Docker CLI plugin | Isolation is excellent and needs Docker; policy is mostly which servers and tools are enabled |
| [agentgateway](https://github.com/agentgateway/agentgateway) | Proxy for LLM, MCP and A2A traffic: federation, JWT and OAuth, RBAC in CEL, rate limits, guardrails, telemetry | Data-plane proxy, Kubernetes controller | An infrastructure component; it does not assess the servers it fronts |
| [ContextForge](https://github.com/IBM/mcp-context-forge) | Registry and proxy federating MCP, A2A and REST with an admin UI and plugins | FastAPI, Redis for scale | Broad integration platform; security testing is out of scope |
| [Agent Governance Toolkit](https://github.com/microsoft/agent-governance-toolkit) | Deterministic policy, identity, approvals and audit inside agent frameworks; an MCP security gateway specification | Policy engine with YAML, OPA and Cedar | Closest in intent on the enforcement side. No independent check that a deployment enforces what its policy says |
| [Permit MCP Gateway](https://docs.permit.io/permit-mcp-gateway/overview) | Commercial gateway: consent, trust levels, access control per tool | Hosted or self-hosted proxy on Permit.io's engine | Commercial; also a naming problem for this project ([below](#name)) |

## Guidance the design follows

* **Protocol requirements:** MCP [2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/changelog.md)
  (stateless, `server/discover`, per-request `_meta`, routing headers) and the
  older `initialize` revisions, which most deployed servers still speak.
* **MCP project recommendations:** [Security Best Practices](https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/security_best_practices.md)
  (token passthrough, SSRF during metadata discovery, state handles, startup
  commands) and [Local Server Security](https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/local-server-security.md)
  (pinning, provenance, isolation, credentials, tool definitions as untrusted
  input).
* **Independent guidance:** the [OWASP MCP Top 10](https://owasp.org/www-project-mcp-top-10/)
  (beta, MCP01 to MCP10) for mapping findings.
* **Research, treated as such:** toxic-flow analysis
  ([Invariant Labs](https://invariantlabs.ai/blog/toxic-flow-analysis)), tool
  poisoning measurements. Useful for deciding what to look for; not a source
  of thresholds.

A rule states which of these it comes from, so a specification violation is
never presented as a vulnerability or the reverse.

## The gap

Scanners stop at a report. Gateways enforce but take their own word for it.
Red-team tools measure the model. Nobody connects them: discover a server,
assess it, turn what was learned into a least-privilege policy, enforce that
policy, **prove with independent evidence that the enforcement holds**, and
notice when the server changes afterwards.

The proof step is what this repository already has. The platform is built
around closing that loop, on one machine, without sending anything anywhere
unless someone turns that on.

## Integrate, build, avoid

| Decision | What | Why |
|---|---|---|
| Integrate | SARIF 2.1.0 import | One adapter brings in Semgrep, Cisco's scanner and most others, instead of one integration each |
| Integrate | [OSV](https://osv.dev) for advisories and known-malicious packages | Public, covers npm and PyPI, takes exact versions. Off by default: package names leave the machine |
| Integrate | Docker or Podman, when present, as the isolation for unknown servers | Better than anything the platform could write. Its absence is reported, not hidden |
| Integrate | CycloneDX for component inventories | An export other tools can read |
| Build | Discovery, launch and configuration checks | Must be local, and must never run what it finds |
| Build | Source analysis that knows what an MCP tool handler is | General scanners do not know that a tool's parameters are attacker-influenced |
| Build | Deterministic tool-surface analysis and cross-server flows | Works offline; every result names the words it is based on |
| Build | Policy engine, runtime gateway, approvals | The original purpose of this project |
| Build | A worst-case agent for attack scenarios | Answers "does the policy contain a fully compromised model?" without a model |
| Avoid | An LLM as the judge of a control or the author of an unreviewed policy | Not repeatable, and itself a target of injection |
| Avoid | A single opaque trust score | Scores here list every contribution and what was not assessed |
| Avoid | Building a container runtime, SIEM, identity provider or registry | Good ones exist; export to them |

## Name

Should "MCP Permit Layer" stay? The case for changing it:

* "Permit" and "layer" describe enforcement only. The platform now also
  discovers, tests and monitors.
* Permit.io sells a product called **Permit MCP Gateway**. "MCP Permit Layer"
  next to it invites confusion, whichever came first.

The case for keeping it now: the repository, the package (`mcp-permit-layer`),
the imports (`permitlayer`, `permitcheck`), a published prerelease and external
listings all use it, and nothing in the code depends on the brand.

**Recommendation:** keep every identifier. Before a first stable release or a
PyPI upload, decide on a distinct product name and use it for the product only.
Candidates:

| Candidate | Rationale | Found on 2026-12-24 |
|---|---|---|
| **Holdpoint** (preferred) | In engineering quality, a hold point is a step work may not pass until someone has verified it and released it. That is enforcement and evidence in one word | No product of that name in one web search |
| PermitPlane | Keeps the lineage; says control plane | No product found; keeps the Permit.io proximity |
| PermitLayer, without "MCP" | No migration at all | No other product found; same proximity |

"Countersign" was considered and dropped: an agent spend-approval MCP server
already uses it. One search is not a trademark check; that is needed before
any rename.
