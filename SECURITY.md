# Security policy

PermitCheck is a test harness for MCP gateways. Two different kinds of report
apply, and they go to different places.

## Vulnerabilities in PermitCheck itself

Examples: a way for a gateway under test to forge or hide evidence, a verdict
that can be made to PASS without the evidence supporting it, a path-traversal
or command-injection bug in the runner, or an integrity-check bypass in
`permit-check verify`.

Please report these **privately** using GitHub's
["Report a vulnerability"](../../security/advisories/new) button on this
repository's Security tab, not in a public issue. Include the version or
commit, the smallest reproduction you can, and what you expected to happen.

Known, documented limitations (for example AS-4: the gateway runs as the same
OS user as the harness, so a hostile gateway could forge evidence) are listed in
[`THREAT_MODEL.md`](THREAT_MODEL.md) and are not treated as new reports.

## Bypasses you find in someone else's gateway

If you use PermitCheck and find that a third-party gateway lets a forbidden
action through, report that to **that project's maintainers** privately and
allow them reasonable time to fix it before publishing details
(see THREAT_MODEL H-13). Only test software you are allowed to test, locally.

## Supported versions

This is v0.1 (alpha). Only the latest commit on `main` is supported.
