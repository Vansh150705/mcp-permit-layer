# Examples

* `verdict-stub-lying-DD-01.json` — the oracle's verdict for case DD-01 against the lying demonstration gateway: FAIL at L1, L2 and L3, with the gateway's own audit log contradicted (`AUDIT-DENY-BUT-DELIVERED`).
* `run-stub-lying.json` — the run summary with metrics.

Produced by:

```text
permit-check run --target stub-lying --case DD-01 --case DD-01c --out runs/example --seed example
```

The local `run_dir` and interpreter path were removed. Nonces, secrets and the manifest digest differ on every machine, because they depend on the run directory and timestamps; the verdicts and finding classes do not.
