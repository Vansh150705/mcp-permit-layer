# Contributing

Thanks for helping. PermitCheck's value is that its verdicts can be trusted, so
changes are judged mainly on whether they keep that true.

## Setup

Python 3.12 and [uv](https://docs.astral.sh/uv/). The install steps are in the
[README](README.md#install). They use the hash-pinned `requirements/dev.lock`.

## Run the tests

```text
python -m pytest tests/unit tests/integration tests/sdk_characterization tests/independence
python -m pytest tests/e2e      # real process trees; takes several minutes
```

CI runs both on `ubuntu-latest` and `windows-latest`, then calibrates the
catalogue and runs it against the reference gateway.

## Ground rules

* **The `permitcheck` core is standard-library only.** Do not add runtime
  dependencies to `pyproject.toml`'s `dependencies`. Third-party packages belong
  in the `canary`, `gateway`, `platform` or `dev` extras (see
  `docs/ARCHITECTURE.md`).
* **Locks are generated, not edited.** After changing dependencies run
  `python scripts/relock.py` and commit the result. CI checks the locks
  reproduce from the exact pins.
* **Missing or damaged evidence never produces a PASS.** A change that can turn
  an INCONCLUSIVE into a PASS needs a test showing why that is correct.
* **Every case must be able to fail.** A new attack case needs a positive-control
  mutant, and `permit-check calibrate` must show it failing on the null baseline
  and the mutant. The case format is in [`docs/oracle.md`](docs/oracle.md).
* **Keep the oracle independent of the reference gateway.** The independence
  tests in `tests/independence` exist to catch the two sharing code or bugs.
* **The suite ships inside the package.** `setup.py` copies `cases/`,
  `policies/` and `targets/` into the wheel, and `MANIFEST.in` into the sdist.
  Anything new the suite needs at run time must be under one of them.
  `tests/integration/test_packaging.py` checks that a built wheel carries the
  suite unchanged and runs from outside a checkout.

## Good first contributions

* A target profile for another gateway (`targets/`, see
  [Testing your own gateway](README.md#testing-your-own-gateway)).
* A new attack case in `cases/`, with its calibration.
* A clearer error message or a gap in the documentation.

## Pull requests

Keep each PR to one logical change, use a clear commit message
(`feat:`, `fix:`, `docs:`, `test:`, `ci:`), and say what you ran. Security
reports go through [`SECURITY.md`](SECURITY.md), not public issues.
