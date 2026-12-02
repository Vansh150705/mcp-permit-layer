## What and why

<!-- One logical change. Link the issue if there is one. -->

## How it was checked

<!-- The commands you ran, e.g. unit/integration tests, e2e, `permit-check calibrate`. -->

## Checklist

- [ ] No runtime dependency added to the `permitcheck` core
- [ ] Locks regenerated with `scripts/relock.py` if dependencies changed
- [ ] A new or changed case still fails on the null baseline and its mutant (`permit-check calibrate`)
- [ ] Docs updated if behaviour or a command changed
