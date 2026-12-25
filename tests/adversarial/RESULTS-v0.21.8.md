# Adversarial Benchmark Results — v0.21.8

> **Republish of the v0.21.7 security fix.** v0.21.7 was tagged and released but its publish workflow failed, so it never reached PyPI. The shipped content of this release is identical to what 0.21.7 would have published, so the full evidence package in [RESULTS-v0.21.7.md](RESULTS-v0.21.7.md) applies unchanged and is not restated here.

Run date: 2026-12-25
Engines: CPython 3.9.6 and 3.12.13, arm64

---

## Why 0.21.7 did not publish

The publish workflow runs the same verification gate as CI. Two gate bugs, both introduced alongside the fix and both found by CI rather than local verification:

1. **G14 (publishing identity) failed in CI** — it reads local git config, and a runner has none configured. It now skips under CI, with its real enforcement points (pre-commit, pre-push) stated in the script.
2. **The anchored ReDoS sweep's ratio branch reused a noise floor calibrated for a different probe size.** `MIN_SMALL_MS` (5ms) was tuned for the prefix-free sweep's reps; the anchored sweep runs at 3000/12000, where genuine quadratics read single-digit to low-tens of milliseconds, so the floor sat inside the signal range. Now uses the measurement-derived `ANCHOR_SUSPICION_MS` (1.0ms), calibrated on this interpreter: quadratics 91.6–158.8ms, linear 0.000–0.015ms at 3,000 reps.

Additionally, the ratchet no longer fails when a baselined pattern is *not* flagged — that direction means the pattern is either fixed or not super-linear on that interpreter, never a regression.

## Separately: this package's CI has been red since July for an unrelated reason

`runs-on: ubuntu-latest` has rolled to Ubuntu 26.04, which no longer provides Python 3.9, while the test matrix still pins `"3.9"`. The job fails with `The version '3.9' with architecture 'x64' was not found for Ubuntu 26.04`, and fail-fast cancels the remaining matrix entries. The verification gate, lint and security jobs all pass. This predates the present work — it first appeared on the 2026-12-19 freshness commit, which touched only `freshness.json` and `RESEARCH_LOG.md` — and is tracked separately rather than bundled into a security release.

## Why the 0.21.7 evidence carries over

The only changes between the v0.21.7 tag and this release are to `scripts/check-identity.sh` and `tests/test_redos_safety.py`, neither of which ships in the distribution. The 1,134-threat corpus comparison and ~200,000 differential cases recorded for 0.21.7 therefore apply without rerunning.

## Version record

`v0.21.7` exists as a git tag and a GitHub release and was never published to PyPI. The tag has deliberately **not** been moved or deleted — mutating a version ref mid-disclosure would contradict this project's own provenance claims and read as concealment.
