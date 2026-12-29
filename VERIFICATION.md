# Verification standard

This repo ships a security library. We hold changes to an **eval-gated,
reproducibility-first** bar: nothing is pushed until an automated pipeline proves
it doesn't break the previous version, ships its own tests, is backed by
re-runnable numbers, and is documented for consumers.

> **Framing.** This is *our* standard, inspired by how eval-gated releases work in
> general. It is **not** a description of any third party's internal process —
> inventing that would violate the very "don't claim what you can't show" rule
> this document exists to enforce.

One command runs everything:

```bash
bash scripts/verify.sh          # PYTHON=python3 by default
```

Enforced in **two places**:

1. **Local** — `.githooks/pre-push` runs `scripts/verify.sh` before every push (and
   chains the Git-LFS pre-push hook). Install once: `bash scripts/install-hooks.sh`.
   The hook fetches origin's tags first (`git fetch origin --tags`), since
   G6/G9/G11 all key off `git describe --tags --abbrev=0` — without this, a
   stale local tag can make those gates pass locally while CI (which always
   sees origin's tags) correctly fails on the identical commit.
2. **CI** — `.github/workflows/ci.yml` runs the same script server-side.

## The eight gates

| # | Gate | What it proves | The concern it answers |
|---|------|----------------|------------------------|
| G1 | Compile (`python -m compileall src`) | code imports cleanly | not breaking |
| G2 | Lint (`ruff check src`, non-blocking) | style | quality |
| G3 | Full unit suite (`pytest --ignore=tests/adversarial`) | behavior intact | "all tests pass" |
| G4 | Coverage floor (`fail_under` in `pyproject.toml`, currently 70%) | new code is exercised | "new changes have test cases" |
| G5 | **Two-sided regression**: (a) recall — per-category detection ≥ `recall-baseline.json`; (b) curated benign = 0 blocked, adversarial bypass = 0 leaked; (c) **TS↔Python parity** — this port reproduces `parity-vectors.json` | no recall drop, no port drift | **"not breaking the previous version"** |
| G6 | **New-tests gate**: `src/` changed since last tag ⇒ `tests/` changed too (override `ALLOW_NO_TESTS=1`) | every change is tested | **"new changes should have test cases"** |
| G7 | **CHANGELOG gate**: top version == `pyproject.toml` version | release is documented | **"consumers know what changed"** |
| G8 | **Results gate**: `tests/adversarial/RESULTS-v<version>.md` exists | claims are published | **"publish the basis for claims"** |
| G9 | **Patch coverage**: changed `src/` lines since last tag must be ≥80% covered (`diff-cover` on `coverage.xml`) | new code is *actually* tested | **"new changes should have test cases"** |
| G10 | **Freshness cadence**: `freshness.json` `lastFullScan` / each `checkedAt` within its own `ttlDays` (global 180; 90 for the fast-moving topics), including a topic tracking the attack corpus itself — `scripts/check-freshness.py`, date-only/offline | staleness *blocks* a push | **"definitely verify freshness"** |
| G1b | **Typecheck** (`mypy` over `src/` + `tests/probes/`) — added because the claim that Python needed no type checker was false: it covered wrong *arity* (which raises `TypeError`), while the December scar was wrong *order*, which is silent. Note the measured limit: a type checker cannot catch a swap of two same-typed parameters, so probe call sites additionally assert their payload was *detected* | reported numbers come from typechecked code | **"published figures are not guesses"** |
| G11 | **README documents API changes**: `src/llm_trust_guard/__init__.py` exports changed since last tag ⇒ `README.md` changed too (override `ALLOW_NO_README_UPDATE=1`) | docs can't drift behind the public API | **"keep README current with new changes"** |
| G12 | **README references the current RESULTS doc** | the published evidence link tracks the release | "claims are reproducible" |
| G13 | **`__version__` matches `pyproject.toml`** | the installed package reports the version it is | "a stale copy cannot masquerade" |
| G14 | **Publishing identity**: commits/pushes carry the maintainer's name and origin, with a push-range history scan | releases are attributable to a person, not a tool | "it ships under my account" |
| G15 | **Shipped documentation**: no "Unreleased" marker in README, every `Fixed in vX.Y.Z` claim exists in the CHANGELOG, the newest matches the package version, link text agrees with its href, and every `[project.urls]` entry matches `git remote origin` | the file inside the wheel is not lying | "the page users land on from an advisory is correct" |
| — | **Gate honesty** (`scripts/check-gate-honesty.sh`): no CI step suffixed `\|\| true` outside a dated allowlist, and every gate `verify.sh` runs appears in THIS table | the catalog cannot drift from the gates | "a green that was never evidence" |
| — | **Corpus integrity** (`scripts/check-corpus-integrity.sh`): no corpus file is an HTTP error body or a stub, no corpus root is a symlink, denominator reported | detection claims rest on data that is actually data | "the corpus is real" |
| — | **Pre-publish artifact** (`scripts/check-artifact.sh`): builds the real tarball/wheel, runs the shipped-docs gate against the EXTRACTED artifact, checks shipped metadata against `git remote origin`, installs it and exercises both entry points, and (Python) asserts py.typed ⇔ `Typing :: Typed` bidirectionally and that the sdist excludes actually hold | what ships is what was checked | **"the registry page and the tarball are not the worktree"** |
| — | **Published claims** (`published-claims.json`, checked by G15): every enforcement claim and published figure in README.md must name an existing file that enforces it, must declare whether that file is in the GATED run, and must still appear in the README | a figure nobody can reproduce, and a "locked" gate that does not exist, both fail | **"claims of enforcement are checked, not trusted"** |

**Two standing regression tests run as part of G3** (no separate gate number — they're normal test files, automatically enforced whenever `pytest` runs):
- `tests/test_redos_safety.py` — extracts every `re.compile(...)` pattern in `src/` and stress-tests each against a fixed adversarial seed corpus (scaling-ratio check, not a single absolute-time threshold — see the file's docstring for why), so a new catastrophic-backtracking regex fails the suite immediately instead of shipping and being found later by a manual sweep. Writing this test itself found two real bugs (`heuristic_analyzer.py`, `encoding_detector.py`) that earlier manual sweep rounds had missed.
- `tests/test_decode_variants.py`'s content-length consistency check — asserts `decode_variants.py`'s input cap is never smaller than any guard's own `max_content_length` default, closing the specific silent-bypass bug class a v0.21.4 pre-merge review caught.

### Freshness (G10 + the weekly scan)

`RESEARCH_LOG.md` stays append-only (the audit trail; deleting it would remove the
evidence, not the staleness). G10 fails the push once any `checkedAt`/`lastFullScan` in
`freshness.json` exceeds the TTL, so you must re-scan and bump the dates before pushing.
The weekly `.github/workflows/freshness.yml` cron additionally checks source link-rot and
opens a *Freshness re-check due* issue when stale/dead — the **relevance judgment of new
research is the human/LLM step** that issue triggers, not a script decision.

**WildChat note (G5).** The 10,000-prompt WildChat-1M fixture lives only in the npm
`llm-trust-guard` repo, to avoid duplicating ~10 MB across packages. This package's
sanitizer logic is a line-for-line port, so the npm WildChat regression (block count
≤ baseline) covers it; here, regression is guarded by the **recall ratchet**
(`tests/adversarial/test_adversarial_benchmark.py` vs `recall-baseline.json`), the
corpus-free curated benign + adversarial bypass probes (`tests/test_benign_context.py`),
and the **TS↔Python parity gate** (`tests/test_parity.py`) that fails the moment this
port diverges from the npm verdicts.

## How each recurring concern is enforced (not remembered)

- **Research current?** → dated entries with source links in [`RESEARCH_LOG.md`](./RESEARCH_LOG.md).
- **Breaking previous version?** → G3 + G5.
- **Making numbers up?** → every CHANGELOG/RESULTS number is produced by a committed
  test; "before" numbers measured against the prior tag.
- **Consumers informed?** → G7 + a per-release `RESULTS-v<version>.md`.
- **New code untested?** → G6 fails the push.

## Release flow

```
1. Change + tests.                    4. Write tests/adversarial/RESULTS-v<version>.md.
2. RESEARCH_LOG.md entry if needed.   5. bash scripts/verify.sh   # green
3. Bump pyproject version + CHANGELOG. 6. bash scripts/release.sh  # NOT a hand-rolled tag
```

**Step 6 is the whole release.** `scripts/release.sh` runs preflight, pushes,
WAITS for CI, tags, cuts the release, then polls with a real `pip install` into a
throwaway venv and probes the installed artifact before saying advisories may be
published. This step previously read `git tag -a … ; push main + tag`, which is
what happened during 0.21.7: tagged and released while the publish workflow
failed, so it never reached PyPI. A green workflow conclusion is a proxy; an
install is evidence.

## Overrides

- `ALLOW_NO_TESTS=1 bash scripts/verify.sh` — pure refactor/doc change (say why in the commit).
