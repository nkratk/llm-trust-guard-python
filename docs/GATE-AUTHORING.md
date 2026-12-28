# Gate authoring

Rules for adding or changing anything that can block a commit, a push, or a
release. Every rule here exists because its absence caused a specific failure,
and each one names that failure — a rule without a scar is a rule people
reasonably ignore.

---

## The one rule

> **No check's green is evidence until that check has been watched going red on
> a known-bad input.**

Of thirteen distinct mistakes made during the December 2026 security release,
**ten were this single omission**: trusting evidence that had never been shown
capable of failing.

- A probe produced a timing number but was never shown it could produce a
  *different* number. It was calling the guard with the wrong argument shape and
  timing a 2-character string. Three published measurements were wrong.
- A CI workflow reported `success` while the package never reached the registry.
  The conclusion field had never been checked against a known-failed publish.
- A registry endpoint returned `HTTP 200` while the tarball 404'd and
  `npm install` failed. The 200 was treated as publication.
- A gate used `mapfile`, which macOS bash 3.2 does not provide, so it checked
  zero items and reported green. It worked on CI's bash 5 — nobody had watched
  it fail.
- A reproduction attempt produced *identical results in both arms* and was
  nearly accepted as "cannot reproduce". An unrelated rule was firing in both.

The rule applies to gates you write, measurements you publish, and third-party
findings you dismiss.

**Corollary for reproductions:** an experiment whose arms behave identically has
zero discriminating power. That is a broken experiment, never a negative result.

---

## Mechanical rules

### 1. A gate must report its denominator

Every gate prints how many items it examined and fails when that count is zero
for a reason it did not expect.

```
✓ checked 0 version claims (README makes none)     # fine, and visible
· examined: 1 README, 2 version claim(s)           # the denominator
```

`0 of 0 passed` is not a pass. The `mapfile` gate was green for exactly this
reason: it silently examined nothing.

### 2. A gate must assert its environment, loudly

```bash
for tool in grep sed sort node; do
  command -v "$tool" >/dev/null 2>&1 || { echo "  ✗ required tool missing: $tool"; exit 1; }
done
```

A gate that cannot run must say so. It must never pass quietly. Check shell
features too — this repo is authored on macOS **bash 3.2** and runs on CI's
bash 5; `mapfile`, `declare -A` and `${var^^}` are not available locally.

### 3. Verify by exercising the outcome, never a proxy

| proxy | what it is not evidence of | what is |
|---|---|---|
| workflow conclusion `success` | the package published | `npm install` / `pip install` |
| registry `HTTP 200` on a version | the artifact is fetchable | the tarball, or an install |
| `HTTP 202` on a request | the request took effect | the resulting state field |
| "no malware signatures" | a security finding is false | testing the finding's actual claim |

The registry served metadata **270 seconds** before the tarball. Only the install
attempt distinguished the two states.

### 4. A number that gets published comes from a checked-in, typechecked probe

Never from `python -c`. Probes live in `tests/probes/`, typechecked by mypy
(gate **G1b**, `[tool.mypy]` in `pyproject.toml`) and run by the test gate across
the interpreter matrix.

This rule has been wrong twice, in opposite directions, and both corrections are
worth keeping.

**First error — claiming a gate that did not exist.** An earlier draft said probes
were "typechecked by `pyproject [tool.mypy]` (gate G1b)" when no such config,
dependency or gate existed; the text was copied from the npm sibling during the
port. The document whose thesis is *green is not evidence until watched red*
asserted a check that had never run.

**Second error — the exemption argument.** The fix proposed for the first error
was to drop the claim and argue Python needed no type checker, because wrong-arity
calls raise `TypeError` while JavaScript accepts them silently. That covers arity
only. The December scar was wrong *order*:

```python
g.check_write("s1", payload, "user")      # real signature: (content, source, session_id)
# -> no exception, 0.37 ms, violations=[]   it examined the 2-character "s1"
```

mypy is now installed and G1b enforces it. **Be precise about what it buys** — this
was measured, because the first draft of the fix overstated it too:

| call | caught by mypy? | why |
|---|---|---|
| `check_write("s1", payload, "user")` | **yes** | `payload` lands in `source: Literal["user",…]` |
| `check_write(session_id, "user", content)` | **no** | both are plain `str`; the swap is type-correct |
| `check_write(content, "RAG", session_id)` | **yes** | `"RAG"` is not in the `Literal` |
| `MemoryGuard({})` | **yes** | `dict` is not `Optional[MemoryGuardConfig]` |

A type checker cannot distinguish two same-typed parameters. The second row is
closed by `TestCallSitesExaminePayload`, which asserts a known-bad payload is
actually **detected** — a swap there yields `violations=[]` and fails. Every probe
routes through one helper per guard so there is a single call site to get right.
**Neither mechanism is sufficient alone.** Do not describe either as complete.

Turning G1b on surfaced real defects beyond the probes: a botched conditional in
`rag_guard.py` (`... and not has_invalid if doc.embedding else False`), a loop
variable colliding with a later bool in `code_execution_guard.py`, one `result`
variable holding three different guard result types in `fastapi_integration.py`,
and six stale `# type: ignore` comments suppressing nothing.

`py.typed` ships only because mypy is green. If mypy is ever removed, remove the
marker and the `Typing :: Typed` classifier in the same change — shipping the
marker without a type checker asks consumers to trust annotations nothing has
verified.

### 5. Prefer extending a gate over adding one

Gate *count* is a cost: a long wall of green teaches skimming. G1b extends G1
rather than becoming G16.

### 6. Budgets

| tier | budget | contents |
|---|---|---|
| pre-commit | < 60s | static text checks only |
| pre-push | < 5 min | build, tests, gates |
| CI | minutes | the engine/interpreter matrix |
| nightly | hours | the registry-install matrix |

A pre-commit hook that takes a minute gets `--no-verify`'d, and a gate that is
routinely bypassed is not a gate.

### 7. A gate that false-fires twice is fixed or demoted immediately

The real ceiling is behavioural, not numeric: **the first tolerated red**. One
spurious failure that gets bypassed teaches that bypassing is acceptable, and the
suite dies socially while remaining green mechanically.

### 8. A new gate lands only via a branch that has run full CI

G14 broke CI in both repositories because `verify.sh` *is* the CI verification
gate, and a runner has no configured git identity. The gate had never met the
environment that enforces it.

### 9. Baselines are keyed per engine

Node 20 and Node 22 do not flag an identical set; CPython minor versions differ
too. An engine-agnostic baseline reports "no longer flagged" on whichever engine
differs from the one that generated it, and reddens a build for an engine
difference rather than a regression. Regeneration **merges**, so another engine's
debt is never silently deleted.

### 10. Thresholds are derived from measurement, and the derivation is recorded

`MIN_SMALL_MS` was calibrated for one probe size and reused at another, where it
sat *inside* the signal range and discarded genuine findings engine-dependently.
Record the separation the threshold relies on:

> at 3,000 reps, known-quadratic patterns read 13–14 ms and known-linear ones
> 0.000–0.002 ms — a ~6,500× gap, so a 1.0 ms gate sits 13× below the signal and
> 500× above the noise.

### 11. The suite must assert it is testing THIS working tree

The most expensive instance of the one rule found so far, because it invalidated
every local gate result at once rather than one measurement.

A local `pytest` in this repository had **never** imported this repository's
source. The `src/` layout plus pytest's prepend import mode left the repo root
off `sys.path`, so `import llm_trust_guard` resolved to a stale **0.4.0** in
site-packages — whose dist-info claimed 0.7.1 — while the tree was at 0.21.8.
The suite was green. Its green described a months-old package.

CI was always honest: it runs `pip install -e ".[dev]"`. The damage was local and
therefore aimed exactly at the wrong target — `scripts/verify.sh` and
`.githooks/pre-push`, the gates that decide whether code may be pushed, were
validating code that was not being pushed. The first run of a newly written probe
measured 35.8 s against a "fixed" pattern and exposed it.

Two parts, and neither is sufficient alone:

```toml
[tool.pytest.ini_options]
pythonpath = ["src"]          # the fix
```

```python
# tests/test_import_provenance.py — the reason the fix cannot silently lapse
assert pathlib.Path(llm_trust_guard.__file__).resolve().parent == REPO_ROOT / "src" / "llm_trust_guard"
assert llm_trust_guard.__version__ == version_declared_in_pyproject
```

A path setting is invisible when it breaks, and an invisible dependency is what
produced the fault. The version assertion covers the harder variant, where a
stale copy sits at the right path — the original install was internally
inconsistent (`__version__` 0.4.0 vs dist-info 0.7.1), so no single number was
trustworthy on its own.

**Generalisation.** Any repository whose tests reach the package through a
*resolver* — `sys.path`, `node_modules`, `$GOPATH`, a linker search order — can
test the wrong copy. The npm sibling is structurally immune and the reason is
worth stating: its tests import `../src/index` by relative path, there is no
self-install in `node_modules`, and no test imports the package by bare name.
Relative-path imports cannot resolve to a stale artifact. Prefer them; where a
resolver is unavoidable, assert the provenance.

---

## Process rules no hook can enforce

### Third-party security findings get a written disposition

Quote each specific claim and state the test performed **against that claim**.
Dismissal without quotation is not a disposition.

A Socket "AI-detected code anomaly" alert was labelled a false positive after
checking only for malware signatures. The alert was actually claiming two
security-enforcement defects. Both reproduced on the published artifact. The
easiest claim to dismiss had been tested instead of the claim being made.

### Releases run `scripts/release.sh`

The order lives in the script. A document version is what existed in December
2026, and it did not fire under the momentum of a disclosure: commits were
pushed and a release cut before anyone confirmed the pipeline worked, creating a
window where the exploit was public with no installable fix.

The script handles mechanics. The judgement steps are below — they used to be
routed to a `docs/RELEASE-RUNBOOK.md` that **was never written**, so under
disclosure momentum, which is exactly the condition these rules exist for, the
operator followed a pointer into nothing. Keeping them here is the whole point of
rule 5: one document, extended, beats a second one that does not exist.

**Judgement steps, in order, after `release.sh` reports the artifact installable:**

1. **Notify the reporter before the advisory goes public.** They gave you the
   embargo; ending it without warning is the one way to lose a good reporter.
2. **Grep the advisory text for stale version references.** Written before the
   release, it names the version you *expected* to publish. Fixing forward
   changes that number and nothing updates the draft for you.
3. **Publish BOTH ecosystems' advisories in one sitting.** A published advisory
   for npm with Python still silent maps the same vulnerability onto an
   unpatched sibling — the affected code is shared.
4. **Only then** close issues, update the published-numbers manifest, and post
   anything public.

An advisory published before the fix is installable tells attackers without
helping users. That ordering is the single most important thing on this page.
