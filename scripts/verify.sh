#!/usr/bin/env bash
#
# Eval-gated verification — run before every push. See VERIFICATION.md.
# Exits non-zero if any blocking gate fails. CI and the .githooks/pre-push hook
# both call this script.
#
set -uo pipefail
cd "$(dirname "$0")/.." # repo root

PY="${PYTHON:-python3}"
FAILED=0
hr() { printf '%s\n' "────────────────────────────────────────────────────────"; }

gate() { local name="$1"; shift; hr; echo "▶ $name"
  if "$@"; then echo "  ✓ PASS — $name"; else echo "  ✗ FAIL — $name"; FAILED=1; fi; }
soft_gate() { local name="$1"; shift; hr; echo "▶ $name (non-blocking)"
  if "$@" >/tmp/verify_soft_py.log 2>&1; then echo "  ✓ PASS — $name"; else echo "  ! WARN — $name (not blocking)"; fi; }

# ── G14: publishing identity — runs first because it is instant, and because a
# green test suite attributed to the wrong account still cannot be published.
# Re-checked here even though .githooks/pre-commit checks it: commits arrive from
# rebases, cherry-picks and other clones that never ran this repo's hooks.
gate "G14 publishing identity" bash scripts/check-identity.sh

# ── G1: compile / typecheck
gate "G1 compile" "$PY" -m compileall -q src

# ── G1b: typecheck src + probes (extends G1 rather than becoming a new gate
# number — gate count is a cost, see rule 5 in docs/GATE-AUTHORING.md).
#
# This is the gate whose absence let a probe report a confidently wrong number.
# The exemption argument for this repo — "Python raises TypeError on a bad call"
# — covered arity only; the actual scar was argument ORDER, which is silent at
# runtime: check_write("s1", payload, "user") returns violations=[] in 0.37 ms
# having examined the 2-character session id. mypy catches THAT shape, because
# the payload lands in a Literal-typed slot. It does NOT catch a swap of two
# same-typed parameters (content <-> session_id, both str) — verified. The
# payload-detection assertions in tests/probes/ cover that half.
#
# Hard-fails when mypy is missing (rule 2: a gate that cannot run must say so
# loudly, never pass quietly).
gate "G1b typecheck (mypy: src + probes)" bash -c '
  if ! '"$PY"' -m mypy --version >/dev/null 2>&1; then
    echo "  mypy is not installed — this gate cannot run."
    echo "  Install the dev extra:  pip install -e \".[dev]\""
    exit 1
  fi
  '"$PY"' -m mypy 2>&1 | tail -20
  exit ${PIPESTATUS[0]}
'

# ── G2: lint (non-blocking, mirrors CI)
soft_gate "G2 lint (ruff)" "$PY" -m ruff check src

# ── G3 + G4 + G5: full suite + coverage threshold (fail_under in pyproject).
# The suite includes the curated benign probe and the adversarial bypass probe
# (tests/test_benign_context.py). The 10k WildChat fixture lives only in the npm
# repo; Python regression is guarded by the corpus-free probes.
gate "G3+G4 tests + coverage" \
  "$PY" -m pytest --ignore=tests/adversarial --cov=llm_trust_guard \
  --cov-report=term-missing --cov-report=xml -q

# ── G5: two-sided regression — recall ratchet on the adversarial benchmark
# (excluded from the default run above, so run it explicitly here) plus the
# corpus-free benign/bypass probes already covered by G3.
gate "G5 recall ratchet (recall-baseline.json)" \
  "$PY" -m pytest tests/adversarial/test_adversarial_benchmark.py -q

# ── G9: patch coverage — CHANGED src lines (since last tag) must be covered.
# Enforced in CI; degrades to a skip locally if diff-cover isn't installed.
patch_cov() {
  "$PY" -m diff_cover.diff_cover_tool --version >/dev/null 2>&1 || {
    echo "  diff-cover not installed — skipping locally (CI enforces). pip install diff-cover"; return 0; }
  local tag; tag=$(git describe --tags --abbrev=0 2>/dev/null) || { echo "  no tag — skipping"; return 0; }
  [ -f coverage.xml ] || { echo "  coverage.xml missing"; return 1; }
  "$PY" -m diff_cover.diff_cover_tool coverage.xml --compare-branch "$tag" --fail-under "${PATCH_COV_MIN:-80}"
}
gate "G9 patch coverage (changed src lines >=${PATCH_COV_MIN:-80}%)" patch_cov

# ── G6: new code must ship with tests (hard gate; override ALLOW_NO_TESTS=1)
gate "G6 new code has tests" bash -c '
  tag=$(git describe --tags --abbrev=0 2>/dev/null) || { echo "  no tag yet — skipping G6"; exit 0; }
  changed=$( { git diff --name-only "$tag" --; git ls-files --others --exclude-standard; } | sort -u )
  src=$(echo "$changed" | grep -E "^src/" || true)
  tst=$(echo "$changed" | grep -E "^tests/" || true)
  if [ -n "$src" ] && [ -z "$tst" ]; then
    if [ "${ALLOW_NO_TESTS:-0}" = "1" ]; then echo "  src/ changed without tests/, but ALLOW_NO_TESTS=1"; exit 0; fi
    echo "  src/ changed since $tag but no tests/ change:"; echo "$src" | sed "s/^/    /"; exit 1
  fi
  echo "  ok (changed since $tag)"; exit 0'

# ── G11: src/ changed since last tag ⇒ README must change too
# Covers guard pattern additions (src/llm_trust_guard/guards/*.py) as well as public API changes.
# (closes the "docs drift" gap; override ALLOW_NO_README_UPDATE=1).
# Keyed on the PUBLIC API SURFACE (__all__), not "any src/ file changed".
#
# The previous implementation fired on any change under src/, so a pure bugfix —
# the most common commit here — demanded a cosmetic README edit or
# ALLOW_NO_README_UPDATE=1. An override used routinely stops being read, and a
# gate that is routinely bypassed is not a gate (rule 7). VERIFICATION.md already
# described this as export-keyed; the implementation never matched it.
gate "G11 README documents API changes" bash -c '
  tag=$(git describe --tags --abbrev=0 2>/dev/null) || { echo "  no tag yet — skipping G11"; exit 0; }
  syms_from() { "'"$PY"'" -c "
import ast,sys
src=sys.stdin.read()
try: tree=ast.parse(src)
except SyntaxError: sys.exit(0)
for node in ast.walk(tree):
    if isinstance(node, ast.Assign) and any(getattr(t,\"id\",None)==\"__all__\" for t in node.targets):
        for el in getattr(node.value, \"elts\", []):
            if isinstance(el, ast.Constant) and isinstance(el.value, str):
                print(el.value)
"; }
  old_src=$(git show "$tag:src/llm_trust_guard/__init__.py" 2>/dev/null || echo "")
  if [ -z "$old_src" ]; then echo "  __init__.py absent at $tag — skipping G11"; exit 0; fi
  old_syms=$(printf "%s" "$old_src" | syms_from | sort -u)
  new_syms=$(syms_from < src/llm_trust_guard/__init__.py | sort -u)
  new_n=$(printf "%s\n" "$new_syms" | grep -cE "." || true)
  if [ "$new_n" -eq 0 ]; then
    echo "  extracted 0 public symbols from __all__ — the extractor is broken, not the code"
    exit 1
  fi
  added=$(comm -13 <(printf "%s\n" "$old_syms") <(printf "%s\n" "$new_syms") | grep -E "." || true)
  removed=$(comm -23 <(printf "%s\n" "$old_syms") <(printf "%s\n" "$new_syms") | grep -E "." || true)
  if [ -z "$added" ] && [ -z "$removed" ]; then
    echo "  ok — public API unchanged since $tag ($new_n symbols); README not required"
    exit 0
  fi
  changed=$( { git diff --name-only "$tag" --; git ls-files --others --exclude-standard; } | sort -u )
  readme=$(printf "%s\n" "$changed" | grep -E "^README\.md$" || true)
  [ -n "$added" ]   && echo "  public symbols ADDED since $tag:   $(printf "%s" "$added" | tr "\n" " ")"
  [ -n "$removed" ] && echo "  public symbols REMOVED since $tag: $(printf "%s" "$removed" | tr "\n" " ")"
  if [ -n "$readme" ]; then echo "  ok — README.md was updated alongside the API change"; exit 0; fi
  if [ "${ALLOW_NO_README_UPDATE:-0}" = "1" ]; then echo "  no README update, but ALLOW_NO_README_UPDATE=1"; exit 0; fi
  echo "  The public API changed but README.md did not. Document the new/removed"
  echo "  surface, or re-run with ALLOW_NO_README_UPDATE=1 if it is genuinely internal."
  exit 1'

# ── G12: README RESULTS link matches current version
gate "G12 README references current RESULTS doc" bash -c '
  pv=$(grep -m1 -oE "^version = \"[0-9.]+\"" pyproject.toml | grep -oE "[0-9]+\.[0-9]+\.[0-9]+")
  if grep -q "RESULTS-v$pv" README.md; then echo "  ok — README references RESULTS-v$pv"; exit 0; fi
  echo "  README.md does not reference RESULTS-v$pv.md — update the benchmark/measured-performance section"
  exit 1'

# ── G13: __version__ in __init__.py matches pyproject.toml
gate "G13 __version__ matches pyproject version" bash -c '
  pv=$(grep -m1 -oE "^version = \"[0-9.]+\"" pyproject.toml | grep -oE "[0-9]+\.[0-9]+\.[0-9]+")
  iv=$(grep -m1 -oE "\"[0-9]+\.[0-9]+\.[0-9]+\"" src/llm_trust_guard/__init__.py | tr -d "\"")
  echo "  pyproject=$pv  __version__=$iv"
  [ "$pv" = "$iv" ]'

# ── G7: CHANGELOG top version == pyproject version
gate "G7 changelog matches version" bash -c '
  pv=$(grep -m1 -oE "^version = \"[0-9.]+\"" pyproject.toml | grep -oE "[0-9]+\.[0-9]+\.[0-9]+")
  cv=$(grep -m1 -oE "## [0-9]+\.[0-9]+\.[0-9]+" CHANGELOG.md | grep -oE "[0-9]+\.[0-9]+\.[0-9]+")
  echo "  pyproject=$pv  CHANGELOG=$cv"
  [ "$pv" = "$cv" ]'

# ── G8: published results doc exists for this version
gate "G8 results doc present" bash -c '
  pv=$(grep -m1 -oE "^version = \"[0-9.]+\"" pyproject.toml | grep -oE "[0-9]+\.[0-9]+\.[0-9]+")
  f="tests/adversarial/RESULTS-v$pv.md"
  echo "  expecting $f"; test -f "$f"'

# ── G15: shipped documentation — README.md is part of the published
# distribution and PyPI renders it on the project page. 0.21.8 shipped a README
# describing its own security fix as "Unreleased".
# ── Corpus integrity: a detection claim is only as good as its inputs. Wired
# hard once the four HTTP-error-body stubs and the absolute-path symlink were
# removed; before that it was correctly red, and a permanently-red soft gate
# is the `|| true` disease with a different spelling.
gate "corpus integrity (datasets + fixtures)" bash scripts/check-corpus-integrity.sh

# ── Gate honesty: no CI step that cannot fail, and no gate missing from the
# catalog humans read. Both were found by review twice; both are mechanical.
gate "gate honesty (cannot-fail steps + catalog drift)" bash scripts/check-gate-honesty.sh

gate "G15 shipped docs (README version claims)" bash scripts/check-shipped-docs.sh

# ── G10: freshness — research re-check cadence not lapsed (date-only, no network).
# The weekly freshness workflow does the active link/standards re-scan.
gate "G10 freshness (re-check cadence)" "$PY" scripts/check-freshness.py

hr
if [ "$FAILED" = "0" ]; then echo "✅ verify: ALL GATES PASSED"; else echo "❌ verify: ONE OR MORE GATES FAILED — push is not allowed"; fi
exit $FAILED
