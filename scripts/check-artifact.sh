#!/usr/bin/env bash
#
# Pre-publish artifact gate — assert the THING THAT SHIPS, not the worktree.
#
# WHY THIS EXISTS. Every other gate here inspects the working tree. What reaches
# PyPI is a wheel and an sdist, and they are not the same object as the repo.
# Three defects reached consumers through exactly that gap:
#
#   * `Typing :: Typed` shipped with NO py.typed marker. Under PEP 561 a
#     consumer's type checker then ignores every annotation in the package, so
#     the metadata advertised a property the artifact did not deliver. No
#     source-level check can see this: both halves looked fine in isolation.
#   * All three [project.urls] entries 404'd — wrong account and wrong repo name
#     — on the page a user reaches from a security advisory to file a report.
#   * The README inside the published 0.21.8 sdist described its own security fix
#     as "Unreleased". The repo README was correct when checked; the shipped one
#     was not.
#
# The shape they share: a property that only exists once the artifact is built.
#
# WHERE THIS RUNS. release.sh preflight (before the push that makes a fix public)
# and the CI verify job. NOT local pre-push: it builds and installs into a venv.
#
# WHAT IT DELIBERATELY DOES NOT ASSERT: the file manifest or a file COUNT (a
# ratchet that fires on every legitimately added module and gets bypassed within
# three releases, rule 7), file sizes, or content denylists.
#
# Usage:  bash scripts/check-artifact.sh
set -uo pipefail
cd "$(git rev-parse --show-toplevel)"

PY="${PYTHON:-python3}"
for tool in tar grep sed; do
  command -v "$tool" >/dev/null 2>&1 || { echo "  ✗ required tool missing: $tool"; exit 1; }
done
"$PY" -c 'import build' >/dev/null 2>&1 || { echo "  ✗ the 'build' module is missing — pip install build"; exit 1; }

FAIL=0
err() { printf '  ✗ %s\n' "$*"; FAIL=1; }
ok()  { printf '  ✓ %s\n' "$*"; }

REPO_VERSION="$(grep -m1 -oE '^version = "[0-9.]+"' pyproject.toml | grep -oE '[0-9]+\.[0-9]+\.[0-9]+')"
ORIGIN="$(git remote get-url origin 2>/dev/null | sed -E 's#(\.git)?$##; s#^git@github\.com:#https://github.com/#')"
case "$ORIGIN" in *github.com*) ;; *) ORIGIN="" ;; esac   # a local/mirror clone cannot answer the URL question
CLAIMS_TYPED=0
grep -q '"Typing :: Typed"' pyproject.toml && CLAIMS_TYPED=1

TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT

# ── 1. build both artifacts ──────────────────────────────────────────────────
echo "  · building wheel + sdist for $REPO_VERSION"
"$PY" -m build --outdir "$TMP" >"$TMP/build.log" 2>&1 || { echo "  ✗ python -m build failed — see $TMP/build.log"; tail -5 "$TMP/build.log"; exit 1; }
WHEEL="$(ls "$TMP"/*.whl 2>/dev/null | head -1)"
SDIST="$(ls "$TMP"/*.tar.gz 2>/dev/null | head -1)"
[ -n "$WHEEL" ] || { echo "  ✗ no wheel produced"; exit 1; }
[ -n "$SDIST" ] || { echo "  ✗ no sdist produced"; exit 1; }
ok "built $(basename "$WHEEL") and $(basename "$SDIST")"

# ── 2. install the WHEEL into a throwaway venv and exercise it ───────────────
# A throwaway venv, never the ambient interpreter: a stale 0.4.0 of this package
# sat in the author's user site-packages for months and shadowed the source tree
# during every local test run. A release script that pip-installs into the
# ambient environment is a plausible way that happened.
"$PY" -m venv "$TMP/venv" >/dev/null 2>&1 || { echo "  ✗ could not create a verification venv"; exit 1; }
VPY="$TMP/venv/bin/python"
"$VPY" -m pip install --quiet --no-cache-dir "$WHEEL" >/dev/null 2>&1 \
  || { err "pip install of the wheel FAILED — consumers cannot install this"; echo "  · examined: 1 wheel, 1 sdist"; exit 1; }

GOT="$("$VPY" -c 'import llm_trust_guard as m; print(m.__version__)' 2>/dev/null)"
if [ "$GOT" = "$REPO_VERSION" ]; then
  ok "wheel installs; __version__ == $REPO_VERSION"
else
  err "installed wheel reports __version__=$GOT but pyproject says $REPO_VERSION"
fi

# Exercise the public surface, not just the import: a guard that cannot be
# constructed from the installed wheel is broken for every consumer.
PROBE="$("$VPY" - <<'EOF' 2>&1 | tail -1
try:
    from llm_trust_guard import TrustGuard, InputSanitizer, MemoryGuard, ConversationGuard
    InputSanitizer(); MemoryGuard(); ConversationGuard()
    print("API_OK")
except Exception as e:
    print(f"API_BROKEN {type(e).__name__}: {e}")
EOF
)"
[ "$PROBE" = "API_OK" ] && ok "sentinel guards import and construct from the installed wheel" \
                        || err "installed wheel's public API is broken: $PROBE"

# ── 3. PEP 561: the marker and the classifier must agree, BOTH WAYS ─────────
HAS_MARKER=0
"$VPY" -c 'import llm_trust_guard,os,sys; sys.exit(0 if os.path.exists(os.path.join(os.path.dirname(llm_trust_guard.__file__),"py.typed")) else 1)' 2>/dev/null && HAS_MARKER=1
if [ "$CLAIMS_TYPED" = "1" ] && [ "$HAS_MARKER" = "0" ]; then
  err "metadata claims 'Typing :: Typed' but the INSTALLED package has no py.typed"
  echo "      Under PEP 561 every consumer's type checker ignores all annotations,"
  echo "      so the classifier advertises a property the artifact does not deliver."
elif [ "$CLAIMS_TYPED" = "0" ] && [ "$HAS_MARKER" = "1" ]; then
  err "the installed package ships py.typed but metadata does not claim 'Typing :: Typed'"
  echo "      Consumers' type checkers will trust these annotations while the"
  echo "      project does not advertise them as supported. Pick one."
else
  ok "PEP 561 consistent (classifier=$CLAIMS_TYPED, installed marker=$HAS_MARKER)"
fi

# ── 4. shipped METADATA URLs ─────────────────────────────────────────────────
META="$(find "$TMP/venv" -name METADATA -path '*llm_trust_guard*' 2>/dev/null | head -1)"
URLS=0
if [ -z "$META" ]; then
  echo "    · no METADATA found in the venv — skipping URL check"
elif [ -z "$ORIGIN" ]; then
  echo "    · no git origin — skipping URL check"
else
  while IFS= read -r u; do
    [ -z "$u" ] && continue
    URLS=$((URLS + 1))
    case "$u" in
      "$ORIGIN"|"$ORIGIN"/*|"$ORIGIN"\#*) : ;;
      *) err "shipped METADATA Project-URL does not point at origin: $u" ;;
    esac
  done <<EOF
$(grep -i '^Project-URL:' "$META" | sed -E 's#.*, *##')
EOF
  [ "$URLS" -gt 0 ] && [ "$FAIL" = "0" ] && ok "all $URLS shipped Project-URL(s) point at $ORIGIN"
  [ "$URLS" -eq 0 ] && err "shipped METADATA declares NO Project-URLs — the PyPI page has no links"
fi

# ── 5. the SHIPPED docs, via the existing gate (rule 5) ─────────────────────
mkdir -p "$TMP/sd" && tar -xzf "$SDIST" -C "$TMP/sd" --strip-components=1 2>/dev/null
if [ -f "$TMP/sd/README.md" ]; then
  echo "  · shipped documentation (from the sdist):"
  ( EXPECTED_ORIGIN="$ORIGIN" bash scripts/check-shipped-docs.sh --root "$TMP/sd" 2>&1 | sed 's/^/    /' ) \
    || err "the SHIPPED README/CHANGELOG failed the documentation gate"
else
  err "no README.md inside the sdist"
fi

# ── 6. sdist negative assertions — verify the excludes, don't trust them ─────
FORBIDDEN_HITS=0
for forbidden in "tests/adversarial" ".env" "datasets"; do
  if [ -e "$TMP/sd/$forbidden" ]; then
    FORBIDDEN_HITS=$((FORBIDDEN_HITS + 1))
    err "sdist contains '$forbidden', which must not be published"
    echo "      Listing the built sdist is the only way to see this: a pyproject"
    echo "      exclude can be silently defeated — a .gitignore whitelist entry"
    echo "      force-included 7 corpus files past exclude=[\"tests/adversarial\"]."
  fi
done
# Conditional, not unconditional: the first version printed this ✓ on the same
# run as its own ✗, which is a gate contradicting itself in its own output.
[ "$FORBIDDEN_HITS" -eq 0 ] && ok "sdist excludes tests/adversarial, .env and datasets (verified by listing, not assumed)"

# ── Anti-vacuity ─────────────────────────────────────────────────────────────
echo "  · examined: 1 wheel, 1 sdist, $URLS shipped URL(s), $(ls "$TMP/sd" 2>/dev/null | wc -l | tr -d ' ') sdist top-level path(s)"
[ "$FAIL" = "0" ] && ok "the artifacts that would ship are installable and self-consistent"

exit $FAIL
