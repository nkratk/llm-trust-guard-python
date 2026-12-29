#!/usr/bin/env bash
#
# Shipped-documentation gate.
#
# README.md is part of the published artifact — npm renders it on the package
# page and it is the first thing a user sees after clicking through from a
# security advisory. Nothing checked its CONTENT against the version being
# released.
#
# That gap produced a real defect: v0.21.8 shipped a README describing its own
# security fix as "Unreleased", because the README was finalised after the
# release was cut. The advisory, release notes and CHANGELOG were all correct;
# only the file inside the tarball was wrong, and it was the one users read.
#
# Two assertions, both pure text, both cheap enough for the pre-commit tier:
#   1. No "Unreleased" marker survives into a release.
#   2. Every version string the README claims a fix "in" must exist in the
#      CHANGELOG, and the newest one must be the version being published.
set -uo pipefail
# --root <dir>: check the docs in an EXTRACTED ARTIFACT instead of the worktree.
#
# This matters because the two can differ, and the difference is what ships. The
# "Unreleased" README defect reached the registry precisely because the README
# that was checked and the README inside the tarball were not the same file at
# the same moment. scripts/check-artifact.sh calls this with --root so the
# assertions run against what a consumer actually downloads — rule 5, extend the
# existing check rather than writing a second one that drifts from it.
#
# In an extracted artifact there is no git, so the project-URL check needs the
# expected origin supplied via EXPECTED_ORIGIN.
ROOT=""
if [ "${1:-}" = "--root" ]; then
  ROOT="${2:?--root needs a directory}"
  [ -d "$ROOT" ] || { echo "  ✗ --root $ROOT is not a directory"; exit 1; }
  cd "$ROOT"
  echo "  · checking the EXTRACTED ARTIFACT at $ROOT (not the worktree)"
else
  cd "$(git rev-parse --show-toplevel)"
fi

# ── Environment assertion ────────────────────────────────────────────────────
# A gate that cannot run must say so loudly, never pass quietly. The npm
# sibling's version of this gate shipped using `mapfile`, which macOS bash 3.2
# does not provide: it checked zero items locally and reported green.
for tool in grep sed sort; do
  command -v "$tool" >/dev/null 2>&1 || { echo "  ✗ required tool missing: $tool"; exit 1; }
done

FAIL=0
err() { printf '  ✗ %s\n' "$*"; FAIL=1; }
ok()  { printf '  ✓ %s\n' "$*"; }

PKG_VERSION="$(grep -m1 -oE '^version = "[0-9.]+"' pyproject.toml | grep -oE '[0-9]+\.[0-9]+\.[0-9]+')"
[ -z "$PKG_VERSION" ] && { echo "  ✗ could not read pyproject.toml version"; exit 1; }

# ── 1. no "Unreleased" in a shipped doc ──────────────────────────────────────
# A CHANGELOG may legitimately carry an [Unreleased] heading between releases;
# the README may not, because the README has no notion of "next version" — it
# describes the artifact it ships inside.
if grep -qiE '^\*\*Unreleased|^## *\[?Unreleased' README.md; then
  err "README.md contains an \"Unreleased\" marker"
  grep -niE '^\*\*Unreleased|^## *\[?Unreleased' README.md | head -3 | sed 's/^/      /'
  echo "      README.md ships inside the package. A reader of the published"
  echo "      artifact cannot tell what \"Unreleased\" refers to, and if the item"
  echo "      IS in this version the statement is simply false."
else
  ok "README.md has no \"Unreleased\" marker"
fi

# ── 2. version claims in the README must be real and current ─────────────────
# Collect every "Fixed in vX.Y.Z" / "in vX.Y.Z" style claim.
# NOT mapfile: macOS ships bash 3.2, which does not have it. An earlier version
# used it, so CLAIMED was silently empty here and populated on CI's bash 5 —
# the gate reported "no claims to validate" locally while checking them in CI.
CLAIMED=""
while IFS= read -r v; do
  [ -n "$v" ] && CLAIMED="$CLAIMED $v"
done <<EOF
$(grep -oE '\*\*Fixed in v[0-9]+\.[0-9]+\.[0-9]+' README.md | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | sort -u)
EOF
CLAIMED="$(echo "$CLAIMED" | tr -s ' ' | sed 's/^ //;s/ $//')"

CHECKED=0
if [ -z "$CLAIMED" ]; then
  ok "checked 0 version claims (README makes none)"
else
  for v in $CLAIMED; do
    CHECKED=$((CHECKED+1))
    if grep -qE "^## \[?$v\]?" CHANGELOG.md; then
      ok "README claims a fix in v$v, and CHANGELOG has that version"
    else
      err "README claims a fix in v$v, which has no CHANGELOG entry"
    fi
  done
  # The newest claim should be the version being released. A README that only
  # mentions older versions is stale in the other direction.
  newest="$(printf '%s\n' $CLAIMED | sort -V | tail -1)"
  FAIL_BEFORE_LAG_CHECK="$FAIL"   # see the override below — scope, do not clobber
  if [ "$newest" = "$PKG_VERSION" ]; then
    ok "newest README fix claim (v$newest) matches pyproject.toml ($PKG_VERSION)"
  else
    err "newest README fix claim is v$newest but pyproject.toml is $PKG_VERSION"
    echo "      If this release fixes something user-visible, say so in README.md."
    echo "      Override with ALLOW_README_VERSION_LAG=1 for a release that"
    echo "      deliberately changes nothing a reader needs to know about."
    # Restore the PRIOR failure state, never FAIL=0. An override for this one
    # check must not absolve earlier ones: a README claiming a fix in a version
    # with no CHANGELOG entry also sets FAIL=1 above, and a blanket FAIL=0 here
    # shipped that bogus claim green whenever an operator legitimately used the
    # lag override for a docs-only release.
    if [ -n "${ALLOW_README_VERSION_LAG:-}" ]; then
      echo "      (override set — this check downgraded; other failures stand)"
      FAIL="$FAIL_BEFORE_LAG_CHECK"
    fi
  fi
fi

# ── Link text must agree with link target ────────────────────────────────────
# Found by review, not by a gate. The npm sibling's README.md:315 read
#   [RESULTS-v4.32.7.md](tests/adversarial/RESULTS-v4.32.9.md)
# — a reader following a correctly-labelled link landed on a document that does
# not mention the fix being claimed. Both files existed, so no link checker
# would have flagged it. Whenever link TEXT names a file, it must name the file
# the href points at.
LINKS_CHECKED=0
while IFS= read -r line; do
  [ -z "$line" ] && continue
  lineno="${line%%:*}"
  body="${line#*:}"
  text="$(printf '%s' "$body" | sed -E 's/^\[([^]]+)\].*/\1/')"
  href="$(printf '%s' "$body" | sed -E 's/.*\(([^)]*)\)$/\1/')"
  href_base="${href##*/}"
  LINKS_CHECKED=$((LINKS_CHECKED + 1))
  if [ "$text" != "$href_base" ]; then
    err "README.md:$lineno link text '$text' points at '$href_base'"
    echo "      A reader following this link lands somewhere other than labelled."
  fi
done <<EOF
$(grep -noE '\[[A-Za-z0-9._-]+\.md\]\([^)]*\.md\)' README.md)
EOF

# ── Shipped project URLs must point at the real repository ───────────────────
# All three [project.urls] entries shipped pointing at
# github.com/nandakishoreleburu/llm-trust-guard — wrong account AND wrong repo
# name — and returned 404 from the published PyPI page. For a security package
# that is where a user goes to read the advisory and file a report.
#
# Compared against `git remote origin` rather than fetched: offline, instant and
# deterministic. A network check would be slower, flakier, and would still pass
# on a URL that resolves to somebody else's repository.
URLS_CHECKED=0
ORIGIN="${EXPECTED_ORIGIN:-$(git remote get-url origin 2>/dev/null | sed -E 's#(\.git)?$##; s#^git@github\.com:#https://github.com/#')}"
case "$ORIGIN" in
  *github.com*) ;;
  *)
    # Not a GitHub remote: a local-path clone, a mirror, or an SSH host alias.
    # Skip loudly rather than fail. Found by cloning this repo from a local path,
    # where origin is a filesystem path and every shipped URL was reported wrong
    # — five confident ✗ lines about URLs that are in fact correct. A gate that
    # red-lines a legitimate clone gets bypassed, and its real findings with it
    # (rule 7). The question it asks — "do the shipped URLs point at this
    # project's own repository?" — simply cannot be answered without a
    # meaningful origin.
    [ -n "$ORIGIN" ] && echo "  · origin is not a GitHub remote ($ORIGIN) — cannot judge shipped URLs, skipping"
    ORIGIN=""
    ;;
esac
if [ -z "$ORIGIN" ]; then
  echo "  · no usable git remote 'origin' — skipping project-URL check"
else
  while IFS= read -r u; do
    [ -z "$u" ] && continue
    URLS_CHECKED=$((URLS_CHECKED + 1))
    case "$u" in
      "$ORIGIN"|"$ORIGIN"/*|"$ORIGIN"\#*) : ;;
      *) err "pyproject.toml URL does not point at origin ($ORIGIN): $u" ;;
    esac
  done <<EOF
$(sed -n '/^\[project\.urls\]/,/^\[/p' pyproject.toml | grep -oE 'https://[^"]+')
EOF
  [ "$URLS_CHECKED" -gt 0 ] && [ "$FAIL" = "0" ] && ok "all $URLS_CHECKED project URL(s) point at $ORIGIN"
fi

# ── Published claims must name the file that enforces them ───────────────────
# The class G15 could not see: this README advertised a "WildChat FPR gate ...
# (locked, unchanged)" when no fixture, baseline or test existed here, and the
# Giskard/Compass figures are produced only by a test CI does not run. Both are
# claims about ENFORCEMENT; G15 only ever validated claims about VERSIONS.
#
# Skipped in --root mode: the manifest and the gated test files are repo
# artifacts, not sdist contents.
CLAIMS_CHECKED=0
if [ -n "$ROOT" ]; then
  echo "  · published-claims: not applicable to an extracted artifact"
elif [ ! -f published-claims.json ]; then
  echo "  · no published-claims.json — skipping claim/enforcement cross-check"
else
  while IFS= read -r l; do
    [ -z "$l" ] && continue
    case "$l" in
      COUNT\|*) CLAIMS_CHECKED="${l#COUNT|}" ;;
      ERR\|*)   err "${l#ERR|}" ;;
      *)        echo "      $l" ;;
    esac
  done <<CLAIMS
$("${PYTHON:-python3}" scripts/check-published-claims.py 2>&1)
CLAIMS
  UNGATED="$("${PYTHON:-python3}" -c "import json;print(sum(1 for c in json.load(open('published-claims.json'))['claims'] if c.get('kind')=='enforced' and c.get('gated') is not True))" 2>/dev/null || echo 0)"
  [ "${UNGATED:-0}" -gt 0 ] && echo "      · $UNGATED claim(s) declared gated=false — stated, not hidden"
fi

# ── Anti-vacuity: report the denominator. "0 of 0 passed" is not a pass. ─────
echo "  · examined: 1 README, $CHECKED version claim(s), $LINKS_CHECKED file-named link(s), $URLS_CHECKED project URL(s), $CLAIMS_CHECKED published claim(s)"
[ -s README.md ] || { echo "  ✗ README.md is empty or missing — this gate examined nothing"; exit 1; }

exit $FAIL
