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
cd "$(git rev-parse --show-toplevel)"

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

if [ -z "$CLAIMED" ]; then
  ok "no \"Fixed in vX.Y.Z\" claims to validate"
else
  for v in $CLAIMED; do
    if grep -qE "^## \[?$v\]?" CHANGELOG.md; then
      ok "README claims a fix in v$v, and CHANGELOG has that version"
    else
      err "README claims a fix in v$v, which has no CHANGELOG entry"
    fi
  done
  # The newest claim should be the version being released. A README that only
  # mentions older versions is stale in the other direction.
  newest="$(printf '%s\n' $CLAIMED | sort -V | tail -1)"
  if [ "$newest" = "$PKG_VERSION" ]; then
    ok "newest README fix claim (v$newest) matches pyproject.toml ($PKG_VERSION)"
  else
    err "newest README fix claim is v$newest but pyproject.toml is $PKG_VERSION"
    echo "      If this release fixes something user-visible, say so in README.md."
    echo "      Override with ALLOW_README_VERSION_LAG=1 for a release that"
    echo "      deliberately changes nothing a reader needs to know about."
    [ -n "${ALLOW_README_VERSION_LAG:-}" ] && { echo "      (override set — downgraded)"; FAIL=0; }
  fi
fi

exit $FAIL
