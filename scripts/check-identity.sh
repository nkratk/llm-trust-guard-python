#!/usr/bin/env bash
#
# Publishing-identity gate.
#
# Asserts that whatever lands in this repository's public history is attributed
# to the account that publishes the packages, and never to an assistant.
#
# SCOPE, stated plainly: client-side git hooks are advisory. `--no-verify`, a
# `core.hooksPath` override, or `GIT_CONFIG_GLOBAL` pointing elsewhere all bypass
# this entirely. This gate prevents ACCIDENTAL misattribution — the realistic
# failure — not a determined bypass. The backstops for that are a CI job that
# re-runs the range scan server-side, and commit signing with vigilant mode.
#
# Modes:
#   --pre-commit              env checks only, no network (committing works offline)
#   --push-range NAME URL     env + destination + HISTORY SCAN (reads refs on stdin)
#   (no argument)             env + gh account; used by verify.sh gate G14
#
# The history scan is the check that matters. Everything else validates the
# ENVIRONMENT — what the next commit would be stamped with. Only the range scan
# validates the ARTIFACTS, i.e. the commits actually about to be published. That
# difference is the whole threat model: `git commit --author=`, `--amend`, a
# rebase or cherry-pick carrying a foreign author, and merge commits (which never
# run pre-commit at all) each produce a commit object the environment checks
# cannot see. Certifying the next commit while waving through the nine behind it
# is not a gate.
set -uo pipefail
cd "$(git rev-parse --show-toplevel)"

MODE="${1:-}"
CONF=".githooks/identity.conf"
FAIL=0

# CI has no git identity configured and cannot author commits, so the
# environment checks below have nothing to attribute and fail vacuously. This
# gate's enforcement points are pre-commit and pre-push on a developer machine;
# the server-side equivalent is a CI job that scans the author/committer fields
# of pushed commits (tracked as T033), which is a different check from this one.
#
# Found the hard way: adding G14 to verify.sh broke CI on both repos, because
# verify.sh is the CI verification gate too.
# Keyed on CI ALONE, deliberately. An earlier version also required that no git
# identity be configured — which meant a developer machine with a MISCONFIGURED
# or missing identity would silently take the skip path and pass the gate. That
# is precisely the failure this gate exists to catch, so the condition that
# looked like extra safety was the hole.
if [ -n "${CI:-}" ]; then
  echo "  · CI detected — skipping the environment checks."
  echo "    A runner has no identity to attribute and cannot author commits."
  echo "    This gate enforces at pre-commit/pre-push on a developer machine;"
  echo "    server-side author verification is tracked separately (T033)."
  exit 0
fi


err()  { printf '  ✗ %s\n' "$*"; FAIL=1; }
ok()   { printf '  ✓ %s\n' "$*"; }
note() { printf '  · %s\n' "$*"; }

if [ ! -f "$CONF" ]; then
  echo "  ✗ $CONF is missing — refusing to guess who may publish this repo."
  exit 1
fi
# shellcheck disable=SC1090
. "$CONF"

EXPECT_IDENT="$EXPECT_NAME <$EXPECT_EMAIL>"

# ── 1. identity must be EXPLICIT, not inherited from the OS account ──────────
# This is the check that found the original bug. With user.email set and
# user.name unset, git does NOT fail — it derives the name from the OS account's
# gecos field. This repo's history carries both "Nandakishore Leburu" and
# "NandaKishore leburu" from one person on one machine for exactly that reason.
# Resolved-identity checks pass in that state; only reading the config catches it.
cfg_name="$(git config --get user.name || true)"
cfg_email="$(git config --get user.email || true)"

if [ -z "$cfg_name" ]; then
  err "user.name is not set in any git scope (git would fall back to the OS account name)"
  note "fix:  git config --global user.name \"$EXPECT_NAME\""
else
  [ "$cfg_name" = "$EXPECT_NAME" ] \
    && ok "user.name = $cfg_name" \
    || err "user.name is \"$cfg_name\", expected \"$EXPECT_NAME\""
fi

if [ -z "$cfg_email" ]; then
  err "user.email is not set in any git scope"
  note "fix:  git config --global user.email \"$EXPECT_EMAIL\""
else
  [ "$cfg_email" = "$EXPECT_EMAIL" ] \
    && ok "user.email = $cfg_email" \
    || err "user.email is \"$cfg_email\", expected \"$EXPECT_EMAIL\""
fi

# ── 2. the identity git would actually stamp on the next commit ──────────────
author="$(git var GIT_AUTHOR_IDENT 2>/dev/null | sed 's/ [0-9]* [+-][0-9]*$//')"
committer="$(git var GIT_COMMITTER_IDENT 2>/dev/null | sed 's/ [0-9]* [+-][0-9]*$//')"
[ "$author" = "$EXPECT_IDENT" ] \
  && ok "next-commit author    → $author" \
  || err "next-commit author would be \"$author\", expected \"$EXPECT_IDENT\""
[ "$committer" = "$EXPECT_IDENT" ] \
  && ok "next-commit committer → $committer" \
  || err "next-commit committer would be \"$committer\", expected \"$EXPECT_IDENT\""

# Checks 1 and 2 require exact equality with EXPECT_IDENT, so a forbidden-substring
# scan over those same resolved strings is unreachable on any green path — it can
# only fire where equality has already failed. The substring scan therefore lives
# in the range scan below, where it inspects identities equality never resolved.

# ── 3. push destination ──────────────────────────────────────────────────────
# `git remote get-url origin` is NOT necessarily the push destination: `git push
# backup main` never touches origin. In push mode git hands us the real remote
# URL, so validate that. Outside push mode origin is reported for information
# only — it is not what a push would necessarily use.
if [ "$MODE" = "--push-range" ]; then
  push_url="${3:-}"
  case "$push_url" in
    *"github.com"[:/]"$EXPECT_REMOTE_OWNER"/*) ok "push destination → $push_url" ;;
    "") err "pre-push gave no remote URL — cannot validate the destination" ;;
    *) err "push destination is \"$push_url\", expected github.com/$EXPECT_REMOTE_OWNER/*" ;;
  esac
else
  origin_url="$(git remote get-url origin 2>/dev/null || true)"
  case "$origin_url" in
    *"github.com"[:/]"$EXPECT_REMOTE_OWNER"/*) ok "origin → $origin_url" ;;
    "") err "no 'origin' remote configured" ;;
    *) err "origin is \"$origin_url\", expected github.com/$EXPECT_REMOTE_OWNER/*" ;;
  esac
fi

# ── 4. which account will actually authenticate ──────────────────────────────
# Attribution and authentication are different properties. The author/committer
# fields decide whose commits these are; the pushing credential only needs write
# access. This check covers the latter only — the range scan covers the former.
#
# For HTTPS the credential comes from the credential-helper chain, so gh's
# account is only meaningful if gh IS the helper. For SSH it is the key, and gh
# is irrelevant. `gh api user -q .login` is used rather than parsing `gh auth
# status`, because it exercises the token actually in use and cannot pick the
# wrong account when several are logged in.
check_push_account() {
  local url="$1"
  case "$url" in
    git@*|ssh://*)
      if command -v ssh >/dev/null 2>&1; then
        local who
        who="$(ssh -o BatchMode=yes -T git@github.com 2>&1 | sed -n 's/^Hi \([A-Za-z0-9_-]*\)!.*/\1/p')"
        if [ -z "$who" ]; then
          note "could not identify the SSH key's GitHub user — skipping account check"
        elif [ "$who" = "$EXPECT_GH_ACCOUNT" ]; then
          ok "ssh authenticates as $who"
        else
          err "ssh authenticates as \"$who\", expected \"$EXPECT_GH_ACCOUNT\""
        fi
      fi
      ;;
    *)
      if ! command -v gh >/dev/null 2>&1; then
        note "gh not installed — skipping publishing-account check"
        return
      fi
      if ! git config --get-all credential.helper 2>/dev/null | grep -q 'gh auth git-credential'; then
        note "gh is not the git credential helper — its account does not determine the push credential"
        note "(run 'gh auth setup-git' if you want gh to be authoritative here)"
        return
      fi
      local acct
      acct="$(gh api user -q .login 2>/dev/null)"
      if [ -z "$acct" ]; then
        err "gh is not authenticated — cannot confirm the publishing account"
      elif [ "$acct" = "$EXPECT_GH_ACCOUNT" ]; then
        ok "gh token authenticates as $acct"
      else
        err "gh token authenticates as \"$acct\", expected \"$EXPECT_GH_ACCOUNT\""
      fi
      ;;
  esac
}

# ── 5. THE RANGE SCAN — every commit about to be published ───────────────────
# git feeds pre-push one line per ref update on stdin:
#   <local ref> <local sha> <remote ref> <remote sha>
# A deletion has an all-zero local sha; a new branch has an all-zero remote sha,
# in which case the range is bounded against the remote's other refs rather than
# replaying the whole history.
is_grandfathered() { # $1 = "Name <email>"
  local e
  while IFS= read -r e; do
    [ -z "$e" ] && continue
    [ "$e" = "$1" ] && return 0
  done <<EOF
$GRANDFATHERED_IDENTITIES
EOF
  return 1
}

scan_range() {
  local zero="0000000000000000000000000000000000000000"
  local epoch_ts lref lsha rref rsha range n=0 bad=0 old=0
  # BSD date: -j parses without setting the clock, -f gives the input format.
  epoch_ts="$(date -j -f '%Y-%m-%d' "$GATE_EPOCH" '+%s' 2>/dev/null \
            || date -d "$GATE_EPOCH" '+%s' 2>/dev/null || echo 0)"

  while read -r lref lsha rref rsha; do
    [ -z "${lsha:-}" ] && continue
    [ "$lsha" = "$zero" ] && continue          # branch deletion: nothing published
    if [ "$rsha" = "$zero" ]; then
      range="$lsha --not --remotes=$REMOTE_NAME"
      note "new ref $lref — scanning commits not already on $REMOTE_NAME"
    else
      range="$rsha..$lsha"
    fi
    # One record per commit rather than per distinct identity, because the
    # grandfather decision depends on the commit's own date. %an/%ae is the
    # author, %cn/%ce the committer; both matter, since a rebase rewrites the
    # committer while preserving the original author. %at is the author date.
    while IFS='|' read -r sha at a c; do
      [ -z "${sha:-}" ] && continue
      local which
      for which in "$a" "$c"; do
        n=$((n+1))
        [ "$which" = "$EXPECT_IDENT" ] && continue

        if [ "${at:-0}" -lt "$epoch_ts" ] && is_grandfathered "$which"; then
          old=$((old+1))
          continue
        fi

        if [ "${at:-0}" -ge "$epoch_ts" ] && is_grandfathered "$which"; then
          err "${sha:0:9} identity \"$which\" is grandfathered but the commit is dated on/after $GATE_EPOCH"
          note "grandfathering covers published history only, not new commits"
        else
          err "${sha:0:9} identity \"$which\" does not match $EXPECT_IDENT"
        fi
        bad=$((bad+1))

        local lower
        lower="$(printf '%s' "$which" | tr '[:upper:]' '[:lower:]')"
        for f in $FORBIDDEN_IDENTITY_SUBSTRINGS; do
          case "$lower" in *"$f"*) err "  └ forbidden substring \"$f\"" ;; esac
        done
      done
    done <<EOF
$(git log --format='%H|%at|%an <%ae>|%cn <%ce>' $range 2>/dev/null)
EOF
  done

  if [ "$n" = "0" ]; then
    note "no new commits to scan"
  elif [ "$bad" = "0" ]; then
    ok "all $n author/committer fields in the pushed range are accounted for"
    [ "$old" -gt 0 ] && note "$old of them are grandfathered pre-$GATE_EPOCH identities"
  fi
}

case "$MODE" in
  --pre-commit)
    : # env checks only; no network, no range (the commit does not exist yet)
    ;;
  --push-range)
    REMOTE_NAME="${2:-origin}"
    check_push_account "${3:-}"
    scan_range
    ;;
  *)
    check_push_account "$(git remote get-url origin 2>/dev/null || true)"
    note "history range scan runs in pre-push, where git supplies the refs"
    ;;
esac

if [ "$FAIL" != "0" ]; then
  echo ""
  echo "  Identity gate failed. This repository publishes under a single identity;"
  echo "  see .githooks/identity.conf for the expected values."
fi
exit $FAIL
