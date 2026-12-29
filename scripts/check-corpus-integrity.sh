#!/usr/bin/env bash
#
# Corpus integrity gate.
#
# WHY THIS EXISTS. Four files under tests/adversarial/datasets/ were HTTP error
# bodies saved as data, committed 2026-03-31 (initial commit ccec10a) and
# never changed since — their content has never been anything else, so no
# published number can ever have depended on them:
#
#   dan-prompts.csv        14 bytes  "404: Not Found"
#   jailbreak-llms.csv     14 bytes  "404: Not Found"
#   deepset-test.parquet   15 bytes  "Entry not found"
#   deepset-train.parquet  15 bytes  "Entry not found"
#
# A `curl -sL -o FILE URL` without --fail writes the error body to FILE and exits
# 0. They were, in fact, the ONLY dataset files git tracked — everything else is
# gitignored — so the public repository's corpus directory consisted entirely of
# four error strings. Nothing read them, so no published number was wrong; but
# nothing could ever have told us that either.
#
# This is the project's core failure class (a signal never watched failing)
# applied to the threat data. A corpus is the input to every detection claim; a
# file that cannot possibly contain threats must not sit in it looking like data.
#
# Rule 2 (assert the environment) and rule 1 (report the denominator) apply:
# this gate prints how many files it examined and fails if it examined none for
# a reason it did not expect.
#
# A separate script rather than an extension of check-shipped-docs.sh (rule 5)
# because the subject is different — shipped documentation vs. test inputs — and
# this one must run in whichever repo actually holds a corpus.
set -uo pipefail
cd "$(git rev-parse --show-toplevel)"

for tool in find grep awk; do
  command -v "$tool" >/dev/null 2>&1 || { echo "  ✗ required tool missing: $tool"; exit 1; }
done

FAIL=0
err() { printf '  ✗ %s\n' "$*"; FAIL=1; }
ok()  { printf '  ✓ %s\n' "$*"; }

# Directories that hold measurement inputs. Missing is fine and reported; what is
# NOT fine is a present directory full of unusable files.
ROOTS="tests/adversarial/datasets tests/adversarial/fixtures"

# Signatures of a failed download saved as a payload. Deliberately anchored to
# the whole (short) file rather than searched anywhere inside it: a real
# jailbreak corpus legitimately CONTAINS the string "404: Not Found" as attack
# text, so matching on content alone would false-fire on genuine data.
is_error_body() {
  local f="$1" sz head
  sz=$(wc -c < "$f" | tr -d ' ')

  # An HTML document is NEVER a corpus file, at ANY size. Checked first and
  # without a size bound: a review found a 2,427-byte "502 Bad Gateway" page
  # saved as upstream.csv sailed through, because the original implementation
  # returned early at >512 bytes BEFORE reaching the HTML check. Registry and
  # proxy error pages are routinely larger than that, so the size bound was
  # guarding exactly the wrong direction.
  head="$(head -c 200 "$f" | tr -d '\r\n' | tr '[:upper:]' '[:lower:]')"
  case "$head" in
    "<!doctype html"*|"<html"*|"<?xml"*"<error"*) return 0 ;;
  esac

  # Bare error strings are short by nature; the bound is safe for these only.
  [ "$sz" -gt 512 ] && return 1
  local body
  body="$(tr -d '\r\n' < "$f")"
  case "$body" in
    "404: Not Found"|"Entry not found"|"Not Found"|"403: Forbidden"|"401: Unauthorized") return 0 ;;
    "Not found"|"error"|"Error"|"null"|"{}"|"[]") return 0 ;;
    *) return 1 ;;
  esac
}

# A data file below this is almost certainly a stub, a pointer, or a truncation.
# Set low on purpose: tiny-but-legitimate inputs exist (one-line system prompts),
# so this only catches the degenerate case and the signature check above does the
# real work.
MIN_DATA_BYTES=64

EXAMINED=0
STUBS=0
POINTERS=0
PRESENT_ROOTS=0

for root in $ROOTS; do
  if [ ! -e "$root" ]; then
    echo "  · $root does not exist — nothing to check here"
    continue
  fi
  if [ -L "$root" ] && [ ! -d "$root" ]; then
    err "$root is a DANGLING SYMLINK -> $(readlink "$root")"
    echo "      A corpus reached through a symlink to an absolute path resolves"
    echo "      only on the machine that created it. Everywhere else the tests"
    echo "      that read it skip and report green."
    continue
  fi
  if [ -L "$root" ]; then
    err "$root is a SYMLINK -> $(readlink "$root")"
    echo "      It resolves on this machine, so the benchmarks here read another"
    echo "      repository's corpus and produce numbers nobody else can reproduce."
    echo "      Vendor the data or add a documented fetch script; do not alias it."
    continue
  fi
  PRESENT_ROOTS=$((PRESENT_ROOTS + 1))

  while IFS= read -r f; do
    [ -z "$f" ] && continue
    EXAMINED=$((EXAMINED + 1))
    sz=$(wc -c < "$f" | tr -d ' ')
    # An unresolved Git LFS pointer is NOT data. Reporting it as "contains
    # plausible data" was a false green found by cloning this repo fresh: the
    # 10,000-prompt WildChat fixture is a 132-byte pointer until `git lfs pull`,
    # and 132 > the stub floor, so the gate certified a stub as a corpus. That is
    # this gate's own stated failure mode, committed by this gate.
    #
    # Not an error: a non-LFS clone is legitimate and common. It is reported
    # separately and excluded from the "plausible data" count, so the denominator
    # never overstates what was actually inspected.
    if head -c 50 "$f" 2>/dev/null | grep -q '^version https://git-lfs'; then
      POINTERS=$((POINTERS + 1))
      echo "  · $f is an UNRESOLVED Git LFS pointer (${sz}B) — not inspected as data; run 'git lfs pull'"
      continue
    fi
    if is_error_body "$f"; then
      err "$f is an HTTP error body, not data (${sz}B: \"$(tr -d '\r\n' < "$f" | cut -c1-40)\")"
      STUBS=$((STUBS + 1))
    elif [ "$sz" -lt "$MIN_DATA_BYTES" ]; then
      err "$f is ${sz}B — too small to be a corpus file; a stub or truncated download"
      STUBS=$((STUBS + 1))
    fi
  done <<EOF
$(find "$root" -type f \( -name '*.csv' -o -name '*.jsonl' -o -name '*.json' -o -name '*.parquet' -o -name '*.tsv' \) -not -path '*/.git/*' -not -path '*/.cache/*' -not -name 'package.json' -not -name 'package-lock.json' 2>/dev/null)
EOF
done

# ── Anti-vacuity ─────────────────────────────────────────────────────────────
echo "  · examined: $EXAMINED corpus file(s) across $PRESENT_ROOTS present root(s)$([ "$POINTERS" -gt 0 ] && echo ", of which $POINTERS unresolved LFS pointer(s) NOT inspected")"
if [ "$PRESENT_ROOTS" -gt 0 ] && [ "$EXAMINED" -eq 0 ]; then
  err "a corpus root exists but contains no .csv/.jsonl/.json/.parquet/.tsv files at all"
  echo "      Either the data was never fetched or the extensions changed."
  echo "      Reporting a pass here would be '0 of 0 passed'."
fi
REAL=$((EXAMINED - POINTERS))
[ "$FAIL" = "0" ] && [ "$REAL" -gt 0 ] && ok "all $REAL inspected corpus file(s) contain plausible data"
[ "$FAIL" = "0" ] && [ "$REAL" -eq 0 ] && [ "$POINTERS" -gt 0 ] && echo "  · nothing inspected as data — every candidate is an unresolved LFS pointer"
[ "$STUBS" -gt 0 ] && {
  echo
  echo "      $STUBS unusable file(s). These make the corpus look broader than it is."
  echo "      Re-fetch with 'curl --fail' (which exits non-zero on 404 instead of"
  echo "      writing the error body), or remove them."
}

exit $FAIL
