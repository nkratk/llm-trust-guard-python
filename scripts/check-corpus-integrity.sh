#!/usr/bin/env bash
#
# Corpus integrity gate.
#
# WHY THIS EXISTS. Four files under tests/adversarial/datasets/ were HTTP error
# bodies saved as data, committed 2026-03-23 and untouched since:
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
  local f="$1" sz
  sz=$(wc -c < "$f" | tr -d ' ')
  [ "$sz" -gt 512 ] && return 1          # too big to be a bare error string
  local body
  body="$(tr -d '\r\n' < "$f")"
  case "$body" in
    "404: Not Found"|"Entry not found"|"Not Found"|"403: Forbidden"|"401: Unauthorized") return 0 ;;
    "<!DOCTYPE html>"*|"<html"*) return 0 ;;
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
    if is_error_body "$f"; then
      err "$f is an HTTP error body, not data (${sz}B: \"$(tr -d '\r\n' < "$f" | cut -c1-40)\")"
      STUBS=$((STUBS + 1))
    elif [ "$sz" -lt "$MIN_DATA_BYTES" ]; then
      err "$f is ${sz}B — too small to be a corpus file; a stub or truncated download"
      STUBS=$((STUBS + 1))
    fi
  done <<EOF
$(find "$root" -type f \( -name '*.csv' -o -name '*.jsonl' -o -name '*.parquet' -o -name '*.tsv' \) -not -path '*/.git/*' -not -path '*/.cache/*' 2>/dev/null)
EOF
done

# ── Anti-vacuity ─────────────────────────────────────────────────────────────
echo "  · examined: $EXAMINED corpus file(s) across $PRESENT_ROOTS present root(s)"
if [ "$PRESENT_ROOTS" -gt 0 ] && [ "$EXAMINED" -eq 0 ]; then
  err "a corpus root exists but contains no .csv/.jsonl/.parquet/.tsv files at all"
  echo "      Either the data was never fetched or the extensions changed."
  echo "      Reporting a pass here would be '0 of 0 passed'."
fi
[ "$FAIL" = "0" ] && [ "$EXAMINED" -gt 0 ] && ok "all $EXAMINED corpus file(s) contain plausible data"
[ "$STUBS" -gt 0 ] && {
  echo
  echo "      $STUBS unusable file(s). These make the corpus look broader than it is."
  echo "      Re-fetch with 'curl --fail' (which exits non-zero on 404 instead of"
  echo "      writing the error body), or remove them."
}

exit $FAIL
