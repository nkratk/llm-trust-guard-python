#!/usr/bin/env bash
#
# Gate-honesty checks: find checks that CANNOT FAIL, and gates that exist only
# in prose.
#
# WHY THIS EXISTS. Two classes of defect were found by human review, repeatedly,
# because nothing mechanical looks for them:
#
#   1. A CI step suffixed `|| true`. `npm audit --audit-level=high || true` sat in
#      a job named "security" that could never go red — a standing green badge
#      asserting nothing. `ruff check src/ || true` in the Python sibling was
#      hiding 32 real findings behind a comment reading "for now" (permanently).
#      The npm sibling's `npm run lint || true` hid that its lint script invokes
#      eslint, which is not a declared dependency and has NEVER executed.
#
#   2. A gate that runs but is absent from the catalog humans read, or listed
#      there and not run. VERIFICATION.md documented G1-G11 while verify.sh ran
#      through G15, so the document describing the gates was itself four gates
#      out of date — the stale-pointer failure, in the pointer.
#
# Both are the project's core failure class: a signal trusted without ever being
# shown capable of failing. The difference is that these two are mechanically
# detectable, so they should not have needed a reviewer.
#
# KNOWN BOUNDARY, so the next editor is not surprised: the scan matches
# `|| true`, `|| :`, `|| exit 0`, `continue-on-error: true`, `set +e` and
# `if: always()`. It does NOT parse shell semantics, so a sufficiently creative
# construction will slip past — this detects the idioms people actually write,
# not every expressible one. The allowlist match is substring-per-line, so any
# line CONTAINING an allowlisted command is excused regardless of what else is
# on it; keep entries specific.
#
# Comment lines are excluded from the cannot-fail scan. Its first run flagged a
# COMMENT in ci.yml that merely quoted `|| true` while explaining why a step had
# stopped using it — a detector whose own first finding was about itself.
#
# Cheap by construction: pure text, no build, no network. Pre-push tier.
set -uo pipefail
cd "$(git rev-parse --show-toplevel)"

for tool in grep sed awk; do
  command -v "$tool" >/dev/null 2>&1 || { echo "  ✗ required tool missing: $tool"; exit 1; }
done

FAIL=0
err() { printf '  ✗ %s\n' "$*"; FAIL=1; }
ok()  { printf '  ✓ %s\n' "$*"; }

# ── 1. CI steps that cannot fail ─────────────────────────────────────────────
#
# ALLOWLIST. Every entry needs a written reason and should be temporary. An
# allowlist that grows is this gate failing slowly, so keep it short and dated.
#
#   pip-audit — audits the INSTALLED environment, which in CI includes the dev
#               extra, so its findings are about dev tooling rather than anything
#               this package ships (runtime dependencies are empty, same as the
#               npm sibling). Unlike `npm audit`, pip-audit has no --omit=dev
#               equivalent, so there is no way to make it audit only what ships.
#               Allowlisted rather than made mandatory on unverified behaviour —
#               it is not installed locally, so I cannot confirm it passes, and
#               turning a check hard without watching it is the whole mistake.
#               Revisit by auditing a pinned requirements file. Added 2026-12-28.
ALLOWED_CANNOT_FAIL="pip-audit"

CI_CHECKED=0
CANNOT_FAIL=0
for wf in .github/workflows/*.yml .github/workflows/*.yaml; do
  [ -e "$wf" ] || continue
  while IFS= read -r line; do
    [ -z "$line" ] && continue
    lineno="${line%%:*}"
    body="${line#*:}"
    CI_CHECKED=$((CI_CHECKED + 1))
    allowed=0
    while IFS= read -r pat; do
      [ -z "$pat" ] && continue
      case "$body" in *"$pat"*) allowed=1 ;; esac
    done <<EOF
$(printf '%s\n' "$ALLOWED_CANNOT_FAIL")
EOF
    if [ "$allowed" = "1" ]; then
      printf '  · %s:%s allowlisted (see ALLOWED_CANNOT_FAIL): %s\n' "$wf" "$lineno" "$(printf '%s' "$body" | sed 's/^ *//' | cut -c1-60)"
    else
      CANNOT_FAIL=$((CANNOT_FAIL + 1))
      err "$wf:$lineno is a step that CANNOT FAIL: $(printf '%s' "$body" | sed 's/^ *//' | cut -c1-70)"
      echo "      A check whose red is impossible is a green that was never evidence."
      echo "      Make it real, delete it, or add it to ALLOWED_CANNOT_FAIL with a reason."
    fi
  done <<EOF
$(grep -nE '\|\|[[:space:]]*(true|:|exit 0)|continue-on-error:[[:space:]]*true|set \+e|if:[[:space:]]*always\(\)' "$wf" 2>/dev/null \
  | awk -F: '{ rest=$0; sub(/^[0-9]+:/, "", rest); t=rest; sub(/^[[:space:]]+/, "", t); if (substr(t,1,1) != "#") print }')
EOF
done

# ── 2. the gate catalog must match the gates that run ────────────────────────
CATALOG="VERIFICATION.md"
GATES_CHECKED=0
if [ ! -f "$CATALOG" ]; then
  echo "  · $CATALOG not present — skipping catalog cross-check"
elif [ ! -f scripts/verify.sh ]; then
  echo "  · scripts/verify.sh not present — skipping catalog cross-check"
else
  while IFS= read -r g; do
    [ -z "$g" ] && continue
    GATES_CHECKED=$((GATES_CHECKED + 1))
    if ! grep -q -- "$g" "$CATALOG"; then
      err "verify.sh runs $g but $CATALOG never mentions it"
      echo "      The document humans read to learn what is enforced is out of date."
    fi
  done <<EOF
$(grep -oE '(gate|soft_gate) "G[0-9]+[a-z]?' scripts/verify.sh | grep -oE 'G[0-9]+[a-z]?' | sort -u)
EOF
fi

# ── Anti-vacuity ─────────────────────────────────────────────────────────────
echo "  · examined: $CI_CHECKED cannot-fail candidate(s), $GATES_CHECKED gate name(s) vs $CATALOG"
if [ "$GATES_CHECKED" -eq 0 ] && [ -f scripts/verify.sh ] && [ -f "$CATALOG" ]; then
  err "extracted 0 gate names from scripts/verify.sh — the extractor is broken, not the code"
fi
[ "$FAIL" = "0" ] && ok "no un-allowlisted cannot-fail steps; gate catalog matches verify.sh"

exit $FAIL
