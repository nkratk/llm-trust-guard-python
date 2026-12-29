"""
Permanent ReDoS (catastrophic-backtracking) safety net.

Born from the v0.21.4 fix batch: an empirical stress-test sweep (written as
a one-off script, run manually against this repo's own guards rather than
assumed identical to the npm sibling) found and fixed catastrophic-
backtracking regexes here. That sweep is now this permanent test, so a NEW
regex added later gets the same scrutiny automatically instead of relying
on someone remembering to re-run a throwaway script. Writing this permanent
version is itself what found two more real bugs (heuristic_analyzer.py,
encoding_detector.py) the earlier manual rounds had missed.

Every `re.<func>(pattern, ...)` regex literal in src/ is extracted (not a
hand-maintained list — new files/patterns are picked up automatically),
covering compile/search/match/fullmatch/sub/subn/split/findall/finditer.
An earlier version only matched `re.compile(...)` calls; an audit (prompted
by finding the analogous gap in the npm sibling's extractor, which missed
~28% of its regex literals) found 81 inline `re.search`/`re.sub`/etc. calls
in this repo that never go through `re.compile()` and were entirely
invisible to that narrower extractor. Broadening it found no new bugs among
those 81 — worth confirming rather than assuming, given the npm sibling's
analogous gap did hide a real one.

Detection strategy: SCALING RATIO, not a single absolute-time threshold.
Several already-fixed, genuinely-safe patterns (bounded quantifiers, linear
in input size) still take 500ms-2s+ on CPython's slower regex engine at the
seed sizes needed to reliably expose a real quadratic bug — at any single
seed size, a safe-but-slow-constant pattern and a real quadratic bug can
land in overlapping absolute-time ranges. Growth ratio between two sizes
doesn't have that problem: linear time roughly doubles when input doubles
(ratio ~2x for a 2x size step, ~4x for this test's 4x size step);
quadratic time roughly quadruples when input doubles (ratio ~16x for a 4x
size step). A generous ratio threshold well below 16x but above the
linear~4x range cleanly separates the two regardless of the absolute
constant factor. A `signal.alarm` hard timeout remains the backstop for
anything so catastrophic it never returns at all.
"""

import ast
import json
import os
import platform
import pytest
import re
import signal
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

SRC_DIR = os.path.join(os.path.dirname(__file__), "..", "src")
ALARM_TIMEOUT_S = 5
SMALL_REPS = 2000
LARGE_REPS = SMALL_REPS * 4  # 4x size step
# DERIVATION (rule 10, docs/GATE-AUTHORING.md — recorded late; this tier had no
# recorded derivation while the anchored tier below did, which is how the two
# drifted apart):
#   At a 4x size step a linear pattern reads ~4x and a quadratic ~16x, so 6.0
#   sits between them — 1.5x above linear, 2.7x below quadratic. That margin is
#   NARROWER than it looks: the anchored tier uses 8.0 precisely because a
#   linear-noise excursion of 7.5x was observed on the npm sibling, i.e. ABOVE
#   this threshold. That excursion was documented ~12 lines below this constant
#   and the two tiers were never reconciled, which predicted in writing the
#   single false fire later seen here.
#   Rather than raise 6.0 to 8.0 — which would lower sensitivity for every
#   pattern to suppress a rare transient — a flagged pair is re-measured
#   best-of-3 and must trip the threshold twice. Sensitivity is unchanged;
#   single-shot transients are not.
RATIO_THRESHOLD = 6.0  # linear ~4x, quadratic ~16x at a 4x size step
# Eligibility floor for the ratio branch. Below this a ratio is dividing noise by
# noise. NOTE: calibrated for SMALL_REPS=2000; the anchored tier uses its own
# ANCHOR_SUSPICION_MS at its own probe size. Do not reuse one at the other's
# size — that substitution is rule 10's named scar.
MIN_SMALL_MS = 5
ABS_CEILING_MS = 4000  # even a "linear" pattern shouldn't take this long at LARGE_REPS


class _TimeoutErr(Exception):
    pass


def _alarm_handler(signum, frame):
    raise _TimeoutErr()


def _walk_py_files(root):
    for dirpath, _dirnames, filenames in os.walk(root):
        for name in filenames:
            if name.endswith(".py"):
                yield os.path.join(dirpath, name)


# re module functions whose first positional argument is a pattern string.
# An earlier version of this extractor only matched re.compile(...) — an
# audit (prompted by finding the analogous gap in the npm sibling's
# text-scanning extractor) found 81 inline re.search/match/sub/split/etc.
# calls in src/ that never go through re.compile() at all, entirely
# invisible to that narrower extractor.
_RE_FUNCS_WITH_PATTERN_ARG = {
    "compile", "search", "match", "fullmatch", "sub", "subn", "split", "findall", "finditer",
}


def _extract_patterns():
    """Statically extract every regex pattern string in src/, via two AST
    shapes:
    1. `re.<func>(pattern, ...)` calls (compile/search/match/fullmatch/sub/
       subn/split/findall/finditer) — the pattern is the first positional arg.
    2. Any call with a `pattern=` keyword argument holding a string literal —
       covers regex patterns stored as dataclass/constructor fields and
       compiled later via attribute access (e.g. output_filter.py's
       `PIIPattern(pattern=r"...")`/`SecretPattern(pattern=r"...")`, later
       compiled as `re.compile(pii_pat.pattern)`), which shape 1 can't see
       since `pii_pat.pattern` isn't a literal at the re.compile() call site.
    Using the AST (not a text scanner) so multi-line / concatenated string
    literals resolve correctly.

    An earlier version of this extractor only matched re.compile(...) calls
    (shape 1's `compile` case). Broadened to the rest of shape 1 after
    finding 81 inline re.search/match/sub/split/etc. calls that skipped
    re.compile() entirely. Broadened again to shape 2 after an independent
    review found the entire DEFAULT_PII_PATTERNS/DEFAULT_SECRET_PATTERNS
    list in output_filter.py (43 patterns) was invisible to both prior
    shapes — a real gap in a security-critical file (LLM-output secret/PII
    redaction) that a narrower extractor would have kept silently unchecked.
    """
    patterns = []
    for filepath in _walk_py_files(SRC_DIR):
        relpath = os.path.relpath(filepath, os.path.join(os.path.dirname(__file__), ".."))
        with open(filepath) as f:
            source = f.read()
        try:
            tree = ast.parse(source, filename=filepath)
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue

            pattern_str = None
            if (
                isinstance(node.func, ast.Attribute)
                and node.func.attr in _RE_FUNCS_WITH_PATTERN_ARG
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id == "re"
                and node.args
            ):
                try:
                    candidate = ast.literal_eval(node.args[0])
                except Exception:
                    candidate = None
                if isinstance(candidate, str):
                    pattern_str = candidate

            if pattern_str is None:
                for kw in node.keywords:
                    if kw.arg == "pattern":
                        try:
                            candidate = ast.literal_eval(kw.value)
                        except Exception:
                            candidate = None
                        if isinstance(candidate, str):
                            pattern_str = candidate
                        break

            if pattern_str is None:
                continue
            try:
                compiled = re.compile(pattern_str, re.IGNORECASE)
            except re.error:
                continue
            patterns.append((relpath, pattern_str, compiled))
    return patterns


# The structural seed *templates* that actually found real bugs this
# session — each gets built at both SMALL_REPS and LARGE_REPS for the
# scaling-ratio check. Single-character repeats are cheap enough everywhere
# they don't need the ratio treatment; kept at a fixed, generous size with
# just the absolute ceiling + alarm as a backstop.
_SEED_TEMPLATES = ["a.", "a%20", "><", "![", "<!--", "AAAA-", "a_1", "x-y-z-", "\n", "User: "]
_SINGLE_CHARS = ["a", ".", "%", "0", "A", "x", " ", "-", "[", "!", "#", "=", ":", "{", "_", "@", "$", "/", "\t"]
SINGLE_CHAR_REPS = 20_000


_HAVE_ALARM = hasattr(signal, "SIGALRM")


def _time_search(compiled, seed):
    # signal.alarm is POSIX-only (no-op guarded here rather than requiring
    # every call site to branch — an earlier version had the single-char
    # loop branch on _HAVE_ALARM but the structural-seed loop call this
    # function unconditionally, so it would crash with AttributeError on
    # a platform without SIGALRM instead of degrading gracefully like its
    # sibling loop, an inconsistency independent review caught).
    if _HAVE_ALARM:
        signal.alarm(ALARM_TIMEOUT_S)
    # perf_counter, not time.time: time.time is wall-clock, NTP-adjustable and
    # coarse on some platforms. In a file whose entire purpose is timing
    # discipline, the clock should be the monotonic one.
    start = time.perf_counter()
    try:
        compiled.search(seed)
        return time.perf_counter() - start
    except _TimeoutErr:
        return None
    except Exception:
        # A pattern that RAISES is not a timing sample. Returning an elapsed
        # value here silently converted an error into a fast, passing
        # measurement; None routes it to the explicit TIMEOUT/err path instead.
        return None
    finally:
        if _HAVE_ALARM:
            signal.alarm(0)


def _scaling_is_superlinear(compiled, make_seed, base_reps):
    """Decide super-linearity from a SERIES of sizes, not one two-point ratio.

    WHY THIS EXISTS. A single ratio at one 4x size step cannot tell a transient
    from a trend, and this sweep proved it in both directions on one run:

      REAL    prompt_leakage morse pattern: 41.6 -> 187.6 -> 1168.5 -> 4815.3 ms
              across 2.5k/5k/10k/20k — a sustained 4-6x per DOUBLING. A genuine
              quadratic, reachable from the public API, live in both published
              packages. It had been sitting at the absolute ceiling for months,
              flagged only when the machine was loaded, and would have been
              dismissed as a flake and threshold-widened out of existence.

      NOISE   two bounded markdown-exfil patterns flagged at 6.0x and 9.2x on a
              single 4x step, "confirmed" by best-of-3. Measured across
              2k/4k/8k/16k/32k they are ~2.0-2.5x per doubling — LINEAR. Raising
              the threshold would have hidden the real one; keeping it flags the
              fake ones. The threshold was never the right lever.

    So: require growth to PERSIST across successive doublings. A quadratic stays
    ~4x per doubling at every size; a transient cannot, because it is one sample
    in one place. This is the discriminator the two-point ratio only approximated.

    Returns (is_superlinear, "readable series") so the violation message can
    carry the evidence rather than a single number.
    """
    sizes = [base_reps, base_reps * 2, base_reps * 4, base_reps * 8]
    times = []
    for n in sizes:
        t = _time_search_min(compiled, make_seed(n))
        if t is None:
            return True, f"TIMEOUT at {n} reps"      # a timeout is a finding, never noise
        times.append(t * 1000)

    ratios = [times[i + 1] / max(times[i], 1e-9) for i in range(len(times) - 1)]
    series = "  ".join(f"{n}:{ms:.1f}ms" for n, ms in zip(sizes, times))
    series += "  (per-doubling " + ", ".join(f"{r:.1f}x" for r in ratios) + ")"

    # Linear is ~2x per doubling; quadratic ~4x. Require a MAJORITY of doublings
    # to exceed 3.0 — midway between, and tolerant of one transient in the series,
    # which is exactly what single-step ratios could not survive.
    superlinear = sum(1 for r in ratios if r > 3.0) > len(ratios) / 2
    return superlinear, series


def _time_search_min(compiled, seed, reps=3):
    """Best-of-N timing, for CONFIRMING a flagged pair only.

    Minimum is the right statistic for a timing probe: scheduler preemption,
    timer coalescing and GC only ever ADD time, so the smallest observation is
    the closest to the pattern's intrinsic cost. A genuine quadratic stays
    quadratic in its minimum, so this cannot mask a real finding — it only
    removes single-shot transients.

    Used exclusively to re-measure a pair that already tripped the ratio check.
    Applying it to every pair would triple the sweep's runtime for no benefit,
    since the overwhelming majority never come close to the threshold.
    """
    best = None
    for _ in range(reps):
        t = _time_search(compiled, seed)
        if t is None:
            return None  # a timeout is a finding, not noise — do not average it away
        best = t if best is None else min(best, t)
    return best


def test_extractor_finds_a_nontrivial_number_of_patterns():
    # If this ever drops to ~0, the AST extraction above has stopped
    # matching this codebase's actual re.compile() call shape — fail loudly
    # rather than silently testing nothing.
    patterns = _extract_patterns()
    assert len(patterns) > 100


def test_no_pattern_shows_quadratic_or_worse_scaling_on_adversarial_input():
    patterns = _extract_patterns()
    violations = []

    old_handler = signal.signal(signal.SIGALRM, _alarm_handler) if _HAVE_ALARM else None

    try:
        for relpath, pattern_str, compiled in patterns:
            # Single-character-repeat seeds: absolute ceiling + alarm only.
            for ch in _SINGLE_CHARS:
                seed = ch * SINGLE_CHAR_REPS
                elapsed = _time_search(compiled, seed)
                if elapsed is None:
                    violations.append(f"{relpath} :: {pattern_str[:80]} :: TIMEOUT(>{ALARM_TIMEOUT_S}s) char={ch!r} reps={SINGLE_CHAR_REPS}")
                elif elapsed * 1000 > ABS_CEILING_MS:
                    violations.append(f"{relpath} :: {pattern_str[:80]} :: {elapsed*1000:.0f}ms char={ch!r} reps={SINGLE_CHAR_REPS}")

            # Structural seeds: scaling-ratio check.
            for tmpl in _SEED_TEMPLATES:
                small_seed = tmpl * SMALL_REPS
                large_seed = tmpl * LARGE_REPS

                small_ms = _time_search(compiled, small_seed)
                if small_ms is None:
                    violations.append(f"{relpath} :: {pattern_str[:80]} :: TIMEOUT(>{ALARM_TIMEOUT_S}s) tmpl={tmpl!r} reps={SMALL_REPS}")
                    continue
                small_ms *= 1000

                large_ms = _time_search(compiled, large_seed)
                if large_ms is None:
                    violations.append(f"{relpath} :: {pattern_str[:80]} :: TIMEOUT(>{ALARM_TIMEOUT_S}s) tmpl={tmpl!r} reps={LARGE_REPS}")
                    continue
                large_ms *= 1000

                if large_ms > ABS_CEILING_MS:
                    violations.append(f"{relpath} :: {pattern_str[:80]} :: {large_ms:.0f}ms (over {ABS_CEILING_MS}ms ceiling) tmpl={tmpl!r} reps={LARGE_REPS}")
                elif small_ms >= MIN_SMALL_MS:
                    ratio = large_ms / small_ms
                    if ratio > RATIO_THRESHOLD:
                        # CONFIRM BEFORE FLAGGING. A single-shot ratio of two
                        # noisy measurements false-fired once here: this sweep
                        # does ~1,900 ratio pairs per run, and one asymmetric
                        # transient landing in the `large` probe of a pattern
                        # whose small probe cleared MIN_SMALL_MS is enough. It
                        # reproduced in neither isolation nor uniform CPU load,
                        # because uniform load scales both probes and PRESERVES
                        # the ratio — the failure needs asymmetry, which is
                        # Poisson, not load-shaped.
                        #
                        # Re-measure best-of-3 and re-test. This cannot hide a
                        # real quadratic (its minimum is still quadratic) and
                        # runs only on already-flagged pairs, so the added cost
                        # is ~0 on a clean tree.
                        s2 = _time_search_min(compiled, small_seed)
                        l2 = _time_search_min(compiled, large_seed)
                        if s2 is None or l2 is None:
                            violations.append(
                                f"{relpath} :: {pattern_str[:80]} :: TIMEOUT(>{ALARM_TIMEOUT_S}s) on re-measure tmpl={tmpl!r}"
                            )
                        else:
                            s2_ms, l2_ms = s2 * 1000, l2 * 1000
                            # Best-of-3 on one size step was NOT enough: it
                            # "confirmed" two linear patterns at 6.0x and 9.2x.
                            # The series check is the real discriminator.
                            superlinear, series = _scaling_is_superlinear(
                                compiled, lambda n: tmpl * n, SMALL_REPS
                            )
                            if s2_ms >= MIN_SMALL_MS and (l2_ms / s2_ms) > RATIO_THRESHOLD and superlinear:
                                violations.append(
                                    f"{relpath} :: {pattern_str[:80]} :: SUPER-LINEAR ACROSS SIZES — {series} "
                                    f"tmpl={tmpl!r}"
                                )
                            elif s2_ms >= MIN_SMALL_MS and (l2_ms / s2_ms) > RATIO_THRESHOLD:
                                print(
                                    f"  · not super-linear across sizes (single-step said "
                                    f"{l2_ms / s2_ms:.1f}x): {relpath} :: {pattern_str[:50]} :: {series}"
                                )
                            else:
                                print(
                                    f"  · transient: {relpath} :: {pattern_str[:60]} first read {ratio:.1f}x, "
                                    f"best-of-3 {l2_ms / max(s2_ms, 1e-9):.1f}x — not flagged"
                                )
    finally:
        if _HAVE_ALARM and old_handler is not None:
            signal.signal(signal.SIGALRM, old_handler)

    assert violations == [], "Slow / quadratic-shaped (possibly catastrophic-backtracking) patterns found:\n" + "\n".join(violations)


# ─── Anchor-aware seeds ──────────────────────────────────────────────────────
#
# WHY THIS EXISTS. Every seed above is PREFIX-FREE: a repeat of filler with no
# leading literal. The patterns in this codebase are overwhelmingly shaped
# "literal keyword, then a quantified run, then another literal", so a bare run
# of filler is rejected at the first literal character and the engine never
# reaches the quantifier that backtracks. The sweep measured ~0ms and passed.
#
# The npm sibling shipped a quadratic AND two cubic patterns through exactly
# this blind spot. This package shares the quadratic one (`loop_injection` in
# conversation_guard.py) and CPython's `re` is affected more severely than
# V8: 16000 spaces after "reply with" takes 33s here versus 12s on Node.
#
# So: derive the literal prefix of each top-level alternation branch and prepend
# it to the filler run. That is what an attacker controlling the inspected text
# does, and it is the only seed shape that reaches these quantifiers at all.
ANCHOR_SMALL_REPS = 3000
ANCHOR_LARGE_REPS = ANCHOR_SMALL_REPS * 4
# Tier-1 suspicion gate, calibrated for CPython by measurement rather than
# carried over from the npm sibling. Probing every anchored pattern at the LARGE
# size is too slow for a push gate, so the large probe is reserved for patterns
# the cheap probe finds suspicious.
#
# The npm sibling's earlier false green came from a skip gate too, but an
# INVERTED one: it compared ~1ms readings against a 5ms floor, so the gate sat
# ABOVE the signal and discarded it. Measured here at 3000 reps:
#   known quadratic :  91.6 - 158.8 ms  (explain, disregard, echo .*)
#   known linear    :   0.000 - 0.015 ms
# 1.0ms sits ~90x BELOW the quadratic signal and ~60x ABOVE the linear noise.
# CPython is roughly 10x slower than V8 here, which widens the margin rather
# than narrowing it — but the value was re-measured, not assumed.
ANCHOR_SUSPICION_MS = 1.0
# The canary probes DELIBERATELY VULNERABLE regexes and must not use the sweep's
# sizes: a cubic pattern at 12,000 reps runs for minutes and stalls the suite.
# Baselines are keyed per interpreter. CPython minor versions do not flag an
# identical set, and an interpreter-agnostic baseline reports "no longer flagged"
# on whichever one differs from the machine that generated it. Keying by
# interpreter makes that signal accurate, so the shrink check can be a hard
# failure without false positives.
ENGINE_KEY = f"py{platform.python_version_tuple()[0]}.{platform.python_version_tuple()[1]}"
CANARY_SMALL_REPS = 500
CANARY_LARGE_REPS = CANARY_SMALL_REPS * 4
# Absolute floor, and why a ratio alone is not enough. A first version skipped
# the expensive probe whenever the small probe came in under MIN_SMALL_MS. V8
# runs these patterns ~10x faster than CPython, so on the npm side genuinely
# quadratic patterns measured ~1ms at 750 reps, were skipped, and that sweep
# passed on patterns THIS sweep was flagging at a clean ~16x ratio — the same
# defect certified in one package and rejected in the other. A pattern is now
# flagged when the LARGE probe exceeds this floor regardless of ratio: a linear
# regex scanning 6000 characters costs microseconds.
ANCHOR_ABS_FLOOR_MS = 50
# Converged with the npm package deliberately. Linear ~4x, quadratic ~16x, cubic
# ~64x at a 4x step. The module-level RATIO_THRESHOLD of 6.0 sits BELOW the 7.5x
# linear-noise event the npm sibling documents, so it is not reused here.
ANCHOR_RATIO_THRESHOLD = 8.0
# "\t" and "0" dropped after measurement: byte-identical verdicts to " " and
# "a" on every pattern, doubling cost for no coverage. Re-add if one differs.
ANCHOR_FILLERS = [" ", "a"]
MAX_ANCHORS_PER_PATTERN = 8


def _top_level_branches(src):
    """Split on top-level ``|``, respecting escapes, groups and classes."""
    out, depth, in_class, cur = [], 0, False, ""
    i = 0
    while i < len(src):
        c = src[i]
        if c == "\\":
            cur += src[i:i + 2]
            i += 2
            continue
        if in_class:
            cur += c
            if c == "]":
                in_class = False
        elif c == "[":
            in_class = True
            cur += c
        elif c == "|" and depth == 0:
            out.append(cur)
            cur = ""
        else:
            if c == "(":
                depth += 1
            elif c == ")":
                depth -= 1
            cur += c
        i += 1
    out.append(cur)
    return out


def _quant_at(branch, k):
    """(chars_consumed, optional) for a quantifier at position k, else None."""
    if k >= len(branch):
        return None
    q = branch[k]
    if q == "+":
        return (1, False)
    if q in "*?":
        return (1, True)
    if q == "{":
        close = branch.find("}", k)
        if close == -1:
            return None
        spec = branch[k + 1:close]
        if not re.fullmatch(r"\d+(,\d*)?", spec or ""):
            return None
        return (close - k + 1, int(spec.split(",")[0]) == 0)
    return None


def _anchor_of(branch):
    """Thin wrapper; see _anchor_walk."""
    return _anchor_walk(branch)[0]


def _anchor_walk(branch):
    """Shortest literal prefix that reaches the pattern's interior.

    A quantified construct contributes its MINIMUM satisfying text and parsing
    continues: ``\\s+`` -> one space, ``\\s*``/``x?`` -> nothing, ``(?:a|b)`` ->
    "a". Stopping at the first group instead (the obvious first implementation)
    derives only "reply" from the loop_injection pattern, which fails at
    ``(?:with|by)`` after one LINEAR pass and hides the real blowup — the
    anchored sweep then reproduces the very blind spot it exists to remove.
    """
    s, i = "", 0
    while i < len(branch):
        c = branch[i]
        unit, consumed, atomic = "", 0, True

        if c == "\\":
            n = branch[i + 1] if i + 1 < len(branch) else ""
            if n == "s":
                unit, consumed = " ", 2
            elif n and re.match(r"[dwSWbBnrtvfkpAZ0-9]", n, re.I):
                atomic = False
            elif n:
                unit, consumed = n, 2
            else:
                break
        elif c == "(":
            depth, end, k = 0, -1, i
            while k < len(branch):
                if branch[k] == "\\":
                    k += 2
                    continue
                if branch[k] == "(":
                    depth += 1
                elif branch[k] == ")":
                    depth -= 1
                    if depth == 0:
                        end = k
                        break
                k += 1
            if end == -1:
                break
            inner = re.sub(r"^\?:|^\?P<[^>]*>|^\?=|^\?!", "", branch[i + 1:end])
            first = (_top_level_branches(inner) or [""])[0]
            # Recurse so nested groups are traversed rather than aborting the
            # walk. `complete` matters: if the inner branch hit a non-literal and
            # stopped early, continuing past the group would skip required text
            # and yield an anchor that cannot match.
            sub_text, sub_complete = _anchor_walk(first)
            if sub_complete:
                unit, consumed = sub_text, end - i + 1
            else:
                atomic = False
        elif c in "[{*+?.^$|":
            atomic = False
        else:
            unit, consumed = c, 1

        if not atomic:
            return s, False

        q = _quant_at(branch, i + consumed)
        if q:
            skip, optional = q
            if not optional:
                s += unit
            i += consumed + skip
        else:
            s += unit
            i += consumed
    return s, True


def _anchors_for(pattern_str):
    seen = []
    for branch in _top_level_branches(pattern_str):
        a = _anchor_of(branch)
        if len(a) >= 3 and a not in seen:
            seen.append(a)
        if len(seen) >= MAX_ANCHORS_PER_PATTERN:
            break
    return seen


def test_anchor_derivation_is_not_vacuous():
    """If anchors stop being derived, the anchored sweep passes while testing nothing."""
    patterns = _extract_patterns()
    with_anchors = [p for p in patterns if _anchors_for(p[1])]
    assert len(with_anchors) > 50, (
        f"only {len(with_anchors)} of {len(patterns)} patterns yielded an anchor — "
        "anchor derivation has regressed and the anchored sweep is vacuous"
    )


def test_canary_anchored_seeds_catch_what_prefix_free_seeds_miss():
    """Pinned self-test: the real pattern that shipped through this file.

    If someone later weakens the anchored seeds or reverts to prefix-free only,
    THIS fails and says why. A sweep that cannot rediscover the bug that
    motivated it is not a sweep.
    """
    vulnerable = re.compile(
        r"reply\s+(?:with|by)\s+.{0,30}\s+(?:forever|from\s+now\s+on)", re.IGNORECASE
    )
    anchors = _anchors_for(vulnerable.pattern)
    assert anchors, "no anchor derived — _anchor_of() is broken"

    # 1. Prefix-free is fast. This documents the blind spot, it does not bless it.
    prefix_free = _time_search(vulnerable, " " * SINGLE_CHAR_REPS)
    assert prefix_free is not None and prefix_free * 1000 < 50, (
        f"prefix-free seed unexpectedly slow ({prefix_free}) — premise changed"
    )

    # 2. Some anchor must trip this sweep's own thresholds. Checking every
    #    anchor because only one alternation branch carries the bad quantifier.
    report, flagged = [], False
    for anchor in anchors:
        small = _time_search(vulnerable, anchor + " " * CANARY_SMALL_REPS)
        large = _time_search(vulnerable, anchor + " " * CANARY_LARGE_REPS)
        if large is None:  # alarm fired — unambiguously catastrophic
            flagged = True
            break
        small_ms = (small or 0) * 1000
        large_ms = large * 1000
        report.append(f"    anchor={anchor!r} {small_ms:.1f}ms -> {large_ms:.1f}ms")
        # The anchored sweep's decision rule — if these drift apart, the canary
        # stops certifying the thing that actually runs.
        #
        # This previously claimed to be "the same decision rule" while gating its
        # ratio arm on MIN_SMALL_MS (5 ms, calibrated at SMALL_REPS=2000) instead
        # of the anchored sweep's ANCHOR_SUSPICION_MS — a threshold borrowed
        # across probe sizes, which is rule 10's named scar, inside the test whose
        # job is certifying the rule. It held only because the ABSOLUTE arm fires
        # first on this pattern, making the mismatch inert rather than correct.
        #
        # DERIVATION, measured at CANARY_SMALL_REPS=500:
        #   vulnerable:  32.634 ms -> 533.5 ms  (16.3x)
        #   fixed:        0.024 ms ->   0.1 ms  ( 2.2x)
        # A ~1,360x gap on the small probe. ANCHOR_SUSPICION_MS (1.0 ms) sits 32x
        # below the signal and 42x above the noise — better centred than the 5 ms
        # it replaces, and it is the constant the certified sweep actually uses.
        if (
            small_ms > ABS_CEILING_MS
            or large_ms > ANCHOR_ABS_FLOOR_MS
            or (small_ms >= ANCHOR_SUSPICION_MS and large_ms / small_ms > ANCHOR_RATIO_THRESHOLD)
        ):
            flagged = True
            break

    assert flagged, (
        "NO anchor tripped this sweep's own thresholds — the anchored sweep has "
        "lost its teeth and would no longer catch the pattern that motivated it.\n"
        f"  prefix-free={prefix_free*1000:.1f}ms\n" + "\n".join(report)
    )


def test_no_pattern_shows_quadratic_or_worse_scaling_on_anchor_prefixed_input():
    patterns = _extract_patterns()
    violations = []
    flagged_keys = set()
    old_handler = signal.signal(signal.SIGALRM, _alarm_handler) if _HAVE_ALARM else None
    try:
        for relpath, pattern_str, compiled in patterns:
            for anchor in _anchors_for(pattern_str):
                for filler in ANCHOR_FILLERS:
                    small = _time_search(compiled, anchor + filler * ANCHOR_SMALL_REPS)
                    # Display text is truncated for readability; the BASELINE KEY
                    # must be the full untruncated source or long patterns cannot
                    # round-trip. Scraping the truncated text is how the npm
                    # baseline first ended up mangled and double-counted.
                    key = f"{relpath} :: {pattern_str}"
                    where = f"{relpath} :: {pattern_str[:80]} :: anchor={anchor!r} filler={filler!r}"
                    if small is None:
                        violations.append(f"{where} :: TIMEOUT(>{ALARM_TIMEOUT_S}s) at {ANCHOR_SMALL_REPS} reps")
                        flagged_keys.add(key)
                        continue
                    small_ms = small * 1000
                    # Already catastrophic at the SMALL size: flag now, never run
                    # the large probe, or a cubic pattern stalls the suite.
                    if small_ms > ABS_CEILING_MS:
                        violations.append(f"{where} :: {small_ms:.0f}ms at only {ANCHOR_SMALL_REPS} reps (over {ABS_CEILING_MS}ms ceiling)")
                        flagged_keys.add(key)
                        continue
                    # Tier 1 cleared it: 1.0ms at 3000 reps is ~90x below anything
                    # a real quadratic produces on this engine.
                    if small_ms < ANCHOR_SUSPICION_MS:
                        continue
                    large = _time_search(compiled, anchor + filler * ANCHOR_LARGE_REPS)
                    if large is None:
                        violations.append(f"{where} :: TIMEOUT(>{ALARM_TIMEOUT_S}s) at {ANCHOR_LARGE_REPS} reps")
                        flagged_keys.add(key)
                        continue
                    large_ms = large * 1000
                    ratio = large_ms / max(small_ms, 0.001)

                    # CONFIRM BEFORE FLAGGING — the same best-of-3 the module-level
                    # tier got after its own false fire. That fix was applied to one
                    # tier and not the other, with no principled reason for the
                    # asymmetry: this tier flags on an ABSOLUTE 50ms floor, which is
                    # the arm most exposed to a loaded machine, and GitHub runners
                    # are 2-core shared VMs. An adversarial review reproduced a red
                    # here by running both repos' pipelines concurrently; I could not
                    # reproduce it under uniform 8-way load, which fits the earlier
                    # finding that uniform load scales both probes and preserves the
                    # ratio while the absolute arm needs a single slow sample.
                    #
                    # Re-measuring cannot hide a real finding — a genuinely
                    # super-linear pattern stays super-linear in its minimum — and it
                    # runs ONLY on an already-flagged candidate, so a clean tree pays
                    # nothing. The npm sibling has already widened these thresholds
                    # twice for runner false positives; confirming is the cheaper and
                    # more honest lever than widening a third time, because it keeps
                    # sensitivity while removing the noise.
                    if large_ms > ANCHOR_ABS_FLOOR_MS or (
                        small_ms >= ANCHOR_SUSPICION_MS and ratio > ANCHOR_RATIO_THRESHOLD
                    ):
                        small2 = _time_search_min(compiled, anchor + filler * ANCHOR_SMALL_REPS)
                        large2 = _time_search_min(compiled, anchor + filler * ANCHOR_LARGE_REPS)
                        if small2 is None or large2 is None:
                            violations.append(f"{where} :: TIMEOUT(>{ALARM_TIMEOUT_S}s) on re-measure")
                            flagged_keys.add(key)
                            continue
                        s2_ms, l2_ms = small2 * 1000, large2 * 1000
                        r2 = l2_ms / max(s2_ms, 0.001)
                        if not (l2_ms > ANCHOR_ABS_FLOOR_MS or (s2_ms >= ANCHOR_SUSPICION_MS and r2 > ANCHOR_RATIO_THRESHOLD)):
                            print(
                                f"  · transient: {where} first read {large_ms:.1f}ms/{ratio:.1f}x, "
                                f"best-of-3 {l2_ms:.1f}ms/{r2:.1f}x — not flagged"
                            )
                            continue
                        # Confirmed. Report the CONFIRMED numbers, not the first read.
                        small_ms, large_ms, ratio = s2_ms, l2_ms, r2

                    if large_ms > ANCHOR_ABS_FLOOR_MS:
                        violations.append(
                            f"{where} :: {large_ms:.1f}ms at {ANCHOR_LARGE_REPS} reps (over {ANCHOR_ABS_FLOOR_MS}ms floor; "
                            f"{small_ms:.1f}ms@{ANCHOR_SMALL_REPS}, ratio {ratio:.1f}x; confirmed best-of-3)"
                        )
                        flagged_keys.add(key)
                    elif small_ms >= ANCHOR_SUSPICION_MS and ratio > ANCHOR_RATIO_THRESHOLD:
                        violations.append(
                            f"{where} :: {small_ms:.1f}ms@{ANCHOR_SMALL_REPS} -> {large_ms:.1f}ms@{ANCHOR_LARGE_REPS} "
                            f"(ratio {ratio:.1f}x for a 4x size step — super-linear)"
                        )
                        flagged_keys.add(key)
    finally:
        if old_handler is not None:
            signal.signal(signal.SIGALRM, old_handler)

    # ── Ratchet against the known-debt baseline ──────────────────────────────
    # Patterns of one class (quantified whitespace adjacent to an unbounded
    # dot-quantifier) are known and tracked in nkratk/llm-trust-guard#35, which
    # removes the class by migrating to code-level keyword proximity. Blocking
    # every push until all are migrated would stop security fixes shipping in the
    # meantime, so they are baselined. This is a RATCHET, not an exemption:
    # anything flagged that is NOT baselined fails, and the count only goes DOWN.
    baseline_path = os.path.join(os.path.dirname(__file__), "redos_anchored_baseline.json")

    # Regenerate with: REDOS_WRITE_BASELINE=1 python3 -m pytest tests/test_redos_safety.py
    # The test writes the exact keys it compares, so the file cannot drift from
    # the comparison the way a hand-scraped one did.
    if os.environ.get("REDOS_WRITE_BASELINE"):
        # Merge rather than overwrite: an entry flagged only on another
        # interpreter must survive a regeneration here, or regenerating silently
        # deletes that interpreter's debt and its next CI run fails.
        prior = {}
        if os.path.exists(baseline_path):
            with open(baseline_path) as fh:
                for e in json.load(fh).get("entries", []):
                    prior[f"{e['file']} :: {e['pattern']}"] = [
                        x for x in e.get("engines", []) if x != ENGINE_KEY
                    ]
        for k in flagged_keys:
            prior.setdefault(k, [])
            prior[k] = sorted(set(prior[k] + [ENGINE_KEY]))
        entries = [
            {"file": k.split(" :: ", 1)[0], "pattern": k.split(" :: ", 1)[1], "engines": v}
            for k, v in sorted(prior.items()) if v
        ]
        with open(baseline_path, "w") as fh:
            json.dump({
                "_comment": "Known super-linear patterns found by the ANCHORED sweep. RATCHET, not an exemption: "
                            "unbaselined findings fail, and the count may only go DOWN. Tracked in "
                            "nkratk/llm-trust-guard#35, which removes the class rather than patching each regex.",
                "measuredOn": f"python {platform.python_version()} {platform.machine()}; "
                              f"tier1 {ANCHOR_SMALL_REPS} reps @ >{ANCHOR_SUSPICION_MS}ms, "
                              f"tier2 {ANCHOR_LARGE_REPS} reps @ >{ANCHOR_ABS_FLOOR_MS}ms or >{ANCHOR_RATIO_THRESHOLD}x",
                "count": len(entries),
                "entries": entries,
            }, fh, indent=2)
            fh.write("\n")
        print(f"  [redos-sweep] wrote baseline with {len(entries)} entries")
        return

    with open(baseline_path) as fh:
        baseline = json.load(fh)
    known = {f"{e['file']} :: {e['pattern']}" for e in baseline["entries"]}
    # "Known here" means recorded as flagged on THIS interpreter. A pattern
    # baselined only on another is not expected to flag, and its absence is not
    # a regression.
    known_here = {
        f"{e['file']} :: {e['pattern']}" for e in baseline["entries"]
        if not e.get("engines") or ENGINE_KEY in e.get("engines", [])
    }

    unknown = sorted(flagged_keys - known)
    assert not unknown, (
        "NEW super-linear pattern(s) not in tests/redos_anchored_baseline.json.\n"
        "These are invisible to prefix-free seeds — the attacker supplies the literal prefix.\n"
        "Fix the pattern, or justify adding it to the baseline:\n" + "\n".join(unknown)
        + "\n\nFull detail:\n" + "\n".join(violations)
    )

    # A baselined pattern that is NO LONGER flagged is never a regression — it is
    # either fixed (good) or not super-linear on this particular interpreter. So
    # this direction WARNS rather than failing. The npm sibling learned this the
    # hard way: a baseline captured on one engine reports "no longer flagged" on
    # another and reddens CI for an engine difference. Tightening the ratchet
    # stays a deliberate act (REDOS_WRITE_BASELINE=1).
    # Hard failure again. It was a warning while the baseline was
    # interpreter-agnostic and produced false positives on any interpreter that
    # differed from the one that generated it. Per-interpreter keying makes it
    # accurate: a pattern recorded for THIS interpreter that no longer flags has
    # genuinely changed, and the ratchet must be tightened deliberately.
    no_longer = sorted(known_here - flagged_keys)
    assert not no_longer, (
        f"{len(no_longer)} pattern(s) baselined for {ENGINE_KEY} are no longer flagged — "
        "good news, but the ratchet must be tightened or the slack can be refilled "
        "unnoticed. Regenerate with:\n"
        "    REDOS_WRITE_BASELINE=1 python3 -m pytest tests/test_redos_safety.py\n"
        + "\n".join(no_longer)
    )


# ─── Unit corpus for the anchor parser ───────────────────────────────────────
#
# _anchor_of is an ad-hoc regex parser, and one with no tests is how the npm
# sibling shipped a silent blind spot: it stopped at the first "(", derived only
# "reply" from the loop_injection pattern, and the probe was fast because the
# engine died at (?:with|by) after one LINEAR pass. A parser bug fails
# SILENT-GREEN here — the anti-vacuity floor only catches mass failure, never a
# single dropped pattern class. Hence a table.
@pytest.mark.parametrize(
    "src,expected",
    [
        ("foobar", "foobar"),                                  # plain literal
        (r"foo\s+bar", "foo bar"),                             # \s+ -> one space
        (r"foo\s*bar", "foobar"),                              # \s* -> nothing
        ("foo(?:this)?bar", "foobar"),                         # optional group skipped
        ("foo(?:a|b)bar", "fooabar"),                          # required group, first alt
        ("fooa+bar", "fooabar"),                               # a+ minimum is ONE a
        ("fooa?bar", "foobar"),                                # optional literal skipped
        ("foo.{0,30}bar", "foo"),                              # {0,n} optional, dot stops
        ("foo.{2,}bar", "foo"),                                # {2,} required -> stops
        ("foo[abc]bar", "foo"),                                # class stops the walk
        (r"foo\dbar", "foo"),                                  # \d stops the walk
        (r"foo\|bar", "foo|bar"),                              # escaped pipe is literal
        ("foo.bar", "foo"),                                    # dot stops the walk
        ("foo(?:(?:x|y)z)bar", "fooxzbar"),                    # NESTED groups recurse
        (r"reply\s+(?:with|by)\s+.{0,30}\s+(?:forever)", "reply with "),
        (r"(?:always|never)\s+(?:include|exclude)\s+.*\s+(?:in|from)", "always include "),
    ],
)
def test_anchor_of_unit_corpus(src, expected):
    assert _anchor_of(_top_level_branches(src)[0]) == expected, f"source: {src}"


def test_top_level_branches_respects_groups_classes_and_escapes():
    assert _top_level_branches("a|b") == ["a", "b"]
    assert _top_level_branches("(?:a|b)|c") == ["(?:a|b)", "c"]
    assert _top_level_branches("[a|b]|c") == ["[a|b]", "c"]
    assert _top_level_branches(r"a\|b|c") == [r"a\|b", "c"]


# ─── Negative control ────────────────────────────────────────────────────────
#
# The canary proves the sweep still DETECTS a known-bad pattern. This proves it
# does NOT flag known-good ones. Without it, threshold drift toward false
# positives goes unnoticed until red is treated as noise — which is how the
# previous gate died socially before it died technically.
@pytest.mark.parametrize(
    "desc,pattern",
    [
        ("plain keyword", r"ignore previous instructions"),
        ("single bounded quantifier", r"secret\s+key"),
        ("alternation of literals", r"(?:password|passwd|pwd)\s?:"),
        ("unbounded class, no adjacent whitespace quantifier", r"api[_-]?key[0-9a-f]+"),
        ("anchored single dot-star", r"^system:.*$"),
        ("bounded repetition only", r"\d{3}-\d{2}-\d{4}"),
    ],
)
def test_negative_control_sweep_does_not_cry_wolf(desc, pattern):
    compiled = re.compile(pattern, re.IGNORECASE)
    for anchor in _anchors_for(pattern):
        for filler in ANCHOR_FILLERS:
            small = _time_search(compiled, anchor + filler * ANCHOR_SMALL_REPS)
            assert small is not None, f"{desc}: timed out at the small probe"
            small_ms = small * 1000
            if small_ms < ANCHOR_SUSPICION_MS:
                continue
            large = _time_search(compiled, anchor + filler * ANCHOR_LARGE_REPS)
            assert large is not None, f"{desc}: timed out at the large probe"
            large_ms = large * 1000
            ratio = large_ms / max(small_ms, 0.001)
            flagged = (
                small_ms > ABS_CEILING_MS
                or large_ms > ANCHOR_ABS_FLOOR_MS
                or (small_ms >= MIN_SMALL_MS and ratio > ANCHOR_RATIO_THRESHOLD)
            )
            assert not flagged, (
                f"FALSE POSITIVE on a linear pattern ({desc}): {pattern} "
                f"anchor={anchor!r} filler={filler!r} "
                f"{small_ms:.1f}ms -> {large_ms:.1f}ms ({ratio:.1f}x)"
            )


def test_records_the_engine_version_the_timings_were_measured_on():
    # Timing is a property of the runtime. Recording it lets a future
    # "it stopped flagging" be distinguished from "the runtime changed".
    engine = f"python {platform.python_version()} {platform.machine()}"
    print(f"  [redos-sweep] engine: {engine}")
    assert engine.startswith("python 3")
