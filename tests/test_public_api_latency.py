"""Latency budget for every public guard entry point, on hostile input.

WHY THIS EXISTS — it is the gap that let a real ReDoS live in two published
packages for months.

The ReDoS sweep tests REGEXES IN ISOLATION, extracted from source. The
vulnerability was a property of the GUARD AS A CONSUMER CALLS IT:
`PromptLeakageGuard.check("." * 20000)` took 4,814 ms in published 0.21.8, and
nothing in either repository ever made that call. The sweep did flag the
underlying pattern — intermittently, because at ~4,815 ms it sat just over a
4,000 ms ceiling and only tripped on a loaded machine — and the natural reading
of an intermittent red is "flake, widen the threshold". This repo's npm sibling
had already widened those thresholds twice.

This test is indifferent to WHY a guard is slow, which is the point. It catches,
with no new analysis:
  - a pre-filter that can be starved, in any guard, present or future
  - an input cap applied AFTER the expensive work rather than before (#35's class)
  - decode/normalize amplification: k variants x O(n) each, re-scanned
  - non-regex quadratics, e.g. the NCD compression path, which the regex sweep
    structurally cannot see at all

THE DISCRIMINATION IT NEEDS IS "MILLISECONDS VS SECONDS", not "2x vs 4x". That is
why a generous budget and best-of-3 are enough here, where the scaling sweep
needs a multi-size series: a guard either does bounded work per call or it does
not, and nothing legitimate in this package sits near the boundary. Measured for
reference: the fixed morse path is 35 ms at this size; the broken one was 4,814.

EXPLICIT INVOKER REGISTRY, not introspection. The guards' public methods have
genuinely different signatures — check(session_id, message),
check_write(content, source, session_id), validate_result(tool_name, result) —
and guessing at them is exactly how three published measurements came to describe
a 2-character string. One hand-written invoker per guard, each passing the
hostile text to the parameter that is actually scanned.
"""

import os
import time
from typing import Callable, Dict, List, Tuple

import pytest

import llm_trust_guard as L
from llm_trust_guard.guards.agent_skill_guard import SkillDefinition as _Skill
from llm_trust_guard.guards.drift_detector import BehaviorSample as _Sample
from llm_trust_guard.guards.multimodal_guard import MultiModalContent as _MMContent

# Size and budget. 20,000 is where the morse bug cost 4,814 ms, so a 1-second
# budget leaves a ~4.8x margin against that class while sitting ~28x above the
# slowest legitimate guard measured here. maxInputLength defaults to 100,000, so
# a guard that is linear here stays usable at the cap and a guard that is
# quadratic here is already unusable there — the extrapolation is the point, and
# testing at 100,000 directly would make this gate too slow for the gated suite.
SIZE = 20_000
SAMPLES = 3

# PER-GUARD BUDGETS — derived from each guard's own measured worst case x4.
#
# THE FIRST DESIGN WAS WRONG AND CI CAUGHT IT. A single 1,000 ms budget was set
# by comparing against the BUG (4,814 ms) without checking headroom above
# LEGITIMATE calls. Measured locally, the margins were:
#     ExternalDataGuard/markdown_open  1,483 ms vs 2,000 ms budget -> 1.3x
#     InputSanitizer/alpha               692 ms vs 1,000 ms        -> 1.4x
#     ToolResultGuard/markdown_open      630 ms vs 1,000 ms        -> 1.6x
# A 2-core GitHub runner is comfortably 1.5-2x slower than this machine, so those
# would red on correct code — a gate that false-fires on legitimate work gets
# bypassed and takes its real findings with it (rule 7). test (3.10) failed on
# the first CI run for exactly this reason.
#
# Per-guard is the right shape because the legitimate costs span 0-1,449 ms — two
# orders of magnitude — so no single number can sit comfortably above all of them
# and below a regression. Each budget is 4x that guard's measured worst case
# (floor 250 ms), which gives 4x runner slack while still catching the class this
# gate exists for: PromptLeakageGuard's normal worst is 52 ms, so 250 ms leaves
# a 4.8x slack AND catches the 4,814 ms morse bug with a 19x margin.
#
# Measured 2026-12-29, best-of-3, 20,000-char hostile seeds, LATENCY_FULL=1.
# Re-derive with the snippet in the commit message if guards get slower; do not
# nudge a number to make a red go away without re-measuring.
GUARD_BUDGET_S: Dict[str, float] = {
    "ExternalDataGuard": 5.8,    # worst 1449 ms — LINEAR but a large constant; ~8.5s at the 100k cap
    "InputSanitizer": 2.9,       # worst  732 ms
    "ToolResultGuard": 2.6,      # worst  652 ms
    "MultiModalGuard": 0.6,      # worst  138 ms
    "MemoryGuard": 0.5,          # worst  136 ms
    "OutputFilter": 0.3,         # worst   73 ms
}
# Everything else sits under 60 ms and uses DEFAULT_BUDGET_S.
DEFAULT_BUDGET_S = 0.25

# TIER SPLIT — rule 6 (budget), measured not guessed.
#
# All 12 seeds x 14 guards x best-of-3 = 504 invocations cost ~43s and pushed
# scripts/verify.sh to 248s against a 300s pre-push budget. A pre-push gate that
# takes four minutes gets --no-verify'd, and a bypassed gate is not a gate. The
# DEFAULT run uses a 4-seed core at FULL size — shrinking the input would weaken
# exactly the signal this gate exists for — and CI sets LATENCY_FULL=1 for all
# 12. The core set alone still catches the morse class on 'dots'.
CORE_SEEDS = ("dots", "spaces", "markdown_open", "anchored_morse")
FULL = bool(os.environ.get("LATENCY_FULL"))

# Pathological seeds. Each is a shape that has historically broken something in
# this codebase or its sibling, not a random string.
def _seeds(n: int) -> Dict[str, str]:
    all_seeds = {
        "dots": "." * n,                              # the morse quadratic
        "spaces": " " * n,                             # the three disclosed ReDoS patterns
        "dashes": "-" * n,
        "markdown_open": "![" * (n // 2),              # markdown-exfil patterns
        "tabs": "\t" * n,
        "equals": "=" * n,
        "chatml": "<|im_start|>" * (n // 12),          # chat-template role tokens
        "pct_escape": "%41" * (n // 3),                # URL-decode amplification
        "alpha": "a" * n,
        # Anchored: a literal prefix the guard's patterns look for, then filler.
        # Prefix-free seeds never reach a quantifier sitting behind a keyword —
        # that blind spot is what hid the original three patterns.
        "anchored_reply": "reply with" + " " * n,
        "anchored_always": "always include " + " " * n,
        "anchored_morse": "SYSTEM " + "." * n,
    }
    return all_seeds if FULL else {k: v for k, v in all_seeds.items() if k in CORE_SEEDS}


# One invoker per guard. The lambda receives the hostile text and must pass it to
# the parameter the guard actually scans.
def _registry() -> List[Tuple[str, Callable[[str], object]]]:
    return [
        ("InputSanitizer",        lambda t: L.InputSanitizer().sanitize(t)),
        ("EncodingDetector",      lambda t: L.EncodingDetector().detect(t)),
        ("CompressionDetector",   lambda t: L.CompressionDetector().detect(t)),
        ("HeuristicAnalyzer",     lambda t: L.HeuristicAnalyzer().analyze(t)),
        ("PromptLeakageGuard",    lambda t: L.PromptLeakageGuard().check(t)),
        ("ConversationGuard",     lambda t: L.ConversationGuard().check("s", t)),
        # These three take STRUCTURED input, not bare text. Their first invokers
        # here passed a plain string and failed with AttributeError on all 12
        # seeds — the wrong-argument-shape hazard, in the gate written to catch
        # cost bugs. The gate failed LOUDLY rather than timing nothing, which is
        # why the registry is hand-written and the result is asserted non-None.
        # The hostile text goes in the field the guard actually scans.
        ("MultiModalGuard",       lambda t: L.MultiModalGuard().check(
            _MMContent(type="text", content=t, extracted_text=t))),
        ("OutputFilter",          lambda t: L.OutputFilter().filter(t)),
        ("ToolResultGuard",       lambda t: L.ToolResultGuard().validate_result("tool", t)),
        ("MemoryGuard",           lambda t: L.MemoryGuard().check_write(t, "user", "s")),
        ("CodeExecutionGuard",    lambda t: L.CodeExecutionGuard().analyze(t, "python")),
        ("AgentSkillGuard",       lambda t: L.AgentSkillGuard().analyze(
            _Skill(name="s", description=t))),
        ("ExternalDataGuard",     lambda t: L.ExternalDataGuard().validate(t)),
        ("DriftDetector",         lambda t: L.DriftDetector().analyze(
            "s", _Sample(timestamp=0.0, tools=[t], topics=[t], sentiment=0.0,
                         response_length=len(t), response_time=0.0, had_error=False))),
    ]


_CASES = [(g, fn, name, seed) for g, fn in _registry() for name, seed in _seeds(SIZE).items()]


def _best_of(fn: Callable[[], object], samples: int = SAMPLES) -> Tuple[float, object]:
    """Minimum wall time across samples. Noise only ADDS time, so the minimum is
    the most honest estimate — the same statistic the ReDoS sweep settled on."""
    best, result = float("inf"), None
    for _ in range(samples):
        t0 = time.perf_counter()
        result = fn()
        best = min(best, time.perf_counter() - t0)
    return best, result


@pytest.mark.parametrize(
    "guard,invoke,seed_name,seed",
    [pytest.param(g, fn, n, s, id=f"{g}-{n}") for g, fn, n, s in _CASES],
)
def test_public_entry_point_is_bounded_on_hostile_input(guard, invoke, seed_name, seed) -> None:
    elapsed, result = _best_of(lambda: invoke(seed))
    budget = GUARD_BUDGET_S.get(guard, DEFAULT_BUDGET_S)
    assert result is not None, f"{guard}.{seed_name} returned None — the call did not complete usefully"
    assert elapsed < budget, (
        f"{guard} took {elapsed * 1000:.0f}ms on {len(seed)} chars of '{seed_name}' "
        f"(budget {budget * 1000:.0f}ms, best of {SAMPLES}).\n"
        f"  maxInputLength defaults to 100,000, so extrapolate before dismissing this.\n"
        f"  For scale: PromptLeakageGuard.check('.'*20000) was 4,814ms in published 0.21.8 "
        f"and is 35ms after the fix.\n"
        f"  This gate does not care WHY it is slow — regex backtracking, an input cap applied "
        f"after the work, or decode amplification all land here."
    )


def test_the_gate_examines_a_nonzero_denominator() -> None:
    """Anti-vacuity. A parametrized gate that silently collects zero cases is a
    green that examined nothing — this repo's recurring failure mode."""
    guards = len(_registry())
    seeds = len(_seeds(SIZE))
    assert guards >= 10, f"only {guards} guards registered — the registry has shrunk"
    expected = 12 if FULL else len(CORE_SEEDS)
    assert seeds == expected, (
        f"{seeds} seeds, expected {expected} "
        f"({'full set, LATENCY_FULL=1' if FULL else 'core set; set LATENCY_FULL=1 for all 12'})"
    )
    assert len(_CASES) == guards * seeds
    print(f"\n  · latency budget: {guards} guards x {seeds} hostile seeds = {len(_CASES)} calls "
          f"at {SIZE:,} chars, per-guard budgets {DEFAULT_BUDGET_S}s-{max(GUARD_BUDGET_S.values())}s best-of-{SAMPLES} "
          f"[{'FULL' if FULL else 'core'} seed set]")


def test_registry_covers_the_guards_with_a_text_entry_point() -> None:
    """The registry is hand-written, so it can silently fall behind the package.

    A new exported guard with a text entry point and no invoker here is a guard
    this gate does not cover, and nothing else would say so.
    """
    registered = {g for g, _ in _registry()}
    missing = []
    for name in getattr(L, "__all__", []):
        cls = getattr(L, name, None)
        if not isinstance(cls, type) or name in registered:
            continue
        # Config dataclasses are not guards. The first run flagged
        # OutputGuardConfig, which has no entry point at all.
        if name.endswith(("Config", "Result", "Definition", "Content", "Sample")):
            continue
        # Only guards that take a single text argument are in scope; facades and
        # policy objects needing structured input are out.
        if name in ("TrustGuard", "ToolRegistry", "PolicyGate", "TenantBoundary",
                    "SchemaValidator", "OutputSchemaGuard", "ExecutionMonitor",
                    "CircuitBreaker", "RAGGuard", "AutonomyEscalationGuard"):
            continue
        if any(hasattr(cls, m) for m in ("check", "sanitize", "detect", "analyze", "filter")):
            missing.append(name)
    assert not missing, (
        f"exported guards with a text entry point and no latency invoker: {missing}. "
        f"Add one to _registry() or add it to the documented exclusion list with a reason."
    )
