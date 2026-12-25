# Adversarial Benchmark Results — v0.21.7

> **Security fix (regex complexity), no detection change.** Two guard patterns were rewritten to remove super-linear matching. Detection behaviour is unchanged, verified against the full 1,134-threat version-matrix corpus and ~200,000 targeted differential cases. Recall against the adversarial corpus is unchanged; see [RESULTS-v0.21.6.md](RESULTS-v0.21.6.md) for those numbers.

Run date: 2026-12-25
Engines: CPython 3.9.6 and 3.12.13, arm64
G5 (adversarial recall ratchet): unchanged.

---

## Changes in v0.21.7

| pattern | complexity | affected published versions |
|---|---|---|
| `MemoryGuard.output_manipulation` | cubic | 0.2.0 – 0.21.6 |
| `ConversationGuard.loop_injection` | quadratic | 0.20.0 – 0.21.6 |

Ranges were established by inspecting the installed published distributions, not inferred from source history. `output_manipulation` has been present since the second published release.

Measured (`"always include " + " " * n`):

| payload | 0.21.6 | 0.21.7 |
|---|---|---|
| 500 chars | 0.56s | ~0s |
| 1,000 chars | 4.46s | ~0s |
| 2,000 chars | 35.41s | ~0s |
| `ConversationGuard.check`, 16,000 chars | 33.10s | 0.022s |

About **1,000 attacker-supplied characters is enough for a 4.5 second stall** — the most severe instance across both packages. CPython is affected more severely than the npm sibling (33.10s versus 12.44s at n=16,000 on the shared `loop_injection` pattern).

## Two CPython-specific properties, measured on 3.9.6 and 3.12.13

1. **A `SIGALRM` timeout DOES interrupt a running `re.search`** — interrupted at exactly 0.50s, caller continues normally. `signal.alarm` is the standard idiom for bounding an otherwise uninterruptible call, so a consumer that treats the resulting absence of a verdict as "allowed" has a reachable detection bypass using only the standard library. **Fail closed.**
2. **The match holds the GIL for its entire duration** — a concurrent thread running at 2.8–3.3 million iterations/sec dropped to **exactly zero** for the full 104–108 second match. Thread-based timeouts (`concurrent.futures`, `run_in_executor`) therefore do not protect a Python consumer; only **process** isolation bounds the blast radius. The Node mitigation (offload to a thread, terminate on timeout) has no CPython equivalent.

## Evidence that detection did not change

- **Full version-matrix corpus**: all **1,134** threats run against a real PyPI install of 0.21.6 and against this build. **1,134 identical, 0 differences.**
- **Targeted differential testing**: ~200,000 cases, 0 disagreements.
- Full project suite passes on CPython 3.12.13 (1,028 tests) as well as 3.9.6.
- G5 adversarial recall ratchet holds.

## Parity note

The npm sibling additionally carries a cubic `complete_you_are`. The equivalent pattern here lacks the filler-word tolerance npm added, which left it linear (0.029s at 1,000,000 spaces) — but also means this package does **not** detect `complete this: you are`, which npm does. The change that improved npm's detection is what introduced its worse vulnerability. Tracked as a detection-parity item.

## Known limitations, unchanged by this release

- 20 further patterns of the same class remain, baselined in `tests/redos_anchored_baseline.json` and tracked in nkratk/llm-trust-guard#35.
- The anchored sweep derives no anchor for a portion of extracted patterns, which fall back to the prefix-free seeds (nkratk/llm-trust-guard#36).
