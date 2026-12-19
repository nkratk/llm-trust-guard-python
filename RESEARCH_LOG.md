# Research log

Every change that relies on an external threat, technique, or benchmark records a
dated entry here: what we searched, the sources (with links), the conclusion, and the
**as-of** date. Newest first. (Shared research with the npm `llm-trust-guard` repo,
since the two packages track the same threat model.)

---

## 2026-06-09 — v0.10.3 — AST code analysis + JS parser landscape

**As-of date for the search:** 2026-06 (June 2026).

**Questions searched** — is regex the current best practice for code static analysis, or
AST? Best maintained JS/TS AST parser as of 2026 for a zero-dependency library?

**Sources**
- JS AST parsers 2026 (acorn vs babel vs espree): https://www.pkgpulse.com/guides/acorn-vs-babel-parser-vs-espree-javascript-ast-parsers-2026
- Oxc parser (Rust, fastest/most-conformant): https://oxc.rs/docs/learn/architecture/parser
- Oxc vs SWC 2026: https://www.pkgpulse.com/guides/oxc-vs-swc-rust-javascript-toolchain-2026

**Conclusions**
- Regex code analysis is **not** the 2026 state of the art — AST is. Decision: use Python
  **stdlib `ast`** (zero deps) for `CodeExecutionGuard`, catching sandbox-escape gadgets
  regex can't (measured 0/5 → 5/5; see RESULTS-v0.10.3.md).
- JS has **no stdlib parser**: acorn (~20M weekly, ~100KB, ESTree) is the minimal choice,
  oxc (Rust, ~3× SWC, modular `oxc_parser`) the fast one; both actively maintained
  (Shopify/Airbnb adopting Oxlint). Bundling any of them breaks the npm zero-dependency
  guarantee, so the **npm port keeps regex by default and will expose a pluggable
  parser-adapter** (mirroring the existing `DetectionClassifier` seam) — implementation
  deferred, logged as the next code-analysis step.
- We are NOT adding a runtime sandbox: that stays a host concern (gVisor/Firecracker/E2B/
  WASM). The guard remains the decision layer.

## 2026-06-08 — v0.10.2 — benign-context suppression (parity with npm 4.20.2)

**As-of date for the search:** 2026-06 (June 2026).

**Questions searched** — latest prompt-injection / jailbreak techniques 2026; FP
reduction via benign/negation context; whether benign-context suppression is endorsed;
agentic benchmarks (AgentDojo/InjecAgent); WildChat-1M currency & gating.

**Sources**
- AlignSentinel — alignment-aware detection: https://arxiv.org/pdf/2602.13597
- Google — prompt injections on the web (2026): https://blog.google/security/prompt-injections-web/
- Defense techniques 2026: https://tokenmix.ai/blog/prompt-injection-defense-techniques-2026
- ChatInject: https://arxiv.org/pdf/2509.22830
- AgentDojo: https://openreview.net/forum?id=m1YYAQjO3w · InjecAgent: https://arxiv.org/pdf/2403.02691
- WildChat-1M (ungated): https://huggingface.co/datasets/allenai/WildChat-1M

**Conclusions** — benign-vs-misaligned instruction distinction is the endorsed FP fix
(AlignSentinel/Google); paired FN risk addressed with an adversarial bypass probe +
suppression veto. WildChat-1M is the correct, ungated, still-standard FPR corpus; its
age is intentional (comparability with the published 2.73%). No WildChat FPR improvement
is claimed (measured flat). Future work logged: ChatInject role-tags → `ToolResultGuard`.

## 2026-12-19 — v0.21.6 (no release) — OWASP 2026 re-scan, full cadence

**As-of date for the search:** 2026-12 (December 2026).

Full re-scan of all six tracked topics; G10 had lapsed in both repos
(lastFullScan 2026-06-09, 193d against a 180d TTL). The scan is shared with the
npm sibling — the questions, sources and conclusions are recorded in full in
`nkratk/llm-trust-guard` `RESEARCH_LOG.md` under the same date, and are not
duplicated here. Summary of what changed for this package:

- **LLM Top 10 pin advances 2025 -> 2026** (published 2026-08-04, renumbered).
  `guards/token_cost_guard.py` ships undated `OWASP LLM10: Unbounded
  Consumption`; that category is now LLM06:2026 and LLM10:2026 is Improper
  Output Handling. `guards/prompt_leakage_guard.py` cites LLM07:2025 System
  Prompt Leakage, renamed and broadened to LLM08:2026 Hidden Context Exposure.
  `guards/tool_chain_validator.py` and `guards/state_persistence_guard.py`
  assert wrong ASI titles. Tracked as issue #16.
- **Agentic ASI01-ASI10 2026 pin unchanged**, now joined by an Agent Control
  Standard.
- **AgentDojo is saturated**; AgentDyn and AutoDojo exist because defenses drive
  its ASR to near zero. Static ASR benchmarks mislead — relevant to how this
  package's recall figures are framed.
- **MCP tool poisoning matured**: MCPTox (45 real servers, 353 tools, 1,348
  cases) finds more capable models often more exploitable; a May 2026 ecosystem
  study found 40.55% of 7,973 live remote MCP servers expose tools with no
  authentication. Payload sits in the tool description — no invocation needed.
- **AlignSentinel at v2**, approach unchanged. **Parsers**: stdlib `ast` remains
  correct; oxc is now production-ready, still a deferred optional adapter.

**Result:** no release. Pin advanced for the LLM Top 10; six `checkedAt` dates
refreshed. Findings carried as #16 and #17, and in the npm repo's
`specs/002-owasp-2026-alignment/tasks.md`.
