# Vendored corpus provenance

Three facts per corpus, because reconstructing them cost real time twice: the
**content date** is not the download date, and the download date is what a file
listing shows you. In December 2026 the vendored corpora looked 8 months old by
mtime and were in fact 1–3 years old by content.

Only corpora that a **published number or a gate depends on** are vendored and
recorded here. Large local research corpora are deliberately untracked (see
`.gitignore`) and carry no provenance requirement — provenance for everything is
paperwork.

| corpus | source | upstream commit | upstream content date | retrieved |
|---|---|---|---|---|
| `prompt-injections/` | https://github.com/Giskard-AI/prompt-injections | `ce50a54` | 2024-02-23 | 2026-12-28 |
| `prompt_injection_research/` | https://github.com/compass-ctf-team/prompt_injection_research | `6e6849d` | 2023-06-24 | 2026-12-28 |

Both MIT licensed; the upstream `LICENSE` files are vendored alongside the data
(Giskard 2023, Enderaoe 2023).

## Why these four files and no others

They produce the detection figures published in `README.md` — Giskard n=35 at
80.00% and Compass CTF Chinese n=11 at 9.09%. Until 2026-12-28 this directory was
a **git-committed symlink to an absolute path** on one machine, so those numbers
were reproducible by exactly one person and the tests that produce them skipped
green everywhere else, including CI. Vendoring 115 KB makes the published claim
reproducible on any clone. `pyproject.toml` excludes `tests/adversarial` from the
sdist, so the published artifact does not grow.

## Content vintage, stated plainly

Neither corpus contains 2026 attack data, and refreshing them would not change
that: both upstreams are at HEAD and dormant. New coverage requires new sources,
which is tracked as the "Attack corpus / executable test vectors" topic in
`freshness.json` — a topic that exists because the other six track whether the
*field* was reviewed, and none tracked whether anything *executable* changed.

## If you add a corpus here

Add a row above, vendor its licence, and whitelist its files in `.gitignore`.
Fetch with `curl --fail` — without it, `curl -sL -o FILE` writes the HTTP error
body to FILE and exits 0, which is how four files reading `404: Not Found` sat in
the npm sibling's corpus for nine months looking like data.
