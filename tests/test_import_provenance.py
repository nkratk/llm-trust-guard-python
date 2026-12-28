"""Assert the test suite is testing THIS working tree.

WHY THIS EXISTS. In December 2026 a probe written to be capable of failing
immediately revealed that a local `pytest` in this repository had never once
imported the repository's own source. The src/ layout plus pytest's prepend
import mode left the repo root off sys.path, so `import llm_trust_guard`
resolved to a stale 0.4.0 in site-packages (whose dist-info claimed 0.7.1) while
the tree was at 0.21.8.

CI was unaffected — it runs `pip install -e ".[dev]"` — so every signal that
mattered to CI was honest. The damage was local and structural: scripts/verify.sh
and .githooks/pre-push, the gates that decide whether code may be pushed, were
validating a months-old package rather than the code being pushed. The suite was
green, and its green meant nothing.

The fix is `pythonpath = ["src"]` in pyproject.toml. This file is why that fix
cannot silently stop working: a path setting is invisible when it breaks, and an
invisible dependency is exactly what produced the original fault. A green suite
is only evidence if something checks WHAT it was green about.

This is the cheapest possible instance of the governing rule in
docs/GATE-AUTHORING.md — verify by exercising the outcome, never a proxy. The
proxy here was "the tests passed". The outcome is "the tests imported the code
under review".
"""

import pathlib

import llm_trust_guard

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
EXPECTED_SRC = REPO_ROOT / "src" / "llm_trust_guard"


def test_imported_package_is_this_working_tree() -> None:
    actual = pathlib.Path(llm_trust_guard.__file__).resolve().parent
    assert actual == EXPECTED_SRC, (
        f"\n  The test suite is NOT testing this repository.\n"
        f"    imported from : {actual}\n"
        f"    expected      : {EXPECTED_SRC}\n\n"
        f"  Every result in this run describes a different copy of the package.\n"
        f"  Check that `pythonpath = [\"src\"]` is still present under\n"
        f"  [tool.pytest.ini_options] in pyproject.toml, or install editable:\n"
        f"    pip install -e \".[dev]\"\n"
    )


def test_imported_version_matches_pyproject() -> None:
    """Catches the shadowing case where a stale copy sits at the right path.

    The original stale install was internally inconsistent — __version__ 0.4.0
    against dist-info 0.7.1 — so neither number alone would have been trusted.
    Comparing the imported version against the declared one is what makes a
    version mismatch loud instead of a detail nobody reads.
    """
    declared = None
    for line in (REPO_ROOT / "pyproject.toml").read_text().splitlines():
        stripped = line.strip()
        if stripped.startswith("version") and "=" in stripped:
            declared = stripped.split("=", 1)[1].strip().strip('"').strip("'")
            break

    assert declared, "could not read version from pyproject.toml — parser needs updating"
    imported = getattr(llm_trust_guard, "__version__", None)
    assert imported == declared, (
        f"\n  Imported llm_trust_guard.__version__ is {imported!r}, but\n"
        f"  pyproject.toml declares {declared!r}.\n\n"
        f"  Either a stale package is shadowing src/, or __version__ was not\n"
        f"  bumped with the release. Both make every number in this run suspect.\n"
    )
