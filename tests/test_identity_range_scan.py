"""Checked-in control for G14's history range scan.

WHY THIS EXISTS. `scripts/check-identity.sh --push-range` is the branch of the
identity gate that matters: the env checks confirm what the NEXT commit will
carry, while the range scan is the only thing that inspects the commits a push is
about to publish. It had been red-tested by hand twice during review, in two
separate sessions, and neither run left evidence in the repository — so by this
project's own standard ("no check's green is evidence until it has been watched
going red on a known-bad input") G14's most important branch sat in exactly the
category this exercise exists to empty.

It is also the branch hardest to exercise incidentally: it runs only during a real
`git push`, which no test and no CI job performs.

Method: build a throwaway repository in a temp directory containing a
deliberately bad commit, feed the scan a ref line on stdin exactly as git's
pre-push hook does, and assert it fails. Nothing touches this repository or any
remote.
"""

import os
import pathlib
import shutil
import subprocess
import tempfile
from typing import Tuple

REPO = pathlib.Path(
    subprocess.run(["git", "rev-parse", "--show-toplevel"], capture_output=True, text=True, check=True).stdout.strip()
)
SCRIPT = REPO / "scripts/check-identity.sh"
CONF = REPO / ".githooks/identity.conf"
ZERO = "0" * 40
GOOD_REMOTE = "https://github.com/nkratk/llm-trust-guard-python.git"


def _scratch_repo(name: str, email: str, when: str) -> Tuple[pathlib.Path, str]:
    """A repo with one commit carrying the given identity.

    `when` is load-bearing, not decoration: the gate grandfathers identities on
    commits dated before GATE_EPOCH, so a pre-epoch date would be tolerated.
    """
    d = pathlib.Path(tempfile.mkdtemp(prefix="identity-control-"))
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": name, "GIT_AUTHOR_EMAIL": email, "GIT_AUTHOR_DATE": when,
        "GIT_COMMITTER_NAME": name, "GIT_COMMITTER_EMAIL": email, "GIT_COMMITTER_DATE": when,
    }
    def git(*args: str) -> str:
        return subprocess.run(["git", *args], cwd=d, env=env, capture_output=True, text=True, check=True).stdout
    git("init", "-q", "-b", "main")
    git("config", "user.name", name)
    git("config", "user.email", email)
    (d / ".githooks").mkdir(parents=True, exist_ok=True)
    shutil.copyfile(CONF, d / ".githooks/identity.conf")
    (d / "f.txt").write_text("x\n")
    git("add", "-A")
    git("commit", "-q", "-m", "control commit", "--no-verify")
    return d, git("rev-parse", "HEAD").strip()


def _run_scan(cwd: pathlib.Path, sha: str, remote_url: str) -> Tuple[int, str]:
    ref_line = f"refs/heads/main {sha} refs/heads/main {ZERO}\n"
    # CI MUST be unset. check-identity.sh short-circuits with `exit 0` when CI is
    # set — a runner has no identity to attribute — so with CI present this
    # control would pass a known-bad commit and the test would FAIL on every
    # runner. Verified: the same bad commit exits 1 without CI and 0 with
    # CI=true. This test exercises the SCRIPT'S SCANNING LOGIC, not the ambient
    # environment, so the environment must not answer for it.
    #
    # Note what the short-circuit also means: the range scan does not run in CI at
    # all; server-side author verification is tracked separately (T033).
    env = {k: v for k, v in os.environ.items() if k not in ("CI", "GITHUB_ACTIONS")}
    p = subprocess.run(
        ["bash", str(SCRIPT), "--push-range", "origin", remote_url],
        cwd=cwd, input=ref_line, capture_output=True, text=True, env=env,
    )
    return p.returncode, p.stdout + p.stderr


def test_rejects_assistant_identity_after_the_epoch() -> None:
    """The known-bad input. If this passes, commits attributing authorship to a
    tool can be pushed."""
    d, sha = _scratch_repo("Claude", "noreply@anthropic.com", "2026-12-20T10:00:00 +0000")
    try:
        code, out = _run_scan(d, sha, GOOD_REMOTE)
        assert code != 0, f"scan should have failed. Output:\n{out}"
        # Assert the FORBIDDEN-SUBSTRING branch specifically. Two mechanisms fire
        # on this input — exact-identity mismatch and the substring scan — so a
        # looser assertion would still pass with the substring scan deleted,
        # which is passing for the wrong reason.
        assert 'forbidden substring "claude"' in out, f"substring scan did not fire. Output:\n{out}"
        assert 'forbidden substring "anthropic"' in out
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_accepts_the_maintainer_identity() -> None:
    """The discriminating half: without it, a scan that rejected EVERYTHING would
    pass the test above, and an experiment whose arms behave identically has no
    discriminating power."""
    d, sha = _scratch_repo("Nandakishore Leburu", "nkleburu@gmail.com", "2026-12-20T10:00:00 +0000")
    try:
        code, out = _run_scan(d, sha, GOOD_REMOTE)
        assert code == 0, f"scan should have passed for the maintainer. Output:\n{out}"
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_rejects_a_push_to_a_foreign_remote() -> None:
    """`git remote get-url origin` is not the push destination — `git push backup
    main` never touches origin — so the check must use the URL git hands it."""
    d, sha = _scratch_repo("Nandakishore Leburu", "nkleburu@gmail.com", "2026-12-20T10:00:00 +0000")
    try:
        code, out = _run_scan(d, sha, "https://github.com/someone-else/llm-trust-guard-python.git")
        assert code != 0, f"scan should have rejected a foreign remote. Output:\n{out}"
        assert "push destination" in out.lower()
    finally:
        shutil.rmtree(d, ignore_errors=True)
