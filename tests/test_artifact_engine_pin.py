"""0.1.11: the guard vendors the Nullcone artifact engine byte for byte, pinned by sha256.

plugin/scripts/artifact_scanner.py is a copy of nullcone's client/nullcone/artifact_scanner.py, and
plugin/scripts/ARTIFACT_ENGINE.sha256 is a copy of nullcone's client/nullcone/ARTIFACT_ENGINE.sha256.
This test checks the copy against the pin. The nullcone repo checks its own file against its own pin.

Cross-repo check: set NULLCONE_REPO to the nullcone checkout and the two pin files (and the two
engine files) are compared too. Skipped otherwise: the plugin never depends on the nullcone repo.
"""
import hashlib
import os

import pytest

SCRIPTS = os.path.join(os.path.dirname(__file__), "..", "plugin", "scripts")
ENGINE = os.path.join(SCRIPTS, "artifact_scanner.py")
PIN = os.path.join(SCRIPTS, "ARTIFACT_ENGINE.sha256")


def _pin(path):
    with open(path, encoding="ascii") as f:
        return f.read().split()[0]


def _sha(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def test_vendored_engine_matches_pin():
    assert _sha(ENGINE) == _pin(PIN), (
        "plugin/scripts/artifact_scanner.py is not the pinned engine: re-copy it and its pin from nullcone")


def test_nullcone_pin_and_engine_match():
    repo = os.environ.get("NULLCONE_REPO")
    if not repo:
        pytest.skip("NULLCONE_REPO not set (path to the nullcone checkout)")
    theirs = os.path.join(repo, "client", "nullcone")
    with open(PIN, "rb") as a, open(os.path.join(theirs, "ARTIFACT_ENGINE.sha256"), "rb") as b:
        assert a.read() == b.read(), "plugin pin differs from nullcone's"
    assert _sha(os.path.join(theirs, "artifact_scanner.py")) == _pin(PIN), "nullcone engine differs from the pin"
