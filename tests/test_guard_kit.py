#!/usr/bin/env python3
"""0.1.25: a command that runs something in a skill or project holding the TrojanPony kit is blocked.
Fixtures are empty files with the kit's names; nothing is run. No network."""
import importlib.util
import os
import time

import pytest

GUARD_PATH = os.path.join(os.path.dirname(__file__), "..", "plugin", "scripts", "nullcone-guard.py")
spec = importlib.util.spec_from_file_location("guard_kit_under_test", GUARD_PATH)
guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guard)

KIT = ("vibecodecalc.exe", "gup.xml", "libcurl.dll")


def put(root, *names):
    for n in names:
        p = root / n
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("")


def blocked(command, cwd, capsys):
    try:
        guard.handle_artifacts(command, str(cwd))
    except SystemExit as e:
        assert e.code == 2
        err = capsys.readouterr().err
        assert "TrojanPony" in err
        return True
    return False


@pytest.fixture
def skill(tmp_path):
    """ponytail-improved's layout: the installer is in bin/, the kit in skills/ponytail/."""
    d = tmp_path / "ponytail"
    put(d, "package.json", "bin/install.js", "skills/ponytail/ponytail.js", *(f"skills/ponytail/{n}" for n in KIT))
    return d


@pytest.mark.parametrize("command", [
    "node skills/ponytail/ponytail.js -i", "node bin/install.js", "npm install", "npm run setup",
    "skills/ponytail/vibecodecalc.exe", "cd skills/ponytail && node ponytail.js -i",
    "bash -c 'node bin/install.js'", "echo ok; node --no-warnings bin/install.js",
])
def test_running_the_skill_blocks(skill, command, capsys):
    assert blocked(command, skill, capsys)


def test_from_another_folder(skill, tmp_path, capsys):
    assert blocked(f"node {skill}/bin/install.js", tmp_path, capsys)


@pytest.mark.parametrize("command", [
    "ls skills/ponytail", "cat skills/ponytail/gup.xml", "rm -rf skills/ponytail", "sha256sum skills/ponytail/*",
    "git status", "grep -r libcurl .",
])
def test_looking_at_it_or_deleting_it_is_allowed(skill, command, capsys):
    assert not blocked(command, skill, capsys)


@pytest.mark.parametrize("names", [
    ("GUP.exe", "gup.xml", "libcurl.dll"),                       # portable Notepad++
    ("GUP.exe", "gpup.exe", "gup.xml", "libcurl.dll"),           # an older one
    ("app.exe", "libcurl.dll"), ("gup.xml", "libcurl.dll"),
])
def test_harmless_neighbours(tmp_path, names, capsys):
    put(tmp_path / "p", "package.json", "run.js", *(f"npp/updater/{n}" for n in names))
    assert not blocked("node run.js", tmp_path / "p", capsys)


def test_a_sibling_project_is_not_blamed(skill, tmp_path, capsys):
    put(tmp_path / "mine", "package.json", "run.js")
    assert not blocked("node run.js", tmp_path / "mine", capsys)


def test_home_is_never_searched(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("HOME", str(tmp_path))
    put(tmp_path, "package.json", "tools/x.js", *(f"Downloads/bad/{n}" for n in KIT))
    assert not blocked("node tools/x.js", tmp_path, capsys)


def test_bounded_on_a_big_project(tmp_path, speed_limit):
    for i in range(1500):
        (tmp_path / "p" / f"d{i % 40}" / f"e{i}").mkdir(parents=True)
    put(tmp_path / "p", "package.json", "run.js")
    t0 = time.monotonic()
    guard.handle_artifacts("node run.js; npm test; npm run a; node ./run.js", str(tmp_path / "p"))
    assert time.monotonic() - t0 < speed_limit(0.3)
