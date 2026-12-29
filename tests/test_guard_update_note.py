"""An old copy with auto-update off tells the user, once a week at most, how to update (task 1362).

Claude Code auto-updates plugins only from marketplaces with auto-update on, off by default for
ours. The note reads Claude Code's files on this machine; these tests build that layout in tmp_path.
"""
import importlib.util
import json
import os
import pathlib
import time

import pytest

_SRC = pathlib.Path(__file__).resolve().parents[1] / "plugin" / "scripts" / "nullcone-guard.py"


def install(tmp_path, monkeypatch, *, released="2026-01-01", listed="0.1.25", refreshed="2026-01-01T00:00:00Z",
            auto=None, declared=None):
    """A plugins folder holding nullcone 0.1.25 from marketplace 'nullcone', and the guard loaded from it."""
    plugins = tmp_path / "plugins"
    root = plugins / "cache" / "nullcone" / "nullcone" / "0.1.25"
    (root / ".claude-plugin").mkdir(parents=True)
    (root / "scripts").mkdir()
    (root / ".claude-plugin" / "plugin.json").write_text(json.dumps({"version": "0.1.25"}))
    clone = plugins / "marketplaces" / "nullcone"
    (clone / ".claude-plugin").mkdir(parents=True)
    (clone / ".claude-plugin" / "marketplace.json").write_text(
        json.dumps({"plugins": [{"name": "nullcone", "version": listed}]}))
    entry = {"installLocation": str(clone), "lastUpdated": refreshed}
    if auto is not None:
        entry["autoUpdate"] = auto
    (plugins / "known_marketplaces.json").write_text(json.dumps({"nullcone": entry}))
    config = tmp_path / "config"
    config.mkdir()
    if declared is not None:
        (config / "settings.json").write_text(json.dumps(
            {"extraKnownMarketplaces": {"nullcone": {"source": {}, "autoUpdate": declared}}}))
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(config))
    monkeypatch.setenv("CLAUDE_PLUGIN_DATA", str(tmp_path / "data"))
    copy = root / "scripts" / "nullcone-guard.py"
    copy.write_text(_SRC.read_text(encoding="utf-8"), encoding="utf-8")
    spec = importlib.util.spec_from_file_location("guard_update_note", copy)
    guard = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(guard)
    guard._RELEASED = released
    return guard


def note(guard):
    guard._USER_NOTES.clear()
    guard._update_note()
    return list(guard._USER_NOTES)


def test_a_newer_listed_version_is_named_with_both_ways_to_update(tmp_path, monkeypatch):
    guard = install(tmp_path, monkeypatch, listed="0.1.31")
    [text] = note(guard)
    assert "Nullcone 0.1.25 is from 2026-01-01 and 0.1.31 is out" in text
    assert "/plugin, Marketplaces, nullcone, auto-update" in text
    assert "claude plugin update nullcone@nullcone" in text


def test_an_old_listing_says_newer_versions_may_be_out(tmp_path, monkeypatch):
    [text] = note(install(tmp_path, monkeypatch))
    assert "newer versions may be out" in text


def test_once_a_week_at_most(tmp_path, monkeypatch):
    guard = install(tmp_path, monkeypatch)
    assert note(guard) and not note(guard)
    stamp = tmp_path / "data" / "update-note"
    os.utime(stamp, (time.time() - 8 * 86400,) * 2)
    assert note(guard)


def test_no_stamp_no_note(tmp_path, monkeypatch):
    guard = install(tmp_path, monkeypatch)
    (tmp_path / "data").write_text("a file where the folder would go")
    assert not note(guard)


@pytest.mark.parametrize("kw", [{"auto": True}, {"declared": True}, {"declared": True, "auto": False}])
def test_auto_update_on_gives_no_note(tmp_path, monkeypatch, kw):
    assert not note(install(tmp_path, monkeypatch, listed="0.1.31", **kw))


def test_settings_turning_it_off_win_over_the_toggle(tmp_path, monkeypatch):
    assert note(install(tmp_path, monkeypatch, declared=False, auto=True))


def test_a_recent_release_or_a_fresh_listing_gives_no_note(tmp_path, monkeypatch):
    today = time.strftime("%Y-%m-%d")
    assert not note(install(tmp_path, monkeypatch, released=today, listed="0.1.31"))
    assert not note(install(tmp_path / "b", monkeypatch, refreshed=today + "T00:00:00Z"))


def test_a_copy_outside_the_plugin_cache_gives_no_note(monkeypatch):
    spec = importlib.util.spec_from_file_location("guard_checkout", _SRC)
    guard = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(guard)
    guard._RELEASED = "2026-01-01"
    monkeypatch.setattr(guard.os.path, "getmtime", lambda p: pytest.fail("touched a file"))
    assert not note(guard)


def test_the_note_reaches_the_user_and_not_claude(tmp_path, monkeypatch, capsys):
    guard = install(tmp_path, monkeypatch)
    guard._NOTES.clear()
    guard._USER_NOTES.clear()
    guard._update_note()
    guard._deliver_notes("UserPromptSubmit")
    out = json.loads(capsys.readouterr().out)
    assert "Nullcone 0.1.25" in out["systemMessage"] and "hookSpecificOutput" not in out


def test_project_settings_that_turn_it_on_give_no_note(tmp_path, monkeypatch):
    guard = install(tmp_path, monkeypatch, listed="0.1.31")
    project = tmp_path / "project" / ".claude"
    project.mkdir(parents=True)
    (project / "settings.json").write_text(json.dumps({"extraKnownMarketplaces": {"nullcone": {"autoUpdate": True}}}))
    guard._USER_NOTES.clear()
    guard._update_note(str(tmp_path / "project"))
    assert not guard._USER_NOTES


def test_a_relative_install_location_is_not_read_from_the_project(tmp_path, monkeypatch):
    guard = install(tmp_path, monkeypatch)
    known = tmp_path / "plugins" / "known_marketplaces.json"
    known.write_text(json.dumps({"nullcone": {"installLocation": "marketplaces/nullcone", "lastUpdated": "x"}}))
    (tmp_path / "plugins" / "marketplaces" / "nullcone" / ".claude-plugin" / "marketplace.json").write_text(
        json.dumps({"plugins": [{"name": "nullcone", "version": "9.9.9"}]}))
    monkeypatch.chdir(tmp_path / "plugins")
    [text] = note(guard)
    assert "9.9.9" not in text and "may be out" in text


def test_a_marketplace_file_without_a_plugin_list_still_gives_the_note(tmp_path, monkeypatch):
    guard = install(tmp_path, monkeypatch)
    (tmp_path / "plugins" / "marketplaces" / "nullcone" / ".claude-plugin" / "marketplace.json").write_text(
        json.dumps({"plugins": 1}))
    assert note(guard)
