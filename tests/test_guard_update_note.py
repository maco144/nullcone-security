"""An old copy with auto-update off tells the user, once a week at most, how to update.

Claude Code auto-updates plugins only from marketplaces with auto-update on, off by default for
ours. The note reads Claude Code's files on this machine; these tests build that layout in tmp_path.
"""
import importlib.util
import json
import os
import pathlib
import time

import pytest

_QUIETING = ("DISABLE_AUTOUPDATER", "DISABLE_UPDATES", "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC")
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
    for name in (*_QUIETING, "CLAUDE_CODE_ENTRYPOINT", "CLAUDE_CODE_PLUGIN_SEED_DIR", "FORCE_AUTOUPDATE_PLUGINS",
                 "NULLCONE_UPDATE_NOTE"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("CLAUDE_PLUGIN_DATA", str(tmp_path / "data"))
    copy = root / "scripts" / "nullcone-guard.py"
    copy.write_text(_SRC.read_text(encoding="utf-8"), encoding="utf-8")
    spec = importlib.util.spec_from_file_location("guard_update_note", copy)
    guard = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(guard)
    guard._RELEASED = released
    managed = tmp_path / "managed"
    managed.mkdir()
    guard._MANAGED_DIR = str(managed)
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


def claim_at_once(guard, folder, sessions=16):
    """What _claim_week returns in each of several processes let go at the same moment."""
    import multiprocessing
    ctx = multiprocessing.get_context("fork")
    start, won = ctx.Event(), ctx.Queue()
    def session():
        start.wait()
        won.put(guard._claim_week(str(folder)))
    procs = [ctx.Process(target=session) for _ in range(sessions)]
    for p in procs:
        p.start()
    start.set()
    results = [won.get(timeout=30) for _ in procs]
    for p in procs:
        p.join()
    return results


def stamps(tmp_path):
    return sorted(p.name for p in (tmp_path / "data").iterdir())


def test_once_a_week_at_most(tmp_path, monkeypatch):
    guard = install(tmp_path, monkeypatch)
    assert note(guard) and not note(guard)
    [stamp] = stamps(tmp_path)
    os.utime(tmp_path / "data" / stamp, (time.time() - 8 * 86400,) * 2)
    assert not note(guard), "this week's file is there: the week is taken"
    os.rename(tmp_path / "data" / stamp, tmp_path / "data" / "update-note-2000-W01")
    assert note(guard) and stamps(tmp_path) == [stamp], "an old week's stamp is replaced"


def test_a_stamp_from_the_last_7_days_in_another_week_still_counts(tmp_path, monkeypatch):
    guard = install(tmp_path, monkeypatch)
    (tmp_path / "data").mkdir()
    (tmp_path / "data" / "update-note-2000-W01").touch()
    assert not note(guard)


@pytest.mark.parametrize("this_week", [True, False])
def test_a_stamp_dated_in_the_future_counts_as_expired(tmp_path, monkeypatch, this_week):
    guard = install(tmp_path, monkeypatch)
    (tmp_path / "data").mkdir()
    name = "update-note-" + time.strftime("%G-W%V") if this_week else "update-note-2999-W01"
    (tmp_path / "data" / name).touch()
    os.utime(tmp_path / "data" / name, (time.time() + 30 * 86400,) * 2)
    assert note(guard) and not note(guard)
    if this_week:
        assert guard._claim_week(str(tmp_path / "data")) is False, "the week is taken again, once"


@pytest.mark.skipif(not hasattr(os, "fork"), reason="needs fork")
def test_several_sessions_take_a_future_dated_week_once(tmp_path, monkeypatch):
    guard = install(tmp_path, monkeypatch)
    folder = tmp_path / "data"
    folder.mkdir()
    stamp = folder / ("update-note-" + time.strftime("%G-W%V"))
    stamp.touch()
    os.utime(stamp, (time.time() + 30 * 86400,) * 2)
    assert sum(claim_at_once(guard, folder)) == 1


@pytest.mark.skipif(not hasattr(os, "fork"), reason="needs fork")
def test_several_sessions_claim_the_week_once(tmp_path, monkeypatch):
    install(tmp_path, monkeypatch)
    folder = str(tmp_path / "data")
    guard = install(tmp_path / "b", monkeypatch)       # any copy: only _claim_week is used
    assert sum(claim_at_once(guard, folder)) == 1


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


@pytest.mark.parametrize("entrypoint", ["sdk-cli", "sdk-ts", "sdk-py", "mcp"])
def test_a_run_without_a_user_leaves_the_week_alone(tmp_path, monkeypatch, entrypoint):
    guard = install(tmp_path, monkeypatch)
    monkeypatch.setenv("CLAUDE_CODE_ENTRYPOINT", entrypoint)
    assert not note(guard) and not (tmp_path / "data").exists()
    monkeypatch.setenv("CLAUDE_CODE_ENTRYPOINT", "cli")
    assert note(guard)


def test_the_setting_turns_it_off_and_the_note_names_it(tmp_path, monkeypatch):
    guard = install(tmp_path, monkeypatch)
    for value in ("0", "false", "Off"):
        monkeypatch.setenv("NULLCONE_UPDATE_NOTE", value)
        assert not note(guard) and not (tmp_path / "data").exists()
    monkeypatch.delenv("NULLCONE_UPDATE_NOTE")
    [text] = note(guard)
    assert "NULLCONE_UPDATE_NOTE=0" in text
    readme = (pathlib.Path(__file__).resolve().parents[1] / "plugin" / "README.md").read_text(encoding="utf-8")
    assert "| `NULLCONE_UPDATE_NOTE` |" in readme


def test_a_seed_folder_gives_no_note(tmp_path, monkeypatch):
    guard = install(tmp_path, monkeypatch)
    monkeypatch.setenv("CLAUDE_CODE_PLUGIN_SEED_DIR", str(tmp_path / "seed"))
    assert not note(guard)


@pytest.mark.parametrize("name", _QUIETING)
def test_no_toggle_step_when_claude_code_turns_plugin_updates_off(tmp_path, monkeypatch, name):
    guard = install(tmp_path, monkeypatch)
    monkeypatch.setenv(name, "1")
    [text] = note(guard)
    assert "/plugin, Marketplaces" not in text and "claude plugin update nullcone@nullcone" in text
    monkeypatch.setenv("FORCE_AUTOUPDATE_PLUGINS", "1")
    os.remove(tmp_path / "data" / stamps(tmp_path)[0])
    assert "/plugin, Marketplaces, nullcone, auto-update" in note(guard)[0]


def test_no_marketplace_entry_gives_no_note(tmp_path, monkeypatch):
    guard = install(tmp_path, monkeypatch, listed="0.1.31")
    known = tmp_path / "plugins" / "known_marketplaces.json"
    for text in ("{}", "{not json", json.dumps({"nullcone": "x"})):
        known.write_text(text)
        assert not note(guard)
        for p in (tmp_path / "data").iterdir():
            p.unlink()
    known.unlink()
    assert not note(guard)


def test_a_settings_file_that_cant_be_read_gives_no_note(tmp_path, monkeypatch):
    guard = install(tmp_path, monkeypatch, listed="0.1.31")
    (tmp_path / "config" / "settings.json").write_text("{not json")
    assert not note(guard)


def test_files_with_a_byte_order_mark_are_read(tmp_path, monkeypatch):
    guard = install(tmp_path, monkeypatch, listed="0.1.31")
    known = tmp_path / "plugins" / "known_marketplaces.json"
    known.write_bytes(b"\xef\xbb\xbf" + known.read_bytes())
    (tmp_path / "config" / "settings.json").write_bytes(b"\xef\xbb\xbf" + json.dumps({}).encode())
    [text] = note(guard)
    assert "0.1.31 is out" in text


@pytest.mark.parametrize("auto", [True, False])
def test_managed_settings_come_first(tmp_path, monkeypatch, auto):
    guard = install(tmp_path, monkeypatch, listed="0.1.31", declared=not auto, auto=not auto)
    (tmp_path / "managed" / "managed-settings.json").write_text(
        json.dumps({"extraKnownMarketplaces": {"nullcone": {"autoUpdate": auto}}}))
    assert bool(note(guard)) is (not auto)


def test_managed_drop_ins_are_read_last_name_first(tmp_path, monkeypatch):
    guard = install(tmp_path, monkeypatch)
    base = tmp_path / "managed"
    (base / "managed-settings.d").mkdir()
    for name, auto in (("10-a.json", False), ("20-b.json", True)):
        (base / "managed-settings.d" / name).write_text(
            json.dumps({"extraKnownMarketplaces": {"nullcone": {"autoUpdate": auto}}}))
    files = guard._managed_settings()
    assert [pathlib.Path(f).name for f in files] == ["20-b.json", "10-a.json", "managed-settings.json"]
    assert not note(guard)


def test_only_regular_files_up_to_5_mb_are_read(tmp_path, monkeypatch):
    guard = install(tmp_path, monkeypatch)
    big = tmp_path / "big.json"
    big.write_text('{"a": "' + "x" * (5 * 1024 * 1024) + '"}')
    assert guard._read_json(str(big)) is None
    assert guard._read_json(str(tmp_path)) is None
    fifo = tmp_path / "fifo"
    if hasattr(os, "mkfifo"):
        os.mkfifo(fifo)
        assert guard._read_json(str(fifo)) is None, "a FIFO is neither read nor waited on"
    assert guard._read_json(str(tmp_path / "missing")) == {}
    ok = tmp_path / "ok.json"
    ok.write_text('{"a": 1}')
    assert guard._read_json(str(ok)) == {"a": 1}


@pytest.mark.parametrize("name", _QUIETING)
def test_those_variables_mean_off_even_with_the_toggle_on(tmp_path, monkeypatch, name):
    guard = install(tmp_path, monkeypatch, auto=True)
    monkeypatch.setenv(name, "1")
    [text] = note(guard)
    assert "/plugin, Marketplaces" not in text and "claude plugin update nullcone@nullcone" in text
    for p in (tmp_path / "data").iterdir():
        p.unlink()
    if name != "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC":
        monkeypatch.setenv(name, "0")
        assert not note(guard), "set to 0 they turn nothing off"


@pytest.mark.parametrize("value", ["0", "false", " "])
def test_any_non_empty_nonessential_traffic_value_means_off(tmp_path, monkeypatch, value):
    guard = install(tmp_path, monkeypatch, auto=True)
    monkeypatch.setenv("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", value)
    [text] = note(guard)
    assert "/plugin, Marketplaces" not in text and "claude plugin update nullcone@nullcone" in text


def test_an_empty_nonessential_traffic_value_is_not_set(tmp_path, monkeypatch):
    guard = install(tmp_path, monkeypatch, auto=True)
    monkeypatch.setenv("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "")
    assert not note(guard)


def test_a_drop_in_folder_that_cant_be_listed_gives_no_note(tmp_path, monkeypatch):
    guard = install(tmp_path, monkeypatch, listed="0.1.31")
    drop = tmp_path / "managed" / "managed-settings.d"
    drop.mkdir()
    listdir = os.listdir

    def refuse(path):
        if os.fspath(path) == str(drop):
            raise PermissionError(path)
        return listdir(path)

    monkeypatch.setattr(guard.os, "listdir", refuse)
    assert guard._managed_settings() is None
    assert not note(guard)


def test_a_drop_in_path_that_is_not_a_folder_gives_no_note(tmp_path, monkeypatch):
    guard = install(tmp_path, monkeypatch, listed="0.1.31")
    (tmp_path / "managed" / "managed-settings.d").write_text("{}")
    assert guard._managed_settings() is None
    assert not note(guard)


def test_a_missing_drop_in_folder_reads_as_empty(tmp_path, monkeypatch):
    guard = install(tmp_path, monkeypatch, listed="0.1.31")
    assert [pathlib.Path(f).name for f in guard._managed_settings()] == ["managed-settings.json"]
    [text] = note(guard)
    assert "0.1.31 is out" in text
