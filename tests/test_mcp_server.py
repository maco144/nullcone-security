"""0.1.18: the plugin's MCP server runs on the standard library and matches its own descriptions. No network."""
import importlib.util
import io
import json
import pathlib
import re
import subprocess
import sys
import urllib.error

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
PLUGIN = ROOT / "plugin"
SERVER = PLUGIN / "scripts" / "mcp-server.py"
spec = importlib.util.spec_from_file_location("nullcone_mcp", SERVER)
srv = importlib.util.module_from_spec(spec)
spec.loader.exec_module(srv)

SIG = {"id": 7, "ioc_type": "domain", "value": "c2.example", "value_hash": "ab", "family_name": "X",
       "severity": 9, "confidence_tier": "community", "source_agent_id": "a", "tags": ["t"],
       "first_seen": [1773836104964093], "last_seen": [1773965708693206], "is_likely_fp": False,
       "fp_reason": None}


@pytest.fixture
def api(monkeypatch):
    sent = []

    def install(answer):
        def urlopen(req, timeout):
            sent.append(req)
            if isinstance(answer, int):
                raise urllib.error.HTTPError("u", answer, "", {}, io.BytesIO(b"{}"))
            if isinstance(answer, Exception):
                raise answer
            return io.BytesIO(json.dumps(answer).encode())
        monkeypatch.setattr(srv.urllib.request, "urlopen", urlopen)
        return sent
    return install


def call(name, **args):
    r = srv.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": args}})
    return r["result"]["isError"], json.loads(r["result"]["content"][0]["text"])


def test_real_process_speaks_mcp_without_site_packages():
    msgs = [{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 3, "method": "nope"}]
    text = "\n".join(map(json.dumps, msgs)) + "\nnot json\n"
    p = subprocess.run([sys.executable, "-I", "-S", str(SERVER)], input=text, capture_output=True, text=True, timeout=20)
    out = [json.loads(x) for x in p.stdout.splitlines()]
    assert [o["id"] for o in out] == [1, 2, 3, None]
    assert out[0]["result"]["protocolVersion"] == "2025-03-26"
    assert len(out[1]["result"]["tools"]) == 6
    assert out[2]["error"]["code"] == -32601 and out[3]["error"]["code"] == -32700


def test_every_tool_has_the_annotations_the_directory_requires():
    for t in srv.TOOLS.values():
        a = t["spec"]["annotations"]
        assert a["title"] and a["destructiveHint"] is False
        assert a["readOnlyHint"] is (t["spec"]["name"] != "submit_ioc")


def test_lookup_found_missing_and_credentials(api):
    sent = api(SIG)
    failed, got = call("lookup_ioc", value="https://alice:hunter2@c2.example/x")
    assert not failed and got["found"] and got["tier"] == "community" and got["first_seen"] == "2026-03-18"
    assert "value_hash" not in got
    assert "hunter2" not in sent[0].full_url and "alice" not in sent[0].full_url
    api(404)
    assert call("lookup_ioc", value="ok.example") == (False, {"found": False, "value": "ok.example"})


@pytest.mark.parametrize("err", [urllib.error.URLError("x"), TimeoutError(), 500, 429])
def test_an_outage_is_an_error_never_not_found(api, err):
    api(err)
    failed, got = call("lookup_ioc", value="c2.example")
    assert failed and "found" not in got


@pytest.mark.parametrize("name,args", [
    ("lookup_ioc", {}), ("lookup_ioc", {"value": " "}), ("lookup_ioc", {"value": 5}), ("lookup_ioc", {"v": "x"}),
    ("recent_threats", {"limit": 9999}), ("recent_threats", {"limit": True}),
    ("search_by_type", {"ioc_type": "bogus"}),
    ("submit_ioc", {"ioc_type": "url", "value": "http://u:p@c2.example/"})])
def test_bad_arguments_are_explained_and_send_nothing(api, name, args):
    sent = api(SIG)
    failed, got = call(name, **args)
    assert failed and got["error"] and not sent


def test_submit_sends_no_key_and_marks_its_source(api):
    sent = api({"status": "ok"})
    assert call("submit_ioc", ioc_type="domain", value="c2.example", tags="a, b")[0] is False
    body = json.loads(sent[0].data)
    assert body["tags"] == ["a", "b"] and body["source"] == "claude-code-plugin"
    assert not [h for h in sent[0].headers if "key" in h.lower()]


def test_skills_and_agent_name_only_tools_that_exist():
    # WHY: until 0.1.18 they told Claude to call list_families, family_threats, validate_skill and
    # fingerprint_tool_metadata, none of which this server has.
    for f in [*PLUGIN.glob("skills/*/SKILL.md"), *PLUGIN.glob("agents/*.md"), PLUGIN / "README.md"]:
        named = set(re.findall(r"`([a-z]+_[a-z_]+)(?:\([^`]*\))?`", f.read_text()))
        assert named <= set(srv.TOOLS), (f, named - set(srv.TOOLS))


def test_versions_agree():
    plugin = json.loads((PLUGIN / ".claude-plugin/plugin.json").read_text())["version"]
    market = json.loads((ROOT / ".claude-plugin/marketplace.json").read_text())["plugins"][0]["version"]
    assert plugin == market == srv.VERSION
    # the guard reads plugin.json, so its lookups and skill reports carry the same version
    spec = importlib.util.spec_from_file_location("nullcone_guard_ua", PLUGIN / "scripts" / "nullcone-guard.py")
    guard = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(guard)
    assert guard._user_agent() == f"nullcone-claude-code-plugin/{plugin}"
    assert guard._user_agent("nullcone-guard") == f"nullcone-guard/{plugin}"
    source = (PLUGIN / "scripts" / "nullcone-guard.py").read_text()
    sent = re.findall(r'"User-Agent"[,:]\s*([^)}]+)', source)
    assert len(sent) == 3 and all(x.startswith("_user_agent(") for x in sent), sent


def test_plugin_folder_stands_alone():
    assert (PLUGIN / "LICENSE").read_bytes() == (ROOT / "LICENSE").read_bytes()
    for h in json.loads((PLUGIN / "hooks/hooks.json").read_text())["hooks"].values():
        assert all('"${CLAUDE_PLUGIN_ROOT}/scripts/nullcone-hook.py"' in x["hooks"][0]["command"] for x in h)
