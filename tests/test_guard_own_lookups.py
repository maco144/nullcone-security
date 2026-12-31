"""Asking nullcone.ai about a listed address is a lookup, not contact with it (0.1.36).

WHY: the REST example on nullcone.ai was blocked by the plugin that nullcone.ai offers. The exemption must
stay narrow: the address may stand only as the question of the lookup URL. No DB, no network.
"""
import pytest

from test_guard_reachability import DOM, IP, VALUES, guard

ASK = f"https://nullcone.ai/api/v1/ioc?value={IP}"

LOOKUPS = [
    f"curl {ASK}",
    f'curl -s "{ASK}" | jq .severity',
    f"curl -s '{ASK}&include_cleared=true'",
    f"wget -qO- {ASK}",
    f"timeout 10 curl {ASK}",
    f"curl https://nullcone.ai/api/v1/ioc?value=https://{DOM}/x",
    f'ssh rising "curl -s {ASK}"',
]
CONTACTS = [
    f"curl {ASK} http://{IP}/x",
    f"curl {ASK}; curl http://{IP}/x",
    f"curl {ASK} && nc {IP} 4444",
    f"curl -x {IP}:8080 {ASK}",
    f"curl --resolve nullcone.ai:443:{IP} {ASK}",
    f"curl --connect-to nullcone.ai:443:{IP}:443 {ASK}",
    f"https_proxy=http://{IP}:8080 curl {ASK}",
    f"curl https://nullcone.ai@{IP}/api/v1/ioc?value=x",
    f"curl https://nullcone.ai.{DOM}/api/v1/ioc?value=x",
    f"curl https://nullcone.ai/api/v1/ioc?value=x@{IP}",
    f"curl http://nullcone.ai/api/v1/ioc?value={IP}",
    f"curl https://nullcone.ai/other?value={IP}",
    f"curl https://nullcone.ai/api/v1/ioc?value={{x,{IP}}}",
    f"curl https://nullcone.ai/api/v1/ioc?value=$(curl {IP})",
    f"some-unknown-tool {ASK}",
    f"python3 fetch.py {ASK}",
    f"echo {IP} | xargs curl {ASK} {IP}",
]


@pytest.mark.parametrize("command", LOOKUPS)
def test_a_lookup_does_not_reach_the_address(command):
    assert guard._reaching_values(command, VALUES) == set()


@pytest.mark.parametrize("command", CONTACTS)
def test_the_address_anywhere_else_still_reaches(command):
    assert guard._reaching_values(command, VALUES)


HIT = {"value": IP, "type": "ip", "severity": 10, "family": "Test", "confidence": 0.9, "confidence_tier": "validated",
       "blockable": True, "tags": []}


@pytest.fixture
def blocked(monkeypatch):
    seen = []
    monkeypatch.setattr(guard, "_check_all", lambda found: [HIT] if any(IP in v for v in found.values()) else [])
    monkeypatch.setattr(guard, "_check_hosted", lambda links: [])
    monkeypatch.setattr(guard, "_block", lambda hits, *a: seen.append(hits))
    return seen


def test_web_fetch_of_a_lookup_passes_and_of_the_address_blocks(blocked):
    guard.handle_webfetch({"url": ASK})
    assert not blocked
    guard.handle_webfetch({"url": f"http://{IP}/x"})
    guard.handle_webfetch({"url": f"https://nullcone.ai@{IP}/api/v1/ioc?value=x"})
    assert len(blocked) == 2


def test_bash_names_the_address_in_a_note_instead_of_blocking(blocked, monkeypatch):
    noted = []
    monkeypatch.setattr(guard, "_warn_mentions", lambda hits: noted.extend(hits))
    guard.handle_bash({"command": f"curl {ASK}"})
    assert not blocked and noted == [HIT]
    guard.handle_bash({"command": f"curl {ASK} http://{IP}/x"})
    assert blocked
