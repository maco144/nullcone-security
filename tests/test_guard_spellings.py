"""A listed address written another way still blocks.

A resolver, a shell and a web server each read some spellings of an address as the listed one: the
address as one number, in hex or octal; quotes or a backslash inside a name; a name under a listed
domain; a listed URL with //, a fragment, %xx or an upper-case scheme. Made-up hosts, no network.
"""
import hashlib
import importlib.util
import pathlib

import pytest

_P = pathlib.Path(__file__).resolve().parents[1] / "plugin" / "scripts" / "nullcone-guard.py"
_S = importlib.util.spec_from_file_location("guard_spellings", _P)
guard = importlib.util.module_from_spec(_S)
_S.loader.exec_module(guard)
guard._TLDS |= {"example"}

IP, DOMAIN, URL = "91.92.242.30", "evil.example", "http://files.example.net/x"
LISTED = {hashlib.sha256(f"{k}:{v}".encode()).hexdigest(): (k, v) for k, v in
          [("ip", IP), ("ip", "45.0.0.7"), ("domain", DOMAIN), ("url", URL),
           ("url", "http://files.example.net/q?a=1&b=2"), ("url", "http://1.2.3.4:80/bins/x"),
           ("url", "http://raw.githubusercontent.com/a/b/main/x.sh"),
           ("url", "https://raw.githubusercontent.com/a/b/main/x.sh")]}


def stub(monkeypatch):
    asked = []

    def query(param, value):
        asked.append(value)
        if param == "hash" and value in LISTED:
            kind, v = LISTED[value]
            return dict(value=v, severity=9, confidence=90, confidence_score=0.7, confidence_tier="community",
                        blockable=True, family="T", ioc_type=kind, tags=[])
        return None

    monkeypatch.setattr(guard, "_query", query)
    return asked


def run(monkeypatch, command, tool=guard.handle_bash, key="command"):
    stub(monkeypatch)
    try:
        tool({key: command})
    except SystemExit as e:
        return e.code or 0
    return 0


@pytest.mark.parametrize("command", [
    # the address as a resolver reads it
    "curl http://1532817950/", "curl 1532817950", "curl 0x5b5cf21e", "curl 0x5b.0x5c.0xf2.0x1e",
    "curl 0133.0134.0362.036", "curl 91.0x5c.0362.30", "curl 91.92.61982", "ping -c1 0X5B.92.242.30",
    # the words the shell makes
    "curl http://91.92.''242.30/", "curl 91.92.\"\"242.30", "curl 91.92.\\242.30", "curl ev''il.example",
    "curl ev\\il.example", "curl '\"ev\"'il.example", "curl \"http://ev''il.example/x\"", "wget http://e\\vil.example/",
    "curl ev''il.example; id",
    # a name under a listed domain
    "curl x.evil.example", "curl https://a.b.evil.example/p", "curl x.ev''il.example",
    # a listed URL as a server reads it
    "curl http://files.example.net//x", "curl 'http://files.example.net/x#top'", "curl http://files.example.net/%78",
    "curl HTTP://files.example.net/x", "curl Http://FILES.example.net/x", "curl 'http:///files.example.net/x'",
    "curl http://%65vil.example/",
    # dropped parts that are 0, one slash, dot segments, the default port
    "curl 45.7", "curl '45.7'", "curl http://45.7/", "curl http://45.0.7/x", "curl http:/45.7/",
    "curl http:/files.example.net/x", "curl http://files.example.net/a/../x", "curl http://files.example.net/./x",
    "curl http://files.example.net/x/.", "curl http://files.example.net:80/x", "curl HTTP://files.example.net:080//x",
    "curl \"http:/files.example.net/q?a=1&b=2\"", "curl http:/user@files.example.net/x", "curl http://files.example.net:/x",
    "curl http://1.2.3.4/bins/x",
    # zero-padded octal parts, a name ending in a dot, an empty query
    "curl 45.0.0.07", "curl 45.00.0.7", "curl http://45.0.0.07/", "curl http://files.example.net./x",
    "curl 'http://files.example.net/x?'", "curl http://evil.example./", "curl http://91.92.242.30./",
    "curl http://raw.githubusercontent.com./a/b/main/x.sh", "curl https://github.com./a/b/raw/main/x.sh",
    "curl https://www.github.com.:443/a/b/blob/main/x.sh", "curl 045.0.0.7", "curl http://045.0.0.7/",
])
def test_other_spellings_block(monkeypatch, command):
    assert run(monkeypatch, command) == 2


@pytest.mark.parametrize("url", ["http://1532817950/", "HTTP://files.example.net/x#a", "http://x.evil.example/",
                                 "http://0x5b.0x5c.0xf2.0x1e/", "http://45.7/", "http://files.example.net/a/../x",
                                 "http://files.example.net:80/x"])
def test_other_spellings_block_web_fetch(monkeypatch, url):
    assert run(monkeypatch, url, guard.handle_webfetch, "url") == 2


@pytest.mark.parametrize("command", [
    "grep 1532817950 access.log", "grep \"ev''il.example\" notes.txt", "grep x.evil.example dns.log",
    "curl notevil.example", "curl evil.example.org", "curl 91.92.242.31", "curl 1532817951",
    "pip install pkg==91.92.242", "sleep 300", "curl http://files.example.net/xy", "curl http://files.example.net/x/y",
    "pip install pkg==45.7", "npm i pkg@45.7", "curl http://files.example.net:8080/x", "curl http://files.example.net/a/../y",
    "curl https://files.example.net:443/x/..", "curl http://45.8/", "curl http://files.example.net/x//../x",
])
def test_mentions_and_other_values_pass(monkeypatch, command):
    assert run(monkeypatch, command) == 0


def test_a_mention_of_a_hidden_name_is_reported_plainly(monkeypatch, capsys):
    stub(monkeypatch)
    guard.handle_bash({"command": "grep x.evil.example dns.log"})
    assert "evil.example" in capsys.readouterr().err


def test_no_top_level_domain_or_safe_parent_is_looked_up(monkeypatch):
    asked = stub(monkeypatch)
    guard.handle_bash({"command": "grep a.b.evil.example x.github.com log"})
    sent = set(asked)
    h = lambda k, v: hashlib.sha256(f"{k}:{v}".encode()).hexdigest()
    assert {h("domain", "b.evil.example"), h("domain", DOMAIN)} <= sent
    assert not {h("domain", "example"), h("domain", "com"), h("domain", "github.com")} & sent


@pytest.mark.parametrize("text,ip", [
    ("1532817950", IP), ("0x5b5cf21e", IP), ("0133.0134.0362.036", IP), ("91.6091294", IP), ("91.92.61982", IP),
    ("08.1.1.1", None), ("256.1.1.1", None), ("1.2.3.4.5", None), ("4294967296", None), ("0x", None),
])
def test_ipv4_reads_what_inet_aton_reads(text, ip):
    assert guard._ipv4(text) == ip


def test_versions_and_small_numbers_are_not_addresses():
    assert not guard._alt_ips("pip install a==1.2.3 b==3.12 && sleep 300 && head -n 1000 x")


@pytest.mark.parametrize("path,clean", [
    ("/a/../x", "/x"), ("/./x", "/x"), ("/x/.", "/x/"), ("/x/..", "/"), ("/../../x", "/x"), ("/a.b/c..d", "/a.b/c..d"),
    ("/x", "/x"), ("", ""), ("/a//../y", "/a/y"),
])
def test_dot_segments_resolve_as_a_client_sends_them(path, clean):
    assert guard._dot_free(path) == clean


def test_a_url_on_a_decimal_host_matches_the_listed_url(monkeypatch):
    """Only the URL is listed here, not its address."""
    keys = guard._url_keys("http://1532817950/x")
    assert hashlib.sha256(b"url:http://91.92.242.30/x").hexdigest() in keys


def test_a_blocking_row_wins_over_a_weaker_exact_one(monkeypatch):
    rows = {hashlib.sha256(b"domain:x.evil.example").hexdigest(): False,
            hashlib.sha256(b"domain:evil.example").hexdigest(): True}
    monkeypatch.setattr(guard, "_query", lambda p, v: dict(value=v, blockable=rows[v]) if v in rows else None)
    assert guard._lookup("x.evil.example")["blockable"]


def test_many_quoted_names_stay_fast(speed_limit):
    import time
    text = "curl " + " ".join(f"'n{i}'.example.com" for i in range(20_000))
    start = time.monotonic()
    guard._hidden_words(text, set())
    assert time.monotonic() - start < speed_limit(2.0)          # was 11.8 s: a count per name


SHARED = ["github.io", "pages.dev", "trycloudflare.com", "ngrok-free.app", "netlify.app", "vercel.app",
          "herokuapp.com", "co.uk",
          # Microsoft dev tunnels, every region by its *.devtunnels.ms rule, and InfinityFree (by hand)
          "euw.devtunnels.ms", "usw2.devtunnels.ms", "infinityfreeapp.com",
          # from the Public Suffix List: cloud storage, gateways, load balancers, app hosting,
          # dynamic DNS, site builders, second-level country endings
          "s3.eu-west-1.amazonaws.com", "execute-api.us-east-1.amazonaws.com",
          "elb.amazonaws.com", "azurewebsites.net", "run.app", "duckdns.org", "wixsite.com", "com.de"]


@pytest.mark.parametrize("host", SHARED)
def test_a_listed_shared_host_blocks_only_itself(monkeypatch, host):
    """If a shared host is ever listed, the sites under it are other people's."""
    monkeypatch.setitem(LISTED, hashlib.sha256(f"domain:{host}".encode()).hexdigest(), ("domain", host))
    assert run(monkeypatch, f"curl https://{host}/") == 2
    assert run(monkeypatch, f"curl https://alice.{host}/x") == 0
    assert run(monkeypatch, f"curl a.b.{host}") == 0


def test_a_listed_site_on_a_shared_host_blocks_names_under_it(monkeypatch):
    monkeypatch.setitem(LISTED, hashlib.sha256(b"domain:evil.github.io").hexdigest(), ("domain", "evil.github.io"))
    assert run(monkeypatch, "curl https://x.evil.github.io/") == 2
    assert run(monkeypatch, "curl https://alice.github.io/") == 0


def test_no_shared_host_or_anything_above_it_is_looked_up(monkeypatch):
    asked = stub(monkeypatch)
    guard.handle_bash({"command": "grep a.b.alice.github.io shop.example.co.uk log"})
    asked += [k for k in guard._forms("alice.github.io.")]
    h = lambda v: hashlib.sha256(f"domain:{v}".encode()).hexdigest()
    assert {h("b.alice.github.io"), h("alice.github.io"), h("example.co.uk")} <= set(asked)
    assert not {h("github.io"), h("co.uk"), h("io"), h("uk")} & set(asked)


def test_a_listed_site_under_a_star_rule_blocks_names_under_it(monkeypatch):
    """*.devtunnels.ms makes each region a shared host, not the tunnels on it."""
    site = "abc-8080.euw.devtunnels.ms"
    monkeypatch.setitem(LISTED, hashlib.sha256(f"domain:{site}".encode()).hexdigest(), ("domain", site))
    assert run(monkeypatch, f"curl https://x.{site}/") == 2
    assert run(monkeypatch, "curl https://other-8080.euw.devtunnels.ms/") == 0


def test_an_exception_rule_is_an_ordinary_site():
    assert guard._shared("x.ck") and not guard._shared("www.ck")
    h = lambda v: hashlib.sha256(f"domain:{v}".encode()).hexdigest()
    assert h("www.ck") in guard._forms("a.www.ck")


def test_the_public_suffix_list_is_read_in_both_parts():
    rules = guard._suffixes()
    assert len(rules) > 8000
    assert {"co.uk", "github.io", "*.compute.amazonaws.com", "*.devtunnels.ms"} <= rules


def test_the_update_script_keeps_star_and_exception_rules():
    spec = importlib.util.spec_from_file_location("update_tlds", _P.parents[2] / "scripts" / "update_tlds.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    text = "// c\ncom\nco.uk\n*.ck\n!www.ck\n\u5546\u696d.tw // note\n"
    assert mod.psl_rules(text) == sorted(["co.uk", "*.ck", "!www.ck", "xn--czrw28b.tw"])


def test_without_the_suffix_file_only_the_name_itself_is_looked_up(monkeypatch):
    monkeypatch.setattr(guard, "_SUFFIXES", None)
    monkeypatch.setattr(guard, "_SUFFIX_FILE", "/nonexistent/public-suffixes.txt")
    monkeypatch.setattr(guard, "_NOTES", [])
    h = lambda v: hashlib.sha256(f"domain:{v}".encode()).hexdigest()
    assert guard._domain_keys("alice.github.io") == [h("alice.github.io")]
    assert any("public-suffixes.txt could not be read" in n for n in guard._NOTES)


@pytest.mark.parametrize("text", ["", "# header only\n", "# h\nco.uk\ngithub.io\n",
                                  "# h\n" + "a.b\n" * 8999 + "a.b",     # empty, short, cut off mid-line,
                                  "# h\n" + "a.b\n" * 9000])            # or at a line's end
def test_an_empty_or_cut_off_suffix_file_is_treated_as_missing(monkeypatch, tmp_path, text):
    f = tmp_path / "public-suffixes.txt"
    f.write_text(text, encoding="utf-8")
    monkeypatch.setattr(guard, "_SUFFIXES", None)
    monkeypatch.setattr(guard, "_SUFFIX_FILE", str(f))
    monkeypatch.setattr(guard, "_NOTES", [])
    h = lambda v: hashlib.sha256(f"domain:{v}".encode()).hexdigest()
    assert guard._domain_keys("x.example.co.uk") == [h("x.example.co.uk")]
    assert any("is incomplete" in n for n in guard._NOTES)


def test_the_shipped_suffix_file_names_its_licence():
    head = (_P.parent / "public-suffixes.txt").read_text(encoding="utf-8").splitlines()[0]
    assert "https://publicsuffix.org" in head and "https://mozilla.org/MPL/2.0/" in head

    assert (_P.parents[2] / "scripts" / "update_tlds.py").read_text().count(repr(guard._SUFFIX_END)[1:-1]) == 1


def _update_tlds():
    spec = importlib.util.spec_from_file_location("update_tlds", _P.parents[2] / "scripts" / "update_tlds.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_the_update_script_holds_back_new_rules_on_or_under_a_listed_domain():
    asked = []
    listed = lambda d: asked.append(d) or d in {"evil.example", "bad.example"}
    rules = ["co.uk", "x.evil.example", "*.bad.example", "!www.bad.example", "fine.example"]
    kept, held = _update_tlds().review_added(rules, {"co.uk"}, listed)
    assert kept == ["!www.bad.example", "fine.example"]
    assert held == [("x.evil.example", "evil.example"), ("*.bad.example", "bad.example")]
    assert "co.uk" not in asked and "example" not in asked and "www.bad.example" not in asked


def test_the_update_script_writes_nothing_when_the_live_list_cannot_be_asked(monkeypatch):
    mod = _update_tlds()
    monkeypatch.setattr(guard, "_API_URL", "http://127.0.0.1:9")
    with pytest.raises(SystemExit, match="nothing written"):
        mod.is_listed("evil.example", guard)


def test_the_update_script_stops_when_the_live_list_has_no_row_for_the_known_entry(monkeypatch):
    mod = _update_tlds()
    assert mod.KNOWN[1] in (_P.parents[1] / "README.md").read_text()
    asked = []
    monkeypatch.setattr(mod, "is_listed", lambda d, g, kind="domain": asked.append((kind, d)) or False)
    with pytest.raises(SystemExit, match="nothing written"):
        mod.check_live_list(guard)
    assert asked == [mod.KNOWN]


def test_the_update_script_changes_no_file_when_a_write_fails(tmp_path, monkeypatch):
    mod = _update_tlds()
    a, b = tmp_path / "a.txt", tmp_path / "b.txt"
    a.write_text("old a"), b.write_text("old b")
    real = mod.os.replace
    monkeypatch.setattr(mod.os, "replace", lambda s, d: (_ for _ in ()).throw(OSError("disk")) if d == b else real(s, d))
    for order in ([(b, "new b", ""), (a, "new a", "")], [(a, "new a", ""), (b, "new b", "")]):
        with pytest.raises(OSError):
            mod.write_all(order)
        assert (a.read_text(), b.read_text()) == ("old a", "old b") and sorted(tmp_path.iterdir()) == [a, b]
    monkeypatch.undo()
    a.chmod(0o755)
    mod.write_all([(a, "new a", ""), (b, "new b", "")])
    assert a.stat().st_mode & 0o777 == 0o755  # the guard stays executable
    assert (a.read_text(), b.read_text()) == ("new a", "new b") and sorted(tmp_path.iterdir()) == [a, b]
