#!/usr/bin/env python3
"""
0.1.8: ws:// and wss:// URLs are extracted and looked up like http(s) ones.

WHY: TunnelVX (MalwareTech, 2026-12) runs bytecode streamed from a wss:// C2, and since
2026-12-16 the corpus stores ws(s) URLs. The guard's URL pattern was https?:// only, so an
exact C2 URL row could never match. The host was still caught as a domain, but the URL row
never matched. Reach vs mention is unchanged: a WebSocket client reaches, grep does not.

Reserved values only (RFC 6761 / RFC 5737). No DB, no network.
"""
import importlib.util
import os
import sys

spec = importlib.util.spec_from_file_location(
    "guard", os.path.join(os.path.dirname(__file__), "..", "plugin", "scripts", "nullcone-guard.py")
)
guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guard)

WSS = "wss://c2.example/api/streams/v1/data"
WS = "ws://203.0.113.7:8080/api/v3/auth/validate"


def check() -> list[str]:
    fails = []
    for url in (WSS, WS):
        got = guard._extract_indicators(f"connect to {url} now")["url"]
        if url not in got:
            fails.append(f"not extracted: {url!r} -> {sorted(got)}")
    if guard._extract_indicators("see https://c2.example/x")["url"] != {"https://c2.example/x"}:
        fails.append("http(s) extraction regressed")
    if guard._extract_indicators("ftp://c2.example/x and gopher://c2.example/y")["url"]:
        fails.append("non-web schemes should still not be extracted as URLs")
    for cmd, expect in ((f"websocat {WSS}", True), (f"wscat -c {WS}", True),
                        (f"grep '{WSS}' capture.log", False)):
        got = bool(guard._reaching_values(cmd, {WSS, WS}))
        if got != expect:
            fails.append(f"reach {cmd!r}: expected {expect}, got {got}")
    return fails


def main() -> int:
    fails = check()
    if fails:
        print(f"FAIL {len(fails)}\n  " + "\n  ".join(fails))
        return 1
    print("PASS ws/wss URL extraction + reach (7 checks)")
    return 0


def test_ws_urls():
    assert check() == []


if __name__ == "__main__":
    sys.exit(main())
