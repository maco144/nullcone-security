#!/usr/bin/env python3
"""Refresh the domain endings in nullcone-guard.py from IANA. Run before a release: python3 scripts/update_tlds.py"""
import pathlib
import re
import textwrap
import urllib.request

URL = "https://data.iana.org/TLD/tlds-alpha-by-domain.txt"
GUARD = pathlib.Path(__file__).resolve().parents[1] / "plugin" / "scripts" / "nullcone-guard.py"


def main() -> None:
    with urllib.request.urlopen(URL, timeout=30) as resp:
        head, *lines = resp.read().decode("ascii").splitlines()
    tlds = sorted(line.strip().lower() for line in lines if line.strip())
    if len(tlds) < 1400 or not all(re.fullmatch(r"[a-z0-9-]{2,63}", t) for t in tlds):
        raise SystemExit(f"unexpected list: {len(tlds)} entries, {head!r}")
    version = re.search(r"Version (\d+)", head).group(1)
    block = (f'# IANA list, version {version}.\n_IANA_TLDS = """\n'
             + textwrap.fill(" ".join(tlds), 118, break_on_hyphens=False) + '\n"""\n')
    src = GUARD.read_text()
    new, n = re.subn(r'# IANA list, version \d+\.\n_IANA_TLDS = """\n.*?"""\n', lambda _: block, src, flags=re.S)
    if n != 1:
        raise SystemExit("marker not found in nullcone-guard.py")
    GUARD.write_text(new)
    print(f"{len(tlds)} endings, version {version}")


if __name__ == "__main__":
    main()
