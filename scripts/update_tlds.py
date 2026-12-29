#!/usr/bin/env python3
"""Refresh the domain endings the guard reads, before a release: python3 scripts/update_tlds.py

The top-level endings from IANA go into nullcone-guard.py. The multi-part endings and shared hosts
of the Public Suffix List (both parts, ICANN and private) go into plugin/scripts/public-suffixes.txt."""
import pathlib
import re
import textwrap
import urllib.request

URL = "https://data.iana.org/TLD/tlds-alpha-by-domain.txt"
PSL_URL = "https://publicsuffix.org/list/public_suffix_list.dat"
SCRIPTS = pathlib.Path(__file__).resolve().parents[1] / "plugin" / "scripts"
GUARD = SCRIPTS / "nullcone-guard.py"
SUFFIXES = SCRIPTS / "public-suffixes.txt"


def fetch(url: str) -> str:
    with urllib.request.urlopen(url, timeout=30) as resp:
        return resp.read().decode("utf-8")


def update_tlds() -> None:
    head, *lines = fetch(URL).splitlines()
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


def psl_rules(text: str) -> list:
    """The list's rules of two or more labels (*.x and !x kept as written), each also in its
    xn-- form when it has one, sorted."""
    rules = set()
    for line in text.splitlines():
        rule = line.split("//")[0].strip().lower()
        if "." not in rule:
            continue
        rules.add(rule)
        if not rule.isascii():
            mark = rule[0] if rule[0] in "*!" else ""
            try:
                rules.add(mark + ".".join(l if l == "*" else l.encode("idna").decode()
                                          for l in rule[len(mark):].split(".")))
            except UnicodeError:
                pass
    return sorted(rules)


def update_suffixes() -> None:
    text = fetch(PSL_URL)
    if "===BEGIN ICANN DOMAINS===" not in text or "===BEGIN PRIVATE DOMAINS===" not in text:
        raise SystemExit("unexpected Public Suffix List: a part is missing")
    rules = psl_rules(text)
    if len(rules) < 8000 or not all(re.fullmatch(r"[*!]?[^\s*!/]+", r) for r in rules):
        raise SystemExit(f"unexpected Public Suffix List: {len(rules)} rules")
    version = re.search(r"VERSION: (\S+)", text)
    SUFFIXES.write_text(f"# Public Suffix List (publicsuffix.org, MPL 2.0), {version.group(1) if version else 'no version'}."
                        " Rules of two or more labels. Refresh with scripts/update_tlds.py.\n"
                        + "\n".join(rules) + "\n", encoding="utf-8")
    print(f"{len(rules)} public suffix rules")


if __name__ == "__main__":
    update_tlds()
    update_suffixes()
