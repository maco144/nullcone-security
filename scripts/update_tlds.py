#!/usr/bin/env python3
"""Refresh the domain endings the guard reads, before a release: python3 scripts/update_tlds.py

The top-level endings from IANA go into nullcone-guard.py. The multi-part endings and shared hosts
of the Public Suffix List (both parts, ICANN and private) go into plugin/scripts/public-suffixes.txt.

Anyone who owns a domain can add it to the list's private part, and the guard stops looking up the
domains above a listed suffix. So the rules added since the last public-suffixes.txt are printed and
checked against the live Nullcone list: a rule whose domain, or a domain above it, is listed is held
back (not written) and the script exits 1. It writes nothing if the live list cannot be asked."""
import importlib.util
import pathlib
import re
import sys
import textwrap
import urllib.error
import urllib.request

URL = "https://data.iana.org/TLD/tlds-alpha-by-domain.txt"
PSL_URL = "https://publicsuffix.org/list/public_suffix_list.dat"
SCRIPTS = pathlib.Path(__file__).resolve().parents[1] / "plugin" / "scripts"
GUARD = SCRIPTS / "nullcone-guard.py"
SUFFIXES = SCRIPTS / "public-suffixes.txt"


def fetch(url: str) -> str:
    with urllib.request.urlopen(url, timeout=30) as resp:
        return resp.read().decode("utf-8")


def tlds_update():
    """Fetch and check the IANA list; return the function that writes it."""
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
    return lambda: (GUARD.write_text(new), print(f"{len(tlds)} endings, version {version}"))


def psl_rules(text: str) -> list:
    """The list's rules of two or more labels (*.x and !x kept as written), in xn-- form as the
    guard reads names, sorted."""
    rules = set()
    for line in text.splitlines():
        rule = line.split("//")[0].strip().lower()
        if "." not in rule:
            continue
        if not rule.isascii():
            mark = rule[0] if rule[0] in "*!" else ""
            try:
                rule = mark + ".".join(l if l == "*" else l.encode("idna").decode()
                                       for l in rule[len(mark):].split("."))
            except UnicodeError:
                continue
        rules.add(rule)
    return sorted(rules)


def _guard():
    spec = importlib.util.spec_from_file_location("nullcone_guard", GUARD)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def is_listed(domain: str, guard) -> bool:
    """Whether the live list has a row for domain (any row: a held-back rule only keeps the guard
    looking up the domains above it, as it did before the rule existed). Exits if it cannot tell."""
    url = f"{guard._API_URL}/v1/ioc?hash={guard._value_hash('domain', domain)}"
    req = urllib.request.Request(url, headers={"User-Agent": "nullcone-claude-code-plugin/0.1"})
    try:
        with urllib.request.urlopen(req, timeout=15):
            return True
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return False
        raise SystemExit(f"live list check failed for {domain}: HTTP {e.code}; nothing written")
    except OSError as e:
        raise SystemExit(f"live list check failed for {domain}: {e}; nothing written")


def review_added(rules: list, old: set, listed) -> tuple:
    """Split the rules not in old into (kept, held). An exception rule (!x) only brings lookups back,
    so it is kept unasked; any other rule is held if its domain or one above it, short of the
    top-level ending, is listed. held is [(rule, listed domain)]."""
    kept, held = [], []
    for rule in rules:
        if rule in old:
            continue
        labels = rule.removeprefix("*.").split(".")
        hit = None if rule[0] == "!" else next(
            (d for d in (".".join(labels[i:]) for i in range(len(labels) - 1)) if listed(d)), None)
        (held.append((rule, hit)) if hit else kept.append(rule))
    return kept, held


def old_rules() -> set:
    """The rules in the last public-suffixes.txt. Without it every rule would count as added."""
    try:
        text = SUFFIXES.read_text(encoding="utf-8")
    except OSError as e:
        raise SystemExit(f"{SUFFIXES} unreadable ({e}): restore it from git first")
    return {line for line in text.splitlines() if line and line[0] != "#"}


def suffixes_update():
    """Fetch and check the Public Suffix List; return the function that writes it."""
    text = fetch(PSL_URL)
    if "===BEGIN ICANN DOMAINS===" not in text or "===BEGIN PRIVATE DOMAINS===" not in text:
        raise SystemExit("unexpected Public Suffix List: a part is missing")
    rules = psl_rules(text)
    least = int(re.search(r"^_MIN_SUFFIX_RULES = (\d+)", GUARD.read_text(), re.M).group(1))
    if len(rules) < least or not all(re.fullmatch(r"[*!]?[^\s*!/]+", r) for r in rules):
        raise SystemExit(f"unexpected Public Suffix List: {len(rules)} rules")
    guard = _guard()
    kept, held = review_added(rules, old_rules(), lambda d: is_listed(d, guard))
    print(f"{len(kept) + len(held)} public suffix rules added since the last public-suffixes.txt:")
    for rule in kept:
        print(f"  added      {rule}")
    for rule, hit in held:
        print(f"  HELD BACK  {rule}  ({hit} is on the live list; review it before adding)")
    rules = [r for r in rules if r not in {r for r, _ in held}]
    version = re.search(r"VERSION: (\S+)", text)
    body = (f"# Public Suffix List (https://publicsuffix.org), under the Mozilla Public License 2.0"
            f" (https://mozilla.org/MPL/2.0/), {version.group(1) if version else 'no version'}."
            " Rules of two or more labels. Refresh with scripts/update_tlds.py.\n"
            + "\n".join(rules) + "\n# End of list.\n")
    return lambda: (SUFFIXES.write_text(body, encoding="utf-8"), print(f"{len(rules)} public suffix rules")), held


if __name__ == "__main__":
    write_suffixes, held = suffixes_update()
    writes = [tlds_update(), write_suffixes]          # both checked before either file is written
    for write in writes:
        write()
    if held:
        sys.exit(f"{len(held)} rule(s) held back, not written: review them before the release")
