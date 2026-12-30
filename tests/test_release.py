"""Releases are tagged versions: every change to plugin/ bumps the version and adds a CHANGELOG line.

WHY: Claude Code updates an installed plugin only when its version changes, and #4 changed the
guard without changing 0.1.27, so nobody who had 0.1.27 got it. The three version strings must
agree (tests/test_mcp_server.py::test_versions_agree); this file checks the bump and the changelog.
"""
import json
import pathlib
import re
import subprocess

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
MANIFEST = "plugin/.claude-plugin/plugin.json"
LINE = re.compile(r"^- (\d+)\.(\d+)\.(\d+) \((\d{4}-\d{2}-\d{2})\): \S")
MAINS = ("origin/main", "main")


def git(*args):
    try:
        return subprocess.run(["git", "-C", str(ROOT), *args], capture_output=True, text=True)
    except FileNotFoundError:
        pytest.skip("git is not installed: no earlier version to compare with")


def read(path):
    return (ROOT / path).read_text(encoding="utf-8")


def version(text):
    v = json.loads(text)["version"]
    assert re.fullmatch(r"\d+\.\d+\.\d+", v), f"version {v!r} is not X.Y.Z"
    return tuple(int(n) for n in v.split("."))


def version_at(ref):
    out = git("show", f"{ref}:{MANIFEST}")
    assert out.returncode == 0, out.stderr
    return version(out.stdout)


def is_ancestor(a, b):
    return git("merge-base", "--is-ancestor", a, b).returncode == 0


def changelog():
    lines = [x for x in read("CHANGELOG.md").splitlines() if x.startswith("- ")]
    assert lines, "CHANGELOG.md has no '- X.Y.Z (YYYY-MM-DD): ...' lines"
    bad = [x for x in lines if not LINE.match(x)]
    assert not bad, f"CHANGELOG.md lines must read '- X.Y.Z (YYYY-MM-DD): what changed': {bad}"
    rows = [LINE.match(x).groups() for x in lines]
    dates = [r[3] for r in rows]
    assert dates == sorted(dates, reverse=True), "CHANGELOG.md dates must not go back up the list"
    return [tuple(int(n) for n in r[:3]) for r in rows]


def base():
    """The commit this change is measured against: where the branch left main, or, on main, the last commit."""
    if git("rev-parse", "--is-inside-work-tree").stdout.strip() != "true":
        pytest.skip("not a git checkout: no earlier version to compare with")
    head = git("rev-parse", "HEAD").stdout.strip()
    bases = [b for b in (git("merge-base", "HEAD", r).stdout.strip() for r in MAINS) if b and b != head]
    if bases:  # the newer fork point, in case one of main and origin/main is stale
        return max(bases, key=lambda b: sum(is_ancestor(o, b) for o in bases))
    prev = git("rev-parse", "--verify", "--quiet", "HEAD~1").stdout.strip()
    assert prev, "no main branch and no parent commit to compare with: fetch main (git fetch origin main)"
    return prev


def test_changelog_has_one_line_per_version_newest_first():
    versions = changelog()
    assert versions == sorted(set(versions), reverse=True), "CHANGELOG.md: one line per version, newest first"
    assert versions[0] == version(read(MANIFEST)), "CHANGELOG.md's top line is not the plugin's version"


def test_plugin_change_bumps_the_version():
    ref = base()
    diff = git("diff", "--name-only", ref, "--", "plugin")
    assert diff.returncode == 0, f"cannot diff against {ref[:7]}: {diff.stderr} (fetch more history)"
    changed = diff.stdout.splitlines()
    changed += git("ls-files", "--others", "--exclude-standard", "--", "plugin").stdout.splitlines()
    if not changed:
        return
    old, new = version_at(ref), version(read(MANIFEST))
    # main may have moved on and taken this number already: two branches cut at 0.1.29 can't both ship 0.1.30
    for tip in MAINS:
        if git("rev-parse", "--verify", "--quiet", tip).returncode == 0 and not is_ancestor(tip, "HEAD"):
            old = max(old, version_at(tip))
    assert new > old, (f"plugin/ changed since {ref[:7]} ({', '.join(changed[:5])}) but the version is still "
                       f"{'.'.join(map(str, new))}: bump it in plugin.json, marketplace.json and mcp-server.py "
                       "and add a CHANGELOG.md line (README: Releases)")


def test_the_guard_knows_this_versions_date():
    """The update note counts the copy's age from _RELEASED."""
    top = next(x for x in read("CHANGELOG.md").splitlines() if x.startswith("- "))
    released = re.search(r'^_RELEASED = "(\d{4}-\d{2}-\d{2})"', read("plugin/scripts/nullcone-guard.py"), re.M)
    assert released and released.group(1) == LINE.match(top).group(4), \
        "set _RELEASED in plugin/scripts/nullcone-guard.py to the top CHANGELOG.md line's date"


def install_steps(path):
    """The lines of the first ```bash block in a README."""
    m = re.search(r"^```bash\n(.*?)^```", read(path), re.M | re.S)
    assert m, f"{path} has no ```bash install block"
    return m.group(1).splitlines()


def test_both_readmes_give_the_same_install_steps():
    """The plugin guide once gave a different, one-line command that skipped adding the marketplace."""
    steps = install_steps("README.md")
    assert steps == ["claude plugin marketplace add maco144/nullcone-security",
                     "claude plugin install nullcone@nullcone"]
    assert install_steps("plugin/README.md") == steps
    assert "/plugin install" not in read("README.md") + read("plugin/README.md")
