"""0.1.19: `npm install <malware>` and its relatives. No network: the list and the registry are stubbed."""
import hashlib
import importlib.util
import json
import os
import pathlib
import urllib.error

import pytest

_P = pathlib.Path(__file__).resolve().parents[1] / "plugin" / "scripts" / "nullcone-guard.py"
spec = importlib.util.spec_from_file_location("guard_packages", _P)
guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guard)

EVIL = {"npm:evil": None, "npm:@bad/evil": None, "npm:create-evil": None, "npm:@bad/create": None, "pypi:evil-pkg": None,
        "npm:hijacked": ["5.6.1"], "pypi:hijacked": ["2.0"], "npm:Legacy": None}


def h(package):
    return hashlib.sha256(f"skill:{package}".lower().encode()).hexdigest()


class Net:
    def __init__(self):
        self.sent, self.asked = [], []
        self.tier, self.severity, self.down = "community", 8, False
        self.registry = {"hijacked": ({"5.6.0", "5.6.2"}, {"latest": "5.6.2"})}

    def matches(self, hashes):
        self.sent.append(hashes)
        if self.down:
            return None
        return [{"hash": h(p), "package": p, "severity": self.severity, "confidence_tier": self.tier,
                 "confidence_score": 0.6, "family_name": "X", "versions": v} for p, v in EVIL.items() if h(p) in hashes]

    def published(self, provider, name):
        self.asked.append((provider, name))
        return self.registry.get(name, (set(), {}))


@pytest.fixture
def net(monkeypatch):
    n = Net()
    monkeypatch.setattr(guard, "_package_matches", n.matches)
    monkeypatch.setattr(guard, "_published", n.published)
    guard._NOTES.clear()
    return n


def run(cmd, cwd="/"):
    guard._NOTES.clear()
    try:
        guard.handle_packages(cmd, str(cwd))
    except SystemExit as e:
        return "block" if e.code == 2 else "?"
    return "note" if guard._NOTES else "allow"


@pytest.mark.parametrize("cmd", [
    "npm install evil", "npm i evil", "npm add -D evil@1.2.3", "npm install --save-dev evil@^1", "npm i -g evil",
    "npm --prefix web install evil", "npm install react evil 2>&1 | tail -5", "cd /tmp && npm install evil",
    "npm install @bad/evil", "npm install ok@npm:evil@1.0.0", "sudo npm i -g evil", "CI=1 npm install evil",
    "npm install evil>/dev/null", "(npm install evil)", "npm install 'evil'", "npm install evil # needed",
    "npx evil --flag", "npx -y evil@latest", "npx -p evil some-command", "npx --package=evil some-command",
    "npm exec evil", "npm exec -- evil", "npm x evil", "npm create evil", "npm init evil@latest", "npm init @bad",
    "pnpm add evil", "pnpm dlx evil", "pnpx evil", "yarn add evil", "yarn global add evil", "yarn dlx evil",
    "bun add evil", "bunx evil", "bun x evil", "corepack pnpm add evil",
    "bash -c 'npm install evil'", "sh -lc 'cd x; npm i evil'", "ssh box 'npm install evil'", "ssh box npm install evil",
    "docker run --rm node:22 npm install evil", "docker exec -it web npm i evil", "docker run node sh -c 'npm i evil'",
    "timeout 60 npm install evil", "x=$(npm install evil)", "npm test || npm install evil", "bash <<EOF\nnpm install evil\nEOF",
    "pip install evil-pkg", "pip3 install Evil_Pkg", "pip install 'evil.pkg[extra]>=1'", "python3 -m pip install -U evil-pkg",
    "pip install -i https://pypi.org/simple evil-pkg", "uv pip install evil-pkg", "uv add evil-pkg", "uvx evil-pkg",
    "uvx --from evil-pkg tool", "uv tool install evil-pkg", "uv tool run evil-pkg", "uv run --with evil-pkg x.py",
    "pipx install evil-pkg", "pipx run evil-pkg", "pipx inject app evil-pkg", "poetry add evil-pkg@^1", "pdm add evil-pkg",
    "/usr/bin/npm install evil", "npm install Legacy",
])
def test_installs_of_malware_are_blocked(net, cmd):
    assert run(cmd) == "block"


@pytest.mark.parametrize("cmd", [
    "npm run evil", "npm test evil", "npm view evil", "npm uninstall evil", "npm ls evil", "npm run build -- evil",
    "echo npm install evil", "grep -r 'npm install evil' docs", "git commit -m 'block npm install evil'",
    "gh issue create --title 'npm install evil'", "cat > note.md <<'EOF'\nnpm install evil\nEOF",
    "npm install ./evil", "npm install ../evil", "npm install evil/repo", "npm install git+https://x.example/evil.git",
    "npm install evil.tgz", "npm install $EVIL", "npm install --registry evil react", "npm install react -w evil",
    "npm install legacy", "pip install react", "pip uninstall evil-pkg", "pip install ./evil-pkg", "pip show evil-pkg",
    "pip install 'ok @ https://x.example/evil-pkg.whl'", "python3 evil.py npm install evil", "npmx install evil",
    "my-npm install evil", "apt install npm evil", "uv run evil-pkg", "pip install --target evil-pkg requests",
    "npx @scope", "npm", "yarn evil", "pnpm evil",
    "npx tsc -p evil", "npx serve -p evil", "npx prettier evil", "npm exec tsc -- -p evil", "npx ls npm install evil",
    "uvx ruff check evil-pkg", "uv run app.py --with evil-pkg", "uv tool run ruff --from evil-pkg", "pipx run black evil-pkg",
])
def test_everything_else_is_allowed(net, cmd):
    assert run(cmd) == "allow"


def test_hijacked_release_only_blocks_when_it_would_be_installed(net):
    assert run("npm install hijacked@5.6.1") == "block" and not net.asked       # named exactly: no registry
    assert run("npm install hijacked@5.6.2") == "allow" and not net.asked
    assert run("npm install hijacked") == "allow"                               # 5.6.1 was taken down
    assert run("npm install 'hijacked@^5'") == "allow"
    net.registry["hijacked"] = ({"5.6.0", "5.6.1"}, {"latest": "5.6.1", "old": "5.6.0"})
    assert run("npm install hijacked") == "block" and "hijacked@5.6.1" in guard_err(net, "npm install hijacked")
    assert run("npm install hijacked@old") == "allow"
    assert run("npm install 'hijacked@^5'") == "block" and run("npm install hijacked@~5.5") == "allow"
    assert run("npm install 'hijacked@>=5 <6'") == "note" and "Pin another version" in guard._NOTES[0]
    net.registry["hijacked"] = None
    assert run("npm install hijacked") == "note"
    net.registry["hijacked"] = ({"2.0"}, {"latest": "2.0"})
    assert run("pip install hijacked==2.0") == "block" and run("pip install hijacked==1.9") == "allow"
    assert run("pip install hijacked") == "block"


def test_a_name_npm_took_down_is_called_a_typo(net):
    net.registry["hijacked"] = ({"0.0.1-security"}, {"latest": "0.0.1-security"})
    assert run("npm install hijacked") == "note" and "typo" in guard._NOTES[0]


@pytest.mark.parametrize("spec,want", [
    ("^1.0.0", "1.9.0"), ("^1.2", "1.9.0"), ("~1.2.0", "1.2.9"), ("1.2", "1.2.9"), ("1.x", "1.9.0"), ("1", "1.9.0"),
    ("^0.2.3", "0.2.5"), ("^0.0.3", "0.0.3"), (">=1.0.0", "2.0.0"), ("*", "2.0.0"), ("^9", ""), ("^2.0.0", "2.0.0"),
    (">=1 <2", None), ("1.0.0 || 2.0.0", None), ("beta", None)])
def test_npm_ranges(spec, want):
    have = {"0.0.3", "0.0.4", "0.2.3", "0.2.5", "0.3.0", "1.0.0", "1.2.9", "1.9.0", "2.0.0", "2.1.0", "3.0.0-rc.1"}
    assert guard._npm_pick(spec, have, "2.0.0") == want


def guard_err(net, cmd):
    import contextlib
    import io
    buf = io.StringIO()
    with contextlib.redirect_stderr(buf), pytest.raises(SystemExit):
        guard.handle_packages(cmd, "/")
    return buf.getvalue()


def test_the_registry_never_hears_an_unlisted_name(net):
    run("npm install @mycorp/secret-billing evil")
    assert net.asked == []
    assert net.sent and all(len(x) == 64 for x in net.sent[0])
    assert "secret-billing" not in json.dumps(net.sent)


def test_tier_severity_and_outage(net):
    net.tier = "unverified"
    assert run("npm install evil") == "note"
    net.tier, net.severity = "community", 3                 # token-farming spam, not malware
    assert run("npm install evil") == "allow"
    net.severity, net.down = 8, True
    assert run("npm install evil") == "note" and "not checked" in guard._NOTES[0]


LOCKS = {
    "package-lock.json": json.dumps({"lockfileVersion": 3, "packages": {
        "": {"name": "evil"}, "node_modules/react": {"version": "19.0.0"},
        "node_modules/react/node_modules/hijacked": {"version": "5.6.1"},
        "packages/evil": {"version": "1.0.0"}, "node_modules/evil": {"resolved": "packages/evil", "link": True}}}),
    "npm-shrinkwrap.json": json.dumps({"lockfileVersion": 1, "dependencies": {
        "react": {"version": "19.0.0", "dependencies": {"hijacked": {"version": "5.6.1"}}}}}),
    "yarn.lock": '# yarn lockfile v1\n\n"@a/b@^1.0.0":\n  version "1.0.0"\n\nhijacked@^5.0.0, hijacked@^5.6.0:\n  version "5.6.1"\n',
    "bun.lock": '{\n  "lockfileVersion": 1,\n  "workspaces": {\n    "": { "name": "evil", "dependencies": { "react": "^19", }, },\n  },\n'
                '  "packages": {\n    "react": ["react@19.0.0", "", {}, "sha512-x=="],\n\n'
                '    "evil": ["evil@workspace:packages/evil"],\n\n'
                '    "react/alias": ["hijacked@5.6.1", "", { "dependencies": { "a": "^1" } }, "sha512-x=="],\n  }\n}\n',
    "pnpm-lock.yaml": "lockfileVersion: '9.0'\n\npackages:\n\n  '@a/b@1.0.0':\n    resolution: {}\n\n  hijacked@5.6.1(react@19.0.0):\n    resolution: {}\n",
}


@pytest.mark.parametrize("lock,cmd", [
    ("package-lock.json", "npm install"), ("package-lock.json", "npm ci"), ("package-lock.json", "npm i react"),
    ("npm-shrinkwrap.json", "npm ci"), ("yarn.lock", "yarn"), ("yarn.lock", "yarn install --frozen-lockfile"),
    ("bun.lock", "bun install"), ("bun.lock", "bun i --frozen-lockfile"), ("bun.lock", "bun add react"),
    ("pnpm-lock.yaml", "pnpm i"), ("pnpm-lock.yaml", "pnpm install --frozen-lockfile")])
def test_a_poisoned_lockfile_stops_a_bare_install(net, tmp_path, lock, cmd):
    (tmp_path / "package.json").write_text('{"dependencies": {"react": "^19"}}')
    (tmp_path / lock).write_text(LOCKS[lock])
    (tmp_path / "src").mkdir()
    assert run(cmd, tmp_path) == "block"
    assert run(cmd, tmp_path / "src") == "block"
    assert run(f"cd {tmp_path} && {cmd}") == "block"
    assert run(f"if ! {cmd}; then echo no; fi", tmp_path) == "block"
    assert run("npm run build", tmp_path) == "allow"
    assert run(f"docker run node {cmd}", tmp_path) == "allow"          # another machine's project
    (tmp_path / lock).write_text(LOCKS[lock].replace("5.6.1", "5.6.2"))
    assert run(cmd, tmp_path) == "allow"
    assert len(net.sent[-1]) >= 2                                       # in one request


@pytest.mark.parametrize("lock,mgr", [("package-lock.json", "npm"), ("bun.lock", "bun"), ("yarn.lock", "yarn")])
def test_the_fix_for_a_poisoned_lockfile_is_not_blocked(net, tmp_path, lock, mgr):
    (tmp_path / "package.json").write_text('{"dependencies": {"hijacked": "5.6.1"}}')
    (tmp_path / lock).write_text(LOCKS[lock])
    for good in ("5.6.2", "latest"):
        assert run(f"{mgr} add hijacked@{good}", tmp_path) == "allow"
    assert run(f"{mgr} upgrade", tmp_path) == "allow"
    for bad in ("add hijacked", "add hijacked@^5", "add hijacked@5.6.1", "add react@19.0.0"):
        assert run(f"{mgr} {bad}", tmp_path) == "block", bad
    net.registry["hijacked"] = ({"5.6.1"}, {"latest": "5.6.1"})
    assert run(f"{mgr} upgrade", tmp_path) == "block"


def test_binary_bun_lockfile_says_it_was_not_read(net, tmp_path):
    (tmp_path / "package.json").write_text('{"dependencies": {"react": "^19"}}')
    (tmp_path / "bun.lockb").write_bytes(b"#!/usr/bin/env bun\n\0\1")
    assert run("bun install", tmp_path) == "note" and "bun.lockb" in guard._NOTES[0]


PY_LOCKS = {
    "uv.lock": 'version = 1\nrequires-python = ">=3.12"\n\n[[package]]\nname = "evil-pkg"\nversion = "0.1.0"\n'
               'source = { editable = "." }\ndependencies = [\n    { name = "hijacked" },\n]\n\n[[package]]\n'
               'name = "evil_pkg"\nversion = "1.0"\nsource = { git = "https://x.example/a?rev=1#ab" }\n\n[[package]]\n'
               'name = "hijacked"\nversion = "2.0"\nsource = { registry = "https://pypi.org/simple" }\n'
               'wheels = [\n    { url = "https://x.example/a.whl" },\n]\n\n[package.metadata]\nrequires-dist = []\n',
    "poetry.lock": '# generated\n\n[[package]]\nname = "evil-pkg"\nversion = "1.0"\nfiles = []\n\n[package.dependencies]\n'
                   'a = "*"\n\n[package.source]\ntype = "git"\nurl = "https://x.example"\n\n[[package]]\nname = "Hijacked"\n'
                   'version = "2.0"\nfiles = [\n    {file = "a.whl", hash = "sha256:ab"},\n]\n\n[package.source]\n'
                   'type = "legacy"\nurl = "https://pypi.example"\nreference = "x"\n\n[metadata]\nlock-version = "2.1"\n',
    "pdm.lock": '# generated\n\n[metadata]\ngroups = ["default"]\n\n[[metadata.targets]]\nrequires_python = ">=3.9"\n\n'
                '[[package]]\nname = "evil-pkg"\nversion = "1.0"\ngit = "https://x.example/a.git"\nrevision = "ab"\n\n'
                '[[package]]\nname = "evil-pkg"\nversion = "1.1"\neditable = true\npath = "./sub"\n\n'
                '[[package]]\nname = "hijacked"\nversion = "2.0"\nsummary = "x"\ngroups = ["default"]\n'
                'files = [\n    {file = "a.whl", hash = "sha256:ab"},\n]\n',
    "Pipfile.lock": json.dumps({"_meta": {"hash": {"sha256": "ab"}, "sources": [{"name": "pypi"}]}, "default": {
        "evil-pkg": {"git": "https://x.example/a.git", "ref": "ab"}, "evil_pkg": {"path": "./x", "version": "==1.0"}},
        "develop": {"hijacked": {"hashes": ["sha256:ab"], "index": "pypi", "version": "==2.0"}}}, indent=4)}


@pytest.mark.parametrize("lock,cmds", [
    ("uv.lock", ("uv sync", "uv sync --frozen --extra dev", "uv run pytest", "uv run -p 3.12 pytest", "uv add requests",
                 "python3 -m uv sync")),
    ("poetry.lock", ("poetry install", "poetry install --no-root --with dev", "poetry sync", "poetry add requests")),
    ("pdm.lock", ("pdm install", "pdm install --prod -G docs", "pdm sync --clean", "pdm add -dG test requests")),
    ("Pipfile.lock", ("pipenv install", "pipenv install --dev --deploy", "pipenv sync", "pipenv install requests",
                      "pipenv install --ignore-pipfile", "python3 -m pipenv sync"))])
def test_python_lockfiles(net, tmp_path, lock, cmds):
    net.registry["hijacked"] = ({"1.9", "2.1"}, {"latest": "2.1"})
    (tmp_path / lock).write_text(PY_LOCKS[lock])
    (tmp_path / "src").mkdir()
    for cmd in cmds:
        assert run(cmd, tmp_path) == "block", cmd
        assert run(cmd, tmp_path / "src") == "block", cmd
    mgr = cmds[0].split()[0]
    if mgr != "pipenv":
        assert run(f"{cmds[0]} {'-p' if mgr == 'pdm' else '--directory'} {tmp_path}") == "block"
    assert run(f"{mgr} {'install' if mgr == 'pipenv' else 'add'} hijacked==2.1", tmp_path) == "allow"       # the fix
    assert run("uv sync --upgrade" if mgr == "uv" else f"{mgr} update", tmp_path) == "allow"
    assert run("uv sync -P hijacked" if mgr == "uv" else f"{mgr} update hijacked", tmp_path) == "allow"
    for other in ("uv pip install requests", "uv tool install ruff", "uvx ruff", "uv run --no-project x.py", "uv lock",
                  "uv run --no-sync x", "poetry run pytest", "poetry show", "pdm run test", "pdm list", "pipenv run test",
                  "pipenv graph", "pipenv shell", "pip install requests", f"docker run img {cmds[0]}"):
        assert run(other, tmp_path) == "allow", other
    (tmp_path / lock).write_text(PY_LOCKS[lock].replace('2.0"', '2.1"'))
    assert run(cmds[0], tmp_path) == "allow"                            # and neither evil-pkg is from an index


@pytest.mark.parametrize("bad", ["{not json", "[]", "null", '{"default": []}', '{"default": {"a": 1}}', "\\0"])
def test_a_broken_pipfile_lock_says_it_was_not_read(net, tmp_path, bad):
    (tmp_path / "Pipfile.lock").write_text(bad)
    assert run("pipenv sync", tmp_path) == "note" and "Pipfile.lock" in guard._NOTES[0]
    assert run("pipenv install evil-pkg", tmp_path) == "block"


def test_pdm_other_lockfile(net, tmp_path):
    (tmp_path / "pdm.lock").write_text("")
    (tmp_path / "pdm.win.lock").write_text(PY_LOCKS["pdm.lock"])
    assert run("pdm sync", tmp_path) == "allow" and run("pdm sync -L pdm.win.lock", tmp_path) == "block"


PYPROJECT = """
[project]   # evil-pkg
name = "shop"
description = '''
dependencies = ["evil-pkg"]
'''
dependencies = [
    "requests[socks]>=2",   # "evil-pkg"
    %s
]
[project.optional-dependencies]
dev = ["pytest", "shop[x]"]
[project.scripts]
evil-pkg = "shop:main"
[tool.ruff]
select = ["evil-pkg"]
"""


@pytest.mark.parametrize("extra,want", [
    ('"evil-pkg"', "block"), ("'Evil_Pkg >=1 ; python_version < \"4\"',", "block"), ('"hijacked==2.0"', "block"),
    ('"hijacked (==2.0)"', "block"), ('"hijacked"', "allow"), ('"hijacked==1.9"', "allow"), ("", "allow"),
    ('"evil-pkg @ git+https://x.example/a"', "allow"),
    (']\n[dependency-groups]\ndev = [{include-group = "evil-pkg"}, "evil-pkg"', "block"),
    (']\n[dependency-groups]\ndev = [{include-group = "evil-pkg"}', "allow"),
    (']\noptional-dependencies.x = ["evil-pkg"', "block"), (']\n[tool.poetry.dependencies]\nhijacked.version = "2.0"\n[x]\ny = [', "block"),
    (']\n[tool.poetry.dependencies."evil.pkg"]\nversion = "2.0"\n[x]\ny = [', "block"),
    (']\n[build-system]\nrequires = ["evil-pkg"', "block"), (']\n[tool.uv]\ndev-dependencies = ["evil-pkg"', "block"),
    ('"evil-pkg"]\n[tool.uv.sources]\nevil_pkg = { git = "https://x.example/a" }\n[x]\ny = [', "allow"),
    ('"evil-pkg"]\n[tool.uv.sources]\nevil-pkg.workspace = true\n[x]\ny = [', "allow"),
    (']\n[[tool.poetry.dependencies.hijacked]]\nversion = "1.9"\n[[tool.poetry.dependencies.hijacked]]\nversion = "2.0"\n'
     '[x]\ny = [', "block"),
    (']\n[tool.pdm.dev-dependencies]\nt = ["evil-pkg"', "block"),
    (']\n[tool.poetry.dependencies]\npython = "^3.9"\nevil-pkg = "^1.0"\n[x]\ny = [', "block"),
    (']\n[tool.poetry.group.dev.dependencies]\nhijacked = { version = "2.0", optional = true }\n[x]\ny = [', "block"),
    (']\n[tool.poetry.dependencies.hijacked]\nversion = "2.0"\nextras = ["a"]\n[x]\ny = [', "block"),
    (']\n[tool.poetry.dependencies]\nevil-pkg = { git = "https://x.example/a" }\n[x]\ny = [', "allow"),
    (']\n[tool.poetry.dependencies]\nhijacked = [{ version = "1.9", python = "<3" }, { version = "2.0" }]\n[x]\ny = [', "block"),
])
def test_pyproject_without_a_lockfile(net, tmp_path, extra, want):
    net.registry["hijacked"] = ({"1.9", "2.1"}, {"latest": "2.1"})
    (tmp_path / "pyproject.toml").write_text(PYPROJECT % extra)
    (tmp_path / "src").mkdir()
    for cmd in ("uv sync", "uv run pytest", "uv add rich", "poetry install", "pdm install", "pip install -e .",
                "pip install '.[dev]'", "uv pip install -r pyproject.toml", "python3 -m pip install ./"):
        assert run(cmd, tmp_path) == want, cmd
    assert run("uv sync", tmp_path / "src") == want
    for cmd in ("pytest", "uv pip install rich", "pipenv install", "pip install rich", "uv tool install ruff"):
        assert run(cmd, tmp_path) == "allow", cmd


@pytest.mark.parametrize("line,want", [
    ('evil-pkg = "*"', "block"), ('hijacked = "==2.0"', "block"), ('hijacked = {version = "==2.0", extras = ["a"]}', "block"),
    ('evil-pkg = {git = "https://x.example/a"}', "allow"), ('evil-pkg = {path = ".", editable = true}', "allow"),
    ('hijacked = "*"', "allow"), ('[scripts]\nevil-pkg = "python x.py"', "allow"), ('[dev-packages]\nevil-pkg = "*"', "block")])
def test_pipfile_without_a_lockfile(net, tmp_path, line, want):
    (tmp_path / "Pipfile").write_text('[[source]]\nname = "evil-pkg"\nurl = "https://pypi.org/simple"\n\n[packages]\n'
                                      f'requests = "*"\n{line}\n\n[requires]\npython_version = "3.12"\n')
    assert run("pipenv install", tmp_path) == want and run("pipenv install --dev requests", tmp_path) == want


def test_lockfile_version_wins_over_pyproject(net, tmp_path):
    net.registry["hijacked"] = ({"2.0"}, {"latest": "2.0"})
    (tmp_path / "pyproject.toml").write_text(PYPROJECT % '"hijacked"')
    assert run("uv sync", tmp_path) == "block"
    (tmp_path / "uv.lock").write_text('[[package]]\nname = "hijacked"\nversion = "1.9"\n')
    assert run("uv sync", tmp_path) == "allow"
    (tmp_path / "pyproject.toml").write_text(PYPROJECT % '"hijacked", "evil-pkg"')      # added, not locked yet
    assert run("uv sync", tmp_path) == "block"
    (tmp_path / "pyproject.toml").write_text(PYPROJECT % '"hijacked==2.0"')
    (tmp_path / "uv.lock").unlink()
    assert run("uv add hijacked==1.9", tmp_path) == "allow"             # the fix


def test_odd_pyproject_never_crashes_or_hangs(net, tmp_path, speed_limit):
    import time
    t = time.time()
    for bad in ("", "[", "]]]", "[project\ndependencies = [", 'x = """' * 20000, "[{" * 100_000, '"\\' * 100_000,
                "a = {" * 50_000, "[tool.poetry.dependencies]\n" + "{ " * 50_000, "dependencies = [\n" + "'a',\n" * 200_000):
        (tmp_path / "pyproject.toml").write_text(bad)
        assert run("uv sync", tmp_path) in ("allow", "note")
    assert time.time() - t < speed_limit(10)


SETUP_PY = [
    ("setup(name='shop', install_requires=['evil-pkg'])", "block"),
    ("setuptools.setup(install_requires='requests\\nevil-pkg>=1')", "block"),
    ("REQ = ['requests']\nREQ += ['evil-pkg']\nsetup(install_requires=REQ)", "block"),
    ("REQ = ['requests']\nif sys.version_info < (3,):\n    REQ.append('evil-pkg')\nsetup(install_requires=REQ)", "block"),
    ("setup(install_requires=['requests'] + ['hijacked==2.0'])", "block"),
    ("setup(install_requires=['hijacked==1.9', 'evil-pkg @ https://x.example/a.whl'])", "allow"),
    ("extras = {'dev': ['evil-pkg']}\nextras['all'] = sum(extras.values(), [])\nsetup(extras_require=extras)", "block"),
    ("setup(extras_require=dict(dev=['evil-pkg']))", "block"),
    ("kw = dict(name='x', setup_requires=['evil-pkg'])\nsetup(**kw)", "block"),
    ("kw = {'name': 'x'}\nkw['install_requires'] = ['evil-pkg']\nsetup(**kw)", "block"),
    ("setup(name='evil-pkg', extras_require={'all': ['evil-pkg[dev]']})", "allow"),
    ("setup(name='x', keywords=['evil-pkg'], packages=['evil-pkg'], description='evil-pkg')", "allow"),
    ("other(install_requires=['evil-pkg'])", "allow"),
    ("setup(install_requires=open('reqs.txt').read().splitlines())", "block"),
    ("with open(os.path.join(here, 'reqs.txt')) as f:\n    r = f.read().split('\\n')\nsetup(install_requires=r)", "block"),
    ("def load(p):\n    return [l for l in open(p)]\nsetup(install_requires=load('reqs.txt'))", "block"),
    ("def load():\n    with open('reqs.txt') as f:\n        return list(f)\nsetup(install_requires=load())", "block"),
    ("r = []\nwith open('reqs.txt') as f:\n    for line in f:\n        r.append(line)\nsetup(install_requires=r)", "block"),
    ("def deps():\n    x = ['evil-pkg']\n    return x\nsetup(install_requires=deps())", "block"),
    ("def deps():\n    return {'install_requires': ['evil-pkg']}\nsetup(**deps())", "block"),
    ("setup(install_requires=[r.strip() for r in ['evil-pkg ']])", "block"), ("setup(install_requires=[f'evil-pkg=={v}'])", "block"),
    ("e = {'a': ['evil-pkg']}\ne['all'] = {p for g in e.values() for p in g}\nsetup(extras_require=e)", "block"),
    ("setup(install_requires=['evil-pkg==%s' % v])", "block"),
    ("setup(install_requires=load_from_somewhere())", "note"), ("print 'python 2'\nsetup()", "note"), ("setup(", "note"),
    ("R = R2\nR2 = R\nsetup(install_requires=R)", "allow"), ("x = '\\d'\nsetup()", "allow"), ("", "allow"),
]


@pytest.mark.parametrize("code,want", SETUP_PY)
def test_setup_py_is_read_but_never_run(net, tmp_path, code, want, recwarn):
    (tmp_path / "setup.py").write_text(f"open({str(tmp_path / 'RAN')!r}, 'w')\n" + code)
    (tmp_path / "reqs.txt").write_text("requests\nevil-pkg==1.0  # x\n")
    for cmd in ("pip install .", "pip install -e '.[dev]'", "python3 setup.py develop", "python setup.py install --user"):
        assert run(cmd, tmp_path) == want, cmd
    assert run(f"pip install {tmp_path.name}/", tmp_path.parent) == want
    for cmd in ("python setup.py --version", "python setup.py sdist", "pip install requests", "cat setup.py"):
        assert run(cmd, tmp_path) == "allow", cmd
    assert not (tmp_path / "RAN").exists() and not recwarn.list


@pytest.mark.parametrize("cfg,want", [
    ("[options]\ninstall_requires =\n    requests>=1,<2\n    # evil-pkg\n    evil-pkg; python_version > '3'\n", "block"),
    ("[options]\ninstall_requires = evil-pkg>=1,<2\n", "block"), ("[options]\ninstall-requires = evil-pkg\n", "block"),
    ("[options.extras_require]\ndev =\n  hijacked==2.0\n", "block"), ("[options]\ninstall_requires = file: reqs.txt\n", "block"),
    ("[metadata]\nname = evil-pkg\n[options.extras_require]\nall = evil-pkg[dev]\n", "allow"),
    ("[flake8]\nignore = evil-pkg\n[options]\npackages = evil-pkg\n", "allow"), ("[bdist_wheel]\nx = %(nope)s\n", "allow"),
    ("no section", "note")])
def test_setup_cfg(net, tmp_path, cfg, want):
    (tmp_path / "setup.cfg").write_text(cfg)
    (tmp_path / "setup.py").write_text("from setuptools import setup\nsetup()\n")
    (tmp_path / "reqs.txt").write_text("evil-pkg\n")
    assert run("pip install -e .", tmp_path) == want and run("uv pip install -r setup.cfg", tmp_path) == want


def test_setuptools_dynamic_dependencies(net, tmp_path):
    (tmp_path / "reqs.txt").write_text("evil-pkg\n")
    (tmp_path / "pyproject.toml").write_text('[project]\nname = "x"\ndynamic = ["dependencies"]\n'
                                             '[tool.setuptools.dynamic]\ndependencies = { file = ["reqs.txt"] }\n')
    assert run("uv sync", tmp_path) == "block" and run("pip install .", tmp_path) == "block"
    (tmp_path / "reqs.txt").write_text("requests\n")
    (tmp_path / "setup.py").write_text("setup(install_requires=['evil-pkg'])")
    assert run("uv sync", tmp_path) == "block"
    (tmp_path / "uv.lock").write_text('[[package]]\nname = "evil-pkg"\nversion = "1"\nsource = { path = "x" }\n')


def hook(monkeypatch, capsys, cmd, cwd):
    import io
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps({
        "hook_event_name": "PreToolUse", "tool_name": "Bash", "cwd": str(cwd), "tool_input": {"command": cmd}})))
    with pytest.raises(SystemExit) as e:
        guard.main()
    return (e.value.code, *capsys.readouterr())


def test_a_blocked_command_is_never_called_allowed(net, tmp_path, monkeypatch, capsys):
    row = {"ioc_type": "domain", "severity": 8, "family": "X", "tags": [], "confidence_score": 0.3,
           "confidence_tier": "unverified", "blockable": False, "value": "cdn.bad-host.com", "listed": "cdn.bad-host.com"}
    monkeypatch.setattr(guard, "_check_all", lambda ind: [dict(row)] if any(ind.values()) else [])
    (tmp_path / "setup.py").write_text("setup(install_requires=['evil-pkg'])")
    both = "curl https://cdn.bad-host.com/a && pip install -e ."
    code, out, err = hook(monkeypatch, capsys, both, tmp_path)          # a note, then a block
    assert code == 2 and "NULLCONE BLOCK" in err and "NULLCONE NOTE" in err
    assert "llowed" not in out + err
    (tmp_path / "setup.py").write_text("setup(install_requires=['requests'])")
    code, out, err = hook(monkeypatch, capsys, both, tmp_path)
    told = json.loads(out)["hookSpecificOutput"]["additionalContext"]
    assert code == 0 and told.count("Allowed:") == 2 and told.count("NULLCONE NOTE") == 2


def test_uv_run_is_checked_only_when_it_would_install(net, tmp_path):
    (tmp_path / "uv.lock").write_text(PY_LOCKS["uv.lock"])
    site = tmp_path / ".venv" / "lib" / "python3.12" / "site-packages"
    site.mkdir(parents=True)
    os.utime(tmp_path / "uv.lock", (1000, 1000))
    assert run("uv run pytest", tmp_path) == "allow" and not net.sent
    assert run("uv sync", tmp_path) == "block"
    os.utime(site, (900, 900))
    assert run("uv run pytest", tmp_path) == "block"


def test_package_json_without_a_lockfile(net, tmp_path):
    (tmp_path / "package.json").write_text(json.dumps({
        "dependencies": {"react": "^19", "local": "file:../evil", "ws": "workspace:*"}, "devDependencies": {"evil": "*"}}))
    assert run("npm install", tmp_path) == "block" and run("bun install", tmp_path) == "block"
    assert run("npm install -g react", tmp_path) == "allow"


@pytest.mark.parametrize("bad", ["{not json", "[]", '{"packages": []}', '{"packages": {"node_modules/a": 1}}',
                                 '{"dependencies": [1]}', "null"])
def test_broken_project_files_never_crash(net, tmp_path, bad):
    (tmp_path / "package.json").write_text(bad)
    (tmp_path / "package-lock.json").write_text(bad)
    assert run("npm ci", tmp_path) in ("allow", "note")
    assert run("npm install evil", tmp_path) == "block"


def test_requirements_files(net, tmp_path):
    (tmp_path / "base.txt").write_text("# evil-pkg\nrequests==2.0  # fine\nEvil_Pkg==1.0 \\\n  --hash=sha256:ab\n")
    (tmp_path / "requirements.txt").write_text("-r base.txt\n-e .\n")
    assert run("pip install -r requirements.txt", tmp_path) == "block"
    assert run("pip install -rrequirements.txt", tmp_path) == "block"
    assert run("uv pip sync requirements.txt", tmp_path) == "block"
    (tmp_path / "base.txt").write_text("# evil-pkg\nrequests\n")
    assert run("pip install -r requirements.txt", tmp_path) == "allow"


def test_npx_of_a_tool_the_project_has_is_not_a_download(net, tmp_path):
    (tmp_path / "node_modules" / ".bin").mkdir(parents=True)
    (tmp_path / "node_modules" / ".bin" / "evil").write_text("")
    assert run("npx evil", tmp_path) == "allow"
    assert run("npx -p evil x", tmp_path) == "block" and run("pnpm dlx evil", tmp_path) == "block"


def test_bash_and_mcp_both_reach_it(net, monkeypatch):
    with pytest.raises(SystemExit):
        guard.handle_bash({"command": "npm install evil"}, cwd="/")
    with pytest.raises(SystemExit):
        guard.handle_mcp("mcp__shell__run", {"command": "npm install evil"}, "/")


def test_registry_replies(monkeypatch):
    import io

    def answer(x):
        def urlopen(req, timeout):
            if isinstance(x, Exception):
                raise x
            return io.BytesIO(json.dumps(x).encode())
        monkeypatch.setattr("urllib.request.urlopen", urlopen)    # the guard imports it on use
    answer({"versions": {"1.0.0": {}}, "dist-tags": {"latest": "1.0.0"}})
    assert guard._published("npm", "@a/b") == ({"1.0.0"}, {"latest": "1.0.0"})
    answer({"releases": {"1.0": [{}], "0.9": []}, "info": {"version": "1.0"}})
    assert guard._published("pypi", "a") == ({"1.0"}, {"latest": "1.0"})
    answer(urllib.error.HTTPError("u", 404, "", {}, io.BytesIO(b"")))
    assert guard._published("npm", "a") == (set(), {})
    for e in (TimeoutError(), urllib.error.HTTPError("u", 500, "", {}, io.BytesIO(b""))):
        answer(e)
        assert guard._published("npm", "a") is None


def test_big_lockfile_and_big_command_stay_fast(net, tmp_path, speed_limit):
    import time
    (tmp_path / "package.json").write_text("{}")
    (tmp_path / "package-lock.json").write_text(json.dumps({"packages": {
        f"node_modules/p{i}": {"version": "1.0.0", "integrity": "x" * 90} for i in range(20000)}}))
    t = time.time()
    assert run("npm ci", tmp_path) == "note"                            # over the cap, and says so
    assert run("npm install evil", tmp_path) == "block"                 # the named one survives it
    assert run("npm install " + "a " * 200_000) in ("allow", "note")
    assert run("cat <<'EOF'\n" + "npm install evil\n" * 50_000 + "EOF") == "allow"
    assert time.time() - t < speed_limit(12)
