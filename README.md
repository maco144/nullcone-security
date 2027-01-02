# Nullcone for Claude Code

Nullcone checks what Claude is about to do against a free, public list of known threats. If a command would contact a known-malicious address, or load a file that carries hidden code, the plugin stops it before it runs and tells Claude why. No account, no API key.

```bash
claude plugin marketplace add maco144/nullcone-security
claude plugin install nullcone@nullcone
```

Automatic updates are off by default for this marketplace. To turn them on, run `/plugin`, open **Marketplaces**, select `nullcone` and turn on auto-update. To update by hand: `claude plugin update nullcone@nullcone`, then `/reload-plugins`. See [Updates](plugin/README.md#updates).

**[Read the plugin guide](plugin/README.md)** for what it checks, what leaves your machine, what it does not catch, settings and troubleshooting.

## A block

```
NULLCONE BLOCK: Known-malicious indicator(s) in bash command:
  [CRITICAL] 91.92.242.30
    Type: ip | Family: ClawHavoc
    Severity: 10/10 | Confidence: 0.6585 (community)
    Tags: clawhavoc, toxicskills, skill-injection, ai-agent, seed

BLOCKED by Nullcone (https://nullcone.ai).
```

## Updating from before 0.1.15

Older versions sent lookups in readable form, including whole links with any username or password in them. If your agent used such a link with an older version, change that password or token.

## How the file scanner is limited

The scanner sees the command line, so these get through:

- the pickle module reached indirectly (`__import__('pickle')`, `getattr`, a loader passed around as a value);
- paths built while a script runs, and scripts that load pickles themselves;
- git dumping tools under another name. The dump is still checked at the next `git` command in it;
- code written with ANSI-C quoting (`python3 -c $'…'`), which is not decoded.

Anything over a size or time limit is reported as UNCHECKED by name, never passed silently: a command segment over 256 KiB, a command with more than 200,000 shell operators or quotes, and a cached `.pyc` whose source is over about 45 KB. `nullcone scan-artifact`, from the [Python package](https://pypi.org/project/nullcone/), has no such limits.

## Repository

```
plugin/                          what gets installed
  .claude-plugin/plugin.json     manifest and icon
  .mcp.json                      starts the tools
  hooks/hooks.json               when the guard runs
  scripts/nullcone-hook.py       what the hooks run: the guard, from cached bytecode
  scripts/nullcone-guard.py      the guard
  scripts/public-suffixes.txt    shared hosts and endings such as github.io and co.uk, from the Public Suffix List
  scripts/artifact_scanner.py    file scanner, copied from maco144/nullcone and pinned by hash
  scripts/mcp-server.py          the tools
  skills/  agents/
tests/                           python3 -m pytest tests (run on 3.9, the oldest the guide names, and 3.12)
                                 each pull request runs it on both; scripts/live_check.py runs daily (.github/workflows/)
                                 speed targets alone: python3 -m pytest tests --speed
scripts/update_tlds.py           refreshes the domain endings and the Public Suffix List before a release
scripts/live_check.py            fails if the live list stops blocking the guide's examples
CHANGELOG.md                     one line per version
```

Everything the plugin runs is Python's standard library, in readable source.

## Releases

A release is a tagged version. Claude Code updates an installed plugin only when its version changes, so every change to `plugin/` bumps it:

1. In the same pull request, raise the version in `plugin/.claude-plugin/plugin.json`, `.claude-plugin/marketplace.json` and `VERSION` in `plugin/scripts/mcp-server.py`, add a line at the top of `CHANGELOG.md`, and set `_RELEASED` in `plugin/scripts/nullcone-guard.py` to that line's date (the update note counts from it).
2. If the release refreshes the domain endings, run `python3 scripts/update_tlds.py`. It prints the Public Suffix List rules added since the last `public-suffixes.txt` and checks them against the live list. A rule that needs a review is left out, the others are written, and the script exits 1. Review those rules before the release.
3. Run `python3 -m pytest tests`. `tests/test_release.py` fails if `plugin/` changed since main without a higher version or without the changelog line; `test_versions_agree` fails if the three versions differ.
4. After the maintainer approves the release and it is merged, tag the merge commit on main: `git tag -a vX.Y.Z -m X.Y.Z && git push origin vX.Y.Z`, with the version from `CHANGELOG.md`.

## API

The same list is open to anyone, without a key:

```bash
curl "https://nullcone.ai/api/v1/ioc?value=example.com"
curl "https://nullcone.ai/api/v1/threats?min_severity=7&limit=20"
```

Reference: [nullcone.ai/api/docs](https://nullcone.ai/api/docs)

## Third-party data

`plugin/scripts/public-suffixes.txt` is taken from the [Public Suffix List](https://publicsuffix.org), under the [Mozilla Public License 2.0](https://mozilla.org/MPL/2.0/).

## License

[Rising Sun License v1.0](LICENSE). Free for personal use, education and research. Products that earn money from this software have further terms.
