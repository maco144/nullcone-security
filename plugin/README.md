# Nullcone

Nullcone checks what Claude is about to do against a free, public list of known threats. If a command would contact a known-malicious address, or load a file that carries hidden code, the plugin stops it before it runs and tells Claude why.

There is no account, no API key and nothing to install besides Python 3.9 or later. It works in Claude Code, and its hooks also load in Cowork.

```bash
claude plugin marketplace add maco144/nullcone-security
claude plugin install nullcone@nullcone
```

## Updates

Claude Code updates plugins by themselves only from marketplaces with auto-update on, and it is off by default for this one ([Claude Code docs](https://code.claude.com/docs/en/plugins/install#keep-plugins-updated)).

- **Turn updates on, once:** run `/plugin`, open the **Marketplaces** tab, select `nullcone` and turn on auto-update.
- **Update by hand:** run `claude plugin update nullcone@nullcone` in your shell, or choose **Update now** for Nullcone on the **Installed** tab in `/plugin`. Then run `/reload-plugins` or start a new session.

When this copy is over two weeks old and auto-update is off, the plugin says so once a week at most, when you send a prompt. It reads this from Claude Code's own files on your machine and sends nothing. It says nothing when it can't read those files, in `claude -p` runs and for plugins from a seed folder. `NULLCONE_UPDATE_NOTE=0` turns it off.

## What it checks

| When Claude is about to | The plugin |
|---|---|
| Run a shell command, or a skill runs one while loading | Looks up the addresses, links and AI models the command would contact. Blocks known threats. |
| Install npm or Python packages | Checks every package named, and everything in the project's lockfile. Blocks known malware. |
| Load a pickle, a compiled Python file or a git folder | Scans it on your machine, without running it. Blocks it if it carries hidden code. |
| Load a skill or slash command | Reads its text on your machine. Blocks it if it sends the reader to a paste page to run what is there, or to an archive with its password and a program inside. |
| Fetch a web page | Looks up the address. Blocks known threats. |
| Call another MCP tool | Does the same checks on the addresses and commands passed to the tool. |
| Write or edit a file or notebook cell | Tells Claude about known threats, prompt injection phrases or a skill that sends its reader for a payload, and lets the write go ahead. |
| Read a prompt you typed | Tells Claude about known threats or prompt injection phrases in it. Never blocks. |

A command that only mentions a listed address, such as searching a log for it, is allowed, and Claude gets a note. So is an address that only one unconfirmed source has listed.

## Try it

1. **Check an address.** "Is 91.92.242.30 a known threat?" Claude looks it up and reports its severity, malware family and how well confirmed it is.
2. **Get a briefing.** `/nullcone:threat-brief` summarises the most serious threats seen recently, including those aimed at AI agents.
3. **Sort out an alert.** `/nullcone:triage-alert Outbound connection to 91.92.242.30 from build-server-2` gives a verdict, the evidence and what to do next.
4. **Stop a bad package.** Ask Claude to run `npm install json2stringfy`. It is a listed malicious package with a name close to a real one, so the plugin stops the install.
5. **See a block.** Ask Claude to run `curl http://91.92.242.30/`. The address is a real, listed malware server, so the plugin stops the command before it connects.

`/nullcone:analyze-ioc` looks at one suspicious item in more depth, and the `security-analyst` agent reviews code and settings for risky addresses.

## Tools

| Tool | What it does |
|---|---|
| `lookup_ioc` | Checks one address, file hash, package or CVE id |
| `recent_threats` | Lists the latest threats |
| `search_by_type` | Lists threats of one kind, such as domains or malicious AI skills |
| `get_stats` | Shows how many threats are listed |
| `poll_since` | Lists threats added after a given id |
| `submit_ioc` | Reports a threat to the public list. Claude is told to use it only when you ask. |

## What leaves your machine

The plugin contacts `nullcone.ai` over HTTPS, and in one case the public npm or PyPI registry.

- **Automatic checks** send SHA-256 hashes of each address, link, file hash or model name: one for each form a server would read it in, and one for each domain above a name, up to but not including a domain ending or shared host where anyone can have a name (`co.uk`, `github.io`, the [Public Suffix List](https://publicsuffix.org) and a few more): for `shop.example.co.uk`, `example.co.uk` is looked up but never `co.uk` or `uk`. The readable value is not sent, and neither are your commands, files or prompts. A login written into a link is removed before hashing. Anyone can hash a well-known address and compare, so a hash does not hide a value that is easy to guess.
- **Package installs** send the SHA-256 hash of each package name, for the packages in the command and in the project's lockfile, `package.json`, `pyproject.toml`, `setup.py`, `setup.cfg`, `Pipfile` or requirements file. Versions are compared on your machine. If a package is on the list for only some of its versions, the plugin asks `registry.npmjs.org` or `pypi.org` which version would be installed. The registries are never asked about a package that is not already on the public list, so private names are not sent to them.
- **The tools above** send the value you ask about in readable form. Reports made with `submit_ioc` are public.
- **Sharing blocked skills** is off unless you set `NULLCONE_TELEMETRY=1`. Then, when a skill is blocked for contacting a known threat, the plugin reports the SHA-256 hash of the skill file and the listed threat. It does not send the skill's name, location or content.

Nullcone's access logs keep each request with your IP address and the time for up to 90 days. See the [privacy policy](https://nullcone.ai/privacy.html).

File scans happen on your machine. The plugin keeps a small file in your temporary folder so it does not repeat a warning in the same session, an empty file in its Claude Code data folder (or `~/.cache/nullcone`) to keep the update note to once a week and, with sharing on, a list of reported hashes in `~/.cache/nullcone`.

## What it does not catch

- Threats nobody has listed yet. No match does not mean safe.
- Some package sources: packages installed from a URL or git, dependencies a `setup.py` works out while it runs (it is read, never run), and bun's old binary `bun.lockb`. The lockfiles of npm, pnpm, yarn, bun, uv, poetry, pdm and pipenv are read. Without a lockfile, only the packages `package.json`, `pyproject.toml`, `setup.py`, `setup.cfg` or the `Pipfile` name are checked, not the ones those bring in.
- Addresses a script builds or contacts while it runs. The plugin reads the command, and not everything the command goes on to do.
- Some other spellings of a listed address. Addresses written as one number, in hex or octal, with zero parts left out (`45.7` for `45.0.0.7`) or zero-padded (`45.0.0.07`), with quotes or a backslash inside, or under a listed domain are caught, as are links that differ only in letter case, one or doubled slashes, `.` or `..` in the path, the default port, a dot after the name, an empty `?`, `%xx` or a `#` part. Not caught: IPv6 forms of an address, a short form after `@` (`root@45.7`), names put together from variables, `$(…)`, braces, `$'…'` quoting or a line break after a backslash, quotes inside a link's path, and a listed link on another name under its domain. Past 50 quoted or escaped names in one command, the rest are not checked and Claude is told. A listed domain blocks every name under it, except a shared host where anyone can have a name (`github.io`, `pages.dev`, `co.uk` and the others above): listed, it blocks only itself, and a listed site on it still blocks the names under that site.
- Other wording in a skill that talks its reader into fetching something. Only the two forms above are read for, and only in the skill's main file, not the files beside it or a skill Claude opens as an ordinary file.
- Files a script loads by itself, such as `python train.py` calling `torch.load`.
- Very large commands and files. The plugin says which ones it did not check.
- Anything while `nullcone.ai` cannot be reached. Lookups then let commands through, so an outage never stops your work. For a package install, Claude is told it was not checked. File scans still run.

## Settings

All are optional environment variables.

| Variable | Default | Meaning |
|---|---|---|
| `NULLCONE_MIN_SEVERITY` | `5` | Ignore listed threats below this severity, from 0 to 10. Any other value uses 5, with a note |
| `NULLCONE_BLOCK_TIERS` | `community,validated,enterprise` | How well confirmed a threat must be to block. Add `unverified` to block on single reports. An unknown name uses the default, with a note |
| `NULLCONE_UPDATE_NOTE` | on | Set to `0` to turn off the weekly note about an old copy (see [Updates](#updates)) |
| `NULLCONE_TELEMETRY` | off | Set to `1` to share blocked skills, as described above |
| `NULLCONE_API_URL` | `https://nullcone.ai/api` | Use another Nullcone server |

## If something goes wrong

- **A command was blocked by mistake.** The message names the listed item. If you trust it, run the command in your own terminal, and please [report it](https://github.com/maco144/nullcone-security/issues).
- **Nothing is ever checked.** Run `python3 --version` and make sure it is 3.9 or later; on an older one the guard says so and blocks skill shell lines. Then run `claude --debug` and look for `nullcone-guard`.
- **The tools are missing.** Run `/mcp` and look for `nullcone`.

Questions and security reports: [hi@nullcone.ai](mailto:hi@nullcone.ai) or [GitHub issues](https://github.com/maco144/nullcone-security/issues).

## Third-party data

`scripts/public-suffixes.txt` is taken from the [Public Suffix List](https://publicsuffix.org), under the [Mozilla Public License 2.0](https://mozilla.org/MPL/2.0/).

## License

[Rising Sun License v1.0](LICENSE). Free for personal use, education and research. Products that earn money from this software have further terms.
