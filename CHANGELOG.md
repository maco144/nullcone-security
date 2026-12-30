# Changelog

One line per version, newest first. Every change to `plugin/` gets a new version and a line here; see [Releases](README.md#releases).

- 0.1.35 (2026-12-29): The plugin guide gives the same two install steps as the top README, and every lookup and skill report sends this copy's version in its User-Agent.
- 0.1.34 (2026-12-29): A prompt with an injection phrase also gets the threat-list note for a listed address in it; notebook cell edits are checked like file writes, and short written text is no longer skipped.
- 0.1.33 (2026-12-29): The guard identifies the plugin's own MCP tools by their server and full name, and checks all other MCP tools; the update note follows Claude Code's reading of CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC and stays silent when managed settings can't be listed.
- 0.1.32 (2026-12-29): Once a week at most, also with several sessions open, the plugin tells you when it is old and it read that automatic updates are off (silent in `claude -p` runs, for a seed folder, or with `NULLCONE_UPDATE_NOTE=0`); an empty or cut-off public-suffixes.txt gives the same note as a missing one; the guides say how to turn updates on.
- 0.1.31 (2026-12-29): A listed shared host or domain ending blocks only itself, not every site under it; the guard reads these from the Public Suffix List and a short list of its own; more spellings of a listed address are read as the address; long commands are checked faster.
- 0.1.30 (2026-12-28): A listed address, name or link written another way blocks too.
- 0.1.29 (2026-12-28): An injection phrase in a written file gives a note, not a block (#13); the hook says plainly when Python is older than 3.9; the guard compiles its regexes on first use and reads each domain ending once (#10, #11, #12).
- 0.1.28 (2026-12-27): The guard stays on with a bad setting or a load-time error (#5).
- 0.1.27 (2026-12-27): Domain search stops at breaks in the label chain (#3); the hook loads urllib and the file scanner only when needed (#4, shipped without its own version).
- 0.1.26 (2026-12-27): The guard hook starts faster.
- 0.1.25 (2026-12-22): Block running a skill or project that holds the TrojanPony kit.
- 0.1.24 (2026-12-19): Never say "Allowed" above a block.
- 0.1.23 (2026-12-19): Check setup.py and setup.cfg dependencies.
- 0.1.22 (2026-12-19): Check pyproject.toml and Pipfile dependencies that are not locked.
- 0.1.21 (2026-12-19): Read pdm.lock and Pipfile.lock before an install.
- 0.1.20 (2026-12-19): Read bun.lock, uv.lock and poetry.lock before an install.
- 0.1.19 (2026-12-19): Block installs of known-malicious npm and Python packages.
- 0.1.18 (2026-12-19): Warnings reach Claude; the tools need no install.
- 0.1.17 (2026-12-19): Stop looking up code as domains; check every URL host.
- 0.1.16 (2026-12-19): Match listed URLs with a trailing slash, & or an attached operator.
- 0.1.15 (2026-12-19): Lookups send only hashes, never credentials.
- 0.1.14 (2026-12-18): Check links on trusted hosts; stop sending private repo names.
- 0.1.13 (2026-12-18): File scanner engine 89a13981.
- 0.1.12 (2026-12-18): File scanner engine 3c9269ee: tz-aware datetime pickles are no longer reported as malicious.
- 0.1.11 (2026-12-17): Checks for poisoned files (pickles, git folders).
- 0.1.10 (2026-12-16): Inert interpreter code is a mention, not a reach.
- 0.1.9 (2026-12-16): Check MCP tool calls.
- 0.1.8 (2026-12-16): Find ws:// and wss:// URLs.
- 0.1.7 (2026-11-30): Model references block only where something fetches them.
- 0.1.6 (2026-11-28): Block model downloads from poisoned-model sources.
- 0.1.5 (2026-11-27): Skill-block telemetry sends a hash, not the skill.
- 0.1.4 (2026-11-27): Opt-in skill-block telemetry.
- 0.1.3 (2026-11-26): Check skill load-time shell lines.
- 0.1.2 (2026-09-15): Block on trusted intel only; narrow the role-hijack pattern.
- 0.1.1 (2026-08-22): Block commands that reach a known-malicious indicator, not ones that only mention it.
- 0.1.0 (2026-03-21): First version, installable from the marketplace.
