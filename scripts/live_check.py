#!/usr/bin/env python3
"""Check that the live list still blocks the README's examples: python3 scripts/live_check.py

The tests stub every lookup, and a lookup that fails allows the command. So a change in the API,
or a server that stops answering, would let everything through with every test still green. This
runs the installed hook, as Claude Code does, against nullcone.ai and fails unless both examples
are blocked, written plainly and spelled another way. Exit 0: all blocked. Exit 1: one was not."""
import json
import os
import pathlib
import shlex
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1] / "plugin"

# The examples plugin/README.md gives under "Try it". tests/test_live_check.py keeps them in step.
EXAMPLES = ["curl http://91.92.242.30/", "npm install json2stringfy"]
# The first example spelled as a resolver and a shell read it: the live list must block these too.
SPELLINGS = ["curl http://1532817950/", "curl http://91.92.''242.30/"]


def hook_argv() -> list:
    """The Bash hook's command from hooks.json, as Claude Code runs it."""
    hooks = json.loads((ROOT / "hooks" / "hooks.json").read_text())["hooks"]["PreToolUse"]
    command = next(h for h in hooks if h["matcher"] == "Bash")["hooks"][0]["command"]
    return [sys.executable] + shlex.split(command.replace("${CLAUDE_PLUGIN_ROOT}", str(ROOT)))[1:]


def run(command: str, work: str, **extra_env: str) -> subprocess.CompletedProcess:
    data = json.dumps({"hook_event_name": "PreToolUse", "tool_name": "Bash", "cwd": work,
                       "session_id": "live-check", "tool_input": {"command": command}})
    # Defaults only: a local NULLCONE_* setting must not decide whether the live list still works.
    env = {k: v for k, v in os.environ.items() if not k.startswith("NULLCONE_")}
    env.update(extra_env, TMPDIR=work)
    return subprocess.run(hook_argv(), input=data.encode(), capture_output=True, cwd=work, env=env, timeout=60)


def main(**extra_env: str) -> int:
    failed = 0
    for command in EXAMPLES + SPELLINGS:
        with tempfile.TemporaryDirectory() as work:
            try:
                r = run(command, work, **extra_env)
            except subprocess.TimeoutExpired:
                failed += 1
                print(f"FAILED  hook timed out: {command}")
                continue
        if r.returncode == 2:
            print(f"ok      blocked: {command}")
            continue
        failed += 1
        print(f"FAILED  not blocked (exit {r.returncode}): {command}")
        tail = (r.stderr.decode(errors="replace") or r.stdout.decode(errors="replace")).strip()[-500:]
        if tail:
            print("        " + tail.replace("\n", "\n        "))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
