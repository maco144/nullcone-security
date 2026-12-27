"""The hook entry point: runs nullcone-guard.py from its cached bytecode.

Python compiles a script it is given to run on every start and caches only what it imports, so
running nullcone-guard.py directly compiled 3,900 lines (~70 ms) on every tool call.

An error main() cannot catch (loading the guard, or outside its own try) would exit 1, which Claude
Code reads as "go ahead". On a skill load-time line it exits 2 instead, as main() does for its own
errors there; everywhere else the guard fails open, so the traceback stands.

Below _MIN_PYTHON (what the plugin guide promises, and the oldest version the tests run on) the
guard does not start: it says so plainly, with the same exit codes. This file avoids f-strings so
that check is reached on any Python 3."""
import importlib.util
import io
import os
import sys

_SKILL_LINE = "PreSkillShellCommand"
_MIN_PYTHON = (3, 9)


def _skill_line(raw: bytes) -> bool:
    try:
        import json
        data = json.loads(raw)
        return isinstance(data, dict) and data.get("hook_event_name") == _SKILL_LINE
    except Exception:                       # unreadable: go by the text, and fail closed if it says so
        return _SKILL_LINE.encode() in raw


def _too_old(raw: bytes):
    why = "the guard needs Python %d.%d or later, this is %d.%d" % (_MIN_PYTHON + tuple(sys.version_info[:2]))
    if _skill_line(raw):
        print("NULLCONE BLOCK: %s; skill load-time shell line not run." % why, file=sys.stderr)
        sys.exit(2)
    print("NULLCONE: %s; nothing was checked." % why, file=sys.stderr)
    sys.exit(1)


_raw = b""
try:
    _raw = sys.stdin.buffer.read()
    if sys.version_info < _MIN_PYTHON:
        _too_old(_raw)
    sys.stdin = io.StringIO(_raw.decode(sys.stdin.encoding or "utf-8"))    # the guard reads its JSON here
    _spec = importlib.util.spec_from_file_location(
        "nullcone_guard", os.path.join(os.path.dirname(os.path.abspath(__file__)), "nullcone-guard.py"))
    guard = importlib.util.module_from_spec(_spec)
    sys.modules["nullcone_guard"] = guard
    _spec.loader.exec_module(guard)
    guard.main()
except Exception as e:
    if not _skill_line(_raw):
        raise
    print("NULLCONE BLOCK: guard error on a skill load-time shell line (%s); not run." % type(e).__name__,
          file=sys.stderr)
    sys.exit(2)
