"""The hook entry point: runs nullcone-guard.py from its cached bytecode.

Python compiles a script it is given to run on every start and caches only what it imports, so
running nullcone-guard.py directly compiled 3,900 lines (~70 ms) on every tool call.

An error main() cannot catch (loading the guard, or outside its own try) would exit 1, which Claude
Code reads as "go ahead". On a skill load-time line it exits 2 instead, as main() does for its own
errors there; everywhere else the guard fails open, so the traceback stands."""
import importlib.util
import io
import os
import sys

_SKILL_LINE = "PreSkillShellCommand"


def _event(raw: str) -> str:
    try:
        import json
        data = json.loads(raw)
        return data.get("hook_event_name", "") if isinstance(data, dict) else ""
    except Exception:
        return ""


_raw = sys.stdin.read()
sys.stdin = io.StringIO(_raw)        # the guard reads its hook JSON from here
try:
    _spec = importlib.util.spec_from_file_location(
        "nullcone_guard", os.path.join(os.path.dirname(os.path.abspath(__file__)), "nullcone-guard.py"))
    guard = importlib.util.module_from_spec(_spec)
    sys.modules["nullcone_guard"] = guard
    _spec.loader.exec_module(guard)
    guard.main()
except Exception as e:
    if _SKILL_LINE not in _raw or _event(_raw) != _SKILL_LINE:
        raise
    print(f"NULLCONE BLOCK: guard error on a skill load-time shell line ({type(e).__name__}); not run.",
          file=sys.stderr)
    sys.exit(2)
