"""The hook entry point: runs nullcone-guard.py from its cached bytecode.

Python compiles a script it is given to run on every start and caches only what it imports, so
running nullcone-guard.py directly compiled 3,900 lines (~70 ms) on every tool call."""
import importlib.util
import os
import sys

_spec = importlib.util.spec_from_file_location(
    "nullcone_guard", os.path.join(os.path.dirname(os.path.abspath(__file__)), "nullcone-guard.py"))
guard = importlib.util.module_from_spec(_spec)
sys.modules["nullcone_guard"] = guard
_spec.loader.exec_module(guard)
guard.main()
