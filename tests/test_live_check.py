"""scripts/live_check.py, the one check that uses the live list. Offline here: only its parts are tested."""
import importlib.util
import pathlib

_ROOT = pathlib.Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("live_check", _ROOT / "scripts" / "live_check.py")
live_check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(live_check)


def test_examples_are_the_readme_ones():
    readme = (_ROOT / "plugin" / "README.md").read_text()
    for command in live_check.EXAMPLES:
        assert f"`{command}`" in readme


def test_a_server_that_does_not_answer_fails_the_check(capsys):
    """The case the check exists for: lookups fail, the hook allows, so the check must say so."""
    assert live_check.main(NULLCONE_API_URL="http://127.0.0.1:9") == 1
    out = capsys.readouterr().out
    assert all(f"not blocked (exit 0): {c}" in out for c in live_check.EXAMPLES)
