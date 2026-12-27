"""Speed limits are their own named check.

    python3 -m pytest tests            # default run: what the guard decides, on any machine
    python3 -m pytest tests --speed    # speed check: only the timed tests, against their targets

A slow guard is an open guard: Claude Code lets the tool call run when a hook passes its timeout
(60 s by default, hooks.json sets none). So the default run still holds every timed step to half
of that, which catches a hang or a blow-up on a busy laptop; the tight targets (200 ms p95, 2 s for
a 4 MB command, ...) are what --speed checks, on a quiet machine.
"""
import pytest

HOOK_TIMEOUT = 60.0
CEILING = HOOK_TIMEOUT / 2


def pytest_addoption(parser):
    parser.addoption("--speed", action="store_true",
                     help="run only the timed tests and hold them to their speed targets")


def pytest_configure(config):
    config.addinivalue_line("markers", "speed: a timed test; its targets are checked with --speed")


def pytest_collection_modifyitems(config, items):
    for item in items:
        if "speed_limit" in getattr(item, "fixturenames", ()):
            item.add_marker("speed")
    if not config.getoption("speed"):
        return
    keep = [i for i in items if i.get_closest_marker("speed")]
    config.hook.pytest_deselected(items=[i for i in items if not i.get_closest_marker("speed")])
    items[:] = keep


@pytest.fixture
def speed_limit(request):
    """speed_limit(target) -> the seconds a timed step may take in this run."""
    strict = request.config.getoption("speed")
    return lambda target: target if strict else max(target, CEILING)
