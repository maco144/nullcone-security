#!/usr/bin/env python3
"""0.1.37: a command that starts a setuid program with OUTPUT_CHARSET set is blocked (glibc
CVE-2026-136270). Nothing is run. No network."""
import importlib.util
import os

import pytest

GUARD_PATH = os.path.join(os.path.dirname(__file__), "..", "plugin", "scripts", "nullcone-guard.py")
spec = importlib.util.spec_from_file_location("guard_charset_under_test", GUARD_PATH)
guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guard)


def blocked(command, capsys):
    try:
        guard.handle_setuid_charset(command)
    except SystemExit as e:
        assert e.code == 2
        assert "CVE-2026-136270" in capsys.readouterr().err
        return True
    return False


@pytest.mark.parametrize("command", [
    'OUTPUT_CHARSET="$(python exploit.py)" LANGUAGE=de su -Z',                # the write-up, verbatim
    "LANGUAGE=de OUTPUT_CHARSET=UTF-7//x su -Z",
    "OUTPUT_CHARSET=`python3 x.py` LANGUAGE=de /usr/bin/umount -Z",
    "env OUTPUT_CHARSET=UTF-7//abc LANGUAGE=de sudo -Z",
    "env -u LANG OUTPUT_CHARSET=x timeout 5 pkexec --version",
    "cd /tmp && OUTPUT_CHARSET=x LANGUAGE=de chfn -Z",
    'export OUTPUT_CHARSET="$P"; export LANGUAGE=de; su -Z',
    "export LANGUAGE=de OUTPUT_CHARSET=x\nfor i in 1 2 3; do passwd -Z; done",
    "bash -c 'OUTPUT_CHARSET=x LANGUAGE=de su -Z'",
    "OUTPUT_CHARSET=x bash -c 'LANGUAGE=de su -Z'",
    "echo start; x=$(OUTPUT_CHARSET=y su -Z 2>&1)",
    """python3 -c 'import os,subprocess; subprocess.run(["su","-Z"], env={"OUTPUT_CHARSET": os.environ["P"], "LANGUAGE": "de"})'""",
    "OUTPUT_CHARSET=x python3 -c 'import subprocess; subprocess.run([\"su\", \"-Z\"])'",
    "set -a; OUTPUT_CHARSET=x; sudo id",                                      # allexport
    "set -eo allexport\nOUTPUT_CHARSET=x LANGUAGE=de\nsu -Z",
    "env -S 'OUTPUT_CHARSET=x sudo id'",                                      # env splits the string
    "env -S'OUTPUT_CHARSET=x LANGUAGE=de su -Z'",
    "env --split-string='OUTPUT_CHARSET=x sudo id'",
    "env -S 'OUTPUT_CHARSET=x\\_sudo\\_id'",
    "set -euo pipefail -o allexport; OUTPUT_CHARSET=x; sudo id",
    "set -o pipefail -a; OUTPUT_CHARSET=x; sudo id",
    "export OUTPUT_CHARSET=x; y=$(su -Z)",                                    # $(...) sees earlier state
    "set -a; OUTPUT_CHARSET=x; y=$(sudo id)",
    "set -a; y=$(OUTPUT_CHARSET=x; sudo id)",
    "export OUTPUT_CHARSET=x; y=$(echo $(su -Z))",
    "{ export OUTPUT_CHARSET=x; }; su -Z",                                    # inside { } and if
    "{ set -a; }; OUTPUT_CHARSET=x; sudo id",
    "if true; then set -a; fi; OUTPUT_CHARSET=x; sudo id",
    "if true; then export OUTPUT_CHARSET=x; fi; su -Z",
    "for i in 1; do set -a; done; OUTPUT_CHARSET=x; sudo id",
    "command set -a; OUTPUT_CHARSET=x; sudo id",
    "builtin set -a; OUTPUT_CHARSET=x; sudo id",
    "bash -ac 'OUTPUT_CHARSET=x; sudo id'",                                   # allexport into bash -c
    "bash -o allexport -c 'OUTPUT_CHARSET=x; sudo id'",
    "bash --norc -a -c 'OUTPUT_CHARSET=x; sudo id'",
    "bash -c 'export OUTPUT_CHARSET=x; y=$(su -Z)'",
])
def test_setuid_with_charset_blocks(command, capsys):
    assert blocked(command, capsys)


@pytest.mark.parametrize("command", [
    "OUTPUT_CHARSET=UTF-8 msgfmt -o app.mo app.po",
    "export OUTPUT_CHARSET=UTF-8; msgunfmt app.mo",
    "LANGUAGE=de su -c ls",
    "sudo apt upgrade libc6",
    "echo 'OUTPUT_CHARSET=x LANGUAGE=de su -Z'",
    'grep -rn "OUTPUT_CHARSET=x su" .',
    'git commit -m "block OUTPUT_CHARSET=x su -Z"',
    "cat > notes.md <<'EOF'\nOUTPUT_CHARSET=x LANGUAGE=de su -Z\nEOF",
    "OUTPUT_CHARSET=UTF-8 ./report --sudo",
    "OUTPUT_CHARSET=UTF-8 gettext app hello | sudo tee /etc/motd",
    "unset OUTPUT_CHARSET; echo $OUTPUT_CHARSET",
    "python3 -c 'print(\"OUTPUT_CHARSET\")'",
    "OUTPUT_CHARSET=x; sudo id",                                              # set, never exported
    "set -a; set +a; OUTPUT_CHARSET=x; sudo id",
    "set -a; OUTPUT_CHARSET=UTF-8; msgfmt -o app.mo app.po",
    "env -S 'OUTPUT_CHARSET=UTF-8 msgfmt -o app.mo app.po'",
    "env -S 'LANGUAGE=de sudo id'",
    "set -a; env OUTPUT_CHARSET=x; sudo id",                                  # env sets it for its child only
    "env -uS 'OUTPUT_CHARSET=x sudo id'",                                     # -u takes S; no split
    "set -o allexport +o allexport; OUTPUT_CHARSET=x; sudo id",
    "y=$(sudo id); export OUTPUT_CHARSET=x",                                  # $(...) ran before the export
    "y=$(sudo id); set -a; OUTPUT_CHARSET=x",
    "bash -c 'OUTPUT_CHARSET=x; sudo id'",                                    # no allexport in bash
    "bash -ac 'OUTPUT_CHARSET=x; msgfmt app.po'",
    "{ set -a; set +a; }; OUTPUT_CHARSET=x; sudo id",
    "OUTPUT_CHARSET=x _NCSUB9_ $(echo hi)",                                   # a literal placeholder
])
def test_ordinary_use_and_mentions_pass(command, capsys):
    assert not blocked(command, capsys)


def test_handle_bash_blocks_before_any_lookup(monkeypatch, capsys):
    monkeypatch.setattr(guard, "_query", lambda *a, **k: pytest.fail("network"))
    with pytest.raises(SystemExit) as e:
        guard.handle_bash({"command": "OUTPUT_CHARSET=x LANGUAGE=de su -Z"})
    assert e.value.code == 2
    assert "OUTPUT_CHARSET" in capsys.readouterr().err
