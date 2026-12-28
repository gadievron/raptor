"""Coccinelle runs when the caller's own input is a socket.

Agent shells and service managers can start RAPTOR that way. Beside a models
config a child may not inherit a socket, so spatch gets no input instead.
"""

import shutil
import sys

import pytest

from core.testing.config_pair import reports_with_and_without_config

_WORKER = r'''
import json, os, socket, sys
from pathlib import Path
from packages.coccinelle.runner import run_rule
ours, theirs = socket.socketpair()
os.dup2(theirs.fileno(), 0)
result = run_rule(target=Path(sys.argv[1]), rule=Path(sys.argv[2]), no_includes=True)
print(json.dumps([result.returncode, result.errors, [match.line for match in result.matches]]))
'''


@pytest.mark.skipif(sys.platform != "linux", reason="Linux sandbox lane")
def test_rule_matches_with_socket_input(tmp_path):
    from core.sandbox import check_landlock_available, check_mount_available
    if not (check_mount_available() and check_landlock_available()):
        pytest.skip("requires mount namespaces and Landlock")
    if shutil.which("spatch") is None:
        pytest.skip("requires spatch")
    source = tmp_path / "source"
    source.mkdir()
    (source / "a.c").write_text("void f(char *p) {\n  free(p);\n}\n")
    rule = tmp_path / "calls_free.cocci"
    rule.write_text("@r@\nexpression E;\nposition p;\n@@\nfree@p(E);\n")
    beside, without = reports_with_and_without_config(
        _WORKER, tmp_path, str(source), str(rule))
    assert beside == without == [0, [], [2]]
