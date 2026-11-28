"""One exit-class vocabulary for both daemon verbs.

The probe verb emitted numeric ``signal:{-rc}`` while the
conversation verb emitted named ``signal:SIGSEGV`` plus a
stack_smashing arm the probe lacked — one concept, two vocabularies
in one daemon: a consumer keying on either spelling missed the other
verb's runs, and probe runs never classified stack smashing.
"""

from __future__ import annotations

import re
import signal

from core.sandbox import _daemon as daemon_mod


def test_signal_exits_are_named():
    out = daemon_mod._classify_exit(-signal.SIGSEGV, b"", False)
    assert out == "signal:SIGSEGV"
    assert not re.match(r"signal:\d+$", out)


def test_unknown_signal_number_is_labelled():
    assert daemon_mod._classify_exit(-99, b"", False) == (
        "signal:UNKNOWN(99)")


def test_canary_with_sigabrt_classifies_stack_smashing():
    canary = b"... *** stack smashing detected ***: terminated\n"
    out = daemon_mod._classify_exit(-signal.SIGABRT, canary, False)
    assert out == "stack_smashing"


def test_printed_canary_message_alone_does_not_forge_the_class():
    """The stderr substring is target-printable: a hostile target that
    writes the glibc message and exits 0 (or any non-SIGABRT shape)
    must classify by its real wait status — glibc's fortify abort
    always terminates with SIGABRT, so the co-signal requirement
    costs no true positives."""
    canary = b"... *** stack smashing detected ***: terminated\n"
    assert daemon_mod._classify_exit(0, canary, False) == "clean"
    assert daemon_mod._classify_exit(1, canary, False) == "exit:1"
    assert daemon_mod._classify_exit(
        -signal.SIGSEGV, canary, False) == "signal:SIGSEGV"
    assert daemon_mod._classify_exit(None, canary, True) == "timeout"


def test_sigabrt_without_the_canary_message_is_a_plain_signal():
    assert daemon_mod._classify_exit(
        -signal.SIGABRT, b"", False) == "signal:SIGABRT"


def test_plain_classes():
    assert daemon_mod._classify_exit(0, b"", False) == "clean"
    assert daemon_mod._classify_exit(3, b"", False) == "exit:3"
    assert daemon_mod._classify_exit(None, b"", True) == "timeout"


def test_both_verbs_share_the_classifier():
    # Source pin: neither verb re-implements its own vocabulary.
    from pathlib import Path
    src = Path(daemon_mod.__file__).read_text(encoding="utf-8")
    assert src.count("_classify_exit(") >= 3  # def + two call sites
    assert 'exit_class = f"signal:{-rc}"' not in src
