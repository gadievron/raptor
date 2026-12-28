"""Persistent refresh-source failures must become a red run.

The weekly SCA refresh workflows tolerate a single failing upstream
source per run, and an unchanged corpus opens no PR — so a permanently
dead source previously staled its ecosystem's data invisibly. These
tests pin the log parsers, the ledger fold semantics, the end-to-end
streak alarm, and the workflow wiring on both refresh workflows.
"""
from pathlib import Path
import json
import sys
from unittest.mock import patch

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / ".github/scripts/check_refresh_source_streaks.py"

with patch.object(sys, "path", [str(SCRIPT.parent), *sys.path]):
    import check_refresh_source_streaks as mod

assert mod.__file__ is not None and Path(mod.__file__).resolve() == SCRIPT
assert mod.__spec__ is not None and mod.__spec__.origin is not None
assert Path(mod.__spec__.origin).resolve() == SCRIPT


# ── Log parsing ──────────────────────────────────────────────────────────

TYPOSQUAT_LOG = """\
Refreshing typosquat data files...
  pypi.json             updated
  npm.json              unchanged
  crates.json           skipped
  rubygems.json         failed: HTTP 503
  popular.json          write-failed: [Errno 13] Permission denied
done (4 attempted)
"""

BUILD_CORPUS_LOG = """\
building corpus from 3 sources
raptor-sca-build-corpus: kev updated (1234 records)
raptor-sca-build-corpus: epss unchanged (98765 records)
raptor-sca-build-corpus: osv FAILED: connection reset by peer
raptor-sca-build-corpus: wrote corpus.json (99999 records)
"""


def test_parses_typosquat_statuses():
    statuses = mod.parse_statuses(TYPOSQUAT_LOG, "typosquat")
    assert statuses == {
        "pypi.json": "ok",
        "npm.json": "ok",
        "crates.json": "skipped",
        "rubygems.json": "failed",
        "popular.json": "failed",
    }


def test_parses_build_corpus_statuses():
    statuses = mod.parse_statuses(BUILD_CORPUS_LOG, "build-corpus")
    assert statuses == {"kev": "ok", "epss": "ok", "osv": "failed"}


def test_noise_lines_do_not_parse_as_sources():
    # Summary/banner lines from both tools must not create phantom
    # sources whose ok status could mask a real streak.
    assert mod.parse_statuses("done (4 attempted)\n", "typosquat") == {}
    assert mod.parse_statuses(
        "raptor-sca-build-corpus: wrote corpus.json (99999 records)\n",
        "build-corpus",
    ) == {}


# ── Ledger fold semantics ────────────────────────────────────────────────

def test_ledger_fold_ok_resets_failed_increments_skipped_carries():
    ledger = {"a": 3, "b": 2, "c": 5}
    statuses = {"a": "ok", "b": "failed", "c": "skipped", "d": "failed"}
    assert mod.update_ledger(ledger, statuses) == {"a": 0, "b": 3, "c": 5, "d": 1}


def test_corrupt_or_missing_ledger_starts_fresh(tmp_path):
    assert mod.load_ledger(tmp_path / "absent.json") == {}
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    assert mod.load_ledger(bad) == {}
    wrong_shape = tmp_path / "list.json"
    wrong_shape.write_text("[1, 2]")
    assert mod.load_ledger(wrong_shape) == {}
    mixed = tmp_path / "mixed.json"
    mixed.write_text(json.dumps({"ok": 2, "junk": "x", "neg": -1}))
    assert mod.load_ledger(mixed) == {"ok": 2}


# ── End-to-end ───────────────────────────────────────────────────────────











def test_threshold_default_documented_both_directions():
    text = SCRIPT.read_text()
    assert mod.DEFAULT_THRESHOLD == 4
    assert "Not lower" in text and "Not higher" in text


# ── Workflow wiring ──────────────────────────────────────────────────────

WIRING = {
    ".github/workflows/refresh-sca-data.yml": ("data", "typosquat"),
    ".github/workflows/refresh-sca-calibration.yml": ("calibration", "build-corpus"),
}


@pytest.mark.parametrize("workflow", sorted(WIRING))
def test_refresh_workflows_wire_the_streak_check(workflow):
    lane, fmt = WIRING[workflow]
    text = (ROOT / workflow).read_text()
    # The refresh output must be captured for the parser.
    assert 'tee "$RUNNER_TEMP/refresh.log"' in text
    # tee must not swallow the refresh script's own exit code.
    assert "shell: bash" in text
    # Ledger restored before the run, saved after — even on the alarm
    # run itself, or a red week would reset the streak it reported.
    assert "actions/cache/restore@" in text
    assert "actions/cache/save@" in text
    assert "if: always()" in text
    assert f"restore-keys: refresh-streaks-{lane}-" in text.replace("|", "")
    assert f"refresh-streaks-{lane}-${{{{ github.run_id }}}}" in text
    # The check itself, with the matching parser format and a ledger
    # under the cached directory.
    assert "check_refresh_source_streaks.py" in text
    assert f"--format {fmt}" in text
    assert f'"$RUNNER_TEMP/refresh-streaks/{fmt}.json"' in text


@pytest.mark.parametrize("workflow", sorted(WIRING))
def test_streak_check_runs_after_the_pr_step(workflow):
    # The alarm must not pre-empt a successful partial refresh: the PR
    # carrying the surviving sources' updates lands first, then the
    # streak check reds the run.
    text = (ROOT / workflow).read_text()
    assert text.index("Create or update PR") < text.index(
        "check_refresh_source_streaks.py"
    )
