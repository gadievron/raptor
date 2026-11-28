"""Tests for .github/scripts/check_run_dir_reads.py — the run-dir
raw-read census and its baseline gate.

Both directions are pinned on planted synthetic trees (via the
detector's ``--root``): a raw read of a run-artifact-shaped filename
must fire, and each documented non-finding shape (hardened loader,
inline adjudication marker, write-mode open, curated non-artifact
name, cross-function name isolation) must stay silent. The baseline
arms (honored key, stale key) are pinned through ``main()`` exit
codes, and the shipped tree itself must be gate-clean.
"""

from __future__ import annotations

import io
import json
import sys
from contextlib import redirect_stdout
from copy import deepcopy
from pathlib import Path
from unittest.mock import patch

import pytest

from contextlib import nullcontext as _path_nullcontext
from unittest.mock import patch as _path_patch
import pytest as _path_pytest

with (_path_patch.object(sys, "path", sys.path.copy())
      if __name__ != "__main__" else _path_nullcontext()):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

    import check_run_dir_reads as census_module
    from check_run_dir_reads import finding_key, main, run_census




@_path_pytest.fixture(autouse=True)
def _scoped_helper_import_path(monkeypatch):
    """Keep lazy helper imports available without modifying borrowed path lists."""
    monkeypatch.setattr(sys, "path", sys.path.copy())
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))


def _plant(tmp_path: Path, files: dict[str, str]) -> Path:
    for rel, src in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(src, encoding="utf-8")
    return tmp_path


def _raw(tmp_path: Path, files: dict[str, str]) -> list[dict]:
    raw, _hardened = run_census(_plant(tmp_path, files))
    return raw


class TestDetector:
    def test_shared_test_helpers_are_not_runtime_readers(self, tmp_path):
        source = "import json\nfrom pathlib import Path\nx = json.loads(Path('trace.json').read_text())\n"
        raw = _raw(tmp_path, {
            "core/testing/expected_crash.py": source,
            "core/testing_helpers/reader.py": source,
            "core/runtime_reader.py": source,
        })
        assert {finding["file"] for finding in raw} == {
            "core/testing_helpers/reader.py", "core/runtime_reader.py",
        }

    def test_raw_read_of_run_artifact_fires(self, tmp_path):
        raw = _raw(tmp_path, {"core/reader.py": (
            "import json\n"
            "from pathlib import Path\n"
            "def load(out_dir):\n"
            "    return json.loads(\n"
            "        (Path(out_dir) / 'findings.json')"
            ".read_text(encoding='utf-8'))\n"
        )})
        assert {f["artifact"] for f in raw} == {"findings.json"}
        assert {f["primitive"] for f in raw} == {"json.loads", "read_text"}

    def test_raw_open_fires_and_fstring_carries_artifact(self, tmp_path):
        raw = _raw(tmp_path, {"core/reader.py": (
            "def load(out_dir):\n"
            "    with open(f'{out_dir}/scan_report.json') as fh:\n"
            "        return fh.read()\n"
        )})
        assert [(f["artifact"], f["primitive"]) for f in raw] == [
            ("scan_report.json", "open"),
        ]

    def test_one_hop_name_assignment_is_attributed(self, tmp_path):
        raw = _raw(tmp_path, {"core/reader.py": (
            "def load(run_dir):\n"
            "    trail = run_dir / 'suppressions.jsonl'\n"
            "    with open(trail) as fh:\n"
            "        return fh.readlines()\n"
        )})
        assert {f["artifact"] for f in raw} == {"suppressions.jsonl"}
        assert {f["primitive"] for f in raw} == {"open"}

    def test_hardened_loader_is_not_a_finding(self, tmp_path):
        root = _plant(tmp_path, {"core/reader.py": (
            "from core.json import load_json\n"
            "def load(out_dir):\n"
            "    return load_json(out_dir / 'findings.json')\n"
        )})
        raw, hardened = run_census(root)
        assert raw == []
        assert [(h["artifact"], h["helper"]) for h in hardened] == [
            ("findings.json", "load_json"),
        ]

    def test_adjudication_marker_suppresses(self, tmp_path):
        raw = _raw(tmp_path, {"core/reader.py": (
            "import json\n"
            "def load(p):\n"
            "    return json.loads((p / 'findings.json')"
            ".read_text())  # raw-open: pinned fixture\n"
        )})
        assert raw == []

    def test_write_mode_opens_do_not_fire(self, tmp_path):
        # Both mode-slot spellings: builtin open(path, mode) carries
        # the mode at index 1, Path.open(mode) at index 0 — the
        # detector once misread Path.open('w') as a read.
        raw = _raw(tmp_path, {"core/writer.py": (
            "from pathlib import Path\n"
            "def dump(out_dir, text):\n"
            "    with open(out_dir / 'findings.json', 'w') as fh:\n"
            "        fh.write(text)\n"
            "    with (out_dir / 'suppressions.jsonl').open('a') as fh:\n"
            "        fh.write(text)\n"
        )})
        assert raw == []

    def test_curated_non_artifact_names_do_not_fire(self, tmp_path):
        raw = _raw(tmp_path, {"core/reader.py": (
            "import json\n"
            "def load(repo):\n"
            "    return json.loads((repo / 'package.json')"
            ".read_text())\n"
        )})
        assert raw == []

    def test_function_locals_do_not_leak_across_functions(self, tmp_path):
        # A findings.json assignment in one helper must not attribute
        # an unrelated open() in a sibling function.
        raw = _raw(tmp_path, {"core/reader.py": (
            "def a(out_dir):\n"
            "    path = out_dir / 'findings.json'\n"
            "    return path\n"
            "def b(path):\n"
            "    with open(path, 'rb') as fh:\n"
            "        return fh.read(4)\n"
        )})
        assert raw == []

    def test_module_level_name_stays_visible_in_functions(self, tmp_path):
        raw = _raw(tmp_path, {"core/reader.py": (
            "TRAIL = 'review-journal.jsonl'\n"
            "def load(run_dir):\n"
            "    with open(run_dir / TRAIL) as fh:\n"
            "        return fh.read()\n"
        )})
        assert {f["artifact"] for f in raw} == {"review-journal.jsonl"}

    def test_class_loader_load_is_not_a_deserialiser(self, tmp_path):
        # Project class loaders named .load() are censused at their
        # own internal read primitive, not at every call site.
        raw = _raw(tmp_path, {"core/reader.py": (
            "from core.concepts.model import DomainModel\n"
            "def load(out_dir):\n"
            "    return DomainModel.load(out_dir / 'domain-model.json')\n"
        )})
        assert raw == []


class TestBaselineGate:
    def _tree(self, tmp_path: Path) -> Path:
        return _plant(tmp_path, {"core/reader.py": (
            "import json\n"
            "def load(p):\n"
            "    return json.loads((p / 'findings.json').read_text())\n"
        )})

    def test_new_finding_fails(self, tmp_path, capsys):
        root = self._tree(tmp_path)
        baseline = tmp_path / "baseline.json"
        baseline.write_text(json.dumps({"keys": []}))
        rc = main(["--root", str(root), "--baseline", str(baseline)])
        assert rc == 1
        assert "findings.json" in capsys.readouterr().out

    def test_baselined_finding_passes(self, tmp_path, capsys):
        root = self._tree(tmp_path)
        raw, _ = run_census(root)
        baseline = tmp_path / "baseline.json"
        baseline.write_text(json.dumps(
            {"keys": sorted({finding_key(f) for f in raw})}))
        rc = main(["--root", str(root), "--baseline", str(baseline)])
        assert rc == 0
        capsys.readouterr()

    def test_stale_baseline_entry_warns_but_passes(self, tmp_path, capsys):
        root = self._tree(tmp_path)
        raw, _ = run_census(root)
        keys = sorted({finding_key(f) for f in raw})
        keys.append("core/gone.py::findings.json::open")
        baseline = tmp_path / "baseline.json"
        baseline.write_text(json.dumps({"keys": keys}))
        rc = main(["--root", str(root), "--baseline", str(baseline)])
        assert rc == 0
        assert "STALE" in capsys.readouterr().out

    def test_unparseable_runtime_file_fails_closed(self, tmp_path, capsys):
        # The planted file spells a census target ("open") so the text
        # prescreen admits it; the parse failure must then surface as
        # the infrastructure exit, not drop the file from the census.
        root = _plant(tmp_path, {
            "core/broken.py": "fh = open(\ndef broken(:\n",
        })
        baseline = tmp_path / "baseline.json"
        baseline.write_text(json.dumps({"keys": []}))
        rc = main(["--root", str(root), "--baseline", str(baseline)])
        assert rc == 2
        assert "cannot parse runtime file core/broken.py" in \
            capsys.readouterr().err

    def test_census_file_raises_on_syntax_error(self):
        with pytest.raises(ValueError, match="cannot parse runtime file"):
            census_module.census_file("x.py", "fh = open(\n")

    def test_write_baseline_round_trips(self, tmp_path, capsys):
        root = self._tree(tmp_path)
        baseline = tmp_path / "baseline.json"
        rc = main(["--root", str(root), "--baseline", str(baseline),
                   "--write-baseline"])
        assert rc == 0
        data = json.loads(baseline.read_text())
        assert data["keys"] == [
            "core/reader.py::findings.json::json.loads",
            "core/reader.py::findings.json::read_text",
        ]
        rc = main(["--root", str(root), "--baseline", str(baseline)])
        assert rc == 0
        capsys.readouterr()


# Slow tier: both tests share the real CLI's whole-repository census —
# AST work that grows with the tree and breaches the
# default-tier budget on loaded runners. The gate itself still runs
# on every PR via the detector CLI in the repo-invariants lint job
# (and the daily miswiring scan); nightly runs these pytest wrappers.
@pytest.mark.slow
class TestShippedTree:
    @pytest.fixture(scope="class")
    @staticmethod
    def shipped_census():
        """Exercise the real CLI once and retain its input for both checks."""
        repo = Path(__file__).resolve().parents[2]
        observed = []
        real_census = census_module.run_census

        def capture(root):
            assert root == repo
            result = real_census(root)
            # Keep census assertions independent of any CLI-side mutation.
            observed.append(deepcopy(result))
            return result

        output = io.StringIO()
        with (
            patch.object(census_module, "run_census", side_effect=capture),
            redirect_stdout(output),
        ):
            status = main([])
        assert len(observed) == 1
        return status, output.getvalue(), observed[0]

    def test_repo_is_gate_clean(self, shipped_census):
        # The gate as wired in CI: the shipped tree plus the shipped
        # baseline must be clean, and the census must be non-vacuous
        # in both columns.
        rc, out, _ = shipped_census
        assert rc == 0, out
        assert "census clean" in out

    def test_repo_census_is_non_vacuous(self, shipped_census):
        raw, hardened = shipped_census[2]
        assert len(hardened) > 50, "hardened-reader extraction went vacuous"
        # Raw readers surviving on the tree are exactly the shipped
        # baseline's keys — nothing silently out of scope.
        shipped = json.loads(
            (Path(__file__).resolve().parents[1] / "scripts"
             / "run_dir_reads_baseline.json").read_text())
        assert {finding_key(f) for f in raw} == set(shipped["keys"])


@pytest.mark.parametrize("call", [
    "open('findings.json', mode)",
    "open('findings.json', mode=mode)",
    "Path('findings.json').open(mode)",
    "Path('findings.json').open(mode=mode)",
])
def test_symbolic_open_mode_remains_visible(tmp_path, call):
    raw = _raw(tmp_path, {"core/reader.py": call + "\n"})
    assert [(f["artifact"], f["primitive"]) for f in raw] == [("findings.json", "open")]


@pytest.mark.parametrize("separator", ["\x85", "\u2028", "\u2029"])
@pytest.mark.parametrize("newline", ["\n", "\r\n", "\r"])
def test_markers_use_physical_source_lines(separator, newline):
    source = newline.join([
        f"label = 'a{separator}# raw-open: unrelated string'",
        "open('findings.json')",
        "open('report.json')  # raw-open: deliberate fixture",
    ])
    visitor = census_module.census_file("core/reader.py", source)
    assert visitor.raw == [(2, "findings.json", "open")]


@pytest.mark.parametrize("call, primitive", [
    ("ｏｐｅｎ('findings.json')", "open"),
    ("Path('findings\\x2ejson').read_text()", "read_text"),
    ("(open)('findings.json')", "open"),
    ("[Path(f'{p}/findings.json').read_text() for p in paths]", "read_text"),
    ("(lambda: open('findings.json'))()", "open"),
])
def test_prescreen_retains_supported_expression_shapes(tmp_path, call, primitive):
    raw = _raw(tmp_path, {"core/reader.py": call + "\n"})
    assert [(f["artifact"], f["primitive"]) for f in raw] == [("findings.json", primitive)]


def test_unicode_hardened_callee_remains_visible(tmp_path):
    raw, hardened = run_census(_plant(tmp_path, {
        "core/reader.py": "ｌｏａｄ＿ｊｓｏｎ('findings.json')\n",
    }))
    assert raw == []
    assert [(f["artifact"], f["helper"]) for f in hardened] == [("findings.json", "load_json")]


def test_fd_exclusion_still_visits_nested_reads(tmp_path):
    raw = _raw(tmp_path, {"core/reader.py": (
        "os.open('report.json', flags)\n"
        "os.open(Path('findings.json').read_text(), flags)\n"
    )})
    assert [(f["artifact"], f["primitive"]) for f in raw] == [("findings.json", "read_text")]


def test_raw_read_as_direct_hardened_argument_fires(tmp_path):
    # The read happened BEFORE the loader — passing its result into a
    # hardened call does not harden it. The direct-argument position
    # used to be the one AST level the census skipped.
    raw, _hardened = run_census(_plant(tmp_path, {"core/reader.py": (
        "from core.json import load_jsonl\n"
        "def load(p):\n"
        "    return load_jsonl(Path('findings.json').read_text())\n"
    )}))
    assert [(f["artifact"], f["primitive"]) for f in raw] == [
        ("findings.json", "read_text"),
    ]
