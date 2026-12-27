"""Detector-correctness tests for the scripts-dir isolation closure."""

from __future__ import annotations

import json
import sys
from collections import Counter
from pathlib import Path

import pytest

from core.testing.module_registry import module_registry_scope

_SCRIPTS_DIR = Path(__file__).resolve().parents[1]
_SCRIPT = _SCRIPTS_DIR / "check_scripts_isolation.py"


@pytest.fixture(scope="module")
def gate():
    # Keep the original fresh detector module without resetting its dependencies.
    with module_registry_scope("check_scripts_isolation") as modules:
        modules.pop("check_scripts_isolation", None)
        original_sys_path = sys.path
        try:
            sys.path = [str(_SCRIPTS_DIR), *original_sys_path]
            import check_scripts_isolation as mod

            if mod.__file__ is None or Path(mod.__file__).resolve() != _SCRIPT:
                raise ImportError("check_scripts_isolation resolved outside the repository")
            if (mod.__spec__ is None or mod.__spec__.origin is None
                    or Path(mod.__spec__.origin).resolve() != _SCRIPT):
                raise ImportError("check_scripts_isolation has a foreign import origin")
            return mod
        finally:
            sys.path = original_sys_path


def _plant(repo: Path, body: str) -> None:
    (repo / "core").mkdir(parents=True)
    (repo / "core" / "mod.py").write_text(body)


class TestImportArm:
    def test_absolute_import_of_a_scripts_module_is_flagged(
            self, gate, tmp_path):
        _plant(tmp_path, "import packages.sca.scripts.helper\n")
        imports, _ = gate.census(tmp_path)
        assert len(imports) == 1 and "packages.sca.scripts.helper" in imports[0]

    def test_from_import_of_a_scripts_package_is_flagged(self, gate, tmp_path):
        _plant(tmp_path, "from core.coverage.scripts import migrate\n")
        imports, _ = gate.census(tmp_path)
        assert len(imports) == 1

    def test_scripts_as_a_name_fragment_is_not_flagged(self, gate, tmp_path):
        # "scripts" must be a full dotted component, not a substring.
        _plant(tmp_path, "import core.postscripts.render\n"
                         "from core.scriptsmith import forge\n")
        imports, _ = gate.census(tmp_path)
        assert imports == []


class TestLiteralArm:
    def test_runtime_root_scripts_path_literal_is_counted(
            self, gate, tmp_path):
        _plant(tmp_path,
               'CMD = "packages/ghidra/scripts/probe --json"\n')
        _, literals = gate.census(tmp_path)
        assert literals == Counter({"core/mod.py": 1})

    def test_docstrings_are_documentation_not_dispatch(self, gate, tmp_path):
        _plant(tmp_path,
               '"""See core/coverage/scripts/migrate-journal."""\n\n'
               "def f() -> None:\n"
               '    "run packages/x/scripts/tool first"\n')
        _, literals = gate.census(tmp_path)
        assert literals == Counter()

    def test_github_scripts_is_a_different_contract(self, gate, tmp_path):
        _plant(tmp_path, 'GATE = ".github/scripts/check_env_docs.py"\n')
        _, literals = gate.census(tmp_path)
        assert literals == Counter()

    def test_bare_scripts_token_is_domain_vocabulary(self, gate, tmp_path):
        # npm/composer manifests carry a "scripts" field; the census
        # must not adjudicate target-ecosystem vocabulary.
        _plant(tmp_path, 'FIELD = "scripts"\nHOOK = "scripts/postinstall"\n')
        _, literals = gate.census(tmp_path)
        assert literals == Counter()


class TestFailureModes:
    def test_empty_universe_refuses(self, gate, tmp_path):
        with pytest.raises(ValueError, match="empty"):
            gate.census(tmp_path)

    def test_unparseable_runtime_file_fails_closed(self, gate, tmp_path):
        _plant(tmp_path, "def broken(:\n")
        with pytest.raises(ValueError, match="cannot parse"):
            gate.census(tmp_path)

    @pytest.mark.parametrize("body", [
        "{not json",
        '{"literals": []}',
        '{"literals": {"k": "3"}}',
        '{"literals": {"k": 0}}',
    ])
    def test_corrupt_baseline_fails_closed(self, gate, tmp_path, body):
        p = tmp_path / "b.json"
        p.write_text(body)
        with pytest.raises(ValueError):
            gate.load_baseline(p)

    def test_absent_baseline_is_pre_adoption_empty(self, gate, tmp_path):
        recorded, doc = gate.load_baseline(tmp_path / "nope.json")
        assert recorded == Counter() and doc == {}

    def test_write_baseline_round_trips_the_note(self, gate, tmp_path):
        p = tmp_path / "b.json"
        p.write_text(json.dumps({"note": "keep me", "literals": {}}))
        gate.write_baseline(p, Counter({"core/mod.py": 1}))
        doc = json.loads(p.read_text())
        assert doc["note"] == "keep me"
        assert doc["literals"] == {"core/mod.py": 1}


# This full-tree AST census runs in the nightly tier; focused controls stay fast.
@pytest.mark.slow
class TestLiveTree:
    def test_real_repo_has_zero_scripts_imports_and_recorded_literals(
            self, gate):
        """The live closure: imports are zero-tolerance TODAY, and the
        literal census matches the committed adjudications exactly, so
        the detector cannot rot vacuous while green."""
        ru = sys.modules["runtime_universe"]  # loaded by the gate fixture
        imports, literals = gate.census(ru.repo_root())
        assert imports == []
        recorded, _ = gate.load_baseline(gate.DEFAULT_BASELINE)
        assert literals == recorded, (
            "live literal census and committed baseline disagree — "
            "adjudicate and refresh with --write-baseline"
        )
        assert recorded, (
            "baseline went empty — if the display literals were all "
            "removed, keep this pin honest by asserting the new state"
        )
