"""Detector-correctness tests for the workflow pipeline/pipefail lint."""

from __future__ import annotations

import builtins
import importlib.util
import subprocess
from types import SimpleNamespace
from unittest.mock import patch
import sys
from unittest.mock import patch as _yaml_import_path

from core.testing.module_registry import fresh_module_tree
from unittest.mock import patch as _import_path
import json
from pathlib import Path

import pytest

_SCRIPT = Path(__file__).resolve().parents[1] / "check_workflow_pipefail.py"
REPO_ROOT = Path(__file__).resolve().parents[3]


@pytest.fixture(scope="module")
def lint():
    with _import_path.object(sys, "path", [str(_SCRIPT.parent), *sys.path]):
        import check_workflow_pipefail as module
    if module.__file__ is None or Path(module.__file__).resolve() != _SCRIPT.resolve():
        raise ImportError("Pipefail helper belongs to a different checkout")
    if (module.__spec__ is None or module.__spec__.origin is None
            or Path(module.__spec__.origin).resolve() != _SCRIPT.resolve()):
        raise ImportError("Pipefail helper has a foreign import origin")
    return module


def _tree(tmp_path: Path, body: str, name: str = "wf.yml") -> Path:
    wf = tmp_path / ".github" / "workflows" / name
    wf.parent.mkdir(parents=True, exist_ok=True)
    wf.write_text(body, encoding="utf-8")
    return tmp_path


def _wf(step_lines: str) -> str:
    return (
        "name: Fixture\n"
        "on: push\n"
        "jobs:\n"
        "  build:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        + step_lines
    )


UNPROTECTED_TEE = _wf(
    "      - name: Run gate\n"
    "        run: |\n"
    "          python3 gate.py | tee gate.log\n"
)


class TestDetection:
    def test_unprotected_tee_flagged(self, lint, tmp_path):
        root = _tree(tmp_path, UNPROTECTED_TEE)
        findings = lint.scan_tree(root)
        assert [f.key for f in findings] == ["wf.yml::build::Run gate"]

    def test_shell_bash_keyword_protects(self, lint, tmp_path):
        root = _tree(tmp_path, _wf(
            "      - name: Run gate\n"
            "        shell: bash\n"
            "        run: |\n"
            "          python3 gate.py | tee gate.log\n"
        ))
        assert lint.scan_tree(root) == []

    def test_custom_bash_template_does_not_protect(self, lint, tmp_path):
        # Only the built-in `bash` keyword gets the implicit
        # -eo pipefail; a custom template does not.
        root = _tree(tmp_path, _wf(
            "      - name: Run gate\n"
            "        shell: bash -e {0}\n"
            "        run: |\n"
            "          python3 gate.py | tee gate.log\n"
        ))
        assert len(lint.scan_tree(root)) == 1

    @pytest.mark.parametrize("set_line", [
        "set -o pipefail",
        "set -eo pipefail",
        "set -euo pipefail",
    ])
    def test_set_pipefail_protects(self, lint, tmp_path, set_line):
        root = _tree(tmp_path, _wf(
            "      - name: Run gate\n"
            "        run: |\n"
            f"          {set_line}\n"
            "          python3 gate.py | tee gate.log\n"
        ))
        assert lint.scan_tree(root) == []

    def test_set_without_pipefail_does_not_protect(self, lint, tmp_path):
        root = _tree(tmp_path, _wf(
            "      - name: Run gate\n"
            "        run: |\n"
            "          set -eu\n"
            "          python3 gate.py | tee gate.log\n"
        ))
        assert len(lint.scan_tree(root)) == 1

    def test_pipefail_after_the_pipe_does_not_protect(self, lint, tmp_path):
        # The credit is line-ordered: protection must be in effect
        # WHEN the pipe runs.
        root = _tree(tmp_path, _wf(
            "      - name: Run gate\n"
            "        run: |\n"
            "          python3 gate.py | tee gate.log\n"
            "          set -o pipefail\n"
        ))
        assert len(lint.scan_tree(root)) == 1

    def test_revoked_pipefail_does_not_protect(self, lint, tmp_path):
        root = _tree(tmp_path, _wf(
            "      - name: Run gate\n"
            "        run: |\n"
            "          set -euo pipefail\n"
            "          set +o pipefail\n"
            "          python3 gate.py | tee gate.log\n"
        ))
        assert len(lint.scan_tree(root)) == 1

    def test_revocation_after_the_pipe_keeps_the_credit(
        self, lint, tmp_path,
    ):
        root = _tree(tmp_path, _wf(
            "      - name: Run gate\n"
            "        run: |\n"
            "          set -o pipefail\n"
            "          python3 gate.py | tee gate.log\n"
            "          set +o pipefail\n"
            "          echo unpiped\n"
        ))
        assert lint.scan_tree(root) == []

    def test_pipestatus_inspection_protects(self, lint, tmp_path):
        root = _tree(tmp_path, _wf(
            "      - name: Run gate\n"
            "        run: |\n"
            "          python3 gate.py | tee gate.log\n"
            '          rc="${PIPESTATUS[0]}"; exit "$rc"\n'
        ))
        assert lint.scan_tree(root) == []

    def test_pipestatus_in_comment_does_not_protect(self, lint, tmp_path):
        """The credit demands EXECUTABLE text: a comment mentioning
        PIPESTATUS documents the gap, it does not close it."""
        root = _tree(tmp_path, _wf(
            "      - name: Run gate\n"
            "        run: |\n"
            "          # TODO: inspect PIPESTATUS here\n"
            "          python3 gate.py | tee gate.log\n"
        ))
        assert [f.key for f in lint.scan_tree(root)] == [
            "wf.yml::build::Run gate",
        ]

    def test_pipestatus_in_single_quotes_does_not_protect(
        self, lint, tmp_path,
    ):
        """A single-quoted literal never expands — printing the word
        PIPESTATUS reads nothing."""
        root = _tree(tmp_path, _wf(
            "      - name: Run gate\n"
            "        run: |\n"
            "          python3 gate.py | tee gate.log\n"
            "          echo 'PIPESTATUS unavailable here'\n"
        ))
        assert [f.key for f in lint.scan_tree(root)] == [
            "wf.yml::build::Run gate",
        ]

    def test_pipestatus_in_double_quotes_still_protects(
        self, lint, tmp_path,
    ):
        """${PIPESTATUS[0]} expands inside double quotes — the other
        direction of the executable-text rule."""
        root = _tree(tmp_path, _wf(
            "      - name: Run gate\n"
            "        run: |\n"
            "          python3 gate.py | tee gate.log\n"
            '          echo "gate rc: ${PIPESTATUS[0]}"\n'
        ))
        assert lint.scan_tree(root) == []

    def test_pipe_counts_recorded_on_findings(self, lint, tmp_path):
        root = _tree(tmp_path, _wf(
            "      - name: Run gate\n"
            "        run: |\n"
            "          python3 gate.py | tee gate.log | wc -l\n"
            "          other | tee other.log\n"
        ))
        findings = lint.scan_tree(root)
        assert [(f.key, f.pipes) for f in findings] == [
            ("wf.yml::build::Run gate", 3),
        ]

    def test_single_line_run_value_scanned(self, lint, tmp_path):
        root = _tree(tmp_path, _wf(
            "      - name: Run gate\n"
            "        run: python3 gate.py | tee gate.log\n"
        ))
        assert len(lint.scan_tree(root)) == 1

    @pytest.mark.parametrize("run_line", [
        '        run: "python3 gate.py | tee gate.log"\n',
        "        run: 'python3 gate.py | tee gate.log'\n",
        '        run: "python3 gate.py | tee gate.log"  # quoted\n',
    ])
    def test_yaml_quoted_single_line_pipe_flagged(
        self, lint, tmp_path, run_line,
    ):
        # The surrounding quotes are YAML syntax, not shell quoting —
        # the pipe inside is live shell and must be detected.
        root = _tree(tmp_path, _wf(
            "      - name: Run gate\n"
            + run_line
        ))
        assert [f.key for f in lint.scan_tree(root)] == [
            "wf.yml::build::Run gate",
        ]

    def test_yaml_quoted_shell_quoted_pipe_not_flagged(
        self, lint, tmp_path,
    ):
        # After unwrapping the YAML quotes, interior SHELL quotes still
        # neutralise the pipe (a jq filter is not a shell pipe).
        root = _tree(tmp_path, _wf(
            "      - name: Query\n"
            "        run: \"gh api runs --jq '.runs[] | .id'\"\n"
        ))
        assert lint.scan_tree(root) == []

    def test_interior_shell_quotes_still_neutralise(self, lint, tmp_path):
        # An unquoted scalar with interior shell quotes keeps the
        # existing behaviour: the quoted pipe is not a shell pipe.
        root = _tree(tmp_path, _wf(
            "      - name: Echo\n"
            "        run: echo 'a | b'\n"
        ))
        assert lint.scan_tree(root) == []

    def test_continuation_line_pipe_detected(self, lint, tmp_path):
        root = _tree(tmp_path, _wf(
            "      - name: Login\n"
            "        run: |\n"
            '          echo "$TOKEN" \\\n'
            "            | docker login --password-stdin\n"
        ))
        assert len(lint.scan_tree(root)) == 1


class TestNonPipes:
    def test_or_operator_not_a_pipe(self, lint, tmp_path):
        root = _tree(tmp_path, _wf(
            "      - name: Best effort\n"
            "        run: |\n"
            "          git fetch origin main || true\n"
        ))
        assert lint.scan_tree(root) == []

    def test_quoted_jq_filter_not_a_pipe(self, lint, tmp_path):
        root = _tree(tmp_path, _wf(
            "      - name: Query\n"
            "        run: |\n"
            "          gh api runs --jq '.runs[] | select(.ok) | .id'\n"
            '          gh api x --jq ".files[]? | .name"\n'
        ))
        assert lint.scan_tree(root) == []

    def test_comment_mentioning_tee_not_a_pipe(self, lint, tmp_path):
        root = _tree(tmp_path, _wf(
            "      - name: Documented\n"
            "        run: |\n"
            "          # a `| tee` here would swallow the exit code\n"
            "          python3 gate.py  # not piped | anywhere\n"
        ))
        assert lint.scan_tree(root) == []

    def test_mid_word_hash_is_not_a_comment(self, lint, tmp_path):
        # ``#`` opens a comment only at line start / after whitespace;
        # ``${FILE#./}`` is parameter expansion and a URL fragment is
        # data — truncating at either hid the real pipe after it.
        root = _tree(tmp_path, _wf(
            "      - name: Expansion\n"
            "        run: |\n"
            "          echo ${FILE#./} | tee gate.log\n"
        ))
        assert len(lint.scan_tree(root)) == 1
        root2 = _tree(tmp_path, _wf(
            "      - name: Fragment\n"
            "        run: |\n"
            "          curl -s https://host/page#frag | tee page.html\n"
        ), name="wf2.yml")
        findings = {f.key for f in lint.scan_tree(root2)}
        assert "wf2.yml::build::Fragment" in findings

    def test_gha_expression_pipe_not_a_pipe(self, lint, tmp_path):
        root = _tree(tmp_path, _wf(
            "      - name: Expr\n"
            "        run: |\n"
            "          echo ${{ github.ref || github.sha }}\n"
        ))
        assert lint.scan_tree(root) == []

    def test_uses_steps_ignored(self, lint, tmp_path):
        root = _tree(tmp_path, _wf(
            "      - name: Checkout\n"
            "        uses: actions/checkout@abc\n"
            "        with:\n"
            "          persist-credentials: false\n"
        ))
        assert lint.scan_tree(root) == []

    def test_unnamed_step_keyed_by_index(self, lint, tmp_path):
        root = _tree(tmp_path, _wf(
            "      - run: |\n"
            "          python3 gate.py | tee gate.log\n"
        ))
        findings = lint.scan_tree(root)
        assert [f.key for f in findings] == ["wf.yml::build::step-0"]


class TestFlowStyleDetection:
    """Flow-style steps never match the block-form parser (it would
    see zero steps and every pipe would be invisible), so they must
    fail loudly instead of passing silently."""

    def test_flow_style_steps_list_refused(self, lint, tmp_path):
        root = _tree(tmp_path, (
            "name: Fixture\n"
            "on: push\n"
            "jobs:\n"
            "  build:\n"
            "    runs-on: ubuntu-latest\n"
            "    steps: [{name: x, run: false | tee gate.log}]\n"
        ))
        findings = lint.scan_tree(root)
        assert len(findings) == 1 and findings[0].name == "x"

    def test_flow_style_steps_on_next_line_refused(self, lint, tmp_path):
        root = _tree(tmp_path, (
            "name: Fixture\n"
            "on: push\n"
            "jobs:\n"
            "  build:\n"
            "    runs-on: ubuntu-latest\n"
            "    steps:\n"
            "      [{name: x, run: false | tee gate.log}]\n"
        ))
        findings = lint.scan_tree(root)
        assert len(findings) == 1 and findings[0].name == "x"

    def test_flow_style_step_item_refused(self, lint, tmp_path):
        root = _tree(tmp_path, _wf(
            "      - {name: x, run: false | tee gate.log}\n"
        ))
        findings = lint.scan_tree(root)
        assert len(findings) == 1 and findings[0].name == "x"

    def test_flow_style_action_steps_refused(self, lint, tmp_path):
        root = _action_tree(tmp_path, (
            "name: Fixture action\n"
            "description: fixture\n"
            "runs:\n"
            "  using: composite\n"
            "  steps: [{name: x, run: false | tee gate.log}]\n"
        ))
        findings = lint.scan_tree(root)
        assert len(findings) == 1 and findings[0].name == "x"

    def test_main_reports_flow_style_and_exits_2(
        self, lint, tmp_path, monkeypatch, capsys,
    ):
        root = _tree(tmp_path, (
            "name: Fixture\n"
            "on: push\n"
            "jobs:\n"
            "  build:\n"
            "    runs-on: ubuntu-latest\n"
            "    steps: [{name: x, run: false | tee gate.log}]\n"
        ))
        baseline = tmp_path / "b.json"
        baseline.write_text("{}", encoding="utf-8")
        monkeypatch.setattr("sys.argv", [
            "check_workflow_pipefail.py",
            "--root", str(root), "--baseline", str(baseline),
        ])
        assert lint.main() == 1
        assert "pipeline without pipefail protection" in capsys.readouterr().out


class TestBaselineSemantics:
    def _main(self, lint, monkeypatch, root, baseline) -> int:
        monkeypatch.setattr("sys.argv", [
            "check_workflow_pipefail.py",
            "--root", str(root), "--baseline", str(baseline),
        ])
        return lint.main()

    def test_new_finding_fails(self, lint, tmp_path, monkeypatch, capsys):
        root = _tree(tmp_path, UNPROTECTED_TEE)
        baseline = tmp_path / "b.json"
        baseline.write_text("{}", encoding="utf-8")
        assert self._main(lint, monkeypatch, root, baseline) == 1
        assert "wf.yml::build::Run gate" in capsys.readouterr().out

    def test_baselined_finding_passes(
        self, lint, tmp_path, monkeypatch, capsys,
    ):
        root = _tree(tmp_path, UNPROTECTED_TEE)
        baseline = tmp_path / "b.json"
        baseline.write_text(
            json.dumps({
                "wf.yml::build::Run gate": {"note": "reviewed", "pipes": 1},
            }),
            encoding="utf-8",
        )
        assert self._main(lint, monkeypatch, root, baseline) == 0

    def test_baselined_step_gaining_a_pipe_fails(
        self, lint, tmp_path, monkeypatch, capsys,
    ):
        """The review note vouches for the pipes that existed when it
        was written — a NEW pipe behind the standing exemption fails."""
        root = _tree(tmp_path, _wf(
            "      - name: Run gate\n"
            "        run: |\n"
            "          python3 gate.py | tee gate.log\n"
            "          summarize | tee summary.log\n"
        ))
        baseline = tmp_path / "b.json"
        baseline.write_text(
            json.dumps({
                "wf.yml::build::Run gate": {"note": "reviewed", "pipes": 1},
            }),
            encoding="utf-8",
        )
        assert self._main(lint, monkeypatch, root, baseline) == 1
        out = capsys.readouterr().out
        assert "gained pipe(s)" in out
        assert "1 -> 2" in out

    def test_legacy_row_without_count_fails_closed(
        self, lint, tmp_path, monkeypatch, capsys,
    ):
        """A row without a recorded count compares as 0: any pipe fails
        until a note-preserving refresh records the reviewed number —
        missing data must not grant unlimited headroom."""
        root = _tree(tmp_path, UNPROTECTED_TEE)
        baseline = tmp_path / "b.json"
        baseline.write_text(
            json.dumps({"wf.yml::build::Run gate": {"note": "reviewed"}}),
            encoding="utf-8",
        )
        assert self._main(lint, monkeypatch, root, baseline) == 1
        assert "0 -> 1" in capsys.readouterr().out

    def test_shrunk_count_warns_but_passes(
        self, lint, tmp_path, monkeypatch, capsys,
    ):
        root = _tree(tmp_path, UNPROTECTED_TEE)
        baseline = tmp_path / "b.json"
        baseline.write_text(
            json.dumps({
                "wf.yml::build::Run gate": {"note": "reviewed", "pipes": 3},
            }),
            encoding="utf-8",
        )
        assert self._main(lint, monkeypatch, root, baseline) == 0
        out = capsys.readouterr().out
        assert "WARN shrunk" in out
        assert "3 -> 1" in out

    def test_stale_entry_warns_but_passes(
        self, lint, tmp_path, monkeypatch, capsys,
    ):
        root = _tree(tmp_path, _wf(
            "      - name: No pipes here\n"
            "        run: echo done\n"
        ))
        baseline = tmp_path / "b.json"
        baseline.write_text(
            json.dumps({"wf.yml::build::Gone": {"note": "old"}}),
            encoding="utf-8",
        )
        assert self._main(lint, monkeypatch, root, baseline) == 0
        assert "stale" in capsys.readouterr().out

    def test_write_baseline_preserves_notes(
        self, lint, tmp_path, monkeypatch, capsys,
    ):
        root = _tree(tmp_path, UNPROTECTED_TEE)
        baseline = tmp_path / "b.json"
        baseline.write_text(
            json.dumps({
                "wf.yml::build::Run gate": {"note": "reviewed", "pipes": 9},
            }),
            encoding="utf-8",
        )
        monkeypatch.setattr("sys.argv", [
            "check_workflow_pipefail.py", "--root", str(root),
            "--baseline", str(baseline), "--write-baseline",
        ])
        assert lint.main() == 0
        data = json.loads(baseline.read_text(encoding="utf-8"))
        assert data == {
            "wf.yml::build::Run gate": {"note": "reviewed", "pipes": 1},
        }


class TestRealRepoProtectedSites:
    """Regression pins against the live tree: the protected `| tee`
    sites must be recognised as protected (no finding), and the shipped
    baseline must stay in sync with the tree (gate exits 0, no stale
    rows)."""

    def test_known_protected_tee_sites_do_not_fire(self, lint):
        findings = {f.key for f in lint.scan_tree(REPO_ROOT)}
        for protected in (
            # shell: bash steps
            "corpus-labels.yml::pin-lint-pr::Pin-lint changed labels",
            "corpus-labels.yml::pin-lint-sweep::Pin-lint all labels",
            "refresh-sca-calibration.yml::refresh::Refresh corpus",
            # set -o pipefail in the script body
            "ubuntu26-canary.yml::canary::Probe kernel features (stock image)",
        ):
            assert protected not in findings, protected

    def test_live_tree_matches_shipped_baseline(self, lint):
        findings = {f.key for f in lint.scan_tree(REPO_ROOT)}
        baseline = set(lint.load_baseline(lint.DEFAULT_BASELINE))
        assert findings - baseline == set(), (
            "unbaselined pipeline step(s) — protect them or baseline "
            "with a note"
        )
        assert baseline - findings == set(), (
            "stale baseline row(s) — refresh workflow_pipefail_baseline.json"
        )

    def test_live_tree_counts_match_shipped_baseline(self, lint):
        observed = {
            f.key: f.pipes for f in lint.scan_tree(REPO_ROOT)
        }
        recorded = {
            k: v.get("pipes", 0)
            for k, v in lint.load_baseline(lint.DEFAULT_BASELINE).items()
        }
        assert observed == recorded, (
            "pipe counts drifted from workflow_pipefail_baseline.json — "
            "review the change and refresh with --write-baseline"
        )


def _action_tree(tmp_path: Path, body: str, name: str = "demo") -> Path:
    af = tmp_path / ".github" / "actions" / name / "action.yml"
    af.parent.mkdir(parents=True, exist_ok=True)
    af.write_text(body, encoding="utf-8")
    # scan_tree requires the workflows dir to exist as the root marker.
    (tmp_path / ".github" / "workflows").mkdir(exist_ok=True)
    return tmp_path


def _action(step_lines: str) -> str:
    return (
        "name: Fixture action\n"
        "description: fixture\n"
        "runs:\n"
        "  using: composite\n"
        "  steps:\n"
        + step_lines
    )


class TestCompositeActions:
    """Repo-local composite actions get the same pipefail census as
    workflow steps: a composite run step must declare shell:, and
    only the literal `bash` keyword carries the implicit pipefail;
    no other gate looks past the uses: boundary."""

    def test_action_bash_shell_credited(self, lint, tmp_path):
        root = _action_tree(tmp_path, _action(
            "    - name: Fetch\n"
            "      shell: bash\n"
            "      run: |\n"
            "          curl -s example | tee out.log\n"
        ))
        # shell: bash is credited in actions exactly as in workflows —
        # so this variant passes...
        assert lint.scan_tree(root) == []

    def test_action_omitted_shell_pipe_flagged(self, lint, tmp_path):
        root = _action_tree(tmp_path, _action(
            "    - name: Fetch\n"
            "      run: |\n"
            "          curl -s example | tee out.log\n"
        ))
        findings = lint.scan_tree(root)
        assert [f.key for f in findings] == [
            "actions/demo/action.yml::runs::Fetch",
        ]

    def test_set_pipefail_protects_action_step(self, lint, tmp_path):
        root = _action_tree(tmp_path, _action(
            "    - name: Fetch\n"
            "      run: |\n"
            "          set -euo pipefail\n"
            "          curl -s example | tee out.log\n"
        ))
        assert lint.scan_tree(root) == []

    def test_pwsh_step_out_of_scope(self, lint, tmp_path):
        # The demanded protections are bash syntax a pwsh step cannot
        # adopt; PowerShell pipelines carry no pipefail concept.
        root = _action_tree(tmp_path, _action(
            "    - name: Status\n"
            "      shell: pwsh\n"
            "      run: |\n"
            "          wsl.exe --status 2>&1 | Out-String\n"
        ))
        assert lint.scan_tree(root) == []

    def test_workflow_and_action_findings_combine(self, lint, tmp_path):
        _tree(tmp_path, UNPROTECTED_TEE)
        _action_tree(tmp_path, _action(
            "    - name: Fetch\n"
            "      run: |\n"
            "          curl -s example | tee out.log\n"
        ))
        keys = sorted(f.key for f in lint.scan_tree(tmp_path))
        assert keys == [
            "actions/demo/action.yml::runs::Fetch",
            "wf.yml::build::Run gate",
        ]


@pytest.mark.parametrize('kind', ['workflow', 'action'])
@pytest.mark.parametrize('entry', ['lookalike', 'directory'])
def test_pipeline_scan_ignores_non_runtime_yaml_members(lint, tmp_path, kind, entry):
    if kind == 'workflow':
        path = tmp_path / '.github/workflows' / ('fixture.yjunkml' if entry == 'lookalike' else 'fixture.yml')
        body = UNPROTECTED_TEE
    else:
        path = tmp_path / '.github/actions/fixture' / ('action.yjunkml' if entry == 'lookalike' else 'action.yml')
        body = ('runs:\n  using: composite\n  steps:\n'
                '    - name: Gate\n      shell: bash -e {0}\n      run: gate | tee log\n')
    path.parent.mkdir(parents=True, exist_ok=True)
    if entry == 'directory':
        path.mkdir()
    else:
        path.write_text(body)
    assert lint.scan_tree(tmp_path) == []


@pytest.mark.parametrize('kind', ['workflow', 'action'])
@pytest.mark.parametrize('suffix', ['yml', 'yaml'])
def test_pipeline_scan_retains_both_actual_yaml_file_types(lint, tmp_path, kind, suffix):
    if kind == 'workflow':
        path = tmp_path / '.github/workflows' / ('fixture.' + suffix)
        body = UNPROTECTED_TEE
    else:
        path = tmp_path / '.github/actions/fixture' / ('action.' + suffix)
        body = ('runs:\n  using: composite\n  steps:\n'
                '    - name: Gate\n      shell: bash -e {0}\n      run: gate | tee log\n')
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body)
    findings = lint.scan_tree(tmp_path)
    assert len(findings) == 1
    assert findings[0].workflow == (path.name if kind == 'workflow' else path.relative_to(tmp_path / '.github').as_posix())


def _status_comment_fixture(tmp_path, kind, lines):
    if kind == 'workflow':
        return _tree(tmp_path, _wf('      - name: Gate\n        run: |\n' +
                                  ''.join('          ' + line + '\n' for line in lines)))
    path = tmp_path / '.github/actions/owned/action.yml'
    path.parent.mkdir(parents=True)
    path.write_text('runs:\n  using: composite\n  steps:\n    - name: Gate\n'
                    '      shell: bash -e {0}\n      run: |\n' +
                    ''.join('        ' + line + '\n' for line in lines))
    return tmp_path


@pytest.mark.parametrize('kind', ['workflow', 'action'])
@pytest.mark.parametrize('lines', [
    ['false | true # inspect PIPESTATUS elsewhere'],
    ['false | true # ${PIPESTATUS[@]}'],
    ['false | true', 'echo done # ${PIPESTATUS[@]}'],
])
def test_inline_pipestatus_comments_do_not_protect_pipeline(lint, tmp_path, kind, lines):
    root = _status_comment_fixture(tmp_path, kind, lines)
    assert len(lint.scan_tree(root)) == 1


@pytest.mark.parametrize('kind', ['workflow', 'action'])
@pytest.mark.parametrize('read', [
    'saved=("${PIPESTATUS[@]}") # actual inspection',
    'printf "# %s" "${PIPESTATUS[@]}"',
    'echo value#${PIPESTATUS[0]}',
])
def test_real_status_reads_survive_quoted_and_midword_hashes(lint, tmp_path, kind, read):
    root = _status_comment_fixture(tmp_path, kind, ['false | true', read])
    assert lint.scan_tree(root) == []


@pytest.mark.parametrize('kind', ['workflow', 'action'])
def test_full_line_status_comment_still_has_no_credit(lint, tmp_path, kind):
    root = _status_comment_fixture(tmp_path, kind, ['false | true', '# inspect PIPESTATUS'])
    assert len(lint.scan_tree(root)) == 1


@pytest.mark.parametrize('kind', ['workflow', 'action'])
@pytest.mark.parametrize('style,protected', [
    ('quoted-run', False), ('aliased-run', False), ('flow-steps', False),
    ('aliased-shell', True), ('aliased-custom-shell', False),
])
def test_real_yaml_scalar_and_alias_steps_reach_pipeline_detector(lint, tmp_path, kind, style, protected):
    # Literal source witnesses; no script is executed.
    script = 'false | tee owned.log'
    head = ''
    shell = 'bash' if protected else ''
    if style == 'aliased-custom-shell':
        shell = 'bash -e {0}'
    if style == 'quoted-run':
        body = '      - name: Owned\n        run: "' + script + '"\n'
    elif style == 'aliased-run':
        head = 'x-command: &command "' + script + '"\n'
        body = '      - name: Owned\n        run: *command\n'
    elif style == 'flow-steps':
        body = '      - {name: Owned, run: "' + script + '"}\n'
    else:
        head = 'x-shell: &shell ' + json.dumps(shell) + '\n'
        body = '      - name: Owned\n        shell: *shell\n        run: |\n          ' + script + '\n'
    if kind == 'workflow':
        source = head + _wf(body)
        root = _tree(tmp_path, source)
        expected = 'wf.yml::build::Owned'
    else:
        source = head + 'runs:\n  using: composite\n  steps:\n' + body
        path = tmp_path / '.github/actions/owned/action.yml'
        path.parent.mkdir(parents=True)
        path.write_text(source)
        root = tmp_path
        expected = 'actions/owned/action.yml::runs::Owned'
    assert [step.key for step in lint.scan_tree(root)] == ([] if protected else [expected])


@pytest.mark.parametrize('source', [
    'jobs: [unsupported]\n',
    'jobs:\n  build:\n    steps: [{run: []}]\n',
    'jobs:\n  build:\n    steps: [{run: "false | true", run: "echo decoy"}]\n',
    'jobs: {build: {steps: [{run: !unsupported "echo owned"}]}}\n',
])
def test_ambiguous_yaml_is_a_usage_failure_not_a_clean_scan(lint, tmp_path, monkeypatch, capsys, source):
    root = _tree(tmp_path, source)
    baseline = tmp_path / 'unchanged.json'
    baseline.write_text('{"owned": {"note": "preserve"}}')
    original = baseline.read_bytes()
    monkeypatch.setattr('sys.argv', ['check_workflow_pipefail.py', '--root', str(root),
                                    '--baseline', str(baseline), '--write-baseline'])
    assert lint.main() == 2
    assert baseline.read_bytes() == original
    assert 'cannot read workflow source' in capsys.readouterr().err


@pytest.mark.parametrize('workflow,job,python_id', [
    ('lint.yml', 'repo-invariants', 'invariant_python'),
    ('miswiring-scan.yml', 'repository-contracts', 'python'),
])
@pytest.mark.parametrize('state', ['success', 'missing-pin', 'pip-failure'])
def test_actual_pipeline_yaml_bootstrap_uses_project_pin_and_preserves_failure(
    tmp_path, workflow, job, python_id, state,
):
    import os
    import shlex
    import shutil
    import subprocess
    import sys
    spec = importlib.util.spec_from_file_location('pipeline_bootstrap_yaml', _SCRIPT.with_name('ci_workflow_yaml.py'))
    reader = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(reader)
    source = reader.load_mapping((REPO_ROOT / '.github/workflows' / workflow).read_text())
    steps = source['jobs'][job]['steps']
    installs = [step for step in steps if step.get('id') == 'pipeline_yaml']
    assert len(installs) == 1
    install = installs[0]
    gates = [step for step in steps if 'python3 .github/scripts/check_workflow_pipefail.py' in step.get('run', '')]
    assert len(gates) == 1
    for step in (install, gates[0]):
        assert '!cancelled()' in step['if']
        assert "steps." + python_id + ".outcome == 'success'" in step['if']
        assert 'continue-on-error' not in step
    assert "steps.pipeline_yaml.outcome == 'success'" in gates[0]['if']
    assert steps.index(install) < steps.index(gates[0])
    repo = tmp_path / 'repo'
    scripts = repo / '.github/scripts'
    scripts.mkdir(parents=True)
    selector = _SCRIPT.with_name('ci_tool_requirement.py')
    (scripts / selector.name).write_bytes(selector.read_bytes())
    deps = [] if state == 'missing-pin' else ['pyyaml==7.8.9']
    (repo / 'pyproject.toml').write_text('[project]\ndependencies = ' + json.dumps(deps) + '\n')
    tools = tmp_path / 'tools'
    tools.mkdir()
    python3 = tools / 'python3'
    python3.write_text('#!/bin/sh\nexec ' + shlex.quote(sys.executable) + ' "$@"\n')
    python3.chmod(0o700)
    log = tmp_path / 'pip.json'
    pip = tools / 'pip'
    pip.write_text(f'#!{sys.executable} -IB\n' +
                   'import json,os,sys\nfrom pathlib import Path\n' +
                   'Path(os.environ["OWNED_PIP"]).write_text(json.dumps(sys.argv[1:]))\n' +
                   'sys.exit(29 if os.environ["OWNED_PIP_FAILURE"] == "1" else 0)\n')
    pip.chmod(0o700)
    bash = shutil.which('bash')
    assert bash is not None, 'bash is required to exercise the workflow shell'
    result = subprocess.run(
        [bash, '--noprofile', '--norc', '-e', '-o', 'pipefail', '-c', install['run']],
        cwd=repo, env=dict(os.environ, PATH=str(tools) + os.pathsep + os.defpath,
                           OWNED_PIP=str(log), OWNED_PIP_FAILURE=str(int(state == 'pip-failure'))),
        capture_output=True, text=True, timeout=5,
    )
    if state == 'missing-pin':
        assert result.returncode != 0
        assert not log.exists(), result.stdout + result.stderr
    else:
        assert result.returncode == (29 if state == 'pip-failure' else 0), result.stdout + result.stderr
        assert json.loads(log.read_text()) == ['install', 'pyyaml==7.8.9']



@pytest.mark.parametrize("shell,enable_in_script", [("bash", False), ("", True)])
@pytest.mark.parametrize("disable", [False, True])
def test_public_scan_honors_pipefail_state_revocation(
    lint, tmp_path, shell, enable_in_script, disable,
):
    lines = []
    if enable_in_script:
        lines.append("set -o pipefail")
    if disable:
        lines.append("set +o pipefail")
    lines.append("false | cat")
    step = "      - name: Owned toggle\n"
    if shell:
        step += "        shell: " + shell + "\n"
    step += "        run: |\n" + "".join("          " + line + "\n" for line in lines)
    findings = lint.scan_tree(_tree(tmp_path, _wf(step)))
    assert len(findings) == int(disable)
    if disable:
        assert findings[0].name == "Owned toggle" and findings[0].pipes == 1


_YAML_HELPER = Path(__file__).resolve().parents[1] / "ci_workflow_yaml.py"
with fresh_module_tree('ci_workflow_yaml'):
    with _yaml_import_path.object(sys, 'path', [str(_YAML_HELPER.parent), *sys.path]):
        import ci_workflow_yaml as source
    if source.__file__ is None or Path(source.__file__).resolve() != _YAML_HELPER.resolve():
        raise ImportError('Workflow reader belongs to a different source tree')
    if (source.__spec__ is None or source.__spec__.origin is None
            or Path(source.__spec__.origin).resolve() != _YAML_HELPER.resolve()):
        raise ImportError('Workflow reader has a foreign import origin')


@pytest.mark.parametrize('missing', [None, 'pytest', 'pyyaml'])
def test_ci_bootstrap_resolves_both_existing_pins_before_install(tmp_path, missing):
    import json
    import os
    import subprocess
    import sys

    root = Path(__file__).resolve().parents[3]
    workflow = source.load_mapping((root / '.github/workflows/tests.yml').read_text())
    owners = [step for step in workflow['jobs']['ci-lint-tests']['steps']
              if step.get('id') == 'ci_test_deps']
    assert len(owners) == 1
    command = owners[0]['run']
    script = tmp_path / '.github/scripts/ci_tool_requirement.py'
    script.parent.mkdir(parents=True)
    script.write_bytes((root / '.github/scripts/ci_tool_requirement.py').read_bytes())
    pytest_pin = [] if missing == 'pytest' else ['pytest==9.1.1']
    yaml_pin = [] if missing == 'pyyaml' else ['pyyaml==6.0.3']
    (tmp_path / 'pyproject.toml').write_text(
        '[project]\ndependencies = ' + json.dumps(yaml_pin) +
        '\n[dependency-groups]\ntest = ' + json.dumps(pytest_pin + ['pytest-xdist==3.8.0']) + '\nlint = [\"ruff==0.14.0\"]\n')
    tools = tmp_path / 'bin'
    tools.mkdir()
    (tools / 'python3').symlink_to(sys.executable)
    pip = tools / 'pip'
    pip.write_text('#!' + sys.executable + '\nimport json,pathlib,sys\n'
                   'p=pathlib.Path("pip-args.json")\n'
                   'calls=json.loads(p.read_text()) if p.exists() else []\n'
                   'p.write_text(json.dumps(calls + [sys.argv[1:]]))\n')
    pip.chmod(0o700)
    result = subprocess.run(['bash', '--noprofile', '--norc', '-e', '-o', 'pipefail', '-c', command],
                            cwd=tmp_path, env=dict(os.environ, PATH=str(tools) + os.pathsep + os.defpath),
                            capture_output=True, text=True, timeout=10)
    if missing:
        assert result.returncode != 0
        assert not (tmp_path / 'pip-args.json').exists()
    else:
        assert result.returncode == 0, result.stderr
        calls = json.loads((tmp_path / 'pip-args.json').read_text())
        assert calls[0] == ['install', 'pytest==9.1.1', 'pyyaml==6.0.3']
        assert calls[1:] == [['install', 'pytest-xdist==3.8.0', 'ruff==0.14.0']]



SCRIPT = Path(__file__).resolve().parents[1] / "check_console_chokepoint.py"

AUDIT = SCRIPT.parents[2] / "core/logging/console_audit.py"



@pytest.mark.parametrize("mode", [
    "offence", "clean", "default-root", "git-error", "os-error",
    "interrupt", "exit", "load-error", "load-interrupt", "load-exit",
])
def test_console_gate_preserves_import_state_and_uses_installed_helper(tmp_path, capsys, mode):
    target = tmp_path / "owned-target"
    (target / "core/logging").mkdir(parents=True)
    # These are source inputs, never executed: the original package import is
    # bridged to the genuine installed function to keep this control inert.
    for path in ("core/__init__.py", "core/logging/__init__.py", "core/logging/console_audit.py"):
        (target / path).write_text('raise AssertionError("audited package must not execute")\n')
    (target / "core/owned.py").write_text(
        'import logging\nlogging.basicConfig()\n' if mode == "offence" else 'VALUE = 1\n')
    target = target.resolve()
    root = SCRIPT.parents[2] if mode == "default-root" else target
    failure = {
        "git-error": subprocess.CalledProcessError(128, ["git"]),
        "os-error": OSError("owned metadata read refusal"),
        "interrupt": KeyboardInterrupt("owned metadata stop"),
        "exit": SystemExit(31),
        "load-error": ImportError("owned source-load refusal"),
        "load-interrupt": KeyboardInterrupt("owned source-load stop"),
        "load-exit": SystemExit(32),
    }.get(mode)
    commands, loads, package_imports, origins = [], [], [], []

    def git_transport(command, **kwargs):
        commands.append(command)
        assert command[:5] == ["git", "-C", str(root), "ls-files", "-z"]
        assert "core" in command[5:]
        assert kwargs["capture_output"] is True and kwargs["check"] is True
        if failure is not None and not mode.startswith("load-"):
            raise failure
        raw = b"" if mode == "default-root" else b"core/owned.py\0"
        return subprocess.CompletedProcess(command, 0, stdout=raw, stderr=b"")

    def genuine_namespace():
        with fresh_module_tree("console_audit"):
            with patch.object(sys, "path", [str(AUDIT.parent), *sys.path]):
                installed = importlib.import_module("console_audit")
            if installed.__file__ is None or Path(installed.__file__).resolve() != AUDIT.resolve():
                raise ImportError("Console detector belongs to a different source tree")
            if (installed.__spec__ is None or installed.__spec__.origin is None
                    or Path(installed.__spec__.origin).resolve() != AUDIT.resolve()):
                raise ImportError("Console detector has a foreign import origin")
            namespace = vars(installed)
        function = namespace["_runtime_console_offences"]
        assert Path(function.__code__.co_filename).resolve() == AUDIT
        assert function.__globals__["_candidates"].__globals__ is function.__globals__
        # Only the fresh helper's Git transport changes; all detector/walker
        # functions remain the actual installed implementation.
        function.__globals__["subprocess"] = SimpleNamespace(run=git_transport)
        origins.append(Path(function.__code__.co_filename).resolve())
        return namespace

    genuine = genuine_namespace()
    original_import = builtins.__import__

    def owned_import(name, globals=None, locals=None, fromlist=(), level=0):
        if name == "core.logging.console_audit":
            package_imports.append((name, sys.path[0]))
            if mode.startswith("load-"):
                raise failure
            return SimpleNamespace(_runtime_console_offences=genuine["_runtime_console_offences"])
        if name == "core" or name.startswith("core."):
            raise AssertionError("application package imports are outside this source-only control")
        return original_import(name, globals, locals, fromlist, level)

    def installed_source(path):
        loads.append(path)
        assert Path(path) == AUDIT
        if mode.startswith("load-"):
            raise failure
        return genuine_namespace()

    spec = importlib.util.spec_from_file_location("owned_console_gate", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    module.__dict__["__builtins__"] = dict(vars(builtins), __import__=owned_import)
    spec.loader.exec_module(module)
    assert Path(module.main.__code__.co_filename).resolve() == SCRIPT
    # A private transport facade observes/delegates runpy; stdlib state stays
    # untouched. The unused attribute keeps the original-source control inert.
    module.runpy = SimpleNamespace(run_path=installed_source)
    with patch.object(sys, "path", sys.path.copy()):
        caller = sys.path
        contents = caller.copy()
        argv, argv_contents = sys.argv, sys.argv.copy()
        args = [] if mode == "default-root" else ["--root", str(target)]
        if failure is None:
            assert module.main(args) == (1 if mode == "offence" else 0)
            output = capsys.readouterr().out
            assert ("core/owned.py:2" in output) is (mode == "offence")
            assert ("no offences" in output) is (mode != "offence")
        else:
            with pytest.raises(type(failure)) as caught:
                module.main(args)
            assert caught.value is failure
        assert sys.path is caller and sys.path == contents
        assert sys.argv is argv and sys.argv == argv_contents
    assert package_imports == []
    assert loads == [str(AUDIT)]
    assert all(path == AUDIT for path in origins)
    assert bool(commands) is (not mode.startswith("load-"))

