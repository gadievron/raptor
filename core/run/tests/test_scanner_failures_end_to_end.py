"""The real commands, with only the ``semgrep`` and ``codeql`` programs replaced.

Everything between the command line and the two programs is RAPTOR's own, so
these show what a user reads when a scanner is missing, breaks off, or has
nothing to do.
"""
import importlib
import json
import os
import shutil
import signal
import socket
import subprocess
import time
from pathlib import Path

import pytest

from core.config import RaptorConfig
from core.run.tests.test_agentic_final_report import _CODEQL as _CODEQL_RUNS
from core.run.tests.test_agentic_final_report import _SCANNERS
from core.sandbox import check_net_available
from core.testing.stand_in_account import stand_in_interpreter

_REPO = Path(__file__).resolve().parents[3]

_FOUND = ('{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"%s","rules":[{"id":"r"}]}},'
          '"invocations":[%s],"results":[%s]}]}')
_ROW = ('{"ruleId":"r","message":{"text":"m"},"locations":[{"physicalLocation":'
        '{"artifactLocation":{"uri":"%s"},"region":{"startLine":1}}}]}')
_GOOD = '{"executionSuccessful":true}'
_BAD = ('{"executionSuccessful":false,"toolExecutionNotifications":[{"level":"error",'
        '"message":{"text":"the evaluator ran out of space"}}]}')
_NOTED = ('{"executionSuccessful":true,"toolExecutionNotifications":[{"level":"error",'
          '"message":{"text":"Extraction failed in app.py"}}]}')

_SEMGREP = """#!/bin/sh
case "$*" in *--version*) echo 1.150.0; exit 0;; esac
for a in "$@"; do [ "$before" = --json-output ] && json=$a; before=$a; done
names() { find "$a" -type f "$@" | sed 's/.*/"&"/' | paste -s -d ,; }
left_out() { find "$a" -type f "$1" "$2" | sed 's/.*/{"path":"&","reason":"'$3'"}/'; }
if [ -n "$json" ]; then
  skipped=$( (left_out -size +1000k exceeded_size_limit; left_out -path '*/vendor/*' cli_exclude_flags_match) | paste -s -d ,)
  echo '{"version":"1.150.0","results":[],"errors":[],"paths":{"scanned":['"$(names -size -1001k ! -path '*/vendor/*')"'],"skipped":['"$skipped"']}}' > "$json"
fi
%s
"""
_SEMGREPS = {
    "clean": f"cat <<'X'\n{_FOUND % ('Semgrep OSS', _GOOD, '')}\nX",
    "found": f"cat <<'X'\n{_FOUND % ('Semgrep OSS', _GOOD, _ROW % 'app.py')}\nX",
    "no core": "echo 'running 1 rules from /x/error.yaml' >&2\n"
               "echo 'Failed to find semgrep-core in PATH.' >&2\nexit 2",
    "killed": "kill -9 $$",
    "processor time": "kill -XCPU $$",
    "processor time of the core": "printf 'Error while matching: Semgrep encountered an internal error: no JSON.\\n"
                                  "semgrep-core exit code: -%d\\n--- end semgrep-core stderr ---\\n"
                                  "An error occurred while invoking the Semgrep engine.\\n' >&2\nexit 2" % signal.SIGXCPU,
    "one pack fails": "case \"$*\" in *trailofbits*) echo 'the rules are damaged' >&2; exit 2;; esac\n"
                      f"cat <<'X'\n{_FOUND % ('Semgrep OSS', _GOOD, _ROW % 'app.py')}\nX",
    "empty": "exit 0",
    "slow": "touch \"$HOME/started\" 2>/dev/null; sleep 100",
}
_CODEQL = """#!/bin/sh
case "$1 $2" in
  "resolve languages") echo 'python (/x)'; exit 0;;
  "resolve queries") echo "[$(find "$3" -name '*.ql' | sed 's/.*/"&"/' | paste -s -d ,)]"; exit 0;;
  "resolve "*) echo '{}'; exit 0;;
  "database create")
    for a in "$@"; do case "$a" in /*|*-db) db=$a; break;; esac; done
    mkdir -p "$db/db-python"; printf 'primaryLanguage: python\\nfinalised: true\\n' > "$db/codeql-database.yml"; exit 0;;
  "pack download") echo "$3" >> "$HOME/.codeql/asked"; mkdir -p "$HOME/.codeql/packages/$3"; exit 0;;
  "database analyze") for a in "$@"; do case "$a" in --output=*) out=${a#*=};; esac; done
%s
    ;;
  *) case "$*" in *json*) echo '{"version":"2.23.8"}';; *) echo 'CodeQL command-line toolchain release 2.23.8.';; esac;;
esac
"""


def _writes(text, others=None):
    """*others* is what the additional query passes write, if not the same."""
    first = f"case \"$out\" in */codeql_python.sarif) ;; *)\n{_writes(others)};; esac\n" if others else ""
    return f"{first}cat > \"$out\" <<'X'\n{text}\nX\nexit 0"


_CLEAN = _FOUND % ("CodeQL", _GOOD, "")
_CODEQLS = {
    "clean": _writes(_CLEAN),
    "read it": _writes(_CLEAN.replace(_GOOD, _GOOD[:-1] + ',"toolExecutionNotifications":[' + ','.join(
        '{"level":"none","message":{"text":""},"descriptor":{"id":"py/diagnostics/successfully-extracted-files"},'
        '"locations":[{"physicalLocation":{"artifactLocation":{"uri":"%s"}}}]}' % name
        for name in ("app.py", "big.py")) + "]}")),
    "found": _writes(_FOUND % ("CodeQL", _GOOD, _ROW % "app.py"), _CLEAN),
    "declared failed": _writes(_FOUND % ("CodeQL", _BAD, "")),
    "declared errors": _writes(_FOUND % ("CodeQL", _NOTED, _ROW % "app.py"), _CLEAN),
    "cut off": _writes((_FOUND % ("CodeQL", _GOOD, _ROW % "app.py"))[:80]),
    "no query pack": '[ -d "$HOME/.codeql/packages/codeql/python-queries" ] || { '
                     "echo 'A fatal error occurred: Query pack codeql/python-queries:codeql-suites/x.qls "
                     "cannot be found.' >&2; exit 2; }\n"
                     + _writes(_FOUND % ("CodeQL", _GOOD, _ROW % "app.py"), _CLEAN),
    "crash": "echo 'A fatal error occurred: the query cache is damaged' >&2; exit 2",
    "killed": "kill -9 $$",
    "slow": "sleep 100",
}


class _Lab:
    def __init__(self, folder, listener):
        self.folder, self.home, self.bin = folder, folder / "home", folder / "bin"
        self.target, self.out = folder / "target", folder / "out"
        for path in (self.home, self.bin, self.target, folder / "tmp"):
            path.mkdir(mode=0o755)
        # Not beside the target: an environment there belongs to the scanned project.
        environment = folder / "raptor-env" / "python"
        environment.parent.mkdir(mode=0o755)
        self.python = stand_in_interpreter(environment, self.home)
        # The sandbox of the dependency check shows it this environment only.
        packages = next(environment.glob("lib/python*/site-packages"))
        for name in ("annotated_types", "defusedxml", "packaging", "pydantic", "pydantic_core",
                     "typing_extensions", "typing_inspection", "urllib3", "yaml"):
            source = Path(importlib.import_module(name).__file__)
            if source.name == "__init__.py":
                shutil.copytree(source.parent, packages / name)
            else:
                shutil.copy(source, packages)
        (self.target / "app.py").write_text("import os\nprint(os.name)\n")
        (self.target / "requirements.txt").write_text("")
        # The scan asks whether the first hop to semgrep.dev answers; nothing more is sent there.
        proxy = f"http://127.0.0.1:{listener.getsockname()[1]}"
        self.env = {
            "HOME": str(self.home), "TMPDIR": str(folder / "tmp"), "LANG": "C.UTF-8", "TERM": "dumb",
            "PATH": f"{self.bin}{os.pathsep}{self.python.parent}{os.pathsep}/usr/bin{os.pathsep}/bin",
            "HTTPS_PROXY": proxy, "HTTP_PROXY": proxy, "NO_PROXY": "127.0.0.1,localhost",
            "OLLAMA_HOST": "http://127.0.0.1:9", "SAGE_OLLAMA_URL": "http://127.0.0.1:9",
            "PYTHONDONTWRITEBYTECODE": "1",
        }

    def install(self, semgrep="clean", codeql="clean"):
        """Each in a folder of its own with a link in ``bin``, as people install them."""
        for name, text in (("semgrep", semgrep and _SEMGREP % _SEMGREPS[semgrep]),
                           ("codeql", codeql and _CODEQL % _CODEQLS[codeql])):
            program, link = self.folder / f"{name}-dist" / name, self.bin / name
            link.unlink(missing_ok=True)
            if text:
                program.parent.mkdir(mode=0o755, exist_ok=True)
                program.write_text(text)
                program.chmod(0o755)
                link.symlink_to(program)

    def remove_databases(self):
        """They lie in RAPTOR's own folder, each below a name made for this project."""
        for report in self.folder.rglob("codeql_report.json*"):
            for database in (json.loads(report.read_text()).get("databases_created") or {}).values():
                folder = Path(database.get("database_path") or "/").parent
                if folder.parent == _REPO / "codeql_dbs":
                    shutil.rmtree(folder, ignore_errors=True)

    def php_only(self):
        for path in self.target.iterdir():
            path.unlink()
        (self.target / "index.php").write_text("<?php echo 1;\n")
        (self.target / "run.sh").write_text("echo 1\n")

    def start(self, command, *options):
        return subprocess.Popen(
            [str(self.python), str(_REPO / "raptor.py"), command, "--repo", str(self.target), "--out", str(self.out),
             *options], env=self.env, cwd=self.home, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            stdin=subprocess.DEVNULL, start_new_session=True)

    def run(self, command, *options):
        process = self.start(command, *options)
        try:
            out, err = process.communicate(timeout=300)
        except BaseException:
            os.killpg(process.pid, signal.SIGKILL)
            raise
        return process.returncode, out, err

    def agentic(self, *options):
        return self.run("agentic", "--codeql", "--no-joern-scan", *options)

    def json(self, name):
        return json.loads((self.out / name).read_text())

    @property
    def record(self):
        return self.json(".raptor-run.json")

    @property
    def scanning(self):
        return self.json("raptor_agentic_report.json")["phases"]["scanning"]


@pytest.fixture
def lab(tmp_path):
    if not shutil.which("sh"):
        pytest.skip("needs a shell")
    with socket.create_server(("127.0.0.1", 0)) as listener:
        lab = _Lab(tmp_path, listener)
        yield lab
        lab.remove_databases()


@pytest.mark.slow
def test_a_healthy_run_is_complete(lab):
    lab.install()
    code, out, err = lab.agentic()
    assert code == 0, err[-3000:]
    assert "WORKFLOW COMPLETE" in out, out[-3000:]
    assert "     Semgrep: 0\n" in out
    assert "     CodeQL: 0\n" in out
    assert "execution_status" not in lab.record["extra"] or lab.record["extra"]["execution_status"] == "ok"
    summary = (lab.out / "summary.md").read_text()
    assert "Outcome: partial" not in summary
    assert "exploitability_validation: skipped (no findings)" in summary


@pytest.mark.slow
def test_a_project_without_a_codeql_language_is_complete(lab):
    lab.install()
    lab.php_only()
    code, out, err = lab.agentic()
    assert code == 0, err[-3000:]
    assert "WORKFLOW COMPLETE" in out, out[-3000:]
    assert "     CodeQL: no supported language in this project\n" in out
    assert "failed" not in out.split("RAPTOR has autonomously:")[1]
    assert (lab.scanning["codeql"]["completed"], lab.scanning["codeql"]["findings"],
            lab.scanning["codeql"]["execution_status"]) == (False, None, "not_applicable")
    assert "error" not in lab.scanning


@pytest.mark.slow
def test_scan_of_a_project_without_a_codeql_language_is_complete(lab):
    lab.install()
    lab.php_only()
    code, _out, err = lab.run("scan", "--codeql")
    assert code == 0, err[-3000:]
    assert "CodeQL: no supported language in this project" in err
    metrics = lab.json("scan_metrics.json")
    assert (metrics["execution_status"], metrics["codeql_no_output"]) == ("ok", False)
    assert "execution_status" not in (lab.record.get("extra") or {})


@pytest.mark.slow
@pytest.mark.parametrize(("command", "options"), [("codeql", ()), ("agentic", ("--codeql-only", "--no-joern-scan"))])
def test_codeql_alone_says_that_there_is_no_language(lab, command, options):
    lab.install()
    lab.php_only()
    code, _out, err = lab.run(command, *options)
    assert code == 1
    assert "The run failed: CodeQL: no supported language in this project" in err
    assert lab.record["extra"]["error"].startswith("CodeQL: no supported language in this project")


@pytest.mark.slow
def test_a_language_with_too_few_files_is_not_called_unsupported(lab):
    lab.install()
    lab.php_only()
    (lab.target / "tool.rb").write_text("puts 1\n")
    code, _out, err = lab.run("codeql")
    if code == 0:  # detected after all
        return
    assert "add --languages ruby" in err
    assert "no supported language" not in lab.record["extra"]["error"]


@pytest.mark.slow
@pytest.mark.parametrize(("semgrep", "said", "next_step"), [
    (None, "Semgrep is not installed", "uv tool install semgrep"),
    ("no core", 'Semgrep says: "Failed to find semgrep-core in PATH."', "See the messages above"),
    ("killed", "Reason: Semgrep was stopped by signal 9", "See the messages above"),
    ("processor time", "it used up the processor time that the sandbox allows", 'sandbox.json, set "cpu_seconds" to'),
    ("processor time of the core", "it used up the processor time that the sandbox allows", 'sandbox.json, set "cpu_seconds" to'),
    ("empty", "Reason: Semgrep ended without a usable result file", "See the messages above"),
])
def test_the_reason_of_a_lost_semgrep_is_told_everywhere(lab, semgrep, said, next_step):
    lab.install(semgrep, "found")
    code, out, err = lab.agentic()
    assert code == 0, err[-3000:]
    assert "NOT COMPLETE" in out
    assert "     Semgrep: did not finish\n" in out
    assert "     CodeQL: 1\n" in out
    assert said in err
    for text in (out, (lab.out / "summary.md").read_text(), lab.scanning["error"], lab.record["extra"]["missing_coverage"]):
        assert said in text
    assert next_step in out
    assert any(next_step in step for step in lab.record["extra"]["next_steps"])
    assert (lab.scanning["semgrep"]["completed"], lab.scanning["semgrep"]["findings"]) == (False, None)

    lab.out = lab.folder / "scan-out"
    code, _out, err = lab.run("scan")
    assert code == 4
    assert said in err.split("The run failed:")[1]
    assert said in lab.record["extra"]["error"]


@pytest.mark.wall_budget(60)  # A whole real scan takes seconds, and more on a busy runner.
@pytest.mark.parametrize("options", [(), pytest.param(("--sequential",), marks=pytest.mark.slow)])
def test_a_scan_that_cannot_start_semgrep_fails(lab, options):
    lab.install("found")
    lab.out.mkdir(mode=0o755)
    (lab.out / "semgrep-child").write_text("")  # Semgrep's own files belong in a folder of this name.

    code, _out, err = lab.run("scan", "--policy_groups", "secrets", *options)

    assert code == 4, err[-3000:]
    assert "rule packs failed" in err
    assert "File exists" in lab.record["extra"]["error"]
    assert lab.json("scan_metrics.json")["execution_status"] == "error"


def _expect_partial_scan(lab, code, err, said):
    assert code == 4, err[-3000:]
    metrics = lab.json("scan_metrics.json")
    assert (metrics["execution_status"], metrics["semgrep_all_failed"]) == ("partial", False)
    assert metrics["total_findings"] > 0
    last_lines = err.split("The scan ran, but it is NOT COMPLETE (exit code 4).")[1]
    for text in (last_lines, lab.record["extra"]["missing_coverage"], (lab.out / "scan-report.md").read_text()):
        assert said in text
    assert "What to do: " in last_lines and str(lab.out) in last_lines
    assert "The run failed" not in err
    assert (lab.record["status"], lab.record["extra"]["execution_status"]) == ("completed", "partial")


@pytest.mark.wall_budget(60)  # A whole real scan takes seconds, and more on a busy runner.
def test_a_scan_in_which_one_rule_pack_fails_is_partial(lab):
    lab.install("one pack fails", None)
    code, _out, err = lab.run("scan")
    _expect_partial_scan(lab, code, err, "1 Semgrep rule pack failed: semgrep_trailofbits")


@pytest.mark.slow
def test_a_scan_that_cannot_fetch_rule_packs_is_partial(lab):
    lab.install("found", None)
    lab.env["HTTPS_PROXY"] = lab.env["HTTP_PROXY"] = "http://127.0.0.1:9"
    code, _out, err = lab.run("scan")
    _expect_partial_scan(lab, code, err, "semgrep.dev could not be reached")


@pytest.mark.slow
def test_an_agentic_run_uses_the_findings_when_one_rule_pack_fails(lab):
    lab.install("one pack fails", "found")
    code, out, err = lab.agentic()
    assert code == 0, err[-3000:]
    assert "NOT COMPLETE" in out
    assert "     Semgrep: at least " in out
    assert "1 Semgrep rule pack failed: " in lab.record["extra"]["missing_coverage"]


def _packs_a_python_scan_lacks():
    stored = RaptorConfig.SEMGREP_REGISTRY_CACHE_DIR
    lacking = [pack for pack in ("p/security-audit", "p/trailofbits")
               if not (stored / f"c.{pack.replace('/', '.')}.json").exists()]
    return lacking or pytest.skip("this installation has the rule packs for offline mode")


@pytest.mark.wall_budget(60)  # A whole real scan takes seconds, and more on a busy runner.
@pytest.mark.parametrize("options", [(), pytest.param(("--sequential",), marks=pytest.mark.slow)])
def test_an_offline_scan_goes_on_without_the_rule_packs_it_lacks(lab, options):
    lacking = _packs_a_python_scan_lacks()
    lab.install("found", None)
    lab.env["RAPTOR_SEMGREP_OFFLINE"] = "1"
    code, out, err = lab.run("scan", *options)
    assert code == 4, err[-3000:]
    assert "Traceback" not in out + err
    metrics = lab.json("scan_metrics.json")
    assert (metrics["execution_status"], metrics["semgrep_all_failed"]) == ("partial", False)
    assert metrics["total_findings"] > 0
    assert (lab.out / "combined.sarif").exists()
    before, last_lines = err.split("The scan ran, but it is NOT COMPLETE (exit code 4).")
    for text in (before, last_lines, lab.record["extra"]["missing_coverage"], (lab.out / "scan-report.md").read_text()):
        assert "left out of this scan, because offline mode is on" in text
        assert all(pack in text for pack in lacking)
    assert "cache-packs.py import" in last_lines and str(lab.out) in last_lines
    assert "The run failed" not in err
    assert (lab.record["status"], lab.record["extra"]["execution_status"]) == ("completed", "partial")


@pytest.mark.slow
@pytest.mark.parametrize("offline", [True, False])
def test_configuration_files_without_the_rule_packs_for_them_are_no_empty_folder(lab, offline):
    if offline:
        _packs_a_python_scan_lacks()
        lab.env["RAPTOR_SEMGREP_OFFLINE"] = "1"
    else:
        lab.env["HTTPS_PROXY"] = lab.env["HTTP_PROXY"] = "http://127.0.0.1:9"
    for path in lab.target.iterdir():
        path.unlink()
    for name in ("docker-compose.yml", ".env", "Dockerfile"):
        (lab.target / name).write_text("# nothing\n")
    lab.install("clean", None)
    program = lab.folder / "semgrep-dist" / "semgrep"
    program.write_text(program.read_text().replace("names -size", "names -name '*.py' -size"))
    code, out, err = lab.run("scan")
    assert code == 4, err[-3000:]
    assert lab.json("scan_metrics.json")["execution_status"] == "partial"
    last_lines = err.split("The scan ran, but it is NOT COMPLETE (exit code 4).")[1]
    for text in (last_lines, (lab.out / "scan-report.md").read_text()):
        assert "the folder has configuration files but no source code" in text
        assert ("offline mode is on" if offline else "semgrep.dev could not be reached") in text
    assert "there is no source code in this folder" not in out + err


@pytest.mark.slow
def test_an_offline_scan_without_any_usable_rules_fails(lab):
    lacking = _packs_a_python_scan_lacks()
    lab.install("empty", None)
    lab.env["RAPTOR_SEMGREP_OFFLINE"] = "1"
    code, _out, err = lab.run("scan")
    assert code == 4, err[-3000:]
    assert lab.json("scan_metrics.json")["execution_status"] == "error"
    assert all(pack in err.split("The run failed:")[1] for pack in lacking)
    assert "The scan ran" not in err
    assert lab.record["status"] == "failed"


@pytest.mark.slow
@pytest.mark.parametrize("semgrep", ["found", "empty"])
def test_an_offline_agentic_run_uses_what_the_other_rule_packs_found(lab, semgrep):
    lacking = _packs_a_python_scan_lacks()
    lab.install(semgrep, "found")
    lab.env["RAPTOR_SEMGREP_OFFLINE"] = "1"
    code, out, err = lab.agentic()
    assert code == 0, err[-3000:]
    assert "Traceback" not in out + err
    assert "NOT COMPLETE" in out
    assert ("     Semgrep: at least " in out) is (semgrep == "found")
    assert ("     Semgrep: did not finish\n" in out) is (semgrep == "empty")
    assert "     CodeQL: 1\n" in out
    for text in (out, lab.record["extra"]["missing_coverage"]):
        assert "left out of this scan, because offline mode is on" in text
        assert all(pack in text for pack in lacking)
    assert "cache-packs.py import" in out


@pytest.mark.slow
@pytest.mark.parametrize(("codeql", "said"), [
    (None, "CodeQL is not installed"),
    ("declared failed", "the evaluator ran out of space"),
    ("cut off", "SARIF"),
    ("crash", "the query cache is damaged"),
])
def test_the_reason_of_a_lost_codeql_is_told_everywhere(lab, codeql, said):
    lab.install("found", codeql)
    code, out, err = lab.agentic()
    assert code == 0, err[-3000:]
    assert "NOT COMPLETE" in out
    assert "     Semgrep: 0\n" not in out
    assert "     CodeQL: did not finish\n" in out
    for text in (out, (lab.out / "summary.md").read_text(), lab.scanning["error"], lab.record["extra"]["missing_coverage"]):
        assert said in text
    assert (lab.scanning["codeql"]["completed"], lab.scanning["codeql"]["findings"]) == (False, None)
    if codeql is None:
        assert "codeql-cli-binaries/releases" in out

    lab.out = lab.folder / "codeql-out"
    code, _out, err = lab.run("codeql")
    assert code == 1
    assert said in err.split("The run failed:")[1]
    assert said in lab.record["extra"]["error"]


@pytest.mark.wall_budget(60)  # A whole real command: about ten seconds, twice that on a busy runner.
def test_a_missing_codeql_query_pack_is_fetched_and_the_analysis_repeated(lab):
    if not check_net_available():
        pytest.skip("RAPTOR fetches a pack only from a network namespace of its own")
    lab.install(None, "no query pack")
    code, _out, err = lab.run("codeql")
    assert code == 0, err[-3000:]
    report = lab.json("codeql_report.json")
    assert (report["execution_status"], report["total_findings"]) == ("ok", 1)
    assert (lab.home / ".codeql/asked").read_text() == "codeql/python-queries\n"


@pytest.mark.slow
def test_errors_that_codeql_declares_beside_results_are_not_hidden(lab):
    lab.install("clean", "declared errors")
    code, out, err = lab.agentic()
    assert code == 0, err[-3000:]
    assert "NOT COMPLETE" in out
    assert "     CodeQL: at least 1 (not complete)\n" in out
    assert "Extraction failed in app.py" in lab.record["extra"]["missing_coverage"]
    assert (lab.scanning["codeql"]["completed"], lab.scanning["codeql"]["findings"]) == (True, 1)


@pytest.mark.slow
def test_an_earlier_run_in_the_same_folder_does_not_answer_for_this_one(lab):
    lab.install("no core", "found")
    assert lab.agentic()[0] == 0
    assert lab.record["extra"]["findings_count"] == 1

    lab.install("clean", "clean")
    code, out, err = lab.agentic()
    assert code == 0, err[-3000:]
    assert "WORKFLOW COMPLETE" in out, out[-3000:]
    extra = lab.record["extra"]
    assert extra["findings_count"] == 0
    assert "semgrep_failed" not in extra

    (lab.bin / "codeql").unlink()
    code, out, _err = lab.agentic()
    assert "CodeQL is not installed" in out


@pytest.mark.slow
@pytest.mark.parametrize("command", ["agentic", "scan", "codeql"])
def test_a_second_run_into_the_same_folder_works(lab, command):
    """With a repository; the other tests scan a plain folder."""
    subprocess.run(["git", "init", "-q", str(lab.target)], env=lab.env, check=True)
    lab.install("clean", "clean")
    options = ("--codeql", "--no-joern-scan") if command == "agentic" else ()
    for _ in range(2):
        code, _out, err = lab.run(command, *options)
        assert code == 0, err[-3000:]
        assert lab.record["status"] == "completed"
        assert "missing_coverage" not in (lab.record.get("extra") or {})


@pytest.mark.wall_budget(60)  # A whole real command: about ten seconds, twice that on a busy runner.
@pytest.mark.parametrize(("command", "options"), [
    ("scan", ("--policy_groups", "secrets")),
    ("codeql", ()),
])
def test_what_an_earlier_run_left_is_not_taken_for_this_run(lab, command, options):
    lab.install("clean", "clean")
    lab.out.mkdir(mode=0o755)
    _file_list(lab)
    (lab.out / "scan_metrics.json").write_text('{"semgrep_failed_packs": ["old"], "execution_status": "partial"}')
    (lab.out / "codeql_report.json").write_text('{"execution_status": "not_installed"}')
    (lab.out / ".semgrep_failed").write_text('{"reason": "old"}')

    code, _out, err = lab.run(command, *options)

    assert code == 0, err[-3000:]
    assert lab.record["status"] == "completed"
    assert "missing_coverage" not in (lab.record.get("extra") or {})
    assert "semgrep_failed" not in (lab.record.get("extra") or {})


_EARLIER_LIST = "import sys, core.inventory; core.inventory.build_inventory(*sys.argv[1:])"
_AGENTIC = """
import subprocess, sys, raptor_agentic
real, stand_ins = subprocess.Popen, {"static-analysis/scanner.py": (%r, "scan"), "codeql/agent.py": (%r, "codeql")}
def popen(command, *args, **options):
    for script, (program, folder) in stand_ins.items():
        if isinstance(command, list) and any(script in str(part) for part in command):
            command = [sys.executable, "-c", program, sys.argv[4] + "/" + folder]
    return real(command, *args, **options)
raptor_agentic.subprocess.Popen = popen
import packages.sca.agent
packages.sca.agent._find_sca_agent = lambda: None
sys.exit(raptor_agentic.main())
""" % (_SCANNERS["ok"], _CODEQL_RUNS["ok"])


@pytest.mark.wall_budget(60)  # A whole real command: about ten seconds, twice that on a busy runner.
def test_agentic_runs_again_into_the_same_folder(lab):
    """In processes of their own: what a tool started earlier rules out holds for a whole process."""
    lab.install("clean", "clean")
    for program, *arguments in (
            (_EARLIER_LIST, lab.target, lab.out),
            (_AGENTIC, "--repo", lab.target, "--out", lab.out, "--codeql", "--no-joern-scan")):
        done = subprocess.run(
            [str(lab.python), "-c", program, *map(str, arguments)],
            env={**lab.env, "PYTHONPATH": str(_REPO), "RAPTOR_DIR": str(_REPO), "_RAPTOR_TRUSTED": "1"},
            cwd=lab.home, capture_output=True, text=True, timeout=300)
        assert done.returncode == 0, done.stderr[-3000:]
        assert "refused" not in done.stdout + done.stderr
        assert [entry["path"] for entry in lab.json("checklist.json")["files"]] == ["app.py"]


_PREPARE = "import sys, raptor_agentic, pathlib; raptor_agentic._prepare_file_list(*map(pathlib.Path, sys.argv[1:]))"


def _file_list(lab, target=None):
    """What /agentic does with the folder before its scanners start."""
    done = subprocess.run(
        [str(lab.python), "-c", _PREPARE, str(target or lab.target), str(lab.out)],
        env={**lab.env, "PYTHONPATH": str(_REPO), "RAPTOR_DIR": str(_REPO), "_RAPTOR_TRUSTED": "1"},
        cwd=lab.home, capture_output=True, text=True, timeout=120)
    assert done.returncode == 0, done.stderr[-3000:]
    data = lab.json("checklist.json")
    return {entry["path"]: entry["sha256"] for entry in data["files"]}, done.stdout + done.stderr


@pytest.mark.parametrize("damage", ["forged", "unsigned", "cut off"])
def test_a_damaged_file_list_is_never_taken_as_it_is(lab, damage):
    lab.out.mkdir(mode=0o755)
    whole, _said = _file_list(lab)
    path = lab.out / "checklist.json"
    data = json.loads(path.read_text())
    data["files"].append({**data["files"][0], "path": "ghost.py"})
    if damage == "unsigned":
        from core.inventory.checklist_frame_mac import FRAME_TOKEN_KEY
        del data[FRAME_TOKEN_KEY]
    path.write_text(json.dumps(data)[:100 if damage == "cut off" else None])
    again, said = _file_list(lab)
    assert again == whole
    assert {"forged": "FAILED frame authentication", "unsigned": "no integrity token", "cut off": ""}[damage] in said


def test_a_file_list_follows_the_project(lab):
    lab.out.mkdir(mode=0o755)
    before, _said = _file_list(lab)
    (lab.target / "app.py").write_text("print('changed since')\n")
    (lab.target / "new.py").write_text("print('new')\n")
    after, _said = _file_list(lab)
    assert set(after) - set(before) == {"new.py"}
    assert after["app.py"] != before["app.py"]

    other = lab.folder / "other"
    other.mkdir(mode=0o755)
    (other / "only.py").write_text("print('other')\n")
    listed, said = _file_list(lab, other)
    assert set(listed) == {"only.py"}
    assert f"the file list of another project ({lab.target})" in said
    assert (lab.out / "checklist.json.previous").exists()


@pytest.mark.slow
def test_a_run_after_a_stopped_one_in_the_same_folder_works(lab):
    lab.install("clean", "slow")
    _stop_during(lab, "agentic", "codeql")
    lab.install("clean", "clean")
    code, out, err = lab.agentic()
    assert code == 0, err[-3000:]
    assert "WORKFLOW COMPLETE" in out, out[-3000:]
    assert lab.record["status"] == "completed"


def test_only_plain_files_of_an_earlier_run_are_set_aside(tmp_path):
    from core.reporting.scanner_failures import set_aside_earlier_results
    out, other = tmp_path / "out", tmp_path / "other"
    out.mkdir()
    other.mkdir()
    (other / "scan_metrics.json").write_text("theirs")
    (out / "scan").symlink_to(other)
    (out / "linked.json").symlink_to(other / "scan_metrics.json")
    (out / "codeql_report.json").write_text("ours")

    set_aside_earlier_results(out, ("scan/scan_metrics.json", "linked.json", "codeql_report.json", "absent/x.json"))

    assert (other / "scan_metrics.json").read_text() == "theirs"
    assert (out / "linked.json").is_symlink()
    assert not (out / "codeql_report.json").exists()
    assert (out / "codeql_report.json.previous").read_text() == "ours"


def test_single_result_files_of_an_earlier_run_are_set_aside(tmp_path):
    import raptor_agentic
    scan = tmp_path / "scan"
    scan.mkdir()
    for name in ("semgrep_old.sarif", "semgrep_mine.sarif", "combined.sarif"):
        (scan / name).write_text("{}")

    raptor_agentic._set_aside_earlier_run(tmp_path, [str(scan / "semgrep_mine.sarif")])

    assert sorted(path.name for path in scan.iterdir()) == [
        "combined.sarif.previous", "semgrep_mine.sarif", "semgrep_old.sarif.previous"]


@pytest.mark.slow
@pytest.mark.parametrize(("semgrep", "codeql", "command"), [
    ("slow", "clean", "agentic"), ("clean", "slow", "agentic")])
def test_ctrl_c_during_a_scanner_is_no_result(lab, semgrep, codeql, command):
    lab.install(semgrep, codeql)
    code, out, _err = _stop_during(lab, command, "semgrep" if semgrep == "slow" else "codeql")
    assert code not in (0, None)
    assert "COMPLETE" not in out
    assert lab.record["status"] in ("cancelled", "failed")


def _stop_during(lab, command, program):
    """Press Ctrl-C while *program* works; returns what the command left."""
    process = lab.start(command, *(("--codeql", "--no-joern-scan") if command == "agentic" else ()))
    try:
        deadline = time.monotonic() + 200
        while not _runs(str(lab.folder), program):
            assert process.poll() is None, process.communicate()
            assert time.monotonic() < deadline
            time.sleep(0.5)
        os.killpg(process.pid, signal.SIGINT)
        out, err = process.communicate(timeout=100)
    finally:
        for pid in _session_family(str(lab.folder)):
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
    return process.returncode, out, err


def _command_lines():
    listing = subprocess.run(["ps", "-A", "-ww", "-o", "pid=,args="], capture_output=True, text=True, check=True).stdout
    for line in listing.splitlines():
        pid, _, args = line.strip().partition(" ")
        yield int(pid), args


def _runs(folder, program):
    return any(args.startswith(f"/bin/sh {folder}") and f"/{program} " in args and " version" not in args and " --version" not in args and " resolve " not in args
               and "database create" not in args for _pid, args in _command_lines())


def _session_family(folder):
    """What the stopped command has left; every one names the test's own folder."""
    return [pid for pid, args in _command_lines() if folder in args and pid != os.getpid()]


@pytest.mark.slow
def test_scan_names_the_files_it_did_not_look_at(lab):
    lab.install()
    (lab.target / "big.py").write_text("x = 1\n" * 200_000)
    (lab.target / "vendor" / "pay").mkdir(parents=True)
    (lab.target / "vendor" / "pay" / "api.py").write_text("import os\n")
    code, out, err = lab.run("scan")
    assert code == 0, err[-3000:]
    large = "1 source file was not scanned, because it is larger than Semgrep's limit of 1 MB: big.py."
    folder = "1 source file in folders for dependencies or build results was not scanned: vendor/ (1)."
    for text in (out, (lab.out / "summary.md").read_text(), (lab.out / "scan-report.md").read_text()):
        assert large in text
        assert folder in text
        assert "files-not-scanned.txt" in text
    listed = (lab.out / "files-not-scanned.txt").read_text()
    assert "\tbig.py\n" in listed
    assert "\tvendor/pay/api.py\n" in listed
    assert lab.json("scan_metrics.json")["not_scanned"]["groups"]["too_large"] == {"files": 1, "names": ["big.py"]}
    extra = lab.record["extra"]
    assert extra["execution_status"] == "partial"
    assert large in extra["missing_coverage"]
    assert extra["left_out"][0].startswith(folder)


@pytest.mark.slow
def test_a_left_out_folder_alone_does_not_make_a_scan_incomplete(lab):
    lab.install()
    (lab.target / "vendor").mkdir()
    (lab.target / "vendor" / "api.py").write_text("import os\n")
    code, out, err = lab.run("scan")
    assert code == 0, err[-3000:]
    assert "Outcome: completed" in out
    assert "vendor/ (1)" in out
    assert lab.json("scan_metrics.json")["execution_status"] == "ok"
    assert "execution_status" not in lab.record["extra"]


@pytest.mark.slow
@pytest.mark.parametrize("command", ["scan", "agentic"])
@pytest.mark.parametrize("large", [True, False])
def test_a_scan_of_nothing_says_so(lab, command, large):
    lab.install()
    for path in lab.target.iterdir():
        path.unlink()
    if large:
        (lab.target / "big.py").write_text("x = 1\n" * 200_000)
    code, out, err = lab.run(command, *(["--no-joern-scan"] if command == "agentic" else []))
    assert code == 0, err[-3000:]
    why = ("the folder has 1 source file, but no scanner looked at any." if large
           else "there is no source code in this folder.")
    assert f"Nothing was scanned: {why}" in out
    assert "WORKFLOW COMPLETE" not in out
    assert lab.record["extra"]["nothing_scanned"] is True
    assert "Outcome: partial (nothing was scanned)" in (lab.out / "summary.md").read_text()


@pytest.mark.slow
@pytest.mark.parametrize("codeql", ["clean", "read it"])
def test_agentic_names_a_large_file_only_if_codeql_has_not_read_it(lab, codeql):
    lab.install(codeql=codeql)
    (lab.target / "big.py").write_text("x = 1\n" * 200_000)
    code, out, err = lab.agentic()
    assert code == 0, err[-3000:]
    missed = codeql == "clean"
    assert ("larger than Semgrep's limit of 1 MB: big.py" in out) == missed
    assert ("scan/files-not-scanned.txt" in out) == missed
    assert (lab.out / "scan" / "files-not-scanned.txt").exists() == missed


@pytest.mark.slow
@pytest.mark.parametrize(("command", "options", "folder"), [
    ("codeql", (), ""), ("agentic", ("--codeql-only", "--no-joern-scan"), "codeql/")])
def test_codeql_alone_names_the_files_it_has_not_read(lab, command, options, folder):
    lab.install(codeql="read it")
    (lab.target / "late.py").write_text("x = 1\n")
    code, out, err = lab.run(command, *options)
    assert code == 0, err[-3000:]
    assert "1 source file was not read by CodeQL: late.py." in out
    assert f"The full list is in the output folder: {folder}files-not-scanned.txt." in out
    assert "\tlate.py\n" in (lab.out / folder / "files-not-scanned.txt").read_text()
    assert "late.py" in " ".join(lab.record["extra"]["left_out"])
