"""RAPTOR's own commands, run by the agent child that /agentic starts.

A session is started with bin/raptor, with a stand-in for the ``claude``
program. The session calls the same functions as /agentic. They start the
stand-in again as the agent child, in its real sandbox. There it runs every
command that the instructions of such a child name, and the results are read.

The list of commands comes from the instructions: a command that is named there
and has no case here fails the test.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import NamedTuple

import pytest

from core.audit.validate import _build_audit_validate_prompt
from core.orchestration.agentic_passes import (
    _build_understand_prompt,
    _build_validate_prompt,
)
from core.testing.stand_in_account import stand_in_interpreter

_REPO = Path(__file__).resolve().parents[3]
_NAMED = re.compile(r"libexec/(raptor-[a-z0-9-]*[a-z0-9])")
_SKILL = re.compile(r"\.claude/skills/([\w-]+)/SKILL\.md")
# The prompts name it only to forbid it: the launcher manages the run.
_FORBIDDEN = "raptor-run-lifecycle"
_NO_BACKEND = 3   # SANDBOX_ENGAGE_EXIT_CODE
_NO_OBSERVATION = 70

_SOURCES = {
    "src/app.py": '''\
import subprocess
from flask import Flask, request

app = Flask(__name__)


@app.route("/ping")
def ping():
    host = request.args.get("host")
    return subprocess.check_output("ping -c1 " + host, shell=True)
''',
    "src/parse.c": '''\
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int copy_name(const char *in, size_t len) {
    char name[16];
    memcpy(name, in, len);
    return name[0];
}

int main(void) {
    char *buf = malloc(4096);
    ssize_t n = read(0, buf, 4096);
    int result = n > 0 ? copy_name(buf, (size_t)n) & 1 : 0;
    free(buf);
    return result;
}
''',
}


class _Run(NamedTuple):
    folder: Path
    out: str
    err: str

    def json(self, name):
        return json.loads((self.folder / name).read_text())

    def map(self):
        return self.json("context-map.json")

    def finding(self):
        finding, = self.json("findings.json")["findings"]
        return finding

    def answer(self):
        return json.loads(self.out)


class _Case(NamedTuple):
    argv: str               # {run} and {target} are filled in; split at spaces
    check: Callable[[_Run], object]
    files: dict = {}        # written into the run folder just before; both too
    code: int = 0
    config: bool | None = None  # only in the session with (True) or without one

    @property
    def command(self):
        return self.argv.split()[0]


def _stage(name, **update):
    return {f"stage-{name.lower()}.json": {
        "stage": name, "updates": {"FIND-0001": update}}}


_FINDING = {
    "id": "FIND-0001", "file": "src/parse.c", "function": "copy_name", "line": 7,
    "vuln_type": "buffer_overflow", "cwe_id": "CWE-121",
    "candidate_reasoning": "unbounded copy", "status": "not_disproven",
    "confidence": "high", "description": "copy without a bound",
    "proof_lines": [5, 9], "proof_source": "stdin", "proof_sink": "memcpy",
    "dataflow_summary": "stdin -> memcpy", "origin": "claude_native",
    "stage_a_summary": {"confidence": "high", "status": "not_disproven",
                        "candidate_reasoning": "unbounded copy"},
}
_CONTEXT_MAP = {
    "sources": [{"type": "http_route", "entry": "GET /ping @ src/app.py:9",
                 "trust_level": "attacker_controlled"}],
    "sinks": [{"type": "shell_exec", "location": "src/app.py:10"}],
    "trust_boundaries": [], "boundary_details": [], "unchecked_flows": [],
    "meta": {"app_type": "web_app", "language": ["python", "c"]},
    "entry_points": [{"id": "EP-001", "type": "http_route",
                      "file": "./src/app.py", "line": 9}],
    "sink_details": [{"id": "SINK-001", "type": "shell_exec",
                      "file": "src/app.py", "line": 10}],
}
_TRACE = {
    "id": "TRACE-001", "name": "ping", "entry_point": "EP-001", "sink": "SINK-001",
    "steps": [{"step": 1, "type": "entry", "description": "host",
               "definition": "src/app.py:9", "tainted_var": "host"},
              {"step": 2, "type": "sink", "description": "shell",
               "definition": "src/app.py:10", "tainted_var": "host"}],
}
_SANDBOXED = "raptor-run-sandboxed --output-dir {run}/build "


# What a frida run leaves behind.
_FRIDA = {
    "frida/metadata.json": {
        "ok": True, "target": {"raw": "{target}", "kind": "binary", "binary": "{target}"},
        "script_origin": "template:api-trace", "events_captured": 1},
    "frida/events.jsonl": {"ts": 1.0, "type": "send", "payload": {
        "category": "file", "fn": "open", "args": ["/etc/traced", 0], "tid": 1}},
}


def _usage(name):
    """It starts, and has what the instructions tell the agent to give it."""
    def check(run):
        lines = [line for text in _instructions().values() for line in text.splitlines()
                 if f"libexec/{name} " in line]
        named = {word for line in lines
                 for word in re.findall(r"--[a-z-]+", line.split(f"libexec/{name} ", 1)[1])}
        return run.out.startswith(f"usage: {name}") and all(
            re.search(rf"{word}\b", run.out) for word in named)
    return _Case(f"{name} --help", check)


_CASES = {
    "code-understanding": (
        # The first step of a map. No skill file spells it out.
        _Case("raptor-build-checklist {target} {run}", lambda run: {
            item["name"] for file in run.json("checklist.json")["files"]
            for item in file["items"]} >= {"ping", "copy_name", "main"}),
        _Case("raptor-normalize-context-map {run}",
              lambda run: (run.map()["entry_points"][0]["file"],
                           run.map()["entry_points"][0]["name"]) == ("src/app.py", "ping"),
              {"context-map.json": _CONTEXT_MAP}),
        _Case("raptor-enrich-context-map-callgraph {run}", lambda run:
              "subprocess.check_output" in run.map()["entry_points"][0][
                  "forward_reachable"]["external_names"]),
        _Case("raptor-enrich-context-map-ast-view {run}", lambda run:
              run.map()["entry_points"][0]["ast_view"]["function"] == "ping"),
        # The rules run spatch in a sandbox of their own, inside the child's.
        _Case("raptor-enrich-context-map-sites {run}", lambda run:
              ("main", "malloc") in {(site["function"], site.get("allocator"))
                                     for site in run.map()["ownership_model"]}),
        _Case("raptor-enrich-context-map-sinks {run}", lambda run:
              "subprocess.check_output" in str(run.map()["entry_points"][0]["reachable_sinks"])),
        _Case("raptor-build-cpg-cache {run}", lambda run: "Joern not installed" in run.out),
        _Case("raptor-enrich-context-map-taint {run}",
              lambda run: "Joern not installed" in run.out),
        _Case("raptor-enrich-context-map-imports {run}", lambda run:
              {"module": "subprocess", "file": "src/app.py"} in run.map()["imports"]),
        _Case("raptor-coverage-summary {run} --mark-file {run}/map-examined-items.json --map-grade",
              lambda run: run.json("coverage-understand.json")["functions_analysed"]
              == [{"file": "src/app.py", "function": "ping"}],
              {"map-examined-items.json": [{"file": "src/app.py", "function": "ping"}]}),
        # A program under test does not start without a namespace of its own,
        # and this child cannot make one. The command says so and changes nothing.
        _Case("raptor-enrich-context-map-mitigation {run} --binary /bin/true", lambda run:
              "was not analysed" in run.err and "Traceback" not in run.err
              and "mitigation_context" not in str(run.map()), code=_NO_BACKEND),
        _Case("raptor-sandbox-observe --json --out {run}/probe -- /bin/true",
              lambda run: "observe log not produced" in run.err, code=_NO_OBSERVATION),
        _Case("raptor-enrich-context-map-observe {run} --binary /bin/true --", lambda run:
              "no probe result" in run.err and "runtime_observation" not in run.map(),
              {"probe.json": None}, code=1),
        _Case("raptor-enrich-context-map-observe {run} --binary /bin/true --", lambda run:
              "/etc/observed" in str(run.map()["runtime_observation"]),
              {"probe.json": {"paths_read": ["/etc/observed"], "paths_written": [],
                              "paths_stat": [], "connect_targets": []}}),
        _Case("raptor-enrich-context-map-frida {run}", lambda run:
              "/etc/traced" in run.map()["runtime_observation"]["paths_read"], _FRIDA),
        _Case("raptor-enrich-flow-trace-ast-view {run}", lambda run:
              "ast_view" in str(run.json("flow-trace-TRACE-001.json")["steps"]),
              {"flow-trace-TRACE-001.json": _TRACE}),
        _Case("raptor-widen-flow-traces {run}",
              lambda run: "0 widening candidate(s) across 1 trace file(s)" in run.out),
        _Case("raptor-render-diagrams {run}", lambda run:
              {"mermaid", "TRACE-001", "ping"} <= set(re.findall(
                  r"[\w-]+", (run.folder / "diagrams.md").read_text()))),
        _Case("raptor-validate-schema variants {run}/variants.json",
              lambda run: "OK: variants.json" in run.out,
              {"variants.json": {"pattern": "shell", "variants": []}}),
        _Case("raptor-validate-schema variants {run}/wrong.json",
              lambda run: "wrong.json" in run.out + run.err and "OK" not in run.out,
              {"wrong.json": {"pattern": "shell", "variants": "none"}}, code=1),
        _Case("raptor-may-ask", lambda run: run.out.strip() == "non-interactive"),
        _Case("raptor-study-prep {target} {run}", lambda run:
              "copy_name" in (run.folder / "study-list.json").read_text()),
        _Case("raptor-teach-recall {target} shell", lambda run:
              json.loads(run.out.splitlines()[0]) == {"verified": 0, "unverified": 0}),
        _Case("raptor-teach-store {target} {run}/teach-concepts.json",
              lambda run: "Stored 0 concepts" in run.out,
              {"teach-concepts.json": {"subject": "shell", "source_root": ".", "concepts": []}}),
        _Case("raptor-annotate add src/app.py ping --base {run}/annotations --target {target} "
              "--status clean --body note",
              lambda run: "note" in (run.folder / "annotations/src/app.py.md").read_text()),
        # These ask a model, which is not there.
        _usage("raptor-study-loop"), _usage("raptor-study-run"),
        _usage("raptor-binary-study"),
    ),
    "exploitability-validation": (
        _Case(_SANDBOXED + "gcc -o {run}/build/poc {run}/build/poc.c",
              lambda run: os.access(run.folder / "build/poc", os.X_OK),
              {"build/poc.c": _SOURCES["src/parse.c"].replace(
                  "free(buf);", 'free(buf);\n    result += write(1, "ran", 3) - 3;')}),
        _Case(_SANDBOXED + "{run}/build/poc", lambda run: run.out.strip() == "ran"),
        # Beside a models config only the run folder can be used, and that is said.
        _Case(_SANDBOXED + "gcc -E {target}/src/parse.c",
              lambda run: "copy_name(buf" in run.out, config=False),
        _Case(_SANDBOXED + "gcc -E {target}/src/parse.c",
              lambda run: "given a path that it cannot read here" in run.err
              and "copy_name" not in run.out,
              code=1, config=True),
        _Case("raptor-run-sandboxed --output-dir {target}/build /bin/true",
              lambda run: "Copy what is needed into the run folder" in run.err,
              code=1, config=True),
        _Case("raptor-threat-model prompt-block {target}", lambda run:
              "No project threat model found." in run.out),
        # The launcher has made the run folder and put its selection there.
        _Case("raptor-validation-helper 0 --target {target} --out {run} "
              "--findings {run}/selected-findings.json", lambda run:
              run.json("checklist.json")["total_files"] == 2
              and run.finding()["file"] == "src/parse.c"),
        _Case("raptor-validation-helper A {run} --target {target}",
              lambda run: "stage_a_summary" in run.out),
        _Case("raptor-validate-schema --lint part-a {run}/stage-a-parts/one.json",
              lambda run: "LINT OK" in run.out,
              {"stage-a-parts/one.json": {"stage": "A", "findings": [_FINDING]}}),
        _Case("raptor-validation-helper parts A {run}", lambda run:
              [f["id"] for f in run.json("stage-a.json")["findings"]] == ["FIND-0001"]),
        _Case("raptor-validate-schema stage {run}/stage-a.json",
              lambda run: run.out.startswith("OK")),
        _Case("raptor-validation-helper B {run} --target {target}",
              lambda run: run.finding()["function"] == "copy_name"),
        _Case("raptor-pick-strategies --finding-id FIND-0001 --findings-json {run}/findings.json "
              "--target {target}", lambda run: "buffer" in run.out.lower()),
        _Case("raptor-validation-helper C {run} --target {target}",
              lambda run: run.finding()["stage_b_summary"]["proximity"] == 7,
              _stage("B", stage_b_summary={"proximity": 7})),
        _Case("raptor-validation-helper D {run} --target {target}",
              lambda run: run.finding()["sanity_check"]["passed"] is True,
              _stage("C", sanity_check={"passed": True, "file_exists": True,
                                        "code_verbatim": True, "flow_real": True,
                                        "code_reachable": True, "issues": []},
                     stage_c_summary={"passed": True})),
        _Case("raptor-validation-helper E {run} --target {target}",
              lambda run: run.finding()["ruling"]["reason"] == "no bound",
              _stage("D", ruling={"status": "confirmed", "reason": "no bound"},
                     cvss_vector="CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                     stage_d_summary={"ruling": "confirmed"})),
        _Case("raptor-run-feasibility {run}/build/poc {run}/findings.json {run} --target {target}",
              lambda run: "No findings reference binary" in run.err),
        # Like the mitigation step above: refused, and said.
        _Case("raptor-run-feasibility {run}/build/poc {run}/built.json {run} --target {target}",
              lambda run: "was not analysed" in run.err and "Traceback" not in run.err,
              {"built.json": {"findings": [
                  {**_FINDING, "feasibility": {"binary_path": "{run}/build/poc"}}]}},
              code=_NO_BACKEND),
        _Case("raptor-validation-helper F {run}",
              lambda run: run.finding()["cvss_score_estimate"] > 8),
        _Case("raptor-validation-helper 1 {run} --model stand-in", lambda run:
              "FIND-0001" in (run.folder / "validation-report.md").read_text(),
              _stage("F", stage_f_summary={"corrections": []})),
        _Case("raptor-smt-validate-path --profile uint32 count>0x10000000 "
              "alloc==count*16 alloc<0x8000", lambda run: run.answer()["feasible"] is True),
        _Case("raptor-smt-check-overflow --op * --operand count --operand 16 --profile uint32 "
              "--kind unsigned_wrap --guard count>0x10000000",
              lambda run: run.answer()["feasible"] is True),
        _Case("raptor-smt-check-oob --buffer-size size --index idx --profile uint64 "
              "--guard size==1024", lambda run: run.answer()["feasible"] is True),
        _Case("raptor-smt-check-null-deref --ptr ptr --guard ptr==NULL",
              lambda run: run.answer()["feasible"] is True),
        _Case("raptor-smt-check-overflow-to-oob --count count --element-size 16 --index i "
              "--profile uint32 --guard count>0", lambda run: run.answer()["feasible"] is True),
        _Case("raptor-may-ask", lambda run: run.out.strip() == "non-interactive"),
        # It would build a container image.
        _Case("raptor-cve-env up --help",
              lambda run: re.match(r"usage: .*cve-env up .*env_id", run.out, re.S)),
    ),
}

# The ``claude`` program of the test, in its three roles. Placeholders: @NAME@.
_STAND_IN = '''\
#!@PYTHON@
import json, os, subprocess, sys
from pathlib import Path

args = sys.argv[1:]
if args[:1] == ["--version"]:
    print("2.1.0 (Claude Code)")
elif "json" in args:
    print(json.dumps({"type": "result", "modelUsage": {"stand-in": {"outputTokens": 3}}}))
elif "-p" not in args:
    os.environ["CLAUDECODE"] = "1"
    os.chdir(@REPO@)
    raise SystemExit(subprocess.run([sys.executable, "-c", @SESSION@]).returncode)
else:
    os.environ["CLAUDECODE"] = "1"
    os.chdir(@REPO@)
    prompt = sys.stdin.read()
    run = next(line.split(":", 1)[1].strip() for line in prompt.splitlines()
               if line.startswith(("Output directory:", "Validate output dir:")))
    (skill, cases), = ((s, c) for s, c in json.loads(@CASES@).items()
                       if f"skills/{s}/SKILL.md" in prompt)
    results = Path(run, "results")
    results.mkdir()
    Path(run, "build").mkdir(exist_ok=True)
    for number, (argv, files) in enumerate(cases):
        for name, value in files.items():
            Path(run, name).parent.mkdir(exist_ok=True)
            text = value if isinstance(value, str) else json.dumps(value)
            Path(run, name).write_text(text.replace("{run}", run).replace("{target}", @TARGET@))
        words = [w.replace("{run}", run).replace("{target}", @TARGET@) for w in argv.split()]
        done = subprocess.run(["libexec/" + words[0], *words[1:]], stdin=subprocess.DEVNULL,
                              capture_output=True, text=True, errors="replace")
        # Later commands change the same files: keep what this one left.
        kept = {p.relative_to(run).as_posix(): p.read_text(errors="replace")
                for pattern in ("*.json", "*.md", "annotations/**/*.md")
                for p in Path(run).glob(pattern) if p.is_file()}
        (results / f"{number:02}.json").write_text(json.dumps(
            {"argv": argv, "code": done.returncode, "out": done.stdout,
             "err": done.stderr, "files": kept}))
'''

_SESSION = '''\
import json, subprocess, sys
from pathlib import Path
sys.path.insert(0, REPO)
import core.startup.process_init
from core.orchestration.agentic_passes import run_understand_prepass, run_validate_postpass

def start():
    done = subprocess.run(["libexec/raptor-run-lifecycle", "start", "agentic", "--target", TARGET],
                          capture_output=True, text=True, check=True)
    folder = next(line for line in done.stdout.splitlines()
                  if line.startswith("OUTPUT_DIR="))[11:]
    return Path(folder)

if len(sys.argv) > 1:
    out = start()
    if sys.argv[1] == "understand":
        done = run_understand_prepass(Path(TARGET), out)
        folder = done.understand_dir
    else:
        report = out / "report.json"
        report.write_text(json.dumps({"results": [REPORTED]}))
        done = run_validate_postpass(Path(TARGET), out, report)
        folder = done.validate_dir
    print("PASS " + json.dumps([sys.argv[1], done.ran, str(folder), done.skipped_reason]), flush=True)
else:
    passes = []
    for name in ("understand", "validate"):
        passes.append(subprocess.Popen([sys.executable, "-c", SOURCE, name]))
        if not OVERLAP:
            passes[-1].wait()
    raise SystemExit(max(p.wait() for p in passes))
'''
_REPORTED = {"finding_id": "F1", "file_path": "src/parse.c", "start_line": 7,
             "function": "copy_name", "is_exploitable": True, "is_true_positive": True,
             "confidence": "high", "cwe_id": "CWE-121", "vuln_type": "buffer_overflow",
             "reasoning": "unbounded copy"}


def _prompts():
    here = Path("/nowhere")
    return [_build_understand_prompt(here, here),
            _build_validate_prompt(here, here, here, here, here, 1),
            _build_audit_validate_prompt(here, here, here, here, 1)]


def _instructions():
    """{skill: text} of the prompts and the skills they load."""
    read: dict[str, dict[str, None]] = {}
    for prompt in _prompts():
        skills = _SKILL.findall(prompt)
        assert skills, "a prompt that loads no skill: give this test its instructions"
        for skill in skills:
            read.setdefault(skill, {}).update(dict.fromkeys(
                [prompt, *(path.read_text(encoding="utf-8") for path in
                           sorted((_REPO / ".claude/skills" / skill).rglob("*.md")))]))
    return {skill: "\n".join(texts) for skill, texts in read.items()}


def _named_commands():
    return {skill: set(_NAMED.findall(text)) - {_FORBIDDEN}
            for skill, text in _instructions().items()}


def test_every_named_command_has_a_case():
    named = _named_commands()
    assert named.keys() == _CASES.keys()
    for skill, commands in named.items():
        assert not commands - {case.command for case in _CASES[skill]}, skill


def _need(condition, what):
    """A skip elsewhere, but a failure in the CI job that owns this test."""
    if not condition:
        owner = os.environ.get("GITHUB_JOB") == "agent-child-commands"
        (pytest.fail if owner else pytest.skip)(f"needs {what}")


def _cases(skill, config):
    return [case for case in _CASES[skill] if case.config in (None, config)]


class _Session:
    """One start of bin/raptor.

    The one with a models config keeps its runs in the checkout's own out/, as
    after a plain installation. The other one has moved them.
    """

    def __init__(self, folder: Path, config: bool, overlap: bool):
        self.folder, self.config = folder, config
        self.target = target = folder / "project"
        home, programs = folder / "home", folder / "bin"
        for path in (home, home / ".config", home / ".config/raptor", folder / "tmp", programs):
            path.mkdir(mode=0o700, parents=True)
        # As on the machine of a user who is logged in to Claude.
        (home / ".claude").mkdir(mode=0o700)
        for name in (".claude/.credentials.json", ".claude.json"):
            (home / name).write_text("{}")
            (home / name).chmod(0o600)
        for name, text in _SOURCES.items():
            (target / name).parent.mkdir(parents=True, exist_ok=True)
            (target / name).write_text(text)
        if config:
            models = home / ".config/raptor/models.json"
            models.write_text(json.dumps({"models": [
                {"provider": "openai", "model": "dummy", "api_key": "dummy-key"}]}))
            models.chmod(0o600)
        # Not beside the project: RAPTOR does not use an environment there.
        python = stand_in_interpreter(folder / "tools/python", home)
        head = f"REPO = {str(_REPO)!r}\nTARGET = {str(target)!r}\nREPORTED = {_REPORTED!r}\nOVERLAP = {overlap}\n"
        body = f"{head}SOURCE = {head + _SESSION!r}\n{_SESSION}"
        cases = {skill: [(case.argv, case.files) for case in _cases(skill, config)]
                 for skill in _CASES}
        text = _STAND_IN
        for name, value in {"PYTHON": str(python), "REPO": repr(str(_REPO)),
                            "TARGET": repr(str(target)), "SESSION": repr(body),
                            "CASES": repr(json.dumps(cases))}.items():
            text = text.replace(f"@{name}@", value)
        (programs / "claude").write_text(text)
        (programs / "claude").chmod(0o755)
        spatch = Path(shutil.which("spatch") or "/usr/bin/spatch").parent
        env = {"HOME": str(home), "TMPDIR": str(folder / "tmp"), "TERM": "dumb",
               "PATH": f"{programs}:{python.parent}:{spatch}:/usr/bin:/bin",
               "LANG": "C.UTF-8", "SAGE_OLLAMA_URL": "http://127.0.0.1:9",
               "PYTHONDONTWRITEBYTECODE": "1"}
        if not config:
            env["RAPTOR_OUT_DIR"] = str(folder / "out")
        with open(folder / "log", "w") as log:
            self.process = subprocess.Popen(
                [str(_REPO / "bin/raptor")], cwd=target, env=env, umask=0o022,
                stdin=subprocess.DEVNULL, stdout=log, stderr=log, start_new_session=True)

    def passes(self, limit):
        """{pass name: run folder}, when both passes have ended well."""
        code = self.process.wait(timeout=max(1, limit - time.monotonic()))
        log = (self.folder / "log").read_text()
        ended = [json.loads(line[5:]) for line in log.splitlines() if line.startswith("PASS ")]
        assert code == 0 and len(ended) == 2, log[-4000:]
        return {name: (ran, Path(run), reason) for name, ran, run, reason in ended}


    def stop(self):
        if self.process.poll() is None:
            os.killpg(self.process.pid, signal.SIGKILL)
            self.process.wait()
        for record in (_REPO / "out").glob("*/.raptor-run.json"):
            # Only a run of this test has its temporary folder as target.
            with contextlib.suppress(OSError, ValueError, AttributeError):
                if json.loads(record.read_text()).get("target_path") == str(self.target):
                    shutil.rmtree(record.parent)


def _faults(run_folder: Path, cases, scratch: Path):
    results = sorted((run_folder / "results").glob("*.json"))
    faults = [] if len(results) == len(cases) else [f"{len(results)} of {len(cases)} commands ran"]
    for number, (case, path) in enumerate(zip(cases, results, strict=False)):
        result = json.loads(path.read_text())
        assert result["argv"] == case.argv
        folder = scratch / str(number)
        for name, text in result["files"].items():
            (folder / name).parent.mkdir(parents=True, exist_ok=True)
            (folder / name).write_text(text)
        if (run_folder / "build/poc").exists():
            (folder / "build").mkdir(parents=True, exist_ok=True)
            shutil.copy(run_folder / "build/poc", folder / "build/poc")
        try:
            good = (result["code"] == case.code
                    and case.check(_Run(folder, result["out"], result["err"])))
            why = ""
        except (AssertionError, KeyError, IndexError, OSError, TypeError, ValueError) as error:
            good, why = False, repr(error)
        if len(re.findall(r"log file .* not available", result["err"])) > 1:
            good, why = False, "said more than once that there is no log file"
        if not good:
            faults.append(f"{case.argv}\n  exit {result['code']}, expected {case.code} {why}\n"
                          f"  {result['out'][-300:]}\n  {result['err'][-500:]}")
    return faults


@pytest.mark.slow
@pytest.mark.linux_native
@pytest.mark.skipif(sys.platform != "linux", reason="the Linux sandbox")
def test_commands_work_in_the_agent_child(tmp_path):
    """One session with a models config, one without; both run at one time.

    In the first the two passes follow each other, in the second they overlap.
    """
    _need(shutil.which("spatch"), "spatch")
    _need(shutil.which("gcc", path="/usr/bin:/bin"), "gcc")
    _need(Path(pytest.__file__).is_relative_to(_REPO),
          "the packages in the checkout's own .venv, where the child can read them")
    limit = time.monotonic() + 900
    sessions = {}
    try:
        for name, config in (("config", True), ("no-config", False)):
            sessions[name] = _Session(tmp_path / name, config, overlap=not config)
        faults = {}
        for name, session in sessions.items():
            for step, (ran, folder, reason) in session.passes(limit).items():
                skill = {"understand": "code-understanding",
                         "validate": "exploitability-validation"}[step]
                found = _faults(folder, _cases(skill, session.config), tmp_path / "kept" / name / step)
                if not ran:
                    found.append(f"the pass failed: {reason}")
                if found:
                    faults[f"{name}, {step}"] = found
        assert not faults, "\n\n".join(
            f"== {where}\n" + "\n".join(found) for where, found in faults.items())
    finally:
        for session in sessions.values():
            session.stop()
