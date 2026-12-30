"""Start each external tool through the RAPTOR function that really uses it.

``raptor-self-test`` runs this file once for every tool::

    python3 tool_callers.py '{"tool": "gdb", "fixture": ..., "out": ..., "binary": ...}'

A launch refused or broken by the sandbox therefore shows here exactly as it
does in a command. The last line printed is one JSON object: ``rc`` is the
exit code of the tool, or -1 when it was not started.
"""

from __future__ import annotations

import json
import logging
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

if __name__ == "__main__":
    sys.path[0] = str(Path(__file__).resolve().parents[2])

_SHOWN = 400

#: One small program for each interpreter a witness can run in.
_ADD = {
    "python": ("add.py", "def add(a, b):\n    return a + b\n"),
    "javascript": ("add.js", "function add(a, b) { return a + b }\nmodule.exports = { add }\n"),
    "ruby": ("add.rb", "def add(a, b)\n  a + b\nend\n"),
    "perl": ("add.pm", "sub add { return $_[0] + $_[1]; }\n1;\n"),
    "php": ("add.php", "<?php\nfunction add($a, $b) { return $a + $b; }\n"),
    "lua": ("add.lua", "function add(a, b) return a + b end\n"),
}


def _semgrep(fixture: Path, out: Path, _binary: Path) -> None:
    from packages.semgrep.runner import run_rule
    rule = out / "rule.yml"
    rule.write_text("rules:\n  - id: m1\n    languages: [python]\n    severity: WARNING\n"
                    "    message: m\n    pattern: os.system(...)\n")
    run_rule(fixture, str(rule))


def _coccinelle(fixture: Path, out: Path, _binary: Path) -> None:
    from packages.coccinelle.runner import run_rule
    rule = out / "rule.cocci"
    rule.write_text("@r@\nexpression D, S;\nposition p;\n@@\n  strcpy@p(D, S)\n")
    run_rule(fixture / "native", rule, no_includes=True)


def _codeql(_fixture: Path, _out: Path, _binary: Path) -> None:
    from packages.codeql.query_runner import QueryRunner
    queries = Path(__file__).resolve().parents[2] / "engine" / "codeql" / "queries" / "cpp"
    one = next(iter(sorted(queries.glob("*.ql"))))
    QueryRunner()._compatible_query_args(queries, excluded_queries=(one,))


def _binutils(tool: str, flag: str) -> Callable[[Path, Path, Path], None]:
    def start(_fixture: Path, _out: Path, binary: Path) -> None:
        from core.binary.inspect import inspect_binary
        inspect_binary(tool, (flag,), binary)
    return start


def _compiler(fixture: Path, out: Path, _binary: Path) -> None:
    from core.audit.compiler_sweep import run_compiler_analyzer_sweep
    run_compiler_analyzer_sweep(
        target_path=fixture, file_path="native/main.c", function_name="greet",
        hypothesis="use after free of buf in greet", cwe="CWE-416",
        line_start=1, line_end=30, out_dir=out)


def _gdb(_fixture: Path, _out: Path, binary: Path) -> None:
    from packages.binary_analysis.debugger import GDBDebugger
    GDBDebugger(binary).run_commands(["info functions main", "quit"])


def _witness(language: str) -> Callable[[Path, Path, Path], None]:
    def start(_fixture: Path, out: Path, _binary: Path) -> None:
        from core.audit.dark_verify import DarkWitnessSpec, execute_witness
        name, source = _ADD[language]
        project = out / "project"
        project.mkdir(exist_ok=True)
        (project / name).write_text(source)
        result = execute_witness(
            DarkWitnessSpec(finding_key="self-test", file=name, function="add", language=language,
                            module_path=name if language != "python" else "add",
                            args=[40, 2], expected_return=42), project)
        if result.verdict != "confirmed":
            raise RuntimeError(f"the witness gave {result.verdict}: {result.match_detail}")
    return start


def _git(fixture: Path, out: Path, _binary: Path) -> None:
    from core.audit.git_oracle import corroborate_finding
    corroborate_finding(target_path=fixture, file_path="app.py", out_dir=out)


def _radare2(_fixture: Path, _out: Path, binary: Path) -> int:
    from packages.binary_analysis.radare2_understand import BinaryUnderstand
    return 0 if BinaryUnderstand(binary).analyse(quick=True).arch else 1


def _afl_showmap(fixture: Path, out: Path, binary: Path) -> None:
    from packages.fuzzing.afl_runner import AFLRunner
    seeds = out / "seeds"
    seeds.mkdir(exist_ok=True)
    (seeds / "one").write_text("hi")
    runner = AFLRunner(binary, corpus_dir=seeds, output_dir=out / "afl")
    if not runner.run_showmap():
        # The tool's own messages go to this file.
        raise RuntimeError((out / "afl" / "showmap-console.log").read_text(errors="replace")[-_SHOWN:])


def _joern(fixture: Path, out: Path, _binary: Path) -> None:
    from packages.joern.runner import build_cpg
    build_cpg(fixture / "native", output_dir=out)


def _frida(_fixture: Path, out: Path, _binary: Path) -> int:
    from packages.frida import sandboxed
    sys.argv[1:] = ["--spawn", "--out", str(out), "--", "frida", "--version"]
    return sandboxed.main()


CALLERS: dict[str, Callable[[Path, Path, Path], int | None]] = {
    "semgrep": _semgrep,
    "coccinelle": _coccinelle,
    "codeql": _codeql,
    "readelf": _binutils("readelf", "-h"),
    "nm": _binutils("nm", "-C"),
    "objdump": _binutils("objdump", "-f"),
    "compiler": _compiler,
    "gdb": _gdb,
    "node": _witness("javascript"),
    "ruby": _witness("ruby"),
    "perl": _witness("perl"),
    "php": _witness("php"),
    "lua": _witness("lua"),
    "python3": _witness("python"),
    "git": _git,
    "radare2": _radare2,
    "afl-showmap": _afl_showmap,
    "joern": _joern,
    "frida": _frida,
}


class Launches:
    """Every start through the sandbox: what came back, or why it was refused.

    Many callers turn a failed tool into an empty result. The self-test must
    not take that for a working one.
    """

    def __init__(self) -> None:
        self.results: list[tuple[int, str]] = []

    def record(self, run: Callable[..., Any]) -> Callable[..., Any]:
        from core.sandbox.errors import SandboxSetupError

        def recorded(command: list, *args: Any, **kwargs: Any) -> Any:
            try:
                done = run(command, *args, **kwargs)
            except (Exception, SandboxSetupError) as error:
                self.results.append((-1, f"{type(error).__name__}: {error}"))
                raise
            text = done.stderr or ""
            self.results.append((done.returncode, text.decode(errors="replace") if isinstance(text, bytes) else text))
            return done
        return recorded


class _Messages(logging.Handler):
    """Keeps the log of one start for its result; prints nothing."""

    def __init__(self, level: int) -> None:
        super().__init__(level)
        self.lines: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.lines.append(self.format(record))


def start(tool: str, fixture: Path, out: Path, binary: Path, expected: list[int]) -> dict[str, Any]:
    """Run one caller; ``rc`` is the first unexpected result, else the last."""
    from core import sandbox
    from core.sandbox import context
    launches = Launches()
    messages = _Messages(logging.INFO)
    root = logging.getLogger()
    root.handlers[:] = [messages]
    root.setLevel(logging.INFO)
    # Callers import the function when they start a tool, or with their module,
    # which is loaded after this.
    sandbox.run = context.run = launches.record(context.run)  # type: ignore[assignment]
    failure = ""
    own: int | None = None
    try:
        own = CALLERS[tool](fixture, out, binary)
    except (Exception, sandbox.SandboxSetupError) as error:  # noqa: BLE001 - the self-test reports it
        failure = f"{type(error).__name__}: {error}"
    if own is not None:
        launches.results.append((own, ""))
    wrong = [result for result in launches.results if result[0] not in expected]
    if wrong:
        code, text = wrong[0]
    elif failure or not launches.results:
        code, text = -1, failure or "RAPTOR did not start the tool"
    else:
        code, text = launches.results[-1]
    log = "\n".join(messages.lines)
    text = text or failure or (log if wrong else "")
    return {"rc": code, "fallback": "Landlock-only" in log, "stderr": text, "stderr_tail": text[-_SHOWN:]}


def main() -> None:
    import core.startup.process_init  # noqa: F401
    from core.config import pin_raptor_dir_in_environ
    pin_raptor_dir_in_environ()
    order = json.loads(sys.argv[1])
    print(json.dumps(start(order["tool"], Path(order["fixture"]), Path(order["out"]),
                           Path(order["binary"] or order["fixture"]), order["expect_rc"])))


if __name__ == "__main__":
    main()
