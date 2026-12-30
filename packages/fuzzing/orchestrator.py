"""Fuzzing orchestrator -- the public entry point for /fuzz.

Detects the target type, checks the host's capabilities, picks the right
fuzzer, flags when a harness must be built first (source targets plan
with a blocker telling the operator to build one — nothing here
generates it), and runs the campaign. Designed
to fail loudly and helpfully when the target cannot be fuzzed on the
current host rather than crashing six commands deep into AFL++.
"""

from __future__ import annotations

import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from packages.fuzzing.atheris_runner import AtherisResult
    from packages.fuzzing.cargofuzz_runner import CargoFuzzResult
    from packages.fuzzing.jazzer_runner import JazzerResult

from core.binary.inspect import inspect_binary as _inspect_binary
from core.json import save_json
from core.logging import get_logger
from packages.fuzzing.capability import CapabilityReport
from packages.fuzzing.capability import probe as probe_capabilities
from packages.fuzzing.target_detector import TargetInfo
from packages.fuzzing.target_detector import detect as detect_target

_BINARY_UNDERSTAND_KINDS = frozenset({"elf-linux", "elf-kmod", "macho", "pe-exe", "pe-dll", "pe-sys"})

logger = get_logger()

_EXECUTABLE_FUZZERS = {"afl", "libfuzzer", "atheris", "cargo-fuzz",
                       "jazzer"}

# Which target kinds each explicitly requested engine can drive.
# Engine override is a redirect within a kind's viable engines, never
# a way to point an engine at a target it cannot execute.
_ENGINE_KINDS = {
    "afl": frozenset({"elf-linux", "macho"}),
    "libfuzzer": frozenset({"elf-linux", "macho"}),
    "atheris": frozenset({"python-pkg"}),
    "cargo-fuzz": frozenset({"rust-crate"}),
    "jazzer": frozenset({"java-project"}),
}

# Target kinds whose --fuzz-target flag selects an in-repo harness.
_FUZZ_TARGET_KINDS = ("rust-crate", "java-project")


@dataclass
class CampaignPlan:
    """The orchestrator's decision about how to run."""

    target: TargetInfo
    capabilities: CapabilityReport
    fuzzer: str | None = None
    needs_harness: bool = False
    can_run: bool = False
    blockers: list[str] = field(default_factory=list)
    hints: list[str] = field(default_factory=list)
    #: source tree to be built AFL-instrumented in the pinned AFL++
    #: image and fuzzed from its exported rootfs (trust-gated;
    #: candidacy verified at plan time, the build runs in execute()).
    env_build: bool = False
    #: the caller's explicit consent flag (None = project marker),
    #: re-used by execute() so plan and build see the same decision.
    env_build_consent: bool | None = None
    #: atheris (python-pkg) harness resolution — an operator-supplied
    #: TestOneInput harness file, or a module:function entry point the
    #: template scaffolder turns into one at execute() time.
    atheris_harness: Path | None = None
    atheris_entry: str | None = None
    atheris_payload: str = "bytes"
    #: cargo-fuzz (rust-crate) target resolution — the fuzz target
    #: name under fuzz/fuzz_targets/ the campaign will build and run
    #: (operator --fuzz-target, or auto-selected when the crate has
    #: exactly one).
    cargofuzz_target: str | None = None
    #: jazzer (java-project) target resolution — the fully-qualified
    #: class carrying fuzzerTestOneInput / @FuzzTest the campaign will
    #: build and run (operator --fuzz-target, or auto-selected when
    #: the project has exactly one), plus its declaring source file
    #: (binds witnesses; locates the seed-corpus convention).
    jazzer_target: str | None = None
    jazzer_target_source: Path | None = None
    #: Fresh /understand entry-to-sink candidates used during planning.
    graph_targets: list[dict[str, Any]] = field(default_factory=list)

    def summary(self) -> str:
        lines = [
            "=" * 70,
            "RAPTOR FUZZING CAMPAIGN PLAN",
            "=" * 70,
            "",
            "Target:",
            f"  Path:    {self.target.path}",
            f"  Kind:    {self.target.kind}",
            f"  Arch:    {self.target.arch}",
            "",
            "Host capabilities:",
            f"  Platform: {self.capabilities.platform} {self.capabilities.arch}",
            f"  AFL++:    {'yes' if self.capabilities.has_afl() else 'no'}",
            f"  libFuzzer:{'yes' if self.capabilities.has_clang_fuzzer() else 'no'}",
            (
                "  radare2:  "
                f"{'yes' if self.capabilities.radare2 else 'no'}"
                + (
                    f" ({self.capabilities.radare2}, "
                    f"{'r2ghidra' if self.capabilities.has_r2ghidra else 'pdc'})"
                    if self.capabilities.radare2 and self.capabilities.has_r2pipe
                    else ""
                )
            ),
            f"  r2pipe:   {'yes' if self.capabilities.has_r2pipe else 'no'}",
            "",
        ]
        if self.fuzzer:
            lines.append(f"Selected fuzzer: {self.fuzzer}")
        if self.graph_targets:
            from core.security.log_sanitisation import sanitise_for_terminal
            lines.append("Graph-ranked target functions (candidates):")
            for candidate in self.graph_targets:
                lines.append(sanitise_for_terminal(
                    f"  {candidate['file']}:{candidate['function']} -> {candidate['dangerous_sink']}"))
        if self.env_build:
            lines.append(
                "Env build: AFL-instrumented build in the pinned AFL++ "
                "image; campaign runs from its rootfs under the sandbox")
        if self.atheris_harness:
            lines.append(f"Atheris harness: {self.atheris_harness}")
        elif self.atheris_entry:
            lines.append(
                f"Atheris harness: scaffold from {self.atheris_entry} "
                f"({self.atheris_payload} payload)")
        if self.cargofuzz_target:
            lines.append(f"cargo-fuzz target: {self.cargofuzz_target}")
        if self.jazzer_target:
            lines.append(f"jazzer target class: {self.jazzer_target}")
        if self.needs_harness:
            if self.fuzzer == "atheris":
                lines.append(
                    "Action required: pass --py-harness <file> or "
                    "--py-entry module:function")
            elif self.fuzzer == "cargo-fuzz":
                lines.append(
                    "Action required: scaffold fuzz targets with "
                    "'cargo fuzz init' / 'cargo fuzz add <name>' "
                    "(fuzz/fuzz_targets/)")
            elif self.fuzzer == "jazzer":
                lines.append(
                    "Action required: write a fuzz harness class with "
                    "public static void fuzzerTestOneInput(byte[] "
                    "data) (or a @FuzzTest JUnit method)")
            else:
                lines.append("Action required: generate libFuzzer harness")
        if self.blockers:
            lines.append("")
            lines.append("Blockers:")
            lines.extend(f"  - {b}" for b in self.blockers)
        if self.hints:
            lines.append("")
            lines.append("Hints:")
            lines.extend(f"  - {h}" for h in self.hints)
        lines.append("")
        lines.append(f"Can run: {'Yes' if self.can_run else 'No'}")
        lines.append("=" * 70)
        return "\n".join(lines)


class FuzzingOrchestrator:
    """Top-level entry point for any fuzzing target."""

    _record_witnesses = True

    def __init__(self, llm=None) -> None:
        self.llm = llm
        self.capabilities = probe_capabilities()
        #: Why the program was not analysed before fuzzing; empty if it was.
        self.binary_analysis_missing = ""

    def _binary_analysis_missing(self, reason: str) -> None:
        self.binary_analysis_missing = reason
        logger.warning("Fuzzing goes on without the analysis of the program: %s", reason)

    def plan(
        self,
        target_path: Path,
        *,
        env_build: bool | None = None,
        run_dir: Path | None = None,
        engine: str | None = None,
        py_harness: Path | None = None,
        py_entry: str | None = None,
        py_payload: str = "bytes",
        fuzz_target: str | None = None,
    ) -> CampaignPlan:
        """Inspect the target, pick a fuzzer, return a campaign plan.

        Does not run anything. The caller can present this to the user
        for confirmation, or call .execute(plan) to run it.

        ``env_build``: explicit consent for building a source tree in
        the AFL++ image (None = defer to the project ``build`` trust
        marker). The build itself runs in execute().

        ``engine``: explicit engine override (``afl`` / ``libfuzzer``
        / ``atheris``). Honoured only when the detected target kind is
        one that engine can drive; otherwise the plan blocks.

        ``py_harness`` / ``py_entry`` / ``py_payload``: atheris harness
        resolution for python-pkg targets — an operator-written
        TestOneInput harness file, or a ``module:function`` entry the
        template scaffolder wraps (``py_payload`` selects bytes or
        text). Without either, a python-pkg plan blocks on the missing
        harness.

        ``fuzz_target``: in-repo harness selection for rust-crate and
        java-project targets — the cargo-fuzz target name under
        ``fuzz/fuzz_targets/``, or the jazzer target class (a
        fuzzerTestOneInput / @FuzzTest class; fully-qualified, or the
        simple name when unambiguous). Without it, a project with
        exactly one target auto-selects; several targets block with
        the list.
        """
        target = detect_target(Path(target_path))
        plan = CampaignPlan(target=target, capabilities=self.capabilities,
                            env_build_consent=env_build)
        try:
            from core.understand_graph import fuzz_targets, graph_path_for_run
            graph = graph_path_for_run(run_dir or target.path, str(target.path))
            if graph.exists():
                plan.graph_targets = fuzz_targets(graph, str(target.path))
        except Exception:  # noqa: BLE001 — no graph retains existing planning behavior
            logger.warning("fuzz graph context unavailable", exc_info=True)
        if env_build and not target.path.is_dir():
            plan.hints.append(
                "--env-build applies to source-tree targets; ignored "
                f"for this {target.kind} file")
        if fuzz_target and target.kind not in _FUZZ_TARGET_KINDS:
            # An explicit operator flag must never vanish silently —
            # same visibility idiom as the --env-build hint above.
            plan.hints.append(
                "--fuzz-target applies to rust-crate and java-project "
                f"targets; ignored for this {target.kind} target")

        # Carry blockers forward
        plan.blockers.extend(target.blockers)
        plan.hints.extend(target.hints)

        # Match target kind to fuzzer
        kind = target.kind
        caps = self.capabilities

        if kind in {"elf-linux", "macho"}:
            plan.fuzzer = self._pick_for_unix_binary(caps, target.path)
            if plan.fuzzer == "afl":
                self._hint_binary_only_gap(plan, caps, target.path)
        elif kind in ("pe-exe", "pe-dll"):
            plan.fuzzer = "winafl" if caps.platform == "Windows" else None
            if not plan.fuzzer:
                plan.blockers.append(
                    f"Windows PE binaries cannot be fuzzed on {caps.platform}. "
                    "Run RAPTOR on a Windows host with WinAFL installed."
                )
            else:
                plan.blockers.append(
                    "WinAFL target detection is available, but RAPTOR does "
                    "not orchestrate WinAFL campaigns yet."
                )
        elif kind in ("pe-sys", "elf-kmod"):
            plan.fuzzer = None
            plan.blockers.append(
                "Kernel drivers require a harness or snapshot fuzzing infrastructure "
                "(kAFL or Snapchange) which RAPTOR does not orchestrate yet."
            )
        elif kind in ("source-c", "source-cpp"):
            # Env build-on-demand first: a source TREE whose build the
            # operator authorised (project 'build' marker or explicit
            # flag) gets an AFL-instrumented build in the pinned AFL++
            # image and fuzzes from its rootfs — no harness needed for
            # repo-native executables. Candidacy is cheap (consent +
            # command resolution, no docker run); the harness route
            # below is untouched when it declines.
            from packages.fuzzing.env_build import env_build_candidate
            candidate, why = (
                env_build_candidate(target.path, build=env_build,
                                    run_dir=run_dir)
                if target.path.is_dir() else (False, "")
            )
            if candidate:
                plan.fuzzer = "afl"
                plan.env_build = True
                # The detector's harness-generation hints describe the
                # route NOT taken — showing them beside "Env build:"
                # reads as a contradiction.
                plan.hints = [h for h in plan.hints
                              if "harness" not in h.lower()]
            else:
                if why:
                    plan.hints.append(why)
                plan.needs_harness = True
                plan.fuzzer = "libfuzzer" if caps.has_clang_fuzzer() else None
                if not plan.fuzzer:
                    plan.blockers.append(
                        "Source-level fuzzing needs clang with libFuzzer support. "
                        "Install clang and verify with 'clang -fsanitize=fuzzer test.c'."
                    )
                else:
                    plan.blockers.append(
                        "Source targets need a compiled libFuzzer harness before "
                        "RAPTOR can run them. Generate/build a harness first, then "
                        "pass the resulting executable to /fuzz."
                    )
        elif kind == "rust-crate":
            plan.fuzzer = "cargo-fuzz" if not target.blockers else None
            if plan.fuzzer:
                self._plan_cargofuzz_target(plan, fuzz_target)
        elif kind == "java-project":
            plan.fuzzer = "jazzer" if not target.blockers else None
            if plan.fuzzer:
                self._plan_jazzer_target(plan, fuzz_target)
        elif kind == "python-pkg":
            plan.fuzzer = "atheris" if not target.blockers else None
            if plan.fuzzer:
                if py_harness is None and not py_entry:
                    selected = self._graph_python_entry(plan)
                    if selected is not None:
                        py_entry, py_payload = selected
                        plan.hints.append("Selected a source-checked one-argument Python entry from the graph ranking.")
                self._plan_atheris_harness(
                    plan, py_harness, py_entry, py_payload,
                )
        else:
            plan.blockers.append(
                "Could not identify target type. Pass an executable binary, a "
                "C/C++ header, or a Cargo/Python project root."
            )

        if engine:
            supported = _ENGINE_KINDS.get(engine, frozenset())
            if kind not in supported:
                plan.fuzzer = None
                plan.blockers.append(
                    f"--engine {engine} cannot drive a {kind} target "
                    f"(supported kinds: {', '.join(sorted(supported)) or 'none'})."
                )
            elif plan.fuzzer and plan.fuzzer != engine:
                plan.hints.append(
                    f"engine override: {engine} requested over the "
                    f"auto-selected {plan.fuzzer}")
                plan.fuzzer = engine

        if plan.fuzzer is None and not plan.blockers:
            if kind in ("elf-linux", "macho"):
                plan.blockers.append(
                    "No supported executable fuzzer is available for this binary. "
                    "Install/configure AFL++, or pass a binary compiled as a "
                    "libFuzzer harness with LLVMFuzzerTestOneInput."
                )
            else:
                plan.blockers.append(
                    "Target was detected, but no supported RAPTOR runner is "
                    "available for it on this host."
                )

        plan.can_run = (
            plan.fuzzer in _EXECUTABLE_FUZZERS
            and not plan.needs_harness
            and not plan.blockers
        )

        # Add capability-driven hints
        if caps.is_macos and caps.afl_shmem_ok is False:
            plan.hints.append(
                "AFL++ shared memory is misconfigured on this Mac. "
                "Run 'sudo afl-system-config' to fix, or RAPTOR will use libFuzzer "
                "where possible."
            )

        if plan.fuzzer == "afl" and not caps.afl_cov:
            plan.hints.append(
                "afl-cov is not installed. Coverage reports will be limited. "
                "Install: https://github.com/mrash/afl-cov"
            )

        return plan

    @staticmethod
    def _unambiguous_python_function(tree, name):
        """Reject module bindings that could replace the selected definition.

        This is deliberately conservative: an ambiguous module falls back to
        the operator-specified harness/entry flow. Do not execute imports just
        to inspect a callable in the planning process.
        """
        import ast

        class Bindings(ast.NodeVisitor):
            count = 0
            dynamic = False
            defined = False

            def bind(self, bound):
                if bound == name:
                    self.count += 1

            def visit_Name(self, node):
                if isinstance(node.ctx, (ast.Store, ast.Del)):
                    self.bind(node.id)

            def visit_FunctionDef(self, node):
                self.bind(node.name)
                self.defined |= node.name == name
                if node.decorator_list:
                    self.dynamic = True
                # Defaults/decorators execute in module scope, bodies do not.
                self.visit(node.args)
                if node.returns is not None:
                    self.visit(node.returns)
                for param in getattr(node, "type_params", ()):
                    self.visit(param)
                for decorator in node.decorator_list:
                    self.visit(decorator)

            visit_AsyncFunctionDef = visit_FunctionDef

            def visit_Lambda(self, node):
                self.visit(node.args)

            def visit_ClassDef(self, node):
                self.bind(node.name)
                # Class construction executes its body and metaclass hooks;
                # static function selection cannot establish their effects.
                self.dynamic = True
                for expr in [*node.bases, *node.keywords, *node.decorator_list]:
                    self.visit(expr)
                # A class body executes now and can explicitly bind globals.
                if any(isinstance(n, ast.Global) and name in n.names for n in ast.walk(node)):
                    self.dynamic = True

            def visit_Import(self, node):
                self.dynamic |= self.defined
                for alias in node.names:
                    self.bind(alias.asname or alias.name.split(".")[0])

            def visit_ImportFrom(self, node):
                self.dynamic |= self.defined
                for alias in node.names:
                    if alias.name == "*":
                        self.dynamic = True
                    self.bind(alias.asname or alias.name)

            def visit_ExceptHandler(self, node):
                self.bind(node.name)
                self.generic_visit(node)

            def visit_MatchAs(self, node):
                self.bind(node.name)
                self.generic_visit(node)

            visit_MatchStar = visit_MatchAs

            def visit_MatchMapping(self, node):
                self.bind(node.rest)
                self.generic_visit(node)

            def visit_Attribute(self, node):
                if isinstance(node.ctx, (ast.Store, ast.Del)):
                    root = node.value
                    while isinstance(root, (ast.Attribute, ast.Subscript)):
                        root = root.value
                    if node.attr == name or isinstance(root, ast.Name) and root.id == name:
                        self.count += 1
                self.generic_visit(node)

            def visit_Subscript(self, node):
                if isinstance(node.ctx, (ast.Store, ast.Del)):
                    root = node.value
                    while isinstance(root, (ast.Attribute, ast.Subscript)):
                        root = root.value
                    if ((isinstance(node.slice, ast.Constant) and node.slice.value == name)
                            or isinstance(root, ast.Name) and root.id == name):
                        self.count += 1
                self.generic_visit(node)

            def visit_Call(self, node):
                # Any module-scope call can mutate the module namespace.
                # Calls inside function bodies are intentionally not visited.
                self.dynamic = True
                self.generic_visit(node)

        bindings = Bindings()
        bindings.visit(tree)
        definitions = [node for node in tree.body
                       if isinstance(node, ast.FunctionDef) and node.name == name]
        if bindings.count == 1 and not bindings.dynamic and len(definitions) == 1:
            return definitions[0]
        return None

    @staticmethod
    def _graph_python_entry(plan: CampaignPlan) -> tuple[str, str] | None:
        """Select only source-confirmed bytes/str callables; never import code.

        Graph text alone cannot authorize an arbitrary expression or establish
        a callable's signature. Explicit operator harness/entry flags win.
        """
        import ast
        from core.security.capped_read import read_capped_text
        from packages.fuzzing.atheris_harness import AtherisHarnessSpec

        root = plan.target.path.resolve()
        if not root.is_dir():
            root = root.parent
        for candidate in plan.graph_targets:
            try:
                path = (root / candidate["file"]).resolve()
                rel = path.relative_to(root)
                if path.suffix != ".py":
                    continue
                text = read_capped_text(path, max_bytes=1024 * 1024)
                if text is None:
                    continue
                tree = ast.parse(text)
                node = FuzzingOrchestrator._unambiguous_python_function(tree, candidate["function"])
                if node is None:
                    continue
                args = node.args
                positional = args.posonlyargs + args.args
                if (len(positional) != 1 or args.vararg or args.kwarg or args.kwonlyargs
                        or node.decorator_list):
                    continue
                annotation = positional[0].annotation
                kind = (annotation.id if isinstance(annotation, ast.Name) else
                        annotation.value if isinstance(annotation, ast.Constant) else None)
                if kind not in ("bytes", "str"):
                    continue
                parts = list(rel.with_suffix("").parts)
                if parts[-1] == "__init__":
                    parts.pop()
                spec = AtherisHarnessSpec(
                    entry=f"{'.'.join(parts)}:{node.name}",
                    payload="text" if kind == "str" else "bytes")
                return spec.entry, spec.payload
            except (OSError, ValueError, TypeError, KeyError, SyntaxError):
                continue
        return None

    @staticmethod
    def _plan_atheris_harness(
        plan: "CampaignPlan",
        py_harness: Path | None,
        py_entry: str | None,
        py_payload: str,
    ) -> None:
        """Resolve the atheris harness question at plan time.

        Operator harness file wins; a ``module:function`` entry point
        gets the template scaffold (generated in execute(), validated
        here so a bad entry fails before any work); neither means the
        plan blocks on the missing harness.
        """
        if py_harness is not None:
            harness = Path(py_harness).resolve()
            if not harness.is_file() or harness.suffix != ".py":
                plan.blockers.append(
                    f"--py-harness must name an existing .py atheris "
                    f"harness (got {harness})")
                return
            plan.atheris_harness = harness
            return
        if py_entry:
            from packages.fuzzing.atheris_harness import AtherisHarnessSpec
            try:
                spec = AtherisHarnessSpec(entry=py_entry, payload=py_payload)
            except ValueError as e:
                plan.blockers.append(f"--py-entry rejected: {e}")
                return
            plan.atheris_entry = spec.entry
            plan.atheris_payload = spec.payload
            plan.hints.append(
                "A template harness will be generated for "
                f"{spec.module}.{spec.function} (simple bytes/str case "
                "only; every uncaught exception counts as a crash — "
                "review the generated file for expected-exception "
                "filtering).")
            return
        plan.needs_harness = True
        plan.blockers.append(
            "Atheris needs a Python TestOneInput harness. Pass "
            "--py-harness <file> for an operator-written harness, or "
            "--py-entry module:function to scaffold the simple case "
            "(target function taking bytes/str)."
        )

    @staticmethod
    def _plan_cargofuzz_target(
        plan: "CampaignPlan",
        fuzz_target: str | None,
    ) -> None:
        """Resolve the cargo-fuzz target question at plan time.

        An explicit operator ``--fuzz-target`` is validated against the
        crate's enumerated targets; a crate with exactly one target
        auto-selects it; several targets block with the list (never a
        silent pick); no targets blocks with the scaffolding remedy.
        Target names are charset-vetted by the enumeration, so they are
        inert in plan output.
        """
        from packages.fuzzing.target_detector import (
            find_cargo_fuzz_dir,
            list_cargo_fuzz_targets,
        )
        fuzz_dir = find_cargo_fuzz_dir(plan.target.path)
        targets = list_cargo_fuzz_targets(fuzz_dir) if fuzz_dir else []
        if not targets:
            plan.needs_harness = True
            plan.blockers.append(
                "No cargo-fuzz targets found (fuzz/fuzz_targets/*.rs). "
                "Scaffold with 'cargo fuzz init' and "
                "'cargo fuzz add <name>', then re-run."
            )
            return
        shown = ", ".join(targets[:8]) + (", ..." if len(targets) > 8
                                          else "")
        if fuzz_target:
            if fuzz_target not in targets:
                plan.blockers.append(
                    f"--fuzz-target {str(fuzz_target)[:80]!r} is not "
                    f"among the crate's fuzz targets: {shown}"
                )
                return
            plan.cargofuzz_target = fuzz_target
        elif len(targets) == 1:
            plan.cargofuzz_target = targets[0]
            plan.hints.append(
                "auto-selected the crate's only cargo-fuzz target: "
                f"{targets[0]}")
        else:
            plan.blockers.append(
                f"Crate has {len(targets)} cargo-fuzz targets "
                f"({shown}) — pass --fuzz-target <name> to pick one."
            )
            return
        # Sanitizer visibility at plan time — the runner probes again
        # at construction and degrades the same way.
        from packages.fuzzing.cargofuzz_runner import (
            NIGHTLY_HINT,
            nightly_toolchain_arg,
        )
        if nightly_toolchain_arg() is None:
            plan.hints.append(NIGHTLY_HINT)

    @staticmethod
    def _plan_jazzer_target(
        plan: "CampaignPlan",
        fuzz_target: str | None,
    ) -> None:
        """Resolve the jazzer target question at plan time.

        An explicit operator ``--fuzz-target`` is validated against
        the project's enumerated target classes (fully-qualified name
        wins; a simple class name is honoured when it names exactly
        one target, ambiguity blocks with the candidates); a project
        with exactly one target auto-selects it; several targets block
        with the list (never a silent pick); no targets blocks with
        the write-a-harness remedy. Class names are charset-vetted by
        the enumeration, so they are inert in plan output. The
        layout's build tool is probed here too — the runner refuses
        again at construction — so a missing mvn/gradle/javac blocks
        the plan instead of dying mid-execute.
        """
        from packages.fuzzing.target_detector import list_jazzer_targets
        targets = list_jazzer_targets(plan.target.path)
        if not targets:
            plan.needs_harness = True
            plan.blockers.append(
                "No Jazzer fuzz targets found (a class with public "
                "static void fuzzerTestOneInput(byte[] data), or a "
                "@FuzzTest JUnit method). Write one, then re-run."
            )
            return
        names = [t.class_name for t in targets]
        by_name = {t.class_name: t for t in targets}
        shown = ", ".join(names[:8]) + (", ..." if len(names) > 8
                                        else "")
        selected = None
        if fuzz_target:
            if fuzz_target in by_name:
                selected = by_name[fuzz_target]
            else:
                simple = [t for t in targets
                          if t.class_name.rsplit(".", 1)[-1]
                          == fuzz_target]
                if len(simple) == 1:
                    selected = simple[0]
                elif len(simple) > 1:
                    candidates = ", ".join(
                        t.class_name for t in simple[:8])
                    plan.blockers.append(
                        f"--fuzz-target {str(fuzz_target)[:80]!r} is "
                        f"ambiguous — use the fully-qualified class "
                        f"name ({candidates})."
                    )
                    return
                else:
                    plan.blockers.append(
                        f"--fuzz-target {str(fuzz_target)[:80]!r} is "
                        f"not among the project's Jazzer targets: "
                        f"{shown}"
                    )
                    return
        elif len(targets) == 1:
            selected = targets[0]
            plan.hints.append(
                "auto-selected the project's only Jazzer target: "
                f"{targets[0].class_name}")
        else:
            plan.blockers.append(
                f"Project has {len(targets)} Jazzer targets ({shown}) "
                "— pass --fuzz-target <class> to pick one."
            )
            return
        plan.jazzer_target = selected.class_name
        plan.jazzer_target_source = selected.source
        # Build-lane visibility at plan time — the runner probes again
        # at construction and refuses the same way.
        from packages.fuzzing.jazzer_runner import (
            build_tool_executable,
            build_tool_for,
            build_tool_install_hint,
        )
        tool = build_tool_for(plan.target.path)
        if build_tool_executable(tool) is None:
            plan.blockers.append(build_tool_install_hint(tool))

    def _pick_for_unix_binary(self, caps: CapabilityReport, target_path: Path | None = None) -> str | None:
        """Pick AFL++ or libFuzzer for a Unix binary target.

        If the binary itself is libFuzzer-instrumented (has the
        LLVMFuzzerTestOneInput symbol), libFuzzer is the only correct
        choice -- AFL++ cannot drive a libFuzzer harness.
        """
        is_libfuzzer_binary = bool(target_path and self._is_libfuzzer_instrumented(target_path))
        if is_libfuzzer_binary:
            return "libfuzzer"
        if caps.has_afl() and caps.is_linux:
            return "afl"
        # macOS with broken shared memory must NOT get an AFL plan —
        # the campaign would die at start while the plan hint promises
        # a libFuzzer fallback. afl_shmem_ok None (probe inconclusive)
        # keeps AFL: only a confirmed-broken probe disqualifies.
        if caps.has_afl() and caps.is_macos:
            return "afl" if caps.afl_shmem_ok is not False else None
        if caps.has_afl():
            return "afl"
        return None

    @staticmethod
    def _hint_binary_only_gap(plan: "CampaignPlan", caps: CapabilityReport,
                              binary: Path) -> None:
        """Plan-time visibility for the uninstrumented-binary gap.

        The campaign refuses at start when the binary carries no AFL
        instrumentation and the install ships no binary-only tracer —
        but --plan-only never reached that check, so the operator saw a
        runnable plan that could not run. A hint, not a blocker: the
        strings heuristic has false negatives and the operator may
        install a tracer before executing.
        """
        if caps.afl_qemu_trace or caps.afl_frida_trace:
            return
        if not shutil.which("strings"):
            return
        # Full sandbox via core.binary.inspect — strings parses the
        # target's bytes. Never raises; failure is returncode None
        # (probe is best-effort either way).
        result = _inspect_binary("strings", (), binary, timeout=30)
        if result.returncode is None:
            return
        out = result.stdout or ""
        if "__AFL" in out or "afl" in out.lower():
            return
        plan.hints.append(
            "Binary appears un-instrumented and this AFL++ install ships "
            "no binary-only tracer (afl-qemu-trace / afl-frida-trace.so): "
            "the campaign will refuse at start. Recompile with afl-cc, or "
            "build a tracer (qemu_mode/build_qemu_support.sh or "
            "make -C frida_mode in the AFLplusplus tree)."
        )

    @staticmethod
    def _is_libfuzzer_instrumented(target_path: Path) -> bool:
        """Detect a libFuzzer harness by looking for LLVMFuzzerTestOneInput.

        Cheap and reliable: if the binary defines that symbol, only
        libFuzzer can drive it.

        We try `nm` first (always finds the symbol if present), then
        `strings -a` (all sections), then plain `strings` as a last
        resort. macOS's default `strings` only scans __TEXT and misses
        symbols in other Mach-O sections, so the order matters.
        """
        if not shutil.which("nm") and not shutil.which("strings"):
            return False

        # Full sandbox via core.binary.inspect — nm/strings parse the
        # target's bytes. inspect_binary never raises; a failed
        # invocation is returncode None with empty streams (probe is
        # best-effort either way).
        for tool, args in (
            ("nm", ()),
            ("strings", ("-a",)),
            ("strings", ()),
        ):
            if not shutil.which(tool):
                continue
            result = _inspect_binary(tool, args, target_path, timeout=15)
            if result.stdout and "LLVMFuzzerTestOneInput" in result.stdout:
                return True
        return False

    def execute(
        self,
        plan: CampaignPlan,
        *,
        out_dir: Path,
        duration_seconds: int = 600,
        corpus_dir: Path | None = None,
        dict_path: Path | None = None,
        binary_understand: bool = True,
        source_context_dir: Path | None = None,
        seed_profile: str = "default",
        env_target: str | None = None,
        keep_env_rootfs: bool = False,
        env_sanitizer: str = "",
        env_cmplog: bool = False,
        afl_binary_mode: str = "auto",
        record_witnesses: bool = True,
    ) -> dict[str, Any]:
        """Execute a planned campaign. Raises if plan.can_run is False.

        record_witnesses: when False no crash is recorded as a Witness, so
        the witness signing key is not used.

        binary_understand: when True (default) and the target is a binary
        and radare2 is available, run a pre-fuzz binary analysis pass and
        write binary-context-map.json into the output directory. The map
        is consumed by adaptive corpus generation and harness selection.
        """
        if not plan.can_run:
            msg = f"Cannot run plan: {'; '.join(plan.blockers) or 'no blockers reported'}"
            raise RuntimeError(msg)

        self._record_witnesses = record_witnesses
        out_dir = Path(out_dir).resolve()
        out_dir.mkdir(parents=True, exist_ok=True)

        # Persist plan and capability report for the run record
        save_json(
            out_dir / "fuzzing_plan.json",
            {
                "target": {
                    "path": str(plan.target.path),
                    "kind": plan.target.kind,
                    "arch": plan.target.arch,
                },
                "fuzzer": plan.fuzzer,
                "needs_harness": plan.needs_harness,
                "graph_targets": plan.graph_targets,
                **(
                    {
                        "atheris_harness": (
                            str(plan.atheris_harness)
                            if plan.atheris_harness else None
                        ),
                        "atheris_entry": plan.atheris_entry,
                        "atheris_payload": plan.atheris_payload,
                    }
                    if plan.fuzzer == "atheris" else {}
                ),
                **(
                    {"cargofuzz_target": plan.cargofuzz_target}
                    if plan.fuzzer == "cargo-fuzz" else {}
                ),
                **(
                    {"jazzer_target": plan.jazzer_target}
                    if plan.fuzzer == "jazzer" else {}
                ),
            },
        )
        save_json(out_dir / "capability_report.json", plan.capabilities.to_dict())

        logger.info(plan.summary())

        env_build = None
        if plan.env_build:
            from packages.fuzzing.env_build import env_build_for_fuzzing
            env_build = env_build_for_fuzzing(
                plan.target.path, out_dir, build=plan.env_build_consent,
                sanitizer=env_sanitizer, cmplog=env_cmplog)
            if not env_build.ok:
                raise RuntimeError(
                    f"env build failed ({env_build.reason}): "
                    f"{env_build.detail or 'see build log'}"
                )
            logger.info(
                "Env-built %d AFL-instrumented binar%s in %s%s: %s",
                len(env_build.binaries),
                "y" if len(env_build.binaries) == 1 else "ies",
                env_build.base_image,
                " (GUESSED build command)" if env_build.guessed else "",
                ", ".join(env_build.binaries),
            )

        def _discard_env_rootfs() -> None:
            """Idempotent rootfs cleanup — every exit from the section
            between a successful env build and campaign end runs
            through here (corpus generation scans the hostile source
            tree, a real interrupt window on large repos; a leaked
            rootfs is several GB in the run dir)."""
            if (env_build is None or not env_build.rootfs
                    or keep_env_rootfs):
                return
            if not env_build.rootfs.exists():
                return
            from core.atomic_fs import rmtree_hardened
            if rmtree_hardened(env_build.rootfs):
                logger.info(
                    "env rootfs removed (%s); the campaign outputs and "
                    "the read-only extracted binaries remain — re-run "
                    "the build to reproduce crashes in-image, or pass "
                    "--keep-env-rootfs to retain it",
                    env_build.rootfs,
                )
            else:
                # Only claim removal on success — leftover entries
                # (a griefed mode-0 subtree, host I/O failure) leave
                # gigabytes in the run dir, and the operator must hear
                # that, not read "removed".
                logger.warning(
                    "env rootfs NOT fully removed (%s): entries "
                    "survived cleanup — remove it manually to reclaim "
                    "the space",
                    env_build.rootfs,
                )

        # cargo-fuzz corpus convention: without an operator corpus,
        # the crate's own fuzz/corpus/<target>/ seeds win over the
        # generic generated corpus — they are the project's curated
        # inputs for exactly this target. The runner stages them
        # through the bounded, symlink-refusing corpus stager, so a
        # hostile in-repo corpus gets the same treatment as any other.
        crate_corpus_info = None
        if (corpus_dir is None and plan.fuzzer == "cargo-fuzz"
                and plan.cargofuzz_target):
            from packages.fuzzing.cargofuzz_runner import crate_corpus_dir
            crate_corpus = crate_corpus_dir(
                plan.target.path, plan.cargofuzz_target)
            if crate_corpus is not None:
                corpus_dir = crate_corpus
                crate_corpus_info = {
                    "source": "cargo_fuzz_crate_corpus",
                    "path": str(crate_corpus),
                }
                save_json(out_dir / "crate-corpus.json", crate_corpus_info)
                logger.info(
                    "Using the crate's own cargo-fuzz corpus: %s",
                    crate_corpus)

        # jazzer corpus convention: without an operator corpus, the
        # project's own <SimpleName>Inputs resources directory (the
        # jazzer JUnit seed convention) wins over the generic
        # generated corpus — same posture and same bounded,
        # symlink-refusing stager as the cargo-fuzz crate corpus.
        jazzer_corpus_info = None
        if (corpus_dir is None and plan.fuzzer == "jazzer"
                and plan.jazzer_target):
            from packages.fuzzing.jazzer_runner import project_corpus_dir
            jazzer_corpus = project_corpus_dir(
                plan.target.path, plan.jazzer_target,
                target_source=plan.jazzer_target_source)
            if jazzer_corpus is not None:
                corpus_dir = jazzer_corpus
                jazzer_corpus_info = {
                    "source": "jazzer_inputs_convention",
                    "path": str(jazzer_corpus),
                }
                save_json(out_dir / "jazzer-corpus.json",
                          jazzer_corpus_info)
                logger.info(
                    "Using the project's own Jazzer seed corpus: %s",
                    jazzer_corpus)

        try:
            corpus_dir, generated_corpus_info = self._prepare_corpus(
                plan,
                out_dir=out_dir,
                corpus_dir=corpus_dir,
                source_context_dir=source_context_dir,
                seed_profile=seed_profile,
            )
        except BaseException:
            _discard_env_rootfs()
            raise

        # Optional pre-fuzz: binary-level adversarial analysis via radare2.
        # Mirrors what /understand --map does for source-level targets.
        if binary_understand and plan.target.kind in _BINARY_UNDERSTAND_KINDS:
            if not (plan.capabilities.radare2 and plan.capabilities.has_r2pipe):
                from packages.binary_analysis.radare2_understand import missing_parts_message
                self._binary_analysis_missing(missing_parts_message({
                    "r2_bin": plan.capabilities.radare2,
                    "has_r2pipe": plan.capabilities.has_r2pipe,
                }))
            else:
                try:
                    from packages.binary_analysis import analyse_blackbox_binary
                    from packages.binary_analysis.pipeline import missing_static_analysis
                    decompiler = "r2ghidra" if plan.capabilities.has_r2ghidra else "pdc"
                    logger.info("=" * 70)
                    logger.info("BINARY CONTEXT ANALYSIS (radare2)")
                    logger.info("=" * 70)
                    logger.info("radare2: %s", plan.capabilities.radare2)
                    logger.info("decompiler: %s", decompiler)
                    logger.info("output: %s", out_dir / 'binary-context-map.json')
                    binary_result = analyse_blackbox_binary(
                        plan.target.path,
                        out_dir=out_dir,
                        llm=self.llm,
                    )
                    missing = missing_static_analysis(binary_result)
                    if missing:
                        self._binary_analysis_missing(missing)
                    else:
                        logger.info(
                            "binary evidence map written: %s entry point candidates, %s sinks, %s candidate flows", len(binary_result.context_map.get('entry_points', [])), len(binary_result.context_map.get('sink_details', [])), len(binary_result.context_map.get('candidate_flows', []))
                        )
                except Exception as e:  # noqa: BLE001 — non-fatal
                    self._binary_analysis_missing(f"{type(e).__name__}: {e}")

        if plan.fuzzer == "afl":
            try:
                result = self._run_afl(
                    plan, out_dir, duration_seconds, corpus_dir, dict_path,
                    env_build=env_build, env_target=env_target,
                    afl_binary_mode=afl_binary_mode)
            finally:
                _discard_env_rootfs()
            if env_build is not None:
                result["env_build"] = {
                    "base_image": env_build.base_image,
                    "build_command": env_build.command,
                    "build_command_source": env_build.command_source,
                    "guessed_build_command": env_build.guessed,
                    "binaries": env_build.binaries,
                    "sanitizer": getattr(env_build, "sanitizer", ""),
                    "cmplog": bool(getattr(env_build, "cmplog_binaries",
                                           {})),
                }
        elif plan.fuzzer == "libfuzzer":
            result = self._run_libfuzzer(plan, out_dir, duration_seconds, corpus_dir, dict_path)
        elif plan.fuzzer == "atheris":
            result = self._run_atheris(plan, out_dir, duration_seconds, corpus_dir, dict_path)
        elif plan.fuzzer == "cargo-fuzz":
            result = self._run_cargofuzz(plan, out_dir, duration_seconds, corpus_dir, dict_path)
        elif plan.fuzzer == "jazzer":
            result = self._run_jazzer(plan, out_dir, duration_seconds, corpus_dir, dict_path)
        else:
            msg = f"Fuzzer '{plan.fuzzer}' not yet wired into orchestrator."
            raise RuntimeError(msg)
        if generated_corpus_info:
            result["generated_corpus"] = generated_corpus_info
        if crate_corpus_info:
            result["crate_corpus"] = crate_corpus_info
        if jazzer_corpus_info:
            result["jazzer_corpus"] = jazzer_corpus_info
        if binary_understand and plan.target.kind in _BINARY_UNDERSTAND_KINDS:
            try:
                from packages.binary_analysis import append_fuzz_evidence_to_run

                bundle = append_fuzz_evidence_to_run(
                    plan.target.path,
                    out_dir=out_dir,
                    fuzz_dir=out_dir,
                )
                if bundle is not None:
                    logger.info(
                        "binary graph updated with fuzz evidence: %s crash witnesses", len(bundle.crashes)
                    )
            except Exception as e:  # noqa: BLE001 — non-fatal
                logger.warning("Binary fuzz evidence append failed (non-fatal): %s", e)

        # Fuzz → audit coverage bridge: when the target carries gcov
        # instrumentation, replay the corpus and emit per-function
        # coverage-fuzz.json for /audit's priority scorer and review
        # context. Degrades silently on uninstrumented targets.
        # atheris campaigns skip it: the bridge replays a native
        # binary; a Python coverage lane is a later phase. cargo-fuzz
        # campaigns skip it too: the built fuzz target carries sancov
        # instrumentation, not gcov, and the plan target is the crate
        # directory — a Rust coverage lane is a later phase. jazzer
        # campaigns skip it the same way: JVM coverage is JaCoCo, not
        # gcov, and the plan target is the project directory — a JVM
        # coverage lane is a later phase.
        if plan.fuzzer in ("atheris", "cargo-fuzz", "jazzer"):
            self._persist_graph_evidence(plan, out_dir, result)
            return result
        try:
            from packages.fuzzing.coverage_bridge import emit_fuzz_coverage

            iterations = self._iterations_from_stats(
                result.get("stats") or {})
            harness = str(result.get("fuzzer") or "afl")
            cov_path = emit_fuzz_coverage(
                out_dir,
                binary=plan.target.path,
                source_root=source_context_dir,
                input_mode=result.get("input_mode", "file"),
                iterations=iterations,
                crashes=int(result.get("crashes") or 0),
                harness=harness,
            )
            if cov_path is None:
                # Uninstrumented binary target: map PC traces
                # (drcov/sancov, when the campaign or operator
                # produced any) onto the binary checklist instead.
                from packages.fuzzing.coverage_bridge import (
                    emit_binary_fuzz_coverage,
                )
                cov_path = emit_binary_fuzz_coverage(
                    out_dir,
                    binary=plan.target.path,
                    iterations=iterations,
                    crashes=int(result.get("crashes") or 0),
                    harness=harness,
                )
            if cov_path is not None:
                result["fuzz_coverage"] = str(cov_path)
        except Exception as e:  # noqa: BLE001 — bridge is best-effort
            logger.warning("Fuzz coverage bridge failed (non-fatal): %s", e)
        self._persist_graph_evidence(plan, out_dir, result)
        return result

    @staticmethod
    def _persist_graph_evidence(plan, out_dir, result):
        try:
            from core.understand_graph import ingest_fuzz_evidence
            save_json(out_dir / "fuzzing-result.json", result)
            ingest_fuzz_evidence(out_dir, str(plan.target.path), result=result)
        except Exception:  # noqa: BLE001 — never turn a completed campaign into failure
            logger.warning("fuzz graph enrichment skipped", exc_info=True)

    @staticmethod
    def _iterations_from_stats(stats: dict[str, Any]) -> int:
        """Campaign execution count from either runner's stats dict.

        'execs_done' is AFL's key; 'total_executions' is the libFuzzer
        stats field — without it every libFuzzer campaign reported
        iterations=0 to the audit's priority derating.
        """
        for k in ("execs_done", "total_executions", "total_execs",
                  "executions"):
            try:
                iterations = int(stats.get(k) or 0)
            except (TypeError, ValueError):
                iterations = 0
            if iterations:
                return iterations
        return 0

    def _prepare_corpus(
        self,
        plan: CampaignPlan,
        *,
        out_dir: Path,
        corpus_dir: Path | None,
        source_context_dir: Path | None,
        seed_profile: str = "default",
    ) -> tuple[Path | None, dict[str, Any] | None]:
        """Generate or materialise a seed corpus when the caller did not provide one."""
        if corpus_dir is not None:
            return corpus_dir, None
        try:
            from packages.autonomous import CorpusGenerator

            generated_dir = out_dir / "generated-corpus"
            context_dir = source_context_dir or plan.target.path.parent
            generator = CorpusGenerator(
                plan.target.path,
                source_dir=context_dir,
            )
        except Exception as e:  # noqa: BLE001 — falls back to builtin
            logger.warning("Autonomous corpus generator unavailable: %s", e)
            return self._prepare_builtin_corpus(out_dir, seed_profile)

        try:
            seeds = generator.generate_autonomous_corpus(generated_dir, max_seeds=64)
        except Exception as e:  # noqa: BLE001 — falls back to builtin
            logger.warning("Autonomous corpus generation failed: %s", e)
            return self._prepare_builtin_corpus(out_dir, seed_profile)
        if seeds <= 0:
            return self._prepare_builtin_corpus(out_dir, seed_profile)

        info = {
            "source": "autonomous",
            "path": str(generated_dir),
            "seeds": seeds,
            "source_context_dir": str(context_dir),
            "commands_detected": sorted(generator.detected_commands.keys()),
            "formats_detected": sorted(generator.detected_formats),
        }
        save_json(out_dir / "generated-corpus.json", info)
        logger.info("Generated agentic fuzz corpus: %s seeds at %s", seeds, generated_dir)
        return generated_dir, info

    def _prepare_builtin_corpus(
        self,
        out_dir: Path,
        seed_profile: str = "default",
    ) -> tuple[Path, dict[str, Any]]:
        """Materialise RAPTOR's checked-in baseline corpus for this campaign."""
        from core.security.log_sanitisation import sanitise_for_terminal
        from packages.fuzzing.seed_corpus import prepare_builtin_seed_corpus
        from packages.fuzzing.smt_seed import ensure_real_seed_dir

        seed_dir = out_dir / "seed-corpus"
        # Name containment before any write: the run dir is reused and
        # was writable by a previous campaign's sandboxed target; a
        # symlink planted at this predictable name would receive the
        # whole seed corpus and the manifest os.replace.
        refusal = ensure_real_seed_dir(seed_dir)
        if refusal is not None:
            msg = (
                f"refusing seed corpus dir "
                f"{sanitise_for_terminal(str(seed_dir))}: "
                f"{sanitise_for_terminal(refusal, max_len=200)}"
            )
            raise RuntimeError(msg)
        manifest = prepare_builtin_seed_corpus(seed_dir, profile=seed_profile)
        info = {
            "source": "raptor_builtin_seed_corpus",
            "profile": seed_profile,
            "path": str(seed_dir),
            "seeds": manifest["seed_count"],
            "manifest": str(seed_dir / "manifest.json"),
        }
        save_json(out_dir / "seed-corpus.json", info)
        logger.info(
            "Using RAPTOR built-in seed corpus: %s seeds at %s", manifest['seed_count'], seed_dir
        )
        return seed_dir, info

    def _run_afl(
        self,
        plan: CampaignPlan,
        out_dir: Path,
        duration_seconds: int,
        corpus_dir: Path | None,
        dict_path: Path | None,
        env_build=None,
        env_target: str | None = None,
        afl_binary_mode: str = "auto",
    ) -> dict[str, Any]:
        from packages.fuzzing.afl_runner import AFLRunner
        from packages.fuzzing.telemetry import FuzzingTelemetry

        afl_out = out_dir / "afl"
        if env_build is not None:
            rel = self._pick_env_binary(env_build, env_target)
            extra_flags: list[str] = []
            if getattr(env_build, "sanitizer", "") == "asan":
                # ASAN shadow mappings blow AFL's default memory limit
                extra_flags += ["-m", "none"]
            runner = AFLRunner(
                binary_path=env_build.rootfs / "src" / rel,
                corpus_dir=corpus_dir,
                output_dir=afl_out,
                dict_path=dict_path,
                check_sanitizers=True,
                use_showmap=True,
                sandbox_rootfs=env_build.rootfs,
                binary_in_rootfs=env_build.binaries[rel],
                afl_fuzz_path=env_build.afl_fuzz,
                cmplog_in_rootfs=getattr(env_build, "cmplog_binaries",
                                         {}).get(rel),
                extra_afl_flags=extra_flags or None,
                binary_only_mode=afl_binary_mode,
            )
            telemetry_target = f"{plan.target.path} :: {rel} (env-built)"
        else:
            runner = AFLRunner(
                binary_path=plan.target.path,
                corpus_dir=corpus_dir,
                output_dir=afl_out,
                dict_path=dict_path,
                check_sanitizers=True,
                use_showmap=True,
                binary_only_mode=afl_binary_mode,
            )
            telemetry_target = str(plan.target.path)
        runner.telemetry = FuzzingTelemetry(  # type: ignore[assignment]
            out_dir=out_dir,
            fuzzer="afl++",
            target=telemetry_target,
        )
        runner.telemetry.start()  # type: ignore[attr-defined]
        try:
            crashes, crashes_dir = runner.run_fuzzing(duration=duration_seconds)
        finally:
            runner.telemetry.stop()  # type: ignore[attr-defined]
        return {
            "fuzzer": "afl",
            "campaign_failed": bool(getattr(runner, "campaign_failed",
                                            False)),
            "crashes": crashes,
            # None (not "None") when the campaign produced no crashes
            # and AFL never created a crashes directory — downstream
            # consumers (_resolve_crashes_dir, raptor_agentic) treat
            # falsy as "no crashes dir".
            "crashes_dir": str(crashes_dir) if crashes_dir else None,
            "crash_inputs_left_out": list(getattr(runner, "crash_inputs_left_out", ())),
            "stats": runner.get_stats(),
            "input_mode": getattr(runner, "input_mode", "file"),
            "telemetry": str(out_dir / "fuzz-summary.json"),
            "events": str(out_dir / "fuzz-events.jsonl"),
        }

    @staticmethod
    def _pick_env_binary(env_build, env_target: str | None) -> str:
        """Choose which env-built binary to fuzz.

        Explicit ``env_target`` (repo-relative) wins; otherwise the
        single artifact; otherwise the sorted-first with the full list
        logged so the operator can re-run with an explicit choice.
        """
        rels = sorted(env_build.binaries)
        if env_target:
            if env_target not in env_build.binaries:
                raise RuntimeError(
                    f"--env-target {env_target!r} is not among the "
                    f"built binaries: {', '.join(rels)}"
                )
            return env_target
        if len(rels) > 1:
            logger.warning(
                "build produced %d binaries; fuzzing %s — pass "
                "--env-target <name> to pick another (%s)",
                len(rels), rels[0], ", ".join(rels),
            )
        return rels[0]

    def _run_libfuzzer(
        self,
        plan: CampaignPlan,
        out_dir: Path,
        duration_seconds: int,
        corpus_dir: Path | None,
        dict_path: Path | None,
    ) -> dict[str, Any]:
        from packages.fuzzing.libfuzzer_runner import LibFuzzerRunner
        from packages.fuzzing.telemetry import FuzzingTelemetry

        runner = LibFuzzerRunner(
            harness_path=plan.target.path,
            corpus_dir=corpus_dir,
            output_dir=out_dir / "libfuzzer",
            dict_path=dict_path,
            max_total_time=duration_seconds,
        )
        telemetry = FuzzingTelemetry(
            out_dir=out_dir,
            fuzzer="libfuzzer",
            target=str(plan.target.path),
        )
        telemetry.start()
        try:
            # Pass telemetry to the runner so it can stream live progress
            # rather than dumping everything at the end.
            result = runner.run(telemetry=telemetry)
            # Final consolidation in case the streamed parse missed anything
            telemetry.update_stats(
                total_executions=result.stats.total_executions,
                executions_per_second=result.stats.executions_per_second,
                coverage_features=result.stats.coverage_features,
                corpus_size=result.stats.corpus_size,
            )
        finally:
            telemetry.stop()
        return {
            "fuzzer": "libfuzzer",
            # Same verdict key the AFL path reports — a harness that
            # died at startup is a failed campaign, not a clean
            # zero-findings one.
            "campaign_failed": result.campaign_failed,
            "crashes": len(result.crashes),
            "timeouts": len(result.timeouts),
            "oom_events": len(result.oom_inputs),
            "leaks": len(result.leak_inputs),
            "crashes_dir": str(runner.crashes_dir),
            "stats": result.stats.__dict__,
            "telemetry": str(out_dir / "fuzz-summary.json"),
            "events": str(out_dir / "fuzz-events.jsonl"),
        }

    def _run_atheris(
        self,
        plan: CampaignPlan,
        out_dir: Path,
        duration_seconds: int,
        corpus_dir: Path | None,
        dict_path: Path | None,
    ) -> dict[str, Any]:
        from packages.fuzzing.atheris_runner import AtherisRunner
        from packages.fuzzing.telemetry import FuzzingTelemetry

        harness = plan.atheris_harness
        if harness is None:
            if not plan.atheris_entry:
                msg = ("atheris plan carries neither a harness nor an "
                       "entry point — plan() should have blocked")
                raise RuntimeError(msg)
            from packages.fuzzing.atheris_harness import (
                AtherisHarnessSpec,
                write_atheris_harness,
            )
            spec = AtherisHarnessSpec(
                entry=plan.atheris_entry, payload=plan.atheris_payload,
            )
            harness = write_atheris_harness(spec, out_dir / "atheris-harness")

        target_dir = (
            plan.target.path if plan.target.path.is_dir()
            else plan.target.path.parent
        )
        runner = AtherisRunner(
            harness,
            target_dir=target_dir,
            corpus_dir=corpus_dir,
            output_dir=out_dir / "atheris",
            dict_path=dict_path,
            max_total_time=duration_seconds,
        )
        telemetry = FuzzingTelemetry(
            out_dir=out_dir,
            fuzzer="atheris",
            target=str(plan.target.path),
        )
        telemetry.start()
        try:
            result = runner.run(telemetry=telemetry)
            telemetry.update_stats(
                total_executions=result.stats.total_executions,
                executions_per_second=result.stats.executions_per_second,
                coverage_features=result.stats.coverage_features,
                corpus_size=result.stats.corpus_size,
            )
        finally:
            telemetry.stop()

        recorded = (self._record_atheris_witnesses(out_dir, harness, result)  # type: ignore[arg-type]
                    if self._record_witnesses else 0)

        return {
            "fuzzer": "atheris",
            "campaign_failed": result.campaign_failed,
            "crashes": len(result.crashes),
            "timeouts": len(result.timeouts),
            "oom_events": len(result.oom_inputs),
            "leaks": len(result.leak_inputs),
            "crashes_dir": str(runner.crashes_dir),
            "harness": str(harness),
            "python_exception": (
                result.python_exception.to_dict()  # type: ignore[attr-defined]
                if result.python_exception else None  # type: ignore[attr-defined]
            ),
            "crash_records": (
                str(runner.output_dir / "atheris-crashes.json")
                if result.crash_records else None  # type: ignore[attr-defined]
            ),
            "witnesses_recorded": recorded,
            "stats": result.stats.__dict__,
            "telemetry": str(out_dir / "fuzz-summary.json"),
            "events": str(out_dir / "fuzz-events.jsonl"),
        }

    @staticmethod
    def _record_atheris_witnesses(out_dir: Path, harness: Path,
                                  result: AtherisResult) -> int:
        """Record each atheris crash artifact as a canonical Witness.

        Same store path (``<out>/witnesses``) and best-effort posture
        as the AFL path in raptor_fuzzing: the crashes stay on disk in
        their artifact form even when the canonical write fails, and
        ``raptor-verified-outcomes`` picks the records up from here.
        """
        if not result.crashes:
            return 0
        try:
            from core.witness import WitnessStore
            from packages.fuzzing.witness_adapter import (
                witness_from_atheris_artifact,
            )
            store = WitnessStore(out_dir / "witnesses")
        except Exception as e:  # noqa: BLE001 — best-effort
            logger.warning(
                "Witness-store setup failed: %s: %s; continuing without "
                "canonical Witness records", type(e).__name__, e,
            )
            return 0
        recorded = 0
        for artifact in result.crashes:
            try:
                witness, data = witness_from_atheris_artifact(
                    artifact,
                    exception=result.python_exception,
                    harness_path=harness,
                )
                store.put(witness, data)
                recorded += 1
            except Exception as e:  # noqa: BLE001 — best-effort
                logger.warning(
                    "failed to record witness for crash %s: %s: %s",
                    artifact.name, type(e).__name__, e,
                )
        if recorded:
            logger.info(
                "Recorded %d/%d atheris crashes as Witnesses → %s",
                recorded, len(result.crashes), out_dir / "witnesses",
            )
        return recorded

    def _run_cargofuzz(
        self,
        plan: CampaignPlan,
        out_dir: Path,
        duration_seconds: int,
        corpus_dir: Path | None,
        dict_path: Path | None,
    ) -> dict[str, Any]:
        from packages.fuzzing.cargofuzz_runner import CargoFuzzRunner
        from packages.fuzzing.telemetry import FuzzingTelemetry

        if not plan.cargofuzz_target:
            msg = ("cargo-fuzz plan carries no fuzz target — plan() "
                   "should have blocked")
            raise RuntimeError(msg)
        runner = CargoFuzzRunner(
            plan.target.path,
            plan.cargofuzz_target,
            corpus_dir=corpus_dir,
            output_dir=out_dir / "cargofuzz",
            dict_path=dict_path,
            max_total_time=duration_seconds,
        )
        telemetry = FuzzingTelemetry(
            out_dir=out_dir,
            fuzzer="cargo-fuzz",
            target=str(plan.target.path),
        )
        telemetry.start()
        try:
            result = runner.run(telemetry=telemetry)
            telemetry.update_stats(
                total_executions=result.stats.total_executions,
                executions_per_second=result.stats.executions_per_second,
                coverage_features=result.stats.coverage_features,
                corpus_size=result.stats.corpus_size,
            )
        finally:
            telemetry.stop()

        recorded = (self._record_cargofuzz_witnesses(out_dir, result)
                    if self._record_witnesses else 0)

        return {
            "fuzzer": "cargo-fuzz",
            "campaign_failed": result.campaign_failed,
            "crashes": len(result.crashes),
            "timeouts": len(result.timeouts),
            "oom_events": len(result.oom_inputs),
            "leaks": len(result.leak_inputs),
            "crashes_dir": str(runner.crashes_dir),
            "fuzz_target": plan.cargofuzz_target,
            "binary": result.built_binary,
            "sanitizer": runner.sanitizer,
            "rust_panic": (
                result.rust_panic.to_dict()
                if result.rust_panic else None
            ),
            "crash_records": (
                str(runner.output_dir / "cargofuzz-crashes.json")
                if result.crash_records else None
            ),
            "witnesses_recorded": recorded,
            "stats": result.stats.__dict__,
            "telemetry": str(out_dir / "fuzz-summary.json"),
            "events": str(out_dir / "fuzz-events.jsonl"),
        }

    @staticmethod
    def _record_cargofuzz_witnesses(out_dir: Path,
                                    result: CargoFuzzResult) -> int:
        """Record each cargo-fuzz crash artifact as a canonical Witness.

        Same store path (``<out>/witnesses``) and best-effort posture
        as the AFL and atheris paths: the crashes stay on disk in
        their artifact form even when the canonical write fails, and
        ``raptor-verified-outcomes`` picks the records up from here.
        """
        if not result.crashes:
            return 0
        try:
            from core.witness import WitnessStore
            from packages.fuzzing.witness_adapter import (
                witness_from_cargofuzz_artifact,
            )
            store = WitnessStore(out_dir / "witnesses")
        except Exception as e:  # noqa: BLE001 — best-effort
            logger.warning(
                "Witness-store setup failed: %s: %s; continuing without "
                "canonical Witness records", type(e).__name__, e,
            )
            return 0
        binary = Path(result.built_binary) if result.built_binary else None
        recorded = 0
        for artifact in result.crashes:
            try:
                witness, data = witness_from_cargofuzz_artifact(
                    artifact,
                    panic=result.rust_panic,
                    binary_path=binary,
                )
                store.put(witness, data)
                recorded += 1
            except Exception as e:  # noqa: BLE001 — best-effort
                logger.warning(
                    "failed to record witness for crash %s: %s: %s",
                    artifact.name, type(e).__name__, e,
                )
        if recorded:
            logger.info(
                "Recorded %d/%d cargo-fuzz crashes as Witnesses → %s",
                recorded, len(result.crashes), out_dir / "witnesses",
            )
        return recorded

    def _run_jazzer(
        self,
        plan: CampaignPlan,
        out_dir: Path,
        duration_seconds: int,
        corpus_dir: Path | None,
        dict_path: Path | None,
    ) -> dict[str, Any]:
        from packages.fuzzing.jazzer_runner import JazzerRunner
        from packages.fuzzing.telemetry import FuzzingTelemetry

        if not plan.jazzer_target:
            msg = ("jazzer plan carries no target class — plan() "
                   "should have blocked")
            raise RuntimeError(msg)
        runner = JazzerRunner(
            plan.target.path,
            plan.jazzer_target,
            target_source=plan.jazzer_target_source,
            corpus_dir=corpus_dir,
            output_dir=out_dir / "jazzer",
            dict_path=dict_path,
            max_total_time=duration_seconds,
        )
        telemetry = FuzzingTelemetry(
            out_dir=out_dir,
            fuzzer="jazzer",
            target=str(plan.target.path),
        )
        telemetry.start()
        try:
            result = runner.run(telemetry=telemetry)
            telemetry.update_stats(
                total_executions=result.stats.total_executions,
                executions_per_second=result.stats.executions_per_second,
                coverage_features=result.stats.coverage_features,
                corpus_size=result.stats.corpus_size,
            )
        finally:
            telemetry.stop()

        recorded = (self._record_jazzer_witnesses(
            out_dir, result, plan.jazzer_target_source)
            if self._record_witnesses else 0)

        return {
            "fuzzer": "jazzer",
            "campaign_failed": result.campaign_failed,
            "crashes": len(result.crashes),
            "timeouts": len(result.timeouts),
            "oom_events": len(result.oom_inputs),
            "leaks": len(result.leak_inputs),
            "crashes_dir": str(runner.crashes_dir),
            "fuzz_target": plan.jazzer_target,
            "build_tool": runner.build_tool,
            "java_exception": (
                result.java_exception.to_dict()
                if result.java_exception else None
            ),
            "crash_records": (
                str(runner.output_dir / "jazzer-crashes.json")
                if result.crash_records else None
            ),
            "witnesses_recorded": recorded,
            "stats": result.stats.__dict__,
            "telemetry": str(out_dir / "fuzz-summary.json"),
            "events": str(out_dir / "fuzz-events.jsonl"),
        }

    @staticmethod
    def _record_jazzer_witnesses(
        out_dir: Path,
        result: JazzerResult,
        harness_source: Path | None,
    ) -> int:
        """Record each jazzer crash artifact as a canonical Witness.

        Same store path (``<out>/witnesses``) and best-effort posture
        as the AFL, atheris, and cargo-fuzz paths: the crashes stay on
        disk in their artifact form even when the canonical write
        fails, and ``raptor-verified-outcomes`` picks the records up
        from here.
        """
        if not result.crashes:
            return 0
        try:
            from core.witness import WitnessStore
            from packages.fuzzing.witness_adapter import (
                witness_from_jazzer_artifact,
            )
            store = WitnessStore(out_dir / "witnesses")
        except Exception as e:  # noqa: BLE001 — best-effort
            logger.warning(
                "Witness-store setup failed: %s: %s; continuing without "
                "canonical Witness records", type(e).__name__, e,
            )
            return 0
        recorded = 0
        for artifact in result.crashes:
            try:
                witness, data = witness_from_jazzer_artifact(
                    artifact,
                    exception=result.java_exception,
                    harness_path=harness_source,
                )
                store.put(witness, data)
                recorded += 1
            except Exception as e:  # noqa: BLE001 — best-effort
                logger.warning(
                    "failed to record witness for crash %s: %s: %s",
                    artifact.name, type(e).__name__, e,
                )
        if recorded:
            logger.info(
                "Recorded %d/%d jazzer crashes as Witnesses → %s",
                recorded, len(result.crashes), out_dir / "witnesses",
            )
        return recorded
