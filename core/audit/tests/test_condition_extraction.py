"""Tests for core.audit.condition_extraction — multi-language guard extraction."""

from __future__ import annotations

import pytest
try:
    import tree_sitter  # noqa: F401
    _HAS_TS = True
except ImportError:
    _HAS_TS = False
pytestmark = pytest.mark.skipif(not _HAS_TS, reason="tree-sitter not installed")

from core.audit.condition_extraction import (  # noqa: E402
    GuardCondition,
    SinkGuard,
    extract_guards_for_files,
    extract_sink_guards,
    _language_for_file,
)
from core.testing.treesitter import requires_ts  # noqa: E402


# ---------------------------------------------------------------------------
# Language detection
# ---------------------------------------------------------------------------


class TestLanguageForFile:
    def test_python(self):
        assert _language_for_file("src/main.py") == "python"

    def test_c(self):
        assert _language_for_file("src/auth.c") == "c"
        assert _language_for_file("include/auth.h") == "c"

    def test_cpp(self):
        assert _language_for_file("src/main.cpp") == "cpp"
        assert _language_for_file("src/main.cc") == "cpp"

    def test_go(self):
        assert _language_for_file("cmd/server.go") == "go"

    def test_rust(self):
        assert _language_for_file("src/main.rs") == "rust"

    def test_java(self):
        assert _language_for_file("src/Main.java") == "java"

    def test_javascript(self):
        assert _language_for_file("src/app.js") == "javascript"

    def test_typescript(self):
        assert _language_for_file("src/app.ts") == "typescript"
        assert _language_for_file("src/App.tsx") == "tsx"

    def test_ruby(self):
        assert _language_for_file("app/models/user.rb") == "ruby"

    def test_php(self):
        assert _language_for_file("src/Controller.php") == "php"

    def test_kotlin(self):
        assert _language_for_file("src/Main.kt") == "kotlin"
        assert _language_for_file("build.gradle.kts") == "kotlin"

    def test_swift(self):
        assert _language_for_file("Sources/App/main.swift") == "swift"

    def test_csharp(self):
        assert _language_for_file("src/Program.cs") == "csharp"

    def test_unknown(self):
        assert _language_for_file("Makefile") is None
        assert _language_for_file("data.json") is None


# ---------------------------------------------------------------------------
# Python extraction via tree-sitter
# ---------------------------------------------------------------------------


class TestPythonExtraction:
    """Python guard extraction via tree-sitter layer."""

    SINKS = frozenset({"system", "eval", "exec", "open"})

    def test_unconditional_sink(self):
        source = """\
def run_command(cmd):
    os.system(cmd)
"""
        guards = extract_sink_guards(source, "cmd.py", sink_names=self.SINKS)
        assert len(guards) == 1
        sg = guards[0]
        assert sg.unconditional is True
        assert sg.sink_function == "run_command"
        assert sg.sink_api == "system"
        assert sg.guards == []
        assert sg.priority_score == 1.0

    def test_single_if_guard(self):
        source = """\
def run_command(cmd, user):
    if user.is_admin:
        os.system(cmd)
"""
        guards = extract_sink_guards(source, "cmd.py", sink_names=self.SINKS)
        assert len(guards) == 1
        sg = guards[0]
        assert sg.unconditional is False
        assert len(sg.guards) == 1
        g = sg.guards[0]
        assert "is_admin" in g.text
        assert g.polarity == "required"
        assert g.category == "auth"

    def test_nested_guards(self):
        source = """\
def run_command(cmd, user, config):
    if user.is_authenticated:
        if config.allow_exec:
            os.system(cmd)
"""
        guards = extract_sink_guards(source, "cmd.py", sink_names=self.SINKS)
        assert len(guards) == 1
        sg = guards[0]
        assert len(sg.guards) == 2
        categories = {g.category for g in sg.guards}
        assert "auth" in categories
        assert "config" in categories

    def test_early_return_guard(self):
        source = """\
def run_command(cmd, user):
    if not user.is_admin:
        return
    os.system(cmd)
"""
        guards = extract_sink_guards(source, "cmd.py", sink_names=self.SINKS)
        assert len(guards) == 1
        sg = guards[0]
        assert len(sg.guards) == 1
        g = sg.guards[0]
        assert g.polarity == "negated_guard"

    def test_else_branch(self):
        source = """\
def process(data, flag):
    if flag:
        safe_process(data)
    else:
        eval(data)
"""
        guards = extract_sink_guards(source, "proc.py", sink_names=self.SINKS)
        assert len(guards) == 1
        sg = guards[0]
        assert len(sg.guards) == 1
        assert sg.guards[0].polarity == "excluded"

    def test_bounds_guard(self):
        source = """\
def copy_data(buf, src, n):
    if len(src) < MAX_SIZE:
        open(buf)
"""
        guards = extract_sink_guards(source, "buf.py", sink_names=self.SINKS)
        assert len(guards) == 1
        sg = guards[0]
        assert len(sg.guards) == 1
        assert sg.guards[0].category == "bounds"

    def test_multiple_sinks_same_function(self):
        source = """\
def dangerous(cmd, data):
    os.system(cmd)
    eval(data)
"""
        guards = extract_sink_guards(source, "multi.py", sink_names=self.SINKS)
        assert len(guards) == 2
        apis = {sg.sink_api for sg in guards}
        assert "system" in apis
        assert "eval" in apis

    def test_sink_lines_mode(self):
        source = """\
def process(cmd):
    if check_auth():
        result = os.system(cmd)
    return result
"""
        guards = extract_sink_guards(
            source, "cmd.py", sink_lines=[3],
        )
        assert len(guards) == 1
        sg = guards[0]
        assert sg.sink_line == 3

    def test_no_sinks_found(self):
        source = """\
def safe_function(x):
    return x + 1
"""
        guards = extract_sink_guards(source, "safe.py", sink_names=self.SINKS)
        assert guards == []


# ---------------------------------------------------------------------------
# C extraction via tree-sitter
# ---------------------------------------------------------------------------


@requires_ts("c")
class TestCExtraction:
    """C guard extraction via tree-sitter layer."""

    SINKS = frozenset({"system", "execve", "memcpy", "strcpy", "sprintf"})

    def test_unconditional_c_sink(self):
        source = """\
void run(char *cmd) {
    system(cmd);
}
"""
        guards = extract_sink_guards(source, "cmd.c", sink_names=self.SINKS)
        assert len(guards) == 1
        assert guards[0].unconditional is True
        assert guards[0].sink_function == "run"

    def test_null_guard_c(self):
        source = """\
void copy(char *dst, char *src) {
    if (src != NULL) {
        strcpy(dst, src);
    }
}
"""
        guards = extract_sink_guards(source, "str.c", sink_names=self.SINKS)
        assert len(guards) == 1
        sg = guards[0]
        assert len(sg.guards) == 1
        assert sg.guards[0].category == "null"
        assert sg.guards[0].polarity == "required"

    def test_bounds_guard_c(self):
        source = """\
void safe_copy(char *dst, const char *src, size_t n) {
    if (n < sizeof(dst)) {
        memcpy(dst, src, n);
    }
}
"""
        guards = extract_sink_guards(source, "mem.c", sink_names=self.SINKS)
        assert len(guards) == 1
        sg = guards[0]
        assert len(sg.guards) == 1
        assert sg.guards[0].category == "bounds"

    def test_early_return_guard_c(self):
        source = """\
int exec_cmd(const char *cmd, int privileged) {
    if (!privileged)
        return -1;
    return system(cmd);
}
"""
        guards = extract_sink_guards(source, "exec.c", sink_names=self.SINKS)
        assert len(guards) == 1
        sg = guards[0]
        assert len(sg.guards) == 1
        assert sg.guards[0].polarity == "negated_guard"

    def test_nested_c_guards(self):
        source = """\
void process(request_t *req) {
    if (req->authenticated) {
        if (req->payload_len < MAX_PAYLOAD) {
            memcpy(buffer, req->payload, req->payload_len);
        }
    }
}
"""
        guards = extract_sink_guards(source, "proc.c", sink_names=self.SINKS)
        assert len(guards) == 1
        sg = guards[0]
        assert len(sg.guards) == 2


# ---------------------------------------------------------------------------
# Go extraction via tree-sitter
# ---------------------------------------------------------------------------


@requires_ts("go")
class TestGoExtraction:
    """Go guard extraction via tree-sitter layer."""

    SINKS = frozenset({"Command", "exec.Command"})

    def test_go_error_guard(self):
        source = """\
package main

import "os/exec"  # noqa: E402

func runCmd(cmd string, authorized bool) error {
    if !authorized {
        return fmt.Errorf("not authorized")
    }
    exec.Command("sh", "-c", cmd).Run()
    return nil
}
"""
        guards = extract_sink_guards(source, "cmd.go", sink_names=self.SINKS)
        assert len(guards) >= 1
        sg = guards[0]
        assert sg.sink_function == "runCmd"
        assert len(sg.guards) >= 1


@requires_ts("kotlin")
class TestKotlinExtraction:
    """Kotlin guard extraction via tree-sitter layer.

    Fixtures deliberately hardcode target-like names (execCommand) —
    they simulate targets, so the vocabulary policy does not apply.
    """

    SINKS = frozenset({"execCommand"})

    def test_unconditional_sink(self):
        source = """\
class Runner {
    fun run(cmd: String) {
        execCommand(cmd)
    }
}
"""
        guards = extract_sink_guards(
            source, "Runner.kt", sink_names=self.SINKS)
        assert len(guards) == 1
        sg = guards[0]
        assert sg.unconditional is True
        assert sg.sink_function == "run"

    def test_if_guard(self):
        source = """\
class Runner {
    fun run(cmd: String, user: User) {
        if (user.isAuthenticated) {
            execCommand(cmd)
        }
    }
}
"""
        guards = extract_sink_guards(
            source, "Runner.kt", sink_names=self.SINKS)
        assert len(guards) == 1
        sg = guards[0]
        assert sg.unconditional is False
        assert len(sg.guards) == 1
        g = sg.guards[0]
        assert "isAuthenticated" in g.text
        assert g.polarity == "required"
        assert g.category == "auth"

    def test_early_return_guard(self):
        source = """\
class Runner {
    fun run(cmd: String, user: User) {
        if (!user.isAdmin) return
        execCommand(cmd)
    }
}
"""
        guards = extract_sink_guards(
            source, "Runner.kt", sink_names=self.SINKS)
        assert len(guards) == 1
        sg = guards[0]
        assert len(sg.guards) == 1
        assert sg.guards[0].polarity == "negated_guard"


@requires_ts("swift")
class TestSwiftExtraction:
    """Swift guard extraction via tree-sitter layer.

    Fixtures deliberately hardcode target-like names (execCommand) —
    they simulate targets, so the vocabulary policy does not apply.
    """

    SINKS = frozenset({"execCommand"})

    def test_unconditional_sink(self):
        source = """\
class Runner {
    func run(cmd: String) {
        execCommand(cmd)
    }
}
"""
        guards = extract_sink_guards(
            source, "Runner.swift", sink_names=self.SINKS)
        assert len(guards) == 1
        sg = guards[0]
        assert sg.unconditional is True
        assert sg.sink_function == "run"

    def test_if_guard(self):
        source = """\
class Runner {
    func run(cmd: String, user: User) {
        if user.isAuthenticated {
            execCommand(cmd)
        }
    }
}
"""
        guards = extract_sink_guards(
            source, "Runner.swift", sink_names=self.SINKS)
        assert len(guards) == 1
        sg = guards[0]
        assert sg.unconditional is False
        assert len(sg.guards) == 1
        g = sg.guards[0]
        assert "isAuthenticated" in g.text
        assert g.polarity == "required"
        assert g.category == "auth"

    def test_guard_statement_protects_following_sink(self):
        # `guard cond else { exit }` — control continues only when the
        # condition HOLDS, so the condition itself (not its negation)
        # protects the sink after the guard.
        source = """\
class Runner {
    func run(cmd: String, user: User) {
        guard user.isAuthenticated else { return }
        execCommand(cmd)
    }
}
"""
        guards = extract_sink_guards(
            source, "Runner.swift", sink_names=self.SINKS)
        assert len(guards) == 1
        sg = guards[0]
        assert len(sg.guards) == 1
        g = sg.guards[0]
        assert "isAuthenticated" in g.text
        assert g.polarity == "required"

    def test_sink_inside_guard_else_is_excluded(self):
        source = """\
func f(x: Int, user: User) {
    guard user.isAuthenticated else {
        execCommand("cleanup")
        return
    }
}
"""
        guards = extract_sink_guards(
            source, "f.swift", sink_names=self.SINKS)
        assert len(guards) == 1
        sg = guards[0]
        assert len(sg.guards) == 1
        assert sg.guards[0].polarity == "excluded"

    def test_sink_on_guard_end_line_is_excluded(self):
        # A sink on the guard statement's OWN closing line sits in
        # the else body — it runs exactly when the condition FAILS,
        # so its polarity is `excluded`. Claiming `required` would
        # credit an auth condition with protecting the failure-branch
        # sink.
        source = """\
class Runner {
    func run(cmd: String, user: User) {
        guard user.isAuthenticated else { execCommand(cmd); return }
    }
}
"""
        guards = extract_sink_guards(
            source, "Runner.swift", sink_names=self.SINKS)
        assert len(guards) == 1
        sg = guards[0]
        assert len(sg.guards) == 1
        assert sg.guards[0].polarity == "excluded"


# ---------------------------------------------------------------------------
# Classifier integration
# ---------------------------------------------------------------------------


class TestGuardClassification:
    """Verify the classifier is properly wired into extraction."""

    SINKS = frozenset({"system", "eval"})

    def test_auth_classification(self):
        source = """\
def run(cmd, user):
    if user.is_authenticated:
        os.system(cmd)
"""
        guards = extract_sink_guards(source, "a.py", sink_names=self.SINKS)
        assert guards[0].guards[0].category == "auth"

    def test_config_classification(self):
        source = """\
def run(cmd, config):
    if config.debug:
        os.system(cmd)
"""
        guards = extract_sink_guards(source, "a.py", sink_names=self.SINKS)
        assert guards[0].guards[0].category == "config"

    def test_null_classification(self):
        source = """\
def run(cmd, obj):
    if obj is not None:
        os.system(cmd)
"""
        guards = extract_sink_guards(source, "a.py", sink_names=self.SINKS)
        assert guards[0].guards[0].category == "null"


# ---------------------------------------------------------------------------
# Priority scoring
# ---------------------------------------------------------------------------


class TestPriorityScoring:
    def test_unconditional_highest(self):
        sg = SinkGuard(
            sink_file="x.py", sink_line=1,
            sink_function="f", sink_api="eval",
            unconditional=True,
        )
        assert sg.priority_score == 1.0

    def test_auth_guard_reduces_priority(self):
        sg = SinkGuard(
            sink_file="x.py", sink_line=1,
            sink_function="f", sink_api="eval",
            guards=[
                GuardCondition(
                    text="user.is_admin", category="auth",
                    polarity="required", line=5,
                ),
            ],
        )
        assert sg.priority_score < 0.8
        assert sg.has_auth_guard is True

    def test_multiple_guards_lower_priority(self):
        sg = SinkGuard(
            sink_file="x.py", sink_line=1,
            sink_function="f", sink_api="eval",
            guards=[
                GuardCondition(
                    text="user.is_admin", category="auth",
                    polarity="required", line=5,
                ),
                GuardCondition(
                    text="len(data) < limit", category="bounds",
                    polarity="required", line=6,
                ),
            ],
        )
        assert sg.priority_score < 0.5
        assert sg.has_auth_guard is True
        assert sg.has_bounds_guard is True

    def test_priority_never_negative(self):
        sg = SinkGuard(
            sink_file="x.py", sink_line=1,
            sink_function="f", sink_api="eval",
            guards=[
                GuardCondition(text="a", category="auth", polarity="required", line=1),
                GuardCondition(text="b", category="auth", polarity="required", line=2),
                GuardCondition(text="c", category="auth", polarity="required", line=3),
                GuardCondition(text="d", category="config", polarity="required", line=4),
                GuardCondition(text="e", category="bounds", polarity="required", line=5),
            ],
        )
        assert sg.priority_score >= 0.0


# ---------------------------------------------------------------------------
# Batch API
# ---------------------------------------------------------------------------


class TestBatchExtraction:
    SINKS = frozenset({"system", "eval", "exec", "strcpy"})

    @requires_ts("c")
    def test_multiple_files(self):
        sources = {
            "a.py": "def f(cmd):\n    os.system(cmd)\n",
            "b.c": "void g(char *s) {\n    strcpy(buf, s);\n}\n",
        }
        results = extract_guards_for_files(sources, self.SINKS)
        assert "a.py" in results
        assert "b.c" in results
        assert results["a.py"][0].sink_api == "system"
        assert results["b.c"][0].sink_api == "strcpy"

    def test_skips_unsupported_language(self):
        sources = {
            "Makefile": "all:\n\tgcc main.c\n",
            "a.py": "def f():\n    eval('x')\n",
        }
        results = extract_guards_for_files(sources, self.SINKS)
        assert "Makefile" not in results
        assert "a.py" in results

    def test_empty_input(self):
        results = extract_guards_for_files({}, self.SINKS)
        assert results == {}


# ---------------------------------------------------------------------------
# SinkGuard serialization
# ---------------------------------------------------------------------------


class TestSerialization:
    def test_to_dict(self):
        sg = SinkGuard(
            sink_file="x.py", sink_line=10,
            sink_function="dangerous", sink_api="eval",
            guards=[
                GuardCondition(
                    text="user.is_admin", category="auth",
                    polarity="required", line=8,
                ),
            ],
            unconditional=False,
        )
        d = sg.to_dict()
        assert d["sink_file"] == "x.py"
        assert d["sink_line"] == 10
        assert d["sink_function"] == "dangerous"
        assert d["sink_api"] == "eval"
        assert d["unconditional"] is False
        assert len(d["guards"]) == 1
        assert d["guards"][0]["category"] == "auth"

    def test_to_dict_with_concrete_values(self):
        g = GuardCondition(
            text="MAX_SIZE > n", category="bounds",
            polarity="required", line=5,
            resolvable=True,
            concrete_values={"MAX_SIZE": "1024"},
        )
        d = g.to_dict()
        assert d["resolvable"] is True
        assert d["concrete_values"] == {"MAX_SIZE": "1024"}


# ---------------------------------------------------------------------------
# Deep nesting (explicit-stack walker regression)
# ---------------------------------------------------------------------------


def _deeply_nested_c(n: int = 4000) -> tuple[str, int]:
    """(source, 1-based sink line) — a sink under *n* nested ifs."""
    lines = ["void f(void) {"]
    lines.extend(["if (x) {"] * n)
    lines.append("system(cmd);")
    lines.extend(["}"] * (n + 1))
    return "\n".join(lines) + "\n", n + 2


class TestDeepNesting:
    """CST depth tracks source nesting depth — the line/call/sink
    walkers must not recurse per level (regression: deep nesting
    raised RecursionError in all three).

    4000 levels (~8000 CST nodes deep) with the recursion limit pinned
    to the 1000 default means a walker that recursed per level fails
    loudly regardless of what any third-party import did to the
    process-global limit, while the parse stays around a second —
    parse cost grows superlinearly with depth (20k-deep cost 15-25s),
    and the extra depth bought no extra proof. At this size the pin
    runs in the default tier on every PR instead of waiting for the
    nightly."""

    @pytest.fixture(autouse=True)
    @staticmethod
    def _default_recursion_limit():
        import sys
        prior = sys.getrecursionlimit()
        sys.setrecursionlimit(1000)
        try:
            yield
        finally:
            sys.setrecursionlimit(prior)

    def test_sink_names_mode_survives(self):
        src, sink_line = _deeply_nested_c()
        guards = extract_sink_guards(
            src, "deep.c", sink_names=frozenset({"system"}),
        )
        assert len(guards) == 1
        assert guards[0].sink_line == sink_line
        assert guards[0].sink_api == "system"

    def test_sink_lines_mode_survives(self):
        src, sink_line = _deeply_nested_c()
        guards = extract_sink_guards(
            src, "deep.c", sink_lines=[sink_line],
        )
        assert len(guards) == 1
        assert guards[0].sink_line == sink_line


# ---------------------------------------------------------------------------
# Sink argument capture (size-argument binding substrate)
# ---------------------------------------------------------------------------


@requires_ts("c")
class TestSinkArgsCapture:
    """extract_sink_guards must capture the sink call's argument texts
    so the SMT sufficiency check can bind proofs to the size argument."""

    def test_c_call_arguments_captured_verbatim(self):
        source = (
            "void f(char *dst, char *src, int len) {\n"
            "    if (len < 1024) {\n"
            "        memcpy(dst, src, len);\n"
            "    }\n"
            "}\n"
        )
        guards = extract_sink_guards(
            source, "x.c", sink_names=frozenset({"memcpy"}),
        )
        assert len(guards) == 1
        assert guards[0].sink_args == ["dst", "src", "len"]

    def test_c_expression_arguments_captured(self):
        source = (
            "void f(int n) {\n"
            "    if (n < 64) {\n"
            "        char *p = malloc(n * sizeof(struct item));\n"
            "    }\n"
            "}\n"
        )
        guards = extract_sink_guards(
            source, "x.c", sink_names=frozenset({"malloc"}),
        )
        assert len(guards) == 1
        assert guards[0].sink_args == ["n * sizeof(struct item)"]

    def test_no_matching_callee_leaves_arguments_unknown(self):
        # sink_lines mode can point at a line whose call is NOT the
        # named sink (wrapper macros, LLM-reported lines). Arguments
        # must never be borrowed from a different call.
        source = (
            "void f(char *dst, char *src, int len) {\n"
            "    if (len < 1024) {\n"
            "        other_copy(dst, src, len);\n"
            "    }\n"
            "}\n"
        )
        guards = extract_sink_guards(
            source, "x.c", sink_lines=[3],
        )
        assert len(guards) == 1
        # The callee on the line is other_copy; its name is captured
        # and its own arguments may bind — but asking for a memcpy
        # node on that line must find nothing.
        from core.audit.condition_extraction import _find_matching_call_node
        from core.audit.condition_extraction import _get_parser
        parser = _get_parser("c")
        tree = parser.parse(source.encode("utf-8"))
        assert _find_matching_call_node(
            tree.root_node, 3, "c", "memcpy", source.encode("utf-8"),
        ) is None

    def test_comments_inside_argument_list_skipped(self):
        source = (
            "void f(char *dst, char *src, int len) {\n"
            "    memcpy(dst, src, /* bytes */ len);\n"
            "}\n"
        )
        guards = extract_sink_guards(
            source, "x.c", sink_names=frozenset({"memcpy"}),
        )
        assert len(guards) == 1
        assert guards[0].sink_args == ["dst", "src", "len"]

    def test_to_dict_carries_sink_args(self):
        source = (
            "void f(char *dst, char *src, int len) {\n"
            "    memcpy(dst, src, len);\n"
            "}\n"
        )
        guards = extract_sink_guards(
            source, "x.c", sink_names=frozenset({"memcpy"}),
        )
        assert guards[0].to_dict()["sink_args"] == ["dst", "src", "len"]
