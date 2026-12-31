"""Environment-variable documentation drift guard (daily CI scan).

Extracts every environment variable the
tree reads or writes and compares the result against the documented
set in ``docs/environment.md`` and ``docs/environment-internals.md`` —
the regression class where a new operator knob ships without documentation, or documentation describes
a variable that no longer exists in code.

Extraction (the mechanical inventory)
-------------------------------------
Python (AST, no regex-over-source):
  ``os.environ[K]`` load/store/del, ``os.environ.get/setdefault/pop``,
  ``os.getenv`` / ``os.putenv`` / ``os.unsetenv`` (through ``import os
  as _os`` aliases and ``from os import environ/getenv`` too), plus
  string-key subscript *writes* on env-shaped dict names (``env``,
  ``child_env``, ``spawn_env``...) — the RAPTOR-builds-a-child-
  environment seam. Keys that are ``NAME`` constants rather than
  string literals are resolved through the module's (then the tree's)
  ``NAME = "VAR"`` assignments; an env-name constant (``FOO_ENV =
  "RAPTOR_FOO"``) additionally counts as a read on its own, because
  such constants are routinely passed through helper functions
  (``_env_number(_KEEPALIVE_ENV, ...)``) where the actual
  ``os.environ.get`` key is an opaque parameter.
  ``env_flag("VAR", ...)`` calls (``core.config``'s shared
  boolean-toggle parser, bare or attribute form) count as reads at
  the call site — inside the helper the ``os.environ.get`` key is an
  opaque parameter. The same applies to the local ``_env_<type>``
  wrapper convention (``_env_int`` / ``_env_float`` /
  ``_env_byte_cap`` / ``_env_bool`` / ...): a call whose first
  argument resolves to an ALL-CAPS name is a read of that variable.
  ``monkeypatch.setenv/delenv`` calls are recorded but excluded from
  the primary inventory (test scaffolding, not a code-level
  consumer).

Bash (``bin/*`` and every ``libexec/`` script with a sh/bash shebang):
  ``$VAR`` / ``${VAR...}`` reads and ``export VAR=`` writes of
  ALL-CAPS names. A name assigned in the same script *without*
  ``export`` is a script-local and its reads are ignored — unless the
  script contains a self-defaulting assignment
  (``VAR="${VAR:-default}"``), the take-it-from-the-environment knob
  pattern, which counts as a read.

Declared tables:
  the policy lists in ``core/config/__init__.py``
  (``SAFE_ENV_ALLOWLIST``, ``SAFE_ENV_PREFIXES``,
  ``DANGEROUS_ENV_VARS``, ``PROXY_ENV_VARS``, ``LLM_API_KEY_VARS``,
  ``LLM_ROUTING_ENV_VARS``, ``LLM_ROUTING_ENV_PREFIXES``) are parsed
  by AST so a variable that only appears as policy data is still
  inventoried.

Classification heuristics (first match wins)
--------------------------------------------
1. ``OVERRIDES`` — curated name → class map for the cases below
   misjudge; every entry carries a reason in the comment.
2. ``declared-only`` — the name appears in a policy table but is never
   read or written by code. Documented via the table's own doc
   section, not per-variable. A name with *no* policy-table entry and
   only monkeypatch occurrences classifies ``test-only`` instead.
3. ``test-only`` — every occurrence is under a test path
   (``tests/``, ``test/``, ``conftest.py``, ``fixtures``,
   ``.github/``) or is monkeypatch-only.
4. ``external-standard`` — the name belongs to another ecosystem's
   contract (proxy family, ``AWS_*``, ``XDG_*``, ``GITHUB_*``,
   locale/terminal, provider SDK credentials...). RAPTOR consumes or
   forwards them but does not define their meaning.
5. ``internal`` — plumbing RAPTOR sets for its own children: name
   starts with ``_RAPTOR``, or production code *writes* it (export /
   ``os.environ[k]=`` / child-env dict) — the operator is not the one
   who sets it.
6. ``operator`` — everything else that production code reads: a knob
   the operator may set. New knobs land here by default, so an
   undocumented one fails the scan (fail-closed toward documentation).

CI semantics:
  * an ``operator``-class variable absent from ``docs/environment.md``
    FAILS; document it rather than maintain a repository exception catalogue;
  * a variable documented in ``docs/environment.md`` that no longer
    exists in the inventory FAILS (stale docs);
  * a documented ``operator`` variable FAILS when neither a list in
    ``core.config`` nor ``core/startup/operator_settings.py`` says whether
    the programs that RAPTOR starts get it;
  * undocumented ``internal`` / ``external-standard`` / ``test-only``
    variables warn only.

Usage:
    python3 .github/scripts/check_env_docs.py            # CI mode
    python3 .github/scripts/check_env_docs.py --root <tree>
    python3 .github/scripts/check_env_docs.py --json out.json
    python3 .github/scripts/check_env_docs.py --list [class]

Explicit ``--baseline <path>`` remains available for deliberate external
compatibility. Repository CI does not supply or implicitly load one.

Exit codes: 0 clean (warnings only), 1 findings, 2 usage error.
"""

from __future__ import annotations

import argparse
import ast
import json
import os
import re
import sys
import unicodedata
from collections import defaultdict, deque
from collections.abc import Callable, Iterator, Mapping
from pathlib import Path

# Container Python helpers are installed as runtime programs in published images.
PY_ROOTS = ["core", "packages", "plugins", "engine", "libexec", ".devcontainer"]
BASH_ROOTS = ["bin", "libexec"]

# Artifact/scratch directory names, pruned from the walk. A *tracked
# source package* that happens to carry an artifact-y name
# (``core/build``) is exempt: artifact dirs do not contain
# ``__init__.py`` (see ``_is_artifact_dir``).
SKIP_DIR_NAMES = {
    ".git", "__pycache__", "node_modules", "out", ".out", ".tox",
    ".venv", "venv", "build", "dist", "worktrees",
}

TEST_PATH_MARKERS = ("tests/", "test/", "fixtures/", ".github/")

# Policy tables parsed out of core/config/__init__.py. Names that appear
# only here are class "declared-only" (documented via the table's doc
# section, not per-variable).
CONFIG_TABLES = (
    "SAFE_ENV_ALLOWLIST",
    "SAFE_ENV_PREFIXES",
    "DANGEROUS_ENV_VARS",
    "PROXY_ENV_VARS",
    "GIT_ENV_VARS",
    "LLM_API_KEY_VARS",
    "_LLM_NATIVE_KEYS",
    "_LLM_CLOUD_KEYS",
    "LLM_ROUTING_ENV_VARS",
    "LLM_ROUTING_ENV_PREFIXES",
)
CONFIG_FILE = "core/config/__init__.py"

# --- classification data -------------------------------------------------

# Another ecosystem defines these names; RAPTOR consumes/forwards them.
EXTERNAL_NAMES = frozenset({
    "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY",
    "http_proxy", "https_proxy", "no_proxy", "all_proxy",
    "HOME", "PATH", "SHELL", "USER", "LOGNAME", "HOSTNAME", "PWD",
    "OLDPWD", "SHLVL", "EDITOR", "VISUAL", "PAGER", "BROWSER",
    "TERMINAL", "TERM", "COLORTERM", "DISPLAY", "TZ", "TMPDIR",
    "LANG", "LANGUAGE", "COLUMNS", "CI", "DEBIAN_FRONTEND",
    "PYTHONPATH", "PYTHONUNBUFFERED", "PYTHONDONTWRITEBYTECODE",
    "PYTHONUSERBASE", "PYTHONHASHSEED", "PYTHONSTARTUP", "PYTHONHOME",
    "VIRTUAL_ENV", "SSL_CERT_FILE", "SSL_CERT_DIR", "CURL_CA_BUNDLE",
    "REQUESTS_CA_BUNDLE", "NODE_EXTRA_CA_CERTS", "NODE_OPTIONS",
    "GEM_HOME", "GEM_PATH",
    "JAVA_HOME", "JAVA_OPTS", "GRADLE_OPTS", "MAVEN_OPTS", "GOPATH",
    "GOCACHE", "GOFLAGS", "GOMODCACHE", "CARGO_HOME", "RUSTUP_HOME",
    "CC", "CXX", "CFLAGS", "CXXFLAGS", "LDFLAGS", "MAKEFLAGS",
    "DEPENDENCIES_OUTPUT", "SUNPRO_DEPENDENCIES",
    "DOCKER_HOST", "DOCKER_CONFIG", "COMPOSE_PROJECT_NAME",
    "KUBECONFIG", "GIT_DIR", "GIT_TERMINAL_PROMPT", "GIT_ASKPASS",
    "GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM", "GIT_CONFIG_NOSYSTEM",
    "GH_TOKEN", "GITHUB_TOKEN", "GOOGLE_APPLICATION_CREDENTIALS",
    "OLLAMA_HOST", "IFS", "CDPATH", "BASH_ENV", "ENV",
    "PROMPT_COMMAND", "HOSTALIASES", "RES_OPTIONS", "LOCPATH",
    "NLSPATH", "GCONV_PATH", "USERNAME",
    # Sanitizer / fuzzing runtime contracts
    "ASAN_OPTIONS", "UBSAN_OPTIONS", "MSAN_OPTIONS", "LSAN_OPTIONS",
    "ASAN_SYMBOLIZER_PATH",
    # Claude Code / Anthropic tooling contract (consumed by the CC CLI,
    # forwarded or set by RAPTOR).
    "CLAUDECODE", "CLAUDE_CODE_MAX_OUTPUT_TOKENS",
    "CLAUDE_CODE_USE_BEDROCK", "CLAUDE_CODE_USE_VERTEX",
    "CLAUDE_CODE_SKIP_BEDROCK_AUTH", "CLAUDE_CODE_SKIP_VERTEX_AUTH",
    "ANTHROPIC_MODEL", "ANTHROPIC_BASE_URL", "ANTHROPIC_AUTH_TOKEN",
    "ANTHROPIC_CUSTOM_HEADERS", "ANTHROPIC_DEFAULT_HAIKU_MODEL",
    "ANTHROPIC_DEFAULT_OPUS_MODEL", "ANTHROPIC_DEFAULT_SONNET_MODEL",
    "ANTHROPIC_SMALL_FAST_MODEL", "CLAUDE_CODE_SUBAGENT_MODEL",
    "CLAUDE_CODE_USE_FOUNDRY", "CLAUDE_CODE_USE_MANTLE",
    "CLAUDE_ENV_FILE",
    # Harness supervision contract (read by core.run.supervisor to
    # detect subagent background shells and their kill cap).
    "CLAUDE_SUBAGENT_BG_SHELL_MAX_MS", "CLAUDE_CODE_CHILD_SESSION",
    "AI_AGENT",
    # Other ecosystems' detection / SDK surface
    "PYTEST_CURRENT_TEST", "CONDA_DEFAULT_ENV", "AZURE_OPENAI_ENDPOINT",
})

EXTERNAL_PREFIXES = (
    "AWS_", "XDG_", "LC_", "GIT_", "GITHUB_", "RUNNER_", "AFL_",
    "SEMGREP_", "GRADLE_", "NPM_", "PIP_", "UV_",
    "OTEL_", "VERTEX_", "GOOGLE_CLOUD_", "CLOUD_ML_",
)

# Provider SDK credential names — external contracts, but operator-
# facing in the docs (the operator must set them for the feature to
# work). Classified external-standard; documented in environment.md's
# credentials section.
API_KEY_HINT = re.compile(r"_(API_KEY|API_TOKEN|ACCESS_KEY|SECRET)S?$")

# Bash names that are shell builtins / runtime state, never env config.
BASH_NOISE = frozenset({
    "BASH_SOURCE", "BASH_REMATCH", "BASH_VERSION", "BASH_VERSINFO",
    "BASHPID",
    "FUNCNAME", "LINENO", "PIPESTATUS", "PPID", "RANDOM", "SECONDS",
    "REPLY", "OPTARG", "OPTIND", "EUID", "UID", "OSTYPE", "MACHTYPE",
    "HOSTTYPE", "SHELLOPTS", "GLOBIGNORE", "EPOCHSECONDS",
    "EPOCHREALTIME", "SRANDOM", "COMP_WORDS", "COMP_CWORD", "PS1",
    "PS2", "PS4", "SUDO_USER", "SUDO_UID", "SUDO_GID",
})

# Env-shaped dict variable names whose string-key subscript WRITES are
# treated as building a child environment.
ENV_DICT_NAME = re.compile(
    r"(^|_)(env|environ|env_vars|envs)$|^(env|environ)[0-9]*$",
)

# Curated per-name class overrides. Keep small; prefer fixing the
# heuristics. Reason on every line.
OVERRIDES: dict[str, str] = {
    # Env contract of the sandboxed r2 wrappers (libexec/raptor-r2-
    # sandboxed, raptor-run-sandboxed): set programmatically by the
    # invoking RAPTOR code, not by operators.
    "OUTPUT_DIR": "internal",
    "R2_TARGET_DIR": "internal",
    # Set by the privileged netns launcher when it re-execs the
    # coordinator (core/sandbox/netns_coordinator.py).
    "RAPTOR_COORD_FROM_LAUNCHER": "internal",
    # Legacy operator env interface for the sanitizer cut; the code
    # also re-exports resolved values to children (which trips the
    # written-and-read → internal heuristic), but the read side is an
    # operator knob and must stay documented.
    "RAPTOR_SANITIZER_CUT": "operator",
    "RAPTOR_SANITIZER_CUT_NO_LEXICAL": "operator",
    "RAPTOR_SANITIZER_CUT_PARITY_LOG": "operator",
    # Same written-and-read misjudgement, different writers: the
    # transport kill-switch is forwarded into child envs
    # (core/config get_safe_env) and force-set by the test conftest;
    # the cache kill-switch is set by the corpus runner's
    # --no-llm-cache for its own run; the Ghidra install root is
    # re-exported for pyghidra children after auto-detection. Each
    # read side is a documented operator interface.
    "RAPTOR_CC_TRANSPORT_DISABLED": "operator",
    "RAPTOR_LLM_CACHE": "operator",
    "GHIDRA_INSTALL_DIR": "operator",
    # Sandbox feature-matrix harness (core/sandbox/scripts/
    # feature-matrix/): the driver passes SXV_* into its lane
    # containers via `docker run -e` and MATRIX_PY is baked as image
    # ENV — driver→container plumbing, not operator knobs. The
    # `docker -e VAR=` write shape isn't recognised by the bash
    # write heuristic.
    "SXV_LANE": "internal",
    "SXV_TIER": "internal",
    "SXV_ENGINE": "internal",
    "SXV_REQHASH_MATCH": "internal",
    "SXV_UNMASK": "internal",
    "SXV_SG_REEXEC": "internal",
    "MATRIX_PY": "internal",
    # Bash array locals in run-matrix.sh (mapfile/read -a); the
    # ${VAR[*]:-} empty-array-safe expansion trips the
    # self-defaulting-read heuristic.
    "LANE_ARR": "internal",
    "LANE_OPTS": "internal",
    # Written into .mcp.json by libexec/raptor-sage-setup and read
    # back by libexec/raptor-sage-mcp — setup plumbing, not knobs.
    "SAGE_IDENTITY_PATH": "internal",
    "SAGE_PROJECT": "internal",
    "SAGE_PROVIDER": "internal",
    # Test synchronization hook: only the forwarder's own tests set
    # it (to hold the supervisor at the pre-spawn gate); the read in
    # packages/joern/netns_forwarder.py is the hook's implementation,
    # which trips the prod-read-only → operator heuristic. Operators
    # never set it.
    "RAPTOR_NETNS_FORWARDER_TEST_PRESPAWN_GATE": "test-only",
}

VAR_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
CAPS_NAME = re.compile(r"^[A-Z][A-Z0-9_]*$")

# Local env-reading wrapper convention: ``_env_int`` / ``_env_float``
# / ``_env_byte_cap`` / ``_env_bool`` / ``_env_parse`` ... — private
# helpers that take the env-var name as their first argument. Only
# ALL-CAPS first arguments count (helpers matching the name shape but
# taking non-env strings stay invisible).
ENV_HELPER_NAME = re.compile(r"^_env_[a-z0-9_]+$")


# Necessary spellings for the Python scanner's APIs, helpers and child-env
# dict names. Word boundaries reject prose such as "environment". Matches
# inside comments/strings deliberately retain a file; only absence skips it.
# *_ENV / _ENV_* declarations use the separate coarse substring check below.
_PY_ENV_SOURCE_NAME = re.compile(
    r"(?<!\w)(?:environ[0-9]*|env[0-9]*|env_vars|envs|getenv|putenv|"
    r"unsetenv|setenv|delenv|env_flag|_env_[a-z0-9_]+)(?!\w)"
    r"|_(?:env|environ|env_vars|envs)(?!\w)"
)


class Occurrence:
    __slots__ = ("file", "kind", "line")

    def __init__(self, file: str, line: int, kind: str) -> None:
        self.file = file
        self.line = line
        self.kind = kind  # read|write|delete|child-write|export|
        #                   bash-read|declared|monkeypatch

    def to_dict(self) -> dict:
        return {"file": self.file, "line": self.line, "kind": self.kind}


class Inventory:
    def __init__(self) -> None:
        self.vars: dict[str, list[Occurrence]] = defaultdict(list)
        self.prefixes: dict[str, list[Occurrence]] = defaultdict(list)

    def add(self, name: str, occ: Occurrence) -> None:
        self.vars[name].append(occ)

    def add_prefix(self, prefix: str, occ: Occurrence) -> None:
        self.prefixes[prefix].append(occ)


# --- python extraction ----------------------------------------------------

_ModuleFacts = tuple[set[str], set[str], set[str], dict[str, str]]


def _statement_tree(tree: ast.Module) -> Iterator[ast.AST]:
    """Breadth-first statement branches, including non-statement containers.

    Import, Assign and AnnAssign nodes cannot occur below expressions. Keep
    wrappers such as except handlers and match cases, and the breadth-first
    order, without traversing expression trees for declaration-only queries.
    """
    pending: deque[ast.AST] = deque([tree])
    while pending:
        node = pending.popleft()
        yield node
        pending.extend(
            child for child in ast.iter_child_nodes(node)
            if not isinstance(child, ast.expr)
        )


def _collect_module_facts(tree: ast.Module) -> _ModuleFacts:
    """(os aliases, environ aliases, getenv aliases, str-const map)."""
    os_names: set[str] = {"os"}
    environ_names: set[str] = set()
    getenv_names: set[str] = set()
    consts: dict[str, str | None] = {}
    for node in _statement_tree(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "os":
                    os_names.add(alias.asname or "os")
        elif isinstance(node, ast.ImportFrom):
            if node.module == "os":
                for alias in node.names:
                    bound = alias.asname or alias.name
                    if alias.name == "environ":
                        environ_names.add(bound)
                    elif alias.name == "getenv":
                        getenv_names.add(bound)
        elif isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) \
                else [node.target]
            if (
                len(targets) == 1
                and isinstance(targets[0], ast.Name)
                and isinstance(node.value, ast.Constant)
                and isinstance(node.value.value, str)
            ):
                name = targets[0].id
                # Conflicting re-assignments poison the entry.
                if name in consts and consts[name] != node.value.value:
                    consts[name] = None
                else:
                    consts[name] = node.value.value
    return os_names, environ_names, getenv_names, {
        k: v for k, v in consts.items() if v is not None
    }


class _PyScanner(ast.NodeVisitor):
    """Collects os.environ / os.getenv accesses and child-env writes."""

    def __init__(self, rel: str, inv: Inventory, tree: ast.Module,
                 global_consts: Mapping[str, str | None],
                 module_facts: _ModuleFacts | None = None) -> None:
        self.rel = rel
        self.inv = inv
        (self.os_names, self.environ_names, self.getenv_names,
         self.consts) = (_collect_module_facts(tree)
                         if module_facts is None else module_facts)
        self.global_consts = global_consts
        self._visitor_methods: dict[type[ast.AST], Callable[[_PyScanner, ast.AST], object]] = {}

    def visit(self, node: ast.AST):
        # Resolve NodeVisitor's method name once per node type and file,
        # rather than allocating it for every node in the full-tree scan.
        # Store unbound methods so the cache does not retain this scanner.
        node_type = type(node)
        visitor = self._visitor_methods.get(node_type)
        if visitor is None:
            resolved: Callable[[_PyScanner, ast.AST], object] = getattr(
                type(self), "visit_" + node_type.__name__, type(self).generic_visit,
            )
            self._visitor_methods[node_type] = resolved
            visitor = resolved
        return visitor(self, node)

    def visit_Name(self, node: ast.Name) -> None:
        """Owners resolve names directly; their context has no accesses."""

    def visit_Constant(self, node: ast.Constant) -> None:
        """Literal values have no AST descendants to inspect."""

    def _name_of(self, node: ast.AST) -> str | None:
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value
        if isinstance(node, ast.Name):
            # Resolve NAME-constant keys: same module first, then the
            # tree-wide constant map (imported *_ENV names).
            return self.consts.get(node.id) or \
                self.global_consts.get(node.id)
        return None

    def _is_os_environ(self, node: ast.AST) -> bool:
        if (
            isinstance(node, ast.Attribute)
            and node.attr == "environ"
            and isinstance(node.value, ast.Name)
            and node.value.id in self.os_names
        ):
            return True
        return isinstance(node, ast.Name) and node.id in self.environ_names

    def _record(self, key: ast.AST, line: int, kind: str) -> None:
        name = self._name_of(key)
        if name and VAR_NAME.match(name):
            self.inv.add(name, Occurrence(self.rel, line, kind))

    def visit_Subscript(self, node: ast.Subscript) -> None:
        if self._is_os_environ(node.value):
            ctx = node.ctx
            kind = (
                "read" if isinstance(ctx, ast.Load)
                else "delete" if isinstance(ctx, ast.Del)
                else "write"
            )
            self._record(node.slice, node.lineno, kind)
        self.generic_visit(node)

    def visit_Assign(self, node: ast.Assign) -> None:
        for tgt in node.targets:
            if (
                isinstance(tgt, ast.Subscript)
                and isinstance(tgt.value, ast.Name)
                and ENV_DICT_NAME.search(tgt.value.id)
                and not self._is_os_environ(tgt.value)
            ):
                self._record(tgt.slice, node.lineno, "child-write")
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        func = node.func
        if isinstance(func, ast.Attribute):
            # os.environ.get / setdefault / pop
            if (
                self._is_os_environ(func.value)
                and func.attr in ("get", "setdefault", "pop")
                and node.args
            ):
                kind = {
                    "get": "read", "setdefault": "write", "pop": "delete",
                }[func.attr]
                self._record(node.args[0], node.lineno, kind)
            # os.getenv / putenv / unsetenv
            elif (
                isinstance(func.value, ast.Name)
                and func.value.id in self.os_names
                and func.attr in ("getenv", "putenv", "unsetenv")
                and node.args
            ):
                kind = {
                    "getenv": "read", "putenv": "write",
                    "unsetenv": "delete",
                }[func.attr]
                self._record(node.args[0], node.lineno, kind)
            # monkeypatch.setenv / delenv — recorded, excluded later
            elif (
                func.attr in ("setenv", "delenv")
                and node.args
                and "monkeypatch" in ast.dump(func.value).lower()
            ):
                self._record(node.args[0], node.lineno, "monkeypatch")
        # bare getenv() from ``from os import getenv``
        if (
            isinstance(func, ast.Name)
            and func.id in self.getenv_names
            and node.args
        ):
            self._record(node.args[0], node.lineno, "read")
        # core.config.env_flag(name, default) — the shared boolean-
        # toggle parser wraps os.environ.get, so the call site is the
        # real read of the variable (inside the helper the key is an
        # opaque parameter). The private ``_env_<type>`` wrapper
        # convention is the same seam; its first argument must
        # additionally be ALL-CAPS so name-shaped helpers over
        # non-env strings cannot register.
        helper = (
            func.id if isinstance(func, ast.Name)
            else func.attr if isinstance(func, ast.Attribute)
            else None
        )
        if helper and node.args:
            if helper == "env_flag":
                self._record(node.args[0], node.lineno, "read")
            elif ENV_HELPER_NAME.match(helper):
                name = self._name_of(node.args[0])
                if name and CAPS_NAME.match(name) and \
                        not name.endswith("_"):
                    self.inv.add(
                        name, Occurrence(self.rel, node.lineno, "read"),
                    )
        self.generic_visit(node)


def _parse_config_tables(root: Path, inv: Inventory) -> None:
    path = root / CONFIG_FILE
    try:
        tree = ast.parse(path.read_text(encoding="utf-8",
                                        errors="replace"))
    except (OSError, SyntaxError):
        return

    # Build name→value map so *name splats in config tables can be
    # resolved to their definitions (module-level and class-level).
    _name_values: dict[str, ast.expr] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and len(node.targets) == 1:
            tgt = node.targets[0]
            if isinstance(tgt, ast.Name):
                _name_values[tgt.id] = node.value
            elif isinstance(tgt, ast.Attribute):
                _name_values[tgt.attr] = node.value

    def _collect(value_node: ast.expr, tname: str,
                 _seen: set[str] | None = None) -> None:
        if _seen is None:
            _seen = set()
        for sub in ast.walk(value_node):
            if isinstance(sub, ast.Constant) and isinstance(sub.value, str):
                occ = Occurrence(CONFIG_FILE, sub.lineno,
                                 f"declared:{tname}")
                if tname.endswith("PREFIXES"):
                    inv.add_prefix(sub.value, occ)
                elif VAR_NAME.match(sub.value):
                    inv.add(sub.value, occ)
            elif (
                isinstance(sub, ast.Starred)
                and isinstance(sub.value, ast.Name)
                and sub.value.id not in _seen
            ):
                ref = _name_values.get(sub.value.id)
                if ref is not None:
                    _seen.add(sub.value.id)
                    _collect(ref, tname, _seen)

    for node in ast.walk(tree):
        if not isinstance(node, ast.Assign):
            continue
        target = node.targets[0]
        tname = None
        if isinstance(target, ast.Name):
            tname = target.id
        elif isinstance(target, ast.Attribute):
            tname = target.attr
        if tname not in CONFIG_TABLES:
            continue
        # These static tables back the lazily resolved public policy.
        if tname in {"_LLM_NATIVE_KEYS", "_LLM_CLOUD_KEYS"}:
            tname = "LLM_API_KEY_VARS"
        _collect(node.value, tname)


# --- bash extraction --------------------------------------------------------

_BASH_ASSIGN = re.compile(
    r"^\s*(?:(export|local|readonly|declare(?:\s+-\S+)*)\s+)?"
    r"([A-Z][A-Z0-9_]*)=",
)
_BASH_EXPORT_BARE = re.compile(r"^\s*export\s+([A-Z][A-Z0-9_]*)\s*$")
_BASH_READ = re.compile(r"\$\{?([A-Z][A-Z0-9_]*)")
_BASH_SELF_DEFAULT = re.compile(r"\$\{([A-Z][A-Z0-9_]*)[:#%/^,\-+=?}]")
# The trailing what-follows context (whitespace then a command-ish
# character) is a lookahead, NOT consumed: `A=1 B=1 cmd` chains a
# second assignment where the first match's trailing context would
# otherwise swallow the boundary whitespace, leaving `B` with no
# `(?:^|\s)` anchor — B's child-write went unrecorded and a variable
# that is pure child plumbing misclassified as an operator knob.
_ENV_PREFIX_ASSIGN = re.compile(
    r"(?:^|\s)([A-Z][A-Z0-9_]*)=\S*(?=\s+[a-zA-Z_./\"$])",
)


def _mask_quoted(line: str) -> str:
    """Blank the CONTENTS of quoted spans, keeping the quote chars.

    An env-prefix assignment (`VAR=x cmd`) starts outside quotes; text
    that merely LOOKS like one inside a quoted string (a `read -p`
    prompt offering "[a=approve / N=decide later]") must not register.
    Quoted assignment VALUES survive because the `NAME=` part sits
    before the opening quote. Simple state machine: single quotes are
    literal; inside double quotes a backslash escapes the next char.
    Contents mask to a non-space placeholder so quoted values keep
    their single-token shape (a space placeholder would split
    `VAR="$A/$B"` into fake token boundaries and invent trailing
    context for the lookahead). Unterminated quotes mask to end of
    line (fail-safe: masking too much drops a candidate, never
    invents one).
    """
    out = []
    quote: str | None = None
    escaped = False
    for ch in line:
        if quote is None:
            out.append(ch)
            if ch in ("'", '"'):
                quote = ch
        else:
            if escaped:
                out.append("x")
                escaped = False
            elif quote == '"' and ch == "\\":
                out.append("x")
                escaped = True
            elif ch == quote:
                out.append(ch)
                quote = None
            else:
                out.append("x")
    return "".join(out)


def _shebang_kind(path: Path) -> str:
    try:
        head = path.open("rb").read(80).split(b"\n", 1)[0]
    except OSError:
        return ""
    if b"python" in head:
        return "python"
    if b"bash" in head or head.strip().endswith(b"/sh"):
        return "bash"
    return ""


def _scan_bash(path: Path, rel: str, inv: Inventory) -> None:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return
    locals_: set[str] = set()
    exported: set[str] = set()
    reads: dict[str, int] = {}
    self_defaulting: set[str] = set()
    stripped: list[tuple[int, str]] = []
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.split(" #", 1)[0] if not raw.lstrip().startswith("#") \
            else ""
        if line.strip():
            stripped.append((lineno, line))
    for lineno, line in stripped:
        m = _BASH_ASSIGN.match(line)
        if m:
            kw, name = m.group(1), m.group(2)
            if kw == "export":
                exported.add(name)
                inv.add(name, Occurrence(rel, lineno, "export"))
            else:
                locals_.add(name)
            # VAR="${VAR:-default}" — the take-it-from-the-environment
            # knob pattern: the assignment itself reads the variable.
            if re.search(
                r"\$\{" + re.escape(name) + r"[:#%/^,\-+=?}]",
                line[m.end():],
            ):
                self_defaulting.add(name)
        m = _BASH_EXPORT_BARE.match(line)
        if m:
            exported.add(m.group(1))
            inv.add(m.group(1), Occurrence(rel, lineno, "export"))
        # VAR=x command — env for a single child. Sweep a
        # quote-masked copy so prompt/message strings that contain
        # `WORD=...` shapes cannot register as child-writes.
        for m in _ENV_PREFIX_ASSIGN.finditer(_mask_quoted(line)):
            name = m.group(1)
            if _BASH_ASSIGN.match(line.strip()) and \
                    line.strip().startswith(name + "="):
                continue  # plain assignment, already handled
            inv.add(name, Occurrence(rel, lineno, "child-write"))
        for m in _BASH_READ.finditer(line):
            reads.setdefault(m.group(1), lineno)
    for name, lineno in sorted(reads.items()):
        if name in BASH_NOISE:
            continue
        if (
            name in locals_
            and name not in exported
            and name not in self_defaulting
        ):
            continue  # plain script-local
        inv.add(name, Occurrence(rel, lineno, "bash-read"))


# --- tree walk ---------------------------------------------------------------

def _is_artifact_dir(root: Path, rel_parts: tuple[str, ...]) -> bool:
    """True when a *directory* component is an artifact/scratch dir.

    Only directory components are judged (the filename itself never
    is), and a component whose directory carries ``__init__.py`` is a
    tracked source package, not an artifact — ``core/build`` must be
    scanned, a stray ``build/`` output tree must not. An artifact
    tree that happens to carry a top-level ``__init__.py`` fails
    toward over-scanning (more documentation demands), never toward
    suppressing a real variable — and CI scans a clean checkout.
    """
    for i, part in enumerate(rel_parts[:-1]):
        if part in SKIP_DIR_NAMES:
            d = root.joinpath(*rel_parts[: i + 1])
            if not (d / "__init__.py").is_file():
                return True
    return False


def _iter_files(root: Path):
    seen: set[Path] = set()
    for sub in PY_ROOTS + BASH_ROOTS:
        base = root / sub
        if not base.is_dir():
            continue
        candidates: list[Path] = []
        for directory, dirs, files in os.walk(base):
            parent = Path(directory)
            rel_parts = parent.relative_to(root).parts
            # Prune before descent: filtering rglob's results still walks
            # entire dependency/build trees that cannot enter the inventory.
            dirs[:] = [
                name for name in dirs
                if not _is_artifact_dir(root, (*rel_parts, name, ""))
            ]
            candidates.extend(parent / name for name in files)
        # Keep the previous per-root lexicographic file order, including
        # files interleaved with child directories and overlapping roots.
        for p in sorted(candidates):
            if p.is_file() and p not in seen:
                seen.add(p)
                yield p
    # Repo-root entry modules, derived from the tree — never a name
    # list (codeql_scope.py's doctrine: a hand-maintained entry-module
    # list silently dropped new entry points before; the previous
    # 5-name hand list here was already stale, missing
    # raptor_openant.py and its OPENANT_CORE read).
    for p in sorted(root.glob("*.py")):
        if p.is_file():
            yield p


def source_kind(path: Path) -> str | None:
    """Recognised suffixes, or a Python/Bash shebang for extensionless files."""
    if path.suffix == ".py":
        return "python"
    if path.suffix in (".sh", ".bash"):
        return "bash"
    if not path.suffix:
        return _shebang_kind(path)
    return None


_ENVISH_CONST = re.compile(r"(^_?[A-Z][A-Z0-9_]*_ENV$|_ENV_[A-Z0-9_]+$)")


def scan_tree(root: Path) -> Inventory:
    inv = Inventory()
    # Cross-file resolution needs only *_ENV / _ENV_* declarations up front.
    # Keep ASTs for their possible owners; defer parsing other source snapshots
    # until their scan. Retaining the entire parsed tree costs several GiB and
    # makes allocation/GC more expensive. Every file is still parsed once.
    py: list[tuple[str, str | ast.Module, _ModuleFacts | None]] = []
    for p in _iter_files(root):
        rel = p.relative_to(root).as_posix()
        kind = source_kind(p)
        if kind == "python":
            source = p.read_text(encoding="utf-8", errors="replace")
            # Retain every supported API/helper/dict spelling and every
            # possible cross-file env declaration. Prose-only mentions need
            # no AST. Normalize this necessary-name filter, never the source
            # passed to the parser or the environment-variable literals.
            spelling = unicodedata.normalize("NFKC", source)
            if "env" not in spelling.casefold():
                continue  # Cheap screen before the more specific name search.
            if "_ENV" not in spelling and not _PY_ENV_SOURCE_NAME.search(spelling):
                continue
            parsed: str | ast.Module = source
            facts = None
            # Python normalizes identifiers to NFKC. Normalize only this
            # conservative prefilter, never the source passed to the parser.
            if "_ENV" in spelling:
                try:
                    parsed_tree = ast.parse(source)
                    parsed = parsed_tree
                except SyntaxError:
                    continue
                facts = _collect_module_facts(parsed_tree)
            py.append((rel, parsed, facts))
        elif kind == "bash":
            _scan_bash(p, rel, inv)
    # Tree-wide map of env-name constants (FOO_ENV = "RAPTOR_FOO",
    # _ENV_MODE = ...) so a key imported from a sibling module still
    # resolves. Conflicts poison the entry (kept unresolvable).
    global_consts: dict[str, str | None] = {}
    for _rel, _source, facts in py:
        if facts is None:
            continue
        for name, value in facts[3].items():
            if not _ENVISH_CONST.search(name):
                continue
            if name in global_consts and global_consts[name] != value:
                global_consts[name] = None
            else:
                global_consts[name] = value
    global_consts = {
        k: v for k, v in global_consts.items() if v is not None
    }
    for rel, parsed, facts in py:
        try:
            tree = ast.parse(parsed) if isinstance(parsed, str) else parsed
        except SyntaxError:
            continue
        scanner = _PyScanner(rel, inv, tree, global_consts, module_facts=facts)
        scanner.visit(tree)
        # Env-name constants count as a read even when the actual
        # os.environ access hides behind a helper parameter
        # (``_env_number(_KEEPALIVE_ENV, ...)``): the constant's
        # existence in production code IS the consumer declaration.
        declarations = {
            name: value for name, value in scanner.consts.items()
            if _ENVISH_CONST.search(name) and CAPS_NAME.match(value)
            and not value.endswith("_")
        }
        first_lines: dict[str, int] = {}
        if declarations:
            # One breadth-first walk preserves the previous first-assignment
            # semantics without walking the entire AST for each constant.
            for node in _statement_tree(tree):
                if (isinstance(node, ast.Assign) and len(node.targets) == 1
                        and isinstance(node.targets[0], ast.Name)
                        and node.targets[0].id in declarations):
                    first_lines.setdefault(node.targets[0].id, node.lineno)
        for name, value in declarations.items():
            if name in first_lines:
                inv.add(value, Occurrence(rel, first_lines[name], "read"))
    _parse_config_tables(root, inv)
    # Broker credentials moved out of Python policy tables. Keep them in the
    # inventory without importing application modules or executing the catalog.
    broker_rel = "core/llm/model_brokers/registry.json"
    broker_path = root / broker_rel
    if broker_path.is_file():
        # Reuse RAPTOR's config dialect, including // and # comments. Pin
        # the import to the checker installation, never the scanned root.
        checker_root = str(Path(__file__).resolve().parents[2])
        caller_path = sys.path
        try:
            sys.path = [checker_root, *caller_path]
            from core.json import load_json_with_comments

            # Python-owned variables outrank broker credentials. Load with
            # the checker installation while preserving the caller's list.
            catalog = load_json_with_comments(broker_path)
        finally:
            sys.path = caller_path
        if catalog is None:
            raise ValueError(f"Invalid broker catalog: {broker_path}")
        for broker in catalog["brokers"]:
            suffix = broker.get("credential_suffix", "API_KEY")
            name = f"{broker['name'].upper()}_{suffix}"
            if any(o.file.endswith(".py") and not _is_test_path(o.file)
                   and o.file != "core/llm/model_brokers/__init__.py"
                   for o in inv.vars.get(name, ())):
                raise ValueError(f"Broker credential conflicts with Python-owned environment variable: {name}")
            inv.add(name, Occurrence(broker_rel, 1, "read"))
            inv.add(name, Occurrence(broker_rel, 1, "declared:LLM_API_KEY_VARS"))
    return inv


# --- classification ---------------------------------------------------------

def _is_test_path(rel: str) -> bool:
    return (
        rel.startswith(("test/", "tests/", ".github/"))
        or "/tests/" in rel
        or "/test/" in rel
        or "/fixtures/" in rel
        or rel.endswith("conftest.py")
        or rel == "conftest.py"
    )


def classify(name: str, occs: list[Occurrence]) -> str:
    if name in OVERRIDES:
        return OVERRIDES[name]
    live = [o for o in occs if o.kind != "monkeypatch"]
    declared = [o for o in live if o.kind.startswith("declared:")]
    code = [o for o in live if not o.kind.startswith("declared:")]
    if not code:
        # No policy-table entry either means the only occurrences are
        # monkeypatch calls — test scaffolding, not declared policy.
        return "declared-only" if declared else "test-only"
    if all(_is_test_path(o.file) for o in code):
        return "test-only"
    if name in EXTERNAL_NAMES or name.startswith(EXTERNAL_PREFIXES):
        return "external-standard"
    if API_KEY_HINT.search(name) and any(
        o.kind == "declared:LLM_API_KEY_VARS" for o in declared
    ):
        return "external-standard"
    if name.startswith("_"):
        return "internal"
    prod = [o for o in code if not _is_test_path(o.file)]
    prod_reads = [o for o in prod if o.kind in ("read", "bash-read")]
    prod_writes = [o for o in prod
                   if o.kind in ("write", "export", "child-write")]
    if prod_writes and not prod_reads:
        # RAPTOR only ever sets it — plumbing for children (or for an
        # external tool's contract, caught by EXTERNAL_* above).
        return "internal"
    if prod_writes and prod_reads:
        # Set by one RAPTOR layer, read by another — plumbing across
        # the process boundary. Operator knobs are read-only in code.
        return "internal"
    return "operator"


# --- docs parsing ------------------------------------------------------------

DOC_PATH = "docs/environment.md"
# Variables for developers and tests, and those RAPTOR sets itself.
DEVELOPER_DOC_PATH = "docs/environment-internals.md"
_DOC_ROW = re.compile(r"^\|([^|]*)\|")
_DOC_HEADING = re.compile(r"^#{2,4}\s+(.*)")
_DOC_TOKEN = re.compile(r"`([A-Za-z_][A-Za-z0-9_*]*)`")


def documented_vars(root: Path, inventory: Inventory | None = None) -> tuple[set[str], set[str], set[str]]:
    """(documented names, documented prefixes, mentioned names).

    A variable counts as *documented* when a backticked token for it
    appears in the first cell of a markdown table row or in a
    ##/###/#### heading (multiple tokens per cell/heading allowed;
    ``FOO_*`` documents a prefix family). Any backticked token
    elsewhere in the pages counts as *mentioned* — enough to silence
    the warn-only classes (internal / external-standard), but not to
    satisfy the operator-documentation requirement.

    The documented broker naming convention covers credentials derived from
    the JSON registry. Reuse those inventory entries rather than requiring
    a documentation row per broker or silencing arbitrary API-key variables.
    """
    names: set[str] = set()
    prefixes: set[str] = set()
    mentioned: set[str] = set()
    text = ""
    for page in (DOC_PATH, DEVELOPER_DOC_PATH):
        try:
            text += (root / page).read_text(encoding="utf-8", errors="replace") + "\n"
        except OSError:
            continue
    for line in text.splitlines():
        line = line.strip()
        m = _DOC_ROW.match(line)
        cell = None
        if m:
            cell = m.group(1)
        else:
            m = _DOC_HEADING.match(line)
            if m:
                cell = m.group(1)
        for token in _DOC_TOKEN.findall(cell or ""):
            if token.endswith("*"):
                prefixes.add(token[:-1])
            else:
                names.add(token)
        for token in _DOC_TOKEN.findall(line):
            if not token.endswith("*"):
                mentioned.add(token)
    if inventory is not None and "`<UPPERCASE_NAME>_<credential_suffix>`" in text:
        mentioned.update(
            name for name, occurrences in inventory.vars.items()
            if any(o.file == "core/llm/model_brokers/registry.json"
                   and o.kind == "declared:LLM_API_KEY_VARS" for o in occurrences)
        )
    return names, prefixes, mentioned


# --- explicit external baseline compatibility --------------------------------


SETTINGS_FILE = "core/startup/operator_settings.py"
# Lists in core/config whose variables reach the programs RAPTOR starts.
_PASSED_LISTS = frozenset(f"declared:{name}" for name in (
    "SAFE_ENV_ALLOWLIST", "LLM_ROUTING_ENV_VARS", "LLM_API_KEY_VARS", "PROXY_ENV_VARS"))


def settings_table(root: Path) -> set[str] | None:
    """The names in ``SETTINGS``. ``None`` when the tree has no such file."""
    path = root / SETTINGS_FILE
    if not path.is_file():
        return None
    for node in ast.parse(path.read_text(encoding="utf-8")).body:
        if (isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name)
                and node.target.id == "SETTINGS" and isinstance(node.value, ast.Dict)):
            return {key.value for key in node.value.keys
                    if isinstance(key, ast.Constant) and isinstance(key.value, str)}
    return set()


def settings_failures(root: Path, inv: Inventory, documented: set[str]) -> list[str]:
    """Each documented setting has to say whether started programs get it."""
    table = settings_table(root)
    if table is None:
        return []
    passed_prefixes = tuple(
        prefix for prefix, occs in inv.prefixes.items()
        if any(occ.kind == "declared:LLM_ROUTING_ENV_PREFIXES" for occ in occs))
    failures = [
        f"{name} is documented, but {SETTINGS_FILE} does not say whether the "
        "programs that RAPTOR starts get it"
        for name in sorted(documented - table)
        if name in inv.vars and classify(name, inv.vars[name]) == "operator"
        and not name.startswith(passed_prefixes)
        and not any(occ.kind in _PASSED_LISTS for occ in inv.vars[name])
    ]
    failures += [
        f"{SETTINGS_FILE} lists a variable that no longer exists in code: {name}"
        for name in sorted(table - set(inv.vars))
    ]
    return failures


def load_baseline(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


# --- main --------------------------------------------------------------------

def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--root", type=Path,
                    default=Path(__file__).resolve().parents[2])
    ap.add_argument("--baseline", type=Path,
                    help="explicit custom exceptions for external use; repository CI uses none")
    ap.add_argument("--json", type=Path, help="dump inventory as JSON")
    ap.add_argument("--list", nargs="?", const="all", metavar="CLASS",
                    help="print the inventory (optionally one class)")
    args = ap.parse_args()

    if not args.root.is_dir():
        print(f"[env-docs] bad --root: {args.root}", file=sys.stderr)
        return 2

    inv = scan_tree(args.root)
    classes = {
        name: classify(name, occs) for name, occs in inv.vars.items()
    }

    if args.json:
        payload = {
            name: {
                "class": classes[name],
                "occurrences": [o.to_dict() for o in occs],
            }
            for name, occs in sorted(inv.vars.items())
        }
        payload["__prefixes__"] = {
            p: [o.to_dict() for o in occs]
            for p, occs in sorted(inv.prefixes.items())
        }
        args.json.write_text(json.dumps(payload, indent=2) + "\n",
                             encoding="utf-8")

    if args.list:
        for name in sorted(inv.vars):
            cls = classes[name]
            if args.list not in ("all", cls):
                continue
            kinds = sorted({o.kind for o in inv.vars[name]})
            print(f"{name:40s} {cls:18s} {','.join(kinds)}")
        return 0

    doc_names, doc_prefixes, mentioned = documented_vars(args.root, inv)
    baseline = load_baseline(args.baseline) if args.baseline is not None else {}

    def is_documented(name: str) -> bool:
        return name in doc_names or any(
            name.startswith(p) for p in doc_prefixes
        )

    failures: list[str] = []
    warns: list[str] = []

    for name in sorted(inv.vars):
        cls = classes[name]
        if is_documented(name):
            continue
        if cls == "operator":
            if name in baseline:
                note = baseline[name].get("note", "") \
                    if isinstance(baseline[name], dict) else ""
                warns.append(
                    f"baselined undocumented operator var: {name}"
                    f"{' — ' + note if note else ''}"
                )
            else:
                occ = inv.vars[name][0]
                failures.append(
                    f"undocumented operator-facing variable: {name} "
                    f"(first seen {occ.file}:{occ.line}) — add it to "
                    f"{DOC_PATH} or {DEVELOPER_DOC_PATH}"
                )
        elif (cls in ("internal", "external-standard")
                and name not in mentioned):
            warns.append(f"undocumented {cls} variable: {name}")

    # Documented names must exist somewhere in the inventory. The
    # policy-table identifiers (LLM_API_KEY_VARS etc.) are legitimate
    # doc references to code constants, not variables.
    known = set(inv.vars)
    for name in sorted(doc_names):
        if name in known or name in CONFIG_TABLES:
            continue
        if any(name.startswith(p) for p in inv.prefixes):
            continue  # documented member of a declared prefix family
        failures.append(
            f"documented variable no longer exists in code: {name} — "
            f"remove or fix its entry in {DOC_PATH} or {DEVELOPER_DOC_PATH}"
        )
    for p in sorted(doc_prefixes):
        if p in inv.prefixes:
            continue
        if any(v.startswith(p) for v in known):
            continue
        failures.append(
            f"documented prefix family has no members in code: {p}* — "
            f"remove or fix its entry in {DOC_PATH} or {DEVELOPER_DOC_PATH}"
        )

    failures += settings_failures(args.root, inv, doc_names)

    stale_baseline = sorted(
        k for k in baseline
        if k not in known or is_documented(k) or classes.get(k) != "operator"
    )
    warns.extend(f"stale baseline entry: {k}" for k in stale_baseline)

    for w in warns:
        print(f"[env-docs] WARN {w}")
    if failures:
        for f in failures:
            print(f"[env-docs] FAIL {f}")
        print(
            f"[env-docs] {len(failures)} finding(s). Operator-facing "
            f"variables must be documented in {DOC_PATH} or "
            f"{DEVELOPER_DOC_PATH} and listed in "
            f"{SETTINGS_FILE}; stale entries must be removed.",
        )
        return 1

    counts: defaultdict[str, int] = defaultdict(int)
    for cls in classes.values():
        counts[cls] += 1
    summary = ", ".join(
        f"{counts[c]} {c}" for c in (
            "operator", "internal", "external-standard", "test-only",
            "declared-only",
        )
    )
    print(
        f"[env-docs] clean: {len(inv.vars)} variables ({summary}); "
        f"{len(doc_names)} documented, {len(baseline)} baselined, "
        f"{len(warns)} warning(s).",
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
