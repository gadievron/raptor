"""Tests for ``core.orchestration.reachability_enrichment``."""

from __future__ import annotations

from pathlib import Path

import pytest

from core.orchestration.reachability_enrichment import (
    _path_to_module,
    mark_unreachable_low_priority,
)


@pytest.fixture
def _owned_enrichment_key_metadata(_isolated_mac_keys):
    import os

    from core.testing.key_metadata import _owned_test_key_metadata

    with _owned_test_key_metadata(Path(os.environ["XDG_DATA_HOME"])):
        yield


def _project(tmp_path: Path, files: dict) -> Path:
    """Drop ``files`` (path → contents) under tmp_path."""
    for rel, contents in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(contents)
    return tmp_path


def _checklist(files_funcs: dict) -> dict:
    """Build a minimal checklist with ``{rel_path: [{name, ...}, ...]}``."""
    return {
        "files": [
            {"path": rel, "items": funcs}
            for rel, funcs in files_funcs.items()
        ],
    }


# ---------------------------------------------------------------------------
# Marking behaviour
# ---------------------------------------------------------------------------


@pytest.mark.usefixtures("_owned_enrichment_key_metadata")
def test_marks_dead_function_low_priority(tmp_path):
    """Function not called from anywhere → priority=low."""
    target = _project(tmp_path, {
        "src/vuln.py": (
            "def dead(): pass\n"
            "def alive(): pass\n"
        ),
        "src/main.py": (
            "from src.vuln import alive\n"
            "alive()\n"
        ),
    })
    checklist = _checklist({
        "src/vuln.py": [
            {"name": "dead", "kind": "function"},
            {"name": "alive", "kind": "function"},
        ],
    })
    marked = mark_unreachable_low_priority(checklist, target)
    assert marked == 1
    funcs = {f["name"]: f for f in checklist["files"][0]["items"]}
    assert funcs["dead"]["priority"] == "low"
    assert funcs["dead"]["priority_reason"] == "reachability:not_called"
    # alive function untouched.
    assert "priority" not in funcs["alive"]


@pytest.mark.usefixtures("_owned_enrichment_key_metadata")
def test_does_not_overwrite_high_priority(tmp_path):
    """Function already marked priority=high (from context-map
    enrichment) is left alone even if NOT_CALLED."""
    target = _project(tmp_path, {
        "src/vuln.py": "def entry_point(): pass\n",
        "src/main.py": "x = 1\n",
    })
    checklist = _checklist({
        "src/vuln.py": [{
            "name": "entry_point",
            "kind": "function",
            "priority": "high",
            "priority_reason": "entry_point",
        }],
    })
    marked = mark_unreachable_low_priority(checklist, target)
    assert marked == 0
    func = checklist["files"][0]["items"][0]
    assert func["priority"] == "high"
    assert func["priority_reason"] == "entry_point"


@pytest.mark.usefixtures("_owned_enrichment_key_metadata")
def test_skips_uncertain_dispatch(tmp_path):
    """File using getattr → UNCERTAIN → no downgrade."""
    target = _project(tmp_path, {
        "src/vuln.py": "def affected(): pass\n",
        "src/main.py": (
            "from src import vuln\n"
            "fn = getattr(vuln, 'affected')\n"
            "fn()\n"
        ),
    })
    checklist = _checklist({
        "src/vuln.py": [{"name": "affected", "kind": "function"}],
    })
    marked = mark_unreachable_low_priority(checklist, target)
    assert marked == 0
    func = checklist["files"][0]["items"][0]
    assert "priority" not in func


@pytest.mark.usefixtures("_owned_enrichment_key_metadata")
def test_skips_globals_and_classes(tmp_path):
    """Items with kind != "function" are skipped (only functions
    have call-graph reachability semantics)."""
    target = _project(tmp_path, {
        "src/vuln.py": (
            "x = 1\n"
            "def f(): pass\n"
        ),
    })
    checklist = _checklist({
        "src/vuln.py": [
            {"name": "x", "kind": "global"},
            {"name": "f", "kind": "function"},
        ],
    })
    marked = mark_unreachable_low_priority(checklist, target)
    # f gets marked, x doesn't.
    assert marked == 1
    items = {it["name"]: it for it in checklist["files"][0]["items"]}
    assert "priority" not in items["x"]
    assert items["f"]["priority"] == "low"


@pytest.mark.usefixtures("_owned_enrichment_key_metadata")
def test_handles_empty_checklist(tmp_path):
    target = _project(tmp_path, {"src/x.py": "pass\n"})
    assert mark_unreachable_low_priority({}, target) == 0
    assert mark_unreachable_low_priority({"files": []}, target) == 0


@pytest.mark.usefixtures("_owned_enrichment_key_metadata")
def test_handles_malformed_inputs(tmp_path):
    """Non-dict / non-list shapes degrade gracefully."""
    assert mark_unreachable_low_priority(
        "not a dict",  # type: ignore[arg-type]
        tmp_path,
    ) == 0
    assert mark_unreachable_low_priority(
        {"files": "not a list"}, tmp_path,
    ) == 0
    # Files entry not a dict.
    assert mark_unreachable_low_priority(
        {"files": ["not a dict"]}, tmp_path,
    ) == 0


@pytest.mark.usefixtures("_owned_enrichment_key_metadata")
def test_function_without_name_skipped(tmp_path):
    target = _project(tmp_path, {"src/vuln.py": "def f(): pass\n"})
    checklist = _checklist({
        "src/vuln.py": [
            {"kind": "function"},                   # no name
            {"name": "", "kind": "function"},      # empty name
            {"name": "f", "kind": "function"},
        ],
    })
    marked = mark_unreachable_low_priority(checklist, target)
    # Only ``f`` gets marked.
    assert marked == 1


@pytest.mark.usefixtures("_owned_enrichment_key_metadata")
def test_path_without_extension_skipped(tmp_path):
    """File entry with a path that has no extension can't be
    converted to a module — skipped."""
    target = _project(tmp_path, {"src/x.py": "pass\n"})
    checklist = {
        "files": [
            {"path": "Makefile", "items": [
                {"name": "build", "kind": "function"},
            ]},
        ],
    }
    marked = mark_unreachable_low_priority(checklist, target)
    assert marked == 0


@pytest.mark.usefixtures("_owned_enrichment_key_metadata")
def test_inventory_passed_through(tmp_path):
    """When the caller passes an inventory, no fresh build."""
    target = _project(tmp_path, {
        "src/vuln.py": "def dead(): pass\n",
    })
    checklist = _checklist({
        "src/vuln.py": [{"name": "dead", "kind": "function"}],
    })
    # Build inventory ourselves.
    from core.inventory.builder import build_inventory
    import tempfile
    with tempfile.TemporaryDirectory() as td:
        inv = build_inventory(str(target), td)
    marked = mark_unreachable_low_priority(
        checklist, target, inventory=inv,
    )
    assert marked == 1


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def test_path_to_module():
    assert _path_to_module("packages/foo/bar.py") == "packages.foo.bar"
    assert _path_to_module("Makefile") is None
    assert _path_to_module("") is None


# ---------------------------------------------------------------------------
# Caller-context enrichment
# ---------------------------------------------------------------------------


@pytest.mark.usefixtures("_owned_enrichment_key_metadata")
def test_enrich_caller_context_attaches_counts(tmp_path):
    """A function with two callers gains caller_count_direct=2,
    caller_count_transitive>=2, and direct_caller_names lists
    them."""
    from core.orchestration.reachability_enrichment import (
        enrich_with_caller_context,
    )
    target = _project(tmp_path, {
        "src/vuln.py": (
            "def affected():\n"             # line 1
            "    pass\n"
        ),
        "src/main.py": (
            "from src.vuln import affected\n"
            "def use_a():\n"                 # caller 1
            "    affected()\n"
            "def use_b():\n"                 # caller 2
            "    affected()\n"
        ),
    })
    checklist = _checklist({
        "src/vuln.py": [{
            "name": "affected", "kind": "function",
            "line_start": 1, "line_end": 2,
        }],
    })
    enriched = enrich_with_caller_context(checklist, target)
    assert enriched == 1
    func = checklist["files"][0]["items"][0]
    assert func["caller_count_direct"] == 2
    assert func["caller_count_transitive"] >= 2
    assert func["caller_count_uncertain"] == 0
    assert len(func["direct_caller_names"]) == 2


@pytest.mark.usefixtures("_owned_enrichment_key_metadata")
def test_enrich_caller_context_skips_low_priority(tmp_path):
    """A function already marked priority=low (dead code) doesn't
    need caller context — the LLM is going to deprioritise it
    regardless. Skip to save the lookup."""
    from core.orchestration.reachability_enrichment import (
        enrich_with_caller_context,
    )
    target = _project(tmp_path, {
        "src/vuln.py": "def dead(): pass\n",
    })
    checklist = _checklist({
        "src/vuln.py": [{
            "name": "dead", "kind": "function",
            "line_start": 1, "line_end": 1,
            "priority": "low",
            "priority_reason": "reachability:not_called",
        }],
    })
    enriched = enrich_with_caller_context(checklist, target)
    assert enriched == 0
    func = checklist["files"][0]["items"][0]
    assert "caller_count_direct" not in func


@pytest.mark.usefixtures("_owned_enrichment_key_metadata")
def test_enrich_caller_context_caps_caller_names(tmp_path):
    """``direct_caller_names`` is capped at ``max_direct_caller_names``."""
    from core.orchestration.reachability_enrichment import (
        enrich_with_caller_context,
    )
    target = _project(tmp_path, {
        "src/vuln.py": "def affected(): pass\n",
        "src/main.py": (
            "from src.vuln import affected\n"
            "def c1(): affected()\n"
            "def c2(): affected()\n"
            "def c3(): affected()\n"
            "def c4(): affected()\n"
            "def c5(): affected()\n"
            "def c6(): affected()\n"
            "def c7(): affected()\n"
        ),
    })
    checklist = _checklist({
        "src/vuln.py": [{
            "name": "affected", "kind": "function",
            "line_start": 1, "line_end": 1,
        }],
    })
    enriched = enrich_with_caller_context(
        checklist, target, max_direct_caller_names=3,
    )
    assert enriched == 1
    func = checklist["files"][0]["items"][0]
    assert func["caller_count_direct"] == 7
    assert len(func["direct_caller_names"]) == 3


@pytest.mark.usefixtures("_owned_enrichment_key_metadata")
def test_enrich_caller_context_handles_no_callers(tmp_path):
    """A function with no callers — counts are 0 but the function
    is still enriched (consumer can read 0 to know "lonely")."""
    from core.orchestration.reachability_enrichment import (
        enrich_with_caller_context,
    )
    target = _project(tmp_path, {
        "src/vuln.py": "def lonely(): pass\n",
    })
    checklist = _checklist({
        "src/vuln.py": [{
            "name": "lonely", "kind": "function",
            "line_start": 1, "line_end": 1,
        }],
    })
    enriched = enrich_with_caller_context(checklist, target)
    assert enriched == 1
    func = checklist["files"][0]["items"][0]
    assert func["caller_count_direct"] == 0
    assert func["caller_count_transitive"] == 0
    assert func["direct_caller_names"] == []


@pytest.mark.usefixtures("_owned_enrichment_key_metadata")
def test_enrich_caller_context_skips_non_function_items(tmp_path):
    from core.orchestration.reachability_enrichment import (
        enrich_with_caller_context,
    )
    target = _project(tmp_path, {
        "src/v.py": "x = 1\n",
    })
    checklist = _checklist({
        "src/v.py": [{
            "name": "GLOBAL_VAR", "kind": "global",
            "line_start": 1, "line_end": 1,
        }],
    })
    enriched = enrich_with_caller_context(checklist, target)
    assert enriched == 0
    func = checklist["files"][0]["items"][0]
    assert "caller_count_direct" not in func


@pytest.mark.usefixtures("_owned_enrichment_key_metadata")
def test_enrich_caller_context_handles_missing_line_start(tmp_path):
    """Defensive: a checklist item without line_start can't be
    resolved to an InternalFunction — skip silently."""
    from core.orchestration.reachability_enrichment import (
        enrich_with_caller_context,
    )
    target = _project(tmp_path, {
        "src/v.py": "def f(): pass\n",
    })
    checklist = _checklist({
        "src/v.py": [{
            "name": "f", "kind": "function",
            # line_start missing
        }],
    })
    enriched = enrich_with_caller_context(checklist, target)
    assert enriched == 0


@pytest.mark.usefixtures("_owned_enrichment_key_metadata")
def test_enrich_caller_context_uncertain_caller_counted_separately(
    tmp_path,
):
    """A function called via getattr counts as an UNCERTAIN
    caller — surfaced in caller_count_uncertain."""
    from core.orchestration.reachability_enrichment import (
        enrich_with_caller_context,
    )
    target = _project(tmp_path, {
        "src/v.py": "def affected(q): pass\n",
        "src/dyn.py": (
            "from src import v\n"
            "def dispatch():\n"
            "    fn = getattr(v, 'affected')\n"
            "    fn('x')\n"
        ),
    })
    checklist = _checklist({
        "src/v.py": [{
            "name": "affected", "kind": "function",
            "line_start": 1, "line_end": 1,
        }],
    })
    enriched = enrich_with_caller_context(checklist, target)
    assert enriched == 1
    func = checklist["files"][0]["items"][0]
    assert func["caller_count_uncertain"] >= 1


# ---------------------------------------------------------------------------
# Framework-callable bypass — functions with framework-dispatch
# decorators must NOT be demoted to priority=low even when the static
# call graph shows zero callers.
# ---------------------------------------------------------------------------


@pytest.mark.usefixtures("_owned_enrichment_key_metadata")
class TestFrameworkCallableBypass:
    def test_flask_route_handler_not_demoted(self, tmp_path):
        # A Flask route handler has no in-project callers — only
        # the Flask runtime invokes it via the registered route.
        # Pre-fix this regressed to priority=low; the LLM analysis
        # then deferred on it. With S1, the framework-callable
        # check skips the demotion.
        target = _project(tmp_path, {
            "src/api.py": (
                "from flask import Flask\n"
                "app = Flask(__name__)\n"
                "\n"
                "@app.route('/users')\n"
                "def list_users():\n"
                "    return []\n"
            ),
        })
        checklist = _checklist({
            "src/api.py": [{
                "name": "list_users", "kind": "function",
                "line_start": 5, "line_end": 6,
            }],
        })
        mark_unreachable_low_priority(checklist, target)
        func = checklist["files"][0]["items"][0]
        assert func.get("priority") != "low", (
            "Flask @app.route handler must not be demoted — "
            "framework dispatches to it at runtime"
        )
        # The diagnostic annotation should mark it as
        # framework-callable so operators can see WHY this didn't
        # get a priority downgrade.
        assert func.get("priority_reason") == (
            "reachability:framework_callable"
        )

    def test_django_receiver_naked_decorator_not_demoted(self, tmp_path):
        # Django's @receiver is the bare-name form covered by S1b.
        # Validates that S1b's naked-name set propagates through
        # to the consumer wiring.
        target = _project(tmp_path, {
            "src/signals.py": (
                "from django.dispatch import receiver\n"
                "from django.db.models.signals import post_save\n"
                "\n"
                "@receiver(post_save)\n"
                "def update_profile(sender, instance, **kw):\n"
                "    pass\n"
            ),
        })
        checklist = _checklist({
            "src/signals.py": [{
                "name": "update_profile", "kind": "function",
                "line_start": 5, "line_end": 6,
            }],
        })
        mark_unreachable_low_priority(checklist, target)
        func = checklist["files"][0]["items"][0]
        assert func.get("priority") != "low"

    def test_genuinely_dead_function_still_demoted(self, tmp_path):
        # A function with no callers AND no framework-dispatch
        # decorator IS dead code — the framework-callable bypass
        # must not over-fire on non-decorated functions.
        target = _project(tmp_path, {
            "src/v.py": (
                "def dead(): pass\n"
                "def alive(): pass\n"
            ),
            "src/main.py": (
                "from src.v import alive\n"
                "alive()\n"
            ),
        })
        checklist = _checklist({
            "src/v.py": [
                {"name": "dead", "kind": "function",
                 "line_start": 1, "line_end": 1},
                {"name": "alive", "kind": "function",
                 "line_start": 2, "line_end": 2},
            ],
        })
        mark_unreachable_low_priority(checklist, target)
        funcs = checklist["files"][0]["items"]
        dead = next(f for f in funcs if f["name"] == "dead")
        alive = next(f for f in funcs if f["name"] == "alive")
        assert dead["priority"] == "low"
        assert dead["priority_reason"] == "reachability:not_called"
        assert "priority" not in alive  # called → no demotion at all


@pytest.mark.usefixtures("_owned_enrichment_key_metadata")
class TestRegistrationViaCallBypass:
    """S2: JS / Go function-as-argument registration. A handler
    passed as an identifier argument to a routing call
    (``http.HandleFunc("/x", handler)``, ``app.get("/users",
    handler)``) must NOT be demoted to priority=low even though
    the static graph shows no callers — the framework dispatches
    to it via the registration call.
    """

    def test_allow_unreachable_suppresses_demotion(self, tmp_path):
        # C2: --allow-unreachable opts out of NOT_CALLED demotion.
        # A genuinely-dead function does NOT get priority=low.
        target = _project(tmp_path, {
            "src/v.py": "def dead(): pass\n",
        })
        checklist = _checklist({
            "src/v.py": [{
                "name": "dead", "kind": "function",
                "line_start": 1, "line_end": 1,
            }],
        })
        marked = mark_unreachable_low_priority(
            checklist, target, allow_unreachable=True,
        )
        assert marked == 0
        func = checklist["files"][0]["items"][0]
        assert "priority" not in func, (
            "--allow-unreachable must NOT demote NOT_CALLED functions"
        )
        assert "priority_reason" not in func

    def test_allow_unreachable_still_annotates_framework_callable(
        self, tmp_path,
    ):
        # Framework-callable annotation is affirmative reachability
        # evidence, not a deferral signal — should still apply even
        # under --allow-unreachable (the operator may find it useful
        # to know which functions ARE framework-registered).
        target = _project(tmp_path, {
            "src/api.py": (
                "from flask import Flask\n"
                "app = Flask(__name__)\n"
                "\n"
                "@app.route('/x')\n"
                "def handler():\n"
                "    return 1\n"
            ),
        })
        checklist = _checklist({
            "src/api.py": [{
                "name": "handler", "kind": "function",
                "line_start": 5, "line_end": 6,
            }],
        })
        mark_unreachable_low_priority(
            checklist, target, allow_unreachable=True,
        )
        func = checklist["files"][0]["items"][0]
        # framework_callable annotation still applies
        assert func.get("priority_reason") == (
            "reachability:framework_callable"
        )

    def test_go_handler_registered_via_handlefunc_not_demoted(
        self, tmp_path,
    ):
        try:
            import tree_sitter_go  # noqa: F401
        except ImportError:
            import pytest
            pytest.skip("tree_sitter_go not installed")
        target = _project(tmp_path, {
            "src/main.go": (
                'package main\n'
                'import "net/http"\n'
                'func handler(w http.ResponseWriter, r *http.Request) {}\n'
                'func main() {\n'
                '\thttp.HandleFunc("/x", handler)\n'
                '}\n'
            ),
        })
        checklist = _checklist({
            "src/main.go": [{
                "name": "handler", "kind": "function",
                "line_start": 3, "line_end": 3,
            }],
        })
        mark_unreachable_low_priority(checklist, target)
        func = checklist["files"][0]["items"][0]
        assert func.get("priority") != "low", (
            "Go handler registered via http.HandleFunc must not "
            "be demoted — framework dispatches to it at runtime"
        )
        assert func.get("priority_reason") == (
            "reachability:registered_via_call"
        )


class TestModuleLoadAbortGate:
    """S4: a file whose top-level execution unconditionally aborts
    (raise ImportError / throw / panic / compile_error!) is a whole-
    file reachability gate — every function defined below the abort
    line is dead regardless of in-file call edges. The gate trumps
    CALLED (peers calling the function are equally dead) and trumps
    framework registration (decorator/registration code beneath the
    abort never executes)."""

    def test_all_functions_below_abort_demoted(self, tmp_path):
        # Top-of-module raise → everything below it is dead even
        # though the two functions call each other (which would
        # otherwise read CALLED for `helper`).
        target = _project(tmp_path, {
            "src/disabled.py": (
                "import os\n"
                "raise ImportError('module disabled')\n"
                "\n"
                "def entry(cmd):\n"
                "    return helper(cmd)\n"
                "\n"
                "def helper(cmd):\n"
                "    return os.system(cmd)\n"
            ),
        })
        checklist = _checklist({
            "src/disabled.py": [
                {"name": "entry", "kind": "function",
                 "line_start": 4, "line_end": 5},
                {"name": "helper", "kind": "function",
                 "line_start": 7, "line_end": 8},
            ],
        })
        marked = mark_unreachable_low_priority(checklist, target)
        assert marked == 2
        funcs = {f["name"]: f for f in checklist["files"][0]["items"]}
        for name in ("entry", "helper"):
            assert funcs[name]["priority"] == "low"
            assert funcs[name]["priority_reason"] == (
                "reachability:module_aborts"
            )

    def test_function_above_abort_not_module_demoted(self, tmp_path):
        # A function whose def lies ABOVE the abort line ran (and
        # could have registered) before the abort fired — the S4
        # gate must not fire for it. It falls through to normal
        # call-graph logic.
        target = _project(tmp_path, {
            "src/mixed.py": (
                "def early(cmd):\n"           # line 1
                "    return cmd\n"             # line 2
                "raise SystemExit(1)\n"        # line 3
                "def late(cmd):\n"             # line 4
                "    return cmd\n"             # line 5
            ),
            "src/main.py": (
                "from src.mixed import early\n"
                "early('x')\n"
            ),
        })
        checklist = _checklist({
            "src/mixed.py": [
                {"name": "early", "kind": "function",
                 "line_start": 1, "line_end": 2},
                {"name": "late", "kind": "function",
                 "line_start": 4, "line_end": 5},
            ],
        })
        mark_unreachable_low_priority(checklist, target)
        funcs = {f["name"]: f for f in checklist["files"][0]["items"]}
        # `late` is below the abort → module_aborts demotion.
        assert funcs["late"]["priority"] == "low"
        assert funcs["late"]["priority_reason"] == (
            "reachability:module_aborts"
        )
        # `early` is above the abort → S4 gate did NOT fire. It has
        # a real caller (main.py) so it isn't NOT_CALLED-demoted
        # either; the key assertion is that its reason is not the
        # module-abort reason.
        assert funcs["early"].get("priority_reason") != (
            "reachability:module_aborts"
        )

    def test_module_abort_trumps_framework_callable(self, tmp_path):
        # Even a Flask route handler is dead if its @app.route
        # decorator sits below a module-load abort — the decorator
        # never runs, so the route is never registered.
        target = _project(tmp_path, {
            "src/api.py": (
                "from flask import Flask\n"
                "raise ImportError('disabled')\n"
                "app = Flask(__name__)\n"
                "\n"
                "@app.route('/users')\n"
                "def list_users():\n"
                "    return []\n"
            ),
        })
        checklist = _checklist({
            "src/api.py": [{
                "name": "list_users", "kind": "function",
                "line_start": 6, "line_end": 7,
            }],
        })
        mark_unreachable_low_priority(checklist, target)
        func = checklist["files"][0]["items"][0]
        assert func["priority"] == "low"
        assert func["priority_reason"] == "reachability:module_aborts"

    def test_prior_factory_call_declines_whole_file_abort(self, tmp_path):
        # An earlier factory call may execute code. Preserve the detector's
        # conservative refusal rather than erase that work with a later raise.
        target = _project(tmp_path, {
            "src/api.py": (
                "from flask import Flask\n"
                "app = Flask(__name__)\n"
                "raise ImportError('disabled')\n"
                "\n"
                "@app.route('/users')\n"
                "def list_users():\n"
                "    return []\n"
            ),
        })
        checklist = _checklist({
            "src/api.py": [{
                "name": "list_users", "kind": "function",
                "line_start": 6, "line_end": 7,
            }],
        })
        mark_unreachable_low_priority(checklist, target)
        func = checklist["files"][0]["items"][0]
        assert func.get("priority") != "low"
        assert func.get("priority_reason") != "reachability:module_aborts"


    def test_allow_unreachable_suppresses_module_abort_demotion(
        self, tmp_path,
    ):
        target = _project(tmp_path, {
            "src/disabled.py": (
                "raise ImportError('module disabled')\n"
                "def vuln(cmd):\n"
                "    import os; os.system(cmd)\n"
            ),
        })
        checklist = _checklist({
            "src/disabled.py": [{
                "name": "vuln", "kind": "function",
                "line_start": 2, "line_end": 3,
            }],
        })
        marked = mark_unreachable_low_priority(
            checklist, target, allow_unreachable=True,
        )
        assert marked == 0
        func = checklist["files"][0]["items"][0]
        assert "priority" not in func
        assert func.get("priority_reason") != "reachability:module_aborts"

    def test_allow_unreachable_framework_handler_in_aborting_file_not_live(
        self, tmp_path,
    ):
        # A framework handler defined BELOW a top-level abort: its @route
        # decorator never runs (the file aborts on import), so it is NOT
        # affirmatively framework-reachable. Under allow_unreachable it is not
        # demoted AND not annotated framework_callable — the whole-file abort
        # witness shadows the framework signal (the unified classifier checks
        # module_aborts before framework). [pr11 behaviour refinement]
        target = _project(tmp_path, {
            "src/disabled.py": (
                "raise ImportError('disabled')\n"
                "@app.route('/y')\n"
                "def handler(q):\n"
                "    cursor.execute(q)\n"
            ),
        })
        checklist = _checklist({
            "src/disabled.py": [{
                "name": "handler", "kind": "function",
                "line_start": 3, "line_end": 4,
            }],
        })
        mark_unreachable_low_priority(
            checklist, target, allow_unreachable=True,
        )
        func = checklist["files"][0]["items"][0]
        assert func.get("priority") != "low"          # isolation: not demoted
        assert func.get("priority_reason") != (        # but NOT called live
            "reachability:framework_callable"
        )

    def test_clean_file_not_module_demoted(self, tmp_path):
        # No abort → S4 gate dormant; normal NOT_CALLED logic only.
        target = _project(tmp_path, {
            "src/v.py": (
                "def dead(): pass\n"
                "def alive(): pass\n"
            ),
            "src/main.py": (
                "from src.v import alive\n"
                "alive()\n"
            ),
        })
        checklist = _checklist({
            "src/v.py": [
                {"name": "dead", "kind": "function",
                 "line_start": 1, "line_end": 1},
                {"name": "alive", "kind": "function",
                 "line_start": 2, "line_end": 2},
            ],
        })
        mark_unreachable_low_priority(checklist, target)
        funcs = {f["name"]: f for f in checklist["files"][0]["items"]}
        # dead → NOT_CALLED (not module_aborts), alive → untouched.
        assert funcs["dead"]["priority_reason"] == (
            "reachability:not_called"
        )
        assert "priority" not in funcs["alive"]


@pytest.mark.usefixtures("_owned_enrichment_key_metadata")
class TestLexicalDeadGate:
    """S3: functions defined inside an always-false guard
    (``if False:`` / ``if (false) {…}`` / ``#[cfg(any())]``) never
    bind — the guard body never runs / compiles. The gate trumps
    CALLED (two dead-scope functions calling each other read as
    mutually CALLED) and framework registration."""

    def test_function_in_if_false_demoted(self, tmp_path):
        # dead_a and dead_b call each other inside `if False:`, so
        # the static graph reads both CALLED — but the whole scope
        # is dead.
        target = _project(tmp_path, {
            "src/mod.py": (
                "if False:\n"
                "    def dead_a(x):\n"
                "        return dead_b(x)\n"
                "    def dead_b(x):\n"
                "        return dead_a(x)\n"
                "\n"
                "def live():\n"
                "    return 1\n"
            ),
        })
        checklist = _checklist({
            "src/mod.py": [
                {"name": "dead_a", "kind": "function",
                 "line_start": 2, "line_end": 3},
                {"name": "dead_b", "kind": "function",
                 "line_start": 4, "line_end": 5},
                {"name": "live", "kind": "function",
                 "line_start": 7, "line_end": 8},
            ],
        })
        mark_unreachable_low_priority(checklist, target)
        funcs = {f["name"]: f for f in checklist["files"][0]["items"]}
        for name in ("dead_a", "dead_b"):
            assert funcs[name]["priority"] == "low"
            assert funcs[name]["priority_reason"] == (
                "reachability:lexical_dead"
            )

    def test_allow_unreachable_suppresses_lexical_dead(self, tmp_path):
        target = _project(tmp_path, {
            "src/mod.py": (
                "if False:\n"
                "    def dead(x):\n"
                "        return x\n"
            ),
        })
        checklist = _checklist({
            "src/mod.py": [{
                "name": "dead", "kind": "function",
                "line_start": 2, "line_end": 3,
            }],
        })
        marked = mark_unreachable_low_priority(
            checklist, target, allow_unreachable=True,
        )
        assert marked == 0
        func = checklist["files"][0]["items"][0]
        assert "priority" not in func

    def test_live_function_not_lexical_demoted(self, tmp_path):
        # A function with a dead `if False:` block INSIDE its body is
        # itself live — only the inner statements are dead, and there's
        # no nested function to tag. The function must not be demoted.
        target = _project(tmp_path, {
            "src/mod.py": (
                "def handler(x):\n"
                "    if False:\n"
                "        unreachable_call(x)\n"
                "    return x\n"
            ),
            "src/main.py": (
                "from src.mod import handler\n"
                "handler('x')\n"
            ),
        })
        checklist = _checklist({
            "src/mod.py": [{
                "name": "handler", "kind": "function",
                "line_start": 1, "line_end": 4,
            }],
        })
        mark_unreachable_low_priority(checklist, target)
        func = checklist["files"][0]["items"][0]
        assert func.get("priority_reason") != "reachability:lexical_dead"


class TestEntryReachabilityGate:
    """U7: entry-point forward reachability. Catches the dead-island (a
    function that reads CALLED but no path from any entry reaches it) and
    keeps exported/non-static entries that 1-hop NOT_CALLED would wrongly
    demote. CI-safe: a synthetic inventory (visibility + call edges) is
    passed in, so no tree-sitter grammar is needed."""

    def _synthetic_c(self):
        items = [
            {"name": "api", "kind": "function", "line_start": 1,
             "metadata": {"visibility": None}},           # non-static entry
            {"name": "isl_a", "kind": "function", "line_start": 5,
             "metadata": {"visibility": "static"}},
            {"name": "isl_b", "kind": "function", "line_start": 9,
             "metadata": {"visibility": "static"}},
        ]
        calls = [
            {"caller": "isl_a", "chain": ["isl_b"], "line": 6},
            {"caller": "isl_b", "chain": ["isl_a"], "line": 10},
        ]
        inv = {"files": [{"path": "app.c", "language": "c",
                          "items": items,
                          "call_graph": {"imports": {}, "calls": calls}}]}
        checklist = {"files": [{"path": "app.c", "items": items}]}
        return inv, checklist

    def test_dead_island_demoted(self, tmp_path):
        inv, checklist = self._synthetic_c()
        mark_unreachable_low_priority(checklist, tmp_path, inventory=inv)
        funcs = {f["name"]: f for f in checklist["files"][0]["items"]}
        for n in ("isl_a", "isl_b"):
            assert funcs[n]["priority"] == "low"
            assert funcs[n]["priority_reason"] == (
                "reachability:no_path_from_entry"
            )

    def test_non_static_entry_not_demoted(self, tmp_path):
        # The library-API fix: an exported (non-static) function with no
        # in-project caller is an entry → must NOT be demoted (1-hop
        # NOT_CALLED would have wrongly demoted it).
        inv, checklist = self._synthetic_c()
        mark_unreachable_low_priority(checklist, tmp_path, inventory=inv)
        funcs = {f["name"]: f for f in checklist["files"][0]["items"]}
        assert funcs["api"].get("priority") != "low"

    def test_allow_unreachable_suppresses_no_path_demotion(self, tmp_path):
        inv, checklist = self._synthetic_c()
        marked = mark_unreachable_low_priority(
            checklist, tmp_path, inventory=inv, allow_unreachable=True,
        )
        funcs = {f["name"]: f for f in checklist["files"][0]["items"]}
        assert funcs["isl_a"].get("priority") != "low"
        assert marked == 0


class TestBuildExcludedGate:
    """Gap 1: a build-excluded file (Go ``//go:build ignore``) is never
    compiled, so every function in it demotes — even ``main``/``init``, which
    are normally Go entries. Heuristic → soft-demote, respects
    allow_unreachable. Synthetic inventory keeps this tree-sitter-independent."""

    def _synthetic_go(self):
        items = [
            {"name": "main", "kind": "function", "line_start": 4},
            {"name": "run", "kind": "function", "line_start": 5},
        ]
        inv = {"files": [{
            "path": "gen.go", "language": "go", "items": items,
            "build_excluded": {"line": 1, "summary": "//go:build ignore"},
            "call_graph": {"imports": {}, "calls": []},
        }]}
        checklist = {"files": [{"path": "gen.go", "items": items}]}
        return inv, checklist

    def test_build_excluded_demotes_every_function(self, tmp_path):
        inv, checklist = self._synthetic_go()
        marked = mark_unreachable_low_priority(
            checklist, tmp_path, inventory=inv,
        )
        assert marked == 2
        funcs = {f["name"]: f for f in checklist["files"][0]["items"]}
        for name in ("main", "run"):
            assert funcs[name]["priority"] == "low"
            assert funcs[name]["priority_reason"] == (
                "reachability:build_excluded"
            )

    def test_allow_unreachable_suppresses_build_excluded_demotion(
        self, tmp_path,
    ):
        inv, checklist = self._synthetic_go()
        marked = mark_unreachable_low_priority(
            checklist, tmp_path, inventory=inv, allow_unreachable=True,
        )
        assert marked == 0
        funcs = {f["name"]: f for f in checklist["files"][0]["items"]}
        assert funcs["main"].get("priority_reason") != (
            "reachability:build_excluded"
        )


class TestBareNameJoinDiscipline:
    """Frida evidence joins by bare name; same-named functions across
    TUs (classic C ``static``) must never inherit UNQUALIFIED
    "observed at runtime" evidence — the un-executed twin gets a
    ``name_only_match`` marker consumers can discount."""

    @staticmethod
    def _two_tu_checklist():
        return {"files": [
            {"path": "src/a.c",
             "items": [{"name": "init", "line_start": 3}]},
            {"path": "src/b.c",
             "items": [{"name": "init", "line_start": 9}]},
        ]}

    def test_collision_without_callsite_marks_name_only(self, tmp_path):
        from core.orchestration.frida_validation_bridge import (
            RuntimeEvidence,
        )
        from core.orchestration.reachability_enrichment import (
            enrich_with_frida_traces,
        )
        checklist = self._two_tu_checklist()
        evidence = {"init": RuntimeEvidence(
            function_observed=True, call_count=1,
            trace_id="/out/frida_run_1")}
        n = enrich_with_frida_traces(
            checklist, tmp_path, evidence_map=evidence)
        assert n == 2
        for file_entry in checklist["files"]:
            trace = file_entry["items"][0]["metadata"][
                "frida_runtime_trace"]
            assert trace["observed"] is True
            assert trace["name_only_match"] is True

    def test_resolved_callsite_disambiguates_the_twins(self, tmp_path):
        from core.orchestration.frida_validation_bridge import (
            RuntimeEvidence,
        )
        from core.orchestration.reachability_enrichment import (
            enrich_with_frida_traces,
        )
        checklist = self._two_tu_checklist()
        evidence = {"init": RuntimeEvidence(
            function_observed=True, call_count=1,
            trace_id="/out/frida_run_1",
            observed_callsites=[{"module": "mybin", "offset": "0x10",
                                 "source": "/build/src/a.c:4"}])}
        enrich_with_frida_traces(checklist, tmp_path,
                                 evidence_map=evidence)
        by_path = {fe["path"]: fe["items"][0] for fe in checklist["files"]}
        a_trace = by_path["src/a.c"]["metadata"]["frida_runtime_trace"]
        b_trace = by_path["src/b.c"]["metadata"]["frida_runtime_trace"]
        assert "name_only_match" not in a_trace
        assert b_trace["name_only_match"] is True

    def test_unique_name_keeps_unqualified_evidence(self, tmp_path):
        from core.orchestration.frida_validation_bridge import (
            RuntimeEvidence,
        )
        from core.orchestration.reachability_enrichment import (
            enrich_with_frida_traces,
        )
        checklist = {"files": [
            {"path": "src/a.c",
             "items": [{"name": "init", "line_start": 3}]},
        ]}
        evidence = {"init": RuntimeEvidence(
            function_observed=True, call_count=1,
            trace_id="/out/frida_run_1")}
        enrich_with_frida_traces(checklist, tmp_path,
                                 evidence_map=evidence)
        trace = checklist["files"][0]["items"][0]["metadata"][
            "frida_runtime_trace"]
        assert "name_only_match" not in trace

    def test_call_edge_collision_marked(self, tmp_path):
        from core.orchestration.reachability_enrichment import (
            enrich_with_frida_call_edges,
        )
        checklist = self._two_tu_checklist()
        edge_map = {"init": {"call_count": 2, "callers": ["dispatch"],
                             "trace_id": "/out/frida_run_1"}}
        n = enrich_with_frida_call_edges(
            checklist, tmp_path, edge_map=edge_map)
        assert n == 2
        for file_entry in checklist["files"]:
            edge = file_entry["items"][0]["metadata"]["frida_call_edge"]
            assert edge["observed"] is True
            assert edge["name_only_match"] is True

    def test_call_edge_unique_name_unqualified(self, tmp_path):
        from core.orchestration.reachability_enrichment import (
            enrich_with_frida_call_edges,
        )
        checklist = {"files": [
            {"path": "src/a.c",
             "items": [{"name": "init", "line_start": 3}]},
        ]}
        edge_map = {"init": {"call_count": 2, "callers": ["dispatch"],
                             "trace_id": "/out/frida_run_1"}}
        enrich_with_frida_call_edges(
            checklist, tmp_path, edge_map=edge_map)
        edge = checklist["files"][0]["items"][0]["metadata"][
            "frida_call_edge"]
        assert "name_only_match" not in edge
