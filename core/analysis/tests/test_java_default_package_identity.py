"""An unqualified declaring class belongs to the caller's exact package."""

import hashlib
import os
from pathlib import Path

import pytest

from core.analysis import const_fold_java, java_xfile_const


_PIN_NAMES = (
    "ANALYSIS_DEFAULT_PACKAGE_EXPECTED_ROOT",
    "ANALYSIS_DEFAULT_PACKAGE_XFILE_SHA256",
    "ANALYSIS_DEFAULT_PACKAGE_FOLD_SHA256",
)


def _assert_original_origins():
    root = Path(__file__).resolve().parents[3]
    paths = [Path(module.__file__).resolve()
             for module in (java_xfile_const, const_fold_java)]
    assert paths == [root / "core/analysis/java_xfile_const.py",
                     root / "core/analysis/const_fold_java.py"]
    pins = tuple(os.environ.get(name) for name in _PIN_NAMES)
    if any(value is not None for value in pins):
        assert all(value for value in pins), "partial or empty package diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert [hashlib.sha256(path.read_bytes()).hexdigest()
                for path in paths] == list(pins[1:])


@pytest.fixture(autouse=True)
def _original_production_origin():
    _assert_original_origins()


def _owner(package, value):
    prefix = f"package {package}; " if package else ""
    return (prefix + "public class Names { public static final String VALUE = "
            + f'"{value}"; public static String value() {{ return "{value}"; }} }}')


def _resolver(tmp_path, caller_package, sources, *, imports="", missing_current=False):
    current = tmp_path / "caller/Main.java"
    current.parent.mkdir(parents=True)
    if not missing_current:
        prefix = f"package {caller_package}; " if caller_package else ""
        current.write_text(prefix + imports + " class Main {}", encoding="utf-8")
    for relative, content in sources.items():
        path = tmp_path / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    resolver = java_xfile_const.XFileConst(str(current), str(tmp_path))
    if missing_current:
        assert not resolver.ok, "unreadable caller must fail original source admission"
        # Source admission failure is distinct from grammar availability. Use
        # the already-written owned fixture to retain genuine API readiness.
        ready = java_xfile_const.XFileConst(str(tmp_path / "Names.java"), str(tmp_path))
        assert ready.ok, "original retained Java grammar required; unavailable is not a pass"
    else:
        assert resolver.ok, "original retained Java grammar required; unavailable is not a pass"
    return resolver


def _read(resolver, kind, chain="Names", allow_taint_free=False):
    if kind == "field":
        return resolver.resolve_field(chain, "VALUE", allow_taint_free)
    return resolver.resolve_method(chain, "value", 0, allow_taint_free)


@pytest.mark.parametrize("kind", ["field", "method"])
@pytest.mark.parametrize("allow_taint_free", [False, True])
def test_named_package_cannot_borrow_default_package_constant(
        tmp_path, kind, allow_taint_free):
    resolver = _resolver(tmp_path, "app", {"Names.java": _owner("", "wrong")})
    assert _read(resolver, kind, allow_taint_free=allow_taint_free) is const_fold_java.REFUSE
    assert _read(resolver, kind, allow_taint_free=allow_taint_free) is const_fold_java.REFUSE


@pytest.mark.parametrize("kind", ["field", "method"])
@pytest.mark.parametrize("reverse", [False, True])
def test_unrelated_default_package_does_not_hide_real_same_package_owner(
        tmp_path, kind, reverse):
    rows = [("Names.java", _owner("", "wrong")),
            ("app/Names.java", _owner("app", "right"))]
    resolver = _resolver(tmp_path, "app", dict(reversed(rows) if reverse else rows))
    assert _read(resolver, kind) == "right"


@pytest.mark.parametrize("kind", ["field", "method"])
@pytest.mark.parametrize("package", ["", "app", "nested.app"])
def test_exact_same_package_positives(tmp_path, kind, package):
    resolver = _resolver(tmp_path, package, {"Names.java": _owner(package, "same")})
    assert _read(resolver, kind) == "same"


@pytest.mark.parametrize("kind", ["field", "method"])
def test_default_package_keeps_own_owner_among_named_packages(tmp_path, kind):
    resolver = _resolver(tmp_path, "", {
        "Names.java": _owner("", "default"),
        "other/Names.java": _owner("other", "other"),
    })
    assert _read(resolver, kind) == "default"


@pytest.mark.parametrize("kind", ["field", "method"])
def test_explicit_import_still_selects_its_declaring_package(tmp_path, kind):
    resolver = _resolver(tmp_path, "app", {
        "Names.java": _owner("", "wrong"),
        "app/Names.java": _owner("app", "wrong-app"),
        "other/Names.java": _owner("other", "imported"),
    }, imports="import other.Names;")
    assert _read(resolver, kind) == "imported"


@pytest.mark.parametrize("kind", ["field", "method"])
def test_explicit_qualified_chain_still_selects_declaring_package(tmp_path, kind):
    resolver = _resolver(tmp_path, "app", {
        "Names.java": _owner("", "wrong"),
        "other/Names.java": _owner("other", "qualified"),
    })
    assert _read(resolver, kind, "other.Names") == "qualified"


@pytest.mark.parametrize("kind", ["field", "method"])
def test_duplicate_own_package_remains_ambiguous(tmp_path, kind):
    resolver = _resolver(tmp_path, "app", {
        "first/Names.java": _owner("app", "one"),
        "second/Names.java": _owner("app", "two"),
    })
    assert _read(resolver, kind) is const_fold_java.REFUSE


@pytest.mark.parametrize("kind", ["field", "method"])
def test_unreadable_caller_package_cannot_prove_default_package(tmp_path, kind):
    resolver = _resolver(tmp_path, "", {"Names.java": _owner("", "unknown")},
                         missing_current=True)
    assert _read(resolver, kind) is const_fold_java.REFUSE


def test_generic_collection_needs_no_task_diagnostic_environment(monkeypatch):
    for name in _PIN_NAMES:
        monkeypatch.delenv(name, raising=False)
    _assert_original_origins()


@pytest.mark.parametrize("supplied", [{0: "x"}, {1: "x"}, {2: "x"},
                                      {0: "", 1: "", 2: ""}])
def test_partial_or_empty_diagnostic_pins_refuse(monkeypatch, supplied):
    for name in _PIN_NAMES:
        monkeypatch.delenv(name, raising=False)
    for index, value in supplied.items():
        monkeypatch.setenv(_PIN_NAMES[index], value)
    with pytest.raises(AssertionError, match="partial or empty"):
        _assert_original_origins()
