"""Pure default-grant construction; no sandbox or child is started."""

from core.sandbox.context import _ambient_pseudo_read_paths, _key_protected_read_paths


def test_ordinary_defaults_retain_both_pseudo_roots():
    assert _ambient_pseudo_read_paths(False) == ("/proc", "/sys")


def test_degraded_defaults_withhold_both_pseudo_roots():
    assert _ambient_pseudo_read_paths(True) == ()


def test_key_plan_withdraws_only_ambient_roots_without_mutation():
    original = ["/usr", "/proc", "/sys", "/owned/target"]
    assert _key_protected_read_paths(original, ("/proc", "/sys"), []) == [
        "/usr", "/owned/target",
    ]
    assert original == ["/usr", "/proc", "/sys", "/owned/target"]


def test_explicit_pseudo_root_keeps_original_admission_obligation():
    assert _key_protected_read_paths(
        ["/usr", "/proc", "/sys"], ("/proc", "/sys"), ["/sys"],
    ) == ["/usr", "/sys"]


def test_no_ambient_roots_does_not_discard_explicit_grants():
    assert _key_protected_read_paths(["/sys"], (), ["/sys"]) == ["/sys"]
    assert _key_protected_read_paths(None, (), []) is None
