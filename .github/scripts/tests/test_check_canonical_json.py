"""Detector-correctness tests for the canonical-JSON guardrail.

Pins both contractual behaviours of the gate:

  1. PASS on the real repo tree — every canonical site is either
     migrated to ``core.json.dumps_canonical`` or baselined with a
     note (``test_real_tree_is_clean``).
  2. FAIL on a deliberately-injected raw ``json.dumps`` inside a
     canonical module (``test_injected_raw_dumps_in_canonical_module_fails``).

Plus unit coverage of the two detector rules on synthetic trees.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

from core.testing.module_registry import module_registry_scope

_SCRIPT = Path(__file__).resolve().parents[1] / "check_canonical_json.py"
_REPO_ROOT = Path(__file__).resolve().parents[3]


@pytest.fixture(scope="module")
def det():
    with patch.object(sys, "path", [str(_SCRIPT.parent), *sys.path]):
        with module_registry_scope("check_canonical_json", "ast_census", "runtime_universe"):
            import check_canonical_json as mod
    if mod.__file__ is None or Path(mod.__file__).resolve() != _SCRIPT.resolve():
        raise ImportError("check_canonical_json belongs to a different checkout")
    return mod


def _tree(tmp_path: Path, rel: str, body: str) -> Path:
    p = tmp_path / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(body, encoding="utf-8")
    return tmp_path


class TestRule1RawDumpsInCanonicalModule:
    def test_raw_dumps_in_canonical_module_flagged(
            self, det, tmp_path: Path) -> None:
        root = _tree(tmp_path, "core/coverage/journal_mac.py", (
            "import json\n"
            "def row_sha256(row):\n"
            "    return json.dumps(row, sort_keys=True)\n"
        ))
        keys = {det.finding_key(f) for f in det.scan_tree(root)}
        assert ("raw_dumps_in_canonical_module:"
                "core/coverage/journal_mac.py:row_sha256") in keys

    def test_aliased_and_local_imports_caught(
            self, det, tmp_path: Path) -> None:
        root = _tree(tmp_path, "core/coverage/journal_mac.py", (
            "def sneak(row):\n"
            "    import json as _j\n"
            "    return _j.dumps(row)\n"
            "def sneak2(row):\n"
            "    from json import dumps as d\n"
            "    return d(row)\n"
        ))
        keys = {det.finding_key(f) for f in det.scan_tree(root)}
        assert ("raw_dumps_in_canonical_module:"
                "core/coverage/journal_mac.py:sneak") in keys
        assert ("raw_dumps_in_canonical_module:"
                "core/coverage/journal_mac.py:sneak2") in keys

    def test_dumps_canonical_call_is_clean(
            self, det, tmp_path: Path) -> None:
        root = _tree(tmp_path, "core/coverage/journal_mac.py", (
            "from core.json.utils import dumps_canonical\n"
            "def row_sha256(row):\n"
            "    return dumps_canonical(row)\n"
        ))
        assert det.scan_tree(root) == []

    def test_non_canonical_module_not_rule1_flagged(
            self, det, tmp_path: Path) -> None:
        root = _tree(tmp_path, "core/some/display.py", (
            "import json\n"
            "def show(x):\n"
            "    print(json.dumps(x))\n"
        ))
        rules = {f["rule"] for f in det.scan_tree(root)}
        assert "raw_dumps_in_canonical_module" not in rules


class TestRule2DumpsFlowsToHash:
    def test_nested_dumps_in_hash_call_flagged(
            self, det, tmp_path: Path) -> None:
        root = _tree(tmp_path, "core/newmod.py", (
            "import hashlib, json\n"
            "def fingerprint(x):\n"
            "    return hashlib.sha256(\n"
            "        json.dumps(x, sort_keys=True).encode()).hexdigest()\n"
        ))
        keys = {det.finding_key(f) for f in det.scan_tree(root)}
        assert "dumps_flows_to_hash:core/newmod.py:fingerprint" in keys

    def test_flow_via_local_name_flagged(self, det, tmp_path: Path) -> None:
        root = _tree(tmp_path, "packages/p/newmod.py", (
            "import hashlib, json\n"
            "def fingerprint(x):\n"
            "    encoded = json.dumps(x, sort_keys=True)\n"
            "    payload = encoded.encode('utf-8')\n"
            "    return hashlib.sha256(payload).hexdigest()\n"
        ))
        keys = {det.finding_key(f) for f in det.scan_tree(root)}
        assert "dumps_flows_to_hash:packages/p/newmod.py:fingerprint" in keys

    def test_hmac_flow_flagged(self, det, tmp_path: Path) -> None:
        root = _tree(tmp_path, "core/newmod.py", (
            "import hmac, json\n"
            "def token(key, x):\n"
            "    msg = json.dumps(x).encode()\n"
            "    return hmac.new(key, msg, 'sha256').hexdigest()\n"
        ))
        keys = {det.finding_key(f) for f in det.scan_tree(root)}
        assert "dumps_flows_to_hash:core/newmod.py:token" in keys

    def test_display_dumps_without_hash_is_clean(
            self, det, tmp_path: Path) -> None:
        root = _tree(tmp_path, "core/newmod.py", (
            "import hashlib, json\n"
            "def show(x):\n"
            "    print(json.dumps(x))\n"
            "def unrelated(b: bytes):\n"
            "    return hashlib.sha256(b).hexdigest()\n"
        ))
        assert det.scan_tree(root) == []

    def test_taint_does_not_leak_across_functions(
            self, det, tmp_path: Path) -> None:
        root = _tree(tmp_path, "core/newmod.py", (
            "import hashlib, json\n"
            "def a(x):\n"
            "    encoded = json.dumps(x)\n"
            "    return encoded\n"
            "def b(encoded: bytes):\n"
            "    return hashlib.sha256(encoded).hexdigest()\n"
        ))
        assert det.scan_tree(root) == []

    def test_incremental_update_form_flagged(
            self, det, tmp_path: Path) -> None:
        """h = hashlib.sha256(); h.update(json.dumps(...)) — the
        incremental feed is the same canonical lane as the
        constructor-argument form."""
        root = _tree(tmp_path, "core/newmod.py", (
            "import hashlib, json\n"
            "def fingerprint(x):\n"
            "    h = hashlib.sha256()\n"
            "    h.update(json.dumps(x, sort_keys=True).encode())\n"
            "    return h.hexdigest()\n"
        ))
        keys = {det.finding_key(f) for f in det.scan_tree(root)}
        assert "dumps_flows_to_hash:core/newmod.py:fingerprint" in keys

    def test_incremental_update_via_tainted_name_flagged(
            self, det, tmp_path: Path) -> None:
        root = _tree(tmp_path, "core/newmod.py", (
            "import hashlib, json\n"
            "def fingerprint(x):\n"
            "    encoded = json.dumps(x).encode()\n"
            "    h = hashlib.sha256()\n"
            "    h.update(encoded)\n"
            "    return h.hexdigest()\n"
        ))
        keys = {det.finding_key(f) for f in det.scan_tree(root)}
        assert "dumps_flows_to_hash:core/newmod.py:fingerprint" in keys

    def test_chained_update_on_constructor_flagged(
            self, det, tmp_path: Path) -> None:
        root = _tree(tmp_path, "core/newmod.py", (
            "import hashlib, json\n"
            "def feed(x):\n"
            "    hashlib.sha256().update(json.dumps(x).encode())\n"
        ))
        keys = {det.finding_key(f) for f in det.scan_tree(root)}
        assert "dumps_flows_to_hash:core/newmod.py:feed" in keys

    def test_update_with_untainted_data_is_clean(
            self, det, tmp_path: Path) -> None:
        root = _tree(tmp_path, "core/newmod.py", (
            "import hashlib, json\n"
            "def fingerprint(x, raw: bytes):\n"
            "    print(json.dumps(x))\n"
            "    h = hashlib.sha256()\n"
            "    h.update(raw)\n"
            "    return h.hexdigest()\n"
        ))
        assert det.scan_tree(root) == []

    def test_tuple_unpack_taint_flagged(
            self, det, tmp_path: Path) -> None:
        """a, b = json.dumps(x), other — the unpacked name carries
        the dumps output into the hash."""
        root = _tree(tmp_path, "core/newmod.py", (
            "import hashlib, json\n"
            "def fingerprint(x, other):\n"
            "    encoded, meta = json.dumps(x), other\n"
            "    return hashlib.sha256(encoded.encode()).hexdigest()\n"
        ))
        keys = {det.finding_key(f) for f in det.scan_tree(root)}
        assert "dumps_flows_to_hash:core/newmod.py:fingerprint" in keys

    def test_tuple_unpack_position_precision(
            self, det, tmp_path: Path) -> None:
        """Positional tuple assignment taints only the position that
        received the dumps output — hashing the OTHER element stays
        clean."""
        root = _tree(tmp_path, "core/newmod.py", (
            "import hashlib, json\n"
            "def fingerprint(x, other: bytes):\n"
            "    encoded, meta = json.dumps(x), other\n"
            "    return hashlib.sha256(meta).hexdigest()\n"
        ))
        assert det.scan_tree(root) == []

    def test_tuple_unpack_from_call_taints_all_names(
            self, det, tmp_path: Path) -> None:
        """A non-literal RHS containing dumps taints every unpacked
        name (conservative fallback)."""
        root = _tree(tmp_path, "core/newmod.py", (
            "import hashlib, json\n"
            "def fingerprint(x):\n"
            "    a, b = (json.dumps(x), 1) if x else ('', 2)\n"
            "    return hashlib.sha256(b).hexdigest()\n"
        ))
        keys = {det.finding_key(f) for f in det.scan_tree(root)}
        assert "dumps_flows_to_hash:core/newmod.py:fingerprint" in keys

    def test_annotated_assignment_taint_flagged(
            self, det, tmp_path: Path) -> None:
        root = _tree(tmp_path, "core/newmod.py", (
            "import hashlib, json\n"
            "def fingerprint(x):\n"
            "    encoded: str = json.dumps(x)\n"
            "    return hashlib.sha256(encoded.encode()).hexdigest()\n"
        ))
        keys = {det.finding_key(f) for f in det.scan_tree(root)}
        assert "dumps_flows_to_hash:core/newmod.py:fingerprint" in keys


class TestRuleSubstrateDumpsFlowsToHash:
    """dumps_display / dumps_artifact output is encoder-dependent —
    feeding it to a hash forks digests across hosts."""

    def test_display_into_hash_flagged(
            self, det, tmp_path: Path) -> None:
        root = _tree(tmp_path, "core/newmod.py", (
            "import hashlib\n"
            "from core.json import dumps_display\n"
            "def fingerprint(x):\n"
            "    s = dumps_display(x)\n"
            "    return hashlib.sha256(s.encode()).hexdigest()\n"
        ))
        keys = {det.finding_key(f) for f in det.scan_tree(root)}
        assert ("substrate_dumps_flows_to_hash:core/newmod.py:fingerprint"
                ) in keys

    def test_artifact_into_hash_update_flagged(
            self, det, tmp_path: Path) -> None:
        root = _tree(tmp_path, "core/newmod.py", (
            "import hashlib\n"
            "from core.json import dumps_artifact\n"
            "def fingerprint(x):\n"
            "    h = hashlib.sha256()\n"
            "    h.update(dumps_artifact(x).encode())\n"
            "    return h.hexdigest()\n"
        ))
        keys = {det.finding_key(f) for f in det.scan_tree(root)}
        assert ("substrate_dumps_flows_to_hash:core/newmod.py:fingerprint"
                ) in keys

    def test_module_attribute_call_form_flagged(
            self, det, tmp_path: Path) -> None:
        root = _tree(tmp_path, "core/newmod.py", (
            "import hashlib\n"
            "import core.json as cj\n"
            "def fingerprint(x):\n"
            "    return hashlib.sha256(cj.dumps_display(x).encode())\n"
        ))
        keys = {det.finding_key(f) for f in det.scan_tree(root)}
        assert ("substrate_dumps_flows_to_hash:core/newmod.py:fingerprint"
                ) in keys

    def test_display_without_hash_is_clean(
            self, det, tmp_path: Path) -> None:
        root = _tree(tmp_path, "core/newmod.py", (
            "from core.json import dumps_display\n"
            "def show(x):\n"
            "    print(dumps_display(x))\n"
        ))
        assert det.scan_tree(root) == []

    def test_canonical_dumper_into_hash_is_clean(
            self, det, tmp_path: Path) -> None:
        """dumps_canonical is THE hash-lane serializer — hashing its
        output is the blessed pattern, not a finding."""
        root = _tree(tmp_path, "core/newmod.py", (
            "import hashlib\n"
            "from core.json import dumps_canonical\n"
            "def fingerprint(x):\n"
            "    return hashlib.sha256("
            "dumps_canonical(x).encode()).hexdigest()\n"
        ))
        assert det.scan_tree(root) == []


class TestBaselineSemantics:
    def test_baselined_finding_passes_and_stale_warns(
            self, det, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
            capsys: pytest.CaptureFixture) -> None:
        root = _tree(tmp_path, "core/coverage/journal_mac.py", (
            "import json\n"
            "def row_sha256(row):\n"
            "    return json.dumps(row)\n"
        ))
        active = ("raw_dumps_in_canonical_module:"
                  "core/coverage/journal_mac.py:row_sha256")
        stale = "raw_dumps_in_canonical_module:core/gone.py:f"
        baseline = tmp_path / "baseline.json"
        entries = dict.fromkeys((active, stale), {"note": "test"})
        baseline.write_text(json.dumps({"entries": entries}), encoding="utf-8")
        report = tmp_path / "findings.json"
        monkeypatch.setattr(sys, "argv", [
            str(_SCRIPT), "--root", str(root), "--baseline", str(baseline),
            "--json", str(report),
        ])

        assert det.main() == 0
        findings = json.loads(report.read_text(encoding="utf-8"))
        assert [det.finding_key(f) for f in findings] == [active]
        warnings = [line.partition(": ")[2]
                    for line in capsys.readouterr().out.splitlines()
                    if line.startswith("[canonical-json] WARN stale baseline entry")]
        assert warnings == [stale]

    def test_write_baseline_round_trip(
            self, det, tmp_path: Path) -> None:
        root = _tree(tmp_path, "core/coverage/journal_mac.py", (
            "import json\n"
            "def row_sha256(row):\n"
            "    return json.dumps(row)\n"
        ))
        findings = det.scan_tree(root)
        bl = tmp_path / "baseline.json"
        det.write_baseline(bl, findings)
        entries = json.loads(bl.read_text())["entries"]
        assert set(entries) == {det.finding_key(f) for f in findings}
        assert all("note" in v for v in entries.values())


class TestRealTreeContract:
    """The two behaviours that make the gate trustworthy on this repo."""
    
    @pytest.mark.slow
    def test_real_tree_is_clean(self, det) -> None:
        """Every canonical site in the real repo is migrated or
        baselined — the checker exits clean on the tree it ships in."""
        findings = det.scan_tree(_REPO_ROOT)
        baseline = det.load_baseline(
            _SCRIPT.parent / "canonical_json_baseline.json")
        new = {det.finding_key(f)
               for f in findings} - set(baseline)
        assert not new, f"unbaselined canonical-JSON findings: {sorted(new)}"

    def test_injected_raw_dumps_in_canonical_module_fails(
            self, det, tmp_path: Path) -> None:
        """A raw json.dumps injected into a canonical module is a NEW
        finding against the shipped baseline."""
        src = _REPO_ROOT / "core/coverage/journal_mac.py"
        body = src.read_text(encoding="utf-8") + (
            "\n\ndef _injected_bad_canonical(row):\n"
            "    import json as _j\n"
            "    return _j.dumps(row, sort_keys=True)\n"
        )
        root = _tree(tmp_path, "core/coverage/journal_mac.py", body)
        findings = det.scan_tree(root)
        baseline = det.load_baseline(
            _SCRIPT.parent / "canonical_json_baseline.json")
        new = {det.finding_key(f) for f in findings} - set(baseline)
        assert ("raw_dumps_in_canonical_module:"
                "core/coverage/journal_mac.py:_injected_bad_canonical"
                ) in new

    def test_injected_dumps_in_typosquat_module_fails(
            self, det, tmp_path: Path) -> None:
        """The typosquat list refresher's byte-compare form is frozen
        via the module list: a NEW raw dumps there (outside the
        baselined refresh_all site) is a NEW finding."""
        root = _tree(
            tmp_path, "packages/sca/refresh_typosquat_lists.py", (
                "import json\n"
                "def _injected_writer(names, target):\n"
                "    target.write_text(json.dumps(names, indent=2))\n"
            ))
        findings = det.scan_tree(root)
        baseline = det.load_baseline(
            _SCRIPT.parent / "canonical_json_baseline.json")
        new = {det.finding_key(f) for f in findings} - set(baseline)
        assert ("raw_dumps_in_canonical_module:"
                "packages/sca/refresh_typosquat_lists.py:_injected_writer"
                ) in new

    def test_injected_substrate_dumps_into_hash_fails(
            self, det, tmp_path: Path) -> None:
        """A dumps_display-into-hash flow anywhere in the tree is a NEW
        finding against the shipped baseline (no such flow is
        baselined)."""
        root = _tree(tmp_path, "core/newmod.py", (
            "import hashlib\n"
            "from core.json import dumps_display\n"
            "def _injected(x):\n"
            "    return hashlib.sha256(dumps_display(x).encode())\n"
        ))
        findings = det.scan_tree(root)
        baseline = det.load_baseline(
            _SCRIPT.parent / "canonical_json_baseline.json")
        new = {det.finding_key(f) for f in findings} - set(baseline)
        assert ("substrate_dumps_flows_to_hash:core/newmod.py:_injected"
                ) in new


class TestDefaultRoot:
    def test_default_root_is_script_anchored(
            self, det, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """--root must default to the repo containing the script, not the
        ambient cwd — a wrong-cwd invocation used to scan an empty tree
        and exit 0 vacuously."""
        monkeypatch.chdir(tmp_path)
        assert det._default_root() == _REPO_ROOT
        assert det._default_root() != Path.cwd()


@pytest.mark.parametrize("expression", [
    "hashlib.sha256(raw + display)",
    "hashlib.blake2b(raw, key=display)",
    "hashlib.blake2b(display, key=raw)",
    "hashlib.sha256().update(raw + display)",
])
def test_mixed_dumper_kinds_are_both_reported(det, tmp_path, expression):
    root = _tree(tmp_path, "core/mixed.py", (
        "import hashlib, json\n"
        "from core.json import dumps_display\n"
        "def fingerprint(row):\n"
        "    raw = json.dumps(row).encode()\n"
        "    display = dumps_display(row).encode()\n"
        f"    return {expression}\n"
    ))
    findings = det.scan_tree(root)
    assert sorted(f["rule"] for f in findings) == [
        "dumps_flows_to_hash", "substrate_dumps_flows_to_hash",
    ]
    assert all(f["line"] == 6 for f in findings)


def test_mixed_assignment_propagates_both_kinds_through_aliases(det, tmp_path):
    root = _tree(tmp_path, "core/mixed.py", (
        "import hashlib, json\n"
        "from core.json import dumps_artifact\n"
        "def fingerprint(row):\n"
        "    both = json.dumps(row) + dumps_artifact(row)\n"
        "    copied = both\n"
        "    return hashlib.sha256(copied.encode())\n"
    ))
    assert sorted(f["rule"] for f in det.scan_tree(root)) == [
        "dumps_flows_to_hash", "substrate_dumps_flows_to_hash",
    ]


def test_import_discovery_keeps_statement_containers_without_walking_expressions(
    det, monkeypatch,
):
    import ast

    tree = ast.parse("""
def outer():
    try:
        import json as nested_json
    except RuntimeError:
        from json import dumps as nested_dumps
    match subject:
        case _ if predicate():
            from json import dump as nested_dump
value = nested_json.dumps([transform(item) for item in items])
""")
    iter_children = ast.iter_child_nodes

    def statement_children(node):
        assert not isinstance(node, ast.expr), "import discovery entered an expression"
        return iter_children(node)

    with monkeypatch.context() as patcher:
        patcher.setattr(ast, "iter_child_nodes", statement_children)
        aliases = det._json_aliases(tree)
    assert aliases == ({"nested_json"}, {"nested_dumps", "nested_dump"})


@pytest.mark.parametrize("source", [
    "def value(): return 42\n",
    "import hashlib\ndef value(): return hashlib.sha256(b'payload')\n",
    "# 非 ASCII prose without serializer calls\ndef value(): return 42\n",
])
def test_unrelated_source_does_not_parse(det, tmp_path, monkeypatch, source):
    from core.testing.module_bindings import patch_module_attribute

    _tree(tmp_path, "core/example.py", source)

    def unexpected_parse(*args, **kwargs):
        pytest.fail("unrelated source reached the AST parser")

    patch_module_attribute(monkeypatch, det, "ast", "parse", unexpected_parse)
    assert det.scan_tree(tmp_path) == []


@pytest.mark.parametrize("source,rule", [
    ("from json import dumps as serialize\ndef value(x): return serialize(x)\n",
     "raw_dumps_in_canonical_module"),
    ("import json as j\ndef value(x): return j.ｄｕｍｐｓ(x)\n",
     "raw_dumps_in_canonical_module"),
    ("from json import ｄｕｍｐｓ as serialize\ndef value(x): return serialize(x)\n",
     "raw_dumps_in_canonical_module"),
    ("import json\ndef value(x, f): return json.ｄｕｍｐ(x, f)\n",
     "raw_dumps_in_canonical_module"),
    ("import hashlib\ndef value(x): return hashlib.sha256(ｄｕｍｐｓ＿ｄｉｓｐｌａｙ(x))\n",
     "substrate_dumps_flows_to_hash"),
    ("import hashlib\ndef value(x): return hashlib.sha256(ｄｕｍｐｓ＿ａｒｔｉｆａｃｔ(x))\n",
     "substrate_dumps_flows_to_hash"),
])
def test_source_screen_preserves_aliases_and_normalized_names(det, tmp_path, source, rule):
    _tree(tmp_path, "core/coverage/journal_mac.py", source)
    assert rule in {finding["rule"] for finding in det.scan_tree(tmp_path)}
