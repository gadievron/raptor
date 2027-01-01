"""Tests for .github/scripts/check_dead_public_exports.py — the
dead-public-export ratchet over ``core/``.

The census logic is pinned on planted synthetic trees (via the gate's
``--root``), independent of the live tree: a dead public export must
fire; a referenced one, an underscore-prefixed one, a short-named one,
and a defined-more-than-once one must stay silent. Reference-universe
edges (same-module mentions do not count; tests-dir mentions do not
count; libexec text and another module's ``__all__`` do) and the
``main()`` exit-code directions are pinned the same way. The shipped
tree itself must pass the gate, and the gate must stay wired into the
PR gate and the daily sweep.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / ".github" / "scripts" / "check_dead_public_exports.py"

from contextlib import nullcontext as _path_nullcontext
from unittest.mock import patch as _path_patch

with (_path_patch.object(sys, "path", sys.path.copy())
      if __name__ != "__main__" else _path_nullcontext()):
    sys.path.insert(0, str(REPO / ".github" / "scripts"))

    from check_dead_public_exports import (  # noqa: E402
        DEAD_EXPORT_BUDGET,
        KNOWN_DEAD,
        dead_public_exports,
        main,
        referenced_names,
    )


def _plant(tmp_path: Path, files: dict[str, str]) -> Path:
    for rel, src in files.items():
        path = tmp_path / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(src, encoding="utf-8")
    return tmp_path


#: One module exercising every classification lane at once:
#: ``dead_public_function_name`` is public, long, defined once and
#: referenced only from its own module (the self-call must not save
#: it); ``referenced_public_helper`` is kept alive by beta.py;
#: ``thirteen_char`` (13 chars) sits just inside the length threshold
#: and is dead; ``twelve_chars`` (12 chars) sits just outside it;
#: ``_private_internal_function`` wears the honest underscore;
#: ``duplicated_module_level`` is module-level in two modules
#: (intentional same-name interface — not a candidate).
_ALPHA = '''\
def dead_public_function_name() -> None:
    referenced_public_helper()
    dead_public_function_name()


async def dead_async_function_name() -> None:
    return None


def referenced_public_helper() -> None:
    return None


def _private_internal_function() -> None:
    return None


def twelve_chars() -> None:
    return None


def thirteen_char() -> None:
    return None


def duplicated_module_level() -> None:
    return None
'''

_BETA = '''\
from core.pkg.alpha import referenced_public_helper

SUBSTRING_IS_NOT_A_REFERENCE = "xdead_public_function_namex"


def duplicated_module_level() -> None:
    referenced_public_helper()
'''


def _synthetic_tree(tmp_path: Path) -> Path:
    return _plant(tmp_path, {
        "core/pkg/__init__.py": "",
        "core/pkg/alpha.py": _ALPHA,
        "core/pkg/beta.py": _BETA,
        # Test-side mentions must not keep an export alive: neither a
        # tests/ dir nor a test_-named file is a runtime caller.
        "core/pkg/tests/test_alpha.py":
            "from core.pkg.alpha import dead_async_function_name\n",
    })


class TestCensusClassification:
    def test_dead_referenced_underscore_and_short_names(
        self, tmp_path: Path,
    ) -> None:
        dead, total = dead_public_exports(_synthetic_tree(tmp_path))
        # Dead: unreferenced outside their own module. The self-call
        # inside alpha.py, the tests/ mention, and beta.py's longer
        # identifier containing the name as a substring all fail to
        # keep ``dead_public_function_name`` alive.
        assert dead == {
            "dead_public_function_name",
            "dead_async_function_name",
            "thirteen_char",
        }
        # Candidates: the three dead names plus the referenced helper.
        # Excluded from candidacy entirely: the underscore name, the
        # 12-char name (threshold is strictly longer than 12), and the
        # twice-defined name.
        assert total == 4

    def test_libexec_text_mention_counts_as_a_reference(
        self, tmp_path: Path,
    ) -> None:
        tree = _synthetic_tree(tmp_path)
        _plant(tree, {
            "core/pkg/gamma.py":
                "def libexec_referenced_function() -> None:\n"
                "    return None\n",
            # Extensionless, non-python shebang: scanned as text.
            "libexec/raptor-shim":
                "#!/bin/sh\n"
                "exec python3 -c 'from core.pkg.gamma import "
                "libexec_referenced_function; "
                "libexec_referenced_function()'\n",
        })
        dead, _total = dead_public_exports(tree)
        assert "libexec_referenced_function" not in dead

    def test_all_listing_in_another_module_counts_as_a_reference(
        self, tmp_path: Path,
    ) -> None:
        tree = _synthetic_tree(tmp_path)
        _plant(tree, {
            "core/pkg/delta.py":
                "def allmentioned_public_function() -> None:\n"
                "    return None\n",
            "core/pkg/exports.py":
                '__all__ = ["allmentioned_public_function"]\n',
        })
        dead, _total = dead_public_exports(tree)
        assert "allmentioned_public_function" not in dead

    def test_nested_and_method_defs_are_not_candidates(
        self, tmp_path: Path,
    ) -> None:
        tree = _plant(tmp_path, {
            "core/pkg/alpha.py": _ALPHA,
            "core/pkg/beta.py": _BETA,
            "core/pkg/nested.py":
                "class Holder:\n"
                "    def method_level_function_name(self) -> None:\n"
                "        return None\n"
                "\n"
                "def outer_wrapper_function() -> None:\n"
                "    def nested_scope_function_name() -> None:\n"
                "        return None\n"
                "    nested_scope_function_name()\n",
        })
        dead, _total = dead_public_exports(tree)
        assert "method_level_function_name" not in dead
        assert "nested_scope_function_name" not in dead
        # The module-level wrapper itself IS a dead candidate.
        assert "outer_wrapper_function" in dead

    def test_reference_inventory_is_fresh_across_add_and_remove(self, tmp_path):
        name = "public_reference_function"
        tree = _plant(tmp_path, {
            "core/owned/target.py": f"def {name}():\n    return None\n",
        })
        assert dead_public_exports(tree) == ({name}, 1)
        caller = "packages/owned/new_reference.py"
        _plant(tree, {caller: f"from core.owned.target import {name}\n"})
        assert dead_public_exports(tree) == (set(), 1)
        (tree / caller).unlink()
        assert dead_public_exports(tree) == ({name}, 1)

    @pytest.mark.parametrize("caller,referenced", [
        ("libexec/tests/caller.sh", False),
        ("libexec/fixtures/caller.sh", False),
        ("libexec/.cache/caller.sh", False),
        ("libexec/__pycache__/caller.sh", False),
        ("libexec/node_modules/caller.sh", False),
        ("libexec/scripts/caller.sh", False),
        ("libexec/caller.sh", True),
        ("libexec/tools/caller.sh", True),
        ("libexec/core/testing/caller.sh", True),
        ("libexec/tests_extra/caller.sh", True),
        ("libexec/tools/.caller.sh", True),
    ])
    def test_supplemental_launchers_preserve_runtime_directory_exclusions(
        self, tmp_path, caller, referenced,
    ):
        name = "public_reference_function"
        tree = _plant(tmp_path, {
            "core/owned/target.py": f"def {name}():\n    return None\n",
            caller: f"#!/bin/sh\n# {name}\n",
        })
        dead, total = dead_public_exports(tree)
        assert total == 1
        assert dead == (set() if referenced else {name})


class TestGateDirections:
    def test_within_budget_passes_and_over_budget_fails(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str],
    ) -> None:
        tree = _synthetic_tree(tmp_path)  # three dead exports
        assert main(["--root", str(tree), "--budget", "3"]) == 0
        out = capsys.readouterr().out
        assert "3 dead public export(s)" in out
        assert main(["--root", str(tree), "--budget", "2"]) == 1
        out = capsys.readouterr().out
        assert "exceed the budget of 2 (+1)" in out
        # The offenders are named, sorted, under the newly-dead header
        # (synthetic names are not in the shipped diagnostic snapshot).
        assert "newly dead" in out
        assert out.index("dead_async_function_name") < out.index(
            "dead_public_function_name",
        ) < out.index("thirteen_char")

    def test_headroom_prompts_lowering_the_budget(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str],
    ) -> None:
        tree = _synthetic_tree(tmp_path)
        assert main(["--root", str(tree), "--budget", "5"]) == 0
        assert "lower DEAD_EXPORT_BUDGET to 3" in capsys.readouterr().out

    def test_tree_without_core_modules_fails_loudly(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str],
    ) -> None:
        empty = tmp_path / "empty"
        empty.mkdir()
        assert main(["--root", str(empty), "--budget", "0"]) == 1
        assert "no censusable core/ modules" in capsys.readouterr().out

    def test_vacuous_candidate_census_fails_loudly(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str],
    ) -> None:
        # Modules exist but hold zero candidates: a pass earned by
        # measuring nothing must not be a pass.
        tree = _plant(tmp_path, {
            "core/pkg/alpha.py": "def short() -> None:\n    return None\n",
        })
        assert main(["--root", str(tree), "--budget", "0"]) == 1
        assert "census went vacuous" in capsys.readouterr().out

    def test_unparseable_module_fails_the_census(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str],
    ) -> None:
        tree = _synthetic_tree(tmp_path)
        _plant(tree, {"core/pkg/broken.py": "def broken(:\n"})
        assert main(["--root", str(tree), "--budget", "99"]) == 1
        assert "unparseable module" in capsys.readouterr().out

    def test_missing_root_is_a_usage_error(self, tmp_path: Path) -> None:
        assert main(["--root", str(tmp_path / "no-such-dir")]) == 2


class TestShippedTree:

    def test_snapshot_entries_are_census_shaped(self) -> None:
        # The snapshot is refreshed by pasting ``--list`` output; a
        # stray header or whitespace line in the paste must not ride
        # in as a "name".
        assert KNOWN_DEAD
        for name in KNOWN_DEAD:
            assert re.fullmatch(r"\w{13,}", name), name
        assert isinstance(DEAD_EXPORT_BUDGET, int)
        assert DEAD_EXPORT_BUDGET > 0


def test_gate_is_wired_into_the_pr_gate_and_daily_sweep() -> None:
    # Presence pin for lint.yml's repo-invariants job; exact-set
    # parity with miswiring-scan.yml is enforced by
    # test_ci_controls_docs, but both invocations are pinned here so a
    # drop from EITHER surface fails by name.
    wired = "python3 .github/scripts/check_dead_public_exports.py"
    lint = (REPO / ".github/workflows/lint.yml").read_text(encoding="utf-8")
    invariants = lint.split("\n  repo-invariants:", 1)[1]
    assert wired in invariants, (
        "dead-public-export ratchet dropped from lint.yml's "
        "repo-invariants job"
    )
    sweep = (REPO / ".github/workflows/miswiring-scan.yml").read_text(
        encoding="utf-8",
    )
    assert wired in sweep, (
        "dead-public-export ratchet dropped from the daily sweep"
    )



def _write_reference_bytes(root, relative, source):
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(source)
    return path


class TestPythonReferenceDecoding:
    @pytest.mark.parametrize("definition_encoding,caller_encoding,caller_kind", [
        ("utf-8", "latin-1", "module"),
        ("latin-1", "latin-1", "module"),
        ("latin-1", "utf-8", "module"),
        ("utf-8", "utf-8-sig", "module"),
        ("utf-8", "latin-1", "launcher"),
    ])
    def test_valid_python_callers_keep_unicode_exports_live(
            self, tmp_path, definition_encoding, caller_encoding, caller_kind):
        name = "caf\u00e9_public_function"
        definition = f"# coding: {definition_encoding}\ndef {name}():\n    return None\n"
        _write_reference_bytes(tmp_path, "core/owned/target.py", definition.encode(definition_encoding))
        cookie = "utf-8" if caller_encoding == "utf-8-sig" else caller_encoding
        header = "#!/usr/bin/env python3\n" if caller_kind == "launcher" else ""
        caller = header + f"# coding: {cookie}\nfrom core.owned.target import {name}\n{name}()\n"
        relative = "libexec/owned-python" if caller_kind == "launcher" else "packages/owned/caller.py"
        _write_reference_bytes(tmp_path, relative, caller.encode(caller_encoding))
        assert Path(dead_public_exports.__code__.co_filename).resolve() == SCRIPT.resolve()
        assert dead_public_exports(tmp_path) == (set(), 1)

    @pytest.mark.parametrize("encoding,referenced", [("utf-8", True), ("latin-1", False)])
    def test_non_python_shell_text_keeps_utf8_replacement_policy(self, tmp_path, encoding, referenced):
        name = "caf\u00e9_public_function"
        _write_reference_bytes(tmp_path, "core/owned/target.py",
                               f"def {name}():\n    return None\n".encode("utf-8"))
        shell = f"#!/bin/sh\n# coding: {encoding}\n# {name}\n"
        _write_reference_bytes(tmp_path, "libexec/owned-shell", shell.encode(encoding))
        assert dead_public_exports(tmp_path) == (set() if referenced else {name}, 1)

    @pytest.mark.parametrize("caller", [
        b"# coding: owned_unknown_codec\npublic_reference_function()\n",
        b"# coding: utf-8\n# invalid byte \xff\npublic_reference_function()\n",
        b"\xef\xbb\xbf# coding: latin-1\npublic_reference_function()\n",
        b"# coding: base64_codec\npublic_reference_function()\n",
    ])
    def test_invalid_reference_encodings_keep_original_text_fallback(self, tmp_path, caller):
        _write_reference_bytes(tmp_path, "core/owned/target.py",
                               b"def public_reference_function():\n    return None\n")
        _write_reference_bytes(tmp_path, "packages/owned/caller.py", caller)
        assert dead_public_exports(tmp_path) == (set(), 1)

    def test_python_decoding_keeps_near_identifier_boundaries(self, tmp_path):
        name = "public_reference_function"
        _write_reference_bytes(tmp_path, "core/owned/target.py",
                               f"def {name}():\n    return None\n".encode("utf-8"))
        caller = f"# coding: latin-1\n\u00e9{name} = lambda: None\n\u00e9{name}()\n"
        _write_reference_bytes(tmp_path, "packages/owned/caller.py", caller.encode("latin-1"))
        assert dead_public_exports(tmp_path) == ({name}, 1)

    def test_invalid_candidate_encoding_still_refuses(self, tmp_path, capsys):
        _write_reference_bytes(tmp_path, "core/owned/target.py",
                               b"# coding: owned_unknown_codec\ndef public_reference_function():\n    pass\n")
        assert main(["--root", str(tmp_path), "--budget", "0"]) == 1
        assert "unparseable module" in capsys.readouterr().out

    @pytest.mark.parametrize("suffix", [".py", ""])
    def test_missing_reference_read_still_propagates(self, tmp_path, suffix):
        path = _write_reference_bytes(tmp_path, "core/owned/target.py",
                                      b"def public_reference_function():\n    return None\n")
        with pytest.raises(FileNotFoundError):
            referenced_names({"public_reference_function": path}, [tmp_path / ("missing" + suffix)])


class TestDocumentedPublicApiExceptions:
    def _fixture(self, tmp_path, *, extra_dead=False):
        import hashlib
        import json

        root = _plant(tmp_path / "tree", {
            "core/pkg/alpha.py":
                "def dead_public_function_name():\n    return None\n",
            "docs/public.md":
                "Public API: `dead_public_function_name` is supported for external callers.\n",
        })
        if extra_dead:
            _plant(root, {"core/pkg/beta.py":
                         "def remaining_public_function():\n    return None\n"})
        doc = root / "docs/public.md"
        payload = {
            "authority": [{"kind": "standing_user_approval",
                           "exact_text": "Direct user documented-public-API approval"}],
            "approved": [{
                "qualified_name": "core/pkg/alpha.py:dead_public_function_name",
                "documentation_path": "docs/public.md",
                "documentation_sha256": hashlib.sha256(doc.read_bytes()).hexdigest(),
                "evidence_quote": doc.read_text().strip(),
                "approval_basis": "Direct user documented-public-API approval",
            }],
        }
        manifest = tmp_path / "exceptions.json"
        manifest.write_text(json.dumps(payload))
        return root, manifest, payload

    def _helper(self, root, manifest):
        from check_dead_public_exports import _documented_public_api_exceptions
        return _documented_public_api_exceptions(root, manifest)

    def test_exact_documented_symbol_passes_zero_budget(self, tmp_path, capsys):
        root, manifest, _ = self._fixture(tmp_path)
        approved = self._helper(root, manifest)
        assert approved == {"core/pkg/alpha.py:dead_public_function_name":
                            root / "core/pkg/alpha.py"}
        assert main(["--root", str(root), "--budget", "0",
                     "--public-api-exceptions", str(manifest)]) == 0
        output = capsys.readouterr().out.lower()
        assert "raw" in output and "approved" in output and "unapproved" in output

    def test_remaining_unapproved_symbol_still_fails_zero_budget(self, tmp_path):
        root, manifest, _ = self._fixture(tmp_path, extra_dead=True)
        assert main(["--root", str(root), "--budget", "0",
                     "--public-api-exceptions", str(manifest)]) == 1

    def test_default_does_not_apply_documented_exceptions(self, tmp_path):
        root, _, _ = self._fixture(tmp_path)
        assert main(["--root", str(root), "--budget", "0"]) == 1

    def test_list_retains_raw_approved_name(self, tmp_path, capsys):
        root, manifest, _ = self._fixture(tmp_path)
        assert main(["--root", str(root), "--budget", "0", "--list",
                     "--public-api-exceptions", str(manifest)]) == 0
        assert "dead_public_function_name" in capsys.readouterr().out

    def test_wrong_module_identity_cannot_exempt_same_basename(self, tmp_path):
        import json
        root, manifest, payload = self._fixture(tmp_path)
        _plant(root, {"core/pkg/wrong.py": "def another_public_function():\n    pass\n"})
        payload["approved"][0]["qualified_name"] = "core/pkg/wrong.py:dead_public_function_name"
        manifest.write_text(json.dumps(payload))
        with pytest.raises(ValueError):
            self._helper(root, manifest)

    @pytest.mark.parametrize("path", [
        pytest.param("core/./pkg/alpha.py", id="dot"),
        pytest.param("core/pkg//alpha.py", id="double-separator"),
    ])
    def test_duplicate_approval_uses_resolved_module_and_name(self, tmp_path, path):
        import json

        root, manifest, payload = self._fixture(tmp_path)
        duplicate = dict(payload["approved"][0])
        duplicate["qualified_name"] = path + ":dead_public_function_name"
        payload["approved"].append(duplicate)
        manifest.write_text(json.dumps(payload))
        with pytest.raises(ValueError, match="duplicate public API exception"):
            self._helper(root, manifest)

    def test_approvals_can_share_a_module_or_name_but_not_both(self, tmp_path):
        import hashlib
        import json

        root, manifest, payload = self._fixture(tmp_path)
        template = payload["approved"].pop()
        expected = {}
        for module, names in [
            ("core/pkg/alpha.py", ["first_function", "second_function"]),
            ("core/pkg/beta.py", ["first_function"]),
        ]:
            path = root / module
            path.write_text("# Public API\n" + "".join(f"def {name}(): pass\n" for name in names))
            for name in names:
                qualified = f"{module}:{name}"
                expected[qualified] = path
                payload["approved"].append({
                    **template,
                    "qualified_name": qualified,
                    "documentation_path": module,
                    "documentation_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                    "evidence_quote": "Public API",
                })
        manifest.write_text(json.dumps(payload))
        assert self._helper(root, manifest) == expected

        pins = {}
        for entry in payload["approved"]:
            pins[entry["documentation_path"]] = entry.pop("documentation_sha256")
        payload["documentation_sha256_by_path"] = pins
        manifest.write_text(json.dumps(payload))
        assert self._helper(root, manifest) == expected

        payload["approved"][1]["evidence_quote"] = "Public API: missing excerpt"
        manifest.write_text(json.dumps(payload))
        with pytest.raises(ValueError, match="quote is absent.*second_function"):
            self._helper(root, manifest)

    @pytest.mark.parametrize(("fault", "error"), [
        ("missing", "hash is stale"),
        ("stale", "hash is stale"),
        ("alias", "hash is stale"),
        ("unused", "unused public API"),
        ("mixed", "mixed public API"),
        ("null", "must be a path map"),
        ("duplicate", "duplicate public API manifest key"),
    ])
    def test_invalid_document_hash_map(self, tmp_path, fault, error):
        import json

        root, manifest, payload = self._fixture(tmp_path)
        entry = payload["approved"][0]
        path = entry["documentation_path"]
        digest = entry.pop("documentation_sha256")
        pins = {path: digest}
        payload["documentation_sha256_by_path"] = pins
        if fault == "missing":
            pins.clear()
        elif fault == "stale":
            (root / path).write_text(entry["evidence_quote"] + "\n\n")
        elif fault == "alias":
            entry["documentation_path"] = "./" + path
        elif fault == "unused":
            pins["other.md"] = digest
        elif fault == "mixed":
            entry["documentation_sha256"] = "0" * 64
        elif fault == "null":
            payload["documentation_sha256_by_path"] = None
        raw = json.dumps(payload)
        if fault == "duplicate":
            key = json.dumps(path)
            raw = raw.replace(key + ":", f'{key}: "wrong", {key}:')
        manifest.write_text(raw)
        with pytest.raises(ValueError, match=error):
            self._helper(root, manifest)

    @pytest.mark.parametrize("fault", [
        "stale_sha", "missing_doc", "duplicate", "doc_escape", "source_escape",
        "missing_symbol", "empty_basis", "absent_quote", "ordinary_doc", "all_only",
    ])
    def test_invalid_or_nonpublic_evidence_is_rejected(self, tmp_path, fault):
        import hashlib
        import json
        root, manifest, payload = self._fixture(tmp_path)
        entry = payload["approved"][0]
        if fault == "stale_sha":
            entry["documentation_sha256"] = "0" * 64
        elif fault == "missing_doc":
            (root / "docs/public.md").unlink()
        elif fault == "duplicate":
            payload["approved"].append(dict(entry))
        elif fault == "doc_escape":
            entry["documentation_path"] = "../outside.md"
        elif fault == "source_escape":
            entry["qualified_name"] = "../outside.py:dead_public_function_name"
        elif fault == "missing_symbol":
            entry["qualified_name"] = "core/pkg/alpha.py:missing_public_function"
        elif fault == "empty_basis":
            entry["approval_basis"] = ""
        elif fault == "absent_quote":
            entry["evidence_quote"] = "Public API: this exact quote is absent."
        else:
            text = ("The function dead_public_function_name computes a value."
                    if fault == "ordinary_doc" else
                    '__all__ = ["dead_public_function_name"]')
            (root / "docs/public.md").write_text(text)
            entry["documentation_sha256"] = hashlib.sha256(text.encode()).hexdigest()
            entry["evidence_quote"] = text
        manifest.write_text(json.dumps(payload))
        with pytest.raises(ValueError):
            self._helper(root, manifest)

    def test_bad_json_is_rejected(self, tmp_path):
        root, manifest, _ = self._fixture(tmp_path)
        manifest.write_text("{invalid json")
        with pytest.raises(ValueError):
            self._helper(root, manifest)


class TestDocumentedPublicApiEvidenceForms:
    @pytest.mark.parametrize("source,quote,expected", [
        pytest.param('def dead_public_function_name():\n    """Public API."""\n',
                     "Public API", False, id="other-function-docstring"),
        pytest.param("# Public API\nasync def dead_public_function_name():\n    pass\n",
                     "Public API", False, id="other-async-section"),
        pytest.param('"""Public API."""\ndef dead_public_function_name():\n    pass\n',
                     "Public API", False, id="other-module-label"),
        pytest.param('"""Use dead_public_function_name()."""\n'
                     'def dead_public_function_name():\n    pass\n',
                     "dead_public_function_name()", False, id="local-call"),
        pytest.param('"""Never use core.pkg.alpha.dead_public_function_name().\n'
                     'Use dead_public_function_name() instead."""\n'
                     'def dead_public_function_name():\n    pass\n',
                     "dead_public_function_name()", False, id="denied-qualified-call"),
        pytest.param('"""Use core.pkg.alpha.dead_public_function_name()."""\n'
                     'def dead_public_function_name():\n    pass\n',
                     "core.pkg.alpha.dead_public_function_name()", True, id="qualified-call"),
        pytest.param("# Public API: core.pkg.alpha.dead_public_function_name\n"
                     "def dead_public_function_name():\n    pass\n",
                     "Public API", True, id="qualified-comment"),
        pytest.param('"""Use dead_public_function_name()."""\n'
                     "from core.pkg.beta import dead_public_function_name\n",
                     "dead_public_function_name()", False, id="imported-call"),
        pytest.param('"""Use core.pkg.alpha.dead_public_function_name()."""\n'
                     "from core.pkg.beta import dead_public_function_name\n",
                     "core.pkg.alpha.dead_public_function_name()", True, id="qualified-import"),
        pytest.param("from core.pkg.alpha import dead_public_function_name\n"
                     '# Public API\n__all__ = ["dead_public_function_name"]\n',
                     "Public API", True, id="explicit-reexport"),
    ])
    def test_separate_python_document_keeps_module_identity(
            self, tmp_path, source, quote, expected):
        import hashlib
        import json

        fixture = TestDocumentedPublicApiExceptions()
        root, manifest, payload = fixture._fixture(tmp_path)
        document = root / "docs/reference.py"
        document.write_text(source)
        entry = payload["approved"][0]
        entry["documentation_path"] = "docs/reference.py"
        entry["documentation_sha256"] = hashlib.sha256(document.read_bytes()).hexdigest()
        entry["evidence_quote"] = quote
        manifest.write_text(json.dumps(payload))
        if expected:
            assert fixture._helper(root, manifest) == {
                "core/pkg/alpha.py:dead_public_function_name": root / "core/pkg/alpha.py",
            }
        else:
            with pytest.raises(ValueError, match="public API declaration is absent"):
                fixture._helper(root, manifest)

    @pytest.mark.parametrize("binding,expected", [
        pytest.param("from core.pkg.beta import dead_public_function_name",
                     False, id="sibling-import"),
        pytest.param("from .beta import dead_public_function_name",
                     False, id="relative-sibling"),
        pytest.param("from core.pkg.alpha import other as dead_public_function_name",
                     False, id="other-member"),
        pytest.param("import core.pkg.beta as dead_public_function_name",
                     False, id="module-alias"),
        pytest.param("class dead_public_function_name: pass", False, id="local-class"),
        pytest.param("from ...alpha import dead_public_function_name",
                     False, id="outside-package"),
        pytest.param("from .alpha import dead_public_function_name",
                     True, id="package-reexport"),
        pytest.param("from ..pkg.alpha import dead_public_function_name",
                     True, id="parent-reexport"),
        pytest.param("from .beta import dead_public_function_name as other\n"
                     "from .alpha import dead_public_function_name",
                     True, id="unrelated-alias"),
    ])
    def test_public_reexport_identifies_the_bound_member(self, tmp_path, binding, expected):
        import hashlib
        import json

        fixture = TestDocumentedPublicApiExceptions()
        root, manifest, payload = fixture._fixture(tmp_path)
        document = root / "core/pkg/__init__.py"
        document.write_text(binding + '\n# Public API\n__all__ = ["dead_public_function_name"]\n')
        entry = payload["approved"][0]
        entry["documentation_path"] = "core/pkg/__init__.py"
        entry["documentation_sha256"] = hashlib.sha256(document.read_bytes()).hexdigest()
        entry["evidence_quote"] = "Public API"
        manifest.write_text(json.dumps(payload))
        if expected:
            assert fixture._helper(root, manifest) == {
                "core/pkg/alpha.py:dead_public_function_name": root / "core/pkg/alpha.py",
            }
        else:
            with pytest.raises(ValueError, match="public API declaration is absent"):
                fixture._helper(root, manifest)

    @pytest.mark.parametrize("text,quote", [
        pytest.param("<!-- Public API: dead_public_function_name -->", "Public API",
                     id="hidden-label"),
        pytest.param("Register a renderer. <!-- `dead_public_function_name(Renderer(...))` -->",
                     "dead_public_function_name(Renderer(...))", id="hidden-inline-call"),
        pytest.param("<!--\n`dead_public_function_name()`\n-->\nUse dead_public_function_name(1).",
                     "dead_public_function_name()", id="different-visible-example"),
    ])
    def test_markdown_quote_must_be_visible(self, tmp_path, text, quote):
        import hashlib
        import json

        fixture = TestDocumentedPublicApiExceptions()
        root, manifest, payload = fixture._fixture(tmp_path)
        document = root / "docs/public.md"
        document.write_text(text)
        entry = payload["approved"][0]
        entry["documentation_sha256"] = hashlib.sha256(document.read_bytes()).hexdigest()
        entry["evidence_quote"] = quote
        manifest.write_text(json.dumps(payload))
        with pytest.raises(ValueError, match="public API evidence quote is absent"):
            fixture._helper(root, manifest)

    @pytest.mark.parametrize("text,expected", [
        ("## Public API\n\nother\n\n## Internal helpers\n\ndead_public_function_name", False),
        ("## Internal helpers\ndead_public_function_name\n## Public API\nother", False),
        ("# Public API\n## Private API\ndead_public_function_name", False),
        ("# Public API: other\n\ndead_public_function_name", False),
        pytest.param("# Public API\n\n`dead_public_function_name\u0301`\n"
                     "# Internal\ndead_public_function_name", False, id="combining-mark-suffix"),
        pytest.param("# Public API\n\n`other\u00b7dead_public_function_name`\n"
                     "# Internal\ndead_public_function_name", False, id="middle-dot-prefix"),
        pytest.param("Public API: dead_public_function_name\u0301 and dead_public_function_name.",
                     True, id="exact-member-after-longer-name"),
        pytest.param("# Public API\n\nPrivate API: `dead_public_function_name()`.",
                     False, id="private-call-in-public-section"),
        pytest.param("# Public API\n\ndead_public_function_name is a private interface.",
                     False, id="private-name-in-public-section"),
        pytest.param("# Public API\n\nInternal API: other.\n\ndead_public_function_name",
                     True, id="unrelated-internal-description"),
        ("Public API: other.\n\ndead_public_function_name is not a public API.", False),
        ("- Public API: other\n- Internal: dead_public_function_name", False),
        ("| other | Public API |\n| dead_public_function_name | internal |", False),
        pytest.param("Member | Scope\n--- | ---\nother | Public API\n"
                     "dead_public_function_name | internal", False, id="table-no-leading-pipe"),
        pytest.param("Member | Scope\n:--- | ---:\ndead_public_function_name | internal\n"
                     "other | Public API", False, id="table-member-first"),
        pytest.param("Member | Scope\n--- | ---\ndead_public_function_name | Public API\n"
                     "other | internal", True, id="table-public-row"),
        pytest.param("| Member | Scope |\n| --- | --- |\n| other | Public API |\n"
                     "| dead_public_function_name | internal |", False, id="table-outer-pipes"),
        pytest.param("Public API: the int | str adapter\nis dead_public_function_name.",
                     True, id="pipe-in-prose"),
        ("~~~md\n# Public API\n~~~\n\ndead_public_function_name", False),
        ("Public API\n==========\nInternal\n--------\ndead_public_function_name", False),
        ("# Public API\n\n## Clients\n\n- dead_public_function_name", True),
        ("# Public API\n## Internal\nother\n## Clients\ndead_public_function_name", True),
        ("# Private API\nother\n# Public API\ndead_public_function_name", True),
        ("Public API\n==========\n\ndead_public_function_name", True),
        ("Public API: `dead_public_function_name` is supported.", True),
        ("The dead_public_function_name helper\nis part of the Public API.", True),
        pytest.param("# Public API\n\nMember | Scope\n--- | ---\n"
                     "dead_public_function_name | internal", False, id="internal-cell"),
        pytest.param("# Public API\n\n| Visibility | Member |\n| :--- | ---: |\n"
                     "| **Private** | dead_public_function_name |", False,
                     id="private-visibility-first"),
        pytest.param("# Public API\n\n- Internal: `dead_public_function_name`", False,
                     id="internal-label"),
        pytest.param("# Public API\n\n- `dead_public_function_name` is private.", False,
                     id="private-predicate"),
        pytest.param("# Public API\n\n- Private: another\n- dead_public_function_name",
                     True, id="separate-entry-after-private-label"),
        pytest.param("# Public API\n\nMember | Scope | Implementation\n--- | --- | ---\n"
                     "dead_public_function_name | public | internal", True,
                     id="unrelated-column"),
        pytest.param("# Public API\n\n`dead_public_function_name(Renderer(...))` is private.",
                     False, id="nested-private-member"),
        pytest.param("# Public API\n\n`dead_public_function_name(Renderer(...))` is supported. "
                     "`another()` is private.", True, id="nested-public-before-private"),
        pytest.param("Public API: other.\n\n<!--\n# Public API\n-->\n\ndead_public_function_name",
                     False, id="hidden-heading"),
        pytest.param("# Public API\n<!--\n## Internal\n-->\n\ndead_public_function_name",
                     True, id="hidden-private-heading"),
    ])
    def test_markdown_public_declaration_scope(self, tmp_path, text, expected):
        import hashlib
        import json

        fixture = TestDocumentedPublicApiExceptions()
        root, manifest, payload = fixture._fixture(tmp_path)
        document = root / "docs/public.md"
        document.write_text(text)
        entry = payload["approved"][0]
        entry["documentation_sha256"] = hashlib.sha256(document.read_bytes()).hexdigest()
        entry["evidence_quote"] = "Public API"
        manifest.write_text(json.dumps(payload))
        if expected:
            assert fixture._helper(root, manifest) == {
                "core/pkg/alpha.py:dead_public_function_name": root / "core/pkg/alpha.py",
            }
        else:
            with pytest.raises(ValueError, match="public API declaration is absent"):
                fixture._helper(root, manifest)

    @pytest.mark.parametrize("text,expected", [
        pytest.param("# Private API\n\n`dead_public_function_name()`", False,
                     id="private-section"),
        pytest.param("# Public API\n## Internal helpers\n### Examples\n"
                     "```python\n# Public API\ndead_public_function_name()\n```", False,
                     id="internal-subsection-fenced-call"),
        pytest.param("Internal helpers\n================\n"
                     "core.pkg.alpha.dead_public_function_name()", False,
                     id="setext-private-section"),
        pytest.param("Internal: dead_public_function_name.\n\n"
                     "Use other\u0301dead_public_function_name()", False,
                     id="longer-bare-call"),
        pytest.param("## Not a public API\n\ndead_public_function_name()", False,
                     id="negative-section"),
        pytest.param("Private API: dead_public_function_name()\n"
                     "========================================", False,
                     id="private-title"),
        pytest.param("# Public API\n## Private API\nother()\n"
                     "## Examples\n`dead_public_function_name()`", True,
                     id="sibling-restores-parent"),
        pytest.param("# Internal helpers\n## Public API\n"
                     "dead_public_function_name()", True, id="public-subsection"),
        pytest.param("Usage\n=====\n```python\n# Private API\n"
                     "dead_public_function_name()\n```", True,
                     id="heading-in-example"),
        pytest.param("Use dead_public_function_name() here.\n\n"
                     "Internal helpers\n----------------\nother()", True,
                     id="earlier-example"),
        pytest.param("Member | Scope\n--- | ---\n"
                     "`dead_public_function_name()` | Internal API", False,
                     id="internal-table-call"),
        pytest.param("Member | Scope\n--- | ---\nother() | public\n"
                     "dead_public_function_name() | private", False, id="private-row"),
        pytest.param("Member | Scope\n--- | ---\n"
                     "dead_public_function_name() | private\n\n"
                     "Use dead_public_function_name() separately.", True,
                     id="positive-after-private-row"),
        pytest.param("Internal: `dead_public_function_name()`", False,
                     id="internal-prefix"),
        pytest.param("`dead_public_function_name()` is private.", False,
                     id="private-suffix"),
        pytest.param("<!-- obsolete --> Use `dead_public_function_name()`.",
                     True, id="visible-after-comment"),
        pytest.param("Use `<!-- dead_public_function_name() -->` as the literal.",
                     True, id="literal-inline-comment"),
        pytest.param("```text\n<!-- dead_public_function_name() -->\n```",
                     True, id="literal-fenced-comment"),
        pytest.param(r"\<!-- dead_public_function_name() -->",
                     True, id="escaped-comment-opener"),
    ])
    def test_markdown_example_scope(self, tmp_path, text, expected):
        import hashlib
        import json

        fixture = TestDocumentedPublicApiExceptions()
        root, manifest, payload = fixture._fixture(tmp_path)
        document = root / "docs/public.md"
        document.write_text(text)
        entry = payload["approved"][0]
        entry["documentation_sha256"] = hashlib.sha256(document.read_bytes()).hexdigest()
        entry["evidence_quote"] = "dead_public_function_name()"
        manifest.write_text(json.dumps(payload))
        if expected:
            assert fixture._helper(root, manifest) == {
                "core/pkg/alpha.py:dead_public_function_name": root / "core/pkg/alpha.py",
            }
        else:
            with pytest.raises(ValueError, match="public API declaration is absent"):
                fixture._helper(root, manifest)

    def test_public_identifier_can_end_in_a_connector(self, tmp_path):
        import hashlib
        import json

        fixture = TestDocumentedPublicApiExceptions()
        root, manifest, payload = fixture._fixture(tmp_path)
        name = "dead_public_function_name\u203f"
        module = root / "core/pkg/alpha.py"
        module.write_text(f"def {name}():\n    return None\n")
        document = root / "docs/public.md"
        document.write_text(f"Public API: `{name}`.\n")
        entry = payload["approved"][0]
        entry["qualified_name"] = "core/pkg/alpha.py:" + name
        entry["documentation_sha256"] = hashlib.sha256(document.read_bytes()).hexdigest()
        entry["evidence_quote"] = "Public API"
        manifest.write_text(json.dumps(payload))
        assert fixture._helper(root, manifest) == {entry["qualified_name"]: module}

    def test_exact_named_public_surface_prose_is_supported(self, tmp_path):
        import hashlib
        import json
        root, manifest, payload = TestDocumentedPublicApiExceptions()._fixture(tmp_path)
        text = "# dead_public_function_name is included in the public surface too;\n"
        (root / "docs/public.md").write_text(text)
        entry = payload["approved"][0]
        entry["evidence_quote"] = text.strip()
        entry["documentation_sha256"] = hashlib.sha256(text.encode()).hexdigest()
        manifest.write_text(json.dumps(payload))
        assert main(["--root", str(root), "--budget", "0",
                     "--public-api-exceptions", str(manifest)]) == 0

    def test_separate_supported_usage_excerpts_remain_exact(self, tmp_path):
        import hashlib
        import json
        root, manifest, payload = TestDocumentedPublicApiExceptions()._fixture(tmp_path)
        text = ("from core.pkg.alpha import dead_public_function_name\n\n"
                "# Caller setup is separate from the documented call.\n"
                "dead_public_function_name()\n")
        (root / "docs/public.md").write_text(text)
        entry = payload["approved"][0]
        entry["evidence_quote"] = ("from core.pkg.alpha import dead_public_function_name; "
                                   "dead_public_function_name()")
        entry["documentation_sha256"] = hashlib.sha256(text.encode()).hexdigest()
        manifest.write_text(json.dumps(payload))
        assert main(["--root", str(root), "--budget", "0",
                     "--public-api-exceptions", str(manifest)]) == 0


    def _python_evidence_fixture(self, tmp_path, source):
        import hashlib
        import json

        root, manifest, payload = TestDocumentedPublicApiExceptions()._fixture(tmp_path)
        module = root / "core/pkg/alpha.py"
        module.write_text(source)
        entry = payload["approved"][0]
        entry["documentation_path"] = "core/pkg/alpha.py"
        entry["documentation_sha256"] = hashlib.sha256(module.read_bytes()).hexdigest()
        entry["evidence_quote"] = "Public API"
        manifest.write_text(json.dumps(payload))
        return root, manifest

    @pytest.mark.parametrize("kind", [
        "other_function", "other_async_function", "other_class",
        "module_literal", "target_body_literal",
    ])
    def test_python_public_declaration_cannot_be_borrowed_from_code(self, tmp_path, kind):
        target = "def dead_public_function_name():\n    return None\n"
        doc = '    """Public API."""\n'
        if kind == "other_function":
            source = "def unrelated_function():\n" + doc + "    pass\n\n" + target
        elif kind == "other_async_function":
            source = "async def unrelated_function():\n" + doc + "    pass\n\n" + target
        elif kind == "other_class":
            source = "class Unrelated:\n" + doc + "    pass\n\n" + target
        elif kind == "module_literal":
            source = 'UNRELATED = "Public API"\n\n' + target
        else:
            source = 'def dead_public_function_name():\n    return "Public API"\n'
        root, manifest = self._python_evidence_fixture(tmp_path, source)
        with pytest.raises(ValueError, match="public API declaration is absent"):
            TestDocumentedPublicApiExceptions()._helper(root, manifest)

    @pytest.mark.parametrize("kind", ["module_doc", "target_doc", "module_section"])
    def test_python_public_documentation_scopes_remain_supported(self, tmp_path, kind):
        target = "def dead_public_function_name():\n    return None\n"
        if kind == "module_doc":
            source = '"""Public API."""\n\n' + target
        elif kind == "target_doc":
            source = ('def dead_public_function_name():\n'
                      '    """Public API."""\n    return None\n')
        else:
            source = ("# Public API\n\ndef another_public_function():\n"
                      "    return None\n\n" + target)
        root, manifest = self._python_evidence_fixture(tmp_path, source)
        assert TestDocumentedPublicApiExceptions()._helper(root, manifest) == {
            "core/pkg/alpha.py:dead_public_function_name": root / "core/pkg/alpha.py",
        }

    @pytest.mark.parametrize("heading", [
        None, "# Private API", "# Internal helpers",
        pytest.param("# Internal helpers: shared state", id="description"),
        pytest.param('# Private API\n__all__ = ["other_function"]', id="before-exports"),
    ])
    def test_public_section_cannot_cover_a_different_section(self, tmp_path, heading):
        target = "def dead_public_function_name():\n    pass\n"
        public = "# Public API\ndef other_function():\n    pass\n"
        source = target + public if heading is None else public + heading + "\n" + target
        root, manifest = self._python_evidence_fixture(tmp_path, source)
        with pytest.raises(ValueError, match="public API declaration is absent"):
            TestDocumentedPublicApiExceptions()._helper(root, manifest)

    @pytest.mark.parametrize("label,expected", [
        ("# Public API: other_function", False),
        ("# Public API: `another()`", False),
        ("# Public API: other_function, another", False),
        pytest.param("# Public API: `another`()", False, id="call-after-backticks"),
        pytest.param("# Public API: **other_function**", False, id="bold-sibling"),
        pytest.param('"""Public API: *other_function*, **`another()`**."""',
                     False, id="styled-list"),
        pytest.param("# Public API: `another`(), **dead_public_function_name**",
                     True, id="styled-listed-member"),
        ('# Public API: other_function\n__all__ = ["other_function", "dead_public_function_name"]',
         False),
        ('"""Public API: another."""', False),
        pytest.param('"""Report utilities.\n\nPublic API: another.\n"""',
                     False, id="docstring-preamble"),
        pytest.param('"""Public API: other_function.\n\nReport utilities."""',
                     False, id="docstring-trailing-prose"),
        pytest.param('"""Report utilities.\nPublic API: other_function,\n    another."""',
                     False, id="docstring-continued-list"),
        pytest.param('"""Public API: another.\nPublic API: dead_public_function_name."""',
                     True, id="docstring-distinct-labels"),
        pytest.param('"""Public API: other_function,\n    dead_public_function_name."""',
                     True, id="docstring-listed-continuation"),
        ("# Public API: dead_public_function_name", True),
        ("# Public API: other_function, dead_public_function_name", True),
        ('"""Public API: dead_public_function_name."""', True),
        ("# Public API: client operations", True),
        pytest.param("LIMIT: int = 5\n# Public API: LIMIT, another",
                     False, id="annotated-constant"),
        pytest.param("formatter = str\n# Public API: formatter",
                     False, id="assigned-member"),
        pytest.param("from .render import build as render\n# Public API: render",
                     False, id="reexport-alias"),
        pytest.param("import text.table\n# Public API: text",
                     False, id="package-binding"),
        pytest.param('from .render import *\n# Public API: render\n'
                     '__all__ = ["render", "dead_public_function_name"]',
                     False, id="explicit-export-list"),
        pytest.param("LIMIT = 5\n# Public API: LIMIT, dead_public_function_name",
                     True, id="listed-beside-constant"),
        pytest.param("def local():\n    operations = 1\n# Public API: operations",
                     True, id="local-name-not-module-member"),
    ])
    def test_explicit_public_label_only_documents_listed_definitions(
            self, tmp_path, label, expected):
        source = (label + "\ndef other_function():\n    pass\n"
                  "async def another():\n    pass\n"
                  "def dead_public_function_name():\n    pass\n")
        root, manifest = self._python_evidence_fixture(tmp_path, source)
        validate = TestDocumentedPublicApiExceptions()._helper
        if expected:
            assert validate(root, manifest) == {
                "core/pkg/alpha.py:dead_public_function_name": root / "core/pkg/alpha.py",
            }
        else:
            with pytest.raises(ValueError, match="public API declaration is absent"):
                validate(root, manifest)

    @pytest.mark.parametrize("before", [False, True])
    @pytest.mark.parametrize("included", [False, True])
    def test_labeled_export_table_applies_only_to_named_members(self, tmp_path, before, included):
        target = "def dead_public_function_name():\n    pass\n"
        member = "dead_public_function_name" if included else "dead_public_function_name_extra"
        table = f'# Public API\n# ----------\n\n__all__ = ["{member}"]\n'
        source = table + target if before else target + table
        root, manifest = self._python_evidence_fixture(tmp_path, source)
        if included:
            assert TestDocumentedPublicApiExceptions()._helper(root, manifest) == {
                "core/pkg/alpha.py:dead_public_function_name": root / "core/pkg/alpha.py",
            }
        else:
            with pytest.raises(ValueError, match="public API declaration is absent"):
                TestDocumentedPublicApiExceptions()._helper(root, manifest)

    @pytest.mark.parametrize("table,expected", [
        ('__all__ = [\n    "other",  # Public API\n    "dead_public_function_name",\n]', False),
        ('__all__ = [\n    "dead_public_function_name",  # Public API\n    "other",\n]', True),
        ('__all__ = [\n    "dead_public_function_name",\n    # Public API\n    "other",\n]', False),
        ('__all__ = [\n    # Public API\n    "other",\n    "dead_public_function_name",\n]', True),
        ('__all__ = [\n    # Public API\n    "other",\n    # Private API\n'
         '    "dead_public_function_name",\n]', False),
        ('__all__ = [\n    "dead_public_function_name",\n    "other",\n]  # Public API', True),
    ])
    def test_export_table_label_scope(self, tmp_path, table, expected):
        source = "def dead_public_function_name():\n    pass\n" + table + "\n"
        root, manifest = self._python_evidence_fixture(tmp_path, source)
        validate = TestDocumentedPublicApiExceptions()._helper
        if expected:
            assert validate(root, manifest) == {
                "core/pkg/alpha.py:dead_public_function_name": root / "core/pkg/alpha.py",
            }
        else:
            with pytest.raises(ValueError, match="public API declaration is absent"):
                validate(root, manifest)

    def test_public_section_can_reopen_after_internal_helpers(self, tmp_path):
        source = (
            "# Public API\ndef first_public():\n    pass\n"
            "# Internal helpers\ndef helper():\n    pass\n"
            "# Public API\nasync def dead_public_function_name():\n    pass\n"
        )
        root, manifest = self._python_evidence_fixture(tmp_path, source)
        assert TestDocumentedPublicApiExceptions()._helper(root, manifest) == {
            "core/pkg/alpha.py:dead_public_function_name": root / "core/pkg/alpha.py",
        }

    def test_later_public_comment_must_name_the_exact_identifier(self, tmp_path):
        source = ("def dead_public_function_name():\n    pass\n"
                  "# Public API: dead_public_function_name\u203f is supported.\n")
        root, manifest = self._python_evidence_fixture(tmp_path, source)
        with pytest.raises(ValueError, match="public API declaration is absent"):
            TestDocumentedPublicApiExceptions()._helper(root, manifest)

    @pytest.mark.parametrize("documentation", [
        '# Public API\n__all__: tuple[str, ...] = ("dead_public_function_name",)\n',
        "# Public API: dead_public_function_name\n",
    ])
    def test_explicit_member_can_be_documented_after_definition(self, tmp_path, documentation):
        source = "def dead_public_function_name():\n    pass\n" + documentation
        root, manifest = self._python_evidence_fixture(tmp_path, source)
        assert TestDocumentedPublicApiExceptions()._helper(root, manifest) == {
            "core/pkg/alpha.py:dead_public_function_name": root / "core/pkg/alpha.py",
        }


    @pytest.mark.parametrize("kind", [
        pytest.param([], id="array"),
        pytest.param({}, id="object"),
    ])
    def test_invalid_approval_kind_is_rejected(self, tmp_path, kind):
        import json

        root, manifest, payload = TestDocumentedPublicApiExceptions()._fixture(tmp_path)
        payload["authority"][0]["kind"] = kind
        manifest.write_text(json.dumps(payload))
        with pytest.raises(ValueError, match="recorded user approval"):
            TestDocumentedPublicApiExceptions()._helper(root, manifest)

    @pytest.mark.parametrize("usage", [
        pytest.param([], id="array"),
        pytest.param(None, id="null"),
        pytest.param("", id="empty"),
        pytest.param(" \t", id="whitespace"),
        "dead_public_function_name(never_documented=True)",
        "Public API; dead_public_function_name(never_documented=True)",
    ])
    def test_usage_quote_must_be_present_in_pinned_documentation(self, tmp_path, usage):
        import json

        root, manifest, payload = TestDocumentedPublicApiExceptions()._fixture(tmp_path)
        payload["approved"][0]["usage_quote"] = usage
        manifest.write_text(json.dumps(payload))
        with pytest.raises(ValueError, match="public API evidence quote is absent"):
            TestDocumentedPublicApiExceptions()._helper(root, manifest)

    @pytest.mark.parametrize("joined", [False, True])
    def test_exact_separate_usage_quote_is_supported(self, tmp_path, joined):
        import hashlib
        import json

        root, manifest, payload = TestDocumentedPublicApiExceptions()._fixture(tmp_path)
        text = ("Documented call for external tools.\n\n"
                "from core.pkg.alpha import dead_public_function_name\n\n"
                "dead_public_function_name()\n")
        (root / "docs/public.md").write_text(text)
        entry = payload["approved"][0]
        entry["evidence_quote"] = "Documented call for external tools."
        entry["usage_quote"] = (
            "from core.pkg.alpha import dead_public_function_name; dead_public_function_name()"
            if joined else "dead_public_function_name()"
        )
        entry["documentation_sha256"] = hashlib.sha256(text.encode()).hexdigest()
        manifest.write_text(json.dumps(payload))
        assert TestDocumentedPublicApiExceptions()._helper(root, manifest) == {
            "core/pkg/alpha.py:dead_public_function_name": root / "core/pkg/alpha.py",
        }


    @pytest.mark.parametrize("kind", ["function", "class"])
    def test_python_trailing_definition_comments_are_not_public_declarations(self, tmp_path, kind):
        header = "def unrelated_function():" if kind == "function" else "class Unrelated:"
        source = (header + "\n    pass\n    # Public API\n\n"
                  "def dead_public_function_name():\n    return None\n")
        root, manifest = self._python_evidence_fixture(tmp_path, source)
        with pytest.raises(ValueError, match="public API declaration is absent"):
            TestDocumentedPublicApiExceptions()._helper(root, manifest)

    @pytest.mark.parametrize("kind", [
        "own_inline", "own_body", "module_after_function", "indented_module",
    ])
    def test_python_public_comment_scopes_remain_supported(self, tmp_path, kind):
        target = "def dead_public_function_name():\n    return None\n"
        if kind == "own_inline":
            source = "def dead_public_function_name():  # Public API\n    return None\n"
        elif kind == "own_body":
            source = ("def dead_public_function_name():\n"
                      "    pass\n    # Public API\n")
        elif kind == "module_after_function":
            source = "def unrelated_function():\n    pass\n\n# Public API\n" + target
        else:
            source = "    # Public API\n" + target
        root, manifest = self._python_evidence_fixture(tmp_path, source)
        assert TestDocumentedPublicApiExceptions()._helper(root, manifest) == {
            "core/pkg/alpha.py:dead_public_function_name": root / "core/pkg/alpha.py",
        }

    @pytest.mark.parametrize("indent", ["    ", "\t"])
    def test_module_comment_after_nested_definition_remains_documentation(self, tmp_path, indent):
        source = ("if True:\n" + indent + "def unrelated_function():\n"
                  + indent * 2 + "pass\n" + indent + "# Public API\n\n"
                  "def dead_public_function_name():\n    return None\n")
        root, manifest = self._python_evidence_fixture(tmp_path, source)
        assert TestDocumentedPublicApiExceptions()._helper(root, manifest) == {
            "core/pkg/alpha.py:dead_public_function_name": root / "core/pkg/alpha.py",
        }

    @pytest.mark.parametrize("name", ["dead_public_function_name", "caf\u00e9_public_function"])
    @pytest.mark.parametrize("encoding", ["latin-1", "utf-8"])
    def test_python_documentation_honors_declared_source_encoding(self, tmp_path, name, encoding):
        import hashlib
        import json

        source = (f"# coding: {encoding}\n"
                  f"def {name}():\n    \"\"\"Public API: caf\u00e9 tools.\"\"\"\n    return None\n")
        root, manifest, payload = TestDocumentedPublicApiExceptions()._fixture(tmp_path)
        module = root / "core/pkg/alpha.py"
        module.write_bytes(source.encode(encoding))
        entry = payload["approved"][0]
        entry["qualified_name"] = f"core/pkg/alpha.py:{name}"
        entry["documentation_path"] = "core/pkg/alpha.py"
        entry["documentation_sha256"] = hashlib.sha256(module.read_bytes()).hexdigest()
        entry["evidence_quote"] = "Public API: caf\u00e9 tools."
        manifest.write_text(json.dumps(payload))
        assert TestDocumentedPublicApiExceptions()._helper(root, manifest) == {
            f"core/pkg/alpha.py:{name}": module,
        }

    @pytest.mark.parametrize("declaration", [
        "Not a public API.", "Not part of the public surface.",
        "No public interface.", "A non-public API.",
        pytest.param("**Not** part of the public interface.", id="emphasized-denial"),
    ])
    @pytest.mark.parametrize("python_document", [False, True])
    def test_explicitly_negated_public_declarations_are_not_approvals(
            self, tmp_path, declaration, python_document):
        import hashlib
        import json

        root, manifest, payload = TestDocumentedPublicApiExceptions()._fixture(tmp_path)
        if python_document:
            document = root / "core/pkg/alpha.py"
            document.write_text('def dead_public_function_name():\n'
                                + f'    """{declaration}"""\n    return None\n')
            relative = "core/pkg/alpha.py"
        else:
            document = root / "docs/public.md"
            document.write_text("dead_public_function_name: " + declaration + "\n")
            relative = "docs/public.md"
        entry = payload["approved"][0]
        entry["documentation_path"] = relative
        entry["documentation_sha256"] = hashlib.sha256(document.read_bytes()).hexdigest()
        entry["evidence_quote"] = declaration
        manifest.write_text(json.dumps(payload))
        with pytest.raises(ValueError, match="not a public API declaration"):
            TestDocumentedPublicApiExceptions()._helper(root, manifest)

    def test_call_excerpt_cannot_drop_the_surrounding_denial(self, tmp_path):
        import hashlib
        import json

        root, manifest, payload = TestDocumentedPublicApiExceptions()._fixture(tmp_path)
        document = root / "docs/public.md"
        document.write_text("dead_public_function_name() is not a public API.\n")
        entry = payload["approved"][0]
        entry["documentation_sha256"] = hashlib.sha256(document.read_bytes()).hexdigest()
        entry["evidence_quote"] = "dead_public_function_name()"
        manifest.write_text(json.dumps(payload))
        with pytest.raises(ValueError, match="public API declaration is absent"):
            TestDocumentedPublicApiExceptions()._helper(root, manifest)

    def test_separate_example_can_follow_a_denied_reference(self, tmp_path):
        import hashlib
        import json

        root, manifest, payload = TestDocumentedPublicApiExceptions()._fixture(tmp_path)
        text = ("The old helper is not a public API.\n"
                "Use dead_public_function_name() instead.\n")
        document = root / "docs/public.md"
        document.write_text(text)
        entry = payload["approved"][0]
        entry["documentation_sha256"] = hashlib.sha256(document.read_bytes()).hexdigest()
        entry["evidence_quote"] = text.strip()
        manifest.write_text(json.dumps(payload))
        assert TestDocumentedPublicApiExceptions()._helper(root, manifest) == {
            "core/pkg/alpha.py:dead_public_function_name": root / "core/pkg/alpha.py",
        }

    @pytest.mark.parametrize("declaration", [
        "Public API: dead_public_function_name.",
        "The earlier helper is not a public API. Public API: dead_public_function_name.",
    ])
    def test_positive_public_marker_survives_separate_negative_statement(
            self, tmp_path, declaration):
        import hashlib
        import json

        root, manifest, payload = TestDocumentedPublicApiExceptions()._fixture(tmp_path)
        document = root / "docs/public.md"
        document.write_text(declaration + "\n")
        entry = payload["approved"][0]
        entry["documentation_sha256"] = hashlib.sha256(document.read_bytes()).hexdigest()
        entry["evidence_quote"] = declaration
        manifest.write_text(json.dumps(payload))
        assert TestDocumentedPublicApiExceptions()._helper(root, manifest) == {
            "core/pkg/alpha.py:dead_public_function_name": root / "core/pkg/alpha.py",
        }

    @pytest.mark.parametrize("kind", [
        "prefix", "suffix", "unicode_suffix", "combining_suffix", "connector_prefix",
    ])
    @pytest.mark.parametrize("python_document", [False, True])
    def test_qualified_usage_cannot_borrow_a_different_api_identity(
            self, tmp_path, kind, python_document):
        import hashlib
        import json

        qualified = "core.pkg.alpha.dead_public_function_name"
        unrelated = {"prefix": "other." + qualified,
                     "suffix": qualified + "_extra",
                     "unicode_suffix": qualified + "\u00e9",
                     "combining_suffix": qualified + "\u0301",
                     "connector_prefix": "other\u203f" + qualified}[kind]
        text = "Internal symbol dead_public_function_name.\nUsage: " + unrelated + "\n"
        root, manifest, payload = TestDocumentedPublicApiExceptions()._fixture(tmp_path)
        if python_document:
            document = root / "core/pkg/alpha.py"
            document.write_text('"""' + text + '"""\n'
                                'def dead_public_function_name():\n    return None\n')
            relative = "core/pkg/alpha.py"
        else:
            document = root / "docs/public.md"
            document.write_text(text)
            relative = "docs/public.md"
        entry = payload["approved"][0]
        entry["documentation_path"] = relative
        entry["documentation_sha256"] = hashlib.sha256(document.read_bytes()).hexdigest()
        entry["evidence_quote"] = unrelated
        manifest.write_text(json.dumps(payload))
        with pytest.raises(ValueError, match="not a public API declaration"):
            TestDocumentedPublicApiExceptions()._helper(root, manifest)

    @pytest.mark.parametrize("quote", [
        "core.pkg.alpha.dead_public_function_name",
        pytest.param("core.pkg.alpha.dead_public_function_name\u2014supported",
                     id="punctuation-after-name"),
        "`core.pkg.alpha.dead_public_function_name`",
        pytest.param("**core.pkg.alpha.dead_public_function_name**", id="bold-reference"),
        pytest.param("Do not call **dead_public_function_name()**.\n"
                     "Use `core.pkg.alpha.dead_public_function_name` with an argument.",
                     id="distinct-supported-use"),
    ])
    def test_exact_qualified_usage_identity_remains_supported(self, tmp_path, quote):
        import hashlib
        import json

        root, manifest, payload = TestDocumentedPublicApiExceptions()._fixture(tmp_path)
        document = root / "docs/public.md"
        document.write_text("Usage: " + quote + "\n")
        entry = payload["approved"][0]
        entry["documentation_sha256"] = hashlib.sha256(document.read_bytes()).hexdigest()
        entry["evidence_quote"] = quote
        manifest.write_text(json.dumps(payload))
        assert TestDocumentedPublicApiExceptions()._helper(root, manifest) == {
            "core/pkg/alpha.py:dead_public_function_name": root / "core/pkg/alpha.py",
        }

    @pytest.mark.parametrize("instruction", [
        "Do not call dead_public_function_name()",
        "Never use core.pkg.alpha.dead_public_function_name",
        "Not supported: dead_public_function_name()",
        pytest.param("Do not call **dead_public_function_name()**.", id="bold-call"),
        pytest.param("Never use *core.pkg.alpha.dead_public_function_name*.",
                     id="italic-qualified"),
        pytest.param("**Do not call** `dead_public_function_name()`.", id="emphasized-instruction"),
        pytest.param("**Not supported:** core.pkg.alpha.dead_public_function_name",
                     id="emphasized-warning"),
        pytest.param("Do **not** call `dead_public_function_name()`.", id="bold-negation"),
        pytest.param("**Never** use core.pkg.alpha.dead_public_function_name",
                     id="bold-never"),
        pytest.param("Never *import* core.pkg.alpha.dead_public_function_name",
                     id="italic-import"),
        pytest.param("Not **supported**: dead_public_function_name()", id="bold-supported"),
        pytest.param("`dead_public_function_name()` is **not** a public API.",
                     id="bold-private-call"),
        pytest.param("dead_public_function_name is not a `public API`.", id="negative-label"),
        pytest.param("`dead_public_function_name()` is not a public API.", id="negative-call"),
        pytest.param(
            "core.pkg.alpha.dead_public_function_name is not part of the public interface.",
            id="negative-qualified",
        ),
        pytest.param("Not a public API: dead_public_function_name()", id="negative-prefix"),
        pytest.param("Private API: `dead_public_function_name()`.", id="private-call"),
        pytest.param("`dead_public_function_name()` is an internal API.", id="internal-call"),
        pytest.param("core.pkg.alpha.dead_public_function_name is a private interface.",
                     id="private-qualified"),
        pytest.param("dead_public_function_name(value) is a non-public API.", id="nonpublic-call"),
        pytest.param("`dead_public_function_name(Renderer(...))` is not a public API.",
                     id="nested-denial"),
        pytest.param("core.pkg.alpha.dead_public_function_name(\n    Renderer(...)\n) "
                     "is a private interface.", id="multiline-denial"),
        pytest.param("dead_public_function_name(')') is an internal API.",
                     id="quoted-parenthesis"),
    ])
    @pytest.mark.parametrize("python_document", [False, True])
    def test_direct_usage_prohibitions_are_not_supported_examples(
            self, tmp_path, instruction, python_document):
        import hashlib
        import json

        root, manifest, payload = TestDocumentedPublicApiExceptions()._fixture(tmp_path)
        if python_document:
            document = root / "core/pkg/alpha.py"
            document.write_text('"""' + instruction + '"""\n'
                                'def dead_public_function_name():\n    return None\n')
            relative = "core/pkg/alpha.py"
        else:
            document = root / "docs/public.md"
            document.write_text(instruction + "\n")
            relative = "docs/public.md"
        entry = payload["approved"][0]
        entry["documentation_path"] = relative
        entry["documentation_sha256"] = hashlib.sha256(document.read_bytes()).hexdigest()
        entry["evidence_quote"] = instruction
        manifest.write_text(json.dumps(payload))
        with pytest.raises(ValueError, match="not a public API declaration"):
            TestDocumentedPublicApiExceptions()._helper(root, manifest)

    def test_separate_positive_usage_after_unrelated_warning_is_supported(self, tmp_path):
        import hashlib
        import json

        root, manifest, payload = TestDocumentedPublicApiExceptions()._fixture(tmp_path)
        document = root / "docs/public.md"
        text = "Do not call unrelated().\nSupported example: dead_public_function_name()\n"
        document.write_text(text)
        entry = payload["approved"][0]
        entry["documentation_sha256"] = hashlib.sha256(document.read_bytes()).hexdigest()
        entry["evidence_quote"] = text.strip()
        manifest.write_text(json.dumps(payload))
        assert TestDocumentedPublicApiExceptions()._helper(root, manifest) == {
            "core/pkg/alpha.py:dead_public_function_name": root / "core/pkg/alpha.py",
        }

    @pytest.mark.parametrize("python_document", [False, True])
    def test_bare_call_match_cannot_borrow_another_module_qualified_call(
            self, tmp_path, python_document):
        import hashlib
        import json

        text = "other.core.pkg.alpha.dead_public_function_name()"
        root, manifest, payload = TestDocumentedPublicApiExceptions()._fixture(tmp_path)
        if python_document:
            document = root / "core/pkg/alpha.py"
            document.write_text('"""' + text + '"""\n'
                                'def dead_public_function_name():\n    return None\n')
            relative = "core/pkg/alpha.py"
        else:
            document = root / "docs/public.md"
            document.write_text(text + "\n")
            relative = "docs/public.md"
        entry = payload["approved"][0]
        entry["documentation_path"] = relative
        entry["documentation_sha256"] = hashlib.sha256(document.read_bytes()).hexdigest()
        entry["evidence_quote"] = text
        manifest.write_text(json.dumps(payload))
        with pytest.raises(ValueError, match="not a public API declaration"):
            TestDocumentedPublicApiExceptions()._helper(root, manifest)

    @pytest.mark.parametrize("instruction,reference", [
        ("Do not call", "dead_public_function_name()"),
        ("Never use", "core.pkg.alpha.dead_public_function_name"),
        ("Not supported:", "dead_public_function_name()"),
    ])
    @pytest.mark.parametrize("wrapper", ["`", "'", '"'])
    @pytest.mark.parametrize("python_document", [False, True])
    def test_formatted_usage_prohibitions_are_not_supported_examples(
            self, tmp_path, instruction, reference, wrapper, python_document):
        import hashlib
        import json

        text = instruction + " " + wrapper + reference + wrapper
        root, manifest, payload = TestDocumentedPublicApiExceptions()._fixture(tmp_path)
        if python_document:
            document = root / "core/pkg/alpha.py"
            document.write_text(repr(text) + '\n'
                                'def dead_public_function_name():\n    return None\n')
            relative = "core/pkg/alpha.py"
        else:
            document = root / "docs/public.md"
            document.write_text(text + "\n")
            relative = "docs/public.md"
        entry = payload["approved"][0]
        entry["documentation_path"] = relative
        entry["documentation_sha256"] = hashlib.sha256(document.read_bytes()).hexdigest()
        entry["evidence_quote"] = text
        manifest.write_text(json.dumps(payload))
        with pytest.raises(ValueError, match="not a public API declaration"):
            TestDocumentedPublicApiExceptions()._helper(root, manifest)
