"""Tests for the string-level dumpers: ``dumps_canonical`` /
``dumps_display`` / ``dumps_artifact``.

``dumps_canonical`` is the frozen canonical byte form for MAC / hash /
content-address call sites — the tests here pin its bytes against the
reference form (``json.dumps(..., sort_keys=True, separators=(",", ":"),
default=str)``) and cross-check it against the review-journal MAC
canonicalisation in ``core.coverage.journal_mac`` (the frozen contract
it must byte-match forever).

``dumps_display`` is the human/LLM-facing renderer — its bytes are NOT
contractual, so the tests assert behaviour (round-trip fidelity,
readable UTF-8, totality on awkward inputs) rather than exact output,
and exercise both the orjson and stdlib branches where possible.

``dumps_artifact`` is the string-returning arm of ``save_json`` — the
tests pin the parity that matters (identical bytes to a ``save_json``
write minus the trailing newline, non-finite rejection on both
branches, the ``ensure_ascii=True`` stdlib pin) without freezing the
rest of the byte form.
"""

from __future__ import annotations

import hashlib
import json
import time
from datetime import datetime
from pathlib import Path

import pytest

import core.json.utils as utils
from core.json.utils import dumps_artifact, dumps_canonical, dumps_display

# Representative payload shapes drawn from the real canonical lanes:
# journal rows (verdict/spans/producer), scorecard sidecar payloads,
# evidence-id payloads. Unicode, nesting, numeric edge values, empty
# containers, and key-order scrambling are all covered.
CANONICAL_FIXTURES = [
    {},
    {"a": 1},
    {"b": 2, "a": 1, "_z": None},
    {"verdict": "confirmed", "source_hash": "ab" * 32,
     "spans": [[10, 42], [50, 61]], "producer": "audit",
     "model": "x-1", "strategies": ["taint", "smt"],
     "body": "café ☕ — naïve\n\ttab"},
    {"nested": {"deep": {"er": [1, 2.5, -0.0, 1e20, True, False, None]}}},
    {"empty_list": [], "empty_dict": {}, "zero": 0, "neg": -17},
    {"unicode_key_é": "value", "ascii": "\u0000\u001f control"},
    {"float_repr": [0.1 + 0.2, 3.0, 1e-9]},
]


class TestDumpsCanonical:
    def test_byte_equality_with_reference_form(self) -> None:
        """dumps_canonical == the pinned stdlib reference form, byte for
        byte, on every representative payload."""
        for payload in CANONICAL_FIXTURES:
            expected = json.dumps(
                payload, sort_keys=True, separators=(",", ":"), default=str,
            )
            assert dumps_canonical(payload) == expected

    def test_byte_equality_with_journal_mac_canonical_form(self) -> None:
        """sha256(dumps_canonical(scrubbed row)) must equal
        journal_mac.row_sha256(row) — the review-journal MAC contract
        dumps_canonical exists to reproduce."""
        journal_mac = pytest.importorskip("core.coverage.journal_mac")
        for payload in CANONICAL_FIXTURES:
            row = dict(payload)
            row[journal_mac.TOKEN_KEY] = "deadbeef"  # popped by both sides
            scrubbed = {k: v for k, v in row.items()
                        if k != journal_mac.TOKEN_KEY}
            ours = hashlib.sha256(
                dumps_canonical(scrubbed).encode("utf-8")).hexdigest()
            assert ours == journal_mac.row_sha256(row)

    def test_key_order_never_varies(self) -> None:
        a = dumps_canonical({"x": 1, "a": 2, "m": 3})
        b = dumps_canonical({"m": 3, "x": 1, "a": 2})
        assert a == b == '{"a":2,"m":3,"x":1}'

    def test_compact_separators(self) -> None:
        assert dumps_canonical({"a": [1, 2], "b": 3}) == '{"a":[1,2],"b":3}'

    def test_non_ascii_is_escaped(self) -> None:
        """ensure_ascii default: canonical bytes stay pure ASCII (this is
        exactly where orjson would silently fork the byte stream)."""
        out = dumps_canonical({"k": "café"})
        assert out == '{"k":"caf\\u00e9"}'
        assert out.encode("ascii")  # must not raise

    def test_default_str_stringifies_objects(self) -> None:
        out = dumps_canonical({
            "p": Path("/tmp/x"),
            "d": datetime(2026, 8, 23, 12, 0, 0),
        })
        assert out == (
            '{"d":"2026-08-23 12:00:00","p":"/tmp/x"}'
        )

    def test_nan_token_behaviour_is_frozen(self) -> None:
        """stdlib allow_nan default is part of the frozen byte contract:
        journal-MAC rows minted over non-finite floats must keep
        verifying. Pin the token so a future 'tidy-up' to
        allow_nan=False fails here instead of in the field."""
        assert dumps_canonical({"x": float("nan")}) == '{"x":NaN}'
        assert dumps_canonical({"x": float("inf")}) == '{"x":Infinity}'

    def test_never_uses_orjson(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """A poisoned orjson stub proves the canonical path never
        consults it, installed or not."""

        class _Poison:
            def __getattr__(self, name: str) -> None:
                raise AssertionError(
                    "dumps_canonical must never touch orjson")

        monkeypatch.setattr(utils, "_orjson", _Poison())
        assert dumps_canonical({"b": 1, "a": "é"}) == '{"a":"\\u00e9","b":1}'

    def test_int_keys_coerce_like_stdlib(self) -> None:
        assert dumps_canonical({1: "a"}) == '{"1":"a"}'

    def test_big_ints_serialise(self) -> None:
        assert dumps_canonical({"n": 2**70}) == '{"n":%d}' % (2**70)


class TestDumpsDisplay:
    ROUND_TRIP_FIXTURES = [
        {"a": 1, "b": [1, 2, {"c": None, "d": True}]},
        {"unicode": "café ☕", "s": "line\nbreak"},
        [],
        {"nested": {"x": [1.5, -2, "три"]}},
    ]

    def test_round_trip(self) -> None:
        for payload in self.ROUND_TRIP_FIXTURES:
            assert json.loads(dumps_display(payload)) == payload
            assert json.loads(dumps_display(payload, indent=None)) == payload

    def test_returns_str_and_pretty_by_default(self) -> None:
        out = dumps_display({"a": {"b": 1}})
        assert isinstance(out, str)
        assert "\n" in out  # indent=2 default

    def test_compact_mode_single_line(self) -> None:
        assert "\n" not in dumps_display({"a": {"b": [1, 2]}}, indent=None)

    def test_readable_utf8(self) -> None:
        """Display strings show raw UTF-8, not \\uXXXX escapes — on both
        encoder branches (orjson always, stdlib via ensure_ascii=False)."""
        assert "café" in dumps_display({"k": "café"})
        assert "café" in dumps_display({"k": "café"}, indent=None)

    def test_sort_keys(self) -> None:
        out = dumps_display({"z": 1, "a": 2}, indent=None, sort_keys=True)
        assert out.index('"a"') < out.index('"z"')

    def test_path_and_datetime_stringify(self) -> None:
        parsed = json.loads(dumps_display({
            "p": Path("/tmp/x"), "d": datetime(2026, 1, 2, 3, 4, 5),
        }))
        assert parsed["p"] == "/tmp/x"
        assert "2026" in parsed["d"]

    def test_total_on_big_ints(self) -> None:
        """>64-bit ints are an orjson TypeError — the helper must fall
        back to stdlib rather than surface it to a display caller."""
        assert json.loads(dumps_display({"n": 2**70}))["n"] == 2**70

    def test_int_keys(self) -> None:
        assert json.loads(dumps_display({1: "a"}, indent=None)) == {"1": "a"}

    def test_stdlib_branch_when_orjson_absent(
            self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(utils, "_orjson", None)
        payload = {"unicode": "café", "n": [1, 2]}
        assert json.loads(dumps_display(payload)) == payload
        assert "café" in dumps_display(payload)

    def test_orjson_branch_when_installed(self) -> None:
        orjson = pytest.importorskip("meteorjson")
        assert orjson is not None
        # Same observable contract on the fast path.
        payload = {"unicode": "café", "n": [1, 2]}
        assert json.loads(dumps_display(payload)) == payload
        assert "café" in dumps_display(payload)

    def test_non_default_indent_takes_stdlib_branch(self) -> None:
        out = dumps_display({"a": 1}, indent=4)
        assert json.loads(out) == {"a": 1}
        assert '    "a"' in out

    def test_non_finite_floats_do_not_raise(self) -> None:
        """Display must be total: NaN renders as either the stdlib token
        or orjson's null, but never raises."""
        out = dumps_display({"x": float("nan")}, indent=None)
        assert ("NaN" in out) or ("null" in out)


class TestDumpsArtifact:
    """``dumps_artifact`` is save_json's string arm — same encoder
    hooks, same non-finite rejection on both branches, no file write,
    no trailing newline. Bytes are stable JSON but not contractual."""

    ROUND_TRIP_FIXTURES = TestDumpsDisplay.ROUND_TRIP_FIXTURES

    def test_round_trip(self) -> None:
        for payload in self.ROUND_TRIP_FIXTURES:
            assert json.loads(dumps_artifact(payload)) == payload
            assert json.loads(dumps_artifact(payload, indent=None)) == payload

    def test_save_json_parity(self, tmp_path: Path) -> None:
        """dumps_artifact(data) + newline == the bytes save_json writes
        (whatever encoder is installed) — it IS the serialising arm."""
        payload = {"b": [1, 2.5], "a": "café", "p": Path("/tmp/x"),
                   "d": datetime(2026, 1, 2, 3, 4, 5)}
        out = tmp_path / "artifact.json"
        utils.save_json(out, payload)
        assert dumps_artifact(payload) + "\n" == out.read_text(encoding="utf-8")

    def test_no_trailing_newline(self) -> None:
        assert not dumps_artifact({"a": 1}).endswith("\n")

    def test_non_finite_raises_value_error(self) -> None:
        """save_json parity: NaN/Infinity raise on BOTH branches (the
        stdlib via allow_nan=False, orjson via the pre-scan) instead of
        silently writing null."""
        for bad in (float("nan"), float("inf"), float("-inf")):
            with pytest.raises(ValueError):
                dumps_artifact({"x": bad})
            with pytest.raises(ValueError):
                dumps_artifact({"x": bad}, indent=None)

    def test_ensure_ascii_true_escapes(self) -> None:
        """ensure_ascii=True pins ASCII-safe output (stdlib branch,
        regardless of installed encoder) — the sandbox-telemetry form."""
        out = dumps_artifact({"k": "café"}, ensure_ascii=True)
        assert "caf\\u00e9" in out
        assert out.isascii()

    def test_default_readable_utf8(self) -> None:
        assert "café" in dumps_artifact({"k": "café"})

    def test_sort_keys(self) -> None:
        out = dumps_artifact({"z": 1, "a": 2}, sort_keys=True)
        assert out.index('"a"') < out.index('"z"')

    def test_indent_variants(self) -> None:
        assert "\n" not in dumps_artifact({"a": {"b": 1}}, indent=None)
        assert ' "a"' in dumps_artifact({"a": 1}, indent=1)
        assert '    "a"' in dumps_artifact({"a": 1}, indent=4)

    def test_indent_none_is_compact(self) -> None:
        """indent=None emits no inter-token whitespace on either
        encoder arm — byte-budgeted readers cap on serialized size,
        so the compact form must actually be compact."""
        payload = {"a": 1, "b": [1, 2], "c": {"d": "x y"}}
        out = dumps_artifact(payload, indent=None)
        assert json.loads(out) == payload
        # Whitespace survives only inside string values.
        assert out == '{"a":1,"b":[1,2],"c":{"d":"x y"}}'

    def test_indent_none_compact_on_stdlib_branch(self) -> None:
        """ensure_ascii=True forces the stdlib branch — its compact
        separators must agree with orjson's."""
        out = dumps_artifact({"a": 1, "b": 2}, indent=None,
                             ensure_ascii=True)
        assert out == '{"a":1,"b":2}'

    def test_indent_none_never_longer_than_indented(self) -> None:
        payload = {"entries": [
            {"id": i, "names": [f"n{j}" for j in range(5)]}
            for i in range(20)
        ]}
        assert (len(dumps_artifact(payload, indent=None))
                < len(dumps_artifact(payload)))

    def test_path_and_datetime_stringify(self) -> None:
        parsed = json.loads(dumps_artifact({
            "p": Path("/tmp/x"), "d": datetime(2026, 1, 2, 3, 4, 5),
        }))
        assert parsed["p"] == "/tmp/x"
        assert parsed["d"] == "2026-01-02T03:04:05"

    def test_total_on_big_ints(self) -> None:
        """>64-bit ints are an orjson TypeError — fall back to stdlib."""
        assert json.loads(dumps_artifact({"n": 2**70}))["n"] == 2**70

    def test_int_keys(self) -> None:
        assert json.loads(dumps_artifact({1: "a"}, indent=None)) == {"1": "a"}

    def test_stdlib_branch_when_orjson_absent(
            self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(utils, "_orjson", None)
        payload = {"unicode": "café", "n": [1, 2]}
        assert json.loads(dumps_artifact(payload)) == payload
        with pytest.raises(ValueError):
            dumps_artifact({"x": float("nan")})

    def test_orjson_branch_when_installed(self) -> None:
        pytest.importorskip("meteorjson")
        payload = {"unicode": "café", "n": [1, 2]}
        assert json.loads(dumps_artifact(payload)) == payload


class TestIterencodeCanonical:
    @pytest.mark.parametrize('payload', CANONICAL_FIXTURES + [
        {'values': [float('nan'), float('inf'), -float('inf'), 2**70]},
        {1: 'integer-key', 2: 'second'},
        {'path': Path('/tmp/x'), 'time': datetime(2026, 8, 23, 12)},
    ])
    def test_bytes_match_frozen_canonical_form(self, payload):
        from core.json.utils import iterencode_canonical
        assert b''.join(iterencode_canonical(payload)) == dumps_canonical(payload).encode('ascii')

    def test_large_escaped_strings_keep_chunk_bound_and_digest(self):
        from core.json.utils import iterencode_canonical
        payload = {'value': ('é🙂"' + chr(92) + chr(10) + chr(0xD800)) * 20_000}
        digest = hashlib.sha256()
        for chunk in iterencode_canonical(payload):
            assert isinstance(chunk, bytes) and len(chunk) <= 64 * 1024
            digest.update(chunk)
        assert digest.hexdigest() == hashlib.sha256(dumps_canonical(payload).encode('ascii')).hexdigest()

    def test_noncanonical_encoder_is_never_consulted(self, monkeypatch):
        import core.json.utils as current_utils

        class Poison:
            def __getattr__(self, name):
                raise AssertionError('canonical stream consulted orjson')

        monkeypatch.setattr(current_utils, '_orjson', Poison())
        assert b''.join(current_utils.iterencode_canonical({'value': 'é'})) == b'{"value":"\\u00e9"}'

    def test_circular_input_still_raises(self):
        from core.json.utils import iterencode_canonical
        payload = []
        payload.append(payload)
        with pytest.raises(ValueError, match='Circular reference'):
            list(iterencode_canonical(payload))

    def test_lazy_public_export_is_callable(self):
        import core.json as substrate
        assert b''.join(substrate.iterencode_canonical({'a': 1})) == b'{"a":1}'


class TestNonFinitePrescanCycles:
    """The non-finite pre-scan must terminate on self-referential input.

    ``_reject_non_finite_floats`` walks every container before the
    orjson encode. A cycle in that walk must raise the stdlib's
    ``Circular reference detected`` — never loop — while shared
    (non-cyclic) references stay legal, exactly as ``json.dumps``
    treats them.
    """

    def test_circular_dict_raises(self) -> None:
        payload: dict = {}
        payload['self'] = payload
        with pytest.raises(ValueError, match='Circular reference'):
            utils._reject_non_finite_floats(payload)

    def test_circular_list_via_dumps_artifact(self) -> None:
        payload: list = []
        payload.append(payload)
        with pytest.raises(ValueError, match='Circular reference'):
            dumps_artifact(payload)

    def test_indirect_cycle_through_dict_raises(self) -> None:
        inner: dict = {}
        outer = {'inner': inner}
        inner['outer'] = outer
        with pytest.raises(ValueError, match='Circular reference'):
            utils._reject_non_finite_floats([1.0, outer])

    def test_shared_noncyclic_reference_is_legal(self) -> None:
        shared = {'k': [1.0, 2.0]}
        utils._reject_non_finite_floats(
            {'a': shared, 'b': shared, 'c': [shared, shared]})

    def test_nan_behind_shared_reference_still_rejected(self) -> None:
        shared = [float('nan')]
        with pytest.raises(ValueError, match='JSON compliant'):
            utils._reject_non_finite_floats({'a': shared, 'b': shared})

    def test_cycle_after_clean_sibling_still_detected(self) -> None:
        inner: list = []
        inner.append(inner)
        with pytest.raises(ValueError, match='Circular reference'):
            utils._reject_non_finite_floats({'clean': [1.0], 'dirty': inner})

    def test_shared_reference_roundtrips_via_dumps_artifact(self) -> None:
        shared = [1, 2]
        assert json.loads(dumps_artifact({'a': shared, 'b': shared})) == {
            'a': [1, 2], 'b': [1, 2]}

    def test_deep_nesting_walks_in_linear_time(self) -> None:
        """The walk must push each child exactly once: a duplicated
        push re-walks every subtree after its exit sentinel clears the
        active set, turning the scan exponential in nesting depth —
        deep LEGAL artifacts then hang the save. Depth 10000 completes
        only on the linear walk (the exponential shape never returns);
        the wall-clock bound guards against superlinear regressions
        shallower than full duplication."""
        payload: list = [1.0]
        for _ in range(10000):
            payload = [payload, 1.0]
        start = time.monotonic()
        utils._reject_non_finite_floats(payload)
        assert time.monotonic() - start < 5.0

    def test_deep_nested_nan_still_rejected(self) -> None:
        payload: list = [float('nan')]
        for _ in range(10000):
            payload = [payload]
        with pytest.raises(ValueError, match='JSON compliant'):
            utils._reject_non_finite_floats(payload)


class TestWholesaleStringifiedContainerParity:
    """Containers both encoder arms stringify wholesale (set/frozenset)
    are out of the non-finite pre-scan's scope: a NaN inside one never
    reaches float encoding on either arm, so the pre-scan rejecting it
    made the outcome depend on which JSON library was installed
    (ValueError with orjson, a quiet ``"{nan}"`` string without).
    Tuples are NOT wholesale-stringified — both arms encode them as
    arrays — so non-finite floats inside tuples must still be rejected
    on both arms."""

    def test_nan_in_set_serialises_identically_on_both_arms(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
    ) -> None:
        payload = {'x': {float('nan')}}
        as_installed = dumps_artifact(payload)
        monkeypatch.setattr(utils, '_orjson', None)
        stdlib_arm = dumps_artifact(payload)
        assert as_installed == stdlib_arm
        assert json.loads(stdlib_arm) == {'x': '{nan}'}

    def test_nan_in_frozenset_save_json_writes_on_both_arms(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
    ) -> None:
        payload = {'x': frozenset([float('nan')])}
        a = tmp_path / 'a.json'
        b = tmp_path / 'b.json'
        utils.save_json(a, payload)
        monkeypatch.setattr(utils, '_orjson', None)
        utils.save_json(b, payload)
        assert a.read_text() == b.read_text()

    def test_nan_in_tuple_still_rejected_on_both_arms(
        self, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        payload = {'x': (float('nan'),)}
        with pytest.raises(ValueError, match='JSON compliant'):
            dumps_artifact(payload)
        monkeypatch.setattr(utils, '_orjson', None)
        with pytest.raises(ValueError, match='JSON compliant'):
            dumps_artifact(payload)
