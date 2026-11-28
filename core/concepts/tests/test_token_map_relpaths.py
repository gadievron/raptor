"""Relative-path normalisation for token-map lookups.

``lstrip("./")`` is a character-set strip, not a prefix strip: it
eats the leading dot of a dotfile path (``.config/a.php`` becomes
``config/a.php``), so a lookup for the dotfile silently bound to a
DIFFERENT file's record. These pins use a dotfile entry plus a decoy
record at the stripped name carrying the opposite status — the wrong
normalisation picks the decoy.
"""

from __future__ import annotations

import json
from pathlib import Path

from core.concepts.audit_bridge import token_enforcement_context
from core.concepts.token_map import annotate_entry_points, normalise_rel_path

PAYLOAD = {
    "artifact": "token-enforcement-map",
    "entries": [
        # Decoy first: the char-set strip collides onto this record.
        {"entry": "portal", "file": "config/portal.php",
         "status": "enforced", "via": "om_verify_request_stamp"},
        {"entry": "dot_portal", "file": ".config/portal.php",
         "status": "not_enforced",
         "evidence": "no check call before first output"},
    ],
}


def _write_map(out_dir: Path) -> None:
    (out_dir / "token-map.json").write_text(
        json.dumps(PAYLOAD), encoding="utf-8",
    )


class TestNormaliseRelPath:
    def test_dot_prefix_stripped_as_prefix(self):
        assert normalise_rel_path("./a/b.php") == "a/b.php"
        assert normalise_rel_path("././a.php") == "a.php"

    def test_dotfile_leading_dot_survives(self):
        assert normalise_rel_path(".config/portal.php") == \
            ".config/portal.php"
        assert normalise_rel_path("./.config/portal.php") == \
            ".config/portal.php"

    def test_backslashes_and_leading_slash(self):
        assert normalise_rel_path("\\a\\b.php") == "a/b.php"
        assert normalise_rel_path("/a/b.php") == "a/b.php"
        assert normalise_rel_path(None) == ""


class TestAnnotateEntryPoints:
    def test_dotfile_entry_binds_to_its_own_record(self, tmp_path):
        _write_map(tmp_path)
        eps = [{"entry": "dot_portal", "file": ".config/portal.php"}]
        assert annotate_entry_points(eps, tmp_path) == 1
        assert eps[0]["token_enforcement"]["status"] == "not_enforced"

    def test_dot_slash_prefix_still_matches(self, tmp_path):
        _write_map(tmp_path)
        eps = [{"entry": "portal", "file": "./config/portal.php"}]
        assert annotate_entry_points(eps, tmp_path) == 1
        assert eps[0]["token_enforcement"]["status"] == "enforced"


class TestTokenEnforcementContext:
    def test_dotfile_lookup_binds_to_its_own_record(self, tmp_path):
        _write_map(tmp_path)
        block = token_enforcement_context(tmp_path, ".config/portal.php")
        assert block is not None
        assert "NOT enforced" in block

    def test_dot_slash_prefix_still_matches(self, tmp_path):
        _write_map(tmp_path)
        block = token_enforcement_context(tmp_path, "./config/portal.php")
        assert block is not None
        assert "enforced-via" in block
