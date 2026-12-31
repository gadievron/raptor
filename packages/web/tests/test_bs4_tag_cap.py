"""BS4 tag-count pre-scan rejects pathological tag-dense HTML."""

from __future__ import annotations

import time

from packages.web.crawler import _BS4_MAX_TAGS, _exceeds_tag_cap


class TestTagCapPrescan:
    def test_normal_page_passes(self):
        html = b"<html><body>" + b"<div><h2>Title</h2><p>Body</p></div>" * 100 + b"</body></html>"
        assert not _exceeds_tag_cap(html)

    def test_pathological_rejected(self):
        html = b"<p>x</p>" * (_BS4_MAX_TAGS + 1)
        assert _exceeds_tag_cap(html)

    def test_exact_cap_rejected(self):
        html = b"<p>x</p>" * _BS4_MAX_TAGS
        assert _exceeds_tag_cap(html)

    def test_one_below_cap_passes(self):
        html = b"<p>x</p>" * (_BS4_MAX_TAGS - 1)
        assert not _exceeds_tag_cap(html)

    def test_self_closing_tags_counted(self):
        html = b"<br/>" * _BS4_MAX_TAGS
        assert _exceeds_tag_cap(html)

    def test_string_input_accepted(self):
        html = "<p>x</p>" * 100
        assert not _exceeds_tag_cap(html)

    def test_prescan_aborts_early(self):
        html = b"<p>x</p>" * 500_000
        start = time.monotonic()
        result = _exceeds_tag_cap(html)
        elapsed = time.monotonic() - start
        assert result
        assert elapsed < 5.0, f"pre-scan took {elapsed:.1f}s — should abort at cap"

    def test_comment_nodes_counted(self):
        html = b"<!-- x -->" * _BS4_MAX_TAGS
        assert _exceeds_tag_cap(html)

    def test_comment_nodes_below_cap_pass(self):
        html = b"<!-- x -->" * 100
        assert not _exceeds_tag_cap(html)

    def test_empty_document(self):
        assert not _exceeds_tag_cap(b"")
        assert not _exceeds_tag_cap(b"plain text, no tags")
