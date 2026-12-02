"""Header pattern dispatch exercises the whole module with owned catalogues."""

from core.audit import context
from core.audit.run_memo import BoundedMemo


def test_cpp_header_patterns_share_catalogue_and_alignment_pin(monkeypatch):
    reads = []
    def load(name):
        reads.append(name)
        return [("OWNED", "common scalar" if name == "common" else "C scalar", "summary", True)]
    monkeypatch.setattr(context, "_patterns_cache", BoundedMemo(4))
    monkeypatch.setattr(context, "_pattern_file_cache", BoundedMemo(4))
    monkeypatch.setattr(context, "_pattern_render_cache", BoundedMemo(4))
    monkeypatch.setattr(context, "_load_pattern_file", load)
    for suffix in [".h", ".hh", ".hpp", ".hxx", ".HH", ".C"]:
        result = context._load_language_patterns("owned" + suffix)
        assert result == {"tier1": "common scalar\n\nC scalar", "tier2": ""}
    assert reads == ["common", "c"]
    assert context._load_language_patterns("owned.txt") is None
    assert reads == ["common", "c"]
