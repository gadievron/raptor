"""Tests for binary call-edge surfacing in the analysis prompt.

With --binary-edges, RAPTOR extracts function calls from the compiled
program via r2 and annotates each finding's metadata with the callers
found in the binary.  The analysis prompt renders these as a
"Binary call edges:" line inside the Reachability block.
"""

from __future__ import annotations

from packages.llm_analysis.prompts.analysis import (
    _format_reachability_block,
)


class TestBinaryCallEdges:
    def test_edges_present(self):
        out = _format_reachability_block({
            "binary_oracle_edges": [
                {"caller": "main", "binary_path": "/tmp/app"},
                {"caller": "process_input", "binary_path": "/tmp/app"},
            ],
        })
        assert "Binary call edges:" in out
        assert "main" in out
        assert "process_input" in out
        assert "compiled program" in out

    def test_no_edges_no_line(self):
        out = _format_reachability_block({})
        assert "Binary call edges" not in out

    def test_empty_edges_no_line(self):
        out = _format_reachability_block({"binary_oracle_edges": []})
        assert "Binary call edges" not in out

    def test_non_list_edges_no_line(self):
        out = _format_reachability_block({"binary_oracle_edges": "bad"})
        assert "Binary call edges" not in out

    def test_caps_at_ten_callers(self):
        edges = [{"caller": f"fn{i}", "binary_path": "/tmp/app"}
                 for i in range(15)]
        out = _format_reachability_block({"binary_oracle_edges": edges})
        for i in range(10):
            assert f"fn{i}" in out
        assert "fn10" not in out
        assert "+5 more" in out

    def test_hostile_caller_name_bounded(self):
        edges = [{"caller": "A" * 500, "binary_path": "/tmp/app"}]
        out = _format_reachability_block({"binary_oracle_edges": edges})
        assert len(out) < 1000

    def test_non_dict_edges_skipped(self):
        edges = ["not_a_dict", {"caller": "real_fn", "binary_path": "/tmp/app"}]
        out = _format_reachability_block({"binary_oracle_edges": edges})
        assert "real_fn" in out

    def test_missing_caller_skipped(self):
        edges = [{"binary_path": "/tmp/app"}, {"caller": "good", "binary_path": "/tmp/app"}]
        out = _format_reachability_block({"binary_oracle_edges": edges})
        assert "good" in out

    def test_edges_combine_with_reachability(self):
        out = _format_reachability_block({
            "caller_count_direct": 2,
            "binary_oracle_edges": [
                {"caller": "main", "binary_path": "/tmp/app"},
            ],
        })
        assert "Reachability:" in out
        assert "2 direct" in out
        assert "Binary call edges:" in out
        assert "main" in out

    def test_edges_alone_produce_reachability_header(self):
        out = _format_reachability_block({
            "binary_oracle_edges": [
                {"caller": "entry", "binary_path": "/tmp/app"},
            ],
        })
        assert out.startswith("Reachability:")

    def test_hostile_caller_control_chars_escaped_in_envelope(self):
        """Control characters in a caller name are escaped by the
        UntrustedBlock envelope, not by the renderer itself.  Pin that
        the final prompt text carries no raw ESC byte."""
        from packages.llm_analysis.prompts.analysis import (
            build_analysis_prompt_bundle,
        )
        bundle = build_analysis_prompt_bundle(
            rule_id="test/rule",
            level="warning",
            message="msg",
            file_path="x.c",
            start_line=1,
            end_line=1,
            code="int f(void){return 0;}",
            metadata={
                "binary_oracle_edges": [
                    {"caller": "fn\x1b[31mEVIL\x1b[0m",
                     "binary_path": "/tmp/app"},
                ],
            },
        )
        rendered = "\n".join(m.content for m in bundle.messages)
        assert "\x1b" not in rendered
        assert "EVIL" in rendered

    def test_edges_in_full_metadata(self):
        from packages.llm_analysis.prompts.analysis import (
            _format_metadata_for_block,
        )
        out = _format_metadata_for_block({
            "class_name": "Parser",
            "binary_oracle_edges": [
                {"caller": "main", "binary_path": "/tmp/app"},
            ],
        })
        assert "Class: Parser" in out
        assert "Binary call edges:" in out
