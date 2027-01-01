"""Tests for the diagram generation package."""

import json
from pathlib import Path

from ..attack_paths import generate as gen_attack_paths
from ..attack_paths import generate_single
from ..attack_tree import generate as gen_attack_tree
from ..context_map import generate as gen_context_map
from ..findings_summary import generate_type_pie, generate_verdict_pie
from ..flow_trace import generate as gen_flow_trace
from ..graph_memory import generate_diff as gen_graph_diff
from ..graph_memory import generate_priority_paths as gen_graph_paths
from ..hypotheses import generate as gen_hypotheses
from ..renderer import render_and_write, render_directory
from ..sanitize import sanitize, sanitize_id


def assert_no_mermaid_directive_injection(output: str) -> None:
    """Assert payloads did not break out into Mermaid directive lines."""
    assert "\n    click " not in output.lower()


def assert_usable_mermaid_flowchart(output: str) -> None:
    """Assert generated Mermaid remains a recognizable, renderable flowchart."""
    lines = [line.rstrip() for line in output.splitlines() if line.strip()]
    assert lines, "Mermaid output is empty"
    assert lines[0] in {"flowchart TD", "flowchart LR"}
    assert any("-->" in line or "-." in line for line in lines), "flowchart has no edges"
    assert any("[\"" in line or "[/\"" in line or "([\"" in line for line in lines), "flowchart has no labelled nodes"
    assert "```" not in output, "raw flowchart generators should not emit markdown fences"


def _extract_mermaid_blocks(markdown: str) -> list[str]:
    """Return the contents of fenced Mermaid blocks from rendered markdown."""
    blocks: list[str] = []
    in_block = False
    current: list[str] = []
    for line in markdown.splitlines():
        if line.strip() == "```mermaid":
            in_block = True
            current = []
            continue
        if in_block and line.strip() == "```":
            blocks.append("\n".join(current).strip())
            in_block = False
            continue
        if in_block:
            current.append(line)
    return blocks


# ---------------------------------------------------------------------------
# sanitize tests
# ---------------------------------------------------------------------------

class TestSanitize:
    def test_quotes_replaced(self):
        assert '"' not in sanitize('say "hello"')

    def test_angle_brackets_escaped(self):
        assert "&lt;" in sanitize("<script>")
        assert "&gt;" in sanitize("</script>")

    def test_braces_replaced(self):
        assert "{" not in sanitize("if (x) { y }")
        assert "}" not in sanitize("if (x) { y }")

    def test_newlines_removed(self):
        assert "\n" not in sanitize("line1\nline2")

    def test_non_string_input(self):
        assert sanitize(42) == "42"
        assert sanitize(None) == "None"

    def test_truncation(self):
        long = "a" * 100
        result = sanitize(long, max_len=20)
        assert len(result) == 20
        assert result.endswith("...")

    def test_no_truncation_by_default(self):
        long = "a" * 200
        assert len(sanitize(long)) == 200

    def test_ampersand_escaped_before_angle_brackets(self):
        result = sanitize("Tom & Jerry <script>")
        assert "&amp;" in result
        assert "&lt;script&gt;" in result

    def test_sanitize_id_removes_mermaid_callback_injection_chars(self):
        payload = "node1; click node1 javascript:alert(1)"
        result = sanitize_id(payload)
        assert ";" not in result
        assert " " not in result
        assert ":" not in result
        assert "(" not in result
        assert ")" not in result

    def test_sanitize_id_never_returns_empty(self):
        assert sanitize_id("!@#$%^*()[]{}") == "node"

    def test_sanitize_id_preserves_replacement_position(self):
        assert sanitize_id("A!") == "A_"
        assert sanitize_id("!A") == "_A"

    def test_line_separator_chars_removed(self):
        result = sanitize("safe\rclick X javascript:alert(1)\u2028more\u2029text")
        assert "\r" not in result
        assert "\u2028" not in result
        assert "\u2029" not in result


# ---------------------------------------------------------------------------
# findings_summary tests
# ---------------------------------------------------------------------------

class TestFindingsSummary:
    def test_verdict_pie(self):
        findings = [
            {"ruling": {"status": "exploitable"}},
            {"ruling": {"status": "confirmed"}},
            {"ruling": {"status": "ruled_out"}},
        ]
        out = generate_verdict_pie(findings)
        assert "pie title Finding Verdicts" in out
        assert "Exploitable" in out
        assert "Confirmed" in out
        assert "Ruled Out" in out

    def test_verdict_pie_colours(self):
        findings = [
            {"ruling": {"status": "exploitable"}},
            {"ruling": {"status": "confirmed"}},
        ]
        out = generate_verdict_pie(findings)
        assert "init" in out
        assert "#dc2626" in out  # exploitable red
        assert "#f97316" in out  # confirmed orange

    def test_type_pie(self):
        findings = [
            {"vuln_type": "buffer_overflow"},
            {"vuln_type": "buffer_overflow"},
            {"vuln_type": "xss"},
        ]
        out = generate_type_pie(findings)
        assert "pie title Vulnerability Types" in out
        assert "Buffer Overflow" in out
        assert "Cross-Site Scripting" in out

    def test_empty(self):
        out = generate_verdict_pie([])
        assert "No findings" in out

    def test_agentic_format(self):
        findings = [
            {"is_true_positive": True, "is_exploitable": True},
            {"is_true_positive": False},
        ]
        out = generate_verdict_pie(findings)
        assert "Exploitable" in out
        assert "False Positive" in out

    def test_pie_labels_are_sanitized(self):
        payload = "xss\"\n    click X javascript:alert(1)\n    X[\""
        out = generate_type_pie([{"vuln_type": payload}])
        assert_no_mermaid_directive_injection(out)


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

CONTEXT_MAP_MINIMAL = {
    "sources": [{"type": "http_route", "entry": "POST /api/query @ src/routes.py:10"}],
    "sinks": [{"type": "db_query", "location": "src/db.py:50"}],
    "trust_boundaries": [{"boundary": "JWT middleware", "check": "src/auth.py:12"}],
}

CONTEXT_MAP_FULL = {
    "meta": {"target": "testapp", "app_type": "web_app", "language": ["python"]},
    "entry_points": [
        {"id": "EP-001", "type": "http_route", "method": "POST", "path": "/api/query",
         "file": "src/routes.py", "line": 10, "auth_required": True},
        {"id": "EP-002", "type": "http_route", "method": "GET", "path": "/public",
         "file": "src/routes.py", "line": 30, "auth_required": False},
    ],
    "boundary_details": [
        {"id": "TB-001", "type": "auth_check", "boundary": "JWT middleware",
         "file": "src/auth.py", "line": 12, "covers": ["EP-001"], "gaps": ""},
    ],
    "sink_details": [
        {"id": "SINK-001", "type": "db_query", "operation": "cursor.execute(raw_sql)",
         "file": "src/db.py", "line": 50, "reaches_from": ["EP-001"],
         "trust_boundaries_crossed": ["TB-001"], "parameterized": False},
    ],
    "unchecked_flows": [
        {"entry_point": "EP-002", "sink": "SINK-001", "missing_boundary": "No auth on public endpoint"},
    ],
}

FLOW_TRACE_DATA = {
    "id": "TRACE-001",
    "name": "POST /api/query → db_query",
    "steps": [
        {"step": 1, "type": "entry", "definition": "src/routes.py:10",
         "description": "POST handler receives JSON body", "tainted_var": "request.json['query']",
         "transform": "none", "confidence": "high"},
        {"step": 2, "type": "call", "call_site": "src/routes.py:18",
         "definition": "src/service.py:5",
         "description": "Passes query to QueryService.run()", "tainted_var": "query_str",
         "transform": "none", "confidence": "high"},
        {"step": 3, "type": "sink", "call_site": "src/service.py:31",
         "definition": "psycopg2.cursor.execute()",
         "description": "Raw SQL via f-string", "tainted_var": "query_str",
         "transform": "none", "confidence": "high", "sink_type": "db_query",
         "parameterized": False, "injectable": True},
    ],
    "branches": [
        {"branch_point": "src/routes.py:14", "condition": "if request.json.get('admin')",
         "outcome": "Bypasses auth entirely"},
    ],
    "attacker_control": {"level": "full", "what": "Full control over query field via POST body"},
    "summary": {"flow_confirmed": True, "verdict": "Direct SQLi", "confidence": "high"},
}

ATTACK_TREE_DATA = {
    "root": "ROOT",
    "nodes": [
        {"id": "ROOT", "goal": "Extract user data", "technique": "SQL Injection",
         "status": "exploring", "leads_to": "N1, N2"},
        {"id": "N1", "goal": "Direct injection", "technique": "Unsanitized POST param",
         "status": "confirmed", "leads_to": ""},
        {"id": "N2", "goal": "Auth bypass", "technique": "Admin param shortcut",
         "status": "disproven", "leads_to": ""},
    ],
}

HYPOTHESES_DATA = [
    {
        "id": "HYPO-001",
        "finding": "FIND-001",
        "claim": "POST body reaches raw SQL execution with no parameterization",
        "status": "confirmed",
        "predictions": [
            {
                "id": "PRED-001",
                "prediction": "Input ' OR 1=1-- returns all rows",
                "result": "200 response with all user rows returned",
                "status": "confirmed",
            },
            {
                "id": "PRED-002",
                "prediction": "UNION SELECT returns data from other tables",
                "result": "query returns schema info",
                "status": "confirmed",
            },
        ],
    },
    {
        "id": "HYPO-002",
        "finding": "FIND-002",
        "claim": "Error-based injection leaks schema info",
        "status": "disproven",
        "predictions": [
            {
                "id": "PRED-003",
                "prediction": "Invalid syntax returns DB error message",
                "result": "Error messages suppressed by application",
                "status": "disproven",
            },
        ],
    },
]

ATTACK_PATHS_DATA = [
    {
        "id": "PATH-001",
        "name": "Direct SQLi via POST /api/query",
        "finding": "FIND-001",
        "steps": [
            {"step": 1, "type": "entry", "call_site": None, "definition": "src/routes.py:10",
             "description": "POST handler", "tainted_var": "request.json['query']"},
            {"step": 2, "type": "sink", "call_site": "src/service.py:31",
             "definition": "cursor.execute()", "description": "Raw SQL", "tainted_var": "query_str"},
        ],
        "proximity": 9,
        "blockers": [],
        "status": "confirmed",
    },
    {
        "id": "PATH-002",
        "name": "Admin bypass route",
        "finding": "FIND-001",
        "steps": [{"step": 1, "type": "entry", "description": "Admin shortcut"}],
        "proximity": 2,
        "blockers": [{"description": "Admin flag not user-controlled"}],
        "status": "blocked",
    },
]


# ---------------------------------------------------------------------------
# context_map tests
# ---------------------------------------------------------------------------

class TestContextMap:
    def test_minimal_input_produces_flowchart(self):
        out = gen_context_map(CONTEXT_MAP_MINIMAL)
        assert out.startswith("flowchart LR")

    def test_full_input_contains_ep_ids(self):
        out = gen_context_map(CONTEXT_MAP_FULL)
        assert "EP-001" in out
        assert "EP-002" in out

    def test_trust_boundary_nodes_present(self):
        out = gen_context_map(CONTEXT_MAP_FULL)
        assert "TB-001" in out

    def test_sink_nodes_present(self):
        out = gen_context_map(CONTEXT_MAP_FULL)
        assert "SINK-001" in out

    def test_unchecked_flow_dashed_edge(self):
        out = gen_context_map(CONTEXT_MAP_FULL)
        assert ".->" in out or "-.->" in out

    def test_blackbox_binary_candidate_flows_are_labelled_as_candidates(self):
        data = {
            "meta": {"analysis_mode": "blackbox_binary"},
            "entry_points": [
                {
                    "id": "BEP-1000",
                    "name": "main",
                    "file": "/tmp/target",
                    "address": "0x1000",
                    "auth_required": None,
                },
            ],
            "sink_details": [
                {
                    "id": "BSINK-2000",
                    "operation": "sym.imp.memcpy",
                    "file": "/tmp/target",
                    "address": "0x2000",
                },
            ],
            "interesting_functions": [
                {"id": "BFN-1000", "name": "main", "address": "0x1000"},
                {"id": "BFN-1100", "name": "parse", "address": "0x1100"},
            ],
            "candidate_flows": [
                {"source_function": "BFN-1000", "sink": "BSINK-2000", "relationship": "calls"},
                {"source_function": "BFN-1100", "sink": "BSINK-2000", "relationship": "may_reach"},
            ],
        }
        out = gen_context_map(data)
        assert "Candidate Call Edges (xref-backed, not taint proof)" in out
        assert 'BEP-1000 -. "calls candidate" .-> BSINK-2000' in out
        assert 'BFN-1100 -. "may_reach candidate" .-> BSINK-2000' in out
        assert "classDef candidate" in out
        assert "main [PUBLIC]" not in out
        assert "target@0x1000" in out
        assert "target@0x2000" in out

    @staticmethod
    def _blackbox_data(ep_address, fn_address):
        return {
            "meta": {"analysis_mode": "blackbox_binary"},
            "entry_points": [
                {"id": "EP-001", "name": "main", "address": ep_address}
            ],
            "sink_details": [
                {"id": "SINK-001", "operation": "system", "file": "", "line": ""}
            ],
            "interesting_functions": [
                {"id": "BFN-1000", "name": "main", "address": fn_address}
            ],
            "candidate_flows": [
                {
                    "source_function": "BFN-1000",
                    "sink": "SINK-001",
                    "relationship": "calls",
                }
            ],
        }

    def test_int_address_joins_entry_to_candidate_flow(self):
        # The entry_by_address join key normalises via _addr, so integer
        # addresses join like the hex-string addresses the pipeline also
        # emits. Same address as int on both sides: the flow source must
        # resolve to the entry-point node, and no duplicate candidate
        # node may be emitted for the same function.
        out = gen_context_map(self._blackbox_data(4096, 4096))
        assert 'EP-001 -. "calls candidate" .-> SINK-001' in out
        assert "BFN-1000[" not in out

    def test_hex_string_address_join_unchanged(self):
        out = gen_context_map(self._blackbox_data("0x1000", "0x1000"))
        assert 'EP-001 -. "calls candidate" .-> SINK-001' in out
        assert "BFN-1000[" not in out

    def test_candidate_node_int_address_rendered_as_hex(self):
        # Unmatched candidate function with an int address renders in
        # hex, consistent with entry-point location formatting.
        out = gen_context_map(self._blackbox_data(8192, 4096))
        assert "BFN-1000[" in out
        assert "0x1000" in out
        assert "4096" not in out

    def test_public_endpoint_labelled(self):
        out = gen_context_map(CONTEXT_MAP_FULL)
        assert "PUBLIC" in out

    def test_style_classes_present(self):
        out = gen_context_map(CONTEXT_MAP_FULL)
        assert "classDef ep" in out
        assert "classDef tb" in out
        assert "classDef sink" in out

    def test_empty_data_does_not_crash(self):
        out = gen_context_map({})
        assert "flowchart LR" in out

    def test_special_chars_sanitized(self):
        data = {
            "entry_points": [
                {"id": "EP-001", "type": "http_route", "path": '/api/<id>"test>',
                 "file": "src/routes.py", "line": 1, "auth_required": True}
            ],
        }
        out = gen_context_map(data)
        # The original double-quote in the path should be replaced with single-quote
        assert '"test>' not in out
        # HTML-escaped angle brackets should be present
        assert "&lt;" in out or "&gt;" in out

    def test_entry_point_name_used_when_route_fields_absent(self):
        data = {
            "entry_points": [
                {"id": "EP-001", "name": "ap_read_request", "file": "server/protocol.c", "line": 803,
                 "auth_required": False}
            ],
        }
        out = gen_context_map(data)
        assert "ap_read_request [PUBLIC]" in out
        assert "? [PUBLIC]" not in out

    def test_html_entities_are_unescaped_before_mermaid_sanitizing(self):
        data = {
            "entry_points": [{"id": "EP-001", "name": "ap_read_request"}],
            "sink_details": [
                {"id": "SINK-001", "operation": "ap_get_client_block -&gt; proxy body forwarding",
                 "reaches_from": ["EP-001"]}
            ],
        }
        out = gen_context_map(data)
        assert "-&gt;" not in out
        assert "-> proxy body forwarding" in out

    def test_duplicate_boundary_edges_are_deduplicated(self):
        data = {
            "entry_points": [{"id": "EP-001", "name": "route"}],
            "boundary_details": [
                {"id": "TB-001", "boundary": "routing", "covers": ["EP-001", "EP-001"]},
                {"id": "TB-002", "boundary": "routing again", "covers": ["EP-001"]},
            ],
            "sink_details": [
                {"id": "SINK-001", "operation": "redirect", "reaches_from": ["EP-001", "EP-001"]},
            ],
        }
        out = gen_context_map(data)
        assert out.count("EP-001 --> TB-001") == 1
        assert out.count("TB-001 --> SINK-001") == 1
        assert out.count("TB-002 --> SINK-001") == 1

    def test_remote_context_filters_local_support_tool_sinks(self):
        data = {
            "meta": {"app_type": "http_server", "target": "/src/httpd-2.0.35"},
            "entry_points": [{"id": "EP-001", "name": "ap_read_request"}],
            "sink_details": [
                {"id": "SINK-001", "operation": "strcpy(connecthost, proxyhost)",
                 "file": "support/ab.c", "line": 1124, "reaches_from": []},
                {"id": "SINK-002", "operation": "cgi_environment",
                 "file": "server/util_script.c", "line": 369, "reaches_from": ["EP-001"]},
            ],
            "unchecked_flows": [
                {"entry_point": "EP-001", "sink": "SINK-001", "missing_boundary": "local CLI"},
                {"entry_point": "EP-001", "sink": "SINK-002", "missing_boundary": "remote flow"},
            ],
        }
        out = gen_context_map(data)
        assert "support/ab.c" not in out
        assert "SINK-001" not in out
        assert "server/util_script.c" in out
        assert "SINK-002" in out

    def test_c0_control_chars_from_entity_decode_are_stripped(self):
        data = {
            "entry_points": [{"id": "EP-001", "name": "before&#9;after&#12;end"}],
        }
        out = gen_context_map(data)
        assert "\t" not in out
        assert "\x0c" not in out
        assert "before after end" in out

    def test_entry_label_method_prefix_not_eaten(self):
        data = {
            "entry_points": [{"id": "EP-001", "method": "GET", "name": "GETTER"}],
        }
        out = gen_context_map(data)
        assert "GET GETTER" in out

    def test_entry_label_method_already_in_route_not_duplicated(self):
        data = {
            "entry_points": [{"id": "EP-001", "method": "GET", "path": "GET /users"}],
        }
        out = gen_context_map(data)
        assert "GET GET /users" not in out
        assert "GET /users" in out

    def test_non_dict_items_in_lists_are_skipped(self):
        data = {
            "entry_points": [{"id": "EP-001", "name": "real"}, "garbage", 42, None],
            "sink_details": ["bad", {"id": "SINK-001", "operation": "op"}],
        }
        out = gen_context_map(data)
        assert "EP-001" in out
        assert "SINK-001" in out
        assert "flowchart LR" in out

    def test_empty_id_entries_do_not_break_class_line(self):
        data = {
            "entry_points": [{"name": "no-id"}, {"id": "EP-001", "name": "has-id"}],
        }
        out = gen_context_map(data)
        assert "class ,EP-001" not in out
        assert "class EP-001 ep" in out

    def test_support_filter_preserves_all_when_only_support_sinks(self):
        data = {
            "meta": {"app_type": "http_server"},
            "entry_points": [{"id": "EP-001", "name": "handler"}],
            "sink_details": [
                {"id": "SINK-001", "operation": "run", "file": "support/tool.c", "reaches_from": []},
            ],
        }
        out = gen_context_map(data)
        assert "SINK-001" in out

    def test_sanitized_context_map_is_still_usable_mermaid(self):
        data = {
            "entry_points": [
                {"id": "EP-001; click EP-001 javascript:alert(1)", "path": "/api/<tenant>"}
            ],
            "boundary_details": [
                {"id": "TB-001; click TB-001 javascript:alert(1)", "covers": ["EP-001"]}
            ],
            "sink_details": [
                {"id": "SINK-001; click SINK-001 javascript:alert(1)", "operation": "open().write()"}
            ],
        }
        out = gen_context_map(data)
        assert_no_mermaid_directive_injection(out)
        assert_usable_mermaid_flowchart(out)

    def test_class_assignments_use_sanitized_ids(self):
        data = {
            "entry_points": [
                {"id": "EP-001; click EP-001 javascript:alert(1)", "path": "/"}
            ],
            "boundary_details": [
                {"id": "TB-001; click TB-001 javascript:alert(1)", "covers": []}
            ],
            "sink_details": [
                {"id": "SINK-001; click SINK-001 javascript:alert(1)", "operation": "sink"}
            ],
        }
        out = gen_context_map(data)
        class_lines = [line.strip() for line in out.splitlines() if line.strip().startswith("class ")]
        assert class_lines
        assert all(";" not in line for line in class_lines)
        assert all("javascript:" not in line for line in class_lines)
        assert all(" click " not in line for line in class_lines)
        assert f"class {sanitize_id(data['entry_points'][0]['id'])} ep" in out
        assert f"class {sanitize_id(data['boundary_details'][0]['id'])} tb" in out
        assert f"class {sanitize_id(data['sink_details'][0]['id'])} sink" in out


# ---------------------------------------------------------------------------
# context_map.generate_forward_reachable_blocks tests
# ---------------------------------------------------------------------------


class TestForwardReachableBlocks:
    """Per-entry-point forward-reachable diagrams (substrate-derived
    closures attached by /understand --map's MAP-5b step)."""

    def _entry(self, fr=None, ep_id="EP-001",
               file="src/r/q.py", line=34) -> dict:
        ep = {"id": ep_id, "file": file, "line": line}
        if fr is not None:
            ep["forward_reachable"] = fr
        return ep

    def test_no_forward_reachable_returns_empty(self):
        from packages.diagram.context_map import (
            generate_forward_reachable_blocks,
        )
        data = {"entry_points": [self._entry()]}
        assert generate_forward_reachable_blocks(data) == []

    def test_renders_one_block_per_entry_with_field(self):
        from packages.diagram.context_map import (
            generate_forward_reachable_blocks,
        )
        fr = {
            "host": "src/r/q.py:query_handler@34",
            "internal_count": 2,
            "external_count": 1,
            "internal_names": [
                "src/db.py:run_query@1",
                "src/log.py:emit@5",
            ],
            "external_names": ["sqlite3.Cursor.execute"],
            "truncated": False,
        }
        data = {"entry_points": [self._entry(fr=fr)]}
        blocks = generate_forward_reachable_blocks(data)
        assert len(blocks) == 1
        title, diagram = blocks[0]
        assert "EP-001" in title
        assert "query_handler" in title
        assert diagram.startswith("flowchart TD")
        assert "query_handler" in diagram
        assert "run_query" in diagram
        assert "sqlite3.Cursor.execute" in diagram

    def test_renders_internal_and_external_with_distinct_classes(self):
        from packages.diagram.context_map import (
            generate_forward_reachable_blocks,
        )
        fr = {
            "host": "src/a.py:f@1",
            "internal_count": 1, "external_count": 1,
            "internal_names": ["src/b.py:g@1"],
            "external_names": ["json.dumps"],
            "truncated": False,
        }
        data = {"entry_points": [self._entry(fr=fr)]}
        diagram = generate_forward_reachable_blocks(data)[0][1]
        assert "classDef host" in diagram
        assert "classDef int" in diagram
        assert "classDef ext" in diagram
        # Internal node is the rectangle shape; external uses the
        # parallelogram shape ([/...\\]).
        assert 'INT000["src/b.py:g@1"]' in diagram
        assert 'EXT000[/"json.dumps"\\]' in diagram

    def test_truncation_note_emitted_when_flag_set(self):
        from packages.diagram.context_map import (
            generate_forward_reachable_blocks,
        )
        fr = {
            "host": "src/a.py:f@1",
            "internal_count": 5, "external_count": 0,
            "internal_names": ["src/b.py:g@1"],
            "external_names": [],
            "truncated": True,
        }
        diagram = generate_forward_reachable_blocks(
            {"entry_points": [self._entry(fr=fr)]},
        )[0][1]
        assert "max_depth" in diagram
        assert "TRUNC" in diagram
        # Dashed edge syntax for the truncation note.
        assert "-. truncated .->" in diagram

    def test_cap_disclosure_when_count_exceeds_rendered(self):
        from packages.diagram.context_map import (
            generate_forward_reachable_blocks,
        )
        fr = {
            "host": "src/a.py:f@1",
            "internal_count": 50,    # full closure
            "external_count": 20,
            "internal_names": ["src/b.py:g1@1", "src/b.py:g2@1"],   # only 2
            "external_names": ["json.dumps"],                        # only 1
            "truncated": False,
        }
        diagram = generate_forward_reachable_blocks(
            {"entry_points": [self._entry(fr=fr)]},
        )[0][1]
        assert "Showing 2/50 internal" in diagram
        assert "1/20 external" in diagram

    def test_skips_non_dict_entries(self):
        """Defensive: entries that aren't dicts (malformed LLM
        output) shouldn't crash the generator."""
        from packages.diagram.context_map import (
            generate_forward_reachable_blocks,
        )
        data = {"entry_points": [
            "not-a-dict", 42, None,
            self._entry(fr={
                "host": "src/a.py:f@1",
                "internal_count": 0, "external_count": 0,
                "internal_names": [], "external_names": [],
                "truncated": False,
            }),
        ]}
        blocks = generate_forward_reachable_blocks(data)
        assert len(blocks) == 1

    def test_skips_entries_with_non_dict_forward_reachable(self):
        from packages.diagram.context_map import (
            generate_forward_reachable_blocks,
        )
        data = {"entry_points": [
            self._entry(fr="not-a-dict"),
            self._entry(fr=42),
            self._entry(fr=None),
        ]}
        assert generate_forward_reachable_blocks(data) == []

    def test_handles_missing_entry_points(self):
        from packages.diagram.context_map import (
            generate_forward_reachable_blocks,
        )
        assert generate_forward_reachable_blocks({}) == []
        assert generate_forward_reachable_blocks(
            {"entry_points": []},
        ) == []

    def test_multiple_entries_each_get_own_block(self):
        from packages.diagram.context_map import (
            generate_forward_reachable_blocks,
        )
        fr_a = {
            "host": "a.py:f@1", "internal_count": 1, "external_count": 0,
            "internal_names": ["b.py:g@1"], "external_names": [],
            "truncated": False,
        }
        fr_b = {
            "host": "x.py:y@1", "internal_count": 0, "external_count": 1,
            "internal_names": [], "external_names": ["os.path.join"],
            "truncated": False,
        }
        data = {"entry_points": [
            self._entry(fr=fr_a, ep_id="EP-A"),
            self._entry(fr=fr_b, ep_id="EP-B"),
        ]}
        blocks = generate_forward_reachable_blocks(data)
        assert len(blocks) == 2
        titles = [t for t, _ in blocks]
        assert any("EP-A" in t for t in titles)
        assert any("EP-B" in t for t in titles)

    def test_titles_with_quote_and_newline_stay_single_line(self):
        """ep id / host flow raw from the JSON into the section title;
        both must be sanitised so the title can't span lines or carry
        raw quotes into the markdown heading."""
        from packages.diagram.context_map import (
            generate_forward_reachable_blocks,
        )
        fr = {
            "host": 'evil"\nhost',
            "internal_count": 1, "external_count": 0,
            "internal_names": ["src/b.py:g@1"],
            "external_names": [],
            "truncated": False,
        }
        data = {"entry_points": [
            self._entry(fr=fr, ep_id='EP-1"\n# injected heading'),
        ]}
        title, diagram = generate_forward_reachable_blocks(data)[0]
        assert "\n" not in title
        assert '"' not in title
        assert "EP-1" in title
        assert "host" in title
        assert diagram.startswith("flowchart TD")

    def test_html_special_chars_in_names_get_sanitised(self):
        """Substrate-emitted identities can contain characters that
        Mermaid would interpret as syntax. Names go through sanitize."""
        from packages.diagram.context_map import (
            generate_forward_reachable_blocks,
        )
        fr = {
            "host": 'src/a.py:f"injected"@1',
            "internal_count": 1, "external_count": 0,
            "internal_names": ["src/b.py:g[evil]@1"],
            "external_names": [],
            "truncated": False,
        }
        diagram = generate_forward_reachable_blocks(
            {"entry_points": [self._entry(fr=fr)]},
        )[0][1]
        # Sanitised — must not break the Mermaid parser.
        assert 'flowchart TD' in diagram
        # The host appears (with sanitisation applied).
        assert "src/a.py" in diagram


class TestForwardReachableLabelCleaning:
    """Host / internal / external labels (and the per-entry section
    title) route through the same cleaning ``generate()`` applies via
    ``_text`` — html-unescape + C0 control-char strip + sanitize — not
    bare ``sanitize()``."""

    def _entry_with_forward(self, fr_overrides=None, ep_overrides=None):
        fr = {
            "host": "handle_request",
            "internal_count": 1,
            "external_count": 1,
            "internal_names": ["parse_input"],
            "external_names": ["libcurl_send"],
            "truncated": False,
        }
        if fr_overrides:
            fr.update(fr_overrides)
        ep = {"id": "EP-001", "path": "/api", "forward_reachable": fr}
        if ep_overrides:
            ep.update(ep_overrides)
        return {"entry_points": [ep]}

    def test_host_label_strips_c0_control_chars(self):
        from packages.diagram.context_map import (
            generate_forward_reachable_blocks,
        )
        data = self._entry_with_forward({"host": "evil\x1b[2Jhost\x00name"})
        blocks = generate_forward_reachable_blocks(data)
        assert len(blocks) == 1
        _, diagram = blocks[0]
        assert "\x1b" not in diagram
        assert "\x00" not in diagram
        assert "HOST[" in diagram

    def test_internal_label_strips_c0_control_chars(self):
        from packages.diagram.context_map import (
            generate_forward_reachable_blocks,
        )
        data = self._entry_with_forward(
            {"internal_names": ["fn\x1b]0;owned\x07name"]}
        )
        _, diagram = generate_forward_reachable_blocks(data)[0]
        assert "\x1b" not in diagram
        assert "\x07" not in diagram
        assert 'INT000["fn' in diagram

    def test_external_label_strips_c0_control_chars(self):
        from packages.diagram.context_map import (
            generate_forward_reachable_blocks,
        )
        data = self._entry_with_forward({"external_names": ["dep\x08\x08call"]})
        _, diagram = generate_forward_reachable_blocks(data)[0]
        assert "\x08" not in diagram
        assert 'EXT000[/"dep' in diagram

    def test_forward_labels_html_unescape_like_generate(self):
        # generate() unescapes entities before re-sanitizing, so a
        # pre-escaped name collapses to one level of escaping. The
        # sibling forward renderer must match.
        from packages.diagram.context_map import (
            generate_forward_reachable_blocks,
        )
        data = self._entry_with_forward({"internal_names": ["a &amp; b"]})
        _, diagram = generate_forward_reachable_blocks(data)[0]
        assert 'INT000["a &amp; b"]' in diagram
        assert "&amp;amp;" not in diagram

    def test_forward_labels_still_escape_mermaid_metachars(self):
        # Regression guard: cleaning must not weaken the existing
        # metacharacter escaping.
        from packages.diagram.context_map import (
            generate_forward_reachable_blocks,
        )
        data = self._entry_with_forward(
            {
                "host": 'h"ost{x}',
                "internal_names": ["int<b>"],
                "external_names": ["ext\nline"],
            }
        )
        _, diagram = generate_forward_reachable_blocks(data)[0]
        assert 'h"ost' not in diagram
        assert "{x}" not in diagram
        assert "&lt;b&gt;" in diagram
        assert "ext line" in diagram

    def test_section_title_strips_c0_control_chars(self):
        # The "<ep-id>: <host>" markdown heading is built from the same
        # untrusted fields, so it gets the same treatment.
        from packages.diagram.context_map import (
            generate_forward_reachable_blocks,
        )
        data = self._entry_with_forward(
            {"host": "h\x1bost"}, {"id": "EP\x00-001"}
        )
        title, _ = generate_forward_reachable_blocks(data)[0]
        assert "\x1b" not in title
        assert "\x00" not in title
        assert "EP" in title
        assert "ost" in title


# ---------------------------------------------------------------------------
# flow_trace tests
# ---------------------------------------------------------------------------

class TestFlowTrace:
    def test_produces_flowchart_td(self):
        out = gen_flow_trace(FLOW_TRACE_DATA)
        assert out.startswith("flowchart TD")

    def test_all_steps_present(self):
        out = gen_flow_trace(FLOW_TRACE_DATA)
        assert "S1" in out
        assert "S2" in out
        assert "S3" in out

    def test_entry_and_sink_style_classes(self):
        out = gen_flow_trace(FLOW_TRACE_DATA)
        assert "classDef entry" in out
        assert "classDef sink" in out

    def test_branch_node_rendered(self):
        out = gen_flow_trace(FLOW_TRACE_DATA)
        assert "BR1" in out

    def test_attacker_control_node(self):
        out = gen_flow_trace(FLOW_TRACE_DATA)
        assert "CTRL" in out
        assert "full" in out.lower()

    def test_title_present(self):
        out = gen_flow_trace(FLOW_TRACE_DATA)
        assert "TITLE" in out

    def test_empty_steps(self):
        out = gen_flow_trace({"id": "T1", "name": "empty", "steps": []})
        assert "No steps" in out

    def test_empty_steps_trace_id_is_sanitized(self):
        payload = 'T"]\n    click E javascript:alert(1)'
        out = gen_flow_trace({"id": payload, "name": "empty", "steps": []})
        assert_no_mermaid_directive_injection(out)
        # The whole diagram stays two lines: header + EMPTY node.
        lines = out.splitlines()
        assert len(lines) == 2
        # The quoted label keeps exactly its opening/closing quotes;
        # the payload's own quote must not survive raw.
        assert lines[1].count('"') == 2
        assert 'T"]' not in out

    def test_step_chain_edges(self):
        out = gen_flow_trace(FLOW_TRACE_DATA)
        assert "S1 --> S2" in out
        assert "S2 --> S3" in out

    def test_branch_attaches_to_nearest_line_not_fallback(self):
        # Branch point is apis.py:63; step 1 is apis.py:61 (closest ≤ 63)
        # step 3 is apis.py:69 (after branch point).
        # Should attach to S1, not the last step.
        data = {
            "id": "T-BP",
            "name": "branch line test",
            "steps": [
                {"step": 1, "type": "entry", "definition": "introduction/apis.py:61",
                 "description": "entry", "tainted_var": "x", "confidence": "high"},
                {"step": 2, "type": "sink", "call_site": "introduction/apis.py:69",
                 "definition": "open().write()", "description": "write",
                 "tainted_var": "x", "confidence": "high"},
            ],
            "branches": [
                {"branch_point": "introduction/apis.py:63",
                 "condition": "if method == POST",
                 "outcome": "Only POST writes"},
            ],
            "attacker_control": {},
        }
        out = gen_flow_trace(data)
        # BR1 should be attached to S1 (line 61, closest ≤ 63), not S2 (line 69 > 63)
        assert "S1 -. \"branch\" .-> BR1" in out
        assert "S2 -. \"branch\" .-> BR1" not in out

    def test_branch_exact_match_still_works(self):
        # When the branch_point exactly matches a step location, use that step
        data = {
            "id": "T-EXACT",
            "name": "exact match test",
            "steps": [
                {"step": 1, "type": "entry", "definition": "src/routes.py:10",
                 "description": "entry", "tainted_var": "q", "confidence": "high"},
                {"step": 2, "type": "call", "call_site": "src/routes.py:14",
                 "definition": "src/service.py:5",
                 "description": "call", "tainted_var": "q", "confidence": "high"},
            ],
            "branches": [
                {"branch_point": "src/routes.py:14",
                 "condition": "if admin",
                 "outcome": "bypass"},
            ],
            "attacker_control": {},
        }
        out = gen_flow_trace(data)
        assert "S2 -. \"branch\" .-> BR1" in out


    def test_step_ids_and_class_assignments_are_sanitized(self):
        data = {
            "id": "TRACE-X",
            "name": "malicious step id",
            "steps": [
                {
                    "step": "1; click S1 javascript:alert(1)",
                    "type": "entry",
                    "definition": "src/routes.py:10",
                    "description": "entry",
                }
            ],
            "branches": [{"branch_point": "src/routes.py:10", "condition": "x", "outcome": "y"}],
        }
        out = gen_flow_trace(data)
        assert_no_mermaid_directive_injection(out)
        assert "class S1__click_S1_javascript_alert_1_ entry" in out
        assert "S1__click_S1_javascript_alert_1_ -. \"branch\" .-> BR1" in out

    def test_label_fields_do_not_escape_into_directives(self):
        payload = "X\"]\n    click X javascript:alert(1)\n    Y[\""
        data = {
            "id": "TRACE-X",
            "name": payload,
            "steps": [
                {
                    "step": 1,
                    "type": payload,
                    "definition": payload,
                    "description": payload,
                    "tainted_var": payload,
                    "confidence": payload,
                }
            ],
            "branches": [{"branch_point": payload, "condition": payload, "outcome": payload}],
            "attacker_control": {"level": payload, "what": payload},
        }
        assert_no_mermaid_directive_injection(gen_flow_trace(data))

    def test_sanitized_flow_trace_is_still_usable_mermaid(self):
        payload = "X\"]\n    click X javascript:alert(1)\n    Y[\""
        data = {
            "id": "TRACE-X",
            "name": payload,
            "steps": [
                {"step": 1, "type": "entry", "definition": "src/routes.py:10", "description": payload},
                {"step": 2, "type": "sink", "definition": "src/db.py:50", "description": "write"},
            ],
            "branches": [{"branch_point": "src/routes.py:10", "condition": payload, "outcome": payload}],
        }
        out = gen_flow_trace(data)
        assert_no_mermaid_directive_injection(out)
        assert_usable_mermaid_flowchart(out)

    def test_uppercase_step_type_preserves_escaped_entities(self):
        out = gen_flow_trace({
            "id": "TRACE-X",
            "name": "trace",
            "steps": [{"step": 1, "type": "<sink>", "definition": "src/db.py:50"}],
        })
        assert "&lt;SINK&gt;" in out
        assert "&LT;" not in out
        assert "&GT;" not in out

    def test_uppercase_attacker_control_level_preserves_escaped_entities(self):
        out = gen_flow_trace({
            "id": "TRACE-X",
            "name": "trace",
            "steps": [{"step": 1, "type": "entry", "definition": "src/routes.py:10"}],
            "attacker_control": {"level": "<high>", "what": "query"},
        })
        assert "Attacker control: &lt;HIGH&gt;" in out
        assert "&LT;" not in out
        assert "&GT;" not in out


# ---------------------------------------------------------------------------
# attack_tree tests
# ---------------------------------------------------------------------------

class TestAttackTree:
    def test_produces_flowchart_td(self):
        out = gen_attack_tree(ATTACK_TREE_DATA)
        assert out.startswith("flowchart TD")

    def test_all_node_ids_present(self):
        out = gen_attack_tree(ATTACK_TREE_DATA)
        assert "ROOT" in out
        assert "N1" in out
        assert "N2" in out

    def test_edges_from_leads_to(self):
        out = gen_attack_tree(ATTACK_TREE_DATA)
        assert "ROOT --> N1" in out
        assert "ROOT --> N2" in out

    def test_status_style_classes(self):
        out = gen_attack_tree(ATTACK_TREE_DATA)
        assert "classDef confirmed" in out
        assert "classDef disproven" in out
        assert "classDef exploring" in out

    def test_root_node_highlighted(self):
        out = gen_attack_tree(ATTACK_TREE_DATA)
        assert "ROOT" in out and "stroke-width" in out

    def test_empty_nodes(self):
        out = gen_attack_tree({"root": None, "nodes": []})
        assert "No attack tree" in out

    def test_leads_to_empty_string_no_edge(self):
        out = gen_attack_tree(ATTACK_TREE_DATA)
        # N1 and N2 have empty leads_to, so no outgoing edges from them
        lines = out.splitlines()
        n1_edges = [line for line in lines if line.strip().startswith("N1 -->")]
        assert not n1_edges

    def test_confirmed_node_shows_proximity_when_provided(self):
        attack_paths = [{"id": "P1", "finding": "N1", "proximity": 9, "steps": [], "status": "confirmed"}]
        out = gen_attack_tree(ATTACK_TREE_DATA, attack_paths=attack_paths)
        assert "proximity 9/10" in out

    def test_disproven_node_shows_why_wrong_when_provided(self):
        disproven = [{"finding": "N2", "why_wrong": "Error messages suppressed", "lesson": ""}]
        out = gen_attack_tree(ATTACK_TREE_DATA, disproven=disproven)
        assert "ruled out" in out
        assert "suppressed" in out

    def test_enrichment_absent_still_renders(self):
        out = gen_attack_tree(ATTACK_TREE_DATA, attack_paths=None, disproven=None)
        assert "ROOT" in out

    def test_subgraphs_emitted_for_multi_branch_tree(self):
        # ROOT has two children (N1, N2) each with their own children
        tree = {
            "root": "ROOT",
            "nodes": [
                {"id": "ROOT", "goal": "Exploit app", "status": "exploring", "leads_to": "FIND-001,FIND-002"},
                {"id": "FIND-001", "goal": "SQL injection", "status": "confirmed", "leads_to": "N1A,N1B"},
                {"id": "FIND-002", "goal": "Command injection", "status": "exploring", "leads_to": "N2A"},
                {"id": "N1A", "goal": "Direct injection", "status": "confirmed", "leads_to": ""},
                {"id": "N1B", "goal": "Blind injection", "status": "disproven", "leads_to": ""},
                {"id": "N2A", "goal": "Semicolon payload", "status": "exploring", "leads_to": ""},
            ],
        }
        out = gen_attack_tree(tree)
        assert "subgraph" in out
        assert "FIND-001" in out
        assert "FIND-002" in out

    def test_no_subgraphs_for_flat_tree(self):
        # Root has children but none of those children have their own children
        tree = {
            "root": "ROOT",
            "nodes": [
                {"id": "ROOT", "goal": "Exploit", "status": "exploring", "leads_to": "N1,N2"},
                {"id": "N1", "goal": "Path A", "status": "confirmed", "leads_to": ""},
                {"id": "N2", "goal": "Path B", "status": "disproven", "leads_to": ""},
            ],
        }
        out = gen_attack_tree(tree)
        assert "subgraph" not in out


    def test_status_and_hypothesis_enrichment_are_sanitized(self):
        payload = "X\"]\n    click X javascript:alert(1)\n    Y[\""
        tree = {
            "root": "ROOT",
            "nodes": [
                {"id": "ROOT", "goal": "root", "status": payload, "leads_to": "N1"},
                {"id": "N1", "goal": "child", "status": "confirmed", "leads_to": ""},
            ],
        }
        hypotheses = [{"finding": "N1", "status": payload, "claim": payload}]
        assert_no_mermaid_directive_injection(gen_attack_tree(tree, hypotheses=hypotheses))

    def test_status_group_keys_do_not_keep_raw_status_text(self):
        payload = "unexpected<script>"
        tree = {
            "root": "ROOT",
            "nodes": [
                {"id": "ROOT", "goal": "root", "status": payload, "leads_to": "N1"},
                {"id": "N1", "goal": "child", "status": "confirmed", "leads_to": ""},
            ],
        }
        out = gen_attack_tree(tree)
        class_lines = [line for line in out.splitlines() if line.strip().startswith("class ")]
        assert "unexpected<script>" not in "\n".join(class_lines)
        assert any(line.strip() == "class ROOT unexplored" for line in class_lines)


# ---------------------------------------------------------------------------
# hypotheses tests
# ---------------------------------------------------------------------------

class TestHypotheses:
    def test_produces_flowchart_td(self):
        out = gen_hypotheses(HYPOTHESES_DATA)
        assert out.startswith("flowchart TD")

    def test_hypothesis_ids_present(self):
        out = gen_hypotheses(HYPOTHESES_DATA)
        assert "HYPO-001" in out
        assert "HYPO-002" in out

    def test_predictions_present(self):
        out = gen_hypotheses(HYPOTHESES_DATA)
        assert "PRED-001" in out
        assert "PRED-002" in out

    def test_subgraph_per_finding(self):
        out = gen_hypotheses(HYPOTHESES_DATA)
        assert "subgraph" in out
        assert "FIND-001" in out
        assert "FIND-002" in out

    def test_empty_list(self):
        out = gen_hypotheses([])
        assert "No hypotheses" in out

    def test_confirmed_and_disproven_style_classes(self):
        out = gen_hypotheses(HYPOTHESES_DATA)
        assert "classDef confirmed" in out
        assert "classDef disproven" in out

    def test_prediction_edges_present(self):
        out = gen_hypotheses(HYPOTHESES_DATA)
        assert "-->" in out

    def test_no_em_dashes(self):
        out = gen_hypotheses(HYPOTHESES_DATA)
        assert "\u2014" not in out


    def test_subgraph_and_label_fields_are_sanitized(self):
        payload = "F1; click F1 javascript:alert(1)"
        label_payload = "X\"]\n    click X javascript:alert(1)\n    Y[\""
        data = [{
            "id": label_payload,
            "finding": payload,
            "status": label_payload,
            "claim": label_payload,
            "predictions": [
                {"id": label_payload, "prediction": label_payload, "result": label_payload, "status": label_payload}
            ],
        }]
        out = gen_hypotheses(data)
        assert_no_mermaid_directive_injection(out)
        assert "subgraph F1__click_F1_javascript_alert_1_" in out


# ---------------------------------------------------------------------------
# attack_paths tests
# ---------------------------------------------------------------------------

class TestAttackPaths:
    def test_generates_markdown_sections(self):
        out = gen_attack_paths(ATTACK_PATHS_DATA)
        assert "PATH-001" in out
        assert "PATH-002" in out

    def test_proximity_score_shown(self):
        out = gen_attack_paths(ATTACK_PATHS_DATA)
        assert "9/10" in out or "Proximity: 9" in out

    def test_blocker_shown(self):
        out = gen_attack_paths(ATTACK_PATHS_DATA)
        assert "Blocker" in out or "blocked" in out.lower()

    def test_mermaid_fences_present(self):
        out = gen_attack_paths(ATTACK_PATHS_DATA)
        assert "```mermaid" in out

    def test_empty_list(self):
        out = gen_attack_paths([])
        assert "No attack paths" in out

    def test_single_path_step_chain(self):
        out = generate_single(ATTACK_PATHS_DATA[0], 0)
        assert "P0S1" in out
        assert "P0S2" in out
        assert "P0S1 --> P0S2" in out


    def test_heading_fields_are_sanitized_and_single_line(self):
        payload = 'X"\n## injected heading'
        out = gen_attack_paths([{
            "id": payload,
            "name": payload,
            "status": payload,
            "proximity": 9,
            "steps": [{"step": 1, "type": "entry", "description": "e"}],
        }])
        # No line of the rendered markdown may start with the injected heading.
        assert not any(line.startswith("## injected") for line in out.splitlines())
        # The raw quote must not survive in the heading line.
        heading_lines = [line for line in out.splitlines() if line.startswith("#### ")]
        assert len(heading_lines) == 1
        assert '"' not in heading_lines[0]
        assert "Proximity 9/10" in heading_lines[0]

    def test_non_numeric_heading_proximity_coerced_to_zero(self):
        out = gen_attack_paths([{
            "id": "PATH-X",
            "name": "path",
            "status": "uncertain",
            "proximity": '9"\nevil',
            "steps": [{"step": 1, "type": "entry", "description": "e"}],
        }])
        assert "Proximity 0/10" in out
        assert "evil" not in out

    def test_non_numeric_call_count_coerced_to_zero(self):
        out = generate_single({
            "id": "PATH-X",
            "name": "path",
            "status": "confirmed",
            "steps": [
                {
                    "step": 1,
                    "type": "entry",
                    "description": "e",
                    "runtime_evidence": {
                        "function_observed": True,
                        "call_count": '1"]\nevil',
                    },
                }
            ],
        }, 0)
        assert "Observed x0" in out
        assert "evil" not in out
        assert_no_mermaid_directive_injection(out)

    def test_numeric_string_call_count_still_renders(self):
        out = generate_single({
            "id": "PATH-X",
            "name": "path",
            "status": "confirmed",
            "steps": [
                {
                    "step": 1,
                    "type": "entry",
                    "description": "e",
                    "runtime_evidence": {"function_observed": True, "call_count": "17"},
                }
            ],
        }, 0)
        assert "Observed x17" in out

    def test_step_type_and_location_are_sanitized(self):
        payload = "X\"]\n    click X javascript:alert(1)\n    Y[\""
        out = generate_single({
            "id": "PATH-X",
            "name": payload,
            "status": payload,
            "steps": [
                {
                    "step": 1,
                    "type": payload,
                    "definition": payload,
                    "description": payload,
                    "tainted_var": payload,
                }
            ],
        }, 0)
        assert_no_mermaid_directive_injection(out)

    def test_uppercase_step_type_preserves_escaped_entities(self):
        out = generate_single({
            "id": "PATH-X",
            "name": "path",
            "status": "confirmed",
            "steps": [{"step": 1, "type": "<sink>", "definition": "src/db.py:50"}],
        }, 0)
        assert "&lt;SINK&gt;" in out
        assert "&LT;" not in out
        assert "&GT;" not in out

    def test_sanitized_attack_path_is_still_usable_mermaid(self):
        payload = "X\"]\n    click X javascript:alert(1)\n    Y[\""
        out = generate_single({
            "id": "PATH-X",
            "name": payload,
            "status": "confirmed",
            "proximity": 8,
            "steps": [
                {"step": 1, "type": "entry", "definition": "src/routes.py:10", "description": payload},
                {"step": 2, "type": "sink", "definition": "src/db.py:50", "description": "write"},
            ],
        }, 0)
        assert_no_mermaid_directive_injection(out)
        assert_usable_mermaid_flowchart(out)

    def test_non_dict_runtime_evidence_does_not_crash(self):
        # runtime_evidence comes raw from attack-paths.json; a string
        # or list value must degrade to "no runtime evidence", not
        # crash the whole section.
        for bad in ("frida saw it", ["e1", "e2"], 7, None):
            out = generate_single({
                "id": "PATH-X",
                "name": "path",
                "status": "confirmed",
                "steps": [
                    {
                        "step": 1,
                        "type": "entry",
                        "description": "e",
                        "runtime_evidence": bad,
                    }
                ],
            }, 0)
            assert "Observed x" not in out
            assert_usable_mermaid_flowchart(out)

    def test_runtime_labels_are_title_case(self):
        out = generate_single({
            "id": "PATH-X",
            "name": "path",
            "status": "confirmed",
            "runtime_evidence_available": True,
            "steps": [
                {
                    "step": 1,
                    "type": "entry",
                    "description": "e",
                    "runtime_evidence": {
                        "function_observed": True,
                        "call_count": 3,
                    },
                }
            ],
        }, 0)
        assert "[Runtime Confirmed]" in out
        assert "Observed x3" in out
        # Never ALL-CAPS status text in human-readable output.
        assert "RUNTIME CONFIRMED" not in out
        assert "OBSERVED" not in out


# ---------------------------------------------------------------------------
# graph memory tests
# ---------------------------------------------------------------------------

class TestGraphMemory:
    def test_graph_priority_paths_render_risk_flow(self):
        out = gen_graph_paths([{
            "id": "graph-path-EP-001-SINK-001",
            "entry": {"id": "EP-001", "label": "GET /search", "location": "routes.py:10"},
            "sink": {"id": "SINK-001", "label": "template render", "location": "views.py:20"},
            "risk_score": 80,
            "confidence": "high",
            "missing_boundary": "No output encoding",
        }])
        assert "flowchart LR" in out
        assert "GET /search" in out
        assert "template render" in out
        assert "risk 80" in out
        assert_no_mermaid_directive_injection(out)

    def test_graph_diff_renders_new_risks(self):
        out = gen_graph_diff({
            "is_diffable": True,
            "base_snapshot": {"id": "snap:old"},
            "head_snapshot": {"id": "snap:new"},
            "new_risks": [{
                "source": "GET /upload",
                "sink": "filesystem write",
                "confidence": "high",
            }],
            "reachability": {"added": [], "removed": []},
            "nodes": {"sink": {"added": [{"id": "SINK-2"}], "removed": []}},
        })
        assert "flowchart TD" in out
        assert "New risk" in out
        assert "GET /upload" in out
        assert "filesystem write" in out
        assert_no_mermaid_directive_injection(out)

    def test_graph_diff_not_diffable_renders_reason(self):
        out = gen_graph_diff({"is_diffable": False, "reason": "need at least two snapshots"})
        assert "need at least two snapshots" in out


# ---------------------------------------------------------------------------
# renderer tests
# ---------------------------------------------------------------------------

class TestRenderer:
    def _make_out_dir(self, tmp_path: Path, files: dict) -> Path:
        for fname, data in files.items():
            (tmp_path / fname).write_text(json.dumps(data), encoding="utf-8")
        return tmp_path

    def test_render_directory_with_context_map(self, tmp_path):
        self._make_out_dir(tmp_path, {"context-map.json": CONTEXT_MAP_FULL})
        out = render_directory(tmp_path, target="testapp")
        assert "Context Map" in out
        assert "testapp" in out
        assert "```mermaid" in out

    def test_graph_context_map_is_rendered_before_flat_attack_surface(self, tmp_path):
        attack_surface = {
            "sources": [{"type": "http_route", "entry": "GET /flat"}],
            "sinks": [{"type": "db_query", "location": "src/db.py:10"}],
            "trust_boundaries": [],
        }
        graph_map = {
            "entry_points": [{"id": "EP-001", "name": "ap_read_request"}],
            "sink_details": [{"id": "SINK-001", "operation": "cgi_environment"}],
        }
        self._make_out_dir(tmp_path, {
            "attack-surface.json": attack_surface,
            "context-map.graph.json": graph_map,
        })
        out = render_directory(tmp_path)
        assert out.index("Context Map from Graph Memory") < out.index("Attack Surface (Stage B)")
        assert "_Source: `context-map.graph.json`_" in out

    def test_renderer_target_metadata_filters_support_tools(self, tmp_path):
        attack_surface = {
            "sources": [{"type": "http_route", "entry": "GET /"}],
            "sinks": [
                {"type": "unsafe_c_string_copy", "location": "support/ab.c:1124 strcpy(connecthost, proxyhost)"},
                {"type": "cgi_environment", "location": "server/util_script.c:369 QUERY_STRING from r->args"},
            ],
            "trust_boundaries": [],
        }
        self._make_out_dir(tmp_path, {"attack-surface.json": attack_surface})
        out = render_directory(tmp_path, target="httpd-2.0.35")
        assert "support/ab.c" not in out
        assert "server/util_script.c" in out

    def test_render_directory_with_graph_priority_paths(self, tmp_path):
        self._make_out_dir(tmp_path, {
            "graph-priority-paths.json": [{
                "id": "graph-path-EP-001-SINK-001",
                "entry": {"id": "EP-001", "label": "GET /search"},
                "sink": {"id": "SINK-001", "label": "template render"},
                "risk_score": 80,
                "confidence": "high",
                "missing_boundary": "No output encoding",
            }]
        })
        out = render_directory(tmp_path)
        assert "Graph Priority Paths" in out
        assert "GET /search" in out
        assert "template render" in out

    def test_render_directory_with_graph_diff(self, tmp_path):
        self._make_out_dir(tmp_path, {
            "graph-diff.json": {
                "is_diffable": True,
                "base_snapshot": {"id": "snap:old"},
                "head_snapshot": {"id": "snap:new"},
                "new_risks": [{"source": "GET /upload", "sink": "filesystem write"}],
                "reachability": {"added": [], "removed": []},
                "nodes": {},
            }
        })
        out = render_directory(tmp_path)
        assert "Graph Snapshot Diff" in out
        assert "GET /upload" in out

    def test_render_directory_with_flow_traces(self, tmp_path):
        self._make_out_dir(tmp_path, {"flow-trace-EP-001.json": FLOW_TRACE_DATA})
        out = render_directory(tmp_path)
        assert "Flow Trace" in out or "TRACE-001" in out

    def test_flow_trace_heading_payload_stays_single_line(self, tmp_path):
        """Trace id/name come raw from flow-trace JSON; the diagrams.md
        heading built from them must stay one line with no raw quotes,
        and the Mermaid blocks must remain parseable."""
        payload_id = 'TRACE-X"\n# injected heading'
        payload_name = 'evil"\nname'
        data = dict(FLOW_TRACE_DATA)
        data["id"] = payload_id
        data["name"] = payload_name
        self._make_out_dir(tmp_path, {"flow-trace-EP-001.json": data})
        out = render_directory(tmp_path)
        # The payload newline must not have opened a fresh heading line.
        assert not any(line.startswith("# injected") for line in out.splitlines())
        # Raw payload quotes must not survive in the heading.
        heading_lines = [line for line in out.splitlines() if line.startswith("### ")]
        assert heading_lines
        assert all('"' not in line for line in heading_lines)
        assert any("TRACE-X" in line and "evil" in line for line in heading_lines)
        # Mermaid blocks stay well-formed.
        blocks = _extract_mermaid_blocks(out)
        assert blocks
        assert all(block.startswith("flowchart TD") for block in blocks)

    def test_render_directory_with_attack_tree(self, tmp_path):
        self._make_out_dir(tmp_path, {"attack-tree.json": ATTACK_TREE_DATA})
        out = render_directory(tmp_path)
        assert "Attack Tree" in out

    def test_render_directory_with_attack_paths(self, tmp_path):
        self._make_out_dir(tmp_path, {"attack-paths.json": ATTACK_PATHS_DATA})
        out = render_directory(tmp_path)
        assert "Attack Paths" in out

    def test_render_empty_directory(self, tmp_path):
        out = render_directory(tmp_path)
        assert "No renderable" in out

    def test_render_and_write_creates_file(self, tmp_path):
        self._make_out_dir(tmp_path, {"context-map.json": CONTEXT_MAP_FULL})
        out_file = render_and_write(tmp_path, target="myapp")
        assert out_file.exists()
        assert out_file.name == "diagrams.md"
        content = out_file.read_text()
        assert "```mermaid" in content

    def test_render_all_types_combined(self, tmp_path):
        self._make_out_dir(tmp_path, {
            "context-map.json": CONTEXT_MAP_FULL,
            "flow-trace-EP-001.json": FLOW_TRACE_DATA,
            "attack-tree.json": ATTACK_TREE_DATA,
            "attack-paths.json": ATTACK_PATHS_DATA,
            "hypotheses.json": HYPOTHESES_DATA,
        })
        out = render_directory(tmp_path, target="full-run")
        assert "Context Map" in out
        assert "Attack Tree" in out
        assert "Attack Paths" in out
        assert "Hypotheses" in out
        assert out.count("```mermaid") >= 5

    def test_rendered_mermaid_blocks_have_usable_entrypoints(self, tmp_path):
        self._make_out_dir(tmp_path, {
            "context-map.json": CONTEXT_MAP_FULL,
            "flow-trace-EP-001.json": FLOW_TRACE_DATA,
            "attack-tree.json": ATTACK_TREE_DATA,
            "attack-paths.json": ATTACK_PATHS_DATA,
            "hypotheses.json": HYPOTHESES_DATA,
            "findings.json": {
                "findings": [
                    {"ruling": {"status": "exploitable"}, "vuln_type": "buffer_overflow"},
                    {"ruling": {"status": "confirmed"}, "vuln_type": "xss"},
                ]
            },
        })
        blocks = _extract_mermaid_blocks(render_directory(tmp_path, target="full-run"))
        assert blocks
        assert all(
            block.startswith(("flowchart TD", "flowchart LR", "pie title", "%%{init:"))
            for block in blocks
        )
        assert all("\n```" not in block for block in blocks)

    def test_render_attack_tree_enriched_with_companions(self, tmp_path):
        disproven_wrapped = {"disproven": [{"finding": "N2", "why_wrong": "suppressed errors", "lesson": ""}]}
        self._make_out_dir(tmp_path, {
            "attack-tree.json": ATTACK_TREE_DATA,
            "attack-paths.json": ATTACK_PATHS_DATA,
            "disproven.json": disproven_wrapped,
            "hypotheses.json": HYPOTHESES_DATA,
        })
        out = render_directory(tmp_path)
        assert "Attack Tree" in out
        assert "enriched" in out

    def test_render_hypotheses(self, tmp_path):
        self._make_out_dir(tmp_path, {"hypotheses.json": HYPOTHESES_DATA})
        out = render_directory(tmp_path)
        assert "Hypotheses" in out
        assert "HYPO-001" in out

    def test_render_findings_summary_pies(self, tmp_path):
        self._make_out_dir(tmp_path, {"findings.json": {
            "findings": [
                {"ruling": {"status": "exploitable"}, "vuln_type": "buffer_overflow"},
                {"ruling": {"status": "confirmed"}, "vuln_type": "buffer_overflow"},
                {"ruling": {"status": "ruled_out"}, "vuln_type": "xss"},
            ]
        }})
        out = render_directory(tmp_path)
        assert "Findings Summary" in out
        assert "Finding Verdicts" in out
        assert "Vulnerability Types" in out
        assert "Severity Tiers" in out
        assert out.count("pie title") == 3

    def test_corrupt_json_handled_gracefully(self, tmp_path):
        (tmp_path / "context-map.json").write_text("{corrupt json", encoding="utf-8")
        out = render_directory(tmp_path)
        assert "Could not render" in out


class TestAttackPathLabelHygiene:
    def test_ampersand_in_name_not_double_escaped(self):
        # The sanitizer is not idempotent ('&' -> '&amp;' -> '&amp;amp;');
        # each raw part must be escaped exactly once.
        out = generate_single({"name": "A & B", "steps": [], "proximity": 1}, 0)
        assert "A &amp; B" in out
        assert "&amp;amp;" not in out

    def test_step_result_rendered(self):
        # The step outcome is the value-level PoC evidence — it must
        # appear in the diagram, not just the action.
        out = generate_single({
            "name": "p", "proximity": 5,
            "steps": [{"step": 1, "action": "send 24 bytes",
                       "result": "RIP=0x41414141"}],
        }, 0)
        assert "send 24 bytes" in out
        assert "RIP=0x41414141" in out

    def test_null_description_not_rendered_as_none(self):
        out = generate_single({
            "name": "p", "proximity": 5,
            "steps": [{"description": None, "type": "call"}],
        }, 0)
        assert "None" not in out


class TestAttackTreeIdSanitizationParity:
    @staticmethod
    def _tree(idfmt):
        # root -> A,B where A and B have children (grouping eligible).
        return {
            "root": idfmt("root"),
            "nodes": [
                {"id": idfmt("root"), "goal": "compromise",
                 "leads_to": f"{idfmt('A')},{idfmt('B')}"},
                {"id": idfmt("A"), "goal": "a", "status": "confirmed",
                 "leads_to": idfmt("A1")},
                {"id": idfmt("A1"), "goal": "a1", "status": "confirmed"},
                {"id": idfmt("B"), "goal": "b", "status": "exploring",
                 "leads_to": idfmt("B1")},
                {"id": idfmt("B1"), "goal": "b1", "status": "unexplored"},
            ],
        }

    def test_dotted_ids_group_like_clean_ids(self):
        # Grouping must not silently degrade to flat rendering when
        # ids contain chars outside [A-Za-z0-9_-] — the leads_to
        # membership test needs the same sanitization as the flat path.
        clean = gen_attack_tree(self._tree(lambda s: s))
        dotted = gen_attack_tree(self._tree(lambda s: f"FIND-001.{s}"))
        assert "subgraph" in clean
        assert "subgraph" in dotted

    def test_enrichment_keys_sanitized_to_match_node_ids(self):
        tree = {
            "root": "root",
            "nodes": [
                {"id": "root", "goal": "g", "leads_to": "FIND 0001"},
                {"id": "FIND 0001", "goal": "overflow",
                 "status": "confirmed"},
            ],
        }
        paths = [{"finding": "FIND 0001", "proximity": 8}]
        out = gen_attack_tree(tree, attack_paths=paths)
        # The space sanitizes to '_' on the node id AND the index key,
        # so the proximity annotation still fires.
        assert "proximity 8/10" in out

    def test_dead_enrichment_join_is_surfaced(self):
        tree = {
            "root": "root",
            "nodes": [
                {"id": "root", "goal": "g", "leads_to": "N1"},
                {"id": "N1", "goal": "n1", "status": "confirmed"},
            ],
        }
        paths = [{"finding": "FIND-001", "proximity": 8}]
        out = gen_attack_tree(tree, attack_paths=paths)
        assert "matched no tree node id" in out


class TestAttackTreeGroupedEdges:
    _TREE = {
        "root": "root",
        "nodes": [
            {"id": "root", "goal": "compromise", "leads_to": "A,B"},
            {"id": "A", "goal": "a", "status": "confirmed", "leads_to": "A1"},
            {"id": "A1", "goal": "a1", "status": "confirmed"},
            {"id": "B", "goal": "b", "status": "exploring", "leads_to": "B1"},
            {"id": "B1", "goal": "b1", "status": "unexplored"},
        ],
    }

    def test_root_edges_drawn_exactly_once(self):
        out = gen_attack_tree(self._TREE)
        assert out.count("root --> A") == 1
        assert out.count("root --> B") == 1

    def test_cycle_edge_back_into_root_kept(self):
        tree = json.loads(json.dumps(self._TREE))
        tree["nodes"][2]["leads_to"] = "root"  # A1 -> root cycle
        out = gen_attack_tree(tree)
        assert "A1 --> root" in out

    def test_orphan_node_declared_not_just_classed(self):
        tree = json.loads(json.dumps(self._TREE))
        tree["nodes"].append(
            {"id": "ORPHAN", "goal": "island", "status": "confirmed"},
        )
        out = gen_attack_tree(tree)
        assert "subgraph" in out  # still grouped mode
        # Declared as a node, and only then referenced by a class line.
        assert 'ORPHAN["' in out
        assert any("ORPHAN" in ln for ln in out.splitlines()
                   if ln.strip().startswith("class "))


class TestContextMapScalarIdFields:
    def test_scalar_reaches_from_does_not_explode_per_char(self):
        data = {
            "entry_points": [{"id": "EP-001", "path": "/api"}],
            "boundary_details": [],
            "sink_details": [{"id": "SINK-1", "operation": "exec",
                              "reaches_from": "EP-001"}],
            "unchecked_flows": [],
        }
        out = gen_context_map(data)
        assert "EP-001 --> SINK-1" in out
        # No per-character phantom nodes.
        assert "\n    E --> SINK-1" not in out
        assert "\n    P --> SINK-1" not in out

    def test_scalar_covers_treated_as_single_id(self):
        data = {
            "entry_points": [{"id": "EP-001", "path": "/api"}],
            "boundary_details": [{"id": "TB-001", "covers": "EP-001"}],
            "sink_details": [],
            "unchecked_flows": [],
        }
        out = gen_context_map(data)
        assert "EP-001 --> TB-001" in out
        assert "\n    E --> TB-001" not in out

    def test_non_list_id_field_shapes_contribute_nothing(self):
        # LLM-shaped maps can carry an int/dict where the schema says
        # array; those shapes must contribute no edges rather than
        # raising out of generate().
        data = {
            "entry_points": [{"id": "EP-001", "path": "/api"}],
            "boundary_details": [{"id": "TB-001", "covers": 42}],
            "sink_details": [{"id": "SINK-1", "operation": "exec",
                              "reaches_from": {"bad": "shape"}}],
            "unchecked_flows": [],
        }
        out = gen_context_map(data)
        assert "TB-001" in out
        assert "SINK-1" in out
        assert "--> TB-001" not in out


class TestContextMapCandidateFlows:
    def test_non_blackbox_candidate_flow_not_drawn_from_undeclared_node(self):
        data = {
            "meta": {"analysis_mode": "source"},
            "entry_points": [{"id": "EP-001", "path": "/api"}],
            "sink_details": [{"id": "SINK-1", "operation": "system"}],
            "interesting_functions": [{"id": "fn1", "name": "helper"}],
            "candidate_flows": [{"source_function": "fn1", "sink": "SINK-1"}],
        }
        out = gen_context_map(data)
        # fn1 was never declared (candidate nodes are blackbox-only),
        # so no edge may reference it as a bare auto-created node.
        assert "fn1 -." not in out

    def test_default_relationship_label_not_doubled(self):
        data = {
            "meta": {"analysis_mode": "blackbox_binary"},
            "entry_points": [],
            "sink_details": [{"id": "SINK-1", "operation": "system"}],
            "interesting_functions": [{"id": "fn1", "name": "helper"}],
            "candidate_flows": [{"source_function": "fn1", "sink": "SINK-1"}],
        }
        out = gen_context_map(data)
        assert "candidate candidate" not in out
        assert '"candidate"' in out


class TestFlowTraceBranchCap:
    def test_branches_capped_with_marker(self):
        data = {
            "trace_id": "T1", "name": "t",
            "steps": [{"step": 1, "call_site": "a.c:1"}],
            "branches": [
                {"branch_point": f"a.c:{i}", "condition": f"c{i}"}
                for i in range(260)
            ],
        }
        out = gen_flow_trace(data)
        assert out.count("BR") <= 2 * 210  # bounded node/edge count
        assert "additional branches not shown" in out

    def test_small_branch_list_unaffected(self):
        data = {
            "trace_id": "T1", "name": "t",
            "steps": [{"step": 1, "call_site": "a.c:1"}],
            "branches": [{"branch_point": "a.c:1", "condition": "x > 0"}],
        }
        out = gen_flow_trace(data)
        assert "additional branches not shown" not in out
        assert "x &gt; 0" in out or "x > 0" in out


class TestHypothesesStatusStyling:
    def test_idless_hypothesis_gets_status_class(self):
        out = gen_hypotheses([
            {"claim": "x", "status": "confirmed", "predictions": []},
        ])
        class_lines = [ln for ln in out.splitlines()
                       if ln.strip().startswith("class ")]
        assert any("confirmed" in ln for ln in class_lines)

    def test_duplicate_ids_all_classed(self):
        out = gen_hypotheses([
            {"id": "H-1", "claim": "a", "status": "confirmed",
             "predictions": []},
            {"id": "H-1", "claim": "b", "status": "disproven",
             "predictions": []},
        ])
        class_lines = [ln for ln in out.splitlines()
                       if ln.strip().startswith("class ")]
        assert any("confirmed" in ln for ln in class_lines)
        assert any("disproven" in ln for ln in class_lines)


class TestRendererRobustness:
    def test_non_dict_results_do_not_abort_render(self, tmp_path):
        (tmp_path / "orchestrated_report.json").write_text(
            json.dumps({"results": [1, 2, 3]}),
        )
        # Must not raise — degrade to no findings summary.
        out = render_directory(tmp_path)
        assert isinstance(out, str)

    def test_load_optional_list_prefers_payload_key(self, tmp_path):
        from ..renderer import _load_optional_list
        p = tmp_path / "hypotheses.json"
        p.write_text(json.dumps({
            "meta": ["not", "the", "payload"],
            "hypotheses": [{"id": "H-1"}],
        }))
        assert _load_optional_list(p) == [{"id": "H-1"}]

    def test_load_optional_list_ambiguous_envelope_returns_none(self, tmp_path):
        from ..renderer import _load_optional_list
        p = tmp_path / "other.json"
        p.write_text(json.dumps({"a": [1], "b": [2]}))
        assert _load_optional_list(p) is None

    def test_load_optional_list_single_list_envelope_still_works(self, tmp_path):
        from ..renderer import _load_optional_list
        p = tmp_path / "wrapped.json"
        p.write_text(json.dumps({"items": [1, 2]}))
        assert _load_optional_list(p) == [1, 2]


class TestControlBytesAtChokepoint:
    """sanitize() is the label chokepoint for all six generators —
    control/bidi bytes must become inert escapes there, because the
    attack-paths section builds its own fences and never passes the
    renderer's last-hop _fence."""

    HOSTILE = "step \x1b]0;pwned\x07\x9b2J‮evil end"

    def test_sanitize_escapes_control_and_bidi(self):
        from packages.diagram.sanitize import sanitize
        out = sanitize(self.HOSTILE)
        for raw in ("\x1b", "\x07", "\x9b", "‮"):
            assert raw not in out
        assert out.startswith("step ") and out.endswith(" end")

    def test_fence_break_zwsp_survives_escaping(self):
        from packages.diagram.sanitize import sanitize
        out = sanitize("a```b")
        # The ZWSP fence-break stays a real (invisible) ZWSP — it must
        # be inserted AFTER the escape pass or it renders literally.
        assert "``​`" in out

    def test_attack_paths_section_carries_no_raw_controls(self):
        from packages.diagram.attack_paths import generate
        data = [{
            "path_id": "AP-1",
            "steps": [
                {"function": f"parse{self.HOSTILE}", "technique": self.HOSTILE},
                {"function": "sink", "technique": "overflow"},
            ],
            "blockers": [{"description": f"guard {self.HOSTILE}"}],
            "proximity": 0.9,
        }]
        out = generate(data)
        assert out  # section rendered
        for raw in ("\x1b", "\x07", "\x9b", "‮"):
            assert raw not in out
