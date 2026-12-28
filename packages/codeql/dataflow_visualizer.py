"""
CodeQL Dataflow Visualizer

Creates visual representations of CodeQL dataflow paths in multiple formats:
- HTML interactive viewer (D3.js based)
- Mermaid diagrams (for markdown documentation)
- ASCII terminal visualization (quick viewing)
- Graphviz DOT format (for advanced customization)
"""

import json
import os
import sys
from html import escape
from pathlib import Path

# `os.environ["RAPTOR_DIR"]` (no fallback) is the canonical project
# root marker — see CLAUDE.md "Python path safety"; a KeyError surfaces
# the configuration problem at startup instead of a positional walk
# silently breaking under relocation.
if __name__ == "__main__":
    sys.path.insert(0, os.environ["RAPTOR_DIR"])
    from core.startup.config_folder import at_process_start
    at_process_start()

from core.atomic_fs import write_text_atomically
from core.llm.context_window import DATAFLOW_STEP_CONTEXT_LINES
from core.logging import get_logger
from core.source import read_contained_text_capped
from core.source.lines import split_lines
from packages.codeql.dataflow_validator import DataflowPath

logger = get_logger()


class DataflowVisualizer:
    """
    Generate visualizations of CodeQL dataflow paths.

    Supports multiple output formats for different use cases:
    - HTML: Interactive browser-based visualization
    - Mermaid: Markdown-compatible diagrams
    - ASCII: Terminal-based quick view
    - DOT: Graphviz format for custom rendering
    """

    def __init__(self, output_dir: Path) -> None:
        """
        Initialize visualizer.

        Args:
            output_dir: Directory to save visualizations
        """
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.logger = get_logger()

    def visualize_all_formats(
        self,
        dataflow: DataflowPath,
        finding_id: str,
        repo_path: Path
    ) -> dict[str, Path]:
        """
        Generate all visualization formats for a dataflow path.

        Args:
            dataflow: DataflowPath object
            finding_id: Unique identifier for this finding
            repo_path: Repository root path

        Returns:
            Dictionary mapping format names to output file paths
        """
        outputs = {}

        # Generate each format
        try:
            outputs['html'] = self.generate_html(dataflow, finding_id, repo_path)
            self.logger.info("Generated HTML visualization: %s", outputs['html'])
        except Exception as e:  # noqa: BLE001
            self.logger.warning("Failed to generate HTML: %s", e)

        try:
            outputs['mermaid'] = self.generate_mermaid(dataflow, finding_id)
            self.logger.info("Generated Mermaid diagram: %s", outputs['mermaid'])
        except Exception as e:  # noqa: BLE001
            self.logger.warning("Failed to generate Mermaid: %s", e)

        try:
            outputs['ascii'] = self.generate_ascii(dataflow, finding_id)
            self.logger.info("Generated ASCII visualization: %s", outputs['ascii'])
        except Exception as e:  # noqa: BLE001
            self.logger.warning("Failed to generate ASCII: %s", e)

        try:
            outputs['dot'] = self.generate_dot(dataflow, finding_id)
            self.logger.info("Generated DOT file: %s", outputs['dot'])
        except Exception as e:  # noqa: BLE001
            self.logger.warning("Failed to generate DOT: %s", e)

        return outputs

    def generate_html(
        self,
        dataflow: DataflowPath,
        finding_id: str,
        repo_path: Path
    ) -> Path:
        """
        Generate interactive HTML visualization.

        Embeds graph data and styles in the HTML and loads D3.js from an
        external CDN for the interactive view. If the library cannot load,
        the page displays an unavailable-library notice.

        Args:
            dataflow: DataflowPath object
            finding_id: Unique identifier
            repo_path: Repository root path

        Returns:
            Path to generated HTML file
        """
        output_file = self.output_dir / f"{finding_id}_dataflow.html"

        # Build nodes and edges data
        nodes = []
        edges = []

        # Add source node
        nodes.append({
            'id': 0,
            'type': 'source',
            'label': dataflow.source.label,
            'file': dataflow.source.file_path,
            'line': dataflow.source.line,
            'snippet': dataflow.source.snippet
        })

        # Add intermediate nodes
        for i, step in enumerate(dataflow.intermediate_steps, 1):
            is_sanitizer = any(s in step.label.lower() for s in ['sanitiz', 'validat', 'filter', 'escape'])
            nodes.append({
                'id': i,
                'type': 'sanitizer' if is_sanitizer else 'step',
                'label': step.label,
                'file': step.file_path,
                'line': step.line,
                'snippet': step.snippet
            })
            edges.append({'source': i - 1, 'target': i})

        # Add sink node
        sink_id = len(nodes)
        nodes.append({
            'id': sink_id,
            'type': 'sink',
            'label': dataflow.sink.label,
            'file': dataflow.sink.file_path,
            'line': dataflow.sink.line,
            'snippet': dataflow.sink.snippet
        })
        edges.append({'source': sink_id - 1, 'target': sink_id})

        # Resolve for distinct outside-root messaging; the anchored reader
        # checks containment again when opening each source file.
        for node in nodes:
            try:
                # Validate file path to prevent directory traversal
                file_path = (repo_path / str(node['file'])).resolve()
                repo_resolved = repo_path.resolve()
                try:
                    file_path.relative_to(repo_resolved)
                except ValueError:
                    node['code_context'] = f"Access denied: {node['file']}"
                    continue
                
                if file_path.exists():
                    # Capped read (shared 10 MB default), mirroring
                    # the two siblings that already adopted it
                    # (autonomous_analyzer.read_vulnerable_code,
                    # dataflow_validator.read_source_context): this
                    # runs per node per finding under the analyzer's
                    # default enable_visualization=True, and a node
                    # located in a repo's multi-hundred-MB
                    # generated/blob file was pulled into memory
                    # each time.
                    got = read_contained_text_capped(
                        repo_resolved, file_path, newline="",
                    )
                    if got is None:
                        node['code_context'] = (
                            f"Error reading file: {node['file']}"
                        )
                        continue
                    content, truncated = got
                    lines = split_lines(content)
                    # SARIF regions are external input: startLine is
                    # copied verbatim from the result JSON, so a
                    # malformed document can carry a non-integer
                    # here. Refuse it explicitly instead of relying
                    # on the arithmetic below to raise into the
                    # broad handler.
                    line_no = node['line']
                    if isinstance(line_no, bool) or not isinstance(line_no, int):
                        node['code_context'] = (
                            "Invalid line number in dataflow node"
                        )
                        continue
                    if truncated and line_no > len(lines):
                        node['code_context'] = (
                            "Source beyond the capped read "
                            f"(file truncated at {len(lines)} lines)"
                        )
                        continue

                    # Same per-node window the analysis prompt's
                    # dataflow snippets use: the HTML report is the
                    # operator's view of what the classifier judged —
                    # a diverging report window would show the
                    # operator more (or less) context than the
                    # analysis actually saw.
                    start = max(0, line_no - DATAFLOW_STEP_CONTEXT_LINES - 1)
                    end = min(len(lines), line_no + DATAFLOW_STEP_CONTEXT_LINES)

                    context = []
                    for i in range(start, end):
                        marker = ">>>" if i == line_no - 1 else "   "
                        context.append(f"{marker} {i + 1:4d} | {lines[i].rstrip()}")

                    # D3's .text() handles escaping on the client side;
                    # pre-escaping here causes double encoding of angle
                    # brackets and ampersands in source snippets.
                    node['code_context'] = '\n'.join(context)
                else:
                    node['code_context'] = f"File not found: {node['file']}"
            except Exception as e:  # noqa: BLE001
                node['code_context'] = f"Error reading file: {e}"

        # Generate HTML
        html_content = self._create_html_template(
            finding_id=finding_id,
            rule_id=dataflow.rule_id,
            message=dataflow.message,
            nodes=nodes,
            edges=edges,
            sanitizers=dataflow.sanitizers
        )

        # Atomic write (repeated at every artifact writer in this
        # module): the visualizer emits at predictable names in the
        # reused run dir — a bare open("w") follows a planted symlink;
        # os.replace replaces the symlink itself.
        write_text_atomically(output_file, html_content)

        return output_file

    def _create_html_template(
        self,
        finding_id: str,
        rule_id: str,
        message: str,
        nodes: list[dict],
        edges: list[dict],
        sanitizers: list[str]
    ) -> str:
        """Create HTML template with embedded visualization."""

        # JSON-encode then escape EVERY `<` as the JSON unicode
        # escape `\u003c` so no string in the data can influence the
        # surrounding `<script>` block's HTML parsing. The browser's
        # HTML parser scans script content for `</script>`, `<script`,
        # AND `<!--` (the script-data-escaped states) regardless of JS
        # string syntax — JSON encoding doesn't help, and the previous
        # `</`-only defang left `<!--<script` able to drive the parser
        # into the double-escaped state (render-break). `\u003c` is
        # plain JSON, so the data round-trips byte-identically after
        # parsing while the HTML parser never sees a `<` inside the
        # block.
        def _safe_json(obj):
            return json.dumps(obj).replace("<", "\\u003c")
        nodes_json = _safe_json(nodes)
        edges_json = _safe_json(edges)

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>RAPTOR Dataflow Visualization - {escape(finding_id)}</title>
    <!-- Executed third-party script in a security artifact:
         crossorigin + no-referrer harden the fetch. An offline /
         blocked-CDN open degrades to a visible notice (guard in the
         main script) instead of a silently blank page. -->
    <script src="https://d3js.org/d3.v7.min.js"
            crossorigin="anonymous" referrerpolicy="no-referrer"></script>
    <style>
        * {{
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }}

        body {{
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            background: #1e1e1e;
            color: #d4d4d4;
            padding: 20px;
        }}

        .header {{
            background: #252526;
            padding: 20px;
            border-radius: 8px;
            margin-bottom: 20px;
            border-left: 4px solid #007acc;
        }}

        .header h1 {{
            color: #007acc;
            margin-bottom: 10px;
            font-size: 24px;
        }}

        .header .rule {{
            color: #ce9178;
            font-family: 'Courier New', monospace;
            margin-bottom: 8px;
        }}

        .header .message {{
            color: #d4d4d4;
            line-height: 1.6;
        }}

        .sanitizers {{
            background: #2d2d30;
            padding: 12px;
            border-radius: 6px;
            margin-top: 12px;
            border-left: 3px solid #4ec9b0;
        }}

        .sanitizers h3 {{
            color: #4ec9b0;
            font-size: 14px;
            margin-bottom: 8px;
        }}

        .sanitizer-list {{
            list-style: none;
            padding-left: 0;
        }}

        .sanitizer-list li {{
            color: #ce9178;
            padding: 4px 0;
            font-family: 'Courier New', monospace;
            font-size: 13px;
        }}

        .container {{
            display: flex;
            gap: 20px;
        }}

        .visualization {{
            flex: 1;
            background: #252526;
            border-radius: 8px;
            padding: 20px;
            min-height: 600px;
        }}

        .details {{
            width: 400px;
            background: #252526;
            border-radius: 8px;
            padding: 20px;
            max-height: 800px;
            overflow-y: auto;
        }}

        .details h2 {{
            color: #007acc;
            font-size: 18px;
            margin-bottom: 15px;
            padding-bottom: 10px;
            border-bottom: 1px solid #3e3e42;
        }}

        .node-info {{
            margin-bottom: 20px;
            padding: 15px;
            background: #2d2d30;
            border-radius: 6px;
        }}

        .node-info h3 {{
            color: #4ec9b0;
            font-size: 14px;
            margin-bottom: 8px;
        }}

        .node-info .location {{
            color: #ce9178;
            font-family: 'Courier New', monospace;
            font-size: 12px;
            margin-bottom: 10px;
        }}

        .node-info .code {{
            background: #1e1e1e;
            padding: 12px;
            border-radius: 4px;
            font-family: 'Courier New', monospace;
            font-size: 12px;
            line-height: 1.5;
            overflow-x: auto;
            white-space: pre;
            color: #d4d4d4;
            border-left: 3px solid #007acc;
        }}

        .node circle {{
            stroke: #fff;
            stroke-width: 2px;
            cursor: pointer;
            transition: all 0.3s;
        }}

        .node:hover circle {{
            stroke-width: 4px;
            filter: brightness(1.2);
        }}

        .node.source circle {{
            fill: #f48771;
        }}

        .node.sink circle {{
            fill: #d16969;
        }}

        .node.step circle {{
            fill: #4ec9b0;
        }}

        .node.sanitizer circle {{
            fill: #dcdcaa;
        }}

        .node text {{
            fill: #d4d4d4;
            font-size: 12px;
            font-family: 'Segoe UI', sans-serif;
            pointer-events: none;
        }}

        .link {{
            stroke: #569cd6;
            stroke-width: 2px;
            fill: none;
            marker-end: url(#arrowhead);
        }}

        .legend {{
            position: absolute;
            top: 20px;
            right: 20px;
            background: #2d2d30;
            padding: 15px;
            border-radius: 6px;
            border: 1px solid #3e3e42;
        }}

        .legend h3 {{
            color: #007acc;
            font-size: 14px;
            margin-bottom: 10px;
        }}

        .legend-item {{
            display: flex;
            align-items: center;
            margin-bottom: 8px;
            font-size: 13px;
        }}

        .legend-color {{
            width: 20px;
            height: 20px;
            border-radius: 50%;
            margin-right: 10px;
            border: 2px solid #fff;
        }}

        ::-webkit-scrollbar {{
            width: 10px;
        }}

        ::-webkit-scrollbar-track {{
            background: #1e1e1e;
        }}

        ::-webkit-scrollbar-thumb {{
            background: #3e3e42;
            border-radius: 5px;
        }}

        ::-webkit-scrollbar-thumb:hover {{
            background: #4e4e52;
        }}
    </style>
</head>
<body>
    <div class="header">
        <h1>RAPTOR CodeQL Dataflow Visualization</h1>
        <div class="rule">Rule: {escape(rule_id)}</div>
        <div class="message">{escape(message)}</div>
        {f'''
        <div class="sanitizers">
            <h3>Detected Sanitizers:</h3>
            <ul class="sanitizer-list">
                {"".join(f"<li>{escape(s)}</li>" for s in sanitizers)}
            </ul>
        </div>
        ''' if sanitizers else ''}
    </div>

    <div class="container">
        <div class="visualization">
            <div class="legend">
                <h3>Legend</h3>
                <div class="legend-item">
                    <div class="legend-color" style="background: #f48771;"></div>
                    <span>Source (User Input)</span>
                </div>
                <div class="legend-item">
                    <div class="legend-color" style="background: #4ec9b0;"></div>
                    <span>Intermediate Step</span>
                </div>
                <div class="legend-item">
                    <div class="legend-color" style="background: #dcdcaa;"></div>
                    <span>Sanitizer/Validator</span>
                </div>
                <div class="legend-item">
                    <div class="legend-color" style="background: #d16969;"></div>
                    <span>Sink (Dangerous Op)</span>
                </div>
            </div>
            <svg id="dataflow-svg"></svg>
        </div>

        <div class="details">
            <h2>Node Details</h2>
            <div id="node-details">
                <p style="color: #858585; font-style: italic;">Click on a node to see details</p>
            </div>
        </div>
    </div>

    <script>
        // Offline / blocked-CDN guard: without d3 the page used to
        // fail silently with a blank canvas. Surface the degradation
        // where the graph would render.
        if (typeof d3 === "undefined") {{
            document.getElementById("node-details").textContent =
                "d3 failed to load (offline or CDN blocked) — the " +
                "interactive graph is unavailable; the finding data " +
                "is still embedded in this file's source.";
            throw new Error("d3 unavailable");
        }}
        const nodes = {nodes_json};
        const edges = {edges_json};

        // Set up SVG
        const svg = d3.select("#dataflow-svg");
        const container = svg.node().parentElement;
        const width = container.clientWidth;
        const height = 600;

        svg.attr("width", width).attr("height", height);

        // Define arrowhead
        svg.append("defs").append("marker")
            .attr("id", "arrowhead")
            .attr("viewBox", "0 -5 10 10")
            .attr("refX", 25)
            .attr("refY", 0)
            .attr("markerWidth", 6)
            .attr("markerHeight", 6)
            .attr("orient", "auto")
            .append("path")
            .attr("d", "M0,-5L10,0L0,5")
            .attr("fill", "#569cd6");

        // Calculate positions (vertical layout)
        const nodeSpacing = height / (nodes.length + 1);
        nodes.forEach((node, i) => {{
            node.x = width / 2;
            node.y = nodeSpacing * (i + 1);
        }});

        // Draw edges
        const links = svg.append("g").selectAll("path")
            .data(edges)
            .enter().append("path")
            .attr("class", "link")
            .attr("d", d => {{
                const source = nodes[d.source];
                const target = nodes[d.target];
                return `M${{source.x}},${{source.y}} L${{target.x}},${{target.y}}`;
            }});

        // Draw nodes
        const nodeGroup = svg.append("g").selectAll("g")
            .data(nodes)
            .enter().append("g")
            .attr("class", d => `node ${{d.type}}`)
            .attr("transform", d => `translate(${{d.x}},${{d.y}})`)
            .on("click", (event, d) => showNodeDetails(d));

        nodeGroup.append("circle")
            .attr("r", 20);

        nodeGroup.append("text")
            .attr("dy", -30)
            .attr("text-anchor", "middle")
            .text((d, i) => {{
                if (d.type === 'source') return 'SOURCE';
                if (d.type === 'sink') return 'SINK';
                return `STEP ${{i}}`;
            }});

        function showNodeDetails(node) {{
            // Build the structure with .html() for the static
            // skeleton, then populate each text-bearing cell
            // via .text() so user-controlled content (label,
            // file path, snippet) gets DOM-text-encoded by the
            // browser instead of parsed as HTML. Pre-fix every
            // `${{node.<field>}}` interpolation went through
            // `.html()` — server-side `escape()` partially
            // mitigates but only for fields the Python side
            // actually escaped (label and file weren't), and a
            // payload like `<img src=x onerror=alert(1)>` from
            // an unsanitised field renders as live HTML.
            const detailsDiv = d3.select("#node-details");
            detailsDiv.html(`
                <div class="node-info">
                    <h3 class="r-type"></h3>
                    <div class="location"><span class="r-file"></span>:<span class="r-line"></span></div>
                    <p style="margin-bottom: 10px; color: #d4d4d4;" class="r-label"></p>
                    <div class="code r-code"></div>
                </div>
            `);
            detailsDiv.select(".r-type").text(node.type.toUpperCase());
            detailsDiv.select(".r-file").text(node.file || "");
            detailsDiv.select(".r-line").text(node.line == null ? "" : String(node.line));
            detailsDiv.select(".r-label").text(node.label || "");
            detailsDiv.select(".r-code").text(node.code_context || node.snippet || "");
        }}

        // Show first node by default
        if (nodes.length > 0) {{
            showNodeDetails(nodes[0]);
        }}
    </script>
</body>
</html>
"""

    def generate_mermaid(self, dataflow: DataflowPath, finding_id: str) -> Path:
        """
        Generate Mermaid diagram for markdown documentation.

        Args:
            dataflow: DataflowPath object
            finding_id: Unique identifier

        Returns:
            Path to generated Mermaid file
        """
        output_file = self.output_dir / f"{finding_id}_dataflow.mmd"

        lines = []
        lines.append("```mermaid")
        lines.append("graph TD")
        lines.append("")

        # Add source node
        lines.append(f'    A0["⚠️ SOURCE<br/>{self._escape_mermaid(dataflow.source.label)}<br/><i>{self._escape_mermaid(dataflow.source.file_path)}:{dataflow.source.line}</i>"]')
        lines.append('    style A0 fill:#f48771,stroke:#fff,stroke-width:2px,color:#000')
        lines.append("")

        # Add intermediate nodes
        prev_id = "A0"
        for i, step in enumerate(dataflow.intermediate_steps, 1):
            node_id = f"A{i}"
            is_sanitizer = any(s in step.label.lower() for s in ['sanitiz', 'validat', 'filter', 'escape'])

            emoji = "🛡️" if is_sanitizer else "⚙️"
            color = "#dcdcaa" if is_sanitizer else "#4ec9b0"

            lines.append(f'    {node_id}["{emoji} STEP {i}<br/>{self._escape_mermaid(step.label)}<br/><i>{self._escape_mermaid(step.file_path)}:{step.line}</i>"]')
            lines.append(f'    style {node_id} fill:{color},stroke:#fff,stroke-width:2px,color:#000')
            lines.append(f'    {prev_id} --> {node_id}')
            lines.append("")
            prev_id = node_id

        # Add sink node
        sink_id = f"A{len(dataflow.intermediate_steps) + 1}"
        lines.append(f'    {sink_id}["🔥 SINK<br/>{self._escape_mermaid(dataflow.sink.label)}<br/><i>{self._escape_mermaid(dataflow.sink.file_path)}:{dataflow.sink.line}</i>"]')
        lines.append(f'    style {sink_id} fill:#d16969,stroke:#fff,stroke-width:2px,color:#000')
        lines.append(f'    {prev_id} --> {sink_id}')
        lines.append("")

        lines.append("```")
        lines.append("")
        # Sanitise rule_id and message before embedding in markdown.
        # CodeQL rule IDs are normally `[a-z0-9/-]+` but the field
        # type doesn't pin that, and `dataflow.message` is freeform
        # text that often comes from LLM-extracted analysis or
        # CodeQL's own warning text. Embedding either directly into
        # markdown lets a hostile target's source repo contribute
        # markup (`**bold**`, `![](evil)` autofetch, ANSI / BIDI
        # control bytes that flip apparent direction) into the
        # rendered report. `sanitise_string` defangs autofetch
        # markup + escape_nonprintable; cap at 1 KB so a runaway
        # message field doesn't bloat the markdown.
        from core.security.prompt_output_sanitise import sanitise_string
        safe_rule = sanitise_string(str(dataflow.rule_id), max_chars=256)
        safe_msg = sanitise_string(str(dataflow.message), max_chars=1024)
        lines.append(f"**Rule:** `{safe_rule}`")
        lines.append("")
        lines.append(f"**Message:** {safe_msg}")

        if dataflow.sanitizers:
            lines.append("")
            lines.append("**Detected Sanitizers:**")
            # Same provenance and threat as rule_id/message above:
            # sanitizer labels come from SARIF flow-step text quoting
            # the target's source (function names etc.), so they get
            # the same defang before landing in the report markdown.
            lines.extend(
                f"- {sanitise_string(str(san), max_chars=256)}"
                for san in dataflow.sanitizers
            )

        write_text_atomically(output_file, '\n'.join(lines))

        return output_file

    def _escape_mermaid(self, text: str) -> str:
        """Escape text for Mermaid syntax.

        Sanitise BEFORE the syntax escapes: node label and path text
        comes from SARIF produced over the untrusted repo (labels
        quote target source), so control/bidi bytes get the same
        escape_nonprintable treatment the rule/message fields already
        receive — Mermaid-syntax escaping alone left raw control
        bytes in the artifact file.
        """
        from core.security.log_sanitisation import escape_nonprintable
        # Node labels are single-line: a literal newline (multi-line
        # SARIF step label) splits the node declaration mid-statement
        # and the whole .mmd fails to render. Collapse whitespace
        # FIRST so legitimate newlines become spaces; whatever
        # control/bidi bytes remain are then escaped.
        # Every normalised character contributes at least one escaped
        # character. A 61-character prefix therefore determines both the
        # displayed first 57 characters and whether the 60-character cap
        # needs an ellipsis, without copying/escaping a discarded suffix.
        prefix: list[str] = []
        separated = False
        for char in str(text):
            if char.isspace():
                separated = bool(prefix)
                continue
            if separated:
                prefix.append(' ')
                separated = False
                if len(prefix) == 61:
                    break
            prefix.append(char)
            if len(prefix) == 61:
                break
        text = escape_nonprintable(''.join(prefix))

        # Truncate long text
        if len(text) > 60:
            text = text[:57] + "..."

        # Escape special characters. '#' first: every later
        # replacement introduces '&#NN;' entities, so escaping '#'
        # after them would mangle the entities themselves.
        text = text.replace('#', '&#35;')
        text = text.replace('"', '&quot;')
        text = text.replace('[', '&#91;')
        text = text.replace(']', '&#93;')
        text = text.replace('(', '&#40;')
        text = text.replace(')', '&#41;')
        text = text.replace('<', '&lt;')
        return text.replace('>', '&gt;')


    def generate_ascii(self, dataflow: DataflowPath, finding_id: str) -> Path:
        """
        Generate ASCII terminal visualization.

        Args:
            dataflow: DataflowPath object
            finding_id: Unique identifier

        Returns:
            Path to generated ASCII file
        """
        output_file = self.output_dir / f"{finding_id}_dataflow.txt"

        # Same provenance and threat as the mermaid sibling above:
        # labels/snippets come from SARIF over the UNTRUSTED repo
        # (snippet text IS target source). core.logging's console
        # chokepoint (EscapingConsoleFormatter) escapes logger-routed
        # terminal lines, but this block is ALSO persisted verbatim
        # to the artifact FILE, which no formatter touches — the
        # per-site sanitise is load-bearing for the file lane.
        from core.security.prompt_output_sanitise import sanitise_string

        def _clean(value, cap=256):
            return sanitise_string(str(value), max_chars=cap)

        lines = []
        lines.append("=" * 80)
        lines.append("CODEQL DATAFLOW VISUALIZATION")
        lines.append("=" * 80)
        lines.append("")
        lines.append(f"Rule: {_clean(dataflow.rule_id)}")
        lines.append(f"Message: {_clean(dataflow.message, 1024)}")
        lines.append("")

        if dataflow.sanitizers:
            lines.append("Detected Sanitizers:")
            lines.extend(f"  • {_clean(san)}" for san in dataflow.sanitizers)
            lines.append("")

        lines.append("=" * 80)
        lines.append("DATAFLOW PATH")
        lines.append("=" * 80)
        lines.append("")

        # Source
        lines.append("┌─────────────────────────────────────────────────────────────────────────────┐")
        lines.append("│ ⚠️ SOURCE (User-Controlled Input)                                          │")
        lines.append("└─────────────────────────────────────────────────────────────────────────────┘")
        lines.append(f"  Location: {_clean(dataflow.source.file_path)}:{dataflow.source.line}:{dataflow.source.column}")
        lines.append(f"  Label: {_clean(dataflow.source.label)}")
        if dataflow.source.snippet:
            lines.append(f"  Snippet: {_clean(dataflow.source.snippet, 70)}")
        lines.append("")
        lines.append("       │")
        lines.append("       │  Data flows through...")
        lines.append("       ▼")
        lines.append("")

        # Intermediate steps
        for i, step in enumerate(dataflow.intermediate_steps, 1):
            is_sanitizer = any(s in step.label.lower() for s in ['sanitiz', 'validat', 'filter', 'escape'])

            if is_sanitizer:
                lines.append("┌─────────────────────────────────────────────────────────────────────────────┐")
                lines.append(f"│ 🛡️  STEP {i}: SANITIZER/VALIDATOR                                            │")
                lines.append("└─────────────────────────────────────────────────────────────────────────────┘")
            else:
                lines.append("┌─────────────────────────────────────────────────────────────────────────────┐")
                lines.append(f"│ ⚙️  STEP {i}: Intermediate Processing                                       │")
                lines.append("└─────────────────────────────────────────────────────────────────────────────┘")

            lines.append(f"  Location: {_clean(step.file_path)}:{step.line}:{step.column}")
            lines.append(f"  Label: {_clean(step.label)}")
            if step.snippet:
                lines.append(f"  Snippet: {_clean(step.snippet, 70)}")
            lines.append("")
            lines.append("       │")
            lines.append("       ▼")
            lines.append("")

        # Sink
        lines.append("┌─────────────────────────────────────────────────────────────────────────────┐")
        lines.append("│ 🔥 SINK (Dangerous Operation)                                              │")
        lines.append("└─────────────────────────────────────────────────────────────────────────────┘")
        lines.append(f"  Location: {_clean(dataflow.sink.file_path)}:{dataflow.sink.line}:{dataflow.sink.column}")
        lines.append(f"  Label: {_clean(dataflow.sink.label)}")
        if dataflow.sink.snippet:
            lines.append(f"  Snippet: {_clean(dataflow.sink.snippet, 70)}")
        lines.append("")

        lines.append("=" * 80)
        lines.append("")

        write_text_atomically(output_file, '\n'.join(lines))

        # Also print to logger for terminal viewing
        self.logger.info("ASCII Dataflow Visualization:")
        for line in lines[:30]:  # Print first 30 lines to log
            self.logger.info(line)
        if len(lines) > 30:
            self.logger.info("... (%s more lines in %s)", len(lines) - 30, output_file)

        return output_file

    def generate_dot(self, dataflow: DataflowPath, finding_id: str) -> Path:
        """
        Generate Graphviz DOT format for advanced customization.

        Args:
            dataflow: DataflowPath object
            finding_id: Unique identifier

        Returns:
            Path to generated DOT file
        """
        output_file = self.output_dir / f"{finding_id}_dataflow.dot"

        lines = []
        lines.append("digraph dataflow {")
        lines.append("    rankdir=TB;")
        lines.append("    node [shape=box, style=filled, fontname=\"Helvetica\"];")
        lines.append("    edge [color=\"#569cd6\", penwidth=2];")
        lines.append("")
        lines.append(f'    label="CodeQL Dataflow: {self._escape_dot(dataflow.rule_id)}";')
        lines.append('    labelloc="t";')
        lines.append('    fontsize=16;')
        lines.append("")

        # Source node
        lines.append(f'    node0 [label="SOURCE\\n{self._escape_dot(dataflow.source.label)}\\n{self._escape_dot(dataflow.source.file_path)}:{dataflow.source.line}", fillcolor="#f48771"];')

        # Intermediate nodes
        for i, step in enumerate(dataflow.intermediate_steps, 1):
            is_sanitizer = any(s in step.label.lower() for s in ['sanitiz', 'validat', 'filter', 'escape'])
            color = "#dcdcaa" if is_sanitizer else "#4ec9b0"
            node_type = "SANITIZER" if is_sanitizer else f"STEP {i}"

            lines.append(f'    node{i} [label="{node_type}\\n{self._escape_dot(step.label)}\\n{self._escape_dot(step.file_path)}:{step.line}", fillcolor="{color}"];')

        # Sink node
        sink_id = len(dataflow.intermediate_steps) + 1
        lines.append(f'    node{sink_id} [label="SINK\\n{self._escape_dot(dataflow.sink.label)}\\n{self._escape_dot(dataflow.sink.file_path)}:{dataflow.sink.line}", fillcolor="#d16969"];')

        lines.append("")

        # Edges
        lines.extend(f'    node{i} -> node{i + 1};' for i in range(sink_id))

        lines.append("}")

        write_text_atomically(output_file, '\n'.join(lines))

        # Add instructions
        instructions_file = self.output_dir / f"{finding_id}_dataflow_instructions.txt"
        write_text_atomically(instructions_file, (
            "To render the DOT file:\n\n"
            "# Install Graphviz (if not already installed):\n"
            "# macOS: brew install graphviz\n"
            "# Ubuntu: sudo apt-get install graphviz\n\n"
            "# Render to PNG:\n"
            f"dot -Tpng {output_file.name} -o {finding_id}_dataflow.png\n\n"
            "# Render to SVG:\n"
            f"dot -Tsvg {output_file.name} -o {finding_id}_dataflow.svg\n\n"
            "# Render to PDF:\n"
            f"dot -Tpdf {output_file.name} -o {finding_id}_dataflow.pdf\n"
        ))

        return output_file

    def _escape_dot(self, text: str) -> str:
        r"""Escape text for DOT syntax.

        Backslashes are escaped first: escaping quotes before backslashes
        would let text ending in a backslash produce ``\\"`` (an escaped
        backslash followed by a bare quote), which re-terminates the DOT
        string early.
        """
        if len(text) > 50:
            text = text[:47] + "..."
        return (
            text.replace('\\', '\\\\')
            .replace('"', '\\"')
            .replace('\n', '\\n')
        )


def main() -> None:
    """CLI entry point for testing."""
    import argparse

    from packages.codeql.dataflow_validator import DataflowValidator

    parser = argparse.ArgumentParser(description="Visualize CodeQL dataflow paths")
    parser.add_argument("--sarif", required=True, help="SARIF file")
    parser.add_argument("--repo", required=True, help="Repository path")
    parser.add_argument("--finding-index", type=int, default=0, help="Finding index")
    parser.add_argument("--out", help="Output directory", default="./dataflow_visualizations")
    parser.add_argument("--format", choices=['html', 'mermaid', 'ascii', 'dot', 'all'], default='all', help="Output format")

    args = parser.parse_args()

    # Load SARIF
    from core.sarif.parser import load_sarif
    sarif = load_sarif(Path(args.sarif))
    if not sarif:
        return

    runs = sarif.get("runs", [])
    if not runs:
        print("No runs in SARIF file")
        return
    results = runs[0].get("results", [])
    if args.finding_index >= len(results):
        print(f"Finding index {args.finding_index} out of range (0-{len(results)-1})")
        return

    finding = results[args.finding_index]

    # Extract dataflow (using validator's extractor)
    validator = DataflowValidator(llm_client=None)  # Don't need LLM for extraction
    dataflow = validator.extract_dataflow_from_sarif(finding)

    if not dataflow:
        print(f"Finding {args.finding_index} does not contain dataflow information")
        return

    # Generate visualizations
    visualizer = DataflowVisualizer(Path(args.out))
    finding_id = finding.get('ruleId', 'unknown').replace('/', '_')

    if args.format == 'all':
        outputs = visualizer.visualize_all_formats(dataflow, finding_id, Path(args.repo))
        print("\nGenerated visualizations:")
        for fmt, path in outputs.items():
            print(f"  {fmt}: {path}")
    else:
        if args.format == 'html':
            output = visualizer.generate_html(dataflow, finding_id, Path(args.repo))
        elif args.format == 'mermaid':
            output = visualizer.generate_mermaid(dataflow, finding_id)
        elif args.format == 'ascii':
            output = visualizer.generate_ascii(dataflow, finding_id)
        elif args.format == 'dot':
            output = visualizer.generate_dot(dataflow, finding_id)

        print(f"\nGenerated {args.format} visualization: {output}")


if __name__ == "__main__":
    main()
