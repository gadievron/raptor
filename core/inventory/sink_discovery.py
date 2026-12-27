"""Mechanical sink discovery from call graphs.

Given a project's per-file call graphs, this module:

1. Identifies functions that directly call known dangerous targets
   (``os.execute``, ``subprocess.run``, ``eval``, etc.)
2. Computes transitive reverse reachability — which functions can
   transitively reach a dangerous sink through the call chain
3. Discovers framework APIs autonomously from call-target frequency
4. Returns structured data for context-map.json enrichment

Language-agnostic: works on any call graph produced by
:mod:`core.inventory.call_graph` (Python, JS, C, Lua, Go, etc.).

For C/C++ binary-level sinks, see :mod:`core.function_taxonomy` —
that module catalogs dangerous functions for binary analysis. This
module covers source-level call patterns across all languages.

Primary consumers:
- ``/understand --map`` (MAP-5f) — enriches context-map with
  mechanically-discovered sinks and reverse reachability
- ``/audit`` — identifies functions that need injection review
"""

from __future__ import annotations

import functools
import heapq
import io
import logging
import os
import stat
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TYPE_CHECKING


if TYPE_CHECKING:
    from core.inventory.call_graph import FileCallGraph

from core.inventory.call_graph import (
    _normalise_scoped_import_channel,
    _scoped_import_rows_match,
    build_reverse_edges,
)
from core.source import read_bytes_capped

logger = logging.getLogger(__name__)

# Byte budgets for the discovery walk over the (target-controlled)
# source tree. Per-file: source files beyond this are generated code,
# not worth call-graph extraction. Aggregate: caps the total bytes the
# walk will ever read so a hostile tree cannot grind discovery — the
# default context-map enrichment runs this unscoped over the whole
# target.
# Per-file cap, both directions: RAISING it admits amalgamations
# (file size is target-derived — a hostile tree of huge files must
# not buy unbounded read+extract time, and one 100 MiB file would
# also eat the aggregate budget alone). LOWERING it drops real,
# hand-written big files — an sqlite3.c-style amalgamation is over
# this cap yet is exactly where the sinks live. When it binds, the
# walk counts the skips and discloses them once with a warning
# (budget_warning consumers only — the fingerprint consumer stays
# silent by design), so a skipped monster is visible, not a silent
# hole in sink/reachability coverage.
_PER_FILE_CAP = 2_000_000
# Aggregate ceiling, both directions: LOWER re-creates kernel-scale
# truncation — a kernel tree carries on the order of 1 GiB of
# admissible C, the previous 256 MiB budget exhausted mid-walk, the
# remaining files contributed zero sinks/reach, and every "no sink
# path" claim after that point was computed on a partial call graph.
# HIGHER lets a hostile tree of cap-sized files grind discovery:
# call-graph extraction measures ~1.8 MB/s (tree-sitter C), so the
# ceiling already admits ~20 min of worst-case parse (paid once per
# tree — the result rides the prep cache by content fingerprint).
# Truncation at the ceiling is never silent: the walk stamps a
# structured ``SinkDiscoveryResult.truncation`` record and the
# sink-unreachable verdicts fail closed (see
# ``discover_sinks_for_target``).
_AGGREGATE_CAP = 2 * 1024 * 1024 * 1024

# ── Source-level dangerous call targets ─────────────────────────────
# Qualified dotted names matched against the full call chain. Only
# targets where attacker-controlled input reaching the call is
# categorically a security bug. Broad names ("open", "execute",
# "raw") are deliberately excluded — they fire too often on benign
# calls.
#
# C/C++ bare names (system, popen, execve, ...) are in
# core.function_taxonomy.EXEC_FUNCS. They're merged at runtime
# to avoid duplication.

_SOURCE_LEVEL_SINKS: frozenset[str] = frozenset({
    # Python — shell execution
    "os.system",
    "os.popen",
    "subprocess.call",
    "subprocess.run",
    "subprocess.Popen",
    "subprocess.check_output",
    "subprocess.check_call",
    # Python — code execution / deserialization
    "eval",
    "exec",
    "compile",
    "pickle.loads",
    "pickle.load",
    "yaml.load",
    "marshal.loads",
    # Lua — shell / code execution
    "os.execute",
    "io.popen",
    "loadstring",
    "dofile",
    "loadfile",
    "nixio.exec",
    "nixio.execp",
    # JS — code execution
    "Function",
    # Ruby — shell / code execution / deserialization
    "Kernel.system",
    "Kernel.exec",
    "Kernel.eval",
    "Kernel.send",
    "system",
    "Marshal.load",
    # Java — process execution
    "Runtime.exec",
    "ProcessBuilder",
    # PHP — shell / code execution
    "passthru",
    "shell_exec",
    "popen",
    # Go
    "exec.Command",
    "os/exec.Command",
    # Rust — process execution
    "Command::new",
    # Python — file / path sinks (attacker-controlled path = traversal / overwrite)
    "open",
    "io.open",
    "os.open",
    "os.remove",
    "os.unlink",
    "os.rename",
    "os.symlink",
    "os.chmod",
    "shutil.rmtree",
    "shutil.copy",
    "shutil.copyfile",
    "shutil.move",
    "tempfile.mktemp",
    # Python — deserialization (missing from above)
    "yaml.unsafe_load",
    "yaml.full_load",
    "jsonpickle.decode",
    "shelve.open",
    # Python — dynamic import (code execution)
    "__import__",
    "importlib.import_module",
    # ── SSRF / outbound request with user-controlled URL ──────────
    "requests.get",
    "requests.post",
    "requests.put",
    "requests.delete",
    "requests.patch",
    "requests.head",
    "requests.request",
    "urllib.request.urlopen",
    "urllib.request.urlretrieve",
    "urllib.request.Request",
    "http.client.HTTPConnection",
    "http.client.HTTPSConnection",
    "httpx.get",
    "httpx.post",
    "httpx.request",
    "aiohttp.ClientSession",
    # JS — SSRF
    "fetch",
    "axios.get",
    "axios.post",
    "axios.request",
    "http.get",
    "http.request",
    "https.get",
    "https.request",
    "got",
    "node-fetch",
    # Go — SSRF
    "http.Get",
    "http.Post",
    "http.NewRequest",
    # Java — SSRF
    "URL.openConnection",
    "URL.openStream",
    "HttpURLConnection",
    "HttpClient.send",
    "RestTemplate.getForObject",
    "RestTemplate.postForObject",
    "WebClient.create",
    # ── XXE / XML parsing with external entities ──────────────────
    "xml.etree.ElementTree.parse",
    "xml.etree.ElementTree.fromstring",
    "xml.dom.minidom.parse",
    "xml.dom.minidom.parseString",
    "xml.sax.parse",
    "xml.sax.parseString",
    "lxml.etree.parse",
    "lxml.etree.fromstring",
    "lxml.etree.XML",
    # Java — XXE
    "DocumentBuilderFactory.newInstance",
    "SAXParserFactory.newInstance",
    "XMLInputFactory.newInstance",
    # ── Template injection ────────────────────────────────────────
    "jinja2.Template",
    "jinja2.from_string",
    "Template",
    "mako.template.Template",
    "string.Template",
    # Ruby — template injection
    "ERB.new",
    # JS — template injection
    "ejs.render",
    "pug.render",
    "Handlebars.compile",
    # ReDoS: re.compile / RegExp omitted — too common for mechanical
    # discovery. Taint analysis catches user-controlled patterns.
    # ── LDAP injection ────────────────────────────────────────────
    "ldap.search_s",
    "ldap.search",
    "ldap.search_ext_s",
    "ldap3.Connection.search",
    # Java — LDAP
    "DirContext.search",
    "InitialDirContext.search",
    # ── Deserialization with class instantiation ──────────────────
    # json.loads omitted — only dangerous with object_hook; too noisy
    "msgpack.unpackb",
    "msgpack.unpack",
    "cbor2.loads",
    # Java — deserialization
    "ObjectInputStream.readObject",
    "XMLDecoder.readObject",
    "XStream.fromXML",
    # PHP — deserialization
    "unserialize",
    # Ruby — deserialization
    "YAML.load",
    # .NET — deserialization
    "BinaryFormatter.Deserialize",
    "JsonConvert.DeserializeObject",
    # ── Path traversal (additional) ───────────────────────────────
    # os.path.join / pathlib.Path omitted — too common for mechanical
    # discovery. Taint analysis catches user-controlled paths.
    "zipfile.ZipFile.extractall",
    "tarfile.TarFile.extractall",
    "shutil.unpack_archive",
    # ── SQL injection (additional ORMs / drivers) ─────────────────
    "cursor.execute",
    "connection.execute",
    "engine.execute",
    "Session.execute",
    "db.execute",
    "db.executemany",
    "psycopg2.extensions.cursor.execute",
    # MongoDB — NoSQL injection
    "collection.find",
    "collection.find_one",
    "collection.update",
    "collection.delete",
    "collection.aggregate",
})


def _build_dangerous_set() -> frozenset[str]:
    """Merge source-level sinks with C-level sinks from function_taxonomy."""
    combined = set(_SOURCE_LEVEL_SINKS)
    try:
        from core.function_taxonomy import (
            DETECTION_SURFACE_FUNCS,
            EXEC_FUNCS,
            MEMORY_COPY_FUNCS,
            SCAN_FAMILY_FUNCS,
            STRING_OVERFLOW_FUNCS,
        )
        # DETECTION_SURFACE_FUNCS: audit/security-event writers are
        # sinks too — a defect on the path to them is audit evasion,
        # and without them a confirmed audit-evasion defect looked
        # "sink-unreachable" to triage and was skipped unreviewed.
        combined |= (
            EXEC_FUNCS | MEMORY_COPY_FUNCS | SCAN_FAMILY_FUNCS
            | STRING_OVERFLOW_FUNCS | DETECTION_SURFACE_FUNCS
        )
    except ImportError:
        pass
    return frozenset(combined)


DANGEROUS_TARGETS: frozenset[str] = _build_dangerous_set()


@dataclass(slots=True)
class SinkInfo:
    """A mechanically-discovered dangerous sink."""
    file: str
    function: str
    line: int
    target: str          # the dangerous callee (e.g. "os.execute")
    direct: bool = True  # True = direct caller, False = transitive


@dataclass(slots=True)
class ChainHop:
    """One hop in a mechanical call chain toward a dangerous sink."""
    file: str
    function: str


@dataclass(slots=True)
class TransitiveReach:
    """A function that transitively reaches a dangerous sink."""
    file: str
    function: str
    distance: int        # hops to the nearest DIRECT dangerous caller
                         # (BFS seeds those at 0, so the sink call
                         # itself is one further edge away)
    sinks: list[str]     # dangerous targets reachable (transitively)
    chain: list[ChainHop] | None = None  # forward path toward sink


@dataclass(slots=True)
class FrameworkAPI:
    """An autonomously discovered framework API target."""
    name: str            # dotted name (e.g. "luci.http.formvalue")
    caller_count: int    # number of distinct callers
    files: list[str]     # files that call it (sample)


@dataclass(slots=True)
class UnreachableVerdict:
    """Per-function verdict for sink unreachability eligibility.

    The CWE classes actually narrowed for eligible functions come from
    the evidence layer's ``_SINK_DEPENDENT_CWES`` constant, not from
    the verdict.
    """
    file: str
    function: str
    eligible: bool
    reason: str


@dataclass
class SinkDiscoveryResult:
    """Complete result of mechanical sink discovery."""
    direct_sinks: list[SinkInfo]
    transitive_reach: list[TransitiveReach]
    framework_apis: list[FrameworkAPI]
    dangerous_target_counts: dict[str, int]
    unreachable_eligible: dict[tuple[str, str], UnreachableVerdict] | None = None
    #: Aggregate metadata-admission budget marker (reason, budget and
    #: admitted/skipped file+byte counts). Later read failures are not
    #: represented here; their eligibility verdicts are withheld separately. Serialised through every artifact
    #: shape (context-map ``sink_discovery``, the audit prep cache) so
    #: downstream consumers see the degradation as a field, not a log
    #: line.
    truncation: dict[str, Any] | None = None

    def as_dict(self) -> dict:
        """Serialise for JSON output / context-map enrichment."""
        return {
            "direct_sinks": [
                {
                    "file": s.file,
                    "function": s.function,
                    "line": s.line,
                    "target": s.target,
                }
                for s in self.direct_sinks
            ],
            "transitive_reach": [
                {
                    "file": t.file,
                    "function": t.function,
                    "distance": t.distance,
                    "reachable_sinks": t.sinks,
                    **({"chain": [
                        {"file": h.file, "function": h.function}
                        for h in t.chain
                    ]} if t.chain else {}),
                }
                for t in self.transitive_reach
            ],
            "framework_apis": [
                {
                    "name": f.name,
                    "caller_count": f.caller_count,
                    "sample_files": f.files[:5],
                }
                for f in self.framework_apis
            ],
            "dangerous_target_usage": {
                k: v for k, v in sorted(
                    self.dangerous_target_counts.items(),
                    key=lambda x: -x[1],
                )
            },
            # Only present when the walk truncated — the common
            # (complete) case keeps the context-map shape unchanged.
            **({"truncation": self.truncation}
               if self.truncation is not None else {}),
        }

    def to_full_dict(self) -> dict:
        """Lossless form for the audit prep cache — unlike
        :meth:`as_dict` (the context-map enrichment shape, which
        drops the ``direct`` flag and the unreachable verdicts), this
        serialises every field so a resumed audit segment can reload
        the discovery result instead of re-parsing the tree."""
        return {
            "direct_sinks": [
                {
                    "file": s.file,
                    "function": s.function,
                    "line": s.line,
                    "target": s.target,
                    "direct": s.direct,
                }
                for s in self.direct_sinks
            ],
            "transitive_reach": [
                {
                    "file": t.file,
                    "function": t.function,
                    "distance": t.distance,
                    "sinks": t.sinks,
                    "chain": (
                        [
                            {"file": h.file, "function": h.function}
                            for h in t.chain
                        ]
                        if t.chain is not None else None
                    ),
                }
                for t in self.transitive_reach
            ],
            "framework_apis": [
                {
                    "name": f.name,
                    "caller_count": f.caller_count,
                    "files": f.files,
                }
                for f in self.framework_apis
            ],
            "dangerous_target_counts": self.dangerous_target_counts,
            "truncation": self.truncation,
            "unreachable_eligible": (
                [
                    {
                        "file": v.file,
                        "function": v.function,
                        "eligible": v.eligible,
                        "reason": v.reason,
                    }
                    for _, v in sorted(self.unreachable_eligible.items())
                ]
                if self.unreachable_eligible is not None else None
            ),
        }

    @classmethod
    def from_full_dict(cls, d: dict) -> "SinkDiscoveryResult":
        unreachable = d.get("unreachable_eligible")
        return cls(
            direct_sinks=[
                SinkInfo(
                    file=sd.get("file", ""),
                    function=sd.get("function", ""),
                    line=int(sd.get("line", 0)),
                    target=sd.get("target", ""),
                    direct=bool(sd.get("direct", True)),
                )
                for sd in d.get("direct_sinks", [])
                if isinstance(sd, dict)
            ],
            transitive_reach=[
                TransitiveReach(
                    file=td.get("file", ""),
                    function=td.get("function", ""),
                    distance=int(td.get("distance", 0)),
                    sinks=list(td.get("sinks") or []),
                    chain=(
                        [
                            ChainHop(
                                file=hd.get("file", ""),
                                function=hd.get("function", ""),
                            )
                            for hd in td["chain"]
                            if isinstance(hd, dict)
                        ]
                        if td.get("chain") is not None else None
                    ),
                )
                for td in d.get("transitive_reach", [])
                if isinstance(td, dict)
            ],
            framework_apis=[
                FrameworkAPI(
                    name=fd.get("name", ""),
                    caller_count=int(fd.get("caller_count", 0)),
                    files=list(fd.get("files") or []),
                )
                for fd in d.get("framework_apis", [])
                if isinstance(fd, dict)
            ],
            dangerous_target_counts=dict(
                d.get("dangerous_target_counts") or {},
            ),
            truncation=(
                dict(d["truncation"])
                if isinstance(d.get("truncation"), dict) else None
            ),
            unreachable_eligible=(
                {
                    (vd.get("file", ""), vd.get("function", "")):
                    UnreachableVerdict(
                        file=vd.get("file", ""),
                        function=vd.get("function", ""),
                        eligible=bool(vd.get("eligible", False)),
                        reason=vd.get("reason", ""),
                    )
                    for vd in unreachable
                    if isinstance(vd, dict)
                }
                if unreachable is not None else None
            ),
        )


def _reconstruct_chain(
    start: FuncKey,
    successor: dict[FuncKey, FuncKey],
    max_depth: int,
) -> list[ChainHop]:
    """Walk the successor links to build a forward chain toward a sink."""
    hops: list[ChainHop] = []
    node = start
    seen: set[FuncKey] = set()
    for _ in range(max_depth + 1):
        if node in seen:
            break
        seen.add(node)
        nxt = successor.get(node)
        if nxt is None:
            break
        hops.append(ChainHop(file=nxt[0], function=nxt[1]))
        node = nxt
    return hops


def _is_dangerous(chain: list[str]) -> str | None:
    """Check if a call chain targets a dangerous function.

    Returns the matched target name, or None.  Matching order:
    1. Full dotted chain (e.g. ``subprocess.Popen``)
    2. Last two elements qualified (e.g. ``os.system``)
    3. Bare tail name for single-element chains only (e.g. C's
       ``popen``, ``execve``) — skipped for method calls to avoid
       false positives on ``self.system()`` or ``model.eval()``
    """
    if not chain:
        return None
    return _is_dangerous_cached(tuple(chain))


@functools.lru_cache(maxsize=1024)
def _is_dangerous_cached(chain: tuple[str, ...]) -> str | None:
    dotted = ".".join(chain)
    if dotted in DANGEROUS_TARGETS:
        return dotted
    if len(chain) >= 2:
        qualified = f"{chain[-2]}.{chain[-1]}"
        if qualified in DANGEROUS_TARGETS:
            return qualified
    if len(chain) == 1 and chain[0] in DANGEROUS_TARGETS:
        return chain[0]
    return None


_LANGUAGE_BUILTINS: frozenset[str] = frozenset({
    # JS builtins — high-frequency but not framework signals
    "Promise.all", "Promise.resolve", "Promise.reject", "Promise.race",
    "Array.isArray", "Array.from", "Array.of",
    "Object.keys", "Object.values", "Object.entries", "Object.assign",
    "Object.freeze", "Object.create", "Object.defineProperty",
    "JSON.parse", "JSON.stringify",
    "Math.max", "Math.min", "Math.floor", "Math.ceil", "Math.round",
    "Math.abs", "Math.random", "Math.pow", "Math.sqrt", "Math.log",
    "String.fromCharCode", "Number.parseInt", "Number.parseFloat",
    "console.log", "console.error", "console.warn",
    "document.createElement", "document.getElementById",
    "document.querySelector", "document.querySelectorAll",
    "window.setTimeout", "window.setInterval",
    "window.clearTimeout", "window.clearInterval",
    "window.requestAnimationFrame",
    # Python builtins
    "os.path.join", "os.path.exists", "os.path.dirname",
    "os.path.basename", "os.path.isfile", "os.path.isdir",
    "os.path.abspath", "os.path.realpath",
    "os.listdir", "os.makedirs", "os.walk",
    "json.loads", "json.dumps", "json.load", "json.dump",
    "re.compile", "re.match", "re.search", "re.findall", "re.sub",
    "logging.getLogger",
    # Lua builtins
    "string.format", "string.match", "string.gmatch", "string.gsub",
    "string.find", "string.sub", "string.byte", "string.char",
    "string.len", "string.rep", "string.reverse", "string.upper",
    "string.lower",
    "table.insert", "table.remove", "table.sort", "table.concat",
    "table.unpack", "table.pack", "table.move",
    "math.max", "math.min", "math.floor", "math.ceil", "math.abs",
    "math.sqrt", "math.random", "math.huge",
    "io.open", "io.close", "io.read", "io.write", "io.lines",
    "os.time", "os.date", "os.clock", "os.getenv",
    "type", "tostring", "tonumber", "pairs", "ipairs", "next",
    "print", "error", "assert", "require", "pcall", "xpcall",
    "setmetatable", "getmetatable", "rawget", "rawset",
})


def _is_language_builtin(target: str) -> bool:
    """Return True if the target is a well-known language builtin."""
    return target in _LANGUAGE_BUILTINS


FuncKey = tuple[str, str]  # (file, function)


def _scoped_sink_bindings(graph: FileCallGraph) -> tuple[dict[int, str | None], bool]:
    """Read direct import names only after the existing channel checks.

    Empty, relative and function-copy bindings need more context than this
    consumer has. Keep them unknown rather than restoring the raw spelling.
    A malformed channel also cannot support a sink-unreachable conclusion.
    """
    if (isinstance(graph.scoped_import_calls, list)
            and not graph.scoped_import_calls
            and graph.scoped_import_receipt is None
            and graph.scoped_import_loss is False):
        return {}, False  # Legacy graphs have no additive binding channel.
    channel = {
        "scoped_import_calls": graph.scoped_import_calls,
        "scoped_import_receipt": graph.scoped_import_receipt,
        "scoped_import_loss": graph.scoped_import_loss,
    }
    sites, receipt, loss = _normalise_scoped_import_channel(channel)
    raw_calls = [{"line": call.line, "chain": call.chain,
                  "caller": call.caller, "receiver_class": call.receiver_class}
                 for call in graph.calls]
    if (receipt is None or loss or graph.parse_errors is not False
            or graph.unresolved_parse_incomplete is not False
            or not _scoped_import_rows_match(sites, raw_calls)):
        return {}, True
    bindings: dict[int, str | None] = {}
    for site in sites:
        target = site["import_target"]
        call = graph.calls[site["call_index"]]
        direct_receiver = (call.receiver_unbound is False
                           and call.receiver_class is None
                           and call.receiver_parameter is None
                           and call.receiver_type is None)
        bindings[site["call_index"]] = (
            target if target and not target.startswith(".") and direct_receiver
            and site.get("binding_kind", "import") == "import" else None
        )
    return bindings, False


def discover_sinks(
    call_graphs: dict[str, FileCallGraph],
    *,
    max_depth: int = 10,
    framework_threshold: int = 5,
    framework_min_files: int = 3,
    file_languages: dict[str, str] | None = None,
) -> SinkDiscoveryResult:
    """Run mechanical sink discovery over a set of per-file call graphs.

    Parameters
    ----------
    call_graphs
        Mapping of relative file path → FileCallGraph.
    max_depth
        Maximum transitive depth for reverse reachability.
    framework_threshold
        Minimum number of distinct callers for a dotted target to be
        considered a framework API.
    framework_min_files
        Minimum number of distinct files containing callers for a
        target to be considered a framework API (filters out
        file-local helper patterns).
    file_languages
        Optional relative path → RESOLVED language map (content
        refinement included). Drives the C fn-pointer-field defense so
        headers routed to the C grammar get the same guard as .c files;
        without it the defense falls back to the .c suffix (legacy
        callers keep their behavior).

    Returns
    -------
    SinkDiscoveryResult
        Direct sinks, transitive reachability, and framework APIs.
    """
    # Phase 1: Find direct dangerous callers
    direct_sinks: list[SinkInfo] = []
    reverse_edges = build_reverse_edges(call_graphs)
    direct_dangerous: dict[FuncKey, set[str]] = defaultdict(set)
    target_callers: dict[str, set[FuncKey]] = defaultdict(set)
    target_files: dict[str, set[str]] = defaultdict(set)

    unavailable_import_files: set[str] = set()
    for filepath, graph in call_graphs.items():
        bindings, invalid_channel = _scoped_sink_bindings(graph)
        if invalid_channel:
            unavailable_import_files.add(filepath)
        for call_index, call in enumerate(graph.calls):
            caller = call.caller or "<module>"
            caller_key: FuncKey = (filepath, caller)
            dotted = ".".join(call.chain)

            if "." in dotted or ":" in dotted:
                target_callers[dotted].add(caller_key)
                target_files[dotted].add(filepath)

            if invalid_channel:
                danger = None
            elif call_index in bindings:
                target = bindings[call_index]
                if target is None:
                    unavailable_import_files.add(filepath)
                    danger = None
                else:
                    danger = _is_dangerous(target.split("."))
            else:
                danger = _is_dangerous(call.chain)
            if danger:
                direct_sinks.append(SinkInfo(
                    file=filepath,
                    function=caller,
                    line=call.line,
                    target=danger,
                ))
                direct_dangerous[caller_key].add(danger)

    # Phase 2: Transitive reverse reachability from dangerous callers
    # BFS backwards from every function that directly calls a dangerous target
    transitive_reach: list[TransitiveReach] = []
    visited: dict[FuncKey, int] = {}  # key → distance
    reachable_sinks: dict[FuncKey, set[str]] = defaultdict(set)
    # successor[caller] = next hop toward sink (reverse BFS predecessor
    # = forward call chain successor). Used to reconstruct chains.
    successor: dict[FuncKey, FuncKey] = {}

    # Seed: all direct dangerous callers at distance 0
    queue: list[tuple[FuncKey, int]] = []
    for key, targets in direct_dangerous.items():
        visited[key] = 0
        reachable_sinks[key] = set(targets)
        queue.append((key, 0))

    # BFS — propagate sink sets backwards through the call graph.
    # Sinks are merged unconditionally on every edge traversal so a
    # function that is itself a direct dangerous caller AND transitively
    # reaches other sinks gets the full set.  When new sinks arrive via
    # a longer path, the node is re-enqueued at its existing distance
    # so the additions propagate to its callers.
    head = 0
    while head < len(queue):
        current, dist = queue[head]
        head += 1
        if dist >= max_depth:
            continue
        if visited.get(current, dist) < dist:
            continue
        for caller_key in reverse_edges.get(current, set()):
            new_dist = dist + 1
            prev_dist = visited.get(caller_key)
            old_count = len(reachable_sinks.get(caller_key, set()))
            reachable_sinks[caller_key] |= reachable_sinks[current]
            sinks_grew = len(reachable_sinks[caller_key]) > old_count
            if prev_dist is None or prev_dist > new_dist:
                visited[caller_key] = new_dist
                successor[caller_key] = current
                queue.append((caller_key, new_dist))
            elif sinks_grew:
                queue.append((caller_key, prev_dist))

    for key, dist in sorted(visited.items()):
        if dist == 0:
            continue  # direct callers are in direct_sinks already
        chain = _reconstruct_chain(key, successor, max_depth)
        transitive_reach.append(TransitiveReach(
            file=key[0],
            function=key[1],
            distance=dist,
            sinks=sorted(reachable_sinks[key]),
            chain=chain,
        ))

    # Phase 3: Framework API discovery
    # Filter: must have enough distinct callers AND span multiple files.
    # Exclude well-known language builtins — they're not framework signals.
    framework_apis: list[FrameworkAPI] = []
    for target, callers in target_callers.items():
        n_callers = len(callers)
        n_files = len(target_files[target])
        if n_callers < framework_threshold:
            continue
        if n_files < framework_min_files:
            continue
        if _is_language_builtin(target):
            continue
        framework_apis.append(FrameworkAPI(
            name=target,
            caller_count=n_callers,
            files=heapq.nsmallest(5, target_files[target]),
        ))
    framework_apis.sort(key=lambda f: -f.caller_count)

    # Dangerous target usage summary
    dangerous_counts: dict[str, int] = defaultdict(int)
    for si in direct_sinks:
        dangerous_counts[si.target] += 1

    # Phase 4: 3-layer FN defense for sink_unreachable eligibility
    #
    # Functions with zero transitive reach are candidates for
    # scope-narrowing (fewer CWE classes reviewed), but only if they
    # pass both layers:
    #   L1: no indirection flags on the function's file
    #   L2: (covered by call_graph via INDIRECTION_FN_POINTER)
    #
    # External callees not in DANGEROUS_TARGETS are already classified
    # by the catalog — blocking on them made tier 0 a no-op for C code
    # (every function calls libc).

    all_func_keys: set[FuncKey] = set()
    for filepath, graph in call_graphs.items():
        for call in graph.calls:
            c = call.caller or "<module>"
            all_func_keys.add((filepath, c))

    reachable_keys = set(visited.keys())

    # An unknown callee also prevents absence claims by its resolved callers.
    # Reuse the same reverse edges, without changing the source graphs.
    unavailable_paths = {
        key for key in all_func_keys if key[0] in unavailable_import_files
    }
    pending_unavailable = list(unavailable_paths)
    for callee in pending_unavailable:
        for ancestor_key in reverse_edges.get(callee, ()):
            if ancestor_key not in unavailable_paths:
                unavailable_paths.add(ancestor_key)
                pending_unavailable.append(ancestor_key)

    file_has_indirection: dict[str, set[str]] = {}
    for filepath, graph in call_graphs.items():
        if graph.indirection:
            file_has_indirection[filepath] = graph.indirection

    # Per-function indirect-call awareness (C only). In C a call whose
    # callee is a field expression — ``ctx->remove_session_cb(ctx, c)``,
    # chain length > 1 — is definitionally a call through a function
    # pointer: C has no methods, so the callee set is statically
    # unknowable. Such a function must never earn ``sink_unreachable``
    # ("no sink path, no dangerous callees") — the unseen callback may
    # be anything, including a sink. The file-level indirection flags
    # (L1) only cover ``(*fp)(...)`` and local fn-ptr variables; the
    # field-call form was the blind spot that triage-skipped a real
    # callback-invoking function. Consumes the existing call-graph
    # chains — no new parsing. Scoped to the C LANGUAGE: in
    # C++/Python/JS an ``a.b(...)`` chain is an ordinary method call.
    # Keyed on the resolved language when the caller provides it — a
    # ``.h`` header routes to the C grammar and gets a C call graph
    # (kernel-style ``static inline`` helpers with ``ctx->cb(...)``
    # calls are the idiomatic carrier), so a suffix key left exactly
    # the triage-skip this guard closed open one file-extension away.
    # Headers content-refined to cpp stay excluded — the C++
    # member-call decline is deliberate.
    from core.inventory.languages import detect_language

    def _is_c_file(fp: str) -> bool:
        if file_languages is not None:
            return file_languages.get(fp) == "c"
        # No resolved map (direct callers): extension routing — .h
        # defaults to C exactly as LANGUAGE_MAP routes it. A
        # C++-marker header lands under the guard here too; that only
        # BLOCKS scope-narrowing (eligible=False), the safe direction.
        return detect_language(fp) == "c"

    c_indirect_callers: set[FuncKey] = set()
    for filepath, graph in call_graphs.items():
        if not _is_c_file(filepath):
            continue
        for call in graph.calls:
            if call.chain and len(call.chain) > 1:
                c_indirect_callers.add(
                    (filepath, call.caller or "<module>"),
                )

    unreachable_eligible: dict[tuple[str, str], UnreachableVerdict] = {}
    for key in all_func_keys:
        if key in reachable_keys:
            continue
        filepath, funcname = key
        if key in unavailable_paths:
            unreachable_eligible[key] = UnreachableVerdict(
                file=filepath,
                function=funcname,
                eligible=False,
                reason="unavailable scoped import on a reachable call path",
            )
            continue
        indir = file_has_indirection.get(filepath)
        if indir:
            unreachable_eligible[key] = UnreachableVerdict(
                file=filepath,
                function=funcname,
                eligible=False,
                reason=f"indirection flags: {sorted(indir)}",
            )
            continue
        if key in c_indirect_callers:
            unreachable_eligible[key] = UnreachableVerdict(
                file=filepath,
                function=funcname,
                eligible=False,
                reason="indirect call through function-pointer field",
            )
            continue
        unreachable_eligible[key] = UnreachableVerdict(
            file=filepath,
            function=funcname,
            eligible=True,
            reason="no transitive reach, no indirection",
        )

    # One verdict per (file, function) with no transitive sink path;
    # ``eligible`` + ``blocked by indirection`` partition that pool.
    n_eligible = sum(1 for v in unreachable_eligible.values() if v.eligible)
    logger.info(
        "sink_discovery: %d direct sinks, %d transitive, %d framework APIs; "
        "%d functions have no sink path (%d eligible for sink_unreachable "
        "scope-narrowing, %d blocked by indirection)",
        len(direct_sinks), len(transitive_reach), len(framework_apis),
        len(unreachable_eligible), n_eligible,
        len(unreachable_eligible) - n_eligible,
    )

    return SinkDiscoveryResult(
        direct_sinks=direct_sinks,
        transitive_reach=transitive_reach,
        framework_apis=framework_apis,
        dangerous_target_counts=dict(dangerous_counts),
        unreachable_eligible=unreachable_eligible,
    )


def discover_sinks_for_target(
    target: Path,
    *,
    languages: set[str] | None = None,
    max_depth: int = 10,
    framework_threshold: int = 5,
    framework_min_files: int = 3,
    scope_dirs: list | None = None,
    collect_call_graphs: dict[str, Any] | None = None,
) -> SinkDiscoveryResult:
    """Convenience: build call graphs for a target directory and run discovery.

    Parameters
    ----------
    target
        Root of the source tree.
    languages
        If given, only process files of these languages.
        Defaults to all supported languages.
    max_depth
        Maximum transitive depth for reverse reachability.
    framework_threshold
        Minimum callers for framework API detection.
    framework_min_files
        Minimum files for framework API detection.
    scope_dirs
        Optional list of directories; when set, only source files whose
        resolved path starts with one of them are processed.
    collect_call_graphs
        Optional dict; when provided, it is updated in place with the
        per-file call graphs (keyed by target-relative path) so callers
        can reuse them without a second parse.
    """
    if not target.is_dir():
        logger.warning("sink_discovery: target %s is not a directory", target)
        return SinkDiscoveryResult([], [], [], {})

    call_graphs: dict[str, FileCallGraph] = {}
    file_languages: dict[str, str] = {}

    # Language → extractor function
    extractors = _get_call_graph_extractors()

    from core.inventory.languages import refine_language

    walk_stats: dict[str, Any] = {}
    read_budget_remaining = _AGGREGATE_CAP
    read_skipped = 0
    for source_file, rel, lang in iter_discovery_source_files(
        target, languages=languages, scope_dirs=scope_dirs,
        budget_warning=True, stats=walk_stats,
    ):
        extractor = extractors[lang]
        if read_budget_remaining <= 0:
            read_skipped += 1
            continue
        try:
            got = read_bytes_capped(source_file, min(_PER_FILE_CAP, read_budget_remaining))
            if got is None:
                read_skipped += 1
                continue
            # Charge returned prefixes, including refused truncated inputs.
            # The shared reader can probe one extra byte per read.
            read_budget_remaining -= len(got[0])
            if got[1]:
                read_skipped += 1
                continue
            with io.TextIOWrapper(io.BytesIO(got[0]), encoding="utf-8", errors="replace") as stream:
                content = stream.read()
            graph = extractor(content)
            if graph.calls:
                call_graphs[rel] = graph
                # Resolved language for the fn-pointer-field defense:
                # content refinement routes C++-marker headers to cpp
                # (deliberately outside the C guard) and keeps plain-C
                # headers under it.
                file_languages[rel] = refine_language(
                    lang, str(source_file), content) or lang
        except Exception:
            logger.debug("sink discovery: callgraph extraction failed for %s", rel, exc_info=True)
            continue

    if collect_call_graphs is not None:
        # Caller wants the per-file call graphs too (e.g. the map
        # enricher reuses them for heuristic wrapper-sink discovery
        # without a second parse of the tree).
        collect_call_graphs.update(call_graphs)

    result = discover_sinks(
        call_graphs,
        max_depth=max_depth,
        framework_threshold=framework_threshold,
        framework_min_files=framework_min_files,
        file_languages=file_languages,
    )

    if read_skipped:
        # Keep an explicit map: None enables a legacy absence-based fallback.
        if result.unreachable_eligible is None:
            result.unreachable_eligible = {}
        for key, verdict in result.unreachable_eligible.items():
            if verdict.eligible:
                result.unreachable_eligible[key] = UnreachableVerdict(
                    file=verdict.file,
                    function=verdict.function,
                    eligible=False,
                    reason="discovery incomplete: source read refused",
                )
        logger.warning(
            "sink_discovery: %d admitted source(s) not read in full — "
            "sink_unreachable scope-narrowing disabled for this run",
            read_skipped,
        )

    if walk_stats.get("truncated"):
        # Structured honest-incomplete marker: rides as_dict() into
        # the context map and to_full_dict() into the prep cache, so
        # every downstream consumer (and a resumed segment reloading
        # the cache) sees the degradation in-band, not just in a log
        # line.
        result.truncation = {
            "reason": "aggregate_byte_budget",
            "budget_bytes": walk_stats.get("budget_bytes", 0),
            "admitted_files": walk_stats.get("admitted_files", 0),
            "admitted_bytes": walk_stats.get("admitted_bytes", 0),
            "skipped_files": walk_stats.get("skipped_files", 0),
            "skipped_bytes": walk_stats.get("skipped_bytes", 0),
        }
        # A truncated walk saw only part of the call graph: any
        # skipped file may hold a caller that reaches a "no sink
        # path" function, so no eligible=True verdict may survive.
        # eligible=False is the fail-safe direction — it only BLOCKS
        # sink_unreachable scope-narrowing downstream (core.evidence
        # consumes eligible verdicts as permission to narrow, never
        # as suppression on their own).
        assert result.unreachable_eligible is not None
        for key, verdict in result.unreachable_eligible.items():
            if verdict.eligible:
                result.unreachable_eligible[key] = UnreachableVerdict(
                    file=verdict.file,
                    function=verdict.function,
                    eligible=False,
                    reason="discovery truncated: aggregate byte budget",
                )
        logger.warning(
            "sink_discovery: walk truncated by aggregate byte budget "
            "(%d files / %d bytes skipped) — sink_unreachable "
            "scope-narrowing disabled for this run",
            result.truncation["skipped_files"],
            result.truncation["skipped_bytes"],
        )

    return result


def iter_discovery_source_files(
    target: Path,
    *,
    languages: set[str] | None = None,
    scope_dirs: list | None = None,
    budget_warning: bool = False,
    stats: dict[str, Any] | None = None,
):
    """Yield ``(path, rel, lang)`` for every file the discovery walk
    reads, applying the same gates in the same walk order (scope,
    language/extractor support, the lstat byte gates, and the
    aggregate byte budget).

    This defines the metadata-admitted candidate set for discovery and
    its prep-cache fingerprint. Bounded reading may reject candidates
    later; enumerating the same paths does not establish a content snapshot.

    ``stats``, when provided, is filled in place with the walk's
    admission accounting (``admitted_files``/``admitted_bytes``/
    ``skipped_files``/``skipped_bytes``/``budget_bytes``/
    ``truncated``) once the generator is exhausted. The ADMITTED set
    is byte-identical with or without ``stats`` — the first file
    over the remaining budget permanently closes admission (matching
    the historical ``break``), and with ``stats`` the walk merely
    keeps counting the gate-passing files it can no longer admit.
    The fingerprint path (no ``stats``) and the discovery walk
    therefore still enumerate the same inputs.
    """
    from core.inventory.languages import detect_language

    extractors = _get_call_graph_extractors()
    scope_prefixes = (
        tuple(str(Path(s).resolve()) for s in scope_dirs)
        if scope_dirs else None
    )
    # Read once at generator start so a monkeypatched cap binds the
    # whole walk consistently (admission AND the reported budget).
    budget_bytes = _AGGREGATE_CAP
    budget_remaining = budget_bytes
    truncated = False
    admitted_files = 0
    admitted_bytes = 0
    skipped_files = 0
    skipped_bytes = 0
    oversize_skipped = 0
    oversize_example: str | None = None

    for source_file in _iter_source_files(target):
        if scope_prefixes:
            resolved = str(source_file.resolve())
            # Separator-aware containment: a bare string prefix would
            # also admit sibling dirs sharing the prefix (scope
            # ``…/src`` matching ``…/src-generated/…``).
            # rstrip keeps a root scope ("/") admitting everything
            # instead of minting the never-matching prefix "//".
            if not any(
                resolved == p
                or resolved.startswith(p.rstrip(os.sep) + os.sep)
                for p in scope_prefixes
            ):
                continue
        try:
            rel = str(source_file.relative_to(target))
        except ValueError:
            continue
        lang = detect_language(rel)
        if not lang:
            continue
        if languages and lang not in languages:
            continue
        if not extractors.get(lang):
            continue
        # All name/scope/language filters passed — now the lstat-based
        # byte gates, before any read. lstat also re-refuses symlinks
        # (the walk already skips them) and special files.
        try:
            st = source_file.lstat()
        except OSError:
            continue
        if not stat.S_ISREG(st.st_mode):
            continue
        if st.st_size > _PER_FILE_CAP:
            oversize_skipped += 1
            if oversize_example is None:
                oversize_example = rel
            continue
        if truncated or st.st_size > budget_remaining:
            if not truncated:
                truncated = True
                if budget_warning:
                    logger.warning(
                        "sink_discovery: aggregate byte budget (%d) "
                        "exhausted at %s; remaining files skipped",
                        budget_bytes, rel,
                    )
            if stats is None:
                # Historical behaviour (fingerprint path): stop the
                # walk on the first over-budget file.
                break
            # Admission stays closed (identical admitted set to the
            # break above); keep walking only to COUNT what the
            # budget dropped, so the truncation record is honest.
            skipped_files += 1
            skipped_bytes += st.st_size
            continue
        budget_remaining -= st.st_size
        admitted_files += 1
        admitted_bytes += st.st_size
        yield source_file, rel, lang
    if budget_warning and oversize_skipped:
        # Coverage-carrying disclosure, once per walk: every skipped
        # file contributes zero sinks and zero reachability, and the
        # over-cap files are often the central ones (amalgamations).
        logger.warning(
            "sink_discovery: %d file(s) over the per-file byte cap "
            "(%d) skipped unread (e.g. %r) — they contribute no "
            "sinks or reachability to the context map",
            oversize_skipped, _PER_FILE_CAP, oversize_example,
        )

    if stats is not None:
        stats.update({
            "admitted_files": admitted_files,
            "admitted_bytes": admitted_bytes,
            "skipped_files": skipped_files,
            "skipped_bytes": skipped_bytes,
            "budget_bytes": budget_bytes,
            "truncated": truncated,
        })


def _get_call_graph_extractors():
    """Return available call-graph extractors keyed by language."""
    from functools import partial

    from core.inventory.call_graph import (
        extract_call_graph_c,
        extract_call_graph_cpp,
        extract_call_graph_csharp,
        extract_call_graph_go,
        extract_call_graph_java,
        extract_call_graph_javascript,
        extract_call_graph_kotlin,
        extract_call_graph_lua,
        extract_call_graph_php,
        extract_call_graph_python,
        extract_call_graph_ruby,
        extract_call_graph_rust,
        extract_call_graph_scala,
        extract_call_graph_swift,
    )
    # Keep in lockstep with the builder's call-graph wiring: any
    # language missing here is silently skipped by
    # iter_discovery_source_files, so its files contribute zero
    # sinks/reach to /understand --map and audit review selection.
    # Per-language sink vocabulary: scala/kotlin ride the JVM entries
    # in _SOURCE_LEVEL_SINKS (Runtime.exec, ProcessBuilder, …); swift
    # has no swift-specific seed sinks yet — its files still
    # contribute call graphs (transitive reach, wrapper and framework
    # detection), and seeds should be learned (study/IRIS) rather
    # than guessed here.
    return {
        "python": extract_call_graph_python,
        "javascript": extract_call_graph_javascript,
        "typescript": partial(extract_call_graph_javascript, language="typescript"),
        "tsx": partial(extract_call_graph_javascript, language="tsx"),
        "c": extract_call_graph_c,
        "cpp": extract_call_graph_cpp,
        "csharp": extract_call_graph_csharp,
        "go": extract_call_graph_go,
        "java": extract_call_graph_java,
        "kotlin": extract_call_graph_kotlin,
        "lua": extract_call_graph_lua,
        "php": extract_call_graph_php,
        "ruby": extract_call_graph_ruby,
        "rust": extract_call_graph_rust,
        "scala": extract_call_graph_scala,
        "swift": extract_call_graph_swift,
    }


def _iter_source_files(target: Path):
    """Yield source files under target, respecting common exclusions.

    Uses os.walk with walk-time pruning so excluded subtrees are never
    traversed (avoids hundreds of thousands of stat() calls on repos
    with large node_modules/ or vendor/ trees).
    """
    import os as _os
    skip_dirs = {
        ".git", "node_modules", "__pycache__", ".tox", ".venv",
        "venv", "vendor", "third_party", "build", "dist",
    }
    for root, dirs, files in _os.walk(target):
        dirs[:] = [d for d in dirs if d not in skip_dirs
                   and not (Path(root) / d).is_symlink()]
        for fname in files:
            p = Path(root) / fname
            # Symlinked DIRS are pruned above, but os.walk lists
            # symlinked FILES in `files` — a planted link would pull
            # arbitrary out-of-tree content into discovery. Skip them.
            if p.is_symlink():
                continue
            yield p
