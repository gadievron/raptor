"""Multi-language taint approximation for audit summaries.

Per-language extractors that identify function signatures, parameter
flows to dangerous sinks, and basic precondition patterns.  Each
produces FunctionSummary objects consumed by the audit orchestrator.

Supported languages: Java, JavaScript/TypeScript, Go, Rust, PHP.
(C/C++ covered by taint_approx.py + Joern; Python by taint_summaries.py)
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, TYPE_CHECKING

from core.evidence import EvidenceTier

import logging

if TYPE_CHECKING:
    from collections.abc import Callable

logger = logging.getLogger(__name__)

# Per-function callee cap — single authority shared by every
# per-language extractor and the generic consumer (they used to
# disagree: extractors capped at 30, the consumer re-sliced to 20).
_MAX_CALLEES = 20


# -- Dangerous sinks per language --

_JAVA_SINKS: set[str] = {
    "Runtime.exec", "ProcessBuilder", "exec",
    "Statement.execute", "Statement.executeQuery", "Statement.executeUpdate",
    "PreparedStatement.execute", "executeQuery", "executeUpdate",
    "ObjectInputStream.readObject", "readObject",
    "sendRedirect", "forward", "include",
    "Files.write", "FileOutputStream", "FileWriter",
    "Class.forName", "Method.invoke", "invoke",
    "getRuntime", "loadLibrary", "System.load",
    "Cipher.getInstance", "MessageDigest.getInstance",
    "XPath.evaluate", "evaluate",
    "DocumentBuilder.parse", "SAXParser.parse",
    "Runtime.getRuntime",
}

_JS_SINKS: set[str] = {
    "eval", "Function", "setTimeout", "setInterval",
    "exec", "execSync", "spawn", "spawnSync", "fork",
    "child_process.exec", "child_process.spawn",
    "innerHTML", "outerHTML", "document.write", "insertAdjacentHTML",
    "fs.writeFile", "fs.writeFileSync", "fs.appendFile",
    "require", "import",
    "sql", "query", "raw",
    "res.redirect", "res.send", "res.render",
    "JSON.parse", "deserialize", "unserialize",
    "crypto.createCipher",
}

_GO_SINKS: set[str] = {
    "exec.Command", "exec.CommandContext",
    "os.Create", "os.OpenFile", "os.WriteFile",
    "ioutil.WriteFile", "os.Remove",
    "sql.Query", "sql.Exec", "db.Query", "db.Exec",
    "db.QueryRow", "db.Prepare",
    "http.Redirect", "template.HTML",
    "fmt.Fprintf", "fmt.Sprintf",
    "io.Copy", "io.ReadAll",
    "json.Unmarshal", "xml.Unmarshal", "gob.Decode",
    "reflect.ValueOf",
    "unsafe.Pointer",
}

_RUST_SINKS: set[str] = {
    "Command::new", "process::Command",
    "File::create", "File::open", "fs::write",
    "std::fs::remove_file", "std::fs::remove_dir",
    "from_raw_parts", "transmute", "read_unaligned",
    "write_unaligned",
    "unsafe",
    "sqlx::query", "diesel::sql_query",
    "serde_json::from_str", "bincode::deserialize",
    "hyper::body::to_bytes",
    "ptr::read", "ptr::write", "ptr::copy",
    "slice::from_raw_parts",
    "String::from_utf8_unchecked",
}

_PHP_SINKS: set[str] = {
    "eval", "assert",
    "system", "exec", "passthru", "popen", "proc_open", "shell_exec",
    "include", "include_once", "require", "require_once",
    "unserialize", "header",
    "fopen", "file_get_contents", "file_put_contents", "unlink",
    "mysql_query", "mysqli_query", "query", "print",
    "call_user_func", "call_user_func_array",
}

# Request superglobals plus the stream/env source shapes the sink
# scan looks for inside sink arguments. These are not function
# parameters — matching taint rules carry source_index -1 (the
# LLM-summary convention for "no positional parameter"), which the
# upward propagation already skips.
_PHP_SUPERGLOBALS = ("$_GET", "$_POST", "$_REQUEST", "$_COOKIE", "$_SERVER")
_PHP_GETENV_RE = re.compile(r"\bgetenv\s*\(")

# echo / print / include / require take no parentheses — the shared
# call-shaped sink scan never sees them.
_PHP_KEYWORD_SINK_RE = re.compile(
    r"\b(echo|print|include_once|include|require_once|require)"
    r"\s+([^;]{1,400});"
)

# The backtick operator executes its contents via the shell —
# semantically shell_exec (labelled as such in the taint rule).
_PHP_BACKTICK_RE = re.compile(r"`([^`\n]{1,400})`")


# -- Precondition patterns per language --

_JAVA_NULL_CHECK = re.compile(r"if\s*\(\s*(\w+)\s*(?:==\s*null|!=\s*null)")
_JAVA_BOUNDS_CHECK = re.compile(
    r"if\s*\(\s*(\w+)\s*(?:[<>]=?\s*\d+|\.\s*(?:length|size)\s*\(\s*\))"
)

# The whitespace after ``!`` rides inside the optional group: with a
# bare ``!?`` between them, the two ``\s*`` runs are adjacent and a
# whitespace flood after ``if (`` is quadratic. Matched language is
# unchanged — whitespace runs concatenate.
_JS_NULL_CHECK = re.compile(
    r"if\s*\(\s*(?:!\s*)?(\w+)\s*(?:===?\s*(?:null|undefined)|!==?\s*(?:null|undefined))"
)
_JS_TYPE_CHECK = re.compile(r"typeof\s+(\w+)\s*(?:===?|!==?)")

_GO_NIL_CHECK = re.compile(r"if\s+(\w+)\s*(?:==\s*nil|!=\s*nil)")
_GO_ERR_CHECK = re.compile(r"if\s+(?:err|(\w+))\s*!=\s*nil")

_PHP_ISSET_CHECK = re.compile(r"\b(?:isset|empty|is_null)\s*\(\s*\$(\w+)")
_PHP_NULL_CMP = re.compile(r"\$(\w+)\s*(?:===?|!==?)\s*null", re.IGNORECASE)
# Sanitizer application is the PHP-idiomatic guard shape; recorded as
# a precondition (same evidence granularity as the null/type checks
# above), never as flow suppression — the reviewer adjudicates.
_PHP_SANITIZER_CALL = re.compile(
    r"\b(htmlspecialchars|htmlentities|intval|escapeshellarg"
    r"|escapeshellcmd|preg_quote|basename)\s*\(\s*\$(\w+)"
)
_PHP_INT_CAST = re.compile(r"\(\s*int(?:eger)?\s*\)\s*\$(\w+)")


# -- Function extraction patterns --

# Every variable-length class in these patterns is bounded at 400
# chars (the cap the sink-argument scans already carry): an unbounded
# class re-scans to EOF from every candidate position, so an
# unclosed-paren or unclosed-generics flood is quadratic. Trade-off:
# a parameter list, generics text, or throws clause past the cap
# leaves that function unmatched — the accepted bound for these
# heuristic-tier extractors.

# No modifier prefix (same reasoning as _PHP_FUNC below): the captures
# and the body-search anchor are carried by the return-type/name/params
# tail, so when modifiers precede the return type the tail simply
# matches one word later — identical groups either way — while a
# repeated-modifier prefix is quadratic on hostile keyword floods.
# ``throws`` consumes a single whitespace char, not ``\s+``: the
# clause class also matches whitespace, and the overlap made a
# whitespace flood after ``throws`` quadratic.
_JAVA_FUNC = re.compile(
    r"\b(?:\w+(?:<[^>]{0,400}>)?)\s+"
    r"(\w+)\s*\(([^)]{0,400})\)\s*(?:throws\s[^{]{0,400})?\{"
)

_GO_RECEIVER_TYPE_ARGS = (
    r"(?=\[[^\]]{1,400}\])"
    r"\[\s*+[^\W\d]\w*+(?:\s*+,\s*+[^\W\d]\w*+)*(?:\s*+,)?\s*+\]"
)

_GO_FUNC = re.compile(
    r"func\s++(?:\(\s*+(?:\w+\s++)?\*?\w+"
    rf"(?:\s*+{_GO_RECEIVER_TYPE_ARGS})?\s*+\)\s++)?(?!func\b)(\w+)\s*+\(([^)]{{0,400}})\)"
)

# The whitespace before the parameter list rides inside the optional
# generics group: two adjacent ``\s*`` runs separated only by an
# optional group are quadratic on a whitespace flood after ``fn name``
# (the same run splits between them every possible way). Matched
# language is unchanged — whitespace runs concatenate.
_RUST_FUNC = re.compile(
    r"(?:pub\s+)?(?:async\s+)?fn\s+(\w+)\s*(?:<[^>]{0,400}>\s*)?\(([^)]{0,400})\)"
)

# No modifier prefix: visibility keywords before ``function`` don't
# need consuming — the captures and the body-search anchor both start
# at the keyword, so a prefix adds nothing while a repeated-keyword
# alternation is quadratic on hostile keyword floods.
_PHP_FUNC = re.compile(
    r"\bfunction\s+&?(\w+)\s*\(([^)]{0,400})\)"
)


def _extract_summaries_generic(
    content: str,
    file_path: str,
    extract_functions: Callable,
    sinks: set[str],
    extract_preconditions: Callable,
    extract_callees: Callable,
    extract_extra_flows: Callable | None = None,
    *, _param_occurs: Callable | None = None,
) -> dict[str, Any]:
    """Shared extraction logic for all language extractors.

    ``extract_extra_flows(params, body)`` covers flow shapes the
    shared param→call-sink scan cannot express — named non-parameter
    sources (PHP superglobals) and keyword-shaped sinks. It returns
    ``(source_name, source_index, sink_call, arg_index)`` tuples;
    ``source_index`` is -1 for non-parameter sources.
    """
    from core.analysis.summaries import FunctionSummary, TaintRule, Precondition

    results: dict[str, FunctionSummary] = {}

    for func_name, params, body_start, body_end in extract_functions(content):
        body = content[body_start:body_end]
        taint_rules = _find_flows_to_sinks(
            params, body, sinks, _param_occurs=_param_occurs,
        )
        extra_flows = (
            extract_extra_flows(params, body) if extract_extra_flows else []
        )
        preconditions = extract_preconditions(params, body)
        callees = extract_callees(body)

        if (
            not taint_rules and not extra_flows
            and not preconditions and not callees
        ):
            continue

        summary = FunctionSummary(
            function=func_name,
            file=file_path,
            taint_rules=[
                TaintRule(
                    source_param=params[pi],
                    source_index=pi,
                    sink_call=sink,
                    sink_arg_index=ai,
                    evidence_tier=EvidenceTier.HEURISTIC,
                )
                for pi, sink, ai in taint_rules
            ] + [
                TaintRule(
                    source_param=source_name,
                    source_index=source_index,
                    sink_call=sink,
                    sink_arg_index=ai,
                    evidence_tier=EvidenceTier.HEURISTIC,
                )
                for source_name, source_index, sink, ai in extra_flows
            ],
            preconditions=[
                Precondition(
                    param=p, param_index=params.index(p),
                    conditions=[cond],
                    evidence_tier=EvidenceTier.HEURISTIC,
                )
                for p, cond in preconditions
                if p in params
            ],
            callees=callees[:_MAX_CALLEES],
            source="mechanical",
            confidence="medium",
            evidence_tier=EvidenceTier.HEURISTIC,
        )
        results[func_name] = summary

    return results


def _java_js_formal_occurs(param: str, argument: str) -> bool:
    # Keep the existing word approximation unless a complete ordinary dotted
    # selector proves that a same-spelled member is not the formal receiver.
    if re.search(rf"\b{re.escape(param)}\b", argument) is None:
        return False
    components = [value.strip(" \t") for value in argument.split(".")]
    if len(components) > 1 and all(
        value.isascii() and value.replace("$", "_").isidentifier()
        for value in (param, *components)
    ):
        return components[0] == param
    return True


def _extract_java_summaries(content: str, file_path: str) -> dict[str, Any]:
    """Extract taint summaries from Java source."""
    return _extract_summaries_generic(
        content, file_path, _extract_java_functions, _JAVA_SINKS,
        _extract_java_preconditions, _extract_callees_java,
        _param_occurs=_java_js_formal_occurs,
    )


def _extract_js_summaries(content: str, file_path: str) -> dict[str, Any]:
    """Extract taint summaries from JavaScript/TypeScript source."""
    return _extract_summaries_generic(
        content, file_path, _extract_js_functions, _JS_SINKS,
        _extract_js_preconditions, _extract_callees_js,
        _param_occurs=_java_js_formal_occurs,
    )


def _extract_go_summaries(content: str, file_path: str) -> dict[str, Any]:
    """Extract taint summaries from Go source."""
    result_shapes: dict[int, tuple[list[str], int] | None] = {}
    active_results = None
    active_receiver_name = None
    receiver_bindings: dict[tuple[str, int, int], str] = {}
    receiver_info: dict[tuple[str, int, int], tuple[str, str]] = {}
    records = []
    raw_content = content
    ordinary_declarations: dict[str, list[int]] = {}
    source_functions: frozenset[str] = frozenset()
    content = _go_code_only(content)
    # A visible package/local/receiver binding adds another same-name token.
    # Comments and literal payloads cannot declare a boolean identifier.
    # This veto is deliberately conservative, not package-wide binding proof.
    literal_condition_names = set()
    for token in ("true", "false"):
        occurrences = re.finditer(rf"\b{token}\b", content)
        if next(occurrences, None) is not None and next(occurrences, None) is None:
            literal_condition_names.add(token)
    literal_conditions = frozenset(literal_condition_names)

    def functions(source):
        nonlocal active_results, active_receiver_name, source_functions
        parsed = _extract_go_functions(
            source, result_shapes, receiver_info=receiver_info, receiver_bindings=receiver_bindings,
            ordinary_declarations=ordinary_declarations,
        )
        source_functions = _go_source_declared_builtin_calls(
            raw_content, source, parsed, ordinary_declarations,
        )
        for record in parsed:
            active_results = result_shapes[record[2]]
            active_receiver_name = receiver_bindings.get((record[0], record[2], record[3]))
            records.append(record)
            yield record

    def flows(params, body):
        return _extract_go_alias_flows(
            params, body, active_results, literal_conditions,
            local_names=(active_receiver_name,) if active_receiver_name is not None else (),
        )

    def callees(body):
        return _extract_callees_go(body, source_functions=source_functions)

    results = _extract_summaries_generic(
        content, file_path, functions, _GO_SINKS,
        _extract_go_preconditions, callees,
        extract_extra_flows=flows, _param_occurs=_go_formal_occurs,
    )
    counts: dict[str, int] = {}
    for name, _params, _start, _end in records:
        counts[name] = counts.get(name, 0) + 1
    # The public short-name map cannot represent distinct declarations with
    # the same name (for example methods on different receiver types).
    # Missing means no summary, not an empty/clean summary for either owner.
    for name, count in counts.items():
        if count > 1:
            results.pop(name, None)
    for name, _params, start, end in records:
        receiver = receiver_info.get((name, start, end))
        if (counts[name] != 1 or receiver is None or receiver[0] != "exec"
                or receiver[1] == "exec" or name not in results):
            continue
        body = content[start:end].rstrip()
        if not body.endswith("}") or any(ch in "{}" for ch in body[:-1]):
            continue  # Nested scopes/closures can shadow the formal receiver.
        for rule in results[name].taint_rules:
            if _go_exec_receiver_owns_flow(
                body, rule.source_param, rule.sink_call, rule.sink_arg_index,
            ):
                # Preserve the data path as a declared-member hint, not a
                # claim to the external package or a resolved runtime target.
                rule.sink_call = receiver[1] + "." + rule.sink_call.rsplit(".", 1)[-1]
    return results


def _extract_rust_summaries(content: str, file_path: str) -> dict[str, Any]:
    """Extract taint summaries from Rust source."""
    return _extract_summaries_generic(
        content, file_path, _extract_rust_functions, _RUST_SINKS,
        _extract_rust_preconditions, _extract_callees_rust,
    )


def _extract_php_summaries(content: str, file_path: str) -> dict[str, Any]:
    """Extract taint summaries from PHP source."""
    return _extract_summaries_generic(
        content, file_path, _extract_php_functions, _PHP_SINKS,
        _extract_php_preconditions, _extract_callees_php,
        extract_extra_flows=_extract_php_extra_flows,
    )


# -- Shared taint flow detection --


def _find_flows_to_sinks(
    params: list[str],
    body: str,
    sinks: set[str],
    *, _param_occurs: Callable | None = None,
) -> list[tuple[int, str, int]]:
    """Find parameter→sink flows in a function body.

    Returns (param_index, sink_name, arg_position) tuples.
    Uses simple regex-based tracking: if a parameter name appears
    as an argument to a known sink call, record the flow.
    """
    flows: list[tuple[int, str, int]] = []

    for sink in sinks:
        sink_short = sink.split(".")[-1] if "." in sink else sink
        # Bounded argument class (mirrors _PHP_KEYWORD_SINK_RE's cap):
        # an unbounded class is quadratic on unclosed-paren floods.
        # Trade-off: argument text past 400 chars goes unmatched —
        # same accepted bound as the keyword-sink and extra-flows
        # scans.
        pattern = re.compile(
            rf"\b{re.escape(sink_short)}\s*\(([^){{}}]{{0,400}})\)",
        )
        for match in pattern.finditer(body):
            args_str = match.group(1)
            args = [a.strip() for a in args_str.split(",")]
            for arg_idx, arg in enumerate(args):
                for param_idx, param in enumerate(params):
                    if _param_occurs is None:
                        if re.search(rf"\b{re.escape(param)}\b", arg):
                            flows.append((param_idx, sink, arg_idx))
                    elif _param_occurs(param, arg):
                        flows.append((param_idx, sink, arg_idx))

    seen: set[tuple[int, str, int]] = set()
    deduped = []
    for flow in flows:
        if flow not in seen:
            seen.add(flow)
            deduped.append(flow)
    return deduped[:30]


# -- Java helpers --


def _extract_java_functions(
    content: str,
) -> list[tuple[str, list[str], int, int]]:
    """Extract Java function definitions with bodies."""
    results = []
    matches = list(_JAVA_FUNC.finditer(content))
    scan_state = _new_scan_state(content)
    for i, match in enumerate(matches):
        name = match.group(1)
        params_str = match.group(2)
        params = _parse_java_params(params_str)
        body_start = match.end()
        next_start = (
            matches[i + 1].start() if i + 1 < len(matches) else None
        )
        body_end = _bounded_body_end(
            content, body_start - 1, next_start, scan_state,
        )
        if body_end > body_start:
            results.append((name, params, body_start, body_end))
    return results


def _parse_java_params(params_str: str) -> list[str]:
    """Parse Java parameter list into parameter names."""
    params = []
    for part in params_str.split(","):
        part = part.strip()
        if not part:
            continue
        # "Type name" or "Type<Generic> name" or "final Type name"
        tokens = part.split()
        if tokens:
            name = tokens[-1]
            # Strip annotations
            if name.startswith("@"):
                continue
            params.append(name)
    return params


def _extract_java_preconditions(
    params: list[str],
    body: str,
) -> list[tuple[str, str]]:
    """Extract precondition patterns from Java function body."""
    preconditions = []
    for match in _JAVA_NULL_CHECK.finditer(body):
        var = match.group(1)
        if var in params:
            preconditions.append((var, "must not be null"))
    for match in _JAVA_BOUNDS_CHECK.finditer(body):
        var = match.group(1)
        if var in params:
            preconditions.append((var, "bounds checked"))
    return preconditions


# Shared callee-scan bounds. Word-start anchoring (the lookbehind in
# each scanner) stops the scan re-anchoring at every character of a
# long word run, and the segment/chain caps bound the work per
# anchor — unanchored and unbounded, a hostile body of one long
# identifier or dotted chain was quadratic. Trade-off: identifiers
# past 200 chars or chains past 21 segments go unmatched — the
# accepted bound for these heuristic-tier scans.
_JAVA_CALLEE_RE = re.compile(r"(?<!\w)(\w{1,200}(?:\.\w{1,200}){0,20})\s*\(")


def _extract_callees_java(body: str) -> list[str]:
    """Extract method calls from Java function body."""
    callees: list[str] = []
    seen: set[str] = set()
    for match in _JAVA_CALLEE_RE.finditer(body):
        # Last two segments reproduce the previous obj.method shape
        # (the single-level ``(?:(\w+)\.)?(\w+)`` scan recorded only
        # the final receiver segment of a longer chain).
        segs = match.group(1).split(".")
        obj = segs[-2] if len(segs) >= 2 else ""
        method = segs[-1]
        if method in ("if", "for", "while", "switch", "catch", "return"):
            continue
        callee = f"{obj}.{method}" if obj else method
        if callee not in seen:
            seen.add(callee)
            callees.append(callee)
    return callees[:_MAX_CALLEES]


# -- JavaScript/TypeScript helpers --


def _extract_js_functions(
    content: str,
) -> list[tuple[str, list[str], int, int]]:
    """Extract JS/TS function definitions."""
    results = []

    # Named functions (with optional TS return type annotation). The
    # whitespace after the annotation rides inside the optional group
    # — two ``\s*`` runs adjacent through a skipped optional are
    # quadratic on a whitespace flood after the parameter list.
    # Parameter classes bounded like the module-level patterns': an
    # unbounded class is quadratic on unclosed-paren floods.
    named_re = re.compile(
        r"(?:async\s+)?function\s+(\w+)\s*\(([^)]{0,400})\)\s*(?::\s*\S+\s*)?\{",
    )
    named_matches = list(named_re.finditer(content))
    scan_state = _new_scan_state(content)
    for i, match in enumerate(named_matches):
        name = match.group(1)
        params = _parse_js_params(match.group(2))
        body_start = match.end()
        next_start = (
            named_matches[i + 1].start()
            if i + 1 < len(named_matches) else None
        )
        body_end = _bounded_body_end(
            content, match.end() - 1, next_start, scan_state,
        )
        if body_end > body_start:
            results.append((name, params, body_start, body_end))

    # Arrow functions and methods
    # The leading name capture anchors at a word start (lookbehind):
    # unanchored, the scan re-anchored at every character of a long
    # word run (any long identifier/base64/hex blob in a source
    # file), which is quadratic. A match starting mid-word is always
    # subsumed by the word-start attempt, so anchoring drops no
    # matches.
    method_re = re.compile(
        r"(?<!\w)(?:(?:const|let|var)\s+)?(\w+)\s*(?:=\s*(?:async\s*)?"
        r"(?:\(([^)]{0,400})\)|(\w+))\s*=>"
        r"|:\s*(?:async\s+)?function\s*\(([^)]{0,400})\)\s*\{"
        r"|\(([^)]{0,400})\)\s*\{)",
    )
    seen = {r[0] for r in results}
    method_matches = list(method_re.finditer(content))
    for i, match in enumerate(method_matches):
        name = match.group(1)
        # Keyword guard: the method regex's bare ``(...) {`` arm also
        # matches control-flow headers — ``switch (x) {`` and
        # ``catch (e) {`` read as functions named switch/catch
        # without their entries here.
        if not name or name in (
            "if", "for", "while", "return", "switch", "catch",
            "do", "else",
        ):
            continue
        params_str = (
            match.group(2) or match.group(3) or
            match.group(4) or match.group(5) or ""
        )
        params = _parse_js_params(params_str)
        body_start = match.end()
        next_start = (
            method_matches[i + 1].start()
            if i + 1 < len(method_matches) else None
        )
        body_end = _bounded_body_end(
            content, match.end() - 1, next_start, scan_state,
        )
        if body_end > body_start and name not in seen:
            seen.add(name)
            results.append((name, params, body_start, body_end))

    return results


def _parse_js_params(params_str: str) -> list[str]:
    """Parse JS parameter list into names."""
    params = []
    for part in params_str.split(","):
        part = part.strip()
        if not part:
            continue
        # Handle destructuring, defaults, type annotations
        name = re.match(r"(\w+)", part)
        if name:
            params.append(name.group(1))
    return params


def _extract_js_preconditions(
    params: list[str],
    body: str,
) -> list[tuple[str, str]]:
    """Extract precondition patterns from JS function body."""
    preconditions = []
    for match in _JS_NULL_CHECK.finditer(body):
        var = match.group(1)
        if var in params:
            preconditions.append((var, "null/undefined check"))
    for match in _JS_TYPE_CHECK.finditer(body):
        var = match.group(1)
        if var in params:
            preconditions.append((var, "type checked"))
    return preconditions


# Word-start anchor + bounded chain — see _JAVA_CALLEE_RE.
_JS_CALLEE_RE = re.compile(r"(?<!\w)(\w{1,200}(?:\.\w{1,200}){0,20})\s*\(")


def _extract_callees_js(body: str) -> list[str]:
    """Extract function/method calls from JS body."""
    pattern = _JS_CALLEE_RE
    callees: list[str] = []
    seen: set[str] = set()
    for match in pattern.finditer(body):
        callee = match.group(1)
        if callee in ("if", "for", "while", "switch", "catch", "return",
                      "function", "async", "class"):
            continue
        if callee not in seen:
            seen.add(callee)
            callees.append(callee)
    return callees[:_MAX_CALLEES]


# -- Go helpers --

def _go_formal_occurs(param: str, arg: str) -> bool:
    """Use the qualified Go formal/member predicate only on the Go route."""
    occurrences = re.finditer(rf"\b{re.escape(param)}\b", arg)
    return any(not re.search(
        r"(?<![\w.$])[A-Za-z_][A-Za-z_0-9]*[ \t]*\.[ \t]*$",
        arg[:occurrence.start()],
    ) for occurrence in occurrences)





def _go_code_only(content: str) -> str:
    """Blank non-code interiors, retaining quotes, lines and character offsets.

    This is lexical filtering for the existing heuristic scans, not a Go
    parser. Quoted payloads cannot supply calls, parameters or separators.
    """
    pieces = []
    start = pos = 0
    size = len(content)
    while pos < size:
        quote = content[pos]
        if quote in ('"', "'", "`"):
            end = pos + 1
            while end < size and content[end] != quote:
                end += 2 if quote != "`" and content[end] == "\\" else 1
            end = min(end, size)
            pieces.append(content[start:pos + 1])
            pieces.append("".join(ch if ch in "\r\n" else " "
                                  for ch in content[pos + 1:end]))
            if end < size:
                pieces.append(content[end])
                end += 1
            start = pos = end
        elif content.startswith("//", pos) or content.startswith("/*", pos):
            if content[pos + 1] == "/":
                end = content.find("\n", pos + 2)
                end = size if end < 0 else end
            else:
                end = content.find("*/", pos + 2)
                end = size if end < 0 else end + 2
            pieces.append(content[start:pos])
            pieces.append("".join(ch if ch in "\r\n" else " "
                                  for ch in content[pos:end]))
            start = pos = end
        else:
            pos += 1
    pieces.append(content[start:])
    return "".join(pieces)


def _go_exec_receiver_owns_flow(body: str, param: str, sink: str, arg_index: int) -> bool:
    """Require every contributing call to use this bare bound receiver.

    Mixed/bare/indirect calls keep the original hint. The caller has already
    established one uniquely named, simple void method with receiver exec.
    """
    if sink not in ("exec.Command", "exec.CommandContext"):
        return False
    short = sink.rsplit(".", 1)[-1]
    pattern = re.compile(rf"\b{re.escape(short)}\s*\(([^){{}}]{{0,400}})\)")
    found = False
    for match in pattern.finditer(body):
        args = match.group(1).split(",")
        if arg_index >= len(args) or not re.search(rf"\b{re.escape(param)}\b", args[arg_index]):
            continue
        pos = match.start() - 1
        while pos >= 0 and body[pos].isspace():
            pos -= 1
        if pos < 0 or body[pos] != ".":
            return False
        pos -= 1
        while pos >= 0 and body[pos].isspace():
            pos -= 1
        end = pos + 1
        while pos >= 0 and (body[pos].isalnum() or body[pos] == "_"):
            pos -= 1
        if body[pos + 1:end] != "exec":
            return False
        while pos >= 0 and body[pos].isspace():
            pos -= 1
        if pos >= 0 and body[pos] == ".":
            return False
        found = True
    return found


_MAX_GO_PARAM_CHARS = 400
_MAX_GO_SIGNATURE_DEPTH = 16
_GO_GROUP_CLOSE = {"(": ")", "[": "]", "{": "}"}


def _go_identifier(name: str) -> bool:
    """Go names use underscore, Unicode letters and decimal digits."""
    return bool(name) and (name[0] == "_" or name[0].isalpha()) and all(
        ch == "_" or ch.isalpha() or ch.isdecimal() for ch in name[1:]
    )


def _go_unwrap_inert_group(value: str) -> str:
    """Remove whole grouping parentheses, preserving all other expressions.

    This is value identity only: calls, selectors and operators still pass
    through the existing conservative copy/argument checks unchanged.
    """
    original = value
    while value.startswith("("):
        group = _go_signature_group(value, 0, min(len(value), 402))
        if group is None or group[0] != len(value) or group[1]:
            break
        value = value[1:-1].strip()
    if _go_identifier(value) or value == '""' or re.fullmatch(r"[0-9]+", value):
        return value
    return original


def _go_signature_group(
    content: str, opening: int, limit: int,
) -> tuple[int, list[int]] | None:
    """Bounded balanced group end and commas at its outer level.

    This is lexical boundary recovery, not Go type checking. Strings and
    comments cannot supply delimiters; malformed or over-deep groups refuse
    rather than truncating a signature into a partial parameter list.
    """
    limit = min(limit, len(content))
    close = _GO_GROUP_CLOSE.get(content[opening]) if 0 <= opening < limit else None
    if close is None:
        return None
    stack = [close]
    commas: list[int] = []
    pos = opening + 1
    while pos < limit:
        ch = content[pos]
        if ch in ('"', "'", "`"):
            quote = ch
            end = pos + 1
            while end < limit:
                if content[end] == quote:
                    break
                if quote != "`" and content[end] == "\\":
                    end += 2
                    continue
                if quote != "`" and content[end] in ("\n", "\r"):
                    return None
                end += 1
            if end >= limit:
                return None
            pos = end + 1
            continue
        if content.startswith("//", pos):
            end = content.find("\n", pos + 2, limit)
            if end < 0:
                return None
            pos = end + 1
            continue
        if content.startswith("/*", pos):
            end = content.find("*/", pos + 2, limit)
            if end < 0:
                return None
            pos = end + 2
            continue
        closer = _GO_GROUP_CLOSE.get(ch)
        if closer is not None:
            if len(stack) >= _MAX_GO_SIGNATURE_DEPTH:
                return None
            stack.append(closer)
        elif ch in (")", "]", "}"):
            if ch != stack.pop():
                return None
            if not stack:
                return pos + 1, commas
        elif ch == "," and len(stack) == 1:
            commas.append(pos)
        pos += 1
    return None


def _go_signature_body(content: str, start: int, limit: int) -> int | None:
    """Find the body, excluding braces belonging to a result type."""
    limit = min(limit, len(content))
    pos = start
    required_group = ""
    while pos < limit:
        ch = content[pos]
        if ch in ("\n", "\r", ";"):
            return None  # Do not borrow the body of a later declaration.
        if ch.isspace():
            pos += 1
            continue
        if content.startswith("/*", pos):
            end = content.find("*/", pos + 2, limit)
            if end < 0 or "\n" in content[pos:end]:
                return None
            pos = end + 2
            continue
        if required_group and ch != required_group:
            return None
        if ch == "{" and not required_group:
            return pos
        if ch in _GO_GROUP_CLOSE:
            group = _go_signature_group(content, pos, limit)
            if group is None:
                return None
            pos = group[0]
            required_group = ""
            continue
        if ch.isalpha() or ch == "_":
            end = pos + 1
            while end < limit and (content[end].isalnum() or content[end] == "_"):
                end += 1
            token = content[pos:end]
            if token in ("struct", "interface"):
                required_group = "{"
            elif token == "func":
                required_group = "("
            pos = end
            continue
        if ch in ("*", "."):
            pos += 1
            continue
        if content.startswith("<-", pos):
            pos += 2
            continue
        return None
    return None


def _extract_go_functions(
    content: str,
    result_shapes: dict[int, tuple[list[str], int] | None] | None = None,
    *, receiver_info: dict[tuple[str, int, int], tuple[str, str]] | None = None,
    receiver_bindings: dict[tuple[str, int, int], str] | None = None,
    ordinary_declarations: dict[str, list[int]] | None = None,
) -> list[tuple[str, list[str], int, int]]:
    """Extract Go function definitions."""
    results = []
    matches = list(_GO_FUNC.finditer(content))
    scan_state = _new_scan_state(content)
    for i, match in enumerate(matches):
        name = match.group(1)
        # The regex is only the existing bounded declaration seed. Its first
        # ')' may close a callback type rather than the parameter list.
        opening = match.start(2) - 1
        group = _go_signature_group(
            content, opening, opening + _MAX_GO_PARAM_CHARS + 2,
        )
        if group is None:
            continue
        params = _parse_go_params(content[opening + 1:group[0] - 1])
        if params is None:
            continue
        # Retain the original absolute 1,000-character search window, but
        # distinguish a struct/interface result's braces from the real body.
        open_pos = _go_signature_body(content, group[0], match.end() + 1000)
        if open_pos is None:
            continue
        body_start = open_pos + 1
        next_start = (
            matches[i + 1].start() if i + 1 < len(matches) else None
        )
        body_end = _bounded_body_end(
            content, open_pos, next_start, scan_state,
        )
        if body_end > body_start:
            if result_shapes is not None:
                shape = _go_result_shape(content[group[0]:open_pos])
                if shape is not None and (
                    any(name in params for name in shape[0] if name != "_")
                    or len(params) + len(shape[0]) > 128
                ):
                    shape = None
                result_shapes[body_start] = shape
            if receiver_info is not None or receiver_bindings is not None:
                header = content[match.start():match.start(1)]
                receiver = re.match(r"func\s++\(\s*+(\w+)\s++\*?(\w+)", header)
                if receiver is not None:
                    key = (name, body_start, body_end)
                    if receiver_bindings is not None:
                        # Every admitted receiver is a local value binding,
                        # including methods with results/callback parameters.
                        receiver_bindings[key] = receiver.group(1)
                    if receiver_info is not None and not content[match.end():open_pos].strip():
                        # Retagging keeps its narrower simple-void contract.
                        receiver_first, receiver_second = receiver.group(1, 2)
                        receiver_info[key] = (receiver_first, receiver_second)
            if (ordinary_declarations is not None
                    and re.fullmatch(r"func\s+", content[match.start():match.start(1)])):
                ordinary_declarations.setdefault(name, []).append(match.start(1))
            results.append((name, params, body_start, body_end))
    return results


def _go_parenthesized_param_type(text: str) -> bool:
    """Admit bounded parenthesized simple/callback types, never value calls."""
    group = _go_signature_group(text, 0, len(text))
    if not text.startswith("(") or group is None or group[0] != len(text):
        return False
    inner = text[1:-1].strip()
    if _go_simple_result_type(inner):
        return True
    callback = re.match(r"func\s*\(", inner)
    if callback is None:
        return False
    opening = callback.end() - 1
    args = _go_signature_group(inner, opening, len(inner))
    if args is None:
        return False
    starts = [opening + 1] + [comma + 1 for comma in args[1]]
    ends = args[1] + [args[0] - 1]
    parts = [inner[start:end].strip() for start, end in zip(starts, ends)]
    if parts and not parts[-1]:
        parts.pop()
    if any(not part for part in parts):
        return False
    if not all(_go_simple_result_type(part) for part in parts):
        pending = False
        for part in parts:
            tokens = part.split()
            if len(tokens) == 1 and _go_identifier(tokens[0]):
                pending = True
            elif (len(tokens) == 2 and _go_identifier(tokens[0])
                  and _go_simple_result_type(tokens[1])):
                pending = False
            else:
                return False
        if pending:
            return False
    result = inner[args[0]:].strip()
    return not result or _go_result_shape(result) is not None


def _parse_go_params(params_str: str) -> list[str] | None:
    """Recover names without splitting nested callback or aggregate types."""
    if len(params_str) > _MAX_GO_PARAM_CHARS:
        return None
    wrapped = "(" + params_str + ")"
    group = _go_signature_group(wrapped, 0, len(wrapped))
    if group is None:
        return None
    starts = [1] + [comma + 1 for comma in group[1]]
    ends = group[1] + [len(wrapped) - 1]
    parts = [wrapped[start:end].strip() for start, end in zip(starts, ends)]
    if parts and not parts[-1]:
        parts.pop()
    if any(not part for part in parts):
        return None
    if all(_go_simple_result_type(part) for part in parts):
        # With no named declaration, these tokens are types, not bindings.
        # Blank slots preserve positional arity without inventing formal names.
        return ["_"] * len(parts)
    pending: list[str]
    params, pending = [], []
    for part in parts:
        tokens = part.split()
        leading = re.match(r"[^\W\d]\w*", part)
        if leading is None:
            # Retain the legacy explicitly typed name-prefix API forms;
            # an unnamed pointer type alone must not become a formal name.
            legacy = tokens[0].lstrip("*.") if tokens[0].startswith(("*", "...")) else ""
            if len(tokens) < 2 or not _go_identifier(legacy):
                return None
            params.extend([*pending, legacy])
            pending = []
            continue
        if not _go_identifier(leading.group()):
            return None
        name = leading.group()
        if name in {
            "break", "case", "chan", "const", "continue", "default", "defer", "else",
            "fallthrough", "for", "func", "go", "goto", "if", "import", "interface",
            "map", "package", "range", "return", "select", "struct", "switch", "type", "var",
        }:
            return None  # An unnamed type keyword is never a formal binding.
        remainder = part[leading.end():]
        if remainder.startswith("("):
            if not _go_parenthesized_param_type(remainder):
                return None
        elif len(tokens) == 1 and _go_identifier(part):
            pending.append(part)
            continue
        elif len(tokens) < 2 or not remainder[:1].isspace():
            return None
        params.extend([*pending, name])
        pending = []
    if pending or len(set(params) - {"_"}) != len([p for p in params if p != "_"]):
        return None
    return params


def _go_simple_result_type(text: str) -> bool:
    """Recognize one identifier type or a bounded slice of identifier types."""
    levels = 0
    while text.startswith("[]"):
        levels += 1
        if levels > 8:
            return False
        text = text[2:]
    return _go_identifier(text)


def _go_result_shape(text: str) -> tuple[list[str], int] | None:
    """Recover simple result names/arity, without guessing complex types."""
    text = text.strip()
    if len(text) > _MAX_GO_PARAM_CHARS:
        return None
    if not text:
        return [], 0
    if _go_simple_result_type(text):
        return [], 1
    group = _go_signature_group(text, 0, len(text))
    if not text.startswith("(") or group is None or group[0] != len(text):
        return None
    starts = [1] + [comma + 1 for comma in group[1]]
    ends = group[1] + [len(text) - 1]
    parts = [text[start:end].strip() for start, end in zip(starts, ends)]
    if parts and not parts[-1]:
        parts.pop()  # A trailing comma is legal in a result list.
    if any(not part for part in parts) or len(parts) > 128:
        return None
    if all(_go_simple_result_type(part) for part in parts):
        return [], len(parts)  # Unnamed simple result types.
    names, pending = [], []
    for part in parts:
        tokens = part.split()
        if len(tokens) == 1 and _go_identifier(tokens[0]):
            pending.append(tokens[0])
        elif (len(tokens) == 2 and _go_identifier(tokens[0])
              and _go_simple_result_type(tokens[1])):
            names.extend([*pending, tokens[0]])
            pending = []
        else:
            return None
    if pending or len(set(names) - {"_"}) != len([n for n in names if n != "_"]):
        return None
    return names, len(names)


def _go_mask_copy_body(body: str) -> str | None:
    """Mask literals/comments before bounded Go copy scans.

    Incomplete literals or bodies remain unsupported. Callers admit only
    their specific scope shapes, never evidence of taint freedom.
    """
    body = body.rstrip()
    if not body.endswith("}") or len(body) > _MAX_BODY_CHARS:
        return None
    body = body[:-1]
    masked = []
    pos = 0
    while pos < len(body):
        ch = body[pos]
        if ch in ('"', "'", "`"):
            quote = ch
            pos += 1
            while pos < len(body) and body[pos] != quote:
                if quote != "`" and body[pos] == "\\":
                    pos += 1
                pos += 1
            if pos >= len(body):
                return None
            pos += 1
            # Retain string kind for inert concatenation; rune/numeric
            # constants must not masquerade as string operands.
            masked.append('""' if quote in ('"', "`") else "0")
        elif body.startswith("//", pos):
            end = body.find("\n", pos + 2)
            pos = len(body) if end < 0 else end
        elif body.startswith("/*", pos):
            end = body.find("*/", pos + 2)
            if end < 0:
                return None
            masked.append("\n" if "\n" in body[pos:end] else " ")
            pos = end + 2
        else:
            masked.append(ch)
            pos += 1
    return "".join(masked)


def _go_alias_statements(body: str) -> list[str] | None:
    """Keep the original straight-line scope and statement budget."""
    code = _go_mask_copy_body(body)
    if code is None or "{" in code or "}" in code:
        return None
    # A var group introduces sequential declaration specs, not a local scope.
    # Expand only complete bounded groups at an existing statement boundary;
    # each spec must still pass the original initialized-declaration checks.
    grouped_var = re.compile(r"(?:\A|(?<=[;\n]))[ \t]*var\s*\(")
    pieces = []
    position = 0
    while match := grouped_var.search(code, position):
        opening = code.find("(", match.start(), match.end())
        group = _go_signature_group(code, opening, opening + 402)
        if group is None:
            return None
        following = code[group[0]:].lstrip(" \t\r")
        if following and following[0] not in ";\n":
            return None
        specs = [part.strip() for part in re.split(
            r"[;\n]", code[opening + 1:group[0] - 1],
        ) if part.strip()]
        pieces.append(code[position:match.start()])
        pieces.append(";".join("var " + spec for spec in specs))
        position = group[0]
    pieces.append(code[position:])
    code = "".join(pieces)
    # Newlines after '(' or ',' inside a complete bounded group do not end a
    # Go statement. Other line endings keep the old split/refusal behavior;
    # in particular an identifier followed by newline inserts a semicolon.
    logical_parts = []
    position = 0
    while (opening := code.find("(", position)) >= 0:
        group = _go_signature_group(code, opening, opening + 402)
        if group is None:
            break  # Preserve earlier evidence before an unsupported suffix.
        segment = code[opening:group[0]]
        previous = ""
        continuation = True
        for ch in segment:
            if ch == "\n" and previous not in ("(", ","):
                continuation = False
                break
            if not ch.isspace():
                previous = ch
        logical_parts.append(code[position:opening])
        logical_parts.append(segment.replace("\n", " ") if continuation else segment)
        position = group[0]
    logical_parts.append(code[position:])
    code = "".join(logical_parts)
    statements = [part.strip() for part in re.split(r"[;\n]", code) if part.strip()]
    return statements if len(statements) <= 128 else None


def _go_value_origins(
    right: str, bindings: dict[str, set[int]], *, literal_only: bool = False,
) -> list[set[int]] | None:
    """Read an inert expression list against one pre-assignment environment."""
    group = _go_signature_group("(" + right + ")", 0, len(right) + 2)
    if group is None or group[0] != len(right) + 2:
        return None
    wrapped = "(" + right + ")"
    starts = [1] + [comma + 1 for comma in group[1]]
    ends = group[1] + [len(wrapped) - 1]
    values = [
        _go_unwrap_inert_group(wrapped[start:end].strip())
        for start, end in zip(starts, ends)
    ]
    pending = []
    for value in values:
        if literal_only and (
            value in bindings
            or not (value in ("true", "false", '""') or re.fullmatch(r"[0-9]+", value))
        ):
            return None
        if value in bindings:
            pending.append(set(bindings[value]))
        elif value in ("true", "false", "nil", '""') or re.fullmatch(r"[0-9]+", value):
            pending.append(set())
        elif "+" in value:
            # A string literal forces built-in string + in valid Go.
            operands = [operand.strip() for operand in value.split("+")]
            if '""' not in operands or any(
                operand != '""' and operand not in bindings for operand in operands
            ):
                return None
            origins: set[int] = set()
            for operand in operands:
                origins.update(bindings.get(operand, ()))
            pending.append(origins)
        else:
            return None
    return pending


def _extract_go_branch_return_flows(
    params: list[str], body: str, result_shape: tuple[list[str], int] | None,
    literal_conditions: frozenset[str] | None = None,
    *, local_names: tuple[str, ...] = (),
) -> list[tuple[str, int, str, int]]:
    """Union at most two inert alternatives through the existing copy rules.

    This is a bounded may-origin hint, not a CFG or a clean-return proof.
    Nested branches, branch-local declarations and calls stay unsupported.
    """
    if result_shape is None or result_shape[1] == 0:
        return []
    code = _go_mask_copy_body(body)
    if code is None or len([p for p in re.split(r"[;\n]", code) if p.strip()]) > 128:
        return []
    conditions = list(re.finditer(r"\bif\b", code))
    if len(conditions) != 1:
        return []
    prefix = code[:conditions[0].start()]
    boundary = prefix.rstrip(" \t\r")
    if boundary and boundary[-1] not in ";\n":
        return []
    rest = code[conditions[0].end():].lstrip()
    opening = rest.find("{")
    closing = rest.find("}", opening + 1)
    if opening < 0 or closing < 0:
        return []
    condition = rest[:opening].strip()
    if not re.fullmatch(r"!?\s*[A-Za-z_]\w*", condition):
        return []
    negate = condition.startswith("!")
    name = condition.lstrip("!").strip()
    if name == "_" or name not in {*params, "true", "false"}:
        return []
    # Parameters/result names can shadow predeclared boolean identifiers.
    if name in ("true", "false") and (
        name not in (literal_conditions or ()) or name in [*params, *result_shape[0]]
    ):
        return []
    before = _go_alias_statements(prefix + "}")
    if before is None:
        return []
    for statement in before:
        operator = ":=" if ":=" in statement else "="
        left, separator, _ = statement.partition(operator)
        if separator and name in re.findall(r"[A-Za-z_]\w*", left):
            return []  # Do not assume a reassigned condition is still unknown.
    first = rest[opening + 1:closing]
    suffix = rest[closing + 1:].lstrip()
    second = ""
    if re.match(r"else\b", suffix):
        suffix = suffix[len("else"):].lstrip()
        if not suffix.startswith("{"):
            return []
        end = suffix.find("}", 1)
        if end < 0:
            return []
        second, suffix = suffix[1:end], suffix[end + 1:]
    if any("{" in part or "}" in part for part in (prefix, first, second, suffix)):
        return []
    # Branch scopes never introduce names or execute calls in this inference.
    if any(":=" in part or re.search(r"\bvar\b", part)
           or _GO_CALLEE_RE.search(part) for part in (first, second)):
        return []
    branches = [first, second]
    if name in ("true", "false"):
        branches = [first if ((name == "true") != negate) else second]
    seen = set(_find_flows_to_sinks(params, body, _GO_SINKS, _param_occurs=_go_formal_occurs))
    flows = []
    for branch in branches:
        straight = ";".join((prefix, branch, suffix)) + "}"
        for source, index, sink, position in _extract_go_alias_flows(
            params, straight, result_shape, literal_conditions, local_names=local_names,
        ):
            key = (index, sink, position)
            if key not in seen and len(seen) < 30:
                seen.add(key)
                flows.append((source, index, sink, position))
    return flows


def _extract_go_alias_flows(
    params: list[str], body: str,
    result_shape: tuple[list[str], int] | None = None,
    literal_conditions: frozenset[str] | None = None,
    *, local_names: tuple[str, ...] = (),
) -> list[tuple[str, int, str, int]]:
    """Add parameter→copy→sink hints, preserving Go parallel assignment.

    Only identifier copies, literal-anchored string joins and literal
    overwrites are modelled. Stop at unsupported statements rather than
    guessing call returns, pointer writes,
    unmodelled control flow or callback effects. Existing direct hints remain unchanged.
    """
    statements = _go_alias_statements(body)
    if statements is None:
        return _extract_go_branch_return_flows(
            params, body, result_shape, literal_conditions, local_names=local_names,
        )
    if (
        (result_shape is None or result_shape[1] == 0)
        and not any("=" in statement for statement in statements)
    ):
        return []
    bindings = {name: {index} for index, name in enumerate(params) if name != "_"}
    result_names, result_count = result_shape if result_shape is not None else ([], 0)
    bindings.update((name, set()) for name in result_names if name != "_")
    bindings.update((name, set()) for name in local_names if name != "_" and name not in bindings)
    direct = set(_find_flows_to_sinks(params, body, _GO_SINKS, _param_occurs=_go_formal_occurs))
    seen = set(direct)
    flows = []
    for statement in statements:
        if re.match(r"return(?:\s|$|\()", statement) and result_shape is not None:
            value = statement[len("return"):].strip()
            pending = (_go_value_origins(value, bindings) if value else
                       [set(bindings.get(name, ())) for name in result_names])
            if pending is not None:
                if len(pending) == result_count:
                    for position, origins in enumerate(pending):
                        for index in sorted(origins):
                            key = (index, "return", position)
                            if key not in seen and len(seen) < 30:
                                seen.add(key)
                                flows.append((params[index], index, "return", position))
                break
            # A returned call may still have its original sink-argument hint;
            # never infer that its result is a raw passthrough.
        constant_declaration = statement.startswith("const ") or statement.startswith("const\t")
        declaration = (constant_declaration or statement.startswith("var ")
                       or statement.startswith("var\t"))
        if declaration:
            # Only initialized identifier declarations, optionally string,
            # share the copy rules. Complex types stay unsupported.
            match = re.fullmatch(
                r"(?:var|const)\s++(\w++(?:\s*+,\s*+\w++)*)"
                r"(?:\s++string)?\s*+=(?:\s(?=[\s\S]))*+(\S.*|[^\S\n])", statement,
            )
            if match is None:
                break
            names = [name.strip() for name in match.group(1).split(",")]
            if not all(_go_identifier(name) for name in names):
                break
            if any(name in bindings for name in names if name != "_"):
                break  # var cannot redeclare a binding in the same scope.
            statement = match.group(1) + " := " + match.group(2)
        # Nested argument calls can overwrite an alias before a later
        # argument is evaluated. Do not infer copies through such effects.
        calls = list(_GO_CALLEE_RE.finditer(statement))
        if len(calls) > 1:
            break
        unsupported_call = False
        for call in calls:
            sink = call.group(1)
            if sink not in _GO_SINKS or sink.split(".")[0] in bindings:
                unsupported_call = True
                break
            opening = statement.find("(", call.start(), call.end())
            group = _go_signature_group(statement, opening, opening + 402)
            if group is None:
                unsupported_call = True
                break
            prefix = statement[:call.start()].strip()
            # go/defer evaluate direct arguments at this statement. Only an
            # inert defer may preserve bindings for the following statement.
            supported_context = prefix in ("", "return", "go", "defer")
            if not supported_context:
                prefix_operator = ":=" if ":=" in prefix else "="
                lhs, separator, remainder = prefix.partition(prefix_operator)
                supported_context = bool(separator) and not remainder.strip() and all(
                    _go_identifier(name.strip()) for name in lhs.split(",")
                )
            if not supported_context or statement[group[0]:].strip():
                unsupported_call = True
                break
            starts = [opening + 1] + [comma + 1 for comma in group[1]]
            ends = group[1] + [group[0] - 1]
            arguments = [
                _go_unwrap_inert_group(statement[start:end].strip())
                for start, end in zip(starts, ends)
            ]
            if group[1] and arguments[-1] == "":
                arguments.pop()  # One optional final comma is not an argument.
            for position, argument in enumerate(arguments):
                if not argument.endswith("..."):
                    continue
                variadic_at = (1 if sink == "exec.Command" else
                               2 if sink == "exec.CommandContext" else None)
                if (position != variadic_at or position != len(arguments) - 1
                        or prefix in ("go", "defer")):
                    unsupported_call = True
                    break
                # The slice is passed unchanged at this direct call. Do not
                # model deferred/concurrent element reads or slice expressions.
                arguments[position] = _go_unwrap_inert_group(argument[:-3].strip())
            if unsupported_call:
                break
            if any(not _go_identifier(argument) and argument != '""'
                   and not re.fullmatch(r"[0-9]+", argument)
                   for argument in arguments):
                unsupported_call = True
                break
            for arg_index, argument in enumerate(arguments):
                for index in sorted(bindings.get(argument, ())):
                    key = (index, sink, arg_index)
                    if key not in seen and len(seen) < 30:
                        seen.add(key)
                        flows.append((params[index], index, sink, arg_index))
        if unsupported_call:
            break
        if (calls and prefix == "defer"
                and calls[0].group(1) in ("exec.Command", "exec.CommandContext")):
            # Callee/arguments above are names or literals with no nested
            # evaluation calls. The deferred function has not executed yet.
            # Keep this capability limited to the supported exec builders.
            # Ordinary/go calls and other deferred sinks retain their barriers.
            continue
        operator = ":=" if ":=" in statement else "="
        left, separator, right = statement.partition(operator)
        names = [name.strip() for name in left.split(",")]
        if (not separator or not all(_go_identifier(name) for name in names)
                or len(set(names) - {"_"}) != len([n for n in names if n != "_"])):
            # A call may mutate a value through an alias or receiver. Keep
            # evidence for this call, but do not assume bindings survive it.
            break
        if operator == "=" and any(name not in bindings and name != "_" for name in names):
            break
        if (operator == ":=" and not declaration
                and all(name in bindings or name == "_" for name in names)):
            break
        pending = _go_value_origins(right, bindings, literal_only=constant_declaration)
        if (pending is None or len(pending) != len(names)
                or len(bindings) + len(names) > 128):
            break
        # All RHS values use the old environment, including a,b = b,a.
        for name, origins in zip(names, pending):
            if name != "_":
                bindings[name] = origins
    return flows


def _extract_go_preconditions(
    params: list[str],
    body: str,
) -> list[tuple[str, str]]:
    """Extract precondition patterns from Go function body."""
    preconditions = []
    for match in _GO_NIL_CHECK.finditer(body):
        var = match.group(1)
        if var in params:
            preconditions.append((var, "nil check"))
    for match in _GO_ERR_CHECK.finditer(body):
        var = match.group(1)
        if var and var in params:
            preconditions.append((var, "error check"))
    return preconditions


_GO_BUILTIN_CALLEE_NOISE = frozenset({
    "make", "len", "cap", "append", "copy", "delete", "close", "new",
})


def _go_source_declared_builtin_calls(raw, code, records, declarations):
    """Closed same-file declaration/call roles, not a package or value binder.

    Unknown imports, declarations, selectors and non-call uses retain the
    builtin stoplist. Only new callee spelling hints use this bounded proof.
    """
    if len(raw) > 65536 or len(code) != len(raw) or len(records) > 128:
        return frozenset()
    # Default import names require external package knowledge. This closed
    # subset needs only the canonical standard exec import used by the source
    # declaration; aliases, groups, dot/other imports remain unsupported here.
    for number, match in enumerate(re.finditer(r"\bimport\b", code), 1):
        if number > 16:
            return frozenset()
        end = raw.find("\n", match.start())
        line = raw[match.start():len(raw) if end < 0 else end]
        if re.fullmatch(r'import[ \t]+"os/exec"[ \t]*(?://[^\r\n]*)?\r?', line) is None:
            return frozenset()
    spans = []
    previous_end = total = 0
    for _name, _params, start, end in sorted(records, key=lambda row: row[2]):
        if not 0 <= previous_end <= start < end <= len(code):
            return frozenset()
        previous_end = end
        total += end - start
        if total > 65536 or code[end - 1] != "}":
            return frozenset()
        body = code[start:end - 1]
        if "{" not in body and "}" not in body:
            spans.append((start, end - 1))
    allowed = set()
    for name in _GO_BUILTIN_CALLEE_NOISE:
        declared = declarations.get(name, ())
        if len(declared) != 1:
            continue  # Methods do not establish an ordinary package function.
        positions = []
        for match in re.finditer(rf"\b{re.escape(name)}\b", code):
            positions.append((match.start(), match.end()))
            if len(positions) > 128:
                break
        if len(positions) > 128 or not positions:
            continue
        clear = True
        for start, end in positions:
            opening = end
            while opening < len(code) and code[opening] in " \t":
                opening += 1
            if opening >= len(code) or code[opening] != "(":
                clear = False
                break  # Parameter, local, field, import alias or value use.
            if start == declared[0]:
                continue
            if not any(first <= start and end <= last for first, last in spans):
                clear = False
                break  # Header/interface/method or unsupported nested context.
            previous = start - 1
            while previous >= 0 and code[previous].isspace():
                previous -= 1
            if previous >= 0 and code[previous] == ".":
                clear = False
                break
            if _go_signature_group(code, opening, opening + 402) is None:
                clear = False
                break
        if clear:
            allowed.add(name)
    return frozenset(allowed)


# Word-start anchor + bounded chain — see _JAVA_CALLEE_RE.
_GO_CALLEE_RE = re.compile(r"(?<!\w)(\w{1,200}(?:\.\w{1,200}){0,20})\s*\(")


def _extract_callees_go(
    body: str, *, source_functions: frozenset[str] = frozenset(),
) -> list[str]:
    """Extract function calls from Go body."""
    pattern = _GO_CALLEE_RE
    callees: list[str] = []
    seen: set[str] = set()
    for match in pattern.finditer(body):
        callee = match.group(1)
        if callee in ("if", "for", "switch", "select", "go", "defer",
                      "return", "range", "func"):
            continue
        if callee in _GO_BUILTIN_CALLEE_NOISE and callee not in source_functions:
            continue
        if callee not in seen:
            seen.add(callee)
            callees.append(callee)
    return callees[:_MAX_CALLEES]


# -- Rust helpers --


def _extract_rust_functions(
    content: str,
) -> list[tuple[str, list[str], int, int]]:
    """Extract Rust function definitions."""
    results = []
    matches = list(_RUST_FUNC.finditer(content))
    scan_state = _new_scan_state(content)
    for i, match in enumerate(matches):
        name = match.group(1)
        params = _parse_rust_params(match.group(2))
        # Opening brace after the signature — in-place bounded search
        # (see the Go extractor's rationale).
        open_pos = content.find("{", match.end(), match.end() + 1000)
        if open_pos < 0:
            continue
        body_start = open_pos + 1
        next_start = (
            matches[i + 1].start() if i + 1 < len(matches) else None
        )
        body_end = _bounded_body_end(
            content, open_pos, next_start, scan_state,
            rust_lifetimes=True,
        )
        if body_end > body_start:
            results.append((name, params, body_start, body_end))
    return results


def _parse_rust_params(params_str: str) -> list[str]:
    """Parse Rust parameter list into names."""
    params = []
    for part in params_str.split(","):
        part = part.strip()
        if not part or part == "self" or part.startswith("&self"):
            continue
        # Rust: "name: Type" or "mut name: Type". ``mut`` is a
        # whole token — a bare removeprefix("mut") truncated names
        # that merely START with it ("mutation" -> "ation", breaking
        # every body match for the param).
        colon_idx = part.find(":")
        if colon_idx > 0:
            # A namespace separator in a comma-split type fragment is not
            # the single colon between a formal pattern and its type.
            if part[colon_idx:colon_idx + 2] == "::":
                continue
            name_part = part[:colon_idx].strip()
            name_part = name_part.lstrip("&").strip()
            name_part = re.sub(r"^mut\s+", "", name_part).strip()
            if name_part:
                params.append(name_part)
    return params


def _extract_rust_preconditions(
    params: list[str],
    body: str,
) -> list[tuple[str, str]]:
    """Extract precondition patterns from Rust function body."""
    preconditions: list[tuple[str, str]] = []
    # assert! / debug_assert!
    assert_re = re.compile(r"(?:debug_)?assert!\s*\(\s*([^,)]+)")
    for match in assert_re.finditer(body):
        expr = match.group(1)
        preconditions.extend((param, f"asserted: {expr.strip()[:60]}") for param in params if re.search(rf"\b{re.escape(param)}\b", expr))
    # Option/Result checks
    preconditions.extend((param, "option/result checked") for param in params if re.search(rf"\b{re.escape(param)}\b\s*\.\s*(?:is_some|is_none|is_ok|is_err)\s*\(", body))
    return preconditions


# Word-start anchor + bounded chain — see _JAVA_CALLEE_RE.
_RUST_CALLEE_RE = re.compile(r"(?<!\w)(\w{1,200}(?:::\w{1,200}){0,20})\s*[!(]\s*")


def _extract_callees_rust(body: str) -> list[str]:
    """Extract function/method calls from Rust body."""
    pattern = _RUST_CALLEE_RE
    callees: list[str] = []
    seen: set[str] = set()
    for match in pattern.finditer(body):
        callee = match.group(1)
        if callee in ("if", "for", "while", "loop", "match", "return",
                      "let", "mut", "fn", "pub", "use", "mod",
                      "impl", "struct", "enum", "trait", "type"):
            continue
        if callee not in seen:
            seen.add(callee)
            callees.append(callee)
    return callees[:_MAX_CALLEES]


# -- PHP helpers --


def _extract_php_functions(
    content: str,
) -> list[tuple[str, list[str], int, int]]:
    """Extract PHP function/method definitions with bodies."""
    results = []
    matches = list(_PHP_FUNC.finditer(content))
    scan_state = _new_scan_state(content)
    for i, match in enumerate(matches):
        name = match.group(1)
        params = _parse_php_params(match.group(2))
        # Opening brace after the signature (skips a return type) —
        # searched in place and only within the signature-plausible
        # window (the per-match remainder slice was itself O(L)
        # memory traffic).
        open_pos = content.find("{", match.end(), match.end() + 1000)
        if open_pos < 0:
            continue
        # Body-less declarations (interface/abstract methods) end in
        # ';' before any brace — the next '{' belongs to a later
        # definition and must not be claimed as this one's body.
        if content.find(";", match.end(), open_pos) >= 0:
            continue
        body_start = open_pos + 1
        next_start = (
            matches[i + 1].start() if i + 1 < len(matches) else None
        )
        body_end = _bounded_body_end(
            content, open_pos, next_start, scan_state,
            hash_comments=True,
        )
        if body_end > body_start:
            results.append((name, params, body_start, body_end))
    return results


def _parse_php_params(params_str: str) -> list[str]:
    """Parse a PHP parameter list into names (without the ``$``).

    The sigil is dropped so the shared body matchers' ``\\b<name>\\b``
    searches work (``\\b`` never matches before ``$``); defaults are
    constant expressions, so the first ``$name`` in a part is always
    the parameter itself.
    """
    params = []
    for part in params_str.split(","):
        m = re.search(r"\$(\w+)", part)
        if m:
            params.append(m.group(1))
    return params


def _extract_php_preconditions(
    params: list[str],
    body: str,
) -> list[tuple[str, str]]:
    """Extract precondition patterns from a PHP function body."""
    preconditions = []
    for match in _PHP_ISSET_CHECK.finditer(body):
        var = match.group(1)
        if var in params:
            preconditions.append((var, "isset/empty checked"))
    for match in _PHP_NULL_CMP.finditer(body):
        var = match.group(1)
        if var in params:
            preconditions.append((var, "null check"))
    for match in _PHP_SANITIZER_CALL.finditer(body):
        fn, var = match.group(1), match.group(2)
        if var in params:
            preconditions.append((var, f"sanitized: {fn}"))
    for match in _PHP_INT_CAST.finditer(body):
        var = match.group(1)
        if var in params:
            preconditions.append((var, "cast to int"))
    return preconditions


# Word-start anchor + bounded segments — see _JAVA_CALLEE_RE.
_PHP_CALLEE_RE = re.compile(r"(?<!\w)((?:\w{1,200}::)?\w{1,200})\s*\(")


def _extract_callees_php(body: str) -> list[str]:
    """Extract function/method calls from a PHP body."""
    pattern = _PHP_CALLEE_RE
    callees: list[str] = []
    seen: set[str] = set()
    for match in pattern.finditer(body):
        callee = match.group(1)
        if callee in ("if", "for", "foreach", "while", "switch",
                      "catch", "return", "function", "fn", "match",
                      "array", "list", "isset", "unset", "empty",
                      "use", "exit", "die", "echo", "print"):
            continue
        if callee not in seen:
            seen.add(callee)
            callees.append(callee)
    return callees[:_MAX_CALLEES]


def _php_sources_in(text: str) -> list[str]:
    """Non-parameter taint sources named inside an expression."""
    out = [sg for sg in _PHP_SUPERGLOBALS if sg in text]
    if "php://input" in text:
        out.append("php://input")
    if _PHP_GETENV_RE.search(text):
        out.append("getenv")
    return out


def _extract_php_extra_flows(
    params: list[str],
    body: str,
) -> list[tuple[str, int, str, int]]:
    """PHP flow shapes outside the shared param→call-sink scan.

    Three shapes: superglobal/stream/env sources into call-shaped
    sinks, keyword-shaped sinks (echo/print/include/require take no
    parentheses), and the backtick operator (labelled ``shell_exec``,
    which the manual defines it as identical to). Non-parameter
    sources carry index -1.
    """
    flows: list[tuple[str, int, str, int]] = []
    seen: set[tuple[str, str, int]] = set()

    def _add(name: str, idx: int, sink: str, ai: int) -> None:
        key = (name, sink, ai)
        if key not in seen:
            seen.add(key)
            flows.append((name, idx, sink, ai))

    for sink in _PHP_SINKS:
        # Bounded argument class (mirrors _PHP_KEYWORD_SINK_RE's cap):
        # an unbounded class is quadratic on unclosed-paren floods.
        pattern = re.compile(rf"\b{re.escape(sink)}\s*\(([^){{}}]{{0,400}})\)")
        for match in pattern.finditer(body):
            args = [a.strip() for a in match.group(1).split(",")]
            for ai, arg in enumerate(args):
                for src in _php_sources_in(arg):
                    _add(src, -1, sink, ai)

    def _expr_flows(expr: str, sink: str) -> None:
        for src in _php_sources_in(expr):
            _add(src, -1, sink, 0)
        for pi, param in enumerate(params):
            if re.search(rf"\${re.escape(param)}\b", expr):
                _add(param, pi, sink, 0)

    for match in _PHP_KEYWORD_SINK_RE.finditer(body):
        _expr_flows(match.group(2), match.group(1))
    for match in _PHP_BACKTICK_RE.finditer(body):
        _expr_flows(match.group(1), "shell_exec")

    return flows[:30]


# -- Shared utilities --


# Hard per-body extent cap. Heuristic-tier summaries only feed audit
# prompt context, so truncating an implausibly long body loses hint
# coverage, never suppression authority; without a cap one unclosed
# brace makes a "body" out of the rest of the file.
_MAX_BODY_CHARS = 20000

# Per-file amortised brace-scan budget: legitimate nesting scans each
# byte once per nesting level (total ≈ depth × file size, well under
# 8×), while N hostile unclosed headers would each scan up to the
# per-body cap — the budget lets the first few pay full price and
# clamps the rest at the next header for free.
_SCAN_BUDGET_FLOOR = 1_000_000
_SCAN_BUDGET_FACTOR = 8


def _bounded_body_end(
    content: str,
    open_pos: int,
    next_start: int | None,
    scan_state: dict[str, int],
    *,
    rust_lifetimes: bool = False,
    hash_comments: bool = False,
) -> int:
    """Body end for the brace at ``open_pos``, bounded two ways.

    A PROPERLY CLOSED body within the per-body cap keeps its true
    extent even when later function headers sit inside it (nested
    named functions are pervasive legitimate code — clamping them at
    the next header truncated real outer bodies). An UNCLOSED body
    (hostile flood, minified/truncated source) — or any body once the
    per-file scan budget is spent — clamps at the next header's start
    so N overlapping extents can never re-scan the file N times.
    """
    cap_limit = min(len(content), open_pos + 1 + _MAX_BODY_CHARS)
    clamp = cap_limit
    if next_start is not None:
        clamp = min(clamp, max(next_start, open_pos + 1))
    if scan_state["used"] >= scan_state["budget"]:
        return clamp
    end = _find_brace_end(
        content, open_pos, rust_lifetimes=rust_lifetimes,
        hash_comments=hash_comments,
        limit=cap_limit,
    )
    scan_state["used"] += max(0, end - open_pos)
    if end >= cap_limit:
        # Ran to the bound without closing — treat as unclosed.
        return clamp
    return end


def _new_scan_state(content: str) -> dict[str, int]:
    return {
        "used": 0,
        "budget": max(_SCAN_BUDGET_FLOOR,
                      _SCAN_BUDGET_FACTOR * len(content)),
    }


# A Rust character literal at a given position: 'x', '\n', '\'',
# '\u{1F600}'. Anything else starting with an apostrophe is a
# lifetime ('a, 'static) or a loop label ('outer:) — NOT a string
# opener.
_RUST_CHAR_LITERAL = re.compile(
    r"'(?:\\u\{[0-9a-fA-F_]{1,6}\}|\\.|[^\\'])'"
)


def _find_brace_end(
    content: str, open_pos: int, *, rust_lifetimes: bool = False,
    hash_comments: bool = False,
    limit: int | None = None,
) -> int:
    """Find the matching close brace for an open brace at open_pos.

    ``rust_lifetimes=True`` (the Rust extractor) changes apostrophe
    handling: ``'`` opens a character literal only when a complete
    one starts at that position; otherwise it is a lifetime or loop
    label. Treating every apostrophe as a string opener made
    ``&'static str`` swallow all following braces up to the next
    stray apostrophe, corrupting the extracted body extents.

    ``hash_comments=True`` (the PHP extractor) treats ``#`` as a
    line comment opener, so a brace or quote in a ``#`` comment
    cannot corrupt the extents. PHP's backtick operator is masked by
    the shared string handling.

    ``limit`` bounds the SCAN, not just the result: an unclosed body
    (hostile or truncated/minified source) otherwise runs to EOF, and
    N overlapping such bodies re-scan the file N times — O(N·L) at
    26.9s for 2000 unclosed headers in a 48KB file, ~50 min for one
    file at the 500KB audit-prep cap. Callers pass the next function
    header's start (plus a hard per-body character cap); the return
    value never exceeds it.
    """
    if open_pos >= len(content) or content[open_pos] != "{":
        return open_pos
    depth = 1
    pos = open_pos + 1
    length = len(content)
    if limit is not None:
        length = min(length, max(limit, open_pos + 1))
    in_string = False
    string_char = ""
    while pos < length and depth > 0:
        ch = content[pos]
        if in_string:
            if ch == string_char:
                n_bs = 0
                scan = pos - 1
                while scan >= 0 and content[scan] == "\\":
                    n_bs += 1
                    scan -= 1
                if n_bs % 2 == 0:
                    in_string = False
        elif rust_lifetimes and ch == "'":
            m = _RUST_CHAR_LITERAL.match(content, pos)
            if m is not None:
                # Skip the whole char literal in one step (the -1
                # compensates for the shared pos += 1 below).
                pos = m.end() - 1
            # else: lifetime / label — no state change.
        elif ch in ('"', "'", "`"):
            in_string = True
            string_char = ch
        elif hash_comments and ch == "#":
            pos = content.find("\n", pos + 1)
            if pos < 0:
                # Unterminated line comment at EOF — same treatment
                # as the // branch below.
                pos = length
                break
        elif ch == "/" and pos + 1 < length:
            nxt = content[pos + 1]
            if nxt == "/":
                pos = content.find("\n", pos + 2)
                if pos < 0:
                    # Unterminated line comment at EOF — same
                    # treatment as an unterminated block comment.
                    pos = length
                    break
            elif nxt == "*":
                end = content.find("*/", pos + 2)
                pos = end + 1 if end >= 0 else length
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
        pos += 1
    # Comment skips can jump past the bound — never report beyond it.
    return min(pos, length)


# -- Dispatch --


_LANG_EXTENSIONS: dict[str, str] = {
    ".java": "java",
    ".js": "javascript",
    ".jsx": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".mjs": "javascript",
    ".go": "go",
    ".rs": "rust",
    ".php": "php",
}


def extract_summaries_for_file(
    content: str,
    file_path: str,
) -> dict[str, Any]:
    """Dispatch to the appropriate language extractor based on file extension."""
    ext = Path(file_path).suffix.lower()
    lang = _LANG_EXTENSIONS.get(ext)

    if lang == "java":
        return _extract_java_summaries(content, file_path)
    if lang in ("javascript", "typescript"):
        return _extract_js_summaries(content, file_path)
    if lang == "go":
        return _extract_go_summaries(content, file_path)
    if lang == "rust":
        return _extract_rust_summaries(content, file_path)
    if lang == "php":
        return _extract_php_summaries(content, file_path)

    return {}
