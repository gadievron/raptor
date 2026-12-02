# Language support and coverage limits

RAPTOR's language support has several layers. Recognising a source file,
extracting its named items, scheduling those items for review, resolving
their calls and running a scanner are separate capabilities. A successful
parse does not establish complete call resolution or vulnerability coverage.

## Parsing and inventory

| Source family | Inventory support | Important limits |
|---|---|---|
| Python | Dedicated grammar, with a standard-library AST fallback | Dynamic imports, generated definitions and runtime metaprogramming need additional analysis. |
| JavaScript, TypeScript and TSX | Dedicated grammars | Dynamic property access, generated code and runtime module loading limit static resolution. |
| C and C++ | Dedicated grammars, with declaration and function recovery | Header language detection is heuristic. Preprocessor configuration, templates and compiler extensions can change the effective program. |
| Go, Java and Rust | Dedicated grammars | Parsing source does not reproduce compiler type checking, build selection or generated code. Rust macros are not expanded. |
| C#, Ruby, PHP and Lua | Dedicated grammars | Reflection, dynamic dispatch and language metaprogramming can hide call targets. |
| Scala, Kotlin and Swift | Dedicated grammars | Grammar versions may reject newer syntax. Language-specific function and declaration forms have differing extraction coverage. |
| Perl, shell, Objective-C and assembly | Heuristic extraction | Names and spans are less precise. These paths do not provide the dedicated semantic call graphs available for the grammar-backed languages. |
| YAML | GitHub Actions workflow inventory | General YAML configuration is not a general-purpose code inventory. |

The grammar-backed families comprise 16 inventory language identifiers;
TypeScript and TSX use distinct parser routes. Install the `grammars` extra
when setting up RAPTOR to make these parsers available. Without an optional
grammar, RAPTOR may use a reduced fallback. The fallback is not equivalent
to installing the parser.

Some extensions need content refinement: for example, a `.h` file may
contain C++, and `.inc` may contain PHP, assembly or C fragments. Retain the
language measured by the checklist when consuming its items. Extensionless
scripts can be recognised through supported shebangs; consumers that walk
files by extension alone may see a smaller surface. The bare call-graph
loader also checks recognised shebangs.

## What is reviewed by default

Functions and methods are review units. Default review also includes named
globals, executable top-level code and macros, along with supported named
types that carry a layout, alias or contract role. Examples include an FFI
struct layout, a function-pointer typedef and an interface contract.

These named types retain the checklist kind `class`; the declaration role
distinguishes them from class shells. A class shell is not automatically a
separate review job merely because its language has classes. Its extracted
methods and other executable items can still be reviewed independently.
Supported accessor and initializer bodies are named executable units too.
Shell and Perl residual script bodies are included conservatively, while
blank lines and full-line comments are not execution evidence. Their
extraction remains heuristic.
This does not imply every language construct has a dedicated unit.

Use `--include-kinds` to control the extra review kinds:

- `--include-kinds=class` explicitly includes all named class/type items,
  rather than just the default declaration roles.
- `--include-kinds=-class` excludes class/type items from the default extras.
- `--include-kinds=none` restricts review to functions and methods.
- `--include-kinds=-interstitial` excludes residual script-body review units.
- A positive list, such as `--include-kinds=top_level,global`, replaces the
  default extras; functions and methods remain included.

Old checklists may lack declaration roles or named items. Rebuild the
checklist before using it to assess the current review surface.

## Inspecting an inventory

Run the source mapping workflow to build the checklist and context map:

```text
/understand /path/to/source --map
```

To refresh only the checklist from a RAPTOR command session, use the
checklist builder with the source root and the existing run directory:

```bash
libexec/raptor-build-checklist /path/to/source /path/to/run
libexec/raptor-coverage-summary /path/to/run --gaps
```

The inventory's `limitations` list reports reduced support. File entries
also carry an `extraction` status describing the backend, parse errors and
failed extraction phases. Read checklists through RAPTOR's reader so the
same inspection works with both compact and sharded inventories:

```python
from core.inventory import read_checklist

checklist = read_checklist("/path/to/run")
for limitation in checklist.get("limitations", []):
    print(limitation)
for file in checklist.get("files", []):
    print(file["path"], file.get("language"), file.get("extraction", {}))
```

Use the item's recorded name when marking it. Same-named declarations in
different scopes can have qualified identities such as `a::Api` and
`b::Api`; these represent independent review targets. Structured mark files
keep the file and item names separate:

```json
[
  {"file": "src/ffi.rs", "item": "a::Api"},
  {"file": "src/ffi.rs", "item": "b::Api"}
]
```

Map-phase examination is recorded with `--map-grade`. Examining an item
while mapping does not count as rendering a reviewed verdict for it.

## Interpreting analysis results

A call graph records the calls the extractor can represent. Missing or
error-recovered parsers contribute uncertainty rather than proving an
absence of calls. Dynamic
dispatch, non-trivial receiver expressions and files containing several
namespaces can exceed that representation. Multi-namespace identity is
particularly important when matching a graph symbol to its source item.

RAPTOR does not perform compiler-level macro or template expansion.
Unexpanded Rust macro invocations and unmodelled macro/linkage attributes
contribute uncertainty: an absent direct
edge cannot establish that the macro never calls a target. Procedural
macros, generated code and build-specific source need separate inspection.
Likewise, languages with conservative entry-point models must not be
treated as proving a function unreachable merely because no path was found.

Scanner support is independent of inventory support. A scanner can combine
language families intentionally, such as JavaScript with TypeScript or Java
with Kotlin, or support only a subset of the inventoried languages. Check
the selected scanner's availability and analysis output rather than
assuming a named inventory item was inspected by every scanner.

Coverage measures recorded work against the extracted inventory and its
configured review kinds. It cannot certify that extraction found every
construct, that all runtime call targets were resolved, or that reviewed
code has no vulnerabilities. Investigate reported extraction limitations
and unnamed residual spans before treating a coverage percentage as a
complete picture of the source.
