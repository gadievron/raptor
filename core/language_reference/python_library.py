"""Reviewed Python 3 reading; never target-source or vulnerability evidence."""

from .resolver import ReferenceEntry

PACK_VERSION = "python-library-2"

ENTRIES = (
    ReferenceEntry(
        "python.string-composition", 1, "python", ("python3",),
        "Python string concatenation and formatted strings",
        ("string", "concatenation", "f-strings", "interpolation", "formatting"),
        "String construction does not provide escaping for a consuming language.",
        "Concatenation and formatted strings construct text. They do not bind SQL "
        "parameters or establish that inserted text is valid SQL syntax or safe data.",
        ("A constructed string is not inherently a vulnerability: trace its inputs and consumer.",
         "Constant-only SQL construction is distinct from insertion of untrusted text."),
        ("Python version", "actual string inputs", "consumer and its parameter binding contract"),
        ("https://docs.python.org/3/reference/lexical_analysis.html#f-strings",),
    ),
    ReferenceEntry(
        "python.sqlite3-parameters", 1, "python", ("python3",),
        "SQLite SQL injection and parameterized queries",
        ("sqlite3", "cursor", "execute", "SQL", "injection", "parameters", "placeholders"),
        "Separate SQL structure from values supplied through DB-API placeholders.",
        "sqlite3.Cursor.execute(sql, parameters) executes one SQL statement. Use "
        "question-mark or named placeholders in SQL and supply their values separately "
        "through the parameters argument. Concatenating or interpolating untrusted text "
        "into SQL instead makes that text part of the statement. Placeholders bind "
        "values, not SQL identifiers, keywords or sort directions; dynamic SQL structure "
        "needs a separately justified selection policy.",
        ("This describes the standard sqlite3 API, not proof that a target object is that API.",
         "Inspect actual query construction, argument binding and attacker control.",
         "Parameter binding does not by itself establish authorisation or safe database paths."),
        ("Python/sqlite3 version", "actual callable identity", "query and parameter arguments",
         "which inputs the caller controls"),
        ("https://docs.python.org/3/library/sqlite3.html#sqlite3.Cursor.execute",
         "https://docs.python.org/3/library/sqlite3.html#how-to-use-placeholders-to-bind-values-in-sql-queries"),
        ("python.string-composition",),
    ),
    ReferenceEntry(
        "python.pathlib-joining", 1, "python", ("python3",),
        "Pathlib path joining and traversal",
        ("pathlib", "Path", "traversal", "join", "absolute", "directory", "containment"),
        "Path joining does not enforce containment in a trusted directory.",
        "The pathlib slash operator joins path segments; an absolute segment can "
        "discard earlier segments according to the path flavour. Parent components "
        "are not removed by lexical joining. Neither joining nor is_file() establishes "
        "that the resulting path remains under a chosen root. Resolving a path can "
        "follow symlinks and remove parent components, but a prior check alone does "
        "not make a later filesystem operation race-free.",
        ("Windows and POSIX absolute/rooted path semantics differ.",
         "This is reference context, not proof of a traversable target or readable file.",
         "Check input restrictions, filesystem permissions and the actual open operation."),
        ("path flavour", "actual input segments", "symlink and concurrency assumptions",
         "filesystem operation and permissions"),
        ("https://docs.python.org/3/library/pathlib.html#operators",
         "https://docs.python.org/3/library/pathlib.html#pathlib.Path.resolve"),
    ),
)
