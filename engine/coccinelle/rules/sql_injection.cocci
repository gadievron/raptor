// sql_injection.cocci — Detect non-literal SQL arguments to database
// execution functions.
//
// The pattern: sqlite3_exec(), sqlite3_prepare(), mysql_query(),
// PQexec() or related functions are called with a variable
// (non-constant) SQL string.  An attacker who controls the SQL
// argument can read, modify or delete arbitrary data, or in some
// engines execute OS commands via extension loading.
//
// The rule uses the same position-exclusion strategy as
// command_injection.cocci: first match all calls where the SQL
// argument IS provably not attacker-controlled (safe), then match
// all calls where it is any expression at a position NOT in a safe
// set.  Safe shapes:
// - a string constant ("SELECT 1");
// - a ternary whose BOTH arms are string constants;
// - a local variable assigned a string constant or a literals-only
//   ternary and not reassigned before the call;
// - a (possibly static) const char pointer/array declared with a
//   string-constant initialiser anywhere in the translation unit.
//
// Known limitations:
// - snprintf(sql, ...); sqlite3_exec(db, sql, ...) is flagged (sql
//   is not a literal).  This is correct — the query was built at
//   runtime, possibly from attacker-controlled components.
// - Wrapper functions that accept a SQL string and forward it to
//   the DB API will be flagged on the inner call.
// - The constant-declaration safe shape binds by identifier NAME at
//   ANY scope; see format_string.cocci for the scoping trade-off.
//
// Covers CWE-89 (Improper Neutralization of Special Elements used
// in an SQL Command).
// Non-literal syntax alone does not establish attacker control;
// review the SQL's provenance and input sources before confirming
// CWE-89.
// @role: detection
// raptor: confirm-only

// ---------------------------------------------------------------
// Constant declarations visible file-wide
// ---------------------------------------------------------------
@safe_global@
identifier sql;
constant char [] C;
@@

(
static const char *sql = C;
|
const char *sql = C;
|
static char *sql = C;
|
static const char sql[] = C;
|
const char sql[] = C;
|
static char sql[] = C;
)

// ---------------------------------------------------------------
// All target functions take the SQL string as the SECOND argument.
//   sqlite3_exec(db, sql, callback, arg, errmsg)
//   sqlite3_prepare(db, sql, nbytes, stmt, tail)
//   sqlite3_prepare_v2(db, sql, nbytes, stmt, tail)
//   sqlite3_prepare_v3(db, sql, nbytes, flags, stmt, tail)
//   sqlite3_prepare16(db, sql, nbytes, stmt, tail)
//   sqlite3_prepare16_v2(db, sql, nbytes, stmt, tail)
//   sqlite3_prepare16_v3(db, sql, nbytes, flags, stmt, tail)
//   mysql_query(conn, sql)
//   mysql_real_query(conn, sql, len)
//   PQexec(conn, sql)
//   PQexecParams(conn, sql, ...)
// ---------------------------------------------------------------

@safe_direct@
constant char [] SQL, SQL2;
expression ARG1, COND;
position p;
@@

\(sqlite3_exec@p\|sqlite3_prepare@p\|sqlite3_prepare_v2@p\|sqlite3_prepare_v3@p\|sqlite3_prepare16@p\|sqlite3_prepare16_v2@p\|sqlite3_prepare16_v3@p\|mysql_query@p\|mysql_real_query@p\|PQexec@p\|PQexecParams@p\)(ARG1, \(SQL\|COND ? SQL : SQL2\|(COND ? SQL : SQL2)\), ...)

@safe_local@
identifier sql;
constant char [] C, C2;
expression E1, ARG1, COND;
position p;
@@

  sql = \(C\|COND ? C : C2\|(COND ? C : C2)\)
  ... when != sql = E1
      when != &sql
(
  sqlite3_exec@p(ARG1, sql, ...)
|
  sqlite3_prepare@p(ARG1, sql, ...)
|
  sqlite3_prepare_v2@p(ARG1, sql, ...)
|
  sqlite3_prepare_v3@p(ARG1, sql, ...)
|
  sqlite3_prepare16@p(ARG1, sql, ...)
|
  sqlite3_prepare16_v2@p(ARG1, sql, ...)
|
  sqlite3_prepare16_v3@p(ARG1, sql, ...)
|
  mysql_query@p(ARG1, sql, ...)
|
  mysql_real_query@p(ARG1, sql, ...)
|
  PQexec@p(ARG1, sql, ...)
|
  PQexecParams@p(ARG1, sql, ...)
)

@safe_global_ref@
identifier safe_global.sql;
expression E1, ARG1;
position p;
@@

  ... when != sql = E1
      when != &sql
(
  sqlite3_exec@p(ARG1, sql, ...)
|
  sqlite3_prepare@p(ARG1, sql, ...)
|
  sqlite3_prepare_v2@p(ARG1, sql, ...)
|
  sqlite3_prepare_v3@p(ARG1, sql, ...)
|
  sqlite3_prepare16@p(ARG1, sql, ...)
|
  sqlite3_prepare16_v2@p(ARG1, sql, ...)
|
  sqlite3_prepare16_v3@p(ARG1, sql, ...)
|
  mysql_query@p(ARG1, sql, ...)
|
  mysql_real_query@p(ARG1, sql, ...)
|
  PQexec@p(ARG1, sql, ...)
|
  PQexecParams@p(ARG1, sql, ...)
)

@bug@
expression E, ARG1;
position p != {safe_direct.p, safe_local.p, safe_global_ref.p};
@@

(
* sqlite3_exec@p(ARG1, E, ...)
|
* sqlite3_prepare@p(ARG1, E, ...)
|
* sqlite3_prepare_v2@p(ARG1, E, ...)
|
* sqlite3_prepare_v3@p(ARG1, E, ...)
|
* sqlite3_prepare16@p(ARG1, E, ...)
|
* sqlite3_prepare16_v2@p(ARG1, E, ...)
|
* sqlite3_prepare16_v3@p(ARG1, E, ...)
|
* mysql_query@p(ARG1, E, ...)
|
* mysql_real_query@p(ARG1, E, ...)
|
* PQexec@p(ARG1, E, ...)
|
* PQexecParams@p(ARG1, E, ...)
)

@script:python@
p << bug.p;
E << bug.E;
@@

import json, sys
for _p in p:
    _m = {"file": _p.file, "line": int(_p.line), "col": int(_p.column),
          "line_end": int(_p.line_end), "col_end": int(_p.column_end),
          "rule": "sql_injection",
          "message": "Non-literal SQL '%s' passed to database execution function — review SQL provenance and input sources for possible attacker control (CWE-89)" % E}
    sys.stderr.write("COCCIRESULT:" + json.dumps(_m) + "\n")
