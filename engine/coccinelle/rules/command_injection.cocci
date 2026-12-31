// command_injection.cocci — Detect non-literal arguments to shell-
// executing functions.
//
// The pattern: system(), popen() or wordexp() is called with a
// variable (non-constant) command string.  An attacker who controls
// the command argument can execute arbitrary programs.
//
// The rule uses the same position-exclusion strategy as
// format_string.cocci: first match all calls where the command
// argument IS provably not attacker-controlled (safe), then match
// all calls where it is any expression at a position NOT in a safe
// set.  Safe shapes:
// - a string constant ("ls -l");
// - a ternary whose BOTH arms are string constants;
// - a local variable assigned a string constant or a literals-only
//   ternary and not reassigned before the call (dominating-path
//   semantics — a conditional reassignment leaves a clean path);
// - a (possibly static) const char pointer/array declared with a
//   string-constant initialiser anywhere in the translation unit.
//
// Known limitations:
// - Wrapper functions that accept a command string and forward it to
//   system() will be flagged on the inner call.  The bug is at the
//   wrapper's call site.
// - The constant-declaration safe shape binds by identifier NAME at
//   ANY scope; see format_string.cocci for the scoping trade-off.
// - snprintf(cmd, ...); system(cmd); is flagged (cmd is not a
//   literal).  This is correct — the command was built at runtime,
//   possibly from attacker-controlled components.
// - exec-family functions (execl, execlp, execvp, execve) take the
//   program as the first argument but do not invoke a shell, so the
//   injection surface is the PATH lookup (execlp/execvp) or the
//   argument vector, not shell metacharacter expansion.  They are
//   excluded from this rule to avoid false positives on programs
//   that correctly avoid the shell.
//
// Covers CWE-78 (Improper Neutralization of Special Elements used
// in an OS Command).
// Non-literal syntax alone does not establish attacker control;
// review the command's provenance and input sources before
// confirming CWE-78.
// @role: detection
// raptor: confirm-only

// ---------------------------------------------------------------
// Constant declarations visible file-wide
// ---------------------------------------------------------------
@safe_global@
identifier cmd;
constant char [] C;
@@

(
static const char *cmd = C;
|
const char *cmd = C;
|
static char *cmd = C;
|
static const char cmd[] = C;
|
const char cmd[] = C;
|
static char cmd[] = C;
)

// ---------------------------------------------------------------
// system(command) — command is the first argument
// ---------------------------------------------------------------

@safe_system@
constant char [] CMD, CMD2;
expression COND;
position p;
@@

\(system@p\|popen@p\|wordexp@p\)(\(CMD\|COND ? CMD : CMD2\|(COND ? CMD : CMD2)\), ...)

@safe_local_system@
identifier cmd;
constant char [] C, C2;
expression E1, COND;
position p;
@@

  cmd = \(C\|COND ? C : C2\|(COND ? C : C2)\)
  ... when != cmd = E1
      when != &cmd
(
  system@p(cmd)
|
  popen@p(cmd, ...)
|
  wordexp@p(cmd, ...)
)

@safe_global_system@
identifier safe_global.cmd;
expression E1;
position p;
@@

  ... when != cmd = E1
      when != &cmd
(
  system@p(cmd)
|
  popen@p(cmd, ...)
|
  wordexp@p(cmd, ...)
)

@bug_system@
expression E;
position p != {safe_system.p, safe_local_system.p, safe_global_system.p};
@@

(
* system@p(E)
|
* popen@p(E, ...)
|
* wordexp@p(E, ...)
)

@script:python@
p << bug_system.p;
E << bug_system.E;
@@

import json, sys
for _p in p:
    _m = {"file": _p.file, "line": int(_p.line), "col": int(_p.column),
          "line_end": int(_p.line_end), "col_end": int(_p.column_end),
          "rule": "command_injection",
          "message": "Non-literal command '%s' passed to shell-executing function — review command provenance and input sources for possible attacker control (CWE-78)" % E}
    sys.stderr.write("COCCIRESULT:" + json.dumps(_m) + "\n")
