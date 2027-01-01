// strcpy_fixed_buffer.cocci — strcpy/strcat/gets/sprintf into a fixed-size
// stack or static buffer without bounds checking.
//
// The pattern: a copy function writes an unbounded source into a
// destination declared as a fixed-size char array. The copy length
// is controlled by the source, which may exceed the buffer size.
//
// Safe exclusions (via position set):
// - Destination was validated (strlen/sizeof check on src before copy).
// - Source is a string literal shorter than the buffer (compile-time safe).
// - strncpy/snprintf is used instead (bounded copy).
//
// Covers CWE-121 (Stack-based Buffer Overflow) and
//        CWE-120 (Buffer Copy without Checking Size of Input).
// @role: detection
// A match is a candidate for review, not proof of exploitability.
// raptor: confirm-only

// ---------------------------------------------------------------
// Match strcpy/strcat into a fixed-size char array
// ---------------------------------------------------------------

@fixed_buf_copy exists@
identifier BUF;
expression SRC;
position p;
type T;
@@

(
  T BUF[...];
  ... when != strncpy(BUF, ...)
      when != snprintf(BUF, ...)
      when != strlcpy(BUF, ...)
      when != if (\(strlen(SRC) < sizeof(BUF)\|strlen(SRC) <= sizeof(BUF) - 1\|strlen(SRC) + 1 <= sizeof(BUF)\)) { ... }
(
  strcpy@p(BUF, SRC)
|
  strcat@p(BUF, SRC)
|
  sprintf@p(BUF, SRC, ...)
)
)

@safe_literal@
identifier BUF;
constant char [] LIT;
position p;
type T;
@@

(
  T BUF[...];
  ...
  strcpy@p(BUF, LIT)
|
  T BUF[...];
  ...
  strcat@p(BUF, LIT)
)

@bug@
position p != safe_literal.p;
identifier fixed_buf_copy.BUF;
expression fixed_buf_copy.SRC;
@@

(
* strcpy@p(BUF, SRC)
|
* strcat@p(BUF, SRC)
|
* sprintf@p(BUF, SRC, ...)
)

@script:python@
p << bug.p;
@@

import json, sys
for _p in p:
    _m = {"file": _p.file, "line": int(_p.line), "col": int(_p.column),
          "line_end": int(_p.line_end), "col_end": int(_p.column_end),
          "rule": "strcpy_fixed_buffer",
          "message": "Unbounded copy into fixed-size buffer — source length may exceed buffer capacity (CWE-121)"}
    sys.stderr.write("COCCIRESULT:" + json.dumps(_m) + "\n")

// ---------------------------------------------------------------
// Match gets() — always unsafe regardless of destination type
// ---------------------------------------------------------------

@gets_call@
expression DST;
position p;
@@

* gets@p(DST)

@script:python@
p << gets_call.p;
@@

import json, sys
for _p in p:
    _m = {"file": _p.file, "line": int(_p.line), "col": int(_p.column),
          "line_end": int(_p.line_end), "col_end": int(_p.column_end),
          "rule": "strcpy_fixed_buffer",
          "message": "gets() reads unbounded input — always a buffer overflow risk (CWE-120)"}
    sys.stderr.write("COCCIRESULT:" + json.dumps(_m) + "\n")
