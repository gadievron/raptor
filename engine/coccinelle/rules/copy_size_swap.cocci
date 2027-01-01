// copy_size_swap.cocci — Detect strncpy/memcpy where the size argument
// uses sizeof the SOURCE instead of the DESTINATION.
//
// The classic mistake:
//   strncpy(dst, src, sizeof(src))   // should be sizeof(dst)
//   memcpy(dst, src, sizeof(src))    // should be sizeof(dst)
//
// When dst is smaller than src, this overflows dst. When dst is larger
// than src, the size is correct but may leave dst partially uninitialised.
//
// Scope: only matches where dst and src are distinct named identifiers
// and the sizeof argument names the source. Pointer-typed sizeof (which
// returns pointer size, not buffer size) is a separate bug class.
//
// CWE-120: Buffer Copy without Checking Size of Input
// CWE-805: Buffer Access with Incorrect Length Value
// @role: detection
// raptor: confirm-only

// strncpy(dst, src, sizeof(src)) — should be sizeof(dst)
@strncpy_sizeof_src@
identifier DST, SRC;
position p;
@@

* strncpy@p(DST, SRC, sizeof(SRC))

@script:python@
p << strncpy_sizeof_src.p;
DST << strncpy_sizeof_src.DST;
SRC << strncpy_sizeof_src.SRC;
@@

import json, sys
for _p in p:
    _m = {"file": _p.file, "line": int(_p.line), "col": int(_p.column),
          "line_end": int(_p.line_end), "col_end": int(_p.column_end),
          "rule": "copy_size_swap",
          "message": "Candidate: strncpy size argument uses sizeof(%s) (source) instead of sizeof(%s) (destination) — review buffer extents (CWE-120)" % (SRC, DST)}
    sys.stderr.write("COCCIRESULT:" + json.dumps(_m) + "\n")

// memcpy(dst, src, sizeof(src)) — should be sizeof(dst)
@memcpy_sizeof_src@
identifier DST, SRC;
position p;
@@

* memcpy@p(DST, SRC, sizeof(SRC))

@script:python@
p << memcpy_sizeof_src.p;
DST << memcpy_sizeof_src.DST;
SRC << memcpy_sizeof_src.SRC;
@@

import json, sys
for _p in p:
    _m = {"file": _p.file, "line": int(_p.line), "col": int(_p.column),
          "line_end": int(_p.line_end), "col_end": int(_p.column_end),
          "rule": "copy_size_swap",
          "message": "Candidate: memcpy size argument uses sizeof(%s) (source) instead of sizeof(%s) (destination) — review buffer extents (CWE-120)" % (SRC, DST)}
    sys.stderr.write("COCCIRESULT:" + json.dumps(_m) + "\n")

// memmove(dst, src, sizeof(src)) — same pattern
@memmove_sizeof_src@
identifier DST, SRC;
position p;
@@

* memmove@p(DST, SRC, sizeof(SRC))

@script:python@
p << memmove_sizeof_src.p;
DST << memmove_sizeof_src.DST;
SRC << memmove_sizeof_src.SRC;
@@

import json, sys
for _p in p:
    _m = {"file": _p.file, "line": int(_p.line), "col": int(_p.column),
          "line_end": int(_p.line_end), "col_end": int(_p.column_end),
          "rule": "copy_size_swap",
          "message": "Candidate: memmove size argument uses sizeof(%s) (source) instead of sizeof(%s) (destination) — review buffer extents (CWE-120)" % (SRC, DST)}
    sys.stderr.write("COCCIRESULT:" + json.dumps(_m) + "\n")

// strncpy(dst, src, sizeof(*src)) — pointer sizeof, always wrong
@strncpy_sizeof_deref_src@
identifier DST;
expression SRC;
position p;
@@

* strncpy@p(DST, SRC, sizeof(*SRC))

@script:python@
p << strncpy_sizeof_deref_src.p;
DST << strncpy_sizeof_deref_src.DST;
SRC << strncpy_sizeof_deref_src.SRC;
@@

import json, sys
for _p in p:
    _m = {"file": _p.file, "line": int(_p.line), "col": int(_p.column),
          "line_end": int(_p.line_end), "col_end": int(_p.column_end),
          "rule": "copy_size_swap",
          "message": "Candidate: strncpy size argument uses sizeof(*%s) (source pointee) instead of sizeof(%s) (destination) — review buffer extents (CWE-120)" % (SRC, DST)}
    sys.stderr.write("COCCIRESULT:" + json.dumps(_m) + "\n")
