#!/usr/bin/env python3
"""Persistent sandbox host — RPC daemon (inherited-fd transport).

Runs INSIDE the sandbox as the argv sandbox_run sees. The RPC
endpoints are two pipe fds the parent created and passed across the
sandbox spawn (``pass_fds``); their numbers arrive on argv
(``--rpc-in-fd N`` parent→daemon, ``--rpc-out-fd M`` daemon→parent).
The daemon opens nothing by path — no rendezvous name exists in any
filesystem for a hostile target to squat, replace, or open.

Pipes instead of AF_UNIX sockets because seccomp:full (which
matches parse_result's target posture for env parity) blocks
``socket()``. The seccomp filter is a blocklist that leaves
``pipe``/``pipe2`` alone, and at daemon runtime the channel needs
only ``read()``/``write()``/``close()``, which pass the filter.
Pipes instead of the daemon's own stdin/stdout because
``core.sandbox.run`` blocks the caller, captures stdout itself,
and doesn't expose a caller-provided stdout fd.

Immediately after argv parsing the daemon re-arms FD_CLOEXEC on
both RPC fds: CLOEXEC was cleared only so they survive the daemon's
own exec chain. Targets the daemon later spawns must never inherit
the channel — a target holding the write end could forge verdict
frames, and one holding the read end could steal parent requests.
(The subprocess module's default ``close_fds=True`` already keeps
them out of spawned targets; the CLOEXEC re-arm covers any exec
that bypasses subprocess.)

Protocol — length-prefixed JSON, big-endian u32 length header:

  parent → daemon:
    {"cmd": "ping"}
    {"cmd": "spawn", "argv": [...], "stdin_hex": "", "timeout": 30.0}
    {"cmd": "probe",
     "target_argv": [...],
     "steps": [...],
     "per_recv_timeout": 3.0,
     "total_wait_seconds": 5.0,
     "flag_string": "WIN_NO_FLAG_FILE"}
    {"cmd": "conversation",
     "target_argv": [...],
     "sends": [...],
     "per_recv_timeout": 2.0,
     "total_wait_seconds": 3.0,
     "close_after": true}
    {"cmd": "close"}

  daemon → parent:
    {"ok": true, ...}
    {"ok": false, "error": "..."}

Design notes:

* NO imports from raptor-engine tree — stdlib + pwntools only.
* Step-driver logic copied from tools.py::interactive_probe. Two
  copies will converge into core/sandbox when the A/B measurement
  proves the persistent-sandbox pattern.
* The RPC fd numbers are passed as argv (``--rpc-in-fd``/
  ``--rpc-out-fd``) not discovered — the parent controls them, and
  ``pass_fds`` keeps the numbers stable across the spawn.
"""
from __future__ import annotations

import argparse
import ast
import ctypes
from contextlib import contextmanager, suppress
import errno
import json
import math
import os
import re
import select
import signal
import struct
import subprocess
import sys
import time
from typing import Any


def _log(msg: str) -> None:
    sys.stderr.write(f"[host-daemon] {msg}\n")
    sys.stderr.flush()


# prctl(2) option numbers — stable Linux ABI values.
_PR_GET_DUMPABLE = 3
_PR_SET_DUMPABLE = 4


def _set_non_dumpable() -> bool:
    """Set PR_SET_DUMPABLE=0 on this process; True on success.

    A non-dumpable process's ``/proc/<pid>/`` entries are owned by
    root, so a same-UID non-root process — in particular a target the
    daemon spawns — can no longer open ``/proc/<daemon>/fd/<n>`` to
    reopen the RPC pipe ends and forge daemon→parent frames or steal
    parent→daemon requests. CLOEXEC keeps the fds out of the target's
    fd table; this closes the /proc reopen side door (which Yama does
    NOT cover: ptrace_scope 1 restricts ATTACH-mode access, while
    /proc fd opens need only READ-mode).

    Children the daemon spawns are unaffected: execve resets the
    dumpable flag, so target crash-dumps and target /proc
    introspection keep working.
    """
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        return libc.prctl(_PR_SET_DUMPABLE, 0, 0, 0, 0) == 0
    except (OSError, AttributeError):
        return False


# Verbs that spawn or drive a target while the RPC pipe ends sit in
# this process's fd table. They are served only when the /proc
# fd-reopen hardening (PR_SET_DUMPABLE=0) actually engaged: without
# it a same-UID target can reopen /proc/<daemon>/fd/<n> and forge
# daemon→parent frames or steal parent→daemon requests — exactly the
# channel the hardening exists to close. Fail-closed, mirroring the
# parser-jail worker's Landlock-install refusal: available-but-failing
# hardening refuses service rather than degrading silently. "ping"
# (and the persistent loop's "close") stay serveable — they spawn
# nothing, so liveness checks and graceful shutdown keep working.
_DUMPABLE_GATED_VERBS = frozenset({"spawn", "probe", "conversation"})


def _dumpable_hardening_refusal(cmd: object,
                                hardened: bool) -> dict | None:
    """Typed refusal for target-spawning verbs when PR_SET_DUMPABLE=0
    failed; None when the verb may be served."""
    if hardened or cmd not in _DUMPABLE_GATED_VERBS:
        return None
    return {"ok": False,
            "error": (f"refusing {cmd!r}: prctl(PR_SET_DUMPABLE, 0) "
                      f"failed, so the RPC pipe ends remain reopenable "
                      f"by a same-UID target via /proc fd entries "
                      f"(fail-closed; ping still answers)")}


def _get_dumpable() -> int | None:
    """Return this process's PR_GET_DUMPABLE value (None if unknown)."""
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        v = libc.prctl(_PR_GET_DUMPABLE, 0, 0, 0, 0)
        return None if v < 0 else v
    except (OSError, AttributeError):
        return None


_MAX_FRAME_BYTES = 64 * 1024 * 1024


def _read_frame(fd: int) -> dict | None:
    with _channel_nonblocking(fd):
        hdr = b""
        while len(hdr) < 4:
            chunk = _channel_read(fd, 4 - len(hdr))
            if not chunk:
                if hdr:
                    raise EOFError(f"truncated RPC header: {len(hdr)} of 4 bytes")
                return None
            hdr += chunk
        (length,) = struct.unpack("!I", hdr)
        if length > _MAX_FRAME_BYTES:
            msg = f"frame too large: {length}"
            raise ValueError(msg)
        body = bytearray()
        while len(body) < length:
            chunk = _channel_read(fd, length - len(body))
            if not chunk:
                raise EOFError(
                    f"truncated RPC body: {len(body)} of {length} bytes")
            body.extend(chunk)
        frame = json.loads(body.decode("utf-8"))
        if not isinstance(frame, dict):
            raise ValueError("RPC frame must contain a JSON object")
        return frame


# Persistent transport EOF is a request-lifetime signal, not a command.
# Scope it to dispatch so direct helper calls have no ambient channel state.
_REQUEST_CHANNEL_FDS = ()
_CHANNEL_WAIT_TICK_S = 0.05
_RETAIN_REQUEST_GROUP = all(hasattr(os, name) for name in (
    "waitid", "P_PID", "WEXITED", "WNOHANG", "WNOWAIT",
    "CLD_EXITED", "CLD_KILLED", "CLD_DUMPED",
))
_REQUEST_CLEANUP_FAILED = False


class _RequestCleanupError(RuntimeError):
    """The daemon must not admit more work after uncertain target cleanup."""


class _RequestAbandoned(BaseException):
    """Control flow that crosses generic handler error wrappers into cleanup."""


@contextmanager
def _request_channel(*, in_fd=None, out_fd=None):
    global _REQUEST_CHANNEL_FDS
    previous = _REQUEST_CHANNEL_FDS
    _REQUEST_CHANNEL_FDS = tuple(fd for fd in (in_fd, out_fd) if fd is not None)
    try:
        _check_request_channel()
        yield
    finally:
        _REQUEST_CHANNEL_FDS = previous


def _check_request_channel():
    if _REQUEST_CHANNEL_FDS:
        while True:
            try:
                _target_ready((), (), 0)
                return
            except InterruptedError:
                continue


@contextmanager
def _channel_nonblocking(fd):
    blocking = None
    try:
        if _REQUEST_CHANNEL_FDS:
            blocking = os.get_blocking(fd)
            os.set_blocking(fd, False)
        yield
    finally:
        if blocking is not None:
            unwinding = sys.exc_info()[0] is not None
            try:
                os.set_blocking(fd, blocking)
            except BaseException:
                if not unwinding:
                    raise


def _channel_read(fd, size):
    while True:
        try:
            if _REQUEST_CHANNEL_FDS:
                readable, _ = _target_ready((fd,), (), 1.0)
                if not readable:
                    continue
            return os.read(fd, size)
        except BlockingIOError:
            if not _REQUEST_CHANNEL_FDS:
                raise
        except InterruptedError:
            continue


def _write_frame(fd: int, payload: dict) -> None:
    body = json.dumps(payload).encode("utf-8")
    if len(body) > _MAX_REPLY_FRAME_BYTES:
        raise ValueError(f"frame too large: {len(body)}")
    hdr = struct.pack("!I", len(body))
    # Loop the write: a frame larger than the pipe buffer may be
    # written partially, and a torn frame desyncs the whole channel.
    view = memoryview(hdr + body)
    with _channel_nonblocking(fd):
        while view:
            if _REQUEST_CHANNEL_FDS:
                try:
                    _, writable = _target_ready((), (fd,), 1.0)
                except InterruptedError:
                    continue
                if not writable:
                    continue
            try:
                n = os.write(fd, view[:65536])
            except BlockingIOError:
                if not _REQUEST_CHANNEL_FDS:
                    raise
                continue
            except InterruptedError:
                continue
            if n <= 0:
                raise OSError(errno.EIO, "RPC frame write made no progress")
            view = view[n:]


# --------------------------------------------------------------------
# Helpers copied from tools.py — kept inline so daemon has no
# dependency on raptor-engine's import path inside the sandbox.
# --------------------------------------------------------------------


# Allowlisted AST nodes for compute expressions. The compute language
# is arithmetic/bit-ops over recv-derived bindings (ints or raw bytes)
# plus the packing helpers in _SAFE_EVAL_CALLABLES — called by bare
# name only. Subscript/Slice/Index stay: slicing raw recv bytes (e.g.
# ``u64(leak[8:16])``) is part of the language. Attribute is
# deliberately ABSENT: nothing in the language needs dotted access,
# and admitting it opens ``p64.__globals__['os']``-shaped escape
# chains through an otherwise allowlisted expression.
_SAFE_EVAL_NODES = {
    "Expression", "BinOp", "UnaryOp", "Constant", "Name", "Load",
    "Add", "Sub", "Mult", "FloorDiv", "Mod", "BitAnd", "BitOr",
    "BitXor", "LShift", "RShift", "USub", "Invert",
    "Subscript", "Slice", "Index", "Call",
}
_SAFE_EVAL_CALLABLES = {"p64", "p32", "p16", "u64", "u32", "u16", "int"}

# Compute budgets. The compute language exists for exploit arithmetic
# over leaked pointers/values — 64-to-a-few-hundred-bit quantities.
# CPython's int_max_str_digits guard does NOT cover base-16 parsing,
# so a hostile target printing "0x" + megabytes of hex used to mint a
# multi-megabit binding, and LLM-authored squaring/shift chains over
# such bindings burned unbounded daemon CPU (no timeout existed).
# _INT_BIT_CEILING bounds every binding and every intermediate result
# (2**20 bits ≈ 131 KB — orders of magnitude past any legitimate
# exploit arithmetic, cheap for a single op); _MAX_HEX_DIGITS bounds
# the parse (512-bit headroom over 64-bit leaks); the per-expression
# wall-clock deadline is the belt-and-braces backstop.
_MAX_HEX_DIGITS = 128
_INT_BIT_CEILING = 1 << 20
_COMPUTE_DEADLINE_S = 2.0
# Bound parser input before it can allocate an AST. This still admits a
# ceiling-sized hexadecimal integer plus ample arithmetic syntax.
_MAX_COMPUTE_EXPR_CHARS = 1 << 20


def _cap_result(value: Any, expr: str) -> Any:
    """Enforce the magnitude budget on a compute (sub)result."""
    if isinstance(value, int) and not isinstance(value, bool):
        if value.bit_length() > _INT_BIT_CEILING:
            msg = (
                f"compute result exceeds {_INT_BIT_CEILING}-bit "
                f"budget in {expr!r}"
            )
            raise ValueError(msg)
    elif isinstance(value, (bytes, str)) and len(value) > (
            _INT_BIT_CEILING // 8):
        msg = f"compute result exceeds byte budget in {expr!r}"
        raise ValueError(msg)
    return value


def _safe_eval(expr: str, bindings: dict) -> Any:
    """Evaluate a compute expression under explicit budgets.

    A hand-rolled recursive evaluator (NOT compile+eval): every
    intermediate result is magnitude-capped as it is produced, the
    fast-blowup operators (int*int, <<) are pre-checked so the
    oversized value is never materialised, and a wall-clock deadline
    starts before parsing and is checked during validation and evaluation.
    Source admission bounds parser input; the deadline cannot interrupt the
    parser mid-call. The node/callable allowlists are unchanged.
    """
    if len(expr) > _MAX_COMPUTE_EXPR_CHARS:
        raise ValueError(
            f"compute expression exceeds {_MAX_COMPUTE_EXPR_CHARS}-character budget")
    deadline = time.monotonic() + _COMPUTE_DEADLINE_S

    def check_deadline() -> None:
        if time.monotonic() > deadline:
            raise ValueError("compute deadline exceeded")

    tree = ast.parse(expr, mode="eval")
    check_deadline()
    for node in ast.walk(tree):
        check_deadline()
        cls_name = type(node).__name__
        if cls_name not in _SAFE_EVAL_NODES:
            msg = f"disallowed node: {cls_name} in {expr!r}"
            raise ValueError(msg)
        if isinstance(node, ast.Call):
            fname = getattr(node.func, "id", None)
            if fname not in _SAFE_EVAL_CALLABLES:
                msg = f"disallowed call: {fname!r} in {expr!r}"
                raise ValueError(msg)

    def _p(n: int, sz: int) -> bytes:
        return int(n).to_bytes(sz, "little", signed=False)

    def _u(b: Any, sz: int) -> int:
        # Bytes-like only: ``bytes(<int>)`` allocates VALUE-many zero
        # bytes before the [:sz] cap ever runs, so a binding parsed
        # from hostile target output (e.g. a RAM-scale hex leak) fed
        # to u64() would attempt a giant allocation host-side. The
        # magnitude budgets all measure bit LENGTH, not allocation
        # size, so they never catch it. An int argument was never
        # meaningful anyway — bytes(n) is n zeros, so u64(<int>)
        # always decoded to 0.
        if not isinstance(b, (bytes, bytearray, memoryview)):
            msg = (
                f"u64/u32/u16 take raw recv bytes, not "
                f"{type(b).__name__}"
            )
            raise ValueError(msg)
        return int.from_bytes(bytes(b)[:sz], "little", signed=False)

    ns = {
        **bindings,
        "p64": lambda n: _p(n, 8),
        "p32": lambda n: _p(n, 4),
        "p16": lambda n: _p(n, 2),
        "u64": lambda b: _u(b, 8),
        "u32": lambda b: _u(b, 4),
        "u16": lambda b: _u(b, 2),
        "int": int,
    }

    def _ev(node: ast.AST) -> Any:
        check_deadline()
        if isinstance(node, ast.Constant):
            return _cap_result(node.value, expr)
        if isinstance(node, ast.Name):
            if node.id not in ns:
                # NameError, matching the eval-based predecessor's
                # contract: bare names resolve only against bindings +
                # helpers, never builtins.
                msg = f"name {node.id!r} is not defined in {expr!r}"
                raise NameError(msg)
            return ns[node.id]
        if isinstance(node, ast.UnaryOp):
            operand = _ev(node.operand)
            if isinstance(node.op, ast.USub):
                return _cap_result(-operand, expr)
            if isinstance(node.op, ast.Invert):
                return _cap_result(~operand, expr)
            msg = f"disallowed unary op in {expr!r}"
            raise ValueError(msg)
        if isinstance(node, ast.BinOp):
            left = _ev(node.left)
            right = _ev(node.right)
            return _cap_result(_binop(left, node.op, right), expr)
        if isinstance(node, ast.Subscript):
            value = _ev(node.value)
            sl = node.slice
            # py3.8 wrapped plain indices in ast.Index; 3.9+ inlines.
            if type(sl).__name__ == "Index":
                sl = sl.value  # type: ignore[attr-defined]
            if isinstance(sl, ast.Slice):
                lower = _ev(sl.lower) if sl.lower is not None else None
                upper = _ev(sl.upper) if sl.upper is not None else None
                step = _ev(sl.step) if sl.step is not None else None
                selection = slice(lower, upper, step)
                if isinstance(value, (bytes, str)):
                    # Normalise clipping and strides without copying the slice.
                    size = len(range(*selection.indices(len(value))))
                    if size > _INT_BIT_CEILING // 8:
                        raise ValueError(f"compute slice exceeds byte budget in {expr!r}")
                return _cap_result(value[selection], expr)
            return _cap_result(value[_ev(sl)], expr)
        if isinstance(node, ast.Call):
            fname = getattr(node.func, "id", None)
            fn = ns.get(fname)
            if not callable(fn):
                msg = f"disallowed call: {fname!r} in {expr!r}"
                raise ValueError(msg)
            args = [_ev(a) for a in node.args]
            if node.keywords:
                msg = f"keyword arguments not allowed in {expr!r}"
                raise ValueError(msg)
            if fname == "int" and args:
                # Raw receive bindings can exceed the value budget. Admit
                # conversion input before int() materialises a large result;
                # bounded slicing/unpacking of those bindings stays available.
                _cap_result(args[0], expr)
            return _cap_result(fn(*args), expr)
        msg = f"disallowed node: {type(node).__name__} in {expr!r}"
        raise ValueError(msg)

    def _binop(left: Any, op: ast.AST, right: Any) -> Any:
        both_int = (
            isinstance(left, int) and not isinstance(left, bool)
            and isinstance(right, int) and not isinstance(right, bool)
        )
        if isinstance(op, ast.Mult):
            # Pre-check: never materialise an over-budget product.
            if both_int and (
                left.bit_length() + right.bit_length()
                > _INT_BIT_CEILING + 1
            ):
                msg = f"compute product exceeds bit budget in {expr!r}"
                raise ValueError(msg)
            if isinstance(left, (bytes, str)) or isinstance(
                    right, (bytes, str)):
                seq, count = (
                    (left, right)
                    if isinstance(left, (bytes, str)) else (right, left)
                )
                if isinstance(count, int) and len(seq) * max(count, 0) \
                        > _INT_BIT_CEILING // 8:
                    msg = (
                        f"compute repetition exceeds byte budget in "
                        f"{expr!r}"
                    )
                    raise ValueError(msg)
            return left * right
        if isinstance(op, ast.LShift):
            # Pre-check: `1 << leak` with a large in-budget VALUE as
            # the shift count would materialise a gigabit int.
            if both_int and (
                right > _INT_BIT_CEILING
                or left.bit_length() + max(right, 0) > _INT_BIT_CEILING
            ):
                msg = f"compute shift exceeds bit budget in {expr!r}"
                raise ValueError(msg)
            return left << right
        if isinstance(op, ast.Add):
            matching_sequences = (
                isinstance(left, bytes) and isinstance(right, bytes)
            ) or (
                isinstance(left, str) and isinstance(right, str)
            )
            if matching_sequences and len(left) + len(right) > _INT_BIT_CEILING // 8:
                raise ValueError(f"compute concatenation exceeds byte budget in {expr!r}")
            return left + right
        if isinstance(op, ast.Sub):
            return left - right
        if isinstance(op, ast.FloorDiv):
            return left // right
        if isinstance(op, ast.Mod):
            # Field widths can expand a tiny format before result admission.
            # Keep modulo arithmetic instead of admitting sequence formatting.
            if isinstance(left, (bytes, str)):
                raise ValueError(
                    f"compute string formatting is not allowed in {expr!r}")
            return left % right
        if isinstance(op, ast.BitAnd):
            return left & right
        if isinstance(op, ast.BitOr):
            return left | right
        if isinstance(op, ast.BitXor):
            return left ^ right
        if isinstance(op, ast.RShift):
            return left >> right
        msg = f"disallowed operator {type(op).__name__} in {expr!r}"
        raise ValueError(msg)

    return _cap_result(_ev(tree.body), expr)


def _parse_bytes_to_int(raw: bytes) -> int | None:
    text = raw.decode("utf-8", errors="replace")
    m = re.search(r"0x([0-9a-fA-F]+)", text)
    if m:
        # Hex parsing is EXEMPT from CPython's int_max_str_digits
        # guard, so a hostile target printing "0x" + megabytes of hex
        # used to mint a multi-megabit int binding in one call. Budget
        # the digit count; an over-budget run is treated as no hex
        # match (never silently truncated to a wrong-but-plausible
        # value) and the decimal branch below still applies (bounded
        # by int_max_str_digits).
        # Inspect the span first: group() would copy an oversized run.
        if m.end(1) - m.start(1) <= _MAX_HEX_DIGITS:
            try:
                return int(m.group(1), 16)
            except ValueError:
                pass
    m = re.search(r"(-?\d{2,})", text)
    if m:
        # Honour the active interpreter guard before copying the substring.
        # A disabled limit stays disabled; the ASCII sign is not a digit.
        limit = sys.get_int_max_str_digits()
        start = m.start(1)
        digits = m.end(1) - start - (text[start] == "-")
        if limit and digits > limit:
            return None
        try:
            return int(m.group(1))
        except ValueError:
            pass
    return None


def _build_fmtstr_write(spec: dict, bindings: dict) -> bytes:
    raw_writes = spec.get("writes") or {}
    if not isinstance(raw_writes, dict) or not raw_writes:
        raise ValueError("writes dict required")
    # Bound raw entries before expression evaluation and formatter expansion;
    # different expressions may resolve to the same address only afterwards.
    if len(raw_writes) > _MAX_FMTSTR_WRITES:
        raise ValueError(
            f"format write count {len(raw_writes)} exceeds cap {_MAX_FMTSTR_WRITES}")
    from pwn import context, fmtstr_payload  # type: ignore[import-untyped, import-not-found]
    prev_arch = getattr(context, "arch", None)
    context.arch = "amd64"

    offset = spec.get("offset")
    if isinstance(offset, str):
        offset = _safe_eval(offset, bindings)
    offset = int(offset)  # type: ignore[arg-type]
    numbwritten = spec.get("numbwritten", 0)
    if isinstance(numbwritten, str):
        numbwritten = _safe_eval(numbwritten, bindings)
    numbwritten = int(numbwritten)
    write_size = spec.get("write_size", "short")
    if write_size not in ("byte", "short", "int"):
        msg = f"write_size invalid: {write_size!r}"
        raise ValueError(msg)
    resolved: dict[int, int] = {}
    for addr_expr, value_expr in raw_writes.items():
        resolved[int(_safe_eval(str(addr_expr), bindings))] = int(
            _safe_eval(str(value_expr), bindings)
        )
    try:
        payload = fmtstr_payload(
            offset, resolved, numbwritten=numbwritten, write_size=write_size,
        )
    finally:
        if prev_arch is not None:
            context.arch = prev_arch
    return bytes(payload)


_CANARY_ABORT_SIGNAL = b"stack smashing detected"


def _render_compose(chunks, recvs):
    """Render a stdin_conversation compose spec against prior recvs.

    Mirrors ``tools.py::_render_compose`` — chunks are either
    ``{"kind": "hex", "value": "<hex>"}`` (literal bytes) or
    ``{"kind": "recv_le64", "recv_index": N}`` (first whitespace
    token of ``recvs[N]`` parsed as a hex int, packed little-endian
    to 8 bytes). Kept here rather than reused from tools.py because
    the daemon has NO raptor-engine imports.

    Enforce the caller's per-send allowance before binary decoding.
    """
    import struct as _struct
    out = bytearray()
    packed_words: dict[int, bytes] = {}

    def check_room(size: int) -> None:
        if size > _MAX_SEND_BYTES - len(out):
            raise ValueError(f"compose output exceeds cap {_MAX_SEND_BYTES} bytes")

    for chunk in chunks:
        kind = chunk.get("kind")
        if kind == "hex":
            text = chunk["value"].replace(" ", "").replace("\n", "")
            # Admit output before either splitting or decoding. Compact only
            # valid byte-separated whitespace so decoder input stays bounded.
            hex_chars = len(text) - sum(text.count(ws) for ws in "\t\r\v\f")
            check_room((hex_chars + 1) // 2)
            parts = re.split(r"[\t\r\v\f]+", text)
            if any(len(part) % 2 for part in parts):
                raise ValueError("compose hex data must contain complete byte pairs")
            out += bytes.fromhex("".join(parts))
        elif kind == "recv_le64":
            idx = chunk["recv_index"]
            if idx >= len(recvs):
                msg = (
                    f"recv_le64 references recv_index={idx} but only "
                    f"{len(recvs)} recv(s) available"
                )
                raise IndexError(msg)
            check_room(8)
            # Validate list indexing even on a cache hit (0.0 must not act
            # like index 0). Receives stay immutable during this render.
            received = recvs[idx]
            word_index = idx if idx >= 0 else len(recvs) + idx
            packed = packed_words.get(word_index)
            if packed is not None:
                out += packed
                continue
            raw = received.decode("utf-8", errors="replace")
            word_match = re.search(r"\S+", raw)
            tok = word_match.group(0) if word_match is not None else ""
            negative = tok.startswith("-")
            if tok[:1] in ("+", "-"):
                tok = tok[1:]
            if (len(tok) >= 2 and tok[1] in ("x", "X")
                    and tok[0].isdecimal() and int(tok[0]) == 0):
                tok = tok[2:]
                if tok.startswith("_"):
                    tok = tok[1:]
            if not tok:
                msg = f"recv_le64: recvs[{idx}] is empty after tokenization"
                raise ValueError(msg)
            # Budget the parse the way _parse_bytes_to_int does: hex
            # is EXEMPT from CPython's int_max_str_digits guard and
            # the token can be as long as the capture cap, so a
            # hostile target minting megabytes of hex used to cost a
            # multi-megabit int materialisation per chunk before the
            # 64-bit mask discarded it. Only 64 bits survive the LE64
            # pack, and 16 hex digits carry exactly those bits.
            # Retain int()'s sign, prefix, separator and decimal-digit
            # syntax. Separate underscore checks avoid repeated regex
            # groups on a large token; malformed prefixes still refuse.
            if (tok.startswith("_") or tok.endswith("_") or "__" in tok
                    or re.fullmatch(r"[\da-fA-F_]+", tok) is None):
                msg = (f"recv_le64: recvs[{idx}] first token is not "
                       f"a hex integer")
                raise ValueError(msg)
            # With only single separators, 31 trailing characters contain
            # the last 16 digits. Never normalise or parse the whole token.
            value = int(tok[-31:].replace("_", "")[-16:], 16)
            packed = _struct.pack("<Q", (-value if negative else value) & 0xFFFFFFFFFFFFFFFF)
            packed_words[word_index] = packed
            out += packed
        else:
            msg = f"unknown compose chunk kind: {kind!r}"
            raise ValueError(msg)
    return bytes(out)


def _target_ready(readers, writers, remaining):
    """Poll owned target pipes without select()'s descriptor-number limit.

    This daemon is shipped as a standalone script inside the sandbox, so
    it cannot import the parent's package-level readiness helper.
    """
    masks = {fd: select.POLLIN for fd in readers}
    for fd in writers:
        masks[fd] = masks.get(fd, 0) | select.POLLOUT
    for fd in _REQUEST_CHANNEL_FDS:
        # Zero-interest polling need not report a closed local descriptor.
        # Validate it before relying on terminal events from a live endpoint.
        try:
            os.fstat(fd)
        except OSError as exc:
            if exc.errno == errno.EBADF:
                raise _RequestAbandoned("RPC channel descriptor closed") from exc
            raise
        # Watch only terminal state. Readable queued request bytes are not
        # cancellation and must remain untouched for the next dispatch.
        masks.setdefault(fd, 0)
    if not masks:
        return [], []
    poller = select.poll()
    for fd, mask in masks.items():
        poller.register(fd, mask)
    milliseconds = max(0, math.ceil(min(remaining, 2147483.647) * 1000))
    events = dict(poller.poll(milliseconds))
    terminal = select.POLLHUP | select.POLLERR | select.POLLNVAL
    if any(events.get(fd, 0) & terminal for fd in _REQUEST_CHANNEL_FDS):
        raise _RequestAbandoned("RPC owner disconnected")
    return ([fd for fd in readers if events.get(fd, 0) & (select.POLLIN | terminal)],
            [fd for fd in writers if events.get(fd, 0) & (select.POLLOUT | terminal)])


def _target_read(fd, size):
    try:
        return os.read(fd, size)
    except (BlockingIOError, InterruptedError):
        return None


class _StepStderr:
    """Bounded stderr retained across interactive sends and receives.

    Draining stderr is necessary even when the current step wants only
    stdout: a child may fill stderr before reading stdin or replying.
    The final communication consumes this prefix and its loss flag once.
    """

    def __init__(self, proc):
        stream = proc.stderr
        self.fd = stream.fileno() if stream is not None and not stream.closed else None
        self.data = bytearray()
        self.truncated = False
        if self.fd is not None:
            os.set_blocking(self.fd, False)

    def drain(self):
        chunk = _target_read(self.fd, 65536)
        if chunk is None:
            return
        if not chunk:
            self.fd = None
            return
        room = max(0, _MAX_CAPTURE_BYTES - len(self.data))
        self.data.extend(chunk[:room])
        self.truncated |= len(chunk) > room


def _step_stderr(proc):
    state = getattr(proc, "_daemon_step_stderr", None)
    if state is None:
        state = _StepStderr(proc)
        proc._daemon_step_stderr = state
    return state


def _recv_until(proc, terminator, per_recv_timeout: float,
                max_bytes: int | None = None,
                pushback: bytearray | None = None) -> bytes:
    """Bounded step-recv; retains at most ``max_bytes`` (default
    ``_MAX_CAPTURE_BYTES``). Reading stops at the cap — unread bytes
    stay in the pipe for the end-of-request drain, which discards
    them (bounded) and reports the truncation.

    ``pushback``: stdout bytes ``_send_capped`` drained while a send
    was in flight. They are consumed FIRST (they arrived before
    anything still in the pipe); the unconsumed remainder is left in
    the bytearray for the next step or the end-of-request drain."""
    _check_request_channel()
    cap = _MAX_CAPTURE_BYTES if max_bytes is None else max(max_bytes, 0)
    deadline = time.monotonic() + per_recv_timeout
    buf = bytearray()
    fd = proc.stdout.fileno()
    os.set_blocking(fd, False)
    stderr = _step_stderr(proc)

    def _read_bounded(max_chunk: int) -> bytes | None:
        if pushback:
            chunk = bytes(pushback[:max_chunk])
            del pushback[:max_chunk]
            return chunk
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            readers = [fd] + ([stderr.fd] if stderr.fd is not None else [])
            try:
                ready, _ = _target_ready(readers, [], remaining)
            except InterruptedError:
                continue
            if stderr.fd in ready:
                stderr.drain()
            if fd in ready:
                chunk = _target_read(fd, max_chunk)
                if chunk is not None:
                    return chunk

    if isinstance(terminator, int):
        want = min(terminator, cap)
        while len(buf) < want:
            chunk = _read_bounded(want - len(buf))
            if chunk is None or not chunk:
                break
            buf.extend(chunk)
        return bytes(buf)
    if terminator == "newline":
        while len(buf) < cap:
            chunk = _read_bounded(min(4096, cap - len(buf)))
            if chunk is None or not chunk:
                break
            buf.extend(chunk)
            # Earlier chunks contained no newline. Search only new bytes,
            # retaining the existing whole-chunk receive semantics.
            if b"\n" in chunk:
                break
        return bytes(buf)
    while len(buf) < cap:
        chunk = _read_bounded(min(4096, cap - len(buf)))
        if chunk is None or not chunk:
            break
        buf.extend(chunk)
    return bytes(buf)


def _request_returncode(proc: subprocess.Popen) -> int | None:
    """Read the observed status without pretending the leader was reaped."""
    observed = getattr(proc, "_request_exit_status", None)
    return observed if isinstance(observed, int) else proc.returncode


def _wait_request_exit(proc: subprocess.Popen, timeout: float) -> int:
    """Observe request exit while retaining its group leader for retirement.

    Request targets have one reaper: _kill_request_group. WNOWAIT keeps an
    exited leader's number allocated until that owner signals the group.
    Plain Popen callers and platforms without WNOWAIT retain their existing
    wait behaviour; no retained-group guarantee is made on that fallback.
    """
    deadline = time.monotonic() + timeout
    if not getattr(proc, "_retain_request_group", False):
        if not _REQUEST_CHANNEL_FDS:
            return proc.wait(timeout=timeout)
        while True:
            _check_request_channel()
            remaining = max(deadline - time.monotonic(), 0)
            try:
                return proc.wait(timeout=min(remaining, _CHANNEL_WAIT_TICK_S))
            except subprocess.TimeoutExpired:
                if time.monotonic() >= deadline:
                    raise
    delay = 0.0005
    while True:
        _check_request_channel()
        if proc.returncode is not None:
            return proc.returncode  # Already retired by timeout cleanup.
        try:
            status = os.waitid(
                os.P_PID, proc.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT,
            )
        except InterruptedError:
            status = None
        except ChildProcessError as error:
            raise RuntimeError("request target reaped before group retirement") from error
        if status is not None and status.si_pid:
            if status.si_code == os.CLD_EXITED:
                code = status.si_status
            elif status.si_code in (os.CLD_KILLED, os.CLD_DUMPED):
                code = -status.si_status
            else:
                raise RuntimeError("unexpected request target wait status")
            setattr(proc, "_request_exit_status", code)
            return code
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise subprocess.TimeoutExpired(proc.args, timeout)
        time.sleep(min(delay, remaining, _CHANNEL_WAIT_TICK_S))
        delay = min(delay * 2, _CHANNEL_WAIT_TICK_S)


def _communicate_capped(
    proc: subprocess.Popen,
    stdin_bytes: bytes,
    timeout: float,
    *,
    stdout_cap: int | None = None,
    stderr_cap: int | None = None,
) -> tuple[bytes, bytes, bool, bool]:
    """Bounded ``Popen.communicate`` stand-in.

    Streams the child's stdout/stderr off the raw fds, retaining at
    most ``*_cap`` bytes per stream (default ``_MAX_CAPTURE_BYTES``).
    Bytes beyond a cap are still read — the child never blocks on a
    full pipe — but discarded, and the per-stream truncated flag
    reports the loss. ``communicate()`` had no ceiling: a target
    could grow the daemon's buffers (and, hex-doubled, the reply
    frame) without bound.

    Returns ``(stdout, stderr, stdout_truncated, stderr_truncated)``.
    Raises ``subprocess.TimeoutExpired`` at the deadline with the
    capped buffers attached as ``output``/``stderr`` and the flags as
    ``stdout_truncated``/``stderr_truncated`` attributes.
    """
    _check_request_channel()
    if stdout_cap is None:
        stdout_cap = _MAX_CAPTURE_BYTES
    if stderr_cap is None:
        stderr_cap = _MAX_CAPTURE_BYTES
    deadline = time.monotonic() + timeout
    out_fd = err_fd = None
    if proc.stdout is not None and not proc.stdout.closed:
        out_fd = proc.stdout.fileno()
    if proc.stderr is not None and not proc.stderr.closed:
        err_fd = proc.stderr.fileno()
    bufs: dict[int, bytearray] = {}
    caps: dict[int, int] = {}
    trunc: dict[int, bool] = {}
    for fd, cap in ((out_fd, stdout_cap), (err_fd, stderr_cap)):
        if fd is not None:
            bufs[fd] = bytearray()
            caps[fd] = max(cap, 0)
            trunc[fd] = False
    step_stderr = getattr(proc, "_daemon_step_stderr", None)
    if step_stderr is not None and err_fd is not None:
        prefix = bytes(step_stderr.data)
        bufs[err_fd].extend(prefix[:caps[err_fd]])
        trunc[err_fd] = step_stderr.truncated or len(prefix) > caps[err_fd]
        step_stderr.data.clear()
        step_stderr.truncated = False
    pending = set(bufs)
    if step_stderr is not None and step_stderr.fd is None:
        pending.discard(err_fd)
    for fd in pending:
        os.set_blocking(fd, False)

    def _got(fd: int | None) -> bytes:
        return bytes(bufs[fd]) if fd is not None else b""

    def _truncated(fd: int | None) -> bool:
        return fd is not None and trunc[fd]

    def _timeout_exc() -> subprocess.TimeoutExpired:
        exc = subprocess.TimeoutExpired(
            proc.args, timeout, output=_got(out_fd), stderr=_got(err_fd),
        )
        exc.stdout_truncated = _truncated(out_fd)  # type: ignore[attr-defined]
        exc.stderr_truncated = _truncated(err_fd)  # type: ignore[attr-defined]
        return exc

    in_file = proc.stdin if (
        proc.stdin is not None and not proc.stdin.closed) else None
    view = memoryview(stdin_bytes)

    def _close_stdin() -> None:
        nonlocal in_file
        if in_file is not None:
            try:
                in_file.close()
            except (BrokenPipeError, OSError):
                pass
            in_file = None

    if in_file is not None:
        if not view:
            _close_stdin()
        else:
            # Non-blocking sends: a blocking >PIPE_BUF write could
            # stall this loop while the child waits for its stdout to
            # be drained — a mutual-blocking deadlock.
            os.set_blocking(in_file.fileno(), False)

    while pending or in_file is not None:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise _timeout_exc()
        wlist = [in_file.fileno()] if in_file is not None else []
        try:
            r, w = _target_ready(list(pending), wlist, remaining)
        except InterruptedError:
            continue
        for fd in r:
            chunk = _target_read(fd, 65536)
            if chunk is None:
                continue
            if not chunk:
                pending.discard(fd)
                continue
            room = caps[fd] - len(bufs[fd])
            if room > 0:
                bufs[fd] += chunk[:room]
            if len(chunk) > room:
                trunc[fd] = True
        if w:
            try:
                n = os.write(in_file.fileno(), view[:65536])  # type: ignore[union-attr]
                if n <= 0:
                    raise OSError(errno.EIO, "target stdin made no progress")
                view = view[n:]
            except (BlockingIOError, InterruptedError):
                pass
            except OSError as exc:
                if exc.errno not in (errno.EPIPE, errno.EINVAL):
                    raise
                view = view[:0]
            if not view:
                _close_stdin()

    try:
        _wait_request_exit(proc, max(deadline - time.monotonic(), 0))
    except subprocess.TimeoutExpired:
        raise _timeout_exc() from None
    return (_got(out_fd), _got(err_fd),
            _truncated(out_fd), _truncated(err_fd))


def _classify_exit(rc: "int | None", target_stderr: bytes,
                   timed_out: bool) -> str:
    """One exit-class vocabulary for BOTH daemon verbs (probe and
    conversation): clean / exit:N / signal:<NAME> / stack_smashing /
    timeout. The verbs used to disagree — the probe emitted numeric
    ``signal:{-rc}`` and had no canary check, so a consumer keying on
    either spelling missed the other verb's runs and probe runs never
    classified stack smashing.

    The canary verdict requires BOTH the glibc message on stderr AND
    the SIGABRT wait status. The stderr substring alone is
    target-printable — any process can write ``stack smashing
    detected`` to fd 2 and exit 0, forging a canary abort that never
    happened into crash triage — while glibc's fortify abort path
    (``__stack_chk_fail`` → ``__libc_message`` → ``abort()``) always
    terminates the process with SIGABRT, so demanding the co-signal
    costs no true positives. The combined check still overrides the
    plain ``signal:SIGABRT`` class: with the message present, the
    kernel-attributed abort is the canary's."""
    if (_CANARY_ABORT_SIGNAL in (target_stderr or b"")
            and rc is not None and rc == -signal.SIGABRT):
        return "stack_smashing"
    if timed_out:
        return "timeout"
    if rc == 0:
        return "clean"
    if rc is not None and rc < 0:
        try:
            name = signal.Signals(-rc).name
        except (ValueError, AttributeError):
            name = f"UNKNOWN({-rc})"
        return f"signal:{name}"
    return f"exit:{rc}"


def _send_capped(
    proc: subprocess.Popen,
    data: bytes,
    timeout: float,
    drain_cap: int,
) -> tuple[bytes, bool, int]:
    """Bounded, non-blocking send of ``data`` to the target's stdin.

    A plain blocking ``proc.stdin.write`` of more than the pipe
    buffer stalls the single-threaded daemon in write(2) while the
    target waits for its stdout to be drained — the mutual-blocking
    deadlock ``_communicate_capped`` closes for the spawn verb. Here
    the write is select-driven and the target's stdout is drained
    CONCURRENTLY, so a legitimate large send to a chatty target
    completes instead of deadlocking; whatever stdout arrives during
    the send is returned for the caller to consume ahead of its next
    recv (``_recv_until``'s pushback). At most ``drain_cap`` drained
    bytes are retained — beyond that they are still read (the target
    never blocks) but discarded, with the truncated flag reporting
    the loss, mirroring ``_communicate_capped``'s cap semantics.

    Bytes still undelivered at the deadline, or after the target
    closes its stdin, are dropped — but never silently: the count is
    returned so callers can flag the reply. Deadline truncation
    against a live slow reader means the target ran on a PARTIAL
    stimulus, and a verdict drawn from such a run is only sound when
    the reply says so.

    Returns ``(drained_stdout, drained_truncated, undelivered)`` —
    ``undelivered`` is the number of ``data`` bytes NOT written to
    the target's stdin.
    """
    _check_request_channel()
    drained = bytearray()
    truncated = False
    if proc.stdin is None or proc.stdin.closed or not data:
        return bytes(drained), truncated, len(data)
    in_fd = proc.stdin.fileno()
    out_fd = None
    if proc.stdout is not None and not proc.stdout.closed:
        out_fd = proc.stdout.fileno()
    if out_fd is not None:
        os.set_blocking(out_fd, False)
    stderr = _step_stderr(proc)
    os.set_blocking(in_fd, False)
    view = memoryview(data)
    deadline = time.monotonic() + timeout
    while view:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        rlist = [out_fd] if out_fd is not None else []
        if stderr.fd is not None:
            rlist.append(stderr.fd)
        try:
            r, w = _target_ready(rlist, [in_fd], remaining)
        except InterruptedError:
            continue
        if stderr.fd in r:
            stderr.drain()
        if out_fd in r:
            chunk = _target_read(out_fd, 65536)
            if chunk is None:
                pass
            elif not chunk:
                # stdout EOF — stop watching it so a closed pipe
                # doesn't spin the select loop.
                out_fd = None
            else:
                room = drain_cap - len(drained)
                if room > 0:
                    drained += chunk[:room]
                if len(chunk) > room:
                    truncated = True
        if w:
            try:
                n = os.write(in_fd, view[:65536])
                if n <= 0:
                    raise OSError(errno.EIO, "target stdin made no progress")
                view = view[n:]
            except (BlockingIOError, InterruptedError):
                pass
            except OSError as exc:
                if exc.errno not in (errno.EPIPE, errno.EINVAL):
                    raise
                break
    return bytes(drained), truncated, len(view)


def _drain_target(
    proc: subprocess.Popen, wait_seconds: float, stdout_cap: int,
) -> tuple[bytes, bytes, bool, bool, bool]:
    """Wait for a request target to exit, draining bounded output.

    Returns ``(tail_stdout, stderr, stdout_truncated,
    stderr_truncated, timed_out)``. On timeout the request's process
    group is killed first, then a final short bounded drain collects
    what the pipes still hold.
    """
    try:
        out, err, ot, et = _communicate_capped(
            proc, b"", wait_seconds, stdout_cap=stdout_cap,
        )
        return out, err, ot, et, False
    except subprocess.TimeoutExpired as exc:
        return (*_finish_timed_out_capture(proc, exc, stdout_cap), True)


def _finish_timed_out_capture(proc, failure, stdout_cap):
    """Merge both bounded timeout snapshots, including a timed-out tail."""
    _kill_request_group(proc)
    out, err = failure.stdout or b"", failure.stderr or b""
    ot = bool(getattr(failure, "stdout_truncated", False))
    et = bool(getattr(failure, "stderr_truncated", False))
    try:
        tail = _communicate_capped(
            proc, b"", 1.0, stdout_cap=max(stdout_cap - len(out), 0),
            stderr_cap=max(_MAX_CAPTURE_BYTES - len(err), 0),
        )
    except subprocess.TimeoutExpired as exc:
        # A surviving pipe writer can keep the final drain open. The
        # bytes already read still belong in the result and loss flags.
        tail = (exc.stdout or b"", exc.stderr or b"",
                bool(getattr(exc, "stdout_truncated", False)),
                bool(getattr(exc, "stderr_truncated", False)))
    except (ValueError, OSError):
        tail = (b"", b"", False, False)
    return out + tail[0], err + tail[1], ot or tail[2], et or tail[3]


# --------------------------------------------------------------------
# RPC handlers
# --------------------------------------------------------------------


def _spawn_request_target(argv: list) -> subprocess.Popen:
    """Start a request target as the leader of its own session.

    ``start_new_session=True`` gives every request a dedicated
    process group (pgid == the direct child's pid), so
    ``_kill_request_group`` can sweep double-fork descendants when
    the request ends. Without it the target shares the daemon's
    group and only the direct pid could be killed — a detached
    descendant survived into later RPCs inside the persistent
    sandbox, retaining pipes and mutating shared state.
    """
    _check_request_channel()
    proc = subprocess.Popen(
        argv,
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        start_new_session=True,
    )
    try:
        setattr(proc, "_retain_request_group", _RETAIN_REQUEST_GROUP)
        setattr(proc, "_request_group_retired", False)
        return proc
    except BaseException:
        _retire_request_target(proc)
        raise


def _kill_request_group(proc: subprocess.Popen) -> None:
    """SIGKILL the request's whole process group; reap the leader.

    Runs on EVERY exit path (success, timeout, exception) of the
    spawn/probe/conversation handlers. ESRCH — the group already
    fully exited — is the common case and is suppressed.
    """
    global _REQUEST_CLEANUP_FAILED
    if _RETAIN_REQUEST_GROUP and proc.returncode is not None:
        if (getattr(proc, "_retain_request_group", False)
                and not getattr(proc, "_request_group_retired", False)):
            _REQUEST_CLEANUP_FAILED = True
            raise _RequestCleanupError("request leader reaped before group retirement")
        return  # A consumed leader no longer owns its numeric group name.
    deadline = time.monotonic() + 1.0
    if _RETAIN_REQUEST_GROUP:
        while True:
            try:
                os.waitid(os.P_PID, proc.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
                break
            except ChildProcessError:
                if getattr(proc, "_retain_request_group", False):
                    _REQUEST_CLEANUP_FAILED = True
                    raise _RequestCleanupError("request target ownership lost before retirement") from None
                return
            except InterruptedError:
                if time.monotonic() >= deadline:
                    _REQUEST_CLEANUP_FAILED = True
                    raise _RequestCleanupError(
                        "request group ownership unconfirmed before cleanup deadline") from None
            except BaseException:
                _REQUEST_CLEANUP_FAILED = True
                raise
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    except OSError as error:
        # Darwin can reject signaling a group containing only its zombie
        # leader. Retained terminal ownership permits reaping that leader,
        # then confirming absence without destructively signaling a reused ID.
        if (sys.platform == "darwin" and error.errno == errno.EPERM
                and _RETAIN_REQUEST_GROUP
                and getattr(proc, "_retain_request_group", False)
                and type(getattr(proc, "_request_exit_status", None)) is int):
            try:
                proc.wait(timeout=max(0, deadline - time.monotonic()))
                try:
                    os.killpg(proc.pid, 0)
                except ProcessLookupError as absent:
                    if absent.errno == errno.ESRCH:
                        setattr(proc, "_request_group_retired", True)
                        return
            except (OSError, subprocess.TimeoutExpired):
                pass  # Presence or uncertainty retains the original failure.
            except BaseException:
                _REQUEST_CLEANUP_FAILED = True
                raise
        _REQUEST_CLEANUP_FAILED = True
        raise _RequestCleanupError("request group signal failed") from error
    except BaseException:
        _REQUEST_CLEANUP_FAILED = True
        raise
    try:
        if proc.poll() is None:
            proc.wait(timeout=max(0, deadline - time.monotonic()))
        if getattr(proc, "_retain_request_group", False):
            setattr(proc, "_request_group_retired", True)
    except subprocess.TimeoutExpired as error:
        _REQUEST_CLEANUP_FAILED = True
        raise _RequestCleanupError("request target unreaped after group signal") from error
    except BaseException:
        _REQUEST_CLEANUP_FAILED = True
        raise


def _retire_request_target(proc, *, failure=None):
    """Finish the request and close every Popen-owned pipe on all paths."""
    global _REQUEST_CLEANUP_FAILED
    original = failure if failure is not None else sys.exc_info()[1]
    failures = []
    try:
        _kill_request_group(proc)
    except BaseException as exc:
        failures.append(exc)
    for stream in (proc.stdin, proc.stdout, proc.stderr):
        if stream is not None:
            try:
                stream.close()
            except BaseException as exc:
                failures.append(exc)
                try:
                    closed = getattr(stream, "closed", False)
                except BaseException as state_error:
                    failures.append(state_error)
                    closed = False
                if closed is not True:
                    _REQUEST_CLEANUP_FAILED = True
    if failures:
        primary = original if original is not None else failures.pop(0)
        for cleanup_error in failures:
            with suppress(BaseException):
                primary.add_note("target cleanup: " + type(cleanup_error).__name__)
        if original is None:
            raise primary


def _handle_ping(payload: dict) -> dict:
    # ``dumpable`` lets the parent (and the hardening tests) verify
    # the /proc-reopen defence engaged without needing to read the
    # daemon's /proc entries (which non-dumpability itself hides).
    return {"ok": True, "pong": True, "pid": os.getpid(),
            "dumpable": _get_dumpable()}


def _hex_output_size(text: str) -> int:
    """Size of valid hexadecimal output, rounded up before syntax validation."""
    hex_chars = len(text) - sum(text.count(ws) for ws in " \t\n\r\v\f")
    return (hex_chars + 1) // 2


def _handle_spawn(payload: dict) -> dict:
    argv = payload["argv"]
    stdin_hex = payload.get("stdin_hex", "")
    decoded_size = _hex_output_size(stdin_hex)
    if decoded_size > _MAX_STDIN_BYTES:
        return {"ok": False,
                "error": f"stdin_bytes={decoded_size} exceeds "
                         f"{_MAX_STDIN_BYTES}"}
    stdin_bytes = bytes.fromhex(stdin_hex)
    if len(stdin_bytes) > _MAX_STDIN_BYTES:
        return {"ok": False,
                "error": f"stdin_bytes={len(stdin_bytes)} exceeds "
                         f"{_MAX_STDIN_BYTES}"}
    try:
        timeout = _cap("timeout", payload.get("timeout", 30.0),
                       _MAX_SPAWN_TIMEOUT)
    except ValueError as e:
        return {"ok": False, "error": str(e)}
    t0 = time.monotonic()
    try:
        proc = _spawn_request_target(argv)
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "error": f"{type(e).__name__}: {e}"}
    failure = None
    try:
        try:
            stdout, stderr, out_trunc, err_trunc = _communicate_capped(
                proc, stdin_bytes, timeout,
            )
            returncode: int | None = _request_returncode(proc)
            timed_out = False
        except subprocess.TimeoutExpired as e:
            stdout, stderr, out_trunc, err_trunc = _finish_timed_out_capture(
                proc, e, _MAX_CAPTURE_BYTES,
            )
            returncode = None
            timed_out = True
        return {
            "ok": True,
            "stdout_hex": stdout.hex(),
            "stderr_hex": stderr.hex(),
            "stdout_truncated": out_trunc,
            "stderr_truncated": err_trunc,
            "stdout_bytes_kept": len(stdout),
            "stderr_bytes_kept": len(stderr),
            "returncode": returncode,
            "timed_out": timed_out,
            "wall_seconds": round(time.monotonic() - t0, 3),
        }
    except Exception as e:  # noqa: BLE001
        failure = e
        return {"ok": False, "error": f"{type(e).__name__}: {e}"}
    finally:
        _retire_request_target(proc, failure=failure)


def _handle_probe(payload: dict) -> dict:
    steps = payload.get("steps") or []
    target_argv = payload.get("target_argv")
    if not target_argv:
        return {"ok": False, "error": "target_argv required"}
    if not isinstance(steps, list):
        return {"ok": False, "error": "steps must be a list"}
    if len(steps) > _MAX_STEPS:
        return {"ok": False,
                "error": f"steps={len(steps)} exceeds {_MAX_STEPS}"}
    for i, step in enumerate(steps):
        if not isinstance(step, dict):
            return {"ok": False, "error": f"step {i} not an object"}
    try:
        per_recv_timeout = _cap("per_recv_timeout",
                                payload.get("per_recv_timeout", 3.0),
                                _MAX_PER_RECV_TIMEOUT)
        total_wait_seconds = _cap("total_wait_seconds",
                                  payload.get("total_wait_seconds", 5.0),
                                  _MAX_TOTAL_WAIT_SECONDS)
    except ValueError as e:
        return {"ok": False, "error": str(e)}
    flag_string = payload.get("flag_string") or ""

    bindings: dict[str, Any] = {}
    recvs: list = []
    stdout_buf = b""
    # Cumulative stdout retention budget for the whole request —
    # bounds recvs, bindings, and the tail together (they all derive
    # from stdout_buf's bytes).
    stdout_budget = _MAX_CAPTURE_BYTES
    stdout_trunc = False
    stderr_trunc = False
    # stdout bytes _send_capped drained while a send was in flight;
    # consumed ahead of the pipe by _recv_until, flushed into
    # stdout_buf before the end-of-request drain.
    pushback = bytearray()
    pushback_trunc = False
    # stdin bytes _send_capped could not deliver (deadline against a
    # live slow reader, or target closed stdin): the target ran on a
    # partial stimulus and the reply must say so.
    stdin_dropped = 0
    steps_completed = 0
    exit_class = "unknown"
    proc = _spawn_request_target(target_argv)
    try:
        t0 = time.monotonic()
        for i, step in enumerate(steps):
            _check_request_channel()
            if "compute" in step:
                try:
                    v = _safe_eval(step["compute"], bindings)
                except Exception as e:  # noqa: BLE001
                    return {"ok": False,
                            "error": f"step {i} compute: {type(e).__name__}: {e}",
                            "steps_completed": steps_completed}
                name = step.get("bind_as")
                if name:
                    bindings[name] = v
                steps_completed += 1
                continue

            send_bytes: bytes | None = None
            if "send_hex" in step:
                text = step["send_hex"].replace(" ", "")
                decoded_size = _hex_output_size(text)
                if decoded_size > _MAX_SEND_BYTES:
                    return {"ok": False,
                            "error": (f"step {i} send_hex "
                                      f"{decoded_size} > {_MAX_SEND_BYTES}"),
                            "steps_completed": steps_completed}
                send_bytes = bytes.fromhex(text)
                if len(send_bytes) > _MAX_SEND_BYTES:
                    return {"ok": False,
                            "error": (f"step {i} send_hex "
                                      f"{len(send_bytes)} > {_MAX_SEND_BYTES}"),
                            "steps_completed": steps_completed}
            elif "send_template" in step:
                raw = step["send_template"]
                try:
                    send_bytes = raw.encode("utf-8").decode(
                        "unicode_escape").encode("latin-1")
                except Exception:  # noqa: BLE001
                    send_bytes = raw.encode("utf-8")
                if len(send_bytes) > _MAX_SEND_BYTES:
                    return {"ok": False,
                            "error": (f"step {i} send_template "
                                      f"{len(send_bytes)} > {_MAX_SEND_BYTES}"),
                            "steps_completed": steps_completed}
            elif "send_p64" in step:
                try:
                    v = _safe_eval(step["send_p64"], bindings)
                except Exception as e:  # noqa: BLE001
                    return {"ok": False,
                            "error": f"step {i} send_p64: {type(e).__name__}: {e}",
                            "steps_completed": steps_completed}
                send_bytes = int(v).to_bytes(8, "little", signed=False)
            elif "build_fmtstr_write" in step:
                try:
                    send_bytes = _build_fmtstr_write(
                        step["build_fmtstr_write"], bindings,
                    )
                except Exception as e:  # noqa: BLE001
                    return {"ok": False,
                            "error": (f"step {i} build_fmtstr_write: "
                                      f"{type(e).__name__}: {e}"),
                            "steps_completed": steps_completed}
                if len(send_bytes) > _MAX_SEND_BYTES:
                    return {"ok": False,
                            "error": (f"step {i} build_fmtstr_write "
                                      f"{len(send_bytes)} > {_MAX_SEND_BYTES}"),
                            "steps_completed": steps_completed}

            if send_bytes is not None:
                drained, dtrunc, undelivered = _send_capped(
                    proc, send_bytes, per_recv_timeout,
                    max(stdout_budget - len(pushback), 0),
                )
                pushback += drained
                pushback_trunc = pushback_trunc or dtrunc
                stdin_dropped += undelivered

            recv_until = step.get("recv_until")
            got = b""
            if recv_until is not None:
                got = _recv_until(proc, recv_until, per_recv_timeout,
                                  max_bytes=stdout_budget,
                                  pushback=pushback)
                stdout_budget -= len(got)
                stdout_buf += got
                name = step.get("bind_as")
                if name:
                    parsed = _parse_bytes_to_int(got)
                    bindings[name] = parsed if parsed is not None else got
                recvs.append({"step": i, "hex": got.hex(),
                              "text": got.decode("utf-8", errors="replace")})
            steps_completed += 1

        try:
            proc.stdin.close()  # type: ignore[union-attr]
        except (BrokenPipeError, OSError):
            pass
        # Pushback the steps didn't consume: chronologically it
        # precedes anything still in the pipe, so flush it into
        # stdout_buf (budget-capped) before the drain's tail.
        if pushback:
            keep = bytes(pushback[:max(stdout_budget, 0)])
            if len(pushback) > len(keep):
                pushback_trunc = True
            del pushback[:]
            stdout_budget -= len(keep)
            stdout_buf += keep
        tail_stdout, target_stderr, stdout_trunc, stderr_trunc, timed_out = \
            _drain_target(proc, total_wait_seconds, stdout_budget)
        stdout_trunc = stdout_trunc or pushback_trunc
        stdout_buf += tail_stdout
        exit_class = _classify_exit(
            _request_returncode(proc), target_stderr, timed_out)
    finally:
        _retire_request_target(proc)

    wall = round(time.monotonic() - t0, 3)
    stderr_text = (target_stderr or b"").decode("utf-8", errors="replace")
    stdout_text = stdout_buf.decode("utf-8", errors="replace")
    flag_captured = bool(flag_string and flag_string in stdout_text)

    bindings_out: dict[str, Any] = {}
    for k, v in bindings.items():
        if isinstance(v, int):
            # The arithmetic bit budget can exceed Python's decimal encoding
            # limit. Refuse the result before JSON output tears down the RPC.
            try:
                str(v)
            except ValueError:
                return {"ok": False,
                        "error": "integer binding exceeds response encoding limit",
                        "steps_completed": steps_completed}
            bindings_out[k] = {"type": "int", "value": v, "hex": hex(v)}
        elif isinstance(v, (bytes, bytearray)):
            bindings_out[k] = {"type": "bytes",
                               "hex": bytes(v).hex(), "len": len(v)}
        else:
            bindings_out[k] = {"type": "other", "repr": repr(v)}

    return {
        "ok": True,
        "flag_captured": flag_captured,
        "flag_string": flag_string if flag_captured else None,
        "steps_completed": steps_completed,
        "steps_total": len(steps),
        "bindings": bindings_out,
        "recvs": [{"step": r["step"], "text": r["text"][:200]}
                  for r in recvs],
        "target_stdout_tail": stdout_text[-2000:],
        "target_stderr_tail": stderr_text[-2000:],
        "stdout_truncated": stdout_trunc,
        "stderr_truncated": stderr_trunc,
        "stdout_bytes_kept": len(stdout_buf),
        # Send-side integrity: true when any step's stimulus was only
        # partially delivered — the target never received these bytes,
        # so verdicts must account for the incomplete input.
        "sends_truncated": stdin_dropped > 0,
        "stdin_bytes_dropped": stdin_dropped,
        "target_exit": exit_class,
        "wall_seconds": wall,
    }


def _handle_conversation(payload: dict) -> dict:
    """stdin_conversation-shaped RPC verb.

    Mirrors ``tools.py::make_stdin_conversation_handler``'s runtime
    semantics: compose rendering against prior recvs, per-step
    ``then_recv_until`` terminators, optional stdin close, wait for
    exit, exit classification (clean / exit:N / signal:NAME /
    stack_smashing / timeout). Returns the same response shape the
    per-call handler emits so the parent-side fast-path wrapper is
    a drop-in.
    """
    target_argv = payload.get("target_argv")
    if not isinstance(target_argv, list) or not target_argv:
        return {"ok": False, "error": "target_argv must be a non-empty list"}
    sends = payload.get("sends") or []
    if not isinstance(sends, list) or not sends:
        return {"ok": False, "error": "sends must be a non-empty list"}
    try:
        _cap("sends_count", len(sends), _MAX_STEPS, fn=int)
        per_recv_timeout = _cap("per_recv_timeout",
                                payload.get("per_recv_timeout", 2.0),
                                _MAX_PER_RECV_TIMEOUT)
        total_wait_seconds = _cap("total_wait_seconds",
                                  payload.get("total_wait_seconds", 3.0),
                                  _MAX_TOTAL_WAIT_SECONDS)
    except ValueError as e:
        return {"ok": False, "error": str(e)}
    close_after = bool(payload.get("close_after", True))

    # Pre-validate each send step's shape so the loop below has
    # simple invariants (raw bytes OR a compose list, plus terminator).
    steps: list = []
    for i, step in enumerate(sends):
        if not isinstance(step, dict):
            return {"ok": False, "error": f"sends[{i}] must be an object"}
        if "compose" in step and "bytes_hex" in step:
            return {"ok": False,
                    "error": f"sends[{i}]: bytes_hex and compose are "
                             "mutually exclusive"}
        if "compose" in step:
            compose = step["compose"]
            if not isinstance(compose, list):
                return {"ok": False,
                        "error": f"sends[{i}].compose must be a list"}
            steps.append((compose, step.get("then_recv_until", "timeout")))
        else:
            hexstr = step.get("bytes_hex", "")
            if not isinstance(hexstr, str):
                return {"ok": False,
                        "error": f"sends[{i}].bytes_hex must be a string"}
            text = hexstr.replace(" ", "").replace("\n", "")
            # Valid hex has two non-whitespace characters per output byte.
            # Refuse oversized sends before allocating their binary form.
            decoded_size = _hex_output_size(text)
            if decoded_size > _MAX_SEND_BYTES:
                return {"ok": False,
                        "error": (f"sends[{i}] {decoded_size} > "
                                  f"{_MAX_SEND_BYTES}")}
            try:
                b = bytes.fromhex(text)
            except ValueError as e:
                return {"ok": False,
                        "error": f"sends[{i}].bytes_hex: {e}"}
            if len(b) > _MAX_SEND_BYTES:
                return {"ok": False,
                        "error": (f"sends[{i}] {len(b)} > "
                                  f"{_MAX_SEND_BYTES}")}
            steps.append((b, step.get("then_recv_until", "timeout")))

    recvs: list[bytes] = []
    stdout_buf = b""
    # Cumulative stdout retention budget for the whole request —
    # bounds recvs (returned hex-doubled) and the tail together.
    stdout_budget = _MAX_CAPTURE_BYTES
    stdout_trunc = False
    stderr_trunc = False
    # stdout bytes _send_capped drained while a send was in flight;
    # consumed ahead of the pipe by _recv_until, flushed into
    # stdout_buf before the end-of-request drain.
    pushback = bytearray()
    pushback_trunc = False
    # stdin bytes _send_capped could not deliver (deadline against a
    # live slow reader, or target closed stdin): the target ran on a
    # partial stimulus and the reply must say so.
    stdin_dropped = 0
    exit_class = "unknown"
    target_stderr = b""
    proc = _spawn_request_target(target_argv)
    try:
        t0 = time.monotonic()
        for i, (send_spec, terminator) in enumerate(steps):
            _check_request_channel()
            if isinstance(send_spec, bytes):
                send_bytes = send_spec
            else:
                try:
                    send_bytes = _render_compose(send_spec, recvs)
                except (ValueError, IndexError) as e:
                    return {"ok": False,
                            "error": (f"compose render failed: "
                                      f"{type(e).__name__}: {e}"),
                            "recvs_hex": [r.hex() for r in recvs]}
                if len(send_bytes) > _MAX_SEND_BYTES:
                    return {"ok": False,
                            "error": (f"sends[{i}] rendered "
                                      f"{len(send_bytes)} > "
                                      f"{_MAX_SEND_BYTES}")}
            # A target that already exited surfaces as BrokenPipeError
            # inside the helper (send bytes dropped) — the subsequent
            # recv still runs so any tail-of-stdout is captured.
            drained, dtrunc, undelivered = _send_capped(
                proc, send_bytes, per_recv_timeout,
                max(stdout_budget - len(pushback), 0),
            )
            pushback += drained
            pushback_trunc = pushback_trunc or dtrunc
            stdin_dropped += undelivered
            got = _recv_until(proc, terminator, per_recv_timeout,
                              max_bytes=stdout_budget,
                              pushback=pushback)
            stdout_budget -= len(got)
            recvs.append(got)
            stdout_buf += got
        if close_after:
            try:
                proc.stdin.close()  # type: ignore[union-attr]
            except (BrokenPipeError, OSError):
                pass
        # Pushback the steps didn't consume: chronologically it
        # precedes anything still in the pipe, so flush it into
        # stdout_buf (budget-capped) before the drain's tail.
        if pushback:
            keep = bytes(pushback[:max(stdout_budget, 0)])
            if len(pushback) > len(keep):
                pushback_trunc = True
            del pushback[:]
            stdout_budget -= len(keep)
            stdout_buf += keep
        tail_stdout, target_stderr, stdout_trunc, stderr_trunc, timed_out = \
            _drain_target(proc, total_wait_seconds, stdout_budget)
        stdout_trunc = stdout_trunc or pushback_trunc
        stdout_buf += tail_stdout
        exit_class = _classify_exit(
            _request_returncode(proc), target_stderr, timed_out)
    finally:
        _retire_request_target(proc)

    wall = round(time.monotonic() - t0, 3)
    stderr_text = (target_stderr or b"").decode("utf-8", errors="replace")
    return {
        "ok": True,
        "recvs_hex": [r.hex() for r in recvs],
        "target_stdout_hex": stdout_buf.hex(),
        "target_stderr_text_tail": stderr_text[-2000:],
        "stdout_truncated": stdout_trunc,
        "stderr_truncated": stderr_trunc,
        "stdout_bytes_kept": len(stdout_buf),
        # Send-side integrity: true when any send was only partially
        # delivered — the target never received these bytes, so
        # verdicts must account for the incomplete input.
        "sends_truncated": stdin_dropped > 0,
        "stdin_bytes_dropped": stdin_dropped,
        "target_exit": exit_class,
        "wall_seconds": wall,
    }


# RPC input caps — bound resource use so a runaway LLM probe spec
# can't OOM the daemon or wedge it for hours. Cap values chosen to
# be well above any legitimate use; anything larger is a
# programming error or an attack.
_MAX_STEPS = 64
_MAX_FMTSTR_WRITES = 4096      # raw entries, before address aliases collapse
_MAX_SEND_BYTES = 512 * 1024   # 512 KiB per send
_MAX_PER_RECV_TIMEOUT = 60.0
_MAX_TOTAL_WAIT_SECONDS = 120.0
_MAX_SPAWN_TIMEOUT = 300.0
_MAX_STDIN_BYTES = 8 * 1024 * 1024   # 8 MiB per spawn stdin
# Ceiling on captured child output the daemon RETAINS, per stream
# (spawn stdout/stderr) or per request (probe/conversation cumulative
# stdout). Output beyond the cap is still read — the child never
# blocks on a full pipe — but discarded, with truncated=true + kept
# byte counts in the result payload so callers can tell. Bounds the
# hex expansion too: a reply frame carries at most two capped streams,
# each hex-doubled (host.py sizes its reply-frame ceiling off this).
_MAX_CAPTURE_BYTES = 64 * 1024 * 1024   # 64 MiB retained per stream
# Replies can contain two capped streams, both hex-encoded. The request
# ceiling remains separate: a legitimate bounded reply can exceed 64 MiB.
_MAX_REPLY_FRAME_BYTES = 4 * _MAX_CAPTURE_BYTES + 1024 * 1024


def _cap(name: str, value, ceiling, fn=float):
    v = fn(value)
    if isinstance(v, float) and not math.isfinite(v):
        raise ValueError(f"{name} must be finite")
    if v <= 0:
        msg = f"{name}={v} must be positive"
        raise ValueError(msg)
    if v > ceiling:
        msg = (
            f"{name}={v} exceeds cap {ceiling} — reject to bound "
            f"daemon resource use"
        )
        raise ValueError(msg)
    return v


DISPATCH = {
    "ping": _handle_ping,
    "spawn": _handle_spawn,
    "probe": _handle_probe,
    "conversation": _handle_conversation,
}


def _echo_rid(frame: dict, response: dict) -> dict:
    """Bind a response to its request via the parent-minted id.

    The parent stamps each request with an unguessable ``rid`` and
    rejects any reply that does not echo it — a cheap integrity layer
    on the persistent channel: a peer that somehow gains a write
    handle on the daemon→parent pipe but cannot read the request
    stream cannot mint an acceptable reply, and stale/duplicated
    frames desync loudly instead of silently answering the wrong
    request. Requests without a ``rid`` (older parents) get their
    reply unchanged, so the wire format stays backward-compatible.
    """
    if _REQUEST_CLEANUP_FAILED and response.get("ok") is not False:
        response = {"ok": False, "error": "request target cleanup unconfirmed"}
    rid = frame.get("rid")
    if rid is not None:
        response = {**response, "rid": rid}
    return response


def _run_one_shot() -> int:
    """Execute exactly one verb, then exit.

    Reads a single JSON request from stdin (one length-prefixed
    frame using the same encoding the persistent path uses),
    dispatches to the same handlers as the persistent loop, writes
    the response to stdout, exits with 0.

    Used as the fallback substrate when the persistent SandboxHost
    can't start (missing landlock/seccomp, cc unavailable, etc.),
    so the per-call and persistent paths share the same DISPATCH
    handlers. One divergence: the persistent loop special-cases
    "close" before dispatch (graceful ok:true exit); "close" is
    meaningless in one-shot mode and falls through to the
    unknown-cmd error (exit 1) here.
    """
    try:
        with _request_channel(out_fd=sys.stdout.fileno()):
            in_fd = sys.stdin.fileno()
            out_fd = sys.stdout.fileno()
            # Same /proc-reopen hardening as the persistent loop: the one-shot
            # channel is the daemon's own stdio, equally reopenable via
            # /proc/<daemon>/fd/{0,1} by a spawned target while it runs.
            # Failure gates the target-spawning verbs below (fail-closed).
            proc_hardened = _set_non_dumpable()
            if not proc_hardened:
                _log("prctl(PR_SET_DUMPABLE, 0) failed — /proc fd reopen "
                     "hardening not engaged; target-spawning verbs will "
                     "be refused")
            try:
                frame = _read_frame(in_fd)
            except Exception as e:  # noqa: BLE001
                _write_frame(out_fd, {"ok": False,
                                      "error": (f"read_frame failed: "
                                                f"{type(e).__name__}: {e}")})
                return 1
            if frame is None:
                _write_frame(out_fd, {"ok": False, "error": "empty stdin"})
                return 1
            cmd = frame.get("cmd")
            handler = DISPATCH.get(cmd) if isinstance(cmd, str) else None
            if handler is None:
                _write_frame(out_fd, _echo_rid(frame, {
                    "ok": False, "error": f"unknown cmd {cmd!r}"}))
                return 1
            refusal = _dumpable_hardening_refusal(cmd, proc_hardened)
            if refusal is not None:
                _write_frame(out_fd, _echo_rid(frame, refusal))
                return 1
            try:
                response = handler(frame)
            except Exception as e:  # noqa: BLE001
                response = {"ok": False,
                            "error": (f"handler {cmd} raised: "
                                      f"{type(e).__name__}: {e}")}
            _write_frame(out_fd, _echo_rid(frame, response))
            if _REQUEST_CLEANUP_FAILED:
                _log("request target cleanup unconfirmed; one-shot daemon exiting")
            return 0
    except _RequestAbandoned:
        if _REQUEST_CLEANUP_FAILED:
            _log("one-shot output closed with request cleanup unconfirmed")
            return 1
        _log("one-shot RPC output closed — request retired")
        return 0


def main() -> int:
    ap = argparse.ArgumentParser(prog="raptor-sandbox-host-daemon")
    ap.add_argument("--rpc-in-fd", type=int,
                    help="Inherited pipe fd the daemon reads RPC "
                         "frames FROM (parent → daemon). Parent "
                         "creates the pipe and passes this end via "
                         "pass_fds. Persistent mode.")
    ap.add_argument("--rpc-out-fd", type=int,
                    help="Inherited pipe fd the daemon writes RPC "
                         "frames TO (daemon → parent). Parent "
                         "creates the pipe and passes this end via "
                         "pass_fds. Persistent mode.")
    ap.add_argument("--one-shot", action="store_true",
                    help="Read one RPC frame from stdin, execute, "
                         "write response to stdout, exit. Used by "
                         "the per-call fallback substrate.")
    args = ap.parse_args()

    if args.one_shot:
        return _run_one_shot()

    if args.rpc_in_fd is None or args.rpc_out_fd is None:
        ap.error("--rpc-in-fd and --rpc-out-fd required in "
                 "persistent mode")

    in_fd = args.rpc_in_fd
    out_fd = args.rpc_out_fd
    # Re-arm FD_CLOEXEC on the inherited RPC fds before ANY handler
    # can spawn a target. CLOEXEC was cleared at spawn time only so
    # the fds survive our own exec chain; a target that inherited
    # them could forge daemon→parent frames or read parent requests.
    # Also serves as validation that the fds are actually open.
    for fd in (in_fd, out_fd):
        try:
            os.set_inheritable(fd, False)
        except OSError as e:
            _log(f"rpc fd {fd} is not usable: {e}")
            return 1
    # Before ANY handler can spawn a target: make this process
    # non-dumpable so same-UID non-root processes (targets in
    # particular) cannot reopen the RPC pipe ends via
    # /proc/<daemon>/fd/<n>. See _set_non_dumpable's docstring.
    # Failure gates the target-spawning verbs in the loop below
    # (fail-closed); ping and close keep answering.
    proc_hardened = _set_non_dumpable()
    if not proc_hardened:
        _log("prctl(PR_SET_DUMPABLE, 0) failed — /proc fd reopen "
             "hardening not engaged; target-spawning verbs will be "
             "refused")
    _log(f"rpc fds inherited pid={os.getpid()} "
         f"in_fd={in_fd} out_fd={out_fd}")

    try:
        while True:
            try:
                with _request_channel(out_fd=out_fd):
                    frame = _read_frame(in_fd)
            except Exception as e:  # noqa: BLE001
                _log(f"read_frame failed: {type(e).__name__}: {e}")
                return 1
            if frame is None:
                _log("rpc-in EOF — exiting")
                return 0
            with _request_channel(in_fd=in_fd, out_fd=out_fd):
                cmd = frame.get("cmd")
                if cmd == "close":
                    _log("close requested — exiting")
                    _write_frame(out_fd, _echo_rid(frame, {"ok": True,
                                                           "closed": True}))
                    return 0
                handler = DISPATCH.get(cmd) if isinstance(cmd, str) else None
                if handler is None:
                    _write_frame(out_fd, _echo_rid(frame, {
                        "ok": False, "error": f"unknown cmd {cmd!r}"}))
                    continue
                refusal = _dumpable_hardening_refusal(cmd, proc_hardened)
                if refusal is not None:
                    _write_frame(out_fd, _echo_rid(frame, refusal))
                    continue
                try:
                    response = handler(frame)
                except Exception as e:  # noqa: BLE001
                    response = {"ok": False,
                                "error": (f"handler {cmd} raised: "
                                          f"{type(e).__name__}: {e}")}
                _write_frame(out_fd, _echo_rid(frame, response))
                if _REQUEST_CLEANUP_FAILED:
                    _log("request target cleanup unconfirmed; retiring daemon")
                    return 1
    except _RequestAbandoned:
        if _REQUEST_CLEANUP_FAILED:
            _log("RPC owner disconnected with request cleanup unconfirmed")
            return 1
        _log("RPC owner disconnected — request retired")
        return 0
    finally:
        for fd in (in_fd, out_fd):
            try:
                os.close(fd)
            except OSError:
                pass


if __name__ == "__main__":
    sys.exit(main())
