"""CWE-to-tool dispatch mapping for /audit.

Single source of truth for mapping CWE classes to tool-specific
dispatch rules (SMT verbs, Coccinelle rules, Joern taint, CodeQL
queries) and sink targets.

Consumed by:
  - Step 1e CWE fallback in _hypothesis_to_tool_chain
  - Step 1e' proactive tool validation
  - Any future CWE→tool consumer
"""

from __future__ import annotations

import hashlib
import logging
import re
import threading
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Tool-scope descriptions: what each standing tool in a CWE's chain
# actually adjudicates.  Consumed by route_hypothesis_to_checkers()
# which presents them to the LLM so it can decide whether the
# existing tools cover the hypothesis or synthesis is needed.
# ---------------------------------------------------------------------------
_TOOL_SCOPE: dict[str, dict[str, str]] = {
    "CWE-416": {
        "use_after_free.cocci": (
            "Sequential free-then-use: a pointer is freed (kfree, free, "
            "vfree) and later dereferenced (->field) without reassignment "
            "in between, within the same function."
        ),
        "teardown_lifetime.cocci": (
            "Callback cancellation/free candidates: selected asynchronous "
            "cancel calls precede a container free. Callback registration, "
            "concurrent execution, container use and prior quiescence "
            "need independent evidence; silence does not establish "
            "lifetime safety."
        ),
        "smt:check-early-release": (
            "Path feasibility: checks whether a resource release can "
            "happen before all uses on a given execution path complete."
        ),
        "cpp/use-after-free": (
            "CodeQL dataflow: tracks a freed pointer flowing to a "
            "subsequent dereference through local and inter-procedural "
            "dataflow."
        ),
    },
}


CWE_TO_TOOL_DISPATCH: dict[str, dict[str, Any]] = {
    # Memory / bounds
    "CWE-120": {
        "smt": "check-oob",
        "cocci": ["strcpy_fixed_buffer.cocci", "copy_size_swap.cocci",
                  "snprintf_advance.cocci", "copy_user_size_mismatch.cocci"],
        "joern": True,
        "codeql": "cpp/overflow-buffer",
        "sinks": ["memcpy", "strcpy", "strncpy", "sprintf", "gets"],
    },
    "CWE-122": {
        "smt": "check-oob",
        "cocci": None,
        "joern": True,
        "codeql": "cpp/overflow-buffer",
        "sinks": ["memcpy", "strcpy", "strncpy", "sprintf", "gets"],
    },
    "CWE-125": {
        "smt": "check-oob",
        "cocci": "packet_length_inverted_guard.cocci",
        "joern": True,
        # cpp-queries carries no out-of-bounds-read @id; the pack's
        # OOB adjudicator is the invalid-pointer-dereference query
        # (tagged cwe-119/125/193/787 — covers reads and writes past
        # the allocation).
        "codeql": "cpp/invalid-pointer-deref",
        "sinks": ["memcmp", "strlen", "strstr", "strcmp", "strncmp", "read", "fread"],
    },
    "CWE-787": {
        "smt": "check-oob",
        # Standing witness for the scatterlist-table shape: sized from
        # the bare skb fragment count and mapped via skb_to_sgvec into
        # a crypto request (frag_list segments uncounted).
        "cocci": "scatterlist_frag_undersize.cocci",
        "joern": True,
        "codeql": "cpp/overflow-buffer",
        "sinks": ["memcpy", "strcpy", "strncpy", "sprintf", "gets"],
    },
    # Stack-based buffer overflow — the 120/122/787 buffer family
    # (reviews emit it for on-stack destinations; the verifying
    # channels are identical).
    "CWE-121": {
        "smt": "check-oob",
        "cocci": "strcpy_fixed_buffer.cocci",
        "joern": True,
        "codeql": "cpp/overflow-buffer",
        "sinks": ["memcpy", "strcpy", "strncpy", "sprintf", "gets",
                  "strcat", "vsprintf"],
    },
    # Length-parameter inconsistency — a stated length disagrees with
    # the actual buffer/message size (truncated-header parses, recv
    # length reuse). Bounds SMT + bounds-check Coccinelle + taint to
    # the copy/parse sinks.
    "CWE-130": {
        "smt": "check-oob",
        "cocci": "missing_bounds_check.cocci",
        "joern": True,
        "codeql": "cpp/overflow-buffer",
        "sinks": ["memcpy", "memmove", "strncpy", "recv", "recvfrom",
                  "recvmsg", "read", "fread"],
    },
    # Argument-shape consistency family (§3.6): incorrect calculation
    # of buffer size (length-vs-capacity confusion) and sizeof-on-a-
    # pointer. No dedicated dataflow channel adjudicates these; the
    # consistency channel is the verifier
    # (consistency_verify.CONSISTENCY_CWES) — the sizeof(ptr) sub-case
    # carries a declared-type witness, the rest is detection-grade
    # peer-majority evidence.
    "CWE-131": {
        "smt": None,
        "cocci": ["malloc_strlen_strcpy.cocci", "sizeof_container_of.cocci"],
        "joern": False,
        "codeql": None,
        "sinks": [],
    },
    "CWE-467": {
        "smt": None,
        "cocci": "sizeof_array_param.cocci",
        "joern": False,
        "codeql": None,
        "sinks": [],
    },
    # Integer
    "CWE-190": {
        "smt": "check-overflow",
        # Two standing shapes: multiplication overflow feeding an
        # allocation, and a 32-bit division-derived count whose
        # round-up wraps before the allocator sees the size.
        "cocci": ["integer_overflow_alloc.cocci",
                  "alloc_narrow_count.cocci",
                  "unchecked_strtol.cocci",
                  "shift_overflow.cocci"],
        "joern": False,
        # cpp-queries carries no bare integer-overflow @id; the CWE-190
        # security query for overflow from untrusted input is
        # cpp/integer-overflow-tainted (also tagged cwe-197/681, which
        # covers the narrowing entries below that share it).
        "codeql": "cpp/integer-overflow-tainted",
        "sinks": [],
        "dark_verify": True,
        "dark_verify_statuses": ("dark", "suspicious", "finding"),
    },
    "CWE-191": {
        "smt": "check-overflow",
        "cocci": None,
        "joern": False,
        "codeql": "cpp/integer-overflow-tainted",
        "sinks": [],
    },
    # Injection
    "CWE-78": {
        "smt": None,
        "cocci": "command_injection.cocci",
        "joern": True,
        "codeql": "cpp/command-line-injection",
        "sinks": ["os.system", "popen", "execve", "subprocess.Popen"],
    },
    "CWE-89": {
        "smt": None,
        "cocci": "sql_injection.cocci",
        "joern": True,
        "codeql": "py/sql-injection",
        "sinks": ["sqlite3_exec", "cursor.execute", "mysql_query"],
    },
    "CWE-79": {
        "smt": None,
        "cocci": None,
        "joern": True,
        "codeql": "js/xss",
        "sinks": ["document.write", "innerHTML", "eval"],
        # PHP leg: the quote-breakout attribute subset only (raw
        # request data into a single-quoted/unquoted attribute) — the
        # encoded-but-wrong-flags residual stays with CWE-116's
        # php/attr-encoding.yaml. Language-gated: every other target
        # keeps the pre-existing chain byte-identical.
        "semgrep": "php/attr-xss.yaml",
        "semgrep_langs": ("php",),
    },
    "CWE-90": {
        "smt": None,
        "cocci": None,
        "joern": True,
        "codeql": None,
        "sinks": ["ldap_search", "ldap_search_s"],
    },
    "CWE-94": {
        "smt": None,
        "cocci": None,
        "joern": True,
        "codeql": None,
        "sinks": ["eval", "exec", "loadstring", "dofile"],
        "dark_verify": True,
        "dark_verify_statuses": ("dark", "suspicious", "finding"),
    },
    "CWE-95": {
        "smt": None,
        "cocci": None,
        "joern": True,
        "codeql": "js/code-injection",
        "sinks": ["eval", "exec", "Function", "setTimeout", "setInterval",
                  "vm.runInContext"],
        "dark_verify": True,
        "dark_verify_statuses": ("dark", "suspicious", "finding"),
    },
    "CWE-77": {
        "smt": None,
        "cocci": None,
        "joern": True,
        "codeql": "cpp/command-line-injection",
        "sinks": ["system", "popen", "execve", "execl", "os.system",
                  "subprocess.Popen", "subprocess.call"],
    },
    # Path traversal
    "CWE-22": {
        "smt": None,
        "cocci": None,
        "joern": True,
        "codeql": "py/path-injection",
        "sinks": ["open", "fopen", "readFile", "readFileSync",
                  "file_get_contents", "os.path.join", "send_file",
                  "sendFile", "include", "require_once"],
        "dark_verify": True,
        "dark_verify_statuses": ("dark", "suspicious", "finding"),
        # PHP leg: include/require path injection only (the
        # code-inclusion class) — read/write file-op traversal shapes
        # are out of the rule's sink scope by design. Language-gated:
        # every other target keeps the pre-existing chain
        # byte-identical.
        "semgrep": "php/include-injection.yaml",
        "semgrep_langs": ("php",),
    },
    "CWE-23": {
        "smt": None,
        "cocci": None,
        "joern": True,
        "codeql": "py/path-injection",
        "sinks": ["open", "fopen", "readFile", "readFileSync",
                  "file_get_contents", "os.path.join", "send_file",
                  "sendFile", "include", "require_once"],
    },
    # Deserialization. The gadget-oracle channel joins this class's
    # fallback chain additively for PHP targets
    # (core.analysis.gadget_oracle.GADGET_ORACLE_CWES — magic-method
    # enumeration + property→sink flow over the whole tree; both
    # directions detection-grade, absence never suppresses).
    "CWE-502": {
        "smt": None,
        "cocci": None,
        "joern": True,
        "codeql": "py/unsafe-deserialization",
        "sinks": ["pickle.loads", "pickle.load", "yaml.load", "unserialize",
                  "Marshal.load", "readObject", "ObjectInputStream", "loads"],
        "dark_verify": True,
        "dark_verify_statuses": ("dark", "suspicious", "finding"),
        # PHP leg: request data reaching unserialize(), including the
        # rule's bounded literal-options model for unrestricted classes.
        # Unknown option shapes remain outside that model; silence never
        # establishes safety. Other languages keep their existing chain.
        "semgrep": "php/unserialize-taint.yaml",
        "semgrep_langs": ("php",),
    },
    # Server-side request forgery
    "CWE-918": {
        "smt": None,
        "cocci": None,
        "joern": True,
        "codeql": "py/full-ssrf",
        "sinks": ["requests.get", "requests.post", "urlopen", "fetch",
                  "curl_exec", "curl_easy_setopt", "http.Get", "axios.get",
                  "file_get_contents"],
        "dark_verify": True,
        "dark_verify_statuses": ("dark", "suspicious", "finding"),
    },
    # XML external entity
    "CWE-611": {
        "smt": None,
        "cocci": None,
        "joern": True,
        "codeql": "py/xxe",
        "sinks": ["etree.parse", "fromstring", "parseString",
                  "simplexml_load_string", "XMLReader", "DocumentBuilder",
                  "xmlReadFile", "xmlParseFile", "xmlCtxtReadMemory"],
    },
    # Open redirect
    "CWE-601": {
        "smt": None,
        "cocci": None,
        "joern": True,
        "codeql": "py/url-redirection",
        "sinks": ["redirect", "sendRedirect", "header", "set_header",
                  "RedirectResponse"],
        "dark_verify": True,
        "dark_verify_statuses": ("dark", "suspicious", "finding"),
        # PHP leg: Location headers built from request params or the
        # attacker-controlled $_SERVER echoes (host header,
        # PHP_SELF, REQUEST_URI). Language-gated: every other target
        # keeps the pre-existing chain byte-identical.
        "semgrep": "php/open-redirect.yaml",
        "semgrep_langs": ("php",),
    },
    # Prototype pollution
    "CWE-1321": {
        "smt": None,
        "cocci": None,
        "joern": True,
        "codeql": "js/prototype-polluting-assignment",
        "sinks": ["merge", "extend", "assign", "defaultsDeep", "setWith",
                  "set"],
    },
    # Error handling
    # CWE-252 keeps its cocci entry; the fail_open channel joins its
    # fallback chain via fail_open_verify.FAIL_OPEN_CWES (role-bound
    # hypothesis adjudication — the contract/majority census sweep is
    # the consistency channel's leg of the CWE-252 premise split).
    "CWE-252": {
        "smt": None,
        "cocci": ["unchecked_return.cocci", "signal_sigkill_sigstop.cocci"],
        "joern": False,
        "codeql": None,
        "sinks": [],
    },
    # Improper handling of exceptional conditions — the fail-open
    # family. The fail_open channel (fallback chain, see
    # fail_open_verify.FAIL_OPEN_CWES) is the verifier; these keys
    # cover the corroborating stock tools only.
    "CWE-703": {"smt": None, "cocci": None, "joern": False,
                "codeql": None, "sinks": []},
    "CWE-636": {"smt": None, "cocci": None, "joern": False,
                "codeql": None, "sinks": []},   # not failing securely
    "CWE-391": {"smt": None, "cocci": None, "joern": False,
                "codeql": None, "sinks": []},   # unchecked error condition
    "CWE-390": {"smt": None, "cocci": None, "joern": False,
                "codeql": None, "sinks": []},   # detected error, no action
    "CWE-476": {
        "smt": "check-null-propagation",
        "cocci": "missing_null_check.cocci",
        "joern": False,
        # cpp-queries carries no null-dereference @id (the
        # so-named variants are experimental-tree, which the
        # resolver never dispatches). Of the stock cwe-476-tagged
        # queries, cpp/missing-null-test is the one that detects
        # the dereference itself (returned pointer dereferenced
        # without a null check); the others detect null-check
        # INCONSISTENCY, not the deref.
        "codeql": "cpp/missing-null-test",
        "sinks": [],
    },
    # Improper neutralization of escape/control sequences — the
    # terminal-escape-injection shape: attacker-influenced bytes
    # printed raw to the operator's terminal (display spoofing /
    # terminal control). Detection-grade: joern taint to the raw
    # terminal-print sinks (CWE-90/829 precedent: joern+sinks-only
    # entries are real chains); the hypothesis-keyword semgrep leg
    # (hypothesis_mapping "terminal escape"/"escape sequence")
    # carries the printf-%s-of-bare-variable unsafe shape. No stock
    # CodeQL query adjudicates escape-sequence neutralization.
    "CWE-150": {
        "smt": None,
        "cocci": None,
        "joern": True,
        "codeql": None,
        "sinks": ["printf", "fprintf", "vprintf", "vfprintf",
                  "dprintf", "fputs", "puts", "fwrite"],
    },
    # Format string
    "CWE-134": {
        "smt": None,
        "cocci": "format_string.cocci",
        "semgrep": "c/format-string-taint.yaml",
        "joern": True,
        "codeql": "cpp/non-constant-format",
        "sinks": ["printf", "fprintf", "sprintf", "syslog"],
        "dark_verify": True,
        "dark_verify_statuses": ("dark", "suspicious", "finding"),
    },
    # Use-after-free / double-free
    # CWE-416 keeps its full entry; the ptr_lifecycle channel joins
    # its fallback chain additively (ptr_lifecycle.PTR_LIFECYCLE_CWES
    # — the alias-hop class the flow tools miss; the consistency-
    # joins-CWE-252 precedent). dark_verify eligibility doubles as
    # the channel's dynamic-receipt escalator.
    "CWE-416": {
        "smt": "check-early-release",
        # Two standing witness shapes: sequential free-then-use, and
        # the teardown race (async callback cancel then free of the
        # callback container).
        "cocci": ["use_after_free.cocci", "teardown_lifetime.cocci",
                  "kfree_not_rcu.cocci", "rcu_dereference_outside_rcu.cocci",
                  "rcu_no_lock.cocci", "use_after_fclose.cocci",
                  "use_after_unlock.cocci", "unsafe_list_del.cocci"],
        "joern": True,
        "codeql": "cpp/use-after-free",
        "sinks": ["kfree", "kfree_rcu", "free", "vfree", "kvfree",
                  "kfree_sensitive", "devm_kfree"],
        "dark_verify": True,
        "dark_verify_statuses": ("dark", "suspicious", "finding"),
    },
    # Expired-pointer dereference / operation-after-release — the
    # alias-hop lifecycle family. Channel-owned: the ptr_lifecycle
    # channel (fallback chain, see
    # ptr_lifecycle.PTR_LIFECYCLE_CWES) is the verifier; no stock
    # tool adjudicates the cached-alias hop.
    "CWE-825": {"smt": None, "cocci": None, "joern": False,
                "codeql": None, "sinks": []},
    "CWE-672": {"smt": None, "cocci": "use_after_close.cocci", "joern": False,
                "codeql": None, "sinks": []},
    "CWE-415": {
        "smt": "check-early-release",
        "cocci": "double_free.cocci",
        "joern": True,
        "codeql": "cpp/use-after-free",
        "sinks": ["kfree", "kfree_rcu", "free", "vfree", "kvfree"],
    },
    # Concurrency
    "CWE-362": {
        "smt": "check-lock-domain",
        # lock imbalance, plus the split access-check shape (creds
        # read under RCU, dumpability read after the section closes).
        "cocci": ["lock_imbalance.cocci", "rcu_split_decision.cocci",
                  "atomic_check_then_act.cocci", "lock_scope_gap.cocci",
                  "missing_memory_barrier.cocci"],
        "joern": False,
        "codeql": None,
        "sinks": [],
    },
    "CWE-367": {
        "smt": "check-toctou",
        "cocci": ["toctou_stat_open.cocci", "double_fetch.cocci",
                  "toctou_check_use.cocci"],
        "joern": False,
        "codeql": None,
        "sinks": [],
    },
    # Insecure temporary file — the race-prone name-generation APIs
    # (mktemp/tmpnam/tmpnam_r/tempnam) plus the mkstemp
    # reopen-by-path misuse; both are fixed libc vocabulary, classic
    # Coccinelle territory (the TOCTOU-family sibling of CWE-367).
    # The CodeQL leg covers the Python shape (tempfile.mktemp) and
    # degrades gracefully on other-language databases.
    "CWE-377": {
        "smt": None,
        "cocci": "insecure_temp_file.cocci",
        "joern": False,
        "codeql": "py/insecure-temporary-file",
        "sinks": [],
    },
    # CWE-667 keeps its smt/cocci entry (lock-imbalance leg); the
    # lock_region channel joins its fallback chain additively
    # (lock_region.LOCK_REGION_CWES — the invoke-callback-while-held
    # leg).
    "CWE-667": {
        "smt": "check-lock-discipline",
        "cocci": ["lock_imbalance.cocci", "callback_under_lock.cocci"],
        "joern": False,
        "codeql": None,
        "sinks": [],
    },
    # Deadlock — channel-owned: the lock_region channel (fallback
    # chain, see lock_region.LOCK_REGION_CWES) adjudicates the
    # callback-invoked-while-lock-held shape; blocking-call-under-lock
    # stays typestate territory.
    "CWE-833": {"smt": None, "cocci": "lock_order_violation.cocci", "joern": False,
                "codeql": None, "sinks": []},
    # Authentication / authorisation
    "CWE-287": {
        "smt": "check-auth-bypass",
        "cocci": None,
        "joern": True,
        "codeql": None,
        "sinks": [
            "authenticate", "verify_password", "check_credentials",
            "login", "verify_token", "jwt.decode", "check_auth",
        ],
        "dark_verify": True,
    },
    "CWE-862": {
        "smt": "check-auth-bypass",
        "cocci": None,
        "joern": True,
        "codeql": None,
        "sinks": [
            "authorize", "check_permission", "has_role", "is_admin",
            "check_access", "require_auth", "can_access",
        ],
        "dark_verify": True,
    },
    "CWE-863": {
        "smt": "check-auth-bypass",
        "cocci": None,
        "joern": True,
        "codeql": None,
        "sinks": [
            "authorize", "check_permission", "has_role", "is_admin",
            "check_access", "require_auth", "can_access",
        ],
        "dark_verify": True,
    },
    # Resource management
    # Direct local array origins can verify non-heap release. Mapping-name
    # chains remain leads until mapping results and API provenance are checked.
    "CWE-590": {
        "smt": None,
        "cocci": "free_stack_array.cocci",
        "joern": False,
        "codeql": None,
        "sinks": [],
    },
    "CWE-762": {
        "smt": None,
        "cocci": "mmap_free.cocci",
        "joern": False,
        "codeql": None,
        "sinks": [],
    },
    "CWE-401": {
        "smt": "check-resource-leak",
        "cocci": ["resource_leak_err.cocci", "realloc_losing_ptr.cocci", "mmap_leak_err.cocci"],
        "joern": False,
        "codeql": "cpp/resource-not-released-in-destructor",
        "sinks": [],
    },
    "CWE-775": {
        "smt": "check-resource-leak",
        "cocci": None,
        "joern": False,
        "codeql": None,
        "sinks": [],
    },
    # Integer narrowing
    "CWE-681": {
        "smt": "check-integer-narrowing",
        "cocci": ["sign_extension_widen.cocci", "uid_truncation.cocci"],
        "joern": False,
        "codeql": "cpp/integer-overflow-tainted",
        "sinks": [],
    },
    # Signed/unsigned conversion — the 190/681 signedness family
    # (narrowing SMT verb + sign-extension Coccinelle rule).
    "CWE-195": {
        "smt": "check-integer-narrowing",
        "cocci": ["sign_extension_widen.cocci",
                  "negative_errno_unsigned_return.cocci"],
        "joern": False,
        "codeql": "cpp/integer-overflow-tainted",
        "sinks": [],
    },
    # Type confusion / strict-aliasing punning — no static dataflow
    # channel can adjudicate; the compiler channel probes with
    # -fstrict-aliasing -Wstrict-aliasing (confirm-only, see
    # compiler_sweep.COMPILER_CWE_MAP).
    "CWE-843": {
        "smt": None,
        "cocci": None,
        "joern": False,
        "codeql": None,
        "sinks": [],
    },
    # Use of uninitialised resource — the family of the programme's
    # first suspicious→finding conversion (truncated getpeername left
    # an uninitialised BIO_ADDR tail that memcpy copied out to the
    # caller). Wired to the channels that did the promotion work:
    # joern taint to the copy-out sinks (plus the joern_flow channel,
    # see joern_verify.FLOW_CWES), the consistency census
    # (consistency_verify.CONSISTENCY_CWES), and the CodeQL
    # uninitialised-local query. The precondition sweep
    # (caller_sanitizes / function_reaches_sink) runs from the
    # review's preconditions and is CWE-independent by design.
    "CWE-908": {
        "smt": None,
        "cocci": ["copy_to_user_uninit.cocci", "init_after_register.cocci"],
        "joern": True,
        "codeql": "cpp/uninitialized-local",
        "sinks": ["memcpy", "memmove", "bcopy", "copy_to_user",
                  "put_user", "write", "send", "sendto", "sendmsg"],
    },
    # Loop with unreachable exit condition — the loop-bound family.
    # The SMT overflow verb covers the classic mechanism (counter
    # wrap / non-advancing bound arithmetic keeps the exit condition
    # unreachable); the compiler channel probes with the analyzer's
    # infinite-loop diagnostics (confirm-only, see
    # compiler_sweep.COMPILER_CWE_MAP).
    "CWE-835": {
        "smt": "check-overflow",
        "cocci": None,
        "joern": False,
        "codeql": None,
        "sinks": [],
    },
    # Insufficient verification of data authenticity — the
    # authenticity family. No static dataflow channel can adjudicate;
    # the role-bound channels are the verifiers: fail_open (a
    # verification role whose failure/absence lets data through —
    # fail_open_verify.FAIL_OPEN_CWES), the api-boundary
    # obligation check (the caller-side "must verify before passing"
    # contract — api_boundary.API_BOUNDARY_CWES), and the
    # release_order ordering leg (data released before the integrity
    # finalizer completes — release_order joins this chain additively;
    # fail_open keeps its membership).
    "CWE-345": {
        "smt": None,
        "cocci": None,
        "joern": False,
        "codeql": None,
        "sinks": [],
    },
    # Off-by-one — the truncation-boundary leg: a (v)snprintf return
    # compared with > (or flipped <) where >= is needed treats the
    # exact-fit case as untruncated (silent truncation / NUL clip).
    # Universal libc vocabulary (tier-A idiom family); CWE-193 is also
    # a consistency-census family (consistency_verify.CONSISTENCY_CWES).
    "CWE-193": {
        "smt": None,
        "cocci": "snprintf_truncation_boundary.cocci",
        "joern": False,
        "codeql": None,
        "sinks": [],
    },
    # Uninitialised variable
    "CWE-457": {
        "smt": None,
        "cocci": "uninitialized_return.cocci",
        "joern": False,
        "codeql": "cpp/uninitialized-local",
        "sinks": [],
        "dark_verify": True,
        "dark_verify_statuses": ("dark", "suspicious", "finding"),
    },
    # Unbounded allocation / accumulation family — no static dataflow
    # channel adjudicates; the resource_bounds channel (bound-witness
    # comparator, resource_bounds.RESOURCE_BOUNDS_CWES) is the
    # verifier via the fallback chain.
    "CWE-770": {
        "smt": None,
        "cocci": None,
        "joern": False,
        "codeql": None,
        "sinks": [],
    },
    "CWE-400": {
        "smt": None,
        "cocci": None,
        "joern": False,
        "codeql": None,
        "sinks": [],
    },
    "CWE-772": {
        "smt": None,
        "cocci": None,
        "joern": False,
        "codeql": None,
        "sinks": [],
    },
    # Release-before-verify family (EFAIL shape) — the release_order
    # channel (dominance comparator,
    # release_order.RELEASE_ORDER_CWES) is the verifier via the
    # fallback chain.
    "CWE-354": {
        "smt": None,
        "cocci": None,
        "joern": False,
        "codeql": None,
        "sinks": [],
    },
    "CWE-347": {
        "smt": None,
        "cocci": None,
        "joern": False,
        "codeql": None,
        "sinks": [],
    },
    # Incomplete internal state distinction — the protocol_state
    # channel (census-driven invariant harness + lead legs,
    # protocol_state.PROTOCOL_STATE_CWES) is the verifier. The
    # dead-state lead carries CWE-563 in its lead dict only (leads
    # are not hypotheses — no dispatch key).
    "CWE-372": {
        "smt": None,
        "cocci": None,
        "joern": False,
        "codeql": None,
        "sinks": [],
    },
    # Inclusion of functionality from untrusted control sphere — the
    # code-inclusion taint shape. The joern+sinks-only entry follows
    # the CWE-90 precedent; the code-loading sink vocabulary extends
    # the include/require names CWE-22 already carries. NOTE: the
    # joern runner matches dotted sinks by trailing segment
    # (``sink.split(".")[-1]``), so ``System.load`` would degrade to
    # the ultra-generic ``load`` (yaml.load/json.load/pickle.load…) —
    # deliberately omitted; ``System.loadLibrary`` keeps its
    # distinctive tail.
    "CWE-829": {
        "smt": None,
        "cocci": None,
        "joern": True,
        "codeql": None,
        "sinks": ["include", "include_once", "require", "require_once",
                  "dlopen", "LoadLibrary", "LoadLibraryA", "LoadLibraryW",
                  "System.loadLibrary",
                  "importlib.import_module", "__import__"],
    },
    # PHP web-audit families — the curated semgrep rule file is the
    # verifying channel (a new dispatch key, resolved by
    # resolve_semgrep_rule_for_cwe). The rules self-select via their
    # ``languages: [php]`` key AND the chain builder drops the leg for
    # non-matching targets via ``semgrep_langs`` — so on C/C++ targets
    # these classes keep their pre-entry behaviour exactly (empty
    # chain, loud unmapped warning, checker-synthesis seeding) instead
    # of dispatching a rule that scans nothing.
    #
    # CRLF injection into protocol streams: request data reaching a
    # socket write / protocol command string with CR/LF intact. The
    # C/C++ leg is the protocol-line residual rule (format literal
    # with a trailing "\r\n" passing a bare variable, no strip) —
    # per-language routing via semgrep_by_lang; the php keys keep
    # their original single-rule form.
    "CWE-93": {
        "smt": None,
        "cocci": None,
        "joern": False,
        "codeql": None,
        "sinks": [],
        "semgrep": "php/crlf-injection.yaml",
        "semgrep_langs": ("php",),
        "semgrep_by_lang": {
            "c": "c/crlf-protocol-line.yaml",
            "cpp": "c/crlf-protocol-line.yaml",
        },
    },
    # Unsafe reflection: tainted variable function / callable /
    # class-name / method-name selection.
    "CWE-470": {
        "smt": None,
        "cocci": None,
        "joern": False,
        "codeql": None,
        "sinks": [],
        "semgrep": "php/unsafe-reflection.yaml",
        "semgrep_langs": ("php",),
    },
    # Argument injection: tainted data in a shell command string with
    # no escapeshellarg (escapeshellcmd does not quote argument
    # boundaries — the rule encodes that).
    "CWE-88": {
        "smt": None,
        "cocci": None,
        "joern": False,
        "codeql": None,
        "sinks": [],
        "semgrep": "php/argument-injection.yaml",
        "semgrep_langs": ("php",),
    },
    # Improper encoding for the output context — the honestly
    # expressible sub-shapes only. PHP: the htmlspecialchars-without-
    # ENT_QUOTES attribute residual (semgrep leg only — the PHP chain
    # shape is unchanged from before the C legs existed). C/C++: the
    # quoted-string escape residual (escapes one of quote/backslash
    # but not the other) plus the joern legs (generic taint +
    # flow-reachability, see joern_verify.FLOW_CWES) for taint-
    # reaches-emitter-unsanitized hypotheses. The joern legs are
    # language-gated to c/cpp (joern_langs): the seed sinks are libc
    # emitters and the lane's fixtures are C — exposing other
    # languages needs its own fixture evidence first. Sinks are
    # SEED-tier, used only to bind hypothesis prose — the per-target
    # vocabulary arrives via the IRIS-synthesised specs at runtime,
    # and the flow lane's confirms are detection-grade
    # (joern:flow-encoding).
    "CWE-116": {
        "smt": None,
        "cocci": None,
        "joern": True,
        "joern_langs": ("c", "cpp"),
        "codeql": None,
        "sinks": ["fwrite", "fputs", "send", "write", "fprintf",
                  "dprintf"],
        "semgrep": "php/attr-encoding.yaml",
        "semgrep_langs": ("php",),
        "semgrep_by_lang": {
            "c": "c/quoted-string-escape.yaml",
            "cpp": "c/quoted-string-escape.yaml",
        },
    },
    # Weak crypto in a security context: md5/sha1 password digests
    # (name-anchored — a checksum/etag md5 never fires).
    "CWE-327": {
        "smt": None,
        "cocci": None,
        "joern": False,
        "codeql": None,
        "sinks": [],
        "semgrep": "php/weak-password-hash.yaml",
        "semgrep_langs": ("php",),
    },
    # Weak PRNG for security material: mt_rand/rand/uniqid stored
    # under token/secret/nonce-shaped names (name-anchored — bare
    # mt_rand jitter never fires).
    "CWE-338": {
        "smt": None,
        "cocci": None,
        "joern": False,
        "codeql": None,
        "sinks": [],
        "semgrep": "php/weak-prng-token.yaml",
        "semgrep_langs": ("php",),
    },
    # Symlink following — the TOCTOU family's link-resolution shape:
    # a path checked and then re-resolved through an
    # attacker-replaceable link. Same libc vocabulary and adjudicators
    # as CWE-367; the CodeQL leg is the pack's TOCTOU query (tagged
    # cwe-367 — cpp-queries carries no symlink-specific @id; the
    # stat/access-then-open race it detects is the mechanism both
    # classes share).
    "CWE-59": {
        "smt": "check-toctou",
        "cocci": "toctou_stat_open.cocci",
        "joern": False,
        "codeql": "cpp/toctou-race-condition",
        "sinks": [],
    },
    # UNIX symbolic link following — the CWE-59 child; same
    # mechanism, same chain.
    "CWE-61": {
        "smt": "check-toctou",
        "cocci": "toctou_stat_open.cocci",
        "joern": False,
        "codeql": "cpp/toctou-race-condition",
        "sinks": [],
    },
    # External control of file name or path — the parent shape of
    # path traversal; the tainted-path sink vocabulary and the CodeQL
    # query (py/path-injection is tagged cwe-073) are shared with
    # CWE-22/23.
    "CWE-73": {
        "smt": None,
        "cocci": None,
        "joern": True,
        "codeql": "py/path-injection",
        "sinks": ["open", "fopen", "readFile", "readFileSync",
                  "file_get_contents", "os.path.join", "send_file",
                  "sendFile", "include", "require_once"],
    },
    # Log injection: tainted data reaching a log emitter with CR/LF /
    # control characters intact — taint-verifiable (contrast the
    # policy-parked operational-logging classes in
    # CWE_NOT_TOOL_VERIFIABLE, which ask about ABSENT or insufficient
    # logging). The curated taint rule declares its own languages and
    # the leg is dropped for other targets (semgrep_langs); the
    # CodeQL leg (tagged cwe-117) covers Python databases.
    "CWE-117": {
        "smt": None,
        "cocci": None,
        "joern": False,
        "codeql": "py/log-injection",
        "sinks": [],
        "semgrep": "injection/log-injection.yaml",
        "semgrep_langs": ("python", "go", "java", "javascript",
                          "typescript"),
    },
    # Improper validation of array index — the OOB family keyed on
    # the index rather than the buffer. The SMT OOB verb covers the
    # index-arithmetic mechanism; cpp-queries carries no bare
    # cwe-129-only adjudicator beyond the pack's index-validation
    # query (tagged cwe-129), which flags tainted indexes with
    # unclear bounds checks.
    "CWE-129": {
        "smt": "check-oob",
        "cocci": None,
        "joern": False,
        "codeql": "cpp/unclear-array-index-validation",
        "sinks": [],
    },
    # Improper privilege management — cpp-queries carries no bare
    # cwe-269 @id; the pack's privilege-management adjudicator is the
    # privilege-drop ordering query (tagged cwe-273), which detects
    # the out-of-order / unchecked setuid/setgid drop sequence — the
    # class's dominant statically-statable C shape. The @id resolves
    # from the pack's experimental/ directory; dispatch resolves by
    # @id and runs the resolved query path, so the location changes
    # nothing mechanically — but the pack maintainers' precision bar
    # for experimental queries is lower than for default-suite ones.
    # The leg is deliberately narrow: no-match stays inconclusive,
    # never refuted.
    "CWE-269": {
        "smt": None,
        "cocci": None,
        "joern": False,
        "codeql": "cpp/drop-linux-privileges-outoforder",
        "sinks": [],
    },
    # Cleartext storage of sensitive information — the persistent-
    # store sibling of CWE-532. Contrast the policy-parked CWE-316
    # (cleartext in memory): here the sink is a durable, attacker-
    # readable observable (file/DB write), so the CodeQL taint query
    # (tagged cwe-312) can adjudicate the flow.
    "CWE-312": {
        "smt": None,
        "cocci": None,
        "joern": False,
        "codeql": "py/clear-text-storage-sensitive-data",
        "sinks": [],
    },
    # Temporary file with insecure creation semantics — the CWE-377
    # sibling (directory-permission variant); the observable
    # mechanism is the same race-prone name-generation vocabulary
    # (mktemp/tmpnam/tempnam, reopen-by-path), so the chain mirrors
    # CWE-377.
    "CWE-379": {
        "smt": None,
        "cocci": "insecure_temp_file.cocci",
        "joern": False,
        "codeql": "py/insecure-temporary-file",
        "sinks": [],
    },
    # Improper cleanup on error/exception path — the error-path leak
    # shapes encoded by the allocation and mapping rules (early return
    # with the resource still live); both remain detection candidates.
    "CWE-460": {
        "smt": "check-resource-leak",
        "cocci": ["resource_leak_err.cocci", "mmap_leak_err.cocci"],
        "joern": False,
        "codeql": None,
        "sinks": [],
    },
    # Sensitive data written to log output — the name-anchored
    # secret-to-log-emitter flow is taint/pattern-verifiable
    # (contrast the policy-parked CWE-778/223, which ask about ABSENT
    # logging). Curated rule declares its languages; the CodeQL leg
    # (tagged cwe-532) covers Python databases.
    "CWE-532": {
        "smt": None,
        "cocci": None,
        "joern": False,
        "codeql": "py/clear-text-logging-sensitive-data",
        "sinks": [],
        "semgrep": "logging/logs-secrets.yaml",
        "semgrep_langs": ("python", "java", "javascript"),
    },
    # Duplicate operations on a resource — the double-close family;
    # both rules encode the operate-twice mechanism (plain fd
    # double-close, and the fdopendir/closedir-then-close alias).
    "CWE-675": {
        "smt": None,
        "cocci": ["double_close.cocci", "fdopendir_double_close.cocci"],
        "joern": False,
        "codeql": None,
        "sinks": [],
    },
    # Source-bound integer division/remainder faults; caller reachability is separate.
    "CWE-369": {
        "smt": "check-integer-division",
        "cocci": ["division_by_zero.cocci"],
        "joern": False,
        "codeql": None,
        "sinks": [],
    },
    # Incorrect calculation — the pillar over the arithmetic family.
    # The SMT overflow verb plus the calculation-shape rules
    # (shift-exceeds-width, unchecked division) cover the mechanisms
    # a deterministic tool can state; other calculation shapes reach
    # the SMT leg only.
    "CWE-682": {
        "smt": "check-overflow",
        "cocci": ["shift_overflow.cocci", "division_by_zero.cocci"],
        "joern": False,
        "codeql": None,
        "sinks": [],
    },
    # XML entity expansion (billion laughs) — the CWE-611 sibling;
    # same parser-sink vocabulary, and the CodeQL leg is the
    # entity-expansion query (tagged cwe-776).
    "CWE-776": {
        "smt": None,
        "cocci": None,
        "joern": True,
        "codeql": "py/xml-bomb",
        "sinks": ["etree.parse", "fromstring", "parseString",
                  "simplexml_load_string", "XMLReader", "DocumentBuilder",
                  "xmlReadFile", "xmlParseFile", "xmlCtxtReadMemory"],
    },
    # Reliance on untrusted inputs in a security decision — taint
    # reaching a decision callee is exactly the class's question, so
    # the sink vocabulary is the CWE-863 authorisation set. No
    # dark_verify: that heuristic's calibration evidence covers the
    # authn/authz families only.
    "CWE-807": {
        "smt": "check-auth-bypass",
        "cocci": None,
        "joern": True,
        "codeql": None,
        "sinks": [
            "authorize", "check_permission", "has_role", "is_admin",
            "check_access", "require_auth", "can_access",
        ],
    },
    # Excessive iteration — the CWE-835 parent; same loop-bound
    # mechanisms and the same verifiers (SMT overflow verb for
    # wrapping / non-advancing bound arithmetic, compiler channel for
    # the locally-provable shapes — see
    # compiler_sweep.COMPILER_CWE_MAP).
    "CWE-834": {
        "smt": "check-overflow",
        "cocci": None,
        "joern": False,
        "codeql": None,
        "sinks": [],
    },
    # Improperly controlled modification of dynamically-determined
    # object attributes (mass assignment / object injection) — the
    # CWE-1321 sibling; the recursive-merge/setter sink vocabulary is
    # the same set prototype pollution rides.
    "CWE-915": {
        "smt": None,
        "cocci": None,
        "joern": True,
        "codeql": None,
        "sinks": ["merge", "extend", "assign", "defaultsDeep", "setWith",
                  "set"],
    },
    # Communication channel to unintended endpoints — the statically
    # statable shape is disabled TLS peer verification
    # (verify=False / trust-all managers), which the curated rule
    # encodes for its declared languages.
    "CWE-923": {
        "smt": None,
        "cocci": None,
        "joern": False,
        "codeql": None,
        "sinks": [],
        "semgrep": "auth/tls-skip-verify.yaml",
        "semgrep_langs": ("python", "java", "javascript", "typescript"),
    },
    # Improper neutralization in data-query logic (NoSQL injection) —
    # the curated taint rule ($where / operator-injection shapes) is
    # the verifying channel for its declared languages.
    "CWE-943": {
        "smt": None,
        "cocci": None,
        "joern": False,
        "codeql": None,
        "sinks": [],
        "semgrep": "injection/nosql-taint.yaml",
        "semgrep_langs": ("javascript", "typescript", "python"),
    },
    # Regex denial of service — tainted input reaching a
    # backtracking-vulnerable pattern (curated taint rule) or the
    # pattern itself being catastrophic (CodeQL redos query, tagged
    # cwe-1333).
    "CWE-1333": {
        "smt": None,
        "cocci": None,
        "joern": False,
        "codeql": "py/redos",
        "sinks": [],
        "semgrep": "injection/regex-dos.yaml",
        "semgrep_langs": ("python", "javascript", "typescript", "java"),
    },
    # Server-side template injection — tainted data compiled as a
    # template; the curated taint rule is the verifying channel for
    # its declared languages.
    "CWE-1336": {
        "smt": None,
        "cocci": None,
        "joern": False,
        "codeql": None,
        "sinks": [],
        "semgrep": "injection/ssti-taint.yaml",
        "semgrep_langs": ("python", "go", "java", "javascript",
                          "typescript"),
    },
    # Uncontrolled recursion — no static dataflow channel adjudicates
    # recursion depth; the compiler channel probes with
    # -Winfinite-recursion (confirm-only, see
    # compiler_sweep.COMPILER_CWE_MAP), the CWE-843/835 precedent.
    "CWE-674": {
        "smt": None,
        "cocci": None,
        "joern": False,
        "codeql": None,
        "sinks": [],
    },
    # Fail-open / error-handling family extensions — the fail_open
    # channel (fail_open_verify.FAIL_OPEN_CWES) is the verifier via
    # the fallback chain: CWE-754/755 are the CWE-703 children
    # (improper check / improper handling of exceptional conditions),
    # CWE-392 is the missing-error-report sibling of CWE-390/391, and
    # CWE-346 (origin validation error) is the CWE-345 authenticity
    # child — a verification role whose failure or absence lets the
    # data through.
    "CWE-754": {
        "smt": None,
        "cocci": None,
        "joern": False,
        "codeql": None,
        "sinks": [],
    },
    "CWE-755": {
        "smt": None,
        "cocci": None,
        "joern": False,
        "codeql": None,
        "sinks": [],
    },
    "CWE-392": {
        "smt": None,
        "cocci": None,
        "joern": False,
        "codeql": None,
        "sinks": [],
    },
    "CWE-346": {
        "smt": None,
        "cocci": None,
        "joern": False,
        "codeql": None,
        "sinks": [],
    },
    # Improper following of specification by caller — the
    # caller-contract violation is exactly the asserted-obligation-
    # at-call-sites question the api_boundary channel answers
    # (api_boundary.API_BOUNDARY_CWES), unconditionally like CWE-345.
    "CWE-573": {
        "smt": None,
        "cocci": None,
        "joern": False,
        "codeql": None,
        "sinks": [],
    },
    # Memory allocation with excessive size value — the
    # attacker-influenced allocation-size shape of the unbounded-
    # allocation family; the resource_bounds channel (bound-witness
    # comparator, resource_bounds.RESOURCE_BOUNDS_CWES) is the
    # verifier via the fallback chain.
    "CWE-789": {
        "smt": None,
        "cocci": None,
        "joern": False,
        "codeql": None,
        "sinks": [],
    },
    # Stack address escape — return or assignment of a local array's
    # address to a pointer that outlives the function scope; the
    # dual-layer model rule (the stack_return detector's syntactic
    # corroboration leg).
    "CWE-562": {
        "smt": None,
        "cocci": "stack_addr_escape.cocci",
        "joern": False,
        "codeql": None,
        "sinks": [],
    },
    # Compiler removal of security-critical code — the dead-store
    # erasure shape: memset immediately before free, which the compiler
    # may remove as a dead write.
    "CWE-14": {
        "smt": None,
        "cocci": "dead_memset_free.cocci",
        "joern": False,
        "codeql": None,
        "sinks": [],
    },
    # Improper null termination — strncpy without subsequent NUL
    # assignment, followed by a string read that assumes termination.
    "CWE-170": {
        "smt": None,
        "cocci": "strncpy_no_nul.cocci",
        "joern": False,
        "codeql": None,
        "sinks": [],
    },
    # Creation of chroot jail without changing working directory —
    # chroot() without chdir("/") leaves CWD outside the new root.
    "CWE-243": {
        "smt": None,
        "cocci": "chroot_no_chdir.cocci",
        "joern": False,
        "codeql": None,
        "sinks": [],
    },
    # Improper clearing of heap memory before release — secret-named
    # buffers freed without recognised clearing (sensitive_data_leak).
    "CWE-244": {
        "smt": None,
        "cocci": "sensitive_data_leak.cocci",
        "joern": False,
        "codeql": None,
        "sinks": [],
    },
    # Incorrect check of function return value — IS_ERR used where
    # PTR_ERR is needed (boolean vs errno).
    "CWE-253": {
        "smt": None,
        "cocci": "is_err_not_ptr_err.cocci",
        "joern": False,
        "codeql": None,
        "sinks": [],
    },
    # Signal handler race condition — async-signal-unsafe calls
    # (stdio, allocator) inside registered signal handlers.
    "CWE-364": {
        "smt": None,
        "cocci": "signal_handler_unsafe.cocci",
        "joern": False,
        "codeql": None,
        "sinks": [],
    },
    # Exposure of file descriptor to unintended control sphere —
    # socket/accept without close-on-exec, risking fd inheritance
    # across fork/exec.
    "CWE-403": {
        "smt": None,
        "cocci": "socket_no_cloexec.cocci",
        "joern": False,
        "codeql": None,
        "sinks": [],
    },
    # Improper resource shutdown or release — popen stream closed with
    # fclose instead of pclose (child process status lost, possible
    # zombie).
    "CWE-404": {
        "smt": None,
        "cocci": "popen_fclose.cocci",
        "joern": False,
        "codeql": None,
        "sinks": [],
    },
    # Incorrect pointer scaling — double sizeof in allocation or
    # stride expressions (repeated width factor).
    "CWE-468": {
        "smt": None,
        "cocci": "double_sizeof.cocci",
        "joern": False,
        "codeql": None,
        "sinks": [],
    },
    # Use of potentially dangerous function — inet_ntoa double call
    # with shared static buffer (both pointers alias the same storage).
    "CWE-676": {
        "smt": None,
        "cocci": "inet_ntoa_double_call.cocci",
        "joern": False,
        "codeql": None,
        "sinks": [],
    },
    # Function call with incorrect order of arguments — double
    # byte-order conversion that cancels out (identity pair).
    "CWE-683": {
        "smt": None,
        "cocci": "double_byteswap.cocci",
        "joern": False,
        "codeql": None,
        "sinks": [],
    },
    # Function call with incorrect argument type — va_arg extraction
    # with an unpromoted type (char, short, float before default
    # promotion).
    "CWE-686": {
        "smt": None,
        "cocci": "va_arg_mismatch.cocci",
        "joern": False,
        "codeql": None,
        "sinks": [],
    },
    # Function call with incorrect variable or reference as argument —
    # fcntl descriptor/status flag domain confusion (F_SETFD with
    # status flags or F_SETFL with descriptor flags).
    "CWE-688": {
        "smt": None,
        "cocci": "fcntl_flag_domain.cocci",
        "joern": False,
        "codeql": None,
        "sinks": [],
    },
    # Incorrect permission assignment for critical resource — open
    # with O_CREAT/O_TMPFILE but no mode argument.
    "CWE-732": {
        "smt": None,
        "cocci": "open_creat_no_mode.cocci",
        "joern": False,
        "codeql": None,
        "sinks": [],
    },
    # Free of pointer not at start of buffer — deallocation of an
    # interior pointer (pointer arithmetic at free site).
    "CWE-761": {
        "smt": None,
        "cocci": "free_nonbase_ptr.cocci",
        "joern": False,
        "codeql": None,
        "sinks": [],
    },
    # Multiple locks of a critical resource (deadlock class) —
    # sleeping allocation under spinlock and sleep/wait calls in
    # spinlock scope.
    "CWE-764": {
        "smt": None,
        "cocci": ["gfp_kernel_under_spinlock.cocci",
                  "sleep_under_spinlock.cocci"],
        "joern": False,
        "codeql": None,
        "sinks": [],
    },
    # ── Synthesis-owned classes ─────────────────────────────────────
    # Entries below carry ``synthesis_owned``: no stock cocci rule,
    # curated semgrep rule, CodeQL @id, SMT verb, or fallback channel
    # states the class's harm mechanism, so the deliberately empty
    # chain routes suspicious verdicts to on-demand checker synthesis
    # as the designed verifier (see synthesis_owned() below). The
    # marker only downgrades the unmapped-class log line — chain
    # construction and synthesis candidacy are unchanged.
    #
    # Canonicalisation / normalisation family: the defect is a
    # missing or mis-ordered transform relative to the TARGET'S
    # canonical form (path equivalence, Unicode, case folding,
    # validate-before-canonicalise) — no fixed pattern or sink
    # vocabulary states what canonical means for a given target.
    "CWE-41": {"smt": None, "cocci": None, "joern": False,
               "codeql": None, "sinks": [], "synthesis_owned": True},
    "CWE-176": {"smt": None, "cocci": None, "joern": False,
                "codeql": None, "sinks": [], "synthesis_owned": True},
    "CWE-178": {"smt": None, "cocci": None, "joern": False,
                "codeql": None, "sinks": [], "synthesis_owned": True},
    "CWE-180": {"smt": None, "cocci": None, "joern": False,
                "codeql": None, "sinks": [], "synthesis_owned": True},
    "CWE-1289": {"smt": None, "cocci": None, "joern": False,
                 "codeql": None, "sinks": [], "synthesis_owned": True},
    # Allow/deny-list correctness: whether a permissive entry or a
    # missing deny entry is harmful is a list-completeness judgment
    # against the target's semantics, not a fixed pattern.
    "CWE-183": {"smt": None, "cocci": None, "joern": False,
                "codeql": None, "sinks": [], "synthesis_owned": True},
    "CWE-184": {"smt": None, "cocci": None, "joern": False,
                "codeql": None, "sinks": [], "synthesis_owned": True},
    # Incorrect regular expression: the claim is that a SPECIFIC
    # pattern fails to match its intended language — a per-pattern
    # semantic assertion (the DoS shape has its own entry, CWE-1333).
    "CWE-185": {"smt": None, "cocci": None, "joern": False,
                "codeql": None, "sinks": [], "synthesis_owned": True},
    # Information-exposure family remainders: which datum is
    # sensitive and which channel is attacker-visible are target
    # semantics; the tool-statable sub-shapes have their own entries
    # (CWE-312 storage, CWE-532 logs) and CWE-200 is the pillar.
    # CWE-214/526 (sensitive data in argv / environment) and CWE-522
    # (insufficiently protected credentials) name protection
    # judgments whose statable members are covered elsewhere
    # (CWE-327/312/532).
    "CWE-200": {"smt": None, "cocci": None, "joern": False,
                "codeql": None, "sinks": [], "synthesis_owned": True},
    "CWE-214": {"smt": None, "cocci": None, "joern": False,
                "codeql": None, "sinks": [], "synthesis_owned": True},
    "CWE-522": {"smt": None, "cocci": None, "joern": False,
                "codeql": None, "sinks": [], "synthesis_owned": True},
    "CWE-526": {"smt": None, "cocci": None, "joern": False,
                "codeql": None, "sinks": [], "synthesis_owned": True},
    # Interpretation-conflict / comparison-semantics families: the
    # harm depends on which pair of interpreters, which behaviour
    # ordering, or which comparison factors the target composes —
    # no stock pattern generalises across targets.
    "CWE-349": {"smt": None, "cocci": None, "joern": False,
                "codeql": None, "sinks": [], "synthesis_owned": True},
    "CWE-436": {"smt": None, "cocci": None, "joern": False,
                "codeql": None, "sinks": [], "synthesis_owned": True},
    "CWE-696": {"smt": None, "cocci": None, "joern": False,
                "codeql": None, "sinks": [], "synthesis_owned": True},
    "CWE-697": {"smt": None, "cocci": None, "joern": False,
                "codeql": None, "sinks": [], "synthesis_owned": True},
    "CWE-1023": {"smt": None, "cocci": None, "joern": False,
                 "codeql": None, "sinks": [], "synthesis_owned": True},
    # Externally accessible lock: whether the lock primitive is
    # reachable by an external actor is a deployment property, not a
    # code pattern.
    "CWE-412": {"smt": None, "cocci": None, "joern": False,
                "codeql": None, "sinks": [], "synthesis_owned": True},
    # Untrusted search path / uncontrolled search-path element: the
    # defect is a constant-code property (which directories the
    # loader consults, in what order) — not a dataflow; adjudication
    # needs the target's loader configuration.
    "CWE-426": {"smt": None, "cocci": None, "joern": False,
                "codeql": None, "sinks": [], "synthesis_owned": True},
    "CWE-427": {"smt": None, "cocci": None, "joern": False,
                "codeql": None, "sinks": [], "synthesis_owned": True},
    # Pillar / class-level abstractions naming no single mechanism
    # (resource exposure, always-incorrect control flow, incorrect
    # provided functionality, protection-mechanism failure, duplicate
    # identifiers, incorrectly resolved reference): the concrete
    # children with statable mechanisms have their own entries.
    "CWE-668": {"smt": None, "cocci": None, "joern": False,
                "codeql": None, "sinks": [], "synthesis_owned": True},
    "CWE-670": {"smt": None, "cocci": None, "joern": False,
                "codeql": None, "sinks": [], "synthesis_owned": True},
    "CWE-684": {"smt": None, "cocci": None, "joern": False,
                "codeql": None, "sinks": [], "synthesis_owned": True},
    "CWE-693": {"smt": None, "cocci": None, "joern": False,
                "codeql": None, "sinks": [], "synthesis_owned": True},
    "CWE-694": {"smt": None, "cocci": None, "joern": False,
                "codeql": None, "sinks": [], "synthesis_owned": True},
    "CWE-706": {"smt": None, "cocci": None, "joern": False,
                "codeql": None, "sinks": [], "synthesis_owned": True},
    # Configuration / content families with no static observable
    # (missing custom error page, insecure default initialisation,
    # spreadsheet-formula neutralisation for generated CSV, numeric
    # precision adequacy, LLM prompt-injection neutralisation): the
    # asserted defect is target-policy-relative.
    "CWE-756": {"smt": None, "cocci": None, "joern": False,
                "codeql": None, "sinks": [], "synthesis_owned": True},
    "CWE-1188": {"smt": None, "cocci": None, "joern": False,
                 "codeql": None, "sinks": [], "synthesis_owned": True},
    "CWE-1236": {"smt": None, "cocci": None, "joern": False,
                 "codeql": None, "sinks": [], "synthesis_owned": True},
    "CWE-1339": {"smt": None, "cocci": None, "joern": False,
                 "codeql": None, "sinks": [], "synthesis_owned": True},
    "CWE-1427": {"smt": None, "cocci": None, "joern": False,
                 "codeql": None, "sinks": [], "synthesis_owned": True},
}

# Classes a deterministic tool CANNOT adjudicate — by policy, not by
# gap. Two family shapes qualify: quality/operational properties
# (CWE-778/1164 — not exploitability claims at all), and security
# properties whose adjudicating fact lives outside any static tool's
# observables (CWE-316/323 — data sensitivity, cross-invocation value
# recurrence). Either way, no tool output (pattern match, taint path,
# SMT model) can state the harm, so a synthesized checker
# "confirming" one is always a shape assertion, never evidence.
# Suspicious verdicts in these families stay at hypothesis grade with
# the reason recorded — they are NOT on-demand checker-synthesis
# candidates (the long instrumented run watched synthesis promote
# empty-audit-hook and irrelevant-code shapes to finding/high on
# self-referential pattern matches).
#
# Known gap (next pass): the park is class-exact, so logging-family
# CWE drift bypasses it — a review emitting the operational-logging
# neighbour CWE-779 (logging of excessive data) is a concrete class
# and keeps the synthesis lane open. NOT CWE-117 (log injection) or
# CWE-532 (secret written to log), which are taint-verifiable and
# carry dispatch entries — they must never be parked. Extend the
# family or add drift telemetry when a run shows drift evidence.
CWE_NOT_TOOL_VERIFIABLE: dict[str, str] = {
    # Insufficient logging: "enough logging" is an operational
    # detectability judgment; absence of a log call names no harm
    # mechanism a tool could test.
    "CWE-778": (
        "insufficient logging is an operational/detectability "
        "property — no deterministic tool output can adjudicate "
        "'enough logging'; not an exploitability claim"
    ),
    # Irrelevant code: a code-quality property; a pattern matching
    # dead/extraneous code asserts a shape, not attacker-facing harm.
    "CWE-1164": (
        "irrelevant/extraneous code is a code-quality property with "
        "no attacker-facing harm mechanism for a tool to test"
    ),
    # Cleartext sensitive data in memory: which values are sensitive
    # and whether an attacker holds a disclosure primitive are
    # semantic judgments outside static observables; a
    # missing-scrub/missing-mlock match is a shape, not evidence
    # (contrast CWE-908, where the uninitialised-copy-out FLOW is the
    # harm and taint adjudicates it).
    "CWE-316": (
        "cleartext sensitive data in memory is a semantic "
        "memory-hygiene property — which data is sensitive and "
        "whether a disclosure primitive exists are judgments no "
        "deterministic tool output can adjudicate; a missing-scrub "
        "match asserts a shape, not harm"
    ),
    # Nonce/IV reuse: uniqueness is a cross-invocation protocol
    # property — whether a value recurs under the same key at runtime
    # is not decidable from any single static match (a constant-IV
    # literal is one corner, and even that match does not establish
    # reuse under one key).
    "CWE-323": (
        "nonce/IV reuse is a cross-invocation crypto-protocol "
        "property — whether a value recurs under the same key at "
        "runtime is outside every static tool's observables; a match "
        "on IV construction asserts a shape, not reuse"
    ),
    # Omission of security-relevant log information: like CWE-778 an
    # operational-detectability judgment — "this log line should have
    # carried more" names no harm mechanism a tool could test. NOT
    # CWE-117 (log injection) or CWE-532 (secret written to log),
    # whose mechanisms are taint-verifiable and carry dispatch
    # entries.
    "CWE-223": (
        "omission of security-relevant log information is an "
        "operational/detectability property — no deterministic tool "
        "output can adjudicate what a log line should have carried; "
        "not an exploitability claim"
    ),
    # Insufficiently trustworthy component: component provenance and
    # maintenance trustworthiness are supply-chain judgments outside
    # any static observable in the scanned tree — a match on an
    # import or dependency declaration asserts a shape, never the
    # trust deficit.
    "CWE-1357": (
        "reliance on an insufficiently trustworthy component is a "
        "supply-chain provenance judgment — no deterministic tool "
        "output over the scanned tree can adjudicate a component's "
        "trustworthiness; a dependency match asserts a shape, not "
        "harm"
    ),
}


def _normalize_cwe(cwe: str) -> str:
    """Normalize a single identifier, optionally followed by a colon title.

    Do not guess an ID from prose or a list of IDs: an ambiguous label must
    not select a checker or bypass the non-verifiable-class policy.
    """
    normalized = (cwe or "").upper().strip()
    match = re.fullmatch(r"(?:CWE-)?([0-9]+)(?:\s*:\s*[^\r\n]+)?", normalized)
    if match and not re.search(r"\bCWE-[0-9]+", normalized[match.end(1):]):
        return f"CWE-{match.group(1)}"
    return normalized if normalized.startswith("CWE-") else f"CWE-{normalized}"


def not_tool_verifiable_reason(cwe: str) -> str:
    """Policy reason a CWE class is not tool-verifiable ('' when it is).

    Classes in :data:`CWE_NOT_TOOL_VERIFIABLE` never earn tool chains
    or synthesized checkers — findings stay at hypothesis/suspicious
    grade with this reason recorded.
    """
    return CWE_NOT_TOOL_VERIFIABLE.get(_normalize_cwe(cwe), "")


def is_placeholder_cwe(cwe: str) -> bool:
    """True when *cwe* is a placeholder, not a real class.

    Reviews emit ``CWE-NOINFO`` / ``CWE-000`` / ``CWE-Other`` when the
    model has no class in mind. Real CWE identifiers have a positive
    numeric tail; anything else is a placeholder and must not seed
    dispatch, inference bypass, or checker synthesis. Empty input is
    "absent", not a placeholder — callers handle it separately.
    """
    if not (cwe or "").strip():
        return False
    normalized = _normalize_cwe(cwe)[4:]
    if not normalized.isdigit():
        return True
    return int(normalized) == 0


def lookup(cwe: str) -> dict[str, Any] | None:
    """Look up dispatch rules for a CWE identifier.

    Accepts "CWE-78", "cwe-78", "78", and "CWE-78: OS Command Injection".
    """
    return CWE_TO_TOOL_DISPATCH.get(_normalize_cwe(cwe))


def synthesis_owned(cwe: str) -> bool:
    """True when checker synthesis is the class's designed verifier.

    Entries carrying ``synthesis_owned`` have no stock-tool chain BY
    ADJUDICATION: no cocci rule, curated semgrep rule, CodeQL @id,
    SMT verb, or fallback channel states the class's harm mechanism,
    so the deliberately empty chain routes suspicious verdicts to
    on-demand checker synthesis. The marker only selects the info-
    grade log line over the loud unmapped warning — chain
    construction and synthesis candidacy are unchanged. Language-
    gated entries (``semgrep_langs``) never carry the marker: on
    non-matching targets their empty chain keeps the loud warning,
    exactly the pre-entry behaviour those entries document.
    """
    entry = lookup(cwe)
    return bool(entry and entry.get("synthesis_owned"))


# Every gap and word-suffix run in these rows is BOUNDED: the rows
# are compiled through a loop and searched unanchored over
# hypothesis text, where an unbounded gap re-scans the tail from
# every planted keyword — quadratic-to-quartic on hostile text. A
# real hypothesis phrase separates its keywords by a few words
# (bounds of 200 chars per gap, 32 per suffix run are generous);
# beyond a bound the row stops matching and inference falls through
# to later rows or returns no CWE — the conservative direction for
# a fallback used only when the review omitted the CWE field.
_HYPOTHESIS_CWE_MAP = [
    (r"race\s+condition|data\s+race|concurrent.{0,200}(?:write|access|modif)", "CWE-362"),
    (r"toctou|time.of.check.{0,100}time.of.use|check.{0,100}then.{0,100}use.{0,100}race", "CWE-367"),
    (r"deadlock|livelock|lock.{0,200}order|double.{0,200}lock", "CWE-667"),
    (r"use.after.free|dangling.{0,200}pointer|freed?.{0,200}(?:object|memory|buffer|page).{0,200}(?:still|later).{0,200}(?:referenc|access|used|read|deref)|freed.{0,200}(?:object|memory|buffer)", "CWE-416"),
    (r"double.free|free.{0,200}twice", "CWE-415"),
    (r"(?:integer|arithmetic).{0,200}overflow|integer.{0,200}wrap", "CWE-190"),
    (r"(?:integer|arithmetic).{0,200}underflow", "CWE-191"),
    (r"null.{0,200}(?:pointer|deref)|nullptr.{0,200}deref|deref.{0,200}null", "CWE-476"),
    (r"(?:buffer|heap|stack).{0,200}overflow|out.of.bounds.{0,200}(?:write|access)", "CWE-787"),
    (r"out.of.bounds.{0,200}read|oob.{0,200}read", "CWE-125"),
    (r"format.{0,200}string.{0,200}(?:vuln|inject|attack)", "CWE-134"),
    (r"(?:command|os|shell).{0,200}inject", "CWE-78"),
    (r"sql.{0,200}inject", "CWE-89"),
    (r"(?:auth|permission|privilege).{0,200}bypass", "CWE-863"),
    (r"missing.{0,200}auth|no.{0,200}auth.{0,200}check", "CWE-862"),
    (r"resource.{0,200}leak|memory.{0,200}leak|missing.{0,200}free", "CWE-401"),
    (r"(?:integer|type).{0,200}(?:truncat|narrow)", "CWE-681"),
    (r"uninitiali[sz]ed", "CWE-457"),
    # Web-facing families (P10). Appended after the memory/injection
    # entries so pre-existing first-match behaviour is unchanged.
    ((r"path.travers|directory.travers|\.\./|path.inject|"
      r"arbitrary.file.(?:read|write|access)"), "CWE-22"),
    ((r"deseriali[sz]|unpickl|pickle\.loads?|unseriali[sz]e|"
      r"marshal\.load|yaml\.load"), "CWE-502"),
    ((r"\bssrf\b|server.side.request.forgery|"
      r"forged.{0,200}(?:server|internal).{0,200}request"), "CWE-918"),
    (r"\bxxe\b|xml.external.entit|external.entity.(?:inject|expan)", "CWE-611"),
    ((r"open.redirect|unvalidated.redirect|"
      r"redirect.{0,200}attacker.(?:controlled|supplied)"), "CWE-601"),
    (r"prototype.pollution|__proto__", "CWE-1321"),
    (r"(?:code|eval).{0,200}inject", "CWE-94"),
    # Appended after all earlier entries (first match wins, so
    # pre-existing behaviour is unchanged).
    (r"type.confus|strict.alias|type.punn|punned.{0,200}pointer", "CWE-843"),
    ((r"length.{0,100}(?:field|parameter|header|prefix).{0,100}"
      r"(?:inconsisten|mismatch|truncat|exceed|larger|shorter)"),
     "CWE-130"),
    (r"sign(?:ed)?.to.unsign|unsigned.conversion|negative.{0,200}(?:length|size|count).{0,200}(?:unsigned|size_t)", "CWE-195"),
    # Fail-open family. Appended after all existing entries
    # (first-match-wins, so pre-existing behaviour is unchanged).
    (r"fail[s\-]?.?open|swallow\w{0,32}.{0,20}(?:exception|error)", "CWE-703"),
    (r"empty.{0,10}catch|except.{0,10}pass", "CWE-703"),
    ((r"(?:ignor|discard|unchecked)\w{0,32}.{0,20}"
      r"(?:error|return value|\berr\b)"), "CWE-252"),
    ((r"(?:return\s+value|result|\berr\b).{0,40}"
      r"(?:ignor|discard|not\s+checked|unchecked)"), "CWE-252"),
    # Go recover()-to-continue phrasings (the fail_open channel's
    # recover leg). Appended: first-match-wins, pre-existing behaviour
    # unchanged.
    ((r"panic\w{0,32}.{0,40}recover|recover\w{0,32}.{0,40}"
      r"(?:continue|proceed|swallow)"), "CWE-703"),
    # Midpoint-D1 long-tail families (appended: first-match-wins, so
    # pre-existing behaviour is unchanged). No CWE-908 keyword row:
    # every realistic uninitialised-resource phrasing contains
    # "uninitialized", which the earlier CWE-457 row already claims —
    # and CWE-457 carries a full dispatch entry, so the claim is
    # still mechanically tested. CWE-908 dispatch fires from the
    # review's own cwe field.
    ((r"infinite\s+loop|loop.{0,30}(?:never|unreachable|cannot)"
      r".{0,15}(?:exit|terminat)|unbounded\s+loop|endless\s+loop"),
     "CWE-835"),
    ((r"(?:v?snprintf).{0,80}truncat|truncat\w{0,32}.{0,40}"
      r"(?:boundary|exact.fit|off.by.one)|"
      r"exact.fit.{0,30}truncat"), "CWE-193"),
    ((r"authentic(?:ity)?.{0,40}(?:not|un|insufficient|missing|no)\w{0,16}"
      r".{0,15}(?:verif|check|validat)|(?:unverified|unauthenticated)"
      r".{0,25}(?:data|origin|source|message|payload|signature)|"
      r"signature.{0,25}(?:not|never|un)\w{0,16}.{0,10}(?:verif|check)"),
     "CWE-345"),
    # Five-channel programme families (appended: first-match-wins, so
    # pre-existing behaviour is unchanged).
    ((r"unbounded.{0,30}(?:alloc|growth|accumulat|list|queue)|"
      r"memory\s+exhaustion|resource\s+exhaustion|"
      r"grows?\s+without\s+(?:bound|limit|cap)|no\s+backpressure"),
     "CWE-770"),
    # Untrusted-inclusion family (appended: first-match-wins, so
    # pre-existing behaviour is unchanged; "...inject" phrasings keep
    # routing to the earlier CWE-78/94 rows).
    ((r"(?:includ|inclusion|import|load)\w{0,16}.{0,40}untrusted"
      r".{0,25}(?:content|code|source|sphere|url|librar|module)|"
      r"untrusted.{0,40}(?:inclusion|functionality)|"
      r"(?:remote|untrusted).{0,25}(?:code|script|librar\w{1,32}|module)"
      r".{0,30}(?:includ|import|load)"), "CWE-829"),
    # Straggler families (appended: first-match-wins, so pre-existing
    # behaviour is unchanged). Temp-file races phrased as TOCTOU keep
    # routing to the earlier CWE-367 row — also a real chain.
    # \b after temp(?:orary)? — without it "insecure template
    # rendering" / "predictable temperature" misrouted here.
    ((r"insecure\s+temp(?:orary)?\b|predictable\s+temp(?:orary)?\b|"
      r"\bmktemp\b|\btmpnam\b|\btempnam\b|"
      r"temp(?:orary)?\s+file.{0,40}(?:race|predictab|symlink|"
      r"insecure|hijack)"), "CWE-377"),
    ((r"terminal\s+escape|escape.sequence.{0,25}inject|"
      r"ansi\s+escape.{0,25}(?:inject|spoof)|"
      r"control.(?:byte|char|sequence)\w{0,32}.{0,60}"
      r"(?:terminal|console|inject|spoof)"), "CWE-150"),
    # PHP web-audit families (appended: first-match-wins, so
    # pre-existing behaviour is unchanged — "shell/command ...
    # injection" phrasings keep routing to the earlier CWE-78 row,
    # "sql injection" to CWE-89).
    (r"crlf.{0,40}inject|inject\w{0,32}.{0,30}crlf", "CWE-93"),
    (r"argument.{0,12}inject|option.{0,12}inject", "CWE-88"),
    ((r"unsafe.{0,8}reflection|reflection.{0,20}inject|"
      r"variable.{0,8}(?:function|method).{0,30}"
      r"(?:call|invok|invoc|user|attacker|taint|input)|"
      r"call_user_func"), "CWE-470"),
    (r"ent_quotes", "CWE-116"),
    ((r"(?:md5|sha1).{0,40}password|password.{0,40}(?:md5|sha1)"),
     "CWE-327"),
    ((r"(?:mt_rand|uniqid|lcg_value)\w{0,16}.{0,60}"
      r"(?:token|secret|nonce|session)|"
      r"predictable.{0,20}(?:token|nonce|session)"), "CWE-338"),
    # Output-encoding residual phrasings (appended: first-match-wins,
    # so pre-existing behaviour is unchanged — "... injection"
    # phrasings keep routing to their earlier class rows). Narrow by
    # design: bare "without escaping" is claimed by many injection
    # hypotheses and stays unmapped, and the phrase set stays
    # seed-sized (the vocab-list policy).
    ((r"(?:improper|missing)\s+(?:output\s+)?encoding|"
      r"missing\s+escap\w*|escapes?\s+only\b|"
      r"unescaped\s+(?:backslash|quote)"), "CWE-116"),
]

_HYPOTHESIS_CWE_RE = None


def infer_cwe_from_hypothesis(hypothesis: str) -> str | None:
    """Extract a CWE from hypothesis text via keyword matching.

    Returns the first matching CWE that has a dispatch entry, or None.
    Used as fallback when the LLM doesn't populate the CWE field.
    """
    global _HYPOTHESIS_CWE_RE
    if _HYPOTHESIS_CWE_RE is None:
        import re
        _HYPOTHESIS_CWE_RE = [
            (re.compile(pattern, re.IGNORECASE), cwe)
            for pattern, cwe in _HYPOTHESIS_CWE_MAP
        ]

    for regex, cwe in _HYPOTHESIS_CWE_RE:
        if regex.search(hypothesis or "") and lookup(cwe) is not None:
            return cwe
    return None


def sinks_for_cwe(cwe: str) -> list[str]:
    """Return sink targets for a CWE, or empty list."""
    entry = lookup(cwe)
    if entry is None:
        return []
    return list(entry.get("sinks", []))


def smt_verb_for_cwe(cwe: str) -> str | None:
    """Return the SMT verb for a CWE, or None."""
    entry = lookup(cwe)
    if entry is None:
        return None
    return entry.get("smt")


def cocci_rule_for_cwe(cwe: str) -> str | None:
    """Return the primary Coccinelle rule filename for a CWE, or None.

    A dispatch entry may carry a list of rule filenames; the first is
    the primary (back-compat single-rule consumers). Use
    :func:`cocci_rules_for_cwe` to get all of them.
    """
    rules = cocci_rules_for_cwe(cwe)
    return rules[0] if rules else None


def cocci_rules_for_cwe(cwe: str) -> list[str]:
    """Return ALL Coccinelle rule filenames for a CWE (possibly [])."""
    entry = lookup(cwe)
    if entry is None:
        return []
    val = entry.get("cocci")
    if not val:
        return []
    if isinstance(val, (list, tuple)):
        return [v for v in val if v]
    return [val]


#: Where the table's bare .cocci filenames live on disk.
_COCCI_RULES_DIR = (
    Path(__file__).resolve().parents[2] / "engine" / "coccinelle" / "rules"
)

# Rule names already warned about (missing on disk) — one loud line
# per name per process, not one per dispatch.
_MISSING_COCCI_WARNED: set[str] = set()


def resolve_cocci_rules_for_cwe(cwe: str) -> list[str]:
    """Absolute on-disk rule paths for a CWE's Coccinelle rules.

    The dispatch table stores bare filenames; the runner resolves a
    bare name against the process CWD, where it never exists, so
    every table-seeded dispatch errored before spatch even spawned.
    Resolve against the engine rules directory here and DROP names
    whose file is missing (loud once per name) — a dead entry in the
    chain both errors on every dispatch and, via the chain's
    seen-types dedup, shadows the working keyword-mapped leg.
    """
    resolved: list[str] = []
    for name in cocci_rules_for_cwe(cwe):
        path = Path(name)
        if not path.is_absolute():
            path = _COCCI_RULES_DIR / name
        if path.is_file():
            resolved.append(str(path))
        elif name not in _MISSING_COCCI_WARNED:
            _MISSING_COCCI_WARNED.add(name)
            logger.warning(
                "cwe dispatch: coccinelle rule %s (for %s) not found "
                "under %s — dropped from the tool chain",
                name, cwe, _COCCI_RULES_DIR,
            )
    return resolved


#: Where the table's semgrep rule names live on disk (names are
#: relative to this directory, e.g. "php/crlf-injection.yaml").
_SEMGREP_RULES_DIR = (
    Path(__file__).resolve().parents[2] / "engine" / "semgrep" / "rules"
)

# Rule names already warned about (missing on disk) — one loud line
# per name per process, not one per dispatch.
_MISSING_SEMGREP_WARNED: set[str] = set()


def semgrep_rule_for_cwe(cwe: str) -> str | None:
    """Raw semgrep rule name from the dispatch table, or None.

    Unresolved and language-ungated — chain builders use
    :func:`resolve_semgrep_rule_for_cwe`.
    """
    entry = lookup(cwe)
    if entry is None:
        return None
    return entry.get("semgrep")


def resolve_semgrep_rule_for_cwe(
    cwe: str, file_path: str, language: str | None = None,
) -> str | None:
    """Absolute on-disk semgrep rule path for a CWE's rule, or None.

    Language-gated: when the entry declares ``semgrep_langs`` and the
    audited file's semgrep language is not among them, the leg is
    dropped — a language-mismatched rule file scans nothing (semgrep
    never selects the target), the sweep degrades to inconclusive,
    and via the chain's seen-types dedup the dead leg would shadow
    the keyword-mapped dynamic semgrep leg. Missing rule files are
    dropped loudly once per name (the resolve_cocci_rules_for_cwe
    precedent: a bare table name resolves against the process CWD at
    scan time, where it never exists).

    ``language`` is the inventory's recorded language for the file:
    for extensions no table maps, the content probe's verdict (a PHP
    plugin "module" file, an extensionless script) may satisfy the
    gate where the extension cannot. The executed sweep honours the
    same hint with ``--scan-unknown-extensions``, so a leg admitted
    this way is actually scanned — the gate stays honest in both
    directions (a probed non-matching language still drops the leg,
    and mapped extensions never consult the hint).

    Per-language routing: an entry may additionally carry
    ``semgrep_by_lang`` ({semgrep language: rule name}), consulted
    FIRST — languages not in the map fall through to the original
    ``semgrep`` + ``semgrep_langs`` pair, so existing entries and the
    php legs behave exactly as before. One rule file per (CWE,
    language): the chain builder emits a single semgrep leg, so
    multiple sub-shape rules for one language live as multiple rule
    ids in one file. The by-lang lookup keys on the extension-mapped
    language only; the content-probe hint participates solely in the
    ``semgrep_langs`` gate below (the probe-hint x by-lang
    cross-product is deliberately not implied by either surface).
    """
    entry = lookup(cwe)
    if entry is None:
        return None
    by_lang = entry.get("semgrep_by_lang") or {}
    name: str | None = None
    if by_lang:
        from .hypothesis_mapping import _semgrep_language_for

        name = by_lang.get(_semgrep_language_for(file_path or ""))
    if not name:
        name = entry.get("semgrep")
        if not name:
            return None
        langs = entry.get("semgrep_langs") or ()
        if langs:
            from .hypothesis_mapping import (
                _semgrep_language_for,
                _semgrep_probed_language,
            )

            if _semgrep_language_for(file_path or "") not in langs:
                probed = _semgrep_probed_language(file_path or "", language)
                if probed is None or probed not in langs:
                    return None
    path = Path(name)
    if not path.is_absolute():
        path = _SEMGREP_RULES_DIR / name
    if not path.is_file():
        if name not in _MISSING_SEMGREP_WARNED:
            _MISSING_SEMGREP_WARNED.add(name)
            logger.warning(
                "cwe dispatch: semgrep rule %s (for %s) not found "
                "under %s — dropped from the tool chain",
                name, cwe, _SEMGREP_RULES_DIR,
            )
        return None
    return str(path)


def _codeql_queries(entry: dict[str, Any]) -> list[str]:
    """The CodeQL query IDs of a table entry: none, one or a list."""
    value = entry.get("codeql")
    if not value:
        return []
    if isinstance(value, (list, tuple)):
        return list(dict.fromkeys(query for query in value if query))
    return [value]


def codeql_query_for_cwe(cwe: str) -> str | None:
    """Return the primary CodeQL query ID for a CWE, or None.

    A dispatch entry may carry a list of query IDs; the first is the
    primary. Use :func:`codeql_queries_for_cwe` to get all of them.
    """
    queries = codeql_queries_for_cwe(cwe)
    return queries[0] if queries else None


def codeql_queries_for_cwe(cwe: str) -> list[str]:
    """Return ALL CodeQL query IDs for a CWE (possibly [])."""
    entry = lookup(cwe)
    return [] if entry is None else _codeql_queries(entry)


def codeql_query_ids_by_pack() -> dict[str, list[str]]:
    """Every distinct CodeQL query spec the table can emit, by pack prefix.

    Keys are the ID's leading path segment (``cpp`` / ``py`` / ``js``);
    values are sorted and deduplicated. This is the static universe of
    ``codeql`` chain entries the dispatch builders can produce — the
    whole-run warm-up enumerates it per database language so one
    analyze covers every query a hypothesis could later dispatch.
    """
    by_pack: dict[str, set[str]] = {}
    for entry in CWE_TO_TOOL_DISPATCH.values():
        for query in _codeql_queries(entry):
            if "/" in query:
                by_pack.setdefault(query.split("/", 1)[0], set()).add(query)
    return {pack: sorted(ids) for pack, ids in sorted(by_pack.items())}


def joern_language_permitted(cwe: str, file_path: str | None) -> bool:
    """Language gate for a CWE's joern legs.

    True unless the dispatch entry declares ``joern_langs`` and the
    target's semgrep language is not among them. Entries without the
    key keep their ungated behaviour exactly. Fail-closed when the
    entry declares languages and the caller has no file context — a
    leg whose fixtures cover only the declared languages must not
    dispatch blind.
    """
    entry = lookup(cwe)
    if entry is None:
        return True
    langs = entry.get("joern_langs") or ()
    if not langs:
        return True
    if not file_path:
        return False
    from .hypothesis_mapping import _semgrep_language_for

    return _semgrep_language_for(file_path) in langs


def joern_applicable(cwe: str, file_path: str | None = None) -> bool:
    """Return whether Joern taint tracking is useful for a CWE.

    ``file_path`` feeds the ``joern_langs`` language gate; entries
    without that key behave as before regardless of the argument.
    """
    entry = lookup(cwe)
    if entry is None:
        return False
    return (
        bool(entry.get("joern"))
        and bool(entry.get("sinks"))
        and joern_language_permitted(cwe, file_path)
    )


def dark_verify_applicable(cwe: str) -> bool:
    """Return whether dark-verify witness execution is the primary grounding for a CWE."""
    entry = lookup(cwe)
    if entry is None:
        return False
    return bool(entry.get("dark_verify"))


def dark_verify_statuses(cwe: str) -> frozenset[str] | None:
    """Optional outcome-status filter for dark-verify eligibility.

    Returns a frozenset of eligible review statuses when the entry
    declares one (the P10 web families bound witness-call cost to
    non-clean outcomes), or ``None`` when the CWE has no filter — the
    pre-existing families keep their unfiltered behaviour.
    """
    entry = lookup(cwe)
    if entry is None:
        return None
    statuses = entry.get("dark_verify_statuses")
    if not statuses:
        return None
    return frozenset(statuses)


def _tool_scope_for_cwe(cwe: str) -> dict[str, str] | None:
    """Return {tool_name: scope_description} for *cwe*, or None."""
    return _TOOL_SCOPE.get(_normalize_cwe(cwe))


class RoutingResult:
    """Result of hypothesis-to-checker routing."""

    __slots__ = ("dominated", "selected_rule", "reasoning")

    def __init__(
        self,
        dominated: bool,
        selected_rule: str,
        reasoning: str,
    ) -> None:
        self.dominated = dominated
        self.selected_rule = selected_rule
        self.reasoning = reasoning

    def __bool__(self) -> bool:
        return self.dominated



_ROUTE_SCHEMA: dict[str, object] = {
    "type": "object",
    "properties": {
        "dominated": {
            "type": "boolean",
            "description": (
                "true when at least one existing checker's scope fully "
                "covers the hypothesis — the standing tools can "
                "adjudicate it."
            ),
        },
        "selected_rule": {
            "type": "string",
            "description": (
                "If a library rule is the best match, its rule_id.  "
                "Empty string if no library rule matches."
            ),
        },
        "reasoning": {
            "type": "string",
            "description": (
                "One sentence: which checker covers it, or why none do."
            ),
        },
    },
    "required": ["dominated", "reasoning"],
    "additionalProperties": False,
}

_routing_cache: dict[str, RoutingResult] = {}
_routing_cache_lock = threading.Lock()
_ROUTING_CACHE_CAP = 256


def _clear_routing_cache() -> None:
    with _routing_cache_lock:
        _routing_cache.clear()


def _routing_cache_key(
    cwe: str, hypothesis: str, candidate_ids: frozenset[str],
) -> str:
    text = f"{cwe}|{hypothesis}|{','.join(sorted(candidate_ids))}"
    return hashlib.sha256(text.encode()).hexdigest()[:32]



def route_hypothesis_to_checkers(
    cwe: str,
    hypothesis: str,
    llm_client: object,
    *,
    library_candidates: list[str] | None = None,
) -> RoutingResult:
    """Ask the LLM whether the standing checkers cover *hypothesis*.

    Returns a :class:`RoutingResult` with ``dominated=True`` when the
    LLM judges existing tools cover the hypothesis (use the standing
    chain), or ``dominated=False`` (route to synthesis).

    Falls back to ``dominated=True`` on any error — the
    chain-exhaustion fallback in the sweep catches missed routing.
    """
    candidate_ids = frozenset(
        c.rule_id for c in (library_candidates or [])
    )
    cache_key = _routing_cache_key(cwe, hypothesis, candidate_ids)
    with _routing_cache_lock:
        cached = _routing_cache.get(cache_key)
    if cached is not None:
        logger.debug(
            "route_hypothesis: cache hit %s (%d candidates)",
            cwe, len(candidate_ids),
        )
        return cached

    scope = _tool_scope_for_cwe(cwe)
    if not scope and not library_candidates:
        result = RoutingResult(True, "", "no scope metadata")
        with _routing_cache_lock:
            if len(_routing_cache) < _ROUTING_CACHE_CAP:
                _routing_cache[cache_key] = result
        return result

    sections: list[str] = []
    if scope:
        catalogue = "\n".join(
            f"- **{name}**: {desc}" for name, desc in scope.items()
        )
        sections.append(
            f"Standing checkers for {cwe}:\n\n{catalogue}"
        )
    if library_candidates:
        from core.security.log_sanitisation import escape_nonprintable

        lib_lines = "\n".join(
            f"- **{c.rule_id}** ({c.engine}): "
            f"{escape_nonprintable(c.rationale or '')}"
            for c in library_candidates
        )
        sections.append(
            f"Library rules (previously synthesised, validated):"
            f"\n\n{lib_lines}"
        )

    checkers_block = "\n\n".join(sections)
    prompt = (
        f"A code auditor hypothesised the following vulnerability:\n\n"
        f"> {hypothesis}\n\n"
        f"The CWE class is {cwe}.  The following checkers are "
        f"available:\n\n{checkers_block}\n\n"
        f"Does at least one checker's scope fully cover the "
        f"sub-shape described in the hypothesis?  A checker covers the "
        f"hypothesis when it models the same mechanism — not merely the "
        f"same CWE class.  If a library rule is the best match, name it "
        f"in selected_rule.  Answer with a JSON object."
    )
    try:
        from core.llm.coerce import structured_result

        response = llm_client.generate_structured(
            prompt,
            _ROUTE_SCHEMA,
            system_prompt=(
                "You are a vulnerability-class routing expert.  Given a "
                "hypothesis and a catalogue of checkers, decide whether "
                "the existing checkers can adjudicate the hypothesis or "
                "whether a new checker must be synthesised."
            ),
            task_type="classify",
        )
        raw = structured_result(response)
        if raw and isinstance(raw, dict):
            dominated = raw.get("dominated")
            if isinstance(dominated, bool):
                reason = raw.get("reasoning", "")
                selected = raw.get("selected_rule", "")
                logger.info(
                    "route_hypothesis: %s dominated=%s — %s",
                    cwe, dominated, reason,
                )
                result = RoutingResult(dominated, selected, reason)
                with _routing_cache_lock:
                    if len(_routing_cache) < _ROUTING_CACHE_CAP:
                        _routing_cache[cache_key] = result
                return result
    except Exception:
        logger.debug(
            "route_hypothesis_to_checkers failed — keeping standing chain",
            exc_info=True,
        )
    return RoutingResult(True, "", "fallback")
