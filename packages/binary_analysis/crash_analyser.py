"""
RAPTOR Crash Analyzer

Analyses crashes from fuzzing to extract exploitability information.
This is so much of a WIP, it's not even funny. However, you can see what we are trying to do and how it could be useful. 
"""

import contextlib
import functools
import os
import platform
import re
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from core.binary.inspect import addr2line as _addr2line
from core.binary.inspect import inspect_binary as _inspect_binary
from core.binary.inspect import nm as _nm
from core.binary.inspect import objdump as _objdump
from core.binary.inspect import readelf as _readelf
from core.config import RaptorConfig
from core.hash import sha256_string
from core.logging import get_logger
from core.run.toolprobe import probe
from core.sandbox import run as _sandbox_run
from core.sandbox import run_trusted as _run_trusted
from core.security.log_sanitisation import escape_nonprintable

# readelf/nm/file/objdump/addr2line go through core.binary.inspect
# (FULL sandbox — the bytes they parse are the crashing target's,
# and binutils' ELF/DWARF parsers have a long CVE history).
# _run_trusted remains only for the darwin-only otool seam and the
# sysctl host probe.
# Crash-analysis work runs a debugger or ASAN-instrumented binary:
# - GDB / LLDB: need ptrace → profile='debug' (keeps net/Landlock/most seccomp).
# - ASAN binary: no ptrace needed → default full sandbox via _sandbox_run.
# Each call site specifies target+output for Landlock engagement.
from packages.binary_analysis._validators import is_valid_hex_address
from packages.binary_analysis._execution_policy import (
    crash_execution_policy, gdb_command, lldb_command, lldb_path,
)

logger = get_logger()

#: Linux ASLR level pseudo-file — module-level so tests can point it
#: at a fixture instead of intercepting a subprocess.
_PROC_ASLR_PATH = Path("/proc/sys/kernel/randomize_va_space")

_SIGSEGV_SIGNALS = frozenset({"11", "sigsegv", "segmentation fault"})
_SIGABRT_SIGNALS = frozenset({"6", "06", "sigabrt", "abort"})
_SIGFPE_SIGNALS = frozenset({"8", "08", "sigfpe", "floating point exception"})
_SIGILL_SIGNALS = frozenset({"4", "04", "sigill", "illegal instruction"})
_SIGPIPE_SIGNALS = frozenset({"13", "sigpipe", "broken pipe"})
_SIGBUS_SIGNALS = frozenset({"7", "07", "sigbus", "bus error"})
_STACK_OVERFLOW_FUNCS = frozenset({"strcpy", "strcat", "gets", "sprintf"})
_HEAP_ALLOC_FUNCS = frozenset({"malloc", "realloc", "calloc"})
_BUFFER_COPY_FUNCS = frozenset({"strcpy", "strcat", "strncpy", "memcpy", "memmove"})
_ASM_INSTRUCTIONS = frozenset({"mov", "call", "jmp", "ret", "push", "pop", "add", "sub", "cmp"})
_DISASM_MARKERS = frozenset({"<", ">", "mov", "call", "jmp", "ret", "push", "pop"})


@dataclass
class CrashContext:
    """Complete context for a crash. The more information, the better
    for LLM analysis.

    Provenance caveat: the debugger/ASAN output these fields derive
    from includes the crashing INFERIOR's own stdout/stderr
    (size-capped at 64 KiB per stream). A binary that prints a fake
    sanitizer report can steer its own ``crash_type`` / ``stack_hash``
    classification — inherent to black-box triage; treat those fields
    as target-influenced evidence, not ground truth.
    """
    crash_id: str
    binary_path: Path
    input_file: Path
    signal: str

    # From debugger
    stack_trace: str = ""
    registers: dict[str, str] = field(default_factory=dict)
    crash_instruction: str = ""
    crash_address: str = ""
    stack_hash: str = ""  # Hash of stack trace for deduplication

    # From disassembly
    disassembly: str = ""
    function_name: str = "unknown"
    source_location: str = ""  # file:line from addr2line

    # Binary information
    binary_info: dict[str, str] = field(default_factory=dict)

    # Analysis results (filled by LLM)
    exploitability: str = "unknown"  # "exploitable", "likely", "unlikely", "not_exploitable"
    crash_type: str = "unknown"      # "heap_overflow", "stack_overflow", "null_deref", etc.
    cvss_estimate: float = 0.0
    analysis: dict = field(default_factory=dict)

    # Generated artifacts
    exploit_code: str | None = None

    # Compile-verification result for ``exploit_code``. ``None`` means
    # verification was not attempted (no LLM exploit emitted, target
    # language unsupported, or compiler unavailable / skipped);
    # ``True`` / ``False`` reflect gcc's verdict in a sandbox.
    # ``exploit_compile_errors`` carries the parsed compiler
    # diagnostics when compilation fails — preserved so downstream
    # consumers (reporting, future refinement loop) can see why the
    # LLM's exploit didn't build. Empty list means "no errors
    # observed" or "compilation not attempted". Mirrors the contract
    # defined in ``packages.llm_analysis.exploit_verify``.
    exploit_compiled: bool | None = None
    exploit_compile_errors: list[str] = field(default_factory=list)

    # Intent-match verdict on ``exploit_code`` — whether the
    # LLM-emitted exploit targets THIS crash specifically. Produced
    # by ``packages.llm_analysis.intent_match.intent_match`` and
    # stored as a dict (the dataclass's ``asdict()`` form). ``None``
    # means the judge was not invoked (no exploit, opt-out via
    # ``--no-judge-intent``, or pre-judge stage). Mirrors the
    # contract on ``VulnerabilityContext.intent_match``.
    intent_match: dict | None = None

    # Executed-outcome from running the compiled exploit in the
    # sandbox (only populated when ``--execute-exploits`` is on).
    # ``execute_outcome`` is the ``WitnessOutcome`` enum string
    # value (``"exit_signal"``, ``"sanitizer_report"``, etc.) — kept
    # as a string here so this module doesn't depend on
    # ``core.witness``. ``None`` means execution wasn't attempted,
    # compilation failed, or the sandbox raised. ``execute_detail``
    # carries the structured outcome detail (signal name, sanitizer
    # type, blocked-actions list, etc.); empty when execution
    # wasn't attempted.
    execute_outcome: str | None = None
    execute_detail: dict = field(default_factory=dict)


def _with_scratch(run):
    """Give each run of the target a folder of its own as the only one it may write.

    The binary's folder may hold the campaign, its reports or the binary that the
    next run starts, so it is granted for reading only.
    """
    @functools.wraps(run)
    def with_scratch(self, input_file: Path) -> str:
        with tempfile.TemporaryDirectory(
                prefix="raptor-crash-", ignore_cleanup_errors=True) as folder:
            return run(self, input_file, Path(folder).resolve())
    return with_scratch


class CrashAnalyser:
    """Analyses crashes using debugger and LLM."""

    def __init__(self, binary_path: Path) -> None:
        self.binary = Path(binary_path).resolve()
        if not self.binary.exists():
            msg = f"Binary not found: {binary_path}"
            raise FileNotFoundError(msg)

        logger.info("Crash analyser initialized for: %s", self.binary)
        
        # Check tool availability first
        self._available_tools = self._check_tool_availability()
        
        # Cache symbol information for better performance
        self._symbol_cache = self._load_symbol_table()
        self._debugger = self._detect_debugger()

    def _detect_debugger(self) -> str:
        """Detect the appropriate debugger for this platform and binary type."""
        system = platform.system().lower()
        
        # Check binary type first (sandboxed; never raises).
        result = _inspect_binary("file", (), self.binary, timeout=5)
        binary_type = result.stdout.lower()

        # For macOS binaries (Mach-O), prefer LLDB. Version probes go
        # through core.run.toolprobe (sanitised env, resolved-path
        # exec, never raises).
        if system == "darwin" or "mach-o" in binary_type:
            logger.info("Detected macOS/Mach-O binary, trying LLDB. Binary type: %s...", binary_type[:100])
            info = probe("lldb", timeout=5)
            if info is not None:
                logger.info("LLDB version check result: %s, stdout: %s, stderr: %s", info.returncode, info.stdout[:100], info.stderr[:100])
            if info is not None and info.returncode == 0:
                logger.info("Using LLDB debugger for macOS/Mach-O binary")
                return "lldb"
            logger.warning("LLDB not available for macOS binary, this may not work well")

        # Default to gdb for Linux/Windows or if LLDB fails
        # A missing gdb is known at once; only a busy machine needs the time.
        info = probe("gdb", timeout=30)
        if info is not None and info.returncode == 0:
            logger.info("Using GDB debugger")
            return "gdb"

        msg = "No suitable debugger found (gdb or lldb)"
        if info is not None:
            msg = f"gdb is installed ({info.path}) but its version check did not succeed"
        raise RuntimeError(msg)

    def _check_tool_availability(self) -> dict[str, bool]:
        """Check which reverse engineering tools are available on the system. There are many more but this is a start."""
        tools = {
            "nm": "symbol table extraction",
            "addr2line": "address to source resolution", 
            "objdump": "disassembly",
            "readelf": "ELF header analysis",
            "file": "file type identification",
            "strings": "string extraction",
        }
        
        available = {}
        for tool in tools:
            info = probe(tool, timeout=2)
            available[tool] = info is not None and info.returncode == 0
                
        # Log availability
        available_tools = [tool for tool, avail in available.items() if avail]
        missing_tools = [tool for tool, avail in available.items() if not avail]
        
        if available_tools:
            logger.info("Available reverse engineering tools: %s", ', '.join(available_tools))
        if missing_tools:
            logger.warning("Missing reverse engineering tools: %s", ', '.join(missing_tools))
            
        return available

    def _load_symbol_table(self) -> dict[int, str]:
        """Load symbol table from binary for address-to-function mapping."""
        symbols: dict[int, str] = {}
        
        if not self._available_tools.get("nm", False):
            logger.warning("nm not available - symbol table resolution will be limited")
            return symbols
        
        try:
            # Use nm to get symbol table (-C demangles C++ symbols)
            result = _nm(self.binary, "-C", timeout=10)

            if result.returncode == 0:
                for line in result.stdout.split("\n"):
                    if line.strip():
                        parts = line.split()
                        if len(parts) >= 3:
                            addr = parts[0]
                            sym_type = parts[1]
                            name = " ".join(parts[2:])

                            # Only keep function symbols (T/t for text section).
                            # The pre-fix `addr.startswith("0")` filter rejected
                            # nothing useful — addresses on x86_64 always start
                            # with `0` (left-padded hex output from nm). The
                            # weaker filter let through:
                            # * zero addresses (`0000000000000000`) for
                            #   undefined / external function symbols that nm
                            #   still types as `T` in some build modes;
                            #   stored as key `0` in the symbol table, which
                            #   then matched any later address-resolution
                            #   query that fell back to `int(..., 16) == 0`
                            # * non-hex strings that happen to start with `0`
                            #   (paths with `0` prefix in some `nm -A` modes,
                            #   though we don't pass -A here)
                            #
                            # Tighten: require the address to be a valid hex
                            # string of >= 8 chars (real text addresses are
                            # 16 chars on x86_64, 8 on i386 — accept either)
                            # AND non-zero (zero is "no address known").
                            if sym_type not in ("T", "t"):
                                continue
                            if len(addr) < 8 or not all(c in "0123456789abcdefABCDEF" for c in addr):
                                continue
                            try:
                                addr_int = int(addr, 16)
                            except ValueError:
                                continue
                            if addr_int == 0:
                                continue
                            symbols[addr_int] = name
                            
        except Exception as e:  # noqa: BLE001 — defensive: degrade, never crash the analysis
            logger.debug("Failed to load symbol table with nm: %s", e)
            
        logger.info("Loaded %d symbols from binary", len(symbols))
        return symbols

    def _resolve_address_to_function(self, address: str) -> str:
        """Resolve a hex address to function name using symbol table."""
        if not is_valid_hex_address(address):
            return "unknown"
            
        try:
            addr_int = int(address, 16)
            
            # Find the closest symbol before this address
            closest_func = "unknown"
            closest_addr = 0
            
            for sym_addr, sym_name in self._symbol_cache.items():
                if sym_addr <= addr_int and sym_addr > closest_addr:
                    closest_addr = sym_addr
                    closest_func = sym_name
                    
            return closest_func
            
        except (ValueError, TypeError):
            return "unknown"

    def _resolve_address_with_addr2line(self, address: str) -> tuple[str, str]:
        """Use addr2line to resolve address to function and file:line."""
        if not self._available_tools.get("addr2line", False):
            logger.debug("addr2line not available - skipping address resolution")
            return "unknown", "unknown"

        if not is_valid_hex_address(address):
            return "unknown", "unknown"
            
        # Full sandbox: addr2line walks the crashing target's DWARF,
        # attacker-shaped bytes. Never raises; failure → rc=None.
        result = _addr2line(self.binary, address, timeout=5)

        if result.returncode == 0:
            lines = result.stdout.strip().split("\n")
            if len(lines) >= 2:
                function = lines[0].strip()
                file_line = lines[1].strip()
                return function, file_line

        return "unknown", "unknown"

    def analyse_crash(self, crash_id: str, input_file: Path, signal: str) -> CrashContext:
        """
        Analyse a crash to extract context.

        Args:
            crash_id: Unique crash identifier
            input_file: Input that triggered the crash
            signal: Signal that caused the crash

        Returns:
            CrashContext with extracted information
        """
        logger.info("=" * 70)
        logger.info("Analysing crash: %s", crash_id)
        logger.info("  Signal: %s", signal)
        logger.info("  Input: %s", input_file)

        context = CrashContext(
            crash_id=crash_id,
            binary_path=self.binary,
            input_file=input_file,
            signal=signal,
        )

        # Get basic binary information
        try:
            context.binary_info = self._get_binary_info()
            logger.info("✓ Binary info extracted")
        except Exception as e:  # noqa: BLE001 — defensive: degrade, never crash the analysis
            logger.error("✗ Binary info failed: %s", e)

        # Check for ASan instrumentation
        has_asan = self._detect_asan_binary()
        if has_asan:
            logger.info("✓ ASan-instrumented binary detected - using enhanced diagnostics")
            context.binary_info["asan_enabled"] = "true"
            
            # Run ASan analysis for superior crash diagnostics
            try:
                asan_output = self._run_asan_analysis(input_file)
                if asan_output:
                    self._parse_asan_output(context, asan_output)
                    logger.info("✓ ASan diagnostics parsed")
                else:
                    logger.warning("ASan analysis produced no output")
            except Exception as e:  # noqa: BLE001 — defensive: degrade, never crash the analysis
                logger.error("✗ ASan analysis failed: %s", e)
        else:
            logger.info("ℹ️  Binary not ASan-instrumented - using debugger analysis")
            context.binary_info["asan_enabled"] = "false"

        # Run debugger analysis (fallback or complement to ASan)
        try:
            debugger_output = self._run_gdb_analysis(input_file)
            if self._debugger == "lldb":
                self._parse_lldb_output(context, debugger_output)
            else:
                self._parse_gdb_output(context, debugger_output)
            # ASan reports ride the inferior's stderr — on the LLDB
            # path via the redirect stubs appended to the analysis
            # output, on the GDB path interleaved into batch stdout.
            # Route them through the ASan parser when the direct
            # ASan re-run above didn't already capture a report
            # (that path's diagnostics take precedence), so the
            # sanitizer's crash type / stack trace reach the record.
            if (debugger_output
                    and "AddressSanitizer" in debugger_output
                    and "asan_output" not in context.binary_info):
                self._parse_asan_output(context, debugger_output)
                logger.info("✓ ASan diagnostics parsed from debugger output")
            logger.info("✓ Debugger analysis complete")
        except Exception as e:  # noqa: BLE001 — defensive: degrade, never crash the analysis
            logger.error("✗ Debugger analysis failed: %s", e)

        # Get disassembly at crash site
        try:
            context.disassembly = self._get_disassembly(context.crash_address)
            logger.info("✓ Disassembly extracted")
        except Exception as e:  # noqa: BLE001 — defensive: degrade, never crash the analysis
            logger.error("✗ Disassembly failed: %s", e)

        # Get memory layout and protection information
        try:
            memory_info = self._get_memory_layout_info()
            context.binary_info.update(memory_info)
            logger.info("✓ Memory layout and protections analysed")
        except Exception as e:  # noqa: BLE001 — defensive: degrade, never crash the analysis
            logger.error("✗ Memory layout analysis failed: %s", e)

        # Detect environmental crashes (debugger artifacts, etc.)
        try:
            env_info = self._detect_environmental_crash(context)
            context.binary_info.update(env_info)
            logger.info("✓ Environmental crash detection complete")
        except Exception as e:  # noqa: BLE001 — defensive: degrade, never crash the analysis
            logger.error("✗ Environmental crash detection failed: %s", e)

        # Analyze memory regions around crash address
        try:
            region_info = self._analyze_memory_regions(context)
            context.binary_info.update(region_info)
            logger.info("✓ Memory region analysis complete")
        except Exception as e:  # noqa: BLE001 — defensive: degrade, never crash the analysis
            logger.error("✗ Memory region analysis failed: %s", e)

        # Try to resolve function name if not found in backtrace
        if not context.function_name or context.function_name == "unknown":
            if context.crash_address:
                # Try addr2line first for most accurate result
                func_name, file_line = self._resolve_address_with_addr2line(context.crash_address)
                if func_name != "unknown":
                    context.function_name = func_name
                    context.source_location = file_line
                    logger.info("✓ Function resolved with addr2line: %s at %s", func_name, file_line)
                else:
                    # Fall back to symbol table
                    func_name = self._resolve_address_to_function(context.crash_address)
                    if func_name != "unknown":
                        context.function_name = func_name
                        logger.info("✓ Function resolved with symbols: %s", func_name)
            
            # Also try to resolve using link register (lr) for return address
            if context.registers and "lr" in context.registers:
                lr_addr = context.registers["lr"]
                if lr_addr and lr_addr.startswith("0x"):
                    func_name, file_line = self._resolve_address_with_addr2line(lr_addr)
                    if func_name not in ("unknown", context.function_name):
                        logger.info("✓ Return address resolved: %s at %s", func_name, file_line)
                        # Update source location if we found a better one
                        if not context.source_location or context.source_location == "unknown":
                            context.source_location = file_line

        # Log extracted information for debugging
        logger.info("Extracted crash information:")
        logger.info("  Signal: %s", context.signal)
        logger.info("  Crash address: %s", context.crash_address)
        logger.info("  Crash instruction: %s", context.crash_instruction)
        logger.info("  Function: %s", context.function_name)
        if context.source_location:
            logger.info("  Source location: %s", context.source_location)
        logger.info("  Registers: %d found", len(context.registers))
        logger.info("  Stack trace: %d frames", len(context.stack_trace.split()))
        logger.info("  Disassembly: %d lines", len(context.disassembly.split()) if context.disassembly else 0)
        logger.info("  Binary info: %d fields", len(context.binary_info))
        
        # Log security-relevant information
        if context.binary_info.get("aslr_enabled") != "unknown":
            logger.info("  ASLR: %s", context.binary_info.get('aslr_enabled'))
        if context.binary_info.get("stack_canaries") != "unknown":
            logger.info("  Stack canaries: %s", context.binary_info.get('stack_canaries'))
        if context.binary_info.get("nx_enabled") != "unknown":
            logger.info("  NX/DEP: %s", context.binary_info.get('nx_enabled'))
        if context.binary_info.get("environmental_crash") == "true":
            logger.info("  Environmental crash: %s", context.binary_info.get('reason', 'unknown'))
        if context.binary_info.get("memory_region"):
            logger.info("  Memory region: %s", context.binary_info.get('memory_region'))

        # Compute stack hash for deduplication
        context.stack_hash = self._compute_stack_hash(context.stack_trace)
        if context.stack_hash:
            logger.info("  Stack hash: %s", context.stack_hash)

        return context

    def classify_crash_type(self, context: CrashContext) -> str:
        """
        Classify the type of crash based on available information.
        
        Args:
            context: Crash context with analysis results
            
        Returns:
            Crash type classification string
        """
        # Signal-based classification
        signal = context.signal.lower()
        if signal in _SIGSEGV_SIGNALS:
            # Segmentation fault - analyze further
            memory_region = context.binary_info.get("memory_region", "").lower()
            
            if "heap" in memory_region or "malloc" in context.function_name.lower():
                return "heap_overflow"
            if "stack" in memory_region or any(word in context.function_name.lower() for word in _STACK_OVERFLOW_FUNCS):
                return "stack_overflow"
            if "null" in memory_region or context.crash_address in ["0x0", "0x00000000"]:
                return "null_deref"
            return "memory_access_violation"
                
        if signal in _SIGABRT_SIGNALS:
            # Abort signal - could be ASan, assert, or double-free
            if context.binary_info.get("asan_enabled") == "true":
                return "asan_detected_bug"
            if "free" in context.function_name.lower().split("_") or "double free" in context.stack_trace.lower():
                return "double_free"
            return "abort_signal"

        if signal in _SIGFPE_SIGNALS:
            return "arithmetic_error"

        if signal in _SIGILL_SIGNALS:
            return "illegal_instruction"

        if signal in _SIGPIPE_SIGNALS:
            return "broken_pipe"

        if signal in _SIGBUS_SIGNALS:
            return "bus_error"
            
        # Function name based classification
        func_name = context.function_name.lower()
        func_words = func_name.split("_")
        if "free" in func_words or any(w in func_name for w in _HEAP_ALLOC_FUNCS):
            return "heap_corruption"
        if any(word in func_name for word in _BUFFER_COPY_FUNCS):
            return "buffer_overflow"
        if "printf" in func_name:
            return "format_string_vulnerability"
            
        # Stack trace based classification
        stack_lower = context.stack_trace.lower()
        if "heap" in stack_lower and "overflow" in stack_lower:
            return "heap_overflow"
        if "stack" in stack_lower and "overflow" in stack_lower:
            return "stack_overflow"
        if "use after free" in stack_lower or "double free" in stack_lower:
            return "use_after_free"
            
        # Default classification
        return "unknown_crash"

    def _run_gdb_analysis(self, input_file: Path) -> str:
        """Run debugger to analyze crash."""
        if self._debugger == "lldb":
            return self._run_lldb_analysis(input_file)
        return self._run_gdb_analysis_internal(input_file)

    def _write_debugger_script(self, commands: list[str], prefix: str, folder: Path) -> Path:
        """Write a debugger command script into *folder*, the run's scratch folder.

        The mount-namespace sandbox gives the child a FRESH tmpfs at /tmp, so a
        script elsewhere in the host /tmp is invisible to it, and gdb -batch
        exits 0 after silently failing to read it: empty output, no error. The
        scratch folder is the sandbox ``output``, bind-mounted at its original
        path. The random name and the explicit 0o600 are kept on top.
        """
        # The folder is target-writable by design, so the write goes
        # through the fd mkstemp returned (O_EXCL-created, race-free): a
        # close-then-reopen-by-path write_text would follow a symlink
        # swapped in at the tempfile name.
        fd, script_name = tempfile.mkstemp(
            prefix=prefix, suffix=".txt", dir=str(folder),
        )
        script_file = Path(script_name)
        try:
            os.fchmod(fd, 0o600)
        except (OSError, AttributeError):
            # Non-POSIX filesystem — mkstemp's own 0600 default is the
            # best available; not fatal.
            pass
        except BaseException:
            # No stream has adopted this descriptor yet. Attempt both cleanups
            # without replacing the operation error or retrying a consumed fd.
            try:
                os.close(fd)
            except BaseException:
                pass
            try:
                script_file.unlink(missing_ok=True)
            except BaseException:
                pass
            raise
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write("\n".join(commands))
        except BaseException:
            script_file.unlink(missing_ok=True)
            raise
        return script_file

    @_with_scratch
    def _run_gdb_analysis_internal(self, input_file: Path, scratch: Path) -> str:
        """Run GDB to analyze crash."""
        # GDB commands to extract crash information
        gdb_commands = [
            "set pagination off",
            "set confirm off",
            "set print pretty on",
            "handle SIGTRAP stop",  # Stop on traps
            "handle SIGSEGV stop",  # Stop on segfaults
            "handle SIGABRT stop",  # Stop on aborts
            "handle SIGBUS stop",   # Stop on bus errors
            "handle SIGILL stop",   # Stop on illegal instructions
            "handle SIGFPE stop",   # Stop on floating point exceptions
            "run",  # Input provided via subprocess stdin (no path in script — CWE-78 safe)
            "info registers",       # Get register state
            "backtrace full",       # Get full backtrace
            "x/10i $pc",           # Examine instructions at PC
            "x/20xw $sp",          # Examine stack
            "quit",
        ]

        # Write commands to the scratch folder so the mount-ns sandbox can
        # see them (see _write_debugger_script — host /tmp is invisible
        # inside the sandbox's fresh tmpfs). Cleanup in finally.
        cmd_file = None
        try:
            cmd_file = self._write_debugger_script(
                gdb_commands, prefix=".raptor_gdb_crash_", folder=scratch,
            )

            # Run GDB with input file via stdin (not in GDB script — avoids path injection)
            # profile='debug' permits ptrace; all other seccomp blocks remain.
            cmd = gdb_command(cmd_file, self.binary)
            binary_dir = str(self.binary.parent.resolve())
            # The crash input rides on stdin; the sandbox audits the
            # descriptor against its read allowlist, so grant the
            # (resolved) input path explicitly rather than waiving the
            # fd — the child is meant to read exactly this file.
            input_path = Path(input_file).resolve()
            with input_path.open("rb") as f:
                result = _sandbox_run(
                    cmd, profile="debug",
                    **crash_execution_policy(self.binary.parent),
                    target=binary_dir, output=str(scratch), cwd=binary_dir,
                    readable_paths=[str(input_path)],
                    stdin=f,
                    capture_output=True,
                    text=True,
                    timeout=30,
                    sanitise_host_fingerprint=True,
                )
        finally:
            # Clean up command file
            if cmd_file:
                try:
                    cmd_file.unlink()
                except OSError:
                    pass

        # Pre-fix this branch wrote the GDB output to a
        # `tempfile.NamedTemporaryFile(delete=False)` debug
        # sidecar then logged the path at debug. Two problems:
        #   * The temp file was NEVER cleaned up — every crash
        #     analysis run leaked one `_gdb_output.txt` under
        #     `$TMPDIR`. Long-lived agentic runs accumulated
        #     hundreds of these.
        #   * The "save GDB output for inspection" payload was
        #     duplicated in the returned `result.stdout` which the
        #     caller already passes to its own logging surfaces —
        #     the temp file added no information.
        # Drop the file write entirely; keep the debug-level log
        # lines that summarise stdout/stderr lengths so operators
        # who care about diagnostics still see the size signal.
        if result.stdout:
            logger.debug("GDB stdout length: %d chars", len(result.stdout))
        if result.stderr:
            logger.debug("GDB stderr length: %d chars", len(result.stderr))

        # gdb -batch exits 0 even when the script produced nothing
        # (unreadable script, target exited before any handler fired).
        # Empty output means the analysis has no registers/backtrace to
        # parse — surface it instead of silently returning nothing.
        if not (result.stdout or "").strip():
            logger.warning(
                "GDB produced no output for %s (rc=%s) — the command "
                "script produced no sections; crash context will be "
                "empty. stderr tail: %s",
                input_file, result.returncode,
                (result.stderr or "")[-300:],
            )

        return result.stdout

    # Per-stream cap on how much of the inferior's redirected
    # stdout/stderr is folded back into the analysis output. ASan
    # reports are tens of KB at most; 64 KB keeps the whole report
    # while bounding a runaway inferior that spews gigabytes.
    _INFERIOR_OUTPUT_CAP = 64 * 1024

    @staticmethod
    def _read_inferior_capped(fd: int | None, cap: int) -> str:
        """First ``cap`` chars of an inferior redirect stub, read via
        the KEPT mkstemp fd ('' when unset/unreadable).

        The attacker binary runs between stub creation and this read,
        so a by-path reopen would follow a symlink swapped in at the
        stub name and fold an attacker-chosen host file's head into
        the crash report. The fd is bound to the original inode:
        LLDB's ``-o``/``-e`` redirect truncates the existing path in
        place (same inode), so our fd sees the inferior's output — and
        a swapped path yields an empty read, fail-safe."""
        if fd is None:
            return ""
        try:
            dup = os.dup(fd)
        except OSError:
            return ""
        try:
            os.lseek(dup, 0, os.SEEK_SET)
            reader = os.fdopen(dup, "r", encoding="utf-8", errors="replace")
        except OSError:
            with contextlib.suppress(OSError):
                os.close(dup)
            return ""
        with reader:
            try:
                return reader.read(cap)
            except OSError:
                return ""

    @classmethod
    def _inferior_output_sections(
        cls, out_fd: int | None, err_fd: int | None,
    ) -> str:
        """Labelled, size-capped dump of the inferior's redirected
        stdout/stderr (via the kept stub fds), or '' when both are
        empty.

        The text is the CRASHING ATTACKER BINARY's own output —
        rendered inert at this concat boundary so a hostile inferior
        cannot smuggle live terminal-control bytes (ESC/CSI/OSC, C1,
        bidi overrides) into the analysis text any consumer may print
        or embed in a report. Newlines are preserved: the downstream
        ASan parser is line-based, and genuine sanitizer reports (a
        non-tty redirect, so no colour codes) contain no control
        bytes — escaping is a no-op on them."""
        sections = []
        for label, stub_fd in (("stdout", out_fd), ("stderr", err_fd)):
            text = escape_nonprintable(
                cls._read_inferior_capped(stub_fd, cls._INFERIOR_OUTPUT_CAP),
                preserve_newlines=True,
            )
            if text.strip():
                sections.append(f"=== inferior {label} ===\n{text}")
        return "\n".join(sections)

    @_with_scratch
    def _run_lldb_analysis(self, input_file: Path, scratch: Path) -> str:
        """Run LLDB to analyze crash (macOS)."""
        # Initialise to None so the outer finally can safely reference
        # these even when an exception fires between mkstemp and the
        # inner try. Pre-fix mkstemp ran outside the try, leaving the
        # two _lldb_*.txt files behind on any early raise.
        # Both redirect stubs live NEXT TO the binary (mkstemp
        # dir=binary_dir) for the same reason as the command script:
        # host-/tmp paths do not exist inside the mount-ns sandbox, so
        # `process launch -o/-e <host-tmp-path>` would fail there.
        lldb_out = None
        lldb_err = None
        out_fd = None
        err_fd = None
        cmd_file = None
        try:
            # The stub fds stay OPEN for the whole session: the
            # attacker binary runs (with write on this dir) between
            # mkstemp and the read-back, so the reads go through the
            # kept fds — bound to the original inodes — never a
            # by-path reopen of the swappable stub names (see
            # _read_inferior_capped).
            out_fd, out_name = tempfile.mkstemp(
                prefix=".raptor_lldb_out_", suffix=".txt",
                dir=str(scratch),
            )
            lldb_out = Path(out_name)
            err_fd, err_name = tempfile.mkstemp(
                prefix=".raptor_lldb_err_", suffix=".txt",
                dir=str(scratch),
            )
            lldb_err = Path(err_name)

            # LLDB commands - different syntax from GDB
            lldb_commands = [
                "settings set auto-confirm true",
                "process handle SIGTRAP -s true -n true",  # Stop on traps
                "process handle SIGSEGV -s true -n true",  # Stop on segfaults
                "process handle SIGABRT -s true -n true",  # Stop on aborts
                "process handle SIGBUS -s true -n true",   # Stop on bus errors
                "process handle SIGILL -s true -n true",   # Stop on illegal instructions
                "process handle SIGFPE -s true -n true",   # Stop on floating point exceptions
                # Quote the redirect paths: `process launch` args are
                # shell-style tokenised, so an unquoted binary dir
                # containing spaces splits into wrong args (same class
                # as the `-i` case documented in _run_lldb_fallback).
                # Input via subprocess stdin (no path in script — CWE-78 safe).
                f'process launch -o {lldb_path(lldb_out)} -e {lldb_path(lldb_err)}',
                "register read",                   # Get register state
                "thread backtrace --extended true", # Get full backtrace
                "disassemble --count 10 --start-address $pc",  # Examine instructions at PC
                "memory read --size 4 --format x --count 20 $sp",  # Examine stack
                "process kill",  # Make sure process is killed
                "quit",
            ]

            # Script in the scratch folder — see _write_debugger_script
            # (host /tmp is invisible inside the mount-ns sandbox).
            cmd_file = self._write_debugger_script(
                lldb_commands, prefix=".raptor_lldb_crash_", folder=scratch,
            )

            # Run LLDB with longer timeout — debugger needs ptrace.
            try:
                binary_dir = str(self.binary.parent.resolve())
                # stdin fd audited against the read allowlist — grant
                # the resolved input path (see the GDB path above).
                input_path = Path(input_file).resolve()
                with input_path.open("rb") as stdin_f:
                    result = _sandbox_run(
                        lldb_command(cmd_file, self.binary),
                        profile="debug",
                        **crash_execution_policy(self.binary.parent),
                        target=binary_dir, output=str(scratch), cwd=binary_dir,
                        readable_paths=[str(input_path)],
                        stdin=stdin_f,
                        capture_output=True,
                        text=True,
                        timeout=60,  # Increased timeout
                        sanitise_host_fingerprint=True,
                    )
            except subprocess.TimeoutExpired:
                logger.warning("LLDB analysis timed out - trying fallback approach")
                # The inferior may already have written its ASan
                # report / abort message to the redirect stubs before
                # LLDB wedged — read them before the cleanup below so
                # the diagnostics survive into the fallback's output.
                inferior = self._inferior_output_sections(out_fd, err_fd)
                # Clean up temp files before fallback
                try:
                    lldb_out.unlink()
                    lldb_err.unlink()
                except OSError:
                    pass
                fallback_output = self._run_lldb_fallback(input_file)
                if inferior:
                    return f"{fallback_output}\n{inferior}"
                return fallback_output

            # Pre-fix this branch wrote LLDB output to a
            # `tempfile.NamedTemporaryFile(delete=False)` debug
            # sidecar that was never cleaned up — same leak as
            # the GDB path above. The file's contents duplicated
            # `result.stdout` which we already return to the
            # caller; the operator's logging surfaces capture the
            # data without the temp-file sidecar.
            if result.stdout:
                logger.debug("LLDB stdout length: %d chars", len(result.stdout))
            if result.stderr:
                logger.debug("LLDB stderr length: %d chars", len(result.stderr))

            # `process launch -o/-e` redirected the CRASHING INFERIOR's
            # stdout/stderr into the two stub files — result.stdout is
            # only LLDB's own output. On macOS the ASan report / abort
            # message lands on the inferior's stderr, which is exactly
            # what the ASan parser and crash classification want. Read
            # the stubs (size-capped) into the returned analysis output
            # before the finally below deletes them.
            output = result.stdout or ""
            inferior = self._inferior_output_sections(out_fd, err_fd)
            if inferior:
                output = f"{output}\n{inferior}" if output else inferior
            return output
        finally:
            for stub_fd in (out_fd, err_fd):
                if stub_fd is not None:
                    with contextlib.suppress(OSError):
                        os.close(stub_fd)
            # Clean up temp files. cmd_file may be None if the initial
            # write raised before assignment.
            if cmd_file:
                try:
                    cmd_file.unlink()
                except OSError:
                    pass
            # lldb_out / lldb_err may be None if the very first
            # mkstemp raised before assignment. Guard each unlink
            # individually so a stub failure on _err doesn't leak _out.
            if lldb_out is not None:
                try:
                    lldb_out.unlink()
                except OSError:
                    pass
            if lldb_err is not None:
                try:
                    lldb_err.unlink()
                except OSError:
                    pass

    @_with_scratch
    def _run_lldb_fallback(self, input_file: Path, scratch: Path) -> str:
        """Fallback LLDB analysis with simpler commands."""
        logger.info("Using simplified LLDB analysis")

        # Stdin redirect via subprocess fd, NOT via interpolating
        # `input_file` into the LLDB script string. Pre-fix
        # `f"process launch -i {input_file}"` interpolated the
        # path raw — for paths with spaces, quotes, backslashes,
        # or shell metacharacters the LLDB parser broke (LLDB's
        # `process launch -i` arg is shell-tokenised; spaces in
        # the path split it into multiple args). Same threat
        # model as the GDB-debugger.py path that already feeds
        # input via subprocess stdin (cluster 720). LLDB can
        # accept stdin via `process launch` with no `-i` flag
        # — the inferior inherits the parent's stdin by default,
        # which is the subprocess fd we open below.
        lldb_commands = [
            "settings set auto-confirm true",
            "process launch",  # inferior inherits parent stdin
            "bt",  # Simple backtrace
            "register read",  # Registers
            "quit",
        ]

        # Script in the scratch folder — see _write_debugger_script (host
        # /tmp is invisible inside the mount-ns sandbox). Cleanup in
        # finally; cmd_file stays None if the write itself raised.
        cmd_file = None
        try:
            cmd_file = self._write_debugger_script(
                lldb_commands, prefix=".raptor_lldb_fallback_", folder=scratch,
            )

            # LLDB fallback — also a debugger, needs ptrace (profile='debug').
            binary_dir = str(self.binary.parent.resolve())
            # stdin fd audited against the read allowlist — grant the
            # resolved input path (see the GDB path above).
            input_path = Path(input_file).resolve()
            with input_path.open("rb") as fh_in:
                result = _sandbox_run(
                    lldb_command(cmd_file, self.binary),
                    stdin=fh_in,
                    profile="debug",
                    **crash_execution_policy(self.binary.parent),
                    target=binary_dir, output=str(scratch), cwd=binary_dir,
                    readable_paths=[str(input_path)],
                    capture_output=True,
                    text=True,
                    timeout=30,
                    sanitise_host_fingerprint=True,
                )
            return result.stdout
        except subprocess.TimeoutExpired:
            logger.error("LLDB fallback also timed out")
            return "LLDB analysis failed: timeout"
        finally:
            # Clean up temp file
            if cmd_file:
                try:
                    cmd_file.unlink()
                except OSError:
                    pass

    def _parse_lldb_output(self, context: CrashContext, lldb_output: str) -> None:
        """Parse LLDB output to extract crash information."""
        lines = lldb_output.split("\n")  # line-model: debugger output captured text=True (universal-newline)
        
        # First, try to detect the signal that caused the stop
        for line in lines:
            if "stop reason = signal" in line:
                # Extract signal name
                if "SIGSEGV" in line:
                    context.signal = "11"
                elif "SIGABRT" in line:
                    context.signal = "06"
                elif "SIGILL" in line:
                    context.signal = "04"
                elif "SIGFPE" in line:
                    context.signal = "08"
                elif "SIGTRAP" in line:
                    context.signal = "05"
                elif "SIGBUS" in line:
                    context.signal = "07"
                break
            if "stop reason = EXC_BREAKPOINT" in line:
                # macOS exception for breakpoint (SIGTRAP)
                context.signal = "05"
                break

        # Extract registers (LLDB format: register read output).
        # State-machine terminators: pre-fix the only reset of
        # `in_registers` was the `elif "thread backtrace"` clause.
        # If LLDB output had a registers section followed by
        # something OTHER than backtrace (e.g. `disassemble` block,
        # `image lookup`, `expression result`), in_registers stayed
        # True for the rest of the loop and any line containing
        # ` = 0x` got misclassified as a register (e.g. a disasm
        # line `0x12345 movq $0x10, %rax` has ` = 0x` after split,
        # producing fictional register entries).
        # Add the standard LLDB section terminators:
        # `disassemble`, `info ` (info-* command output), `frame `,
        # `(lldb)` (command prompt re-emergence), and any blank
        # line followed by an indent-0 token (typical LLDB section
        # boundary).
        in_registers = False
        section_terminators = (
            "thread backtrace",
            "disassemble",
            "image lookup",
            "expression",
            "(lldb)",
        )
        for line in lines:
            lower = line.lower()
            # `lldb -s` echoes each script command with its prompt,
            # so the section opener arrives as `(lldb) register read`.
            # Check the trigger BEFORE the terminators: the echo line
            # both contains `register read` and `(lldb)`, and testing
            # terminators first would close the section on the very
            # line that opens it.
            if "register read" in lower:
                in_registers = True
                continue  # the echoed command line carries no data
            if in_registers:
                # Reset on any known section start.
                if any(term in lower for term in section_terminators):
                    in_registers = False
                    continue
                # LLDB register format: "    x0 = 0x0000000000000000"
                if " = 0x" in line and not line.startswith("General Purpose Registers"):
                    parts = line.strip().split(" = ")
                    if len(parts) == 2:
                        reg_name = parts[0].strip()
                        reg_value = parts[1].strip()
                        # Reject keys that contain whitespace —
                        # those aren't real register names; they're
                        # disasm bytes or other section content
                        # that slipped past the terminator (e.g.
                        # an unknown new section that we don't
                        # have a terminator for yet).
                        if reg_name and " " not in reg_name and "\t" not in reg_name:
                            context.registers[reg_name] = reg_value

        # Extract stack trace (LLDB format).
        # Frame lines start with `frame #0:`, `frame #1:`, etc.
        # The `* thread #1, queue = ...` header line ALSO starts with
        # `*`, so the pre-fix predicate
        # `startswith("*") or startswith("frame #")` matched the
        # header AND every frame line, polluting the backtrace
        # capture with the header text. Restrict to actual frame
        # markers via explicit grouping. Also: the stop predicate
        # `"disassemble" in line.lower()` was nested inside `elif`
        # so it only fired when the previous `if` (frame match) was
        # False — which it always is for "disassemble" lines —
        # functionally correct but clearer with explicit parens
        # and a separate stop check.
        in_backtrace = False
        backtrace_lines = []
        for line in lines:
            stripped = line.strip()
            if ("thread backtrace" in line.lower()) or ("* thread #" in line):
                in_backtrace = True
                continue  # the header itself is not a frame
            if not in_backtrace:
                continue
            if "disassemble" in line.lower():
                break
            # Frame lines: `frame #N: ...` or `* frame #N` (current
            # frame marker). Reject the bare `*` header that also
            # starts with `*` but isn't a frame.
            if stripped.startswith(("frame #", "* frame #")):
                backtrace_lines.append(stripped)

        if not context.stack_trace:
            context.stack_trace = "\n".join(backtrace_lines)

        # Extract crash instruction and address from disassembly
        crash_instruction_found = False
        for line in lines:
            if "->" in line and "0x" in line and not crash_instruction_found:
                context.crash_instruction = line.strip()
                # Extract + validate address. Pre-fix the captured
                # `addr_part` was stored straight to
                # `context.crash_address` without validation —
                # malformed input (e.g. `0x123<garbage>`,
                # truncated `0x` with no digits, addresses with
                # 20+ chars where the 18-char slice cuts mid-
                # number) flowed through to downstream consumers
                # (addr2line, LLM prompt, report) which then
                # treated them as if they were real addresses.
                if "0x" in line:
                    addr_start = line.index("0x")
                    addr_end = addr_start + 18
                    addr_part = line[addr_start:addr_end].split()[0]
                    if is_valid_hex_address(addr_part):
                        context.crash_address = addr_part
                    else:
                        logger.debug(
                            "Discarding malformed crash address %r from line",
                            addr_part,
                        )
                crash_instruction_found = True
                logger.debug("Found crash instruction: %s", context.crash_instruction)

        # If no crash instruction found, try to find PC register value
        if not context.crash_address and context.registers:
            pc_reg = context.registers.get("pc") or context.registers.get("rip")
            if pc_reg and pc_reg.startswith("0x"):
                context.crash_address = pc_reg
                context.crash_instruction = f"PC at crash: {pc_reg}"

        # Extract additional disassembly
        disassembly_lines = []
        in_disassembly = False
        for line in lines:
            if "disassemble" in line.lower():
                in_disassembly = True
                continue
            if in_disassembly and line.strip() and "0x" in line and ":" in line:
                disassembly_lines.append(line.strip())
                if len(disassembly_lines) >= 10:
                    break

        if disassembly_lines and not context.disassembly:
            context.disassembly = "\n".join(disassembly_lines)

        # Try to extract function name from backtrace
        if backtrace_lines:
            for line in backtrace_lines:
                if "`" in line and "(" in line:
                    func_part = line.split("`")[1].split("(")[0].strip()
                    if func_part:
                        context.function_name = func_part

                    # Extract source location if available
                    if " at " in line and (".c:" in line or ".cpp:" in line):
                        parts = line.split(" at ")[1].split()
                        if parts:
                            context.source_location = parts[0].strip()
                            logger.info("✓ Source location extracted from backtrace: %s", parts[0].strip())
                    break
                # Alternative format without backticks
                if " in " in line:
                    parts = line.split(" in ")[1].split()
                    if parts:
                        context.function_name = parts[0].split("(")[0].strip()
                    break

    def _parse_gdb_output(self, context: CrashContext, gdb_output: str) -> None:
        """Parse GDB output to extract crash information."""
        lines = gdb_output.split("\n")  # line-model: debugger output captured text=True (universal-newline)
        
        # First, try to detect the signal that caused the stop
        for line in lines:
            if "Program received signal" in line:
                # Extract signal number and name
                if "SIGSEGV" in line:
                    context.signal = "11"
                elif "SIGABRT" in line:
                    context.signal = "06"
                elif "SIGILL" in line:
                    context.signal = "04"
                elif "SIGFPE" in line:
                    context.signal = "08"
                elif "SIGTRAP" in line:
                    context.signal = "05"
                elif "SIGBUS" in line:
                    context.signal = "07"
                elif "SIGUSR1" in line:
                    context.signal = "10"
                elif "SIGUSR2" in line:
                    context.signal = "12"
                elif "SIGPIPE" in line:
                    context.signal = "13"
                elif "SIGALRM" in line:
                    context.signal = "14"
                elif "SIGTERM" in line:
                    context.signal = "15"
                break

        # Extract registers. Pre-fix the parser had two bugs:
        #
        # 1. Discriminator: `"=" in line` — but GDB's `info
        #    registers` output does NOT use `=` between name and
        #    value (the format is whitespace-separated:
        #    `rax            0x7fffffffe5e8      140737488349160`).
        #    The `=`-bearing condition rarely matched, so most
        #    register lines were silently skipped. The few that
        #    did match were typically NON-register lines (disasm
        #    instructions like `mov $0x10 = $immediate, %rax`)
        #    which then got mis-stored as fake registers via
        #    `parts[0]`/`parts[1]`.
        #
        # 2. Filter: `any(reg in line for reg in [...])` matches
        #    `rax` as a SUBSTRING of any text — including disasm
        #    operands (`mov %rax, %rcx`), comments, and the
        #    register list itself (the line `info registers`
        #    contains `register` which doesn't match, but
        #    `info reg ...` echoes can contain the names).
        #
        # Match GDB's actual `info registers` output shape with
        # a regex: line begins with optional whitespace, a
        # register name (alphanumeric + underscore), whitespace,
        # then a hex value. Anything else gets skipped.
        #
        # There is deliberately NO section gate here: `gdb -batch
        # -x script` does not echo script commands, so the output
        # contains no `info registers` marker line to key a state
        # machine on — the value-line shape itself is the
        # discriminator. The other sections the script produces
        # cannot false-match: backtrace lines start with `#N`,
        # disassembly lines start with `=>`/`0x`, memory dumps
        # start with `0xADDR:`, and `bt full` locals use
        # `name = 0x...` whose `=` breaks the name-then-hex shape.
        gdb_reg_re = re.compile(
            r'^\s*([a-z][a-z0-9_]*)\s+(0x[0-9a-fA-F]+)\b'
        )
        for line in lines:
            m = gdb_reg_re.match(line)
            if m:
                context.registers[m.group(1)] = m.group(2)

        # Extract stack trace
        in_backtrace = False
        backtrace_lines = []
        for line in lines:
            if "backtrace" in line.lower() or "#0" in line:
                in_backtrace = True
            if in_backtrace:
                if line.strip().startswith("#"):
                    backtrace_lines.append(line.strip())
                elif "quit" in line.lower():
                    break

        if not context.stack_trace:
            context.stack_trace = "\n".join(backtrace_lines)

        # Extract crash instruction and address
        crash_instruction_found = False
        for line in lines:
            if "=>" in line and "0x" in line and not crash_instruction_found:
                context.crash_instruction = line.strip()
                # Extract address
                if "0x" in line:
                    addr_start = line.index("0x")
                    addr_end = addr_start + 18  # Allow for longer addresses
                    addr_part = line[addr_start:addr_end].split()[0]
                    if is_valid_hex_address(addr_part):
                        context.crash_address = addr_part
                crash_instruction_found = True
                logger.debug("Found crash instruction: %s", context.crash_instruction)

        # If no crash instruction found with =>, try to find it from disassembly
        if not crash_instruction_found:
            for line in lines:
                if ("0x" in line
                        and any(instr in line.lower()
                                for instr in _ASM_INSTRUCTIONS)
                        # Look for lines that look like disassembly
                        and ":" in line and not line.startswith("(gdb)")):
                    context.crash_instruction = line.strip()
                    # Extract address
                    if "0x" in line:
                        addr_start = line.index("0x")
                        addr_end = addr_start + 18
                        addr_part = line[addr_start:addr_end].split()[0]
                        if is_valid_hex_address(addr_part):
                            context.crash_address = addr_part
                    crash_instruction_found = True
                    logger.debug("Found crash instruction from disassembly: %s", context.crash_instruction)
                    break

        # If no crash instruction found, try to find PC/RIP register value
        if not context.crash_address and context.registers:
            pc_reg = context.registers.get("rip") or context.registers.get("pc") or context.registers.get("eip")
            if pc_reg and pc_reg.startswith("0x"):
                context.crash_address = pc_reg
                context.crash_instruction = f"PC/RIP at crash: {pc_reg}"

        # Extract additional disassembly from x/10i $pc output
        disassembly_lines = []
        in_disassembly = False
        for line in lines:
            if "=>" in line and "0x" in line:
                in_disassembly = True
                continue
            if in_disassembly and line.strip() and not line.startswith("(gdb)") and "0x" in line:
                disassembly_lines.append(line.strip())
                if len(disassembly_lines) >= 10:  # Limit to 10 instructions
                    break

        if disassembly_lines and not context.disassembly:
            context.disassembly = "\n".join(disassembly_lines)

        # Try to extract function name from backtrace
        if backtrace_lines:
            first_frame = backtrace_lines[0]
            if "in " in first_frame:
                parts = first_frame.split("in ")[1].split()
                if parts:
                    context.function_name = parts[0].split("(")[0].strip()
            elif "@" in first_frame:  # Alternative format
                func_part = first_frame.split("@")[0].strip()
                context.function_name = func_part

    def _get_disassembly(self, address: str, num_instructions: int = 20) -> str:
        """Get disassembly around crash address using objdump."""
        if not self._available_tools.get("objdump", False):
            logger.debug("objdump not available - skipping disassembly")
            return "Disassembly unavailable: objdump tool not found"
            
        if not address or address in ("unknown", ""):
            return "No crash address available for disassembly"

        # Validate address format. Pre-fix the address came from
        # parsed debugger output (lldb / gdb stack frames) and was
        # passed to `objdump --start-address=` without verifying
        # it was a clean hex string. Three risks:
        #   1. Garbage like `0x123<x>` would have caused objdump to
        #      reject the arg with an unfriendly error message
        #      that the operator then saw in the report.
        #   2. Adversarially-crafted parsed address (if the
        #      stack-trace format changed in a future debugger
        #      version and the parser captured something
        #      unexpected) could attempt to inject extra args
        #      via spaces / shell metacharacters.
        #      `_run_trusted` uses argv-list invocation so direct
        #      shell injection isn't possible, but `--start-address=...`
        #      with embedded `=` characters could still confuse
        #      objdump's own arg parser.
        #   3. Truncated addresses cause objdump to disassemble
        #      from a wrong-but-valid memory location, yielding
        #      bogus disassembly that gets reported.
        if not is_valid_hex_address(address):
            logger.debug(
                "Skipping disassembly — address %r failed hex validation",
                address,
            )
            return f"Disassembly skipped: invalid address format ({address!r})"

        try:
            # Use objdump for simple disassembly with more context
            # (-C demangles). Sandboxed via core.binary.inspect — the
            # bytes parsed come from the analysed binary.
            result = _objdump(
                self.binary, "-d", "--start-address=" + address, "-C",
                timeout=10,
            )

            if result.returncode != 0:
                return f"Disassembly failed: objdump returned {result.returncode}"

            lines = result.stdout.split("\n")
            # Take first N instructions, but skip header lines
            disasm_lines = []
            in_disassembly = False
            
            for line in lines:
                if "<" in line and ">" in line:  # Function start marker
                    in_disassembly = True
                    continue
                if in_disassembly and ":" in line and any(c in line for c in _DISASM_MARKERS):
                    disasm_lines.append(line.strip())
                    if len(disasm_lines) >= num_instructions:
                        break
                        
            if disasm_lines:
                return "\n".join(disasm_lines)
            return "No disassembly instructions found"

        except Exception as e:  # noqa: BLE001 — defensive: degrade, never crash the analysis
            logger.debug("Disassembly failed: %s", e)
            return f"Disassembly unavailable: {e}"

    def _get_binary_info(self) -> dict[str, str]:
        """Get basic information about the binary."""
        info = {}
        
        if self._available_tools.get("file", False):
            # Get file type (sandboxed; never raises).
            result = _inspect_binary("file", (), self.binary, timeout=5)
            if result.returncode == 0:
                info["file_type"] = result.stdout.strip()
        else:
            logger.debug("file tool not available - skipping binary type detection")
        
        if self._available_tools.get("readelf", False):
            # ELF header info (works for ELF binaries, fails for Mach-O)
            result = _readelf(self.binary, "-h", timeout=5)
            if result.returncode == 0:
                info["elf_header"] = result.stdout.strip()
        else:
            logger.debug("readelf tool not available - skipping ELF header analysis")
            
        return info

    def _get_memory_layout_info(self) -> dict[str, str]:
        """Get information about memory layout and protections."""
        info = {}

        # ASLR detection is platform-specific. Pre-fix the code
        # tried `sysctl kern.aslr` then fell back to
        # /proc/sys/kernel/randomize_va_space:
        #   * macOS doesn't expose `kern.aslr` via sysctl
        #     (system-wide ASLR is always on since OS X 10.7,
        #     not operator-controllable). The sysctl call
        #     returned non-zero with "unknown oid", and the
        #     /proc fallback then failed because /proc doesn't
        #     exist on macOS — `info["aslr_enabled"]` was
        #     never set, leaving the field absent in the
        #     report.
        #   * Linux + /proc was fine.
        # Branch on platform.system() so each OS uses its
        # canonical detection method.
        try:
            sys_platform = platform.system()
            if sys_platform == "Darwin":
                # macOS: ASLR has been mandatory since 10.7
                # (Lion, 2011) and is not operator-controllable.
                # binary_info is dict[str, str]: use the same
                # 'true'/'false' string convention as asan_enabled.
                info["aslr_enabled"] = "true"
                info["aslr_level"] = "macos-default"
            elif sys_platform == "Linux":
                # Read the procfs file directly — spawning `cat` for
                # a 2-byte pseudo-file added a subprocess round-trip
                # for nothing.
                try:
                    aslr_level = _PROC_ASLR_PATH.read_text(
                        encoding="ascii").strip()
                except OSError:
                    info["aslr_enabled"] = "unknown"
                else:
                    info["aslr_enabled"] = (
                        "true" if aslr_level != "0" else "false"
                    )
                    info["aslr_level"] = aslr_level
            else:
                # Other unixes (BSD variants etc) — best-effort
                # try sysctl, otherwise mark unknown.
                result = _run_trusted(
                    ["sysctl", "kern.aslr"],
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
                if result.returncode == 0:
                    info["aslr_enabled"] = (
                        "true" if "1" in result.stdout else "false"
                    )
                else:
                    info["aslr_enabled"] = "unknown"
        except (OSError, subprocess.SubprocessError):
            info["aslr_enabled"] = "unknown"
            
        # Check if binary has stack canaries via symbol table (not objdump -d
        # which disassembles the entire binary and can OOM on large inputs)
        result = _nm(self.binary, "-D", timeout=10)  # type: ignore[assignment]
        if result.returncode == 0:
            if "__stack_chk_fail" in result.stdout or "__chk_fail" in result.stdout:
                info["stack_canaries"] = "enabled"
            else:
                info["stack_canaries"] = "not_detected"
        else:
            info["stack_canaries"] = "unknown"
            
        # Check for NX/DEP. otool under run_trusted is the documented
        # darwin-only sandbox seam — see macho._run_readonly_tool: the
        # tool exists only on macOS, where the Linux mount-ns/Landlock
        # stack degrades to this posture anyway.
        try:
            if platform.system() != "Darwin":
                # Skip straight to readelf: beside a live models config
                # this launch is refused, not reported as a missing tool.
                msg = "otool"
                raise FileNotFoundError(msg)
            result = _run_trusted(
                ["otool", "-hv", str(self.binary)],  # macOS
                capture_output=True,
                text=True,
                timeout=5,
            )
            if "NO_HEAP_EXECUTION" in result.stdout:
                info["nx_enabled"] = "enabled"
            else:
                info["nx_enabled"] = "not_detected"
        except (OSError, subprocess.SubprocessError):
            # Try Linux way
            result = _readelf(self.binary, "-l", timeout=5)  # type: ignore[assignment]
            if result.returncode is None:
                info["nx_enabled"] = "unknown"
            elif "GNU_STACK" in result.stdout and "RWE" not in result.stdout:
                info["nx_enabled"] = "enabled"
            else:
                info["nx_enabled"] = "not_detected"
                
        return info

    def _detect_environmental_crash(self, context: CrashContext) -> dict[str, str]:
        """Detect if crash is environmental (debugger artifacts, etc.).

        All keyword checks here use word-boundary matching. Pre-fix
        the substring `in` comparisons produced misclassifications
        that flipped real exploitable crashes to "environmental":

          * `"int3" in disassembly_lower` matched any text with
            "int3" as substring (e.g. token names in symbolic
            disassemblies).
          * `"gdb" in stack_lower` matched `gdbus`,
            `gdbm_open`, `legacy_gdb_wrapper`. The crash got
            tagged "debugger_or_sanitizer_artifact" and was
            silently dropped from triage when in fact it was
            a real bug in the gdbus binding.
          * `"asan" in stack_lower` matched any function with
            "asan" as substring.

        False-negatives (real crashes mis-classified as
        environmental) are particularly bad because the
        finding then never reaches the operator's review
        queue.
        """
        info = {"environmental_crash": "false", "reason": ""}

        # Check for SIGTRAP which could be debugger breakpoint —
        # look for debugger-related patterns in disassembly.
        if context.signal == "05" and context.disassembly:  # SIGTRAP
            disassembly_lower = context.disassembly.lower()
            if (
                re.search(r"\bint3\b", disassembly_lower)
                or re.search(r"\bbreakpoint\b", disassembly_lower)
            ):
                info["environmental_crash"] = "true"
                info["reason"] = "debugger_breakpoint"
            elif re.search(r"\btrap\b", disassembly_lower) \
                    and re.search(r"\binvalid\b", disassembly_lower):
                info["environmental_crash"] = "true"
                info["reason"] = "invalid_trap_instruction"

        # Check for crashes in debugger/library code — word-boundary
        # so `gdb` doesn't false-match `gdbus`, `gdbm_open`.
        if context.stack_trace:
            stack_lower = context.stack_trace.lower()
            lib_re = re.compile(r"\b(gdb|lldb|valgrind|asan|ubsan)\b")
            if lib_re.search(stack_lower):
                info["environmental_crash"] = "true"
                info["reason"] = "debugger_or_sanitizer_artifact"

        # Check for sanitizer crashes only (NOT library functions like malloc/strcpy)
        # NOTE: Crashes in malloc/free/strcpy/memcpy are often EXPLOITABLE (heap overflow, UAF, etc.)
        # and should NOT be marked as environmental.
        # `__asan_*` family of internal symbols all start with `__`
        # so `startswith("__asan")` is the canonical check (no
        # ambiguity with substring matches inside other identifiers).
        if context.function_name:
            fn = context.function_name.lower()
            if any(fn.startswith(sanitizer) for sanitizer in [
                "__asan", "__ubsan", "__lsan", "__tsan", "__msan", "__hwasan",
            ]):
                info["environmental_crash"] = "true"
                info["reason"] = "sanitizer_artifact"

        return info

    def _analyze_memory_regions(self, context: CrashContext) -> dict[str, str]:
        """Analyze memory regions around crash address."""
        info: dict[str, str] = {}
        
        if not context.crash_address or not context.crash_address.startswith("0x"):
            return info
            
        try:
            crash_addr = int(context.crash_address, 16)
            
            # Check if address is in typical memory regions
            if crash_addr < 0x1000:
                info["memory_region"] = "null_page"
                info["region_analysis"] = "crash_in_null_page_region"
            elif crash_addr < 0x100000:
                info["memory_region"] = "low_memory"
                info["region_analysis"] = "crash_in_low_memory_region"
            elif crash_addr >= 0x7f0000000000 and crash_addr < 0x800000000000:  # Linux mmap region
                info["memory_region"] = "mmap_region"
                info["region_analysis"] = "crash_in_mmap_allocated_region"
            elif crash_addr >= 0x555555554000 and crash_addr < 0x555555558000:  # Common PIE base
                info["memory_region"] = "pie_base"
                info["region_analysis"] = "crash_in_position_independent_executable_region"
            else:
                info["memory_region"] = "unknown"
                info["region_analysis"] = "crash_address_in_unknown_memory_region"
                
            # Check for heap/stack patterns
            if context.registers:
                sp = context.registers.get("rsp") or context.registers.get("sp")
                bp = context.registers.get("rbp") or context.registers.get("fp")
                
                if sp and sp.startswith("0x"):
                    sp_addr = int(sp, 16)
                    if abs(crash_addr - sp_addr) < 0x10000:  # Within 64KB of stack
                        info["relative_to_stack"] = "near_stack_pointer"
                        
                if bp and bp.startswith("0x"):
                    bp_addr = int(bp, 16)
                    if abs(crash_addr - bp_addr) < 0x10000:  # Within 64KB of frame
                        info["relative_to_frame"] = "near_frame_pointer"
                        
        except (ValueError, TypeError):
            pass

        return info

    def _compute_stack_hash(self, stack_trace: str) -> str:
        """
        Compute hash of stack trace for deduplication.

        Extracts function names and addresses from stack trace and hashes them.
        This allows deduplication of crashes with the same root cause.

        Args:
            stack_trace: Raw stack trace string from debugger

        Returns:
            Hex hash string (first 16 chars), or empty string if no stack trace
        """
        if not stack_trace:
            return ""

        # Extract function names from stack trace (ignore addresses for better deduplication)
        # Format: #0  0xaddress in function_name (args) at file:line
        functions = []
        for line in stack_trace.split('\n'):  # line-model: assembled from text=True debugger output (universal-newline)
            # Match GDB format: #N  0xADDR in function_name
            # Word-boundary `\bin\b` so we don't match
            # substring-`in` inside other tokens — pre-fix
            # `'in\s+'` matched `inside_function`, `into`, and
            # any literal text in string output containing
            # `"in foo"`. The matched group then became part
            # of the stack hash, polluting the dedup signal.
            match = re.search(r'\bin\s+([^\s(]+)', line)
            if match:
                functions.append(match.group(1))
            # Also match LLDB format: frame #N: 0xADDR function_name
            # Word-boundary `frame` so we don't match `framework`,
            # `iframe`, `frames` substring matches.
            elif re.search(r'\bframe\b', line, re.IGNORECASE):
                parts = line.split()
                if len(parts) >= 3:
                    # Take the part after the address
                    for i, part in enumerate(parts):
                        if part.startswith('0x') and i + 1 < len(parts):
                            functions.append(parts[i + 1].split('(')[0])
                            break

        if not functions:
            # Fallback: hash the entire stack trace
            return sha256_string(stack_trace)[:16]

        # Hash the function names (top 10 frames to avoid overly specific hashes)
        stack_signature = '|'.join(functions[:10])
        return sha256_string(stack_signature)[:16]

    def _detect_asan_binary(self) -> bool:
        """Detect if binary was compiled with AddressSanitizer."""
        try:
            # Every ASan build refers to the start-up function. Other
            # __asan_ and __sanitizer names prove nothing: AFL++ links
            # coverage helpers and a weak __asan_ symbol into plain targets.
            if "__asan_init" in _nm(self.binary, timeout=10).stdout:
                return True

            # Check for ASan runtime library dependencies. otool under
            # run_trusted: documented darwin-only sandbox seam — see
            # macho._run_readonly_tool.
            if platform.system() != "Darwin":
                return False
            result = _run_trusted(  # type: ignore[assignment]
                ["otool", "-L", str(self.binary)],
                capture_output=True,
                text=True,
                timeout=5,
            )
            if "libclang_rt.asan" in result.stdout or "asan" in result.stdout.lower():
                return True
                
        except Exception as e:  # noqa: BLE001 — defensive: degrade, never crash the analysis
            logger.debug("ASan detection failed: %s", e)
            
        return False

    @_with_scratch
    def _run_asan_analysis(self, input_file: Path, scratch: Path) -> str:
        """Run ASan-instrumented binary to get detailed crash diagnostics.

        Input is fed via STDIN, not as an argv path. Pre-fix the
        invocation was `[binary, str(input_file)]`, passing the
        file path as the first argv. Two failure modes:

        * Binaries that read from stdin (the common shape for
          fuzz harnesses, AFL++ targets, and CTF-style crash
          repros) ignored the path argv entirely — ASan ran on
          a no-input invocation, produced no crash, and the
          analyser concluded the binary was healthy when it
          wasn't.
        * Binaries that DO accept a path on argv but treat it
          as their config / input-list / something OTHER than
          "the data to crash on" produced wrong-shape behaviour
          when handed a raw crash blob path (e.g. `--config
          file.cfg` syntax misread as the cfg path).

        The crash-analyser flow's source-of-truth invocation is
        the GDB debugger.py path which already feeds input via
        stdin (cluster 720 batch). Mirror that convention here
        so ASAN sees the same shape the debugger does.
        """
        logger.info("Running ASan analysis for enhanced diagnostics")

        try:
            # Run the binary with the crash input on stdin — full
            # sandbox. ASAN's own diagnostics don't need ptrace, so
            # the default `full` profile (seccomp incl. ptrace
            # block, Landlock, net block) is appropriate.
            binary_dir = str(self.binary.parent.resolve())
            # stdin fd audited against the read allowlist — grant the
            # resolved input path (see the GDB path above).
            input_path = Path(input_file).resolve()
            with input_path.open("rb") as fh_in:
                result = _sandbox_run(
                    [str(self.binary)],
                    stdin=fh_in,
                    **crash_execution_policy(self.binary.parent),
                    target=binary_dir, output=str(scratch), cwd=binary_dir,
                    readable_paths=[str(input_path)],
                    capture_output=True,
                    text=True,
                    timeout=30,
                    sanitise_host_fingerprint=True,
                    # Use get_safe_env() as the base, NOT os.environ.
                    # Pre-fix `{**os.environ, "ASAN_OPTIONS": ...}`
                    # passed the operator's full env (LLM API keys,
                    # AWS_*, GH_TOKEN, RAPTOR_internal vars) through
                    # to the binary being analysed. The crash binary
                    # is by definition INTERESTING — it crashed under
                    # adversarial input — and may have a malicious
                    # input that exfiltrates getenv() results into
                    # the crash output, which we then write to the
                    # report. Same threat model as fuzzing/afl_runner
                    # batch 454.
                    env={**RaptorConfig.get_safe_env(),
                         "ASAN_OPTIONS": "abort_on_error=0:print_stacktrace=1"},
                )
            
            # Combine stdout and stderr (ASan reports to stderr)
            asan_output = result.stdout + "\n" + result.stderr
            
            if "AddressSanitizer" in asan_output or "runtime error" in asan_output:
                logger.info("✓ ASan diagnostics captured")
                return asan_output
            logger.debug("No ASan output detected")
            return ""
                
        except subprocess.TimeoutExpired:
            logger.warning("ASan analysis timed out")
            return "ASan analysis timed out"
        except Exception as e:  # noqa: BLE001 — defensive: degrade, never crash the analysis
            logger.debug("ASan analysis failed: %s", e)
            return f"ASan analysis failed: {e}"

    def _parse_asan_output(self, context: CrashContext, asan_output: str) -> None:
        """Parse ASan output for enhanced crash information."""
        if not asan_output or "AddressSanitizer" not in asan_output:
            return
            
        logger.info("Parsing ASan diagnostics")
        
        # Extract error type
        if "heap-buffer-overflow" in asan_output:
            context.crash_type = "heap_buffer_overflow"
        elif "stack-buffer-overflow" in asan_output:
            context.crash_type = "stack_buffer_overflow"
        elif "use-after-free" in asan_output:
            context.crash_type = "use_after_free"
        elif "double-free" in asan_output:
            context.crash_type = "double_free"
        elif "memory leak" in asan_output:
            context.crash_type = "memory_leak"
            
        # Extract stack trace (ASan provides excellent stack traces)
        lines = asan_output.split("\n")  # line-model: runtime output captured text=True (universal-newline)
        in_stack_trace = False
        stack_trace_lines = []
        
        for line in lines:
            if "#0 " in line and " in " in line:  # Start of stack trace
                in_stack_trace = True
                
            if in_stack_trace:
                if line.strip() and not line.startswith("=="):
                    stack_trace_lines.append(line.strip())
                elif line.startswith("=="):  # End of ASan report
                    break
                    
        if stack_trace_lines:
            context.stack_trace = "\n".join(stack_trace_lines)
            logger.info("✓ Enhanced stack trace from ASan")
            
        # Store ASan output in binary_info for LLM analysis
        context.binary_info["asan_output"] = asan_output[:2000]
        if context.crash_type in ("unknown", ""):
            context.crash_type = self._classify_crash_type(context)

    @staticmethod
    def _classify_crash_type(context: "CrashContext") -> str:
        """Heuristically classify crash type from signal, registers, and stack."""
        if context.signal == "11":  # SIGSEGV
            if "rsp" in context.registers and "rip" in context.registers:
                rsp = context.registers.get("rsp", "")
                if rsp and "0x00000" in rsp:
                    return "null_deref"
                if context.crash_instruction and "call" in context.crash_instruction.lower():
                    return "call_to_invalid_address"
                return "memory_access_violation"
        elif context.signal == "06":  # SIGABRT
            if context.stack_trace and ("malloc" in context.stack_trace or "free" in context.stack_trace):
                return "heap_corruption"
            return "assertion_failure"
        elif context.signal == "04":  # SIGILL
            return "invalid_instruction"
        elif context.signal == "08":  # SIGFPE
            return "arithmetic_error"
        elif context.signal == "05":  # SIGTRAP
            if context.crash_instruction and ("int3" in context.crash_instruction.lower() or "breakpoint" in context.crash_instruction.lower()):
                return "debug_breakpoint"
            if context.stack_trace and "assert" in context.stack_trace.lower():
                return "assertion_failure"
            if context.stack_trace and ("sanitizer" in context.stack_trace.lower() or "asan" in context.stack_trace.lower()):
                return "sanitizer_violation"
            if context.stack_trace and ("__chk_fail" in context.stack_trace or "buffer overflow" in str(context.registers)):
                return "stack_buffer_overflow"
            return "trap_signal"
        elif context.signal == "07":  # SIGBUS
            return "bus_error"
        elif context.signal in ("10", "12"):  # SIGUSR1/SIGUSR2
            return "user_signal"
        elif context.signal == "13":  # SIGPIPE
            return "broken_pipe"
        elif context.signal == "14":  # SIGALRM
            return "alarm_timeout"
        elif context.signal == "15":  # SIGTERM
            return "termination_signal"

        if context.crash_instruction:
            instr = context.crash_instruction.lower()
            if "div" in instr and ("zero" in instr or "/ 0" in instr):
                return "division_by_zero"
            if "int3" in instr or "breakpoint" in instr:
                return "debug_breakpoint"
            if "call" in instr and ("0x0" in instr or "null" in instr):
                return "call_to_null"
        if context.stack_trace:
            trace = context.stack_trace.lower()
            if "sanitizer" in trace or re.search(r'(?:^|[^a-z])asan(?:$|[^a-z])', trace):
                return "sanitizer_violation"
            if "assert" in trace:
                return "assertion_failure"
            if "malloc" in trace or re.search(r'(?:^|[^a-z])free(?:$|[^a-z])', trace):
                return "heap_issue"
        return "unknown_crash_type"
