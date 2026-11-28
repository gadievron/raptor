"""Top-level fatal handlers keep tracebacks off the operator console.

The console log handler runs at INFO, so ``logger.error(..., exc_info=True)``
in the CLI fatal handlers dumped a full stack trace to the terminal on every
predictable failure (bad path, unsupported language), drowning the designed
one-line ``✗ Fatal error`` message. The traceback must be logged at DEBUG
(file-handler opt-in) instead.
"""

from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]

FATAL_HANDLER_FILES = (
    REPO_ROOT / "raptor_codeql.py",
    REPO_ROOT / "packages" / "codeql" / "agent.py",
)


def _fatal_handler_block(source: str) -> str:
    """The lines between the last ``except Exception`` and the final
    ``sys.exit(1)`` — i.e. the CLI's top-level fatal handler."""
    anchor = source.rindex("✗ Fatal error")
    start = source.rindex("except Exception", 0, anchor)
    end = source.index("sys.exit(1)", anchor)
    return source[start:end]


def test_fatal_handlers_log_traceback_at_debug_only() -> None:
    for path in FATAL_HANDLER_FILES:
        block = _fatal_handler_block(path.read_text(encoding="utf-8"))
        for line in block.splitlines():
            if "exc_info=True" in line:
                assert "logger.debug" in line, (
                    f"{path.name}: fatal handler sends a traceback above "
                    f"DEBUG — it reaches the operator console: {line.strip()}"
                )
        assert "logger.debug" in block, (
            f"{path.name}: fatal handler lost its DEBUG traceback record"
        )
