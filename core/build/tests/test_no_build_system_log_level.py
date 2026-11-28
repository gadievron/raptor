"""Languages with no build-system concept do not emit WARNING noise.

Pre-fix, every detected language without a build-system table (yaml,
shell, asm, ...) fired a WARNING per language ahead of the describe/scan
output on effectively every polyglot repo — actionless noise that trains
operators to ignore the WARNING level.
"""

import logging

from core.build.build_detector import BuildDetector


def test_unknown_language_logs_below_warning(tmp_path, caplog) -> None:
    (tmp_path / "config.yaml").write_text("a: 1\n")
    detector = BuildDetector(str(tmp_path))
    with caplog.at_level(logging.DEBUG):
        result = detector.detect_build_system("yaml")
    assert result is None
    noise = [
        record
        for record in caplog.records
        if record.levelno >= logging.WARNING
        and "No build system detection" in record.getMessage()
    ]
    assert noise == [], f"actionless WARNING emitted: {noise}"
    # The fact itself is still recorded for the opt-in debug log.
    assert any(
        "No build system detection" in record.getMessage()
        for record in caplog.records
    )
