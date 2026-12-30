"""Tests for the audit-trail file handler — noise controls (file level +
separator filter) and owner-only on-disk permissions."""

import io
import logging
import os
import re
import stat
from contextlib import contextmanager
from types import SimpleNamespace

import pytest

import core.logging as core_logging
from core.logging import _drop_separator_records, _file_log_level


def _record(msg, *args):
    return logging.LogRecord(
        "raptor", logging.INFO, __file__, 1, msg, args, None,
    )


def _group_other_bits(path: str) -> int:
    return stat.S_IMODE(os.stat(path).st_mode) & 0o077


def test_details_go_to_the_log_file_only():
    record = _record("output of a build")
    assert core_logging._drop_details(record)
    record.details_only = True
    assert not core_logging._drop_details(record)
    raptor = core_logging.get_logger().logger
    consoles = [handler for handler in raptor.handlers if core_logging._is_console_handler(handler)]
    files = [handler for handler in raptor.handlers if isinstance(handler, logging.FileHandler)]
    assert all(core_logging._drop_details in handler.filters for handler in consoles)
    assert not any(core_logging._drop_details in handler.filters for handler in files)


@pytest.mark.parametrize("problem", ["", "no folder", "level"])
def test_details_are_never_lost(tmp_path, problem):
    """Without a log file that takes them, the console shows them."""
    folder = tmp_path / "logs"
    if problem == "no folder":
        folder.write_text("a file")
    console = logging.StreamHandler(io.StringIO())
    console.addFilter(core_logging._drop_details)
    file = core_logging._OwnerOnlyFileHandler(str(folder / "one.jsonl"), delay=True)
    file.setLevel(logging.WARNING if problem == "level" else logging.INFO)
    raptor = SimpleNamespace(logger=logging.Logger("details"))
    raptor.logger.addHandler(console)
    raptor.logger.addHandler(file)
    try:
        path = core_logging.RaptorLogger.details(raptor, "the build said %s", "no")
    finally:
        file.close()
    shown = console.stream.getvalue()
    if problem:
        assert (path, shown) == ("", "the build said no\n")
    else:
        assert path == str(folder / "one.jsonl") and shown == ""
        assert "the build said no" in (folder / "one.jsonl").read_text()


class TestSeparatorFilter:

    def test_equals_banner_dropped(self):
        assert _drop_separator_records(_record("=" * 70)) is False

    def test_dash_banner_dropped(self):
        assert _drop_separator_records(_record("-" * 40)) is False

    def test_mixed_decoration_dropped(self):
        assert _drop_separator_records(_record("== == == == ==")) is False

    def test_real_message_kept(self):
        assert _drop_separator_records(_record("Scan complete: 3 findings"))

    def test_message_containing_equals_kept(self):
        assert _drop_separator_records(_record("threshold = 5, mode = fast"))

    def test_short_decoration_kept(self):
        # Below the length floor — too short to be a banner, and "--"
        # style fragments can be legitimate content.
        assert _drop_separator_records(_record("=="))

    def test_lazy_format_args_expanded(self):
        # The filter must judge the FORMATTED message, not the template.
        assert _drop_separator_records(_record("%s", "=" * 70)) is False


class TestFileLogLevel:

    def test_default_is_info(self, monkeypatch):
        monkeypatch.delenv("RAPTOR_LOG_FILE_LEVEL", raising=False)
        assert _file_log_level() == logging.INFO

    def test_env_debug_restores_firehose(self, monkeypatch):
        monkeypatch.setenv("RAPTOR_LOG_FILE_LEVEL", "DEBUG")
        assert _file_log_level() == logging.DEBUG

    def test_env_is_case_insensitive(self, monkeypatch):
        monkeypatch.setenv("RAPTOR_LOG_FILE_LEVEL", "warning")
        assert _file_log_level() == logging.WARNING

    def test_unknown_name_falls_back_to_info(self, monkeypatch):
        monkeypatch.setenv("RAPTOR_LOG_FILE_LEVEL", "VERBOSE")
        assert _file_log_level() == logging.INFO


class TestOwnerOnlyFileHandler:
    """The JSONL audit trail is created owner-only (0o600).

    A stdlib-default 0644 audit file would let any other local user on
    a shared host read logged exception bodies / prompt fragments.
    ``_OwnerOnlyFileHandler`` applies 0o600 at creation time
    (``os.open`` with an explicit mode — no post-hoc chmod window),
    matching the deliberate 0o600 on the LLM response cache.
    """

    def test_delay_still_defers_file_creation(self, tmp_path):
        log_path = str(tmp_path / "audit.jsonl")
        handler = core_logging._OwnerOnlyFileHandler(log_path, delay=True)
        try:
            assert not os.path.exists(log_path)
        finally:
            handler.close()

    def test_file_created_owner_only(self, tmp_path):
        log_path = str(tmp_path / "audit.jsonl")
        handler = core_logging._OwnerOnlyFileHandler(log_path, delay=True)
        try:
            handler.emit(_record("sensitive payload"))
            assert os.path.exists(log_path)
            # No group/other bits regardless of the process umask.
            assert _group_other_bits(log_path) == 0
        finally:
            handler.close()

    def test_record_content_persisted(self, tmp_path):
        log_path = str(tmp_path / "audit.jsonl")
        handler = core_logging._OwnerOnlyFileHandler(log_path, delay=True)
        try:
            handler.setFormatter(core_logging.JSONFormatter())
            handler.emit(_record("audit record body"))
        finally:
            handler.close()
        with open(log_path) as fh:
            assert "audit record body" in fh.read()

    def test_reopen_appends_and_stays_owner_only(self, tmp_path):
        log_path = str(tmp_path / "audit.jsonl")
        handler = core_logging._OwnerOnlyFileHandler(log_path, delay=True)
        try:
            handler.emit(_record("first"))
        finally:
            handler.close()
        handler = core_logging._OwnerOnlyFileHandler(log_path, delay=True)
        try:
            handler.emit(_record("second"))
        finally:
            handler.close()
        with open(log_path) as fh:
            content = fh.read()
        assert "first" in content
        assert "second" in content
        assert _group_other_bits(log_path) == 0

    def test_unopenable_file_is_reported_once_and_ends_nothing(self, tmp_path, monkeypatch):
        (tmp_path / "logs").write_text("not a folder")
        console = io.StringIO()
        logger = logging.Logger("unopenable")
        handler = core_logging._OwnerOnlyFileHandler(
            str(tmp_path / "logs" / "audit.jsonl"), delay=True)
        logger.addHandler(handler)
        logger.addHandler(logging.StreamHandler(console))
        monkeypatch.setattr(core_logging, "_raptor_logger", lambda: logger)
        logger.warning("first")
        logger.warning("second")
        assert [text.split(" (")[0] for text in console.getvalue().splitlines()] == [
            f"log file {tmp_path}/logs/audit.jsonl not available", "first", "second"]
        # The file is used as soon as it can be opened.
        (tmp_path / "logs").unlink()
        logger.warning("third")
        handler.close()
        assert "third" in (tmp_path / "logs" / "audit.jsonl").read_text()

    @pytest.mark.parametrize("level", [logging.ERROR, logging.CRITICAL])
    def test_unopenable_file_is_reported_on_a_quiet_console(
            self, tmp_path, monkeypatch, level):
        (tmp_path / "logs").write_text("not a folder")
        console = io.StringIO()
        logger = logging.Logger("unopenable")
        logger.addHandler(core_logging._OwnerOnlyFileHandler(
            str(tmp_path / "logs" / "audit.jsonl"), delay=True))
        logger.addHandler(logging.StreamHandler(console))
        logger.handlers[-1].setLevel(level)
        monkeypatch.setattr(core_logging, "_raptor_logger", lambda: logger)
        logger.warning("first")
        logger.warning("second")
        line, = console.getvalue().splitlines()
        assert line.startswith(f"log file {tmp_path}/logs/audit.jsonl not available (")

    def test_not_mistaken_for_console_handler(self, tmp_path):
        # ``_set_console_log_level`` mutates console handlers only; the
        # audit handler must stay out of that set.
        handler = core_logging._OwnerOnlyFileHandler(
            str(tmp_path / "audit.jsonl"), delay=True,
        )
        try:
            assert not core_logging._is_console_handler(handler)
        finally:
            handler.close()


class TestRaptorLoggerWiring:
    """The singleton's audit handler uses the owner-only subclass."""

    def _file_handlers(self):
        raptor = core_logging.RaptorLogger()
        # pytest (>= 9) attaches its own capture handlers — including a
        # FileHandler on os.devnull — to every non-propagating logger
        # for the duration of each test, the raptor logger included.
        # Only the handlers the application wired are under test here.
        return [
            h for h in raptor.logger.handlers
            if isinstance(h, logging.FileHandler)
            and not type(h).__module__.startswith("_pytest")
        ]

    @contextmanager
    def _owned_logger(self, tmp_path):
        from core.testing.logging_state import isolated_cli_logging

        log_dir = tmp_path / "logs"
        log_dir.mkdir()
        logger = logging.getLogger("raptor")
        with isolated_cli_logging(logger_names=("raptor",)), pytest.MonkeyPatch.context() as owned:
            owned.setenv("RAPTOR_LOG_FILE_LEVEL", "INFO")
            owned.setattr(core_logging.RaptorConfig, "LOG_DIR", log_dir)
            owned.setattr(core_logging.RaptorLogger, "_instance", None)
            owned.setattr(core_logging.RaptorLogger, "_initialized", False)
            owned.setattr(logger, "handlers", [])
            owned.setattr(logger, "propagate", logger.propagate)
            try:
                yield core_logging.RaptorLogger()
            finally:
                for handler in logger.handlers:
                    handler.close()

    def test_audit_handler_is_owner_only_subclass(self, tmp_path):
        with self._owned_logger(tmp_path):
            handlers = self._file_handlers()
            assert len(handlers) == 1
            for handler in handlers:
                assert isinstance(handler, core_logging._OwnerOnlyFileHandler)

    def test_audit_filename_keeps_pid_disambiguation(self, tmp_path):
        # Collision-safe filename shape:
        # raptor_<epoch>_pid<pid>_<4 digits>.jsonl
        pattern = re.compile(rf"raptor_\d+_pid{os.getpid()}_\d{{4}}\.jsonl$")
        with self._owned_logger(tmp_path):
            handlers = self._file_handlers()
            assert len(handlers) == 1
            for handler in handlers:
                assert pattern.search(handler.baseFilename)

    def test_emitted_audit_file_is_owner_only_on_disk(self, tmp_path):
        from core.testing.logging_state import isolated_cli_logging

        # Test the actual constructor with owned output and an explicit file
        # threshold, independently of the runner's inherited CRITICAL default.
        log_dir = tmp_path / "logs"
        log_dir.mkdir()
        logger = logging.getLogger("raptor")
        with isolated_cli_logging(logger_names=("raptor",)), pytest.MonkeyPatch.context() as owned:
            owned.setenv("RAPTOR_LOG_FILE_LEVEL", "INFO")
            owned.setattr(core_logging.RaptorConfig, "LOG_DIR", log_dir)
            owned.setattr(core_logging.RaptorLogger, "_instance", None)
            owned.setattr(core_logging.RaptorLogger, "_initialized", False)
            owned.setattr(logger, "handlers", [])
            owned.setattr(logger, "propagate", logger.propagate)
            try:
                raptor = core_logging.RaptorLogger()
                handlers = self._file_handlers()
                assert len(handlers) == 1
                assert handlers[0].level == logging.INFO
                assert not os.path.exists(handlers[0].baseFilename)
                raptor.info("audit-trail permission probe write")
                for handler in handlers:
                    assert os.path.dirname(handler.baseFilename) == str(log_dir)
                    assert os.path.exists(handler.baseFilename)
                    assert _group_other_bits(handler.baseFilename) == 0
            finally:
                for handler in logger.handlers:
                    handler.close()


def test_graph_import_does_not_initialize_analysis_storage(tmp_path):
    import subprocess
    import sys
    from pathlib import Path

    source = Path(__file__).resolve().parents[3]
    state = tmp_path / 'must-not-be-created'
    code = r'''
import os, pathlib, sys
sys.path.insert(0, os.environ['RAPTOR_DIR'])
from core.config import RaptorConfig
state = pathlib.Path(sys.argv[1])
for name in ('BASE_OUT_DIR', 'MCP_JOB_DIR', 'LOG_DIR', 'SCHEMAS_DIR',
             'CODEQL_DB_DIR', 'CODEQL_SUITES_DIR'):
    setattr(RaptorConfig, name, state / name.lower())
from core.understand_graph.queries import graph_summary
assert callable(graph_summary)
assert not state.exists(), 'graph import created analysis storage through logging setup'
assert not pathlib.Path(os.environ['RAPTOR_OUT_DIR']).exists()
'''
    env = {'HOME': str(tmp_path), 'PATH': os.environ['PATH'], 'RAPTOR_DIR': str(source),
           'RAPTOR_OUT_DIR': str(tmp_path / 'output'), 'RAPTOR_INSTALL_PROTECTED': '1'}
    result = subprocess.run([sys.executable, '-I', '-B', '-c', code, str(state)],
                            env=env, capture_output=True, text=True, timeout=10)
    assert result.returncode == 0, result.stderr


def test_owner_only_handler_creates_only_its_parent_on_first_emit(tmp_path):
    destination = tmp_path / 'logs/nested/audit.jsonl'
    handler = core_logging._OwnerOnlyFileHandler(destination, delay=True)
    try:
        assert not destination.parent.exists()
        handler.emit(_record('first audit record'))
        assert destination.read_text().strip() == 'first audit record'
        assert _group_other_bits(str(destination)) == 0
    finally:
        handler.close()
