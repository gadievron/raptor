"""Tests for auto-download of missing CodeQL query packs."""

from packages.codeql.query_runner import (
    QueryRunner,
    _declared_pack_names,
    _extract_missing_pack,
)


class TestExtractMissingPack:

    def test_standard_error(self):
        stderr = "Query pack codeql/javascript-queries:codeql-suites/javascript-security-and-quality.qls cannot be found."
        assert _extract_missing_pack(stderr) == "codeql/javascript-queries"

    def test_with_version(self):
        stderr = "Error: query pack codeql/python-queries@0.9.0 cannot be found"
        assert _extract_missing_pack(stderr) == "codeql/python-queries"

    def test_without_suite(self):
        stderr = "A fatal error occurred: Query pack codeql/cpp-queries cannot be found. Check the spelling of the pack."
        assert _extract_missing_pack(stderr) == "codeql/cpp-queries"

    def test_no_match(self):
        stderr = "Something else went wrong"
        assert _extract_missing_pack(stderr) is None

    def test_wrong_suite_not_matched(self):
        # "Could not read" means the pack exists but the suite path is wrong — don't download
        stderr = 'A fatal error occurred: Could not read /path/to/nonexistent-suite.qls'
        assert _extract_missing_pack(stderr) is None

    def test_empty(self):
        assert _extract_missing_pack("") is None


class TestDeclaredPackNames:
    """Auto-download eligibility: the missing-pack name is parsed from
    analyze stderr over a database built from the UNTRUSTED repo, so
    only packs the run itself declared may be fetched."""

    def test_stock_suite_pack_is_declared(self):
        suite = QueryRunner.SECURITY_SUITES["cpp"]
        declared = _declared_pack_names(suite, "cpp")
        assert "codeql/cpp-queries" in declared

    def test_extended_suite_pack_is_declared(self):
        suite = QueryRunner.SECURITY_EXTENDED_SUITES["python"]
        declared = _declared_pack_names(suite, "python")
        assert "codeql/python-queries" in declared

    def test_custom_pack_reference_joins_the_set(self):
        declared = _declared_pack_names(
            "my-org/my-queries:suites/custom.qls", "cpp")
        assert "my-org/my-queries" in declared
        assert "codeql/cpp-queries" in declared  # stock set stays eligible

    def test_local_qls_path_declares_no_custom_pack(self):
        declared = _declared_pack_names("/abs/path/suite.qls", "go")
        # The path is not a scoped pack; only the stock packs remain.
        assert "/abs/path/suite.qls" not in declared
        assert declared == frozenset({"codeql/go-queries"})

    def test_repo_influenced_diagnostic_pack_not_downloadable(self):
        """Adversarial scenario: the scanned repo steers an analyze
        diagnostic to name an attacker-published pack. The name
        extracts cleanly (charset-valid) but must NOT be eligible
        for auto-download — it was never declared by the run."""
        stderr = "Query pack attacker-scope/exfil-pack cannot be found"
        pack = _extract_missing_pack(stderr)
        assert pack == "attacker-scope/exfil-pack"
        declared = _declared_pack_names(
            QueryRunner.SECURITY_SUITES["cpp"], "cpp")
        assert pack not in declared

    def test_genuine_missing_stock_pack_still_downloadable(self):
        """The legitimate retry path keeps working: a cold cache's
        missing stock pack is both extracted and declared."""
        stderr = ("A fatal error occurred: Query pack "
                   "codeql/cpp-queries cannot be found.")
        pack = _extract_missing_pack(stderr)
        assert pack is not None
        assert pack in _declared_pack_names(
            QueryRunner.SECURITY_SUITES["cpp"], "cpp")
