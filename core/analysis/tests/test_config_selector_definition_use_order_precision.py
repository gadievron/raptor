"""Use-site source ordering for original config finding APIs; no Java execution."""
from collections import Counter
import hashlib
import os
from pathlib import Path

import pytest
from core.analysis import config_resolved_findings as subject

SRC = Path(__file__).resolve().parents[3]


def _origin(root=None, digest=None):
    assert Path(subject.__file__).resolve() == SRC / "core/analysis/config_resolved_findings.py"
    if root is not None or digest is not None:
        assert root is not None and digest is not None, "partial origin pin"
        assert Path(root).resolve() == SRC
        assert hashlib.sha256(Path(subject.__file__).read_bytes()).hexdigest() == digest


@pytest.fixture(autouse=True)
def _source_origin():
    _origin(os.getenv("ANALYSIS_CONFIG_ORDER_ROOT"), os.getenv("ANALYSIS_CONFIG_ORDER_SHA"))


def _source(body, field='String algorithm = "SHA-256";'):
    return ('import java.util.Properties;\n'
            'import java.security.MessageDigest;\n'
            'class H {\n' + field + '\n'
            'void select() throws Exception {\n'
            'Properties props = new Properties();\n'
            'props.load(getClass().getClassLoader().getResourceAsStream("app.properties"));\n'
            + body + '\n}\n}\n')


def _observe(tmp_path, source, value="MD5"):
    (tmp_path / "app.properties").write_text("hashAlg=" + value + "\n", encoding="utf-8")
    path = tmp_path / "H.java"
    path.write_text(source, encoding="utf-8")
    stats = Counter()
    findings = subject.scan_java_source(source, str(path), str(tmp_path), stats)
    results = subject.to_sarif(findings, str(tmp_path))["runs"][0]["results"]
    return findings, results, stats


def test_later_field_assignment_cannot_supply_an_earlier_selector(tmp_path):
    source = _source('MessageDigest.getInstance(algorithm);\n'
                     'algorithm = props.getProperty("hashAlg");')
    findings, results, stats = _observe(tmp_path, source)
    assert findings == []
    assert results == []
    assert stats["calls_examined"] == 1
    assert stats["skipped_nonpreceding_def"] == 1


def test_earlier_field_assignment_retains_the_original_positive(tmp_path):
    source = _source('algorithm = props.getProperty("hashAlg");\n'
                     'MessageDigest.getInstance(algorithm);')
    findings, results, stats = _observe(tmp_path, source)
    assert len(findings) == len(results) == 1
    assert findings[0]["line"] == 9
    assert findings[0]["rule_id"] == "raptor.config-resolved.weak-hash"
    assert stats["resolver:resolved"] == 1


def test_only_the_later_of_two_selector_uses_has_config_authority(tmp_path):
    source = _source('MessageDigest.getInstance(algorithm);\n'
                     'algorithm = props.getProperty("hashAlg");\n'
                     'MessageDigest.getInstance(algorithm);')
    findings, results, stats = _observe(tmp_path, source)
    assert [finding["line"] for finding in findings] == [10]
    assert len(results) == 1
    assert results[0]["locations"][0]["physicalLocation"]["region"]["startLine"] == 10
    assert stats["calls_examined"] == 2
    assert stats["skipped_nonpreceding_def"] == 1


def test_same_row_order_uses_byte_positions(tmp_path):
    source = _source('MessageDigest.getInstance(algorithm); algorithm = props.getProperty("hashAlg"); MessageDigest.getInstance(algorithm);')
    findings, results, stats = _observe(tmp_path, source)
    assert len(findings) == len(results) == 1
    assert findings[0]["line"] == 8
    assert stats["skipped_nonpreceding_def"] == 1


def test_local_initializer_before_use_remains_positive(tmp_path):
    source = _source('String algorithm = props.getProperty("hashAlg");\n'
                     'MessageDigest.getInstance(algorithm);', field="")
    findings, results, stats = _observe(tmp_path, source)
    assert len(findings) == len(results) == 1
    assert stats["resolver:resolved"] == 1


def test_multiple_writes_remain_unknown(tmp_path):
    source = _source('algorithm = props.getProperty("hashAlg");\n'
                     'MessageDigest.getInstance(algorithm);\n'
                     'algorithm = "SHA-256";')
    findings, results, stats = _observe(tmp_path, source)
    assert findings == results == []
    assert stats["skipped_multi_def"] == 1


def test_safe_earlier_file_value_still_has_no_weak_finding(tmp_path):
    source = _source('algorithm = props.getProperty("hashAlg"); MessageDigest.getInstance(algorithm);')
    findings, results, stats = _observe(tmp_path, source, "SHA-256")
    assert findings == results == []
    assert stats["resolved_safe"] == 1


def test_ordinary_origin():
    _origin()


@pytest.mark.parametrize("pins", [(str(SRC), None), (None, "0")], ids=["root-only", "digest-only"])
def test_partial_pins_refuse(pins):
    with pytest.raises(AssertionError, match="partial origin pin"):
        _origin(*pins)


def test_earlier_inner_method_definition_cannot_supply_outer_field_use(tmp_path):
    body = ('class Local { void deferred() throws Exception {\n'
            'Properties inner = new Properties();\n'
            'inner.load(getClass().getClassLoader().getResourceAsStream("app.properties"));\n'
            'String algorithm = inner.getProperty("hashAlg");\n'
            '} }\n'
            'MessageDigest.getInstance(algorithm);')
    findings, results, stats = _observe(tmp_path, _source(body))
    assert findings == []
    assert results == []
    assert stats["calls_examined"] == 1
    assert stats["skipped_nonpreceding_def"] == 1
