"""Original config-finding APIs: platform owner and single-definition proofs."""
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
    _origin(os.getenv("ANALYSIS_CONFIG_FINDINGS_ROOT"), os.getenv("ANALYSIS_CONFIG_FINDINGS_SHA"))


def _source(call, parameter="", declaration='String algorithm = props.getProperty("hashAlg");', field=""):
    return ('import java.util.Properties;\n'
            'import java.security.MessageDigest;\n'
            'import javax.crypto.Cipher;\n'
            'import java.security.SecureRandom;\n'
            'class CustomSelector { Object getInstance(String name){return name;} }\n'
            'class H {\n' + field + '\n'
            'void select(' + parameter + ') throws Exception {\n'
            'Properties props = new Properties();\n'
            'props.load(getClass().getClassLoader().getResourceAsStream("app.properties"));\n'
            + declaration + '\n' + call + '.getInstance(algorithm);\n}\n'
            'static class owned { static class MessageDigest {\n'
            'static Object getInstance(String name){return name;} } }\n}\n')


def _observe(tmp_path, source, value="MD5"):
    (tmp_path / "app.properties").write_text("hashAlg=" + value + "\n", encoding="utf-8")
    path = tmp_path / "H.java"
    path.write_text(source, encoding="utf-8")
    stats = Counter()
    findings = subject.scan_java_source(source, str(path), str(tmp_path), stats)
    document = subject.to_sarif(findings, str(tmp_path))
    return findings, document["runs"][0]["results"], stats


def test_formal_value_named_message_digest_is_not_a_platform_selector(tmp_path):
    findings, results, stats = _observe(tmp_path, _source("MessageDigest", "CustomSelector MessageDigest"))
    assert findings == []
    assert results == []
    assert stats["parser_unavailable"] == 0


def test_foreign_qualified_class_is_not_a_platform_selector(tmp_path):
    findings, results, stats = _observe(tmp_path, _source("owned.MessageDigest"))
    assert findings == []
    assert results == []
    assert stats["parser_unavailable"] == 0


@pytest.mark.parametrize("receiver,value,rule", [
    ("MessageDigest", "MD5", "weak-hash"),
    ("java.security.MessageDigest", "MD5", "weak-hash"),
    ("Cipher", "DES", "weak-cipher"),
    ("javax.crypto.Cipher", "DES", "weak-cipher"),
    ("SecureRandom", "SHA1PRNG", "weak-prng"),
    ("java.security.SecureRandom", "SHA1PRNG", "weak-prng"),
], ids=["hash-bare", "hash-qualified", "cipher-bare", "cipher-qualified", "prng-bare", "prng-qualified"])
def test_platform_owner_neighbors_keep_real_config_findings(tmp_path, receiver, value, rule):
    findings, results, stats = _observe(tmp_path, _source(receiver), value)
    assert len(findings) == len(results) == 1
    assert findings[0]["rule_id"] == "raptor.config-resolved." + rule
    assert results[0]["ruleId"] == findings[0]["rule_id"]
    assert stats["resolver:resolved"] == 1


def test_compound_field_write_is_not_a_direct_config_definition(tmp_path):
    source = _source("MessageDigest", declaration='algorithm += props.getProperty("hashAlg");',
                     field='String algorithm = "SHA-";')
    findings, results, stats = _observe(tmp_path, source)
    assert findings == []
    assert results == []
    assert stats["skipped_multi_def"] == 1


def test_plain_field_assignment_still_proves_the_config_definition(tmp_path):
    source = _source("MessageDigest", declaration='algorithm = props.getProperty("hashAlg");',
                     field='String algorithm = "SHA-";')
    findings, results, stats = _observe(tmp_path, source)
    assert len(findings) == len(results) == 1
    assert findings[0]["rule_id"] == "raptor.config-resolved.weak-hash"
    assert stats["resolver:resolved"] == 1


def test_initialized_local_plus_compound_write_remains_refused(tmp_path):
    source = _source("MessageDigest", declaration='String algorithm = "SHA-"; algorithm += props.getProperty("hashAlg");')
    findings, results, stats = _observe(tmp_path, source)
    assert findings == results == []
    assert stats["skipped_multi_def"] == 1


def test_safe_platform_config_remains_silent(tmp_path):
    findings, results, stats = _observe(tmp_path, _source("MessageDigest"), "SHA-256")
    assert findings == results == []
    assert stats["resolved_safe"] == 1


def test_ordinary_environment_origin():
    _origin()


@pytest.mark.parametrize("pins", [(str(SRC), None), (None, "0")], ids=["root-only", "digest-only"])
def test_partial_origin_pins_refuse(pins):
    with pytest.raises(AssertionError, match="partial origin pin"):
        _origin(*pins)


@pytest.mark.parametrize("receiver,value", [("Cipher", "DES"), ("SecureRandom", "SHA1PRNG")],
                         ids=["cipher", "prng"])
def test_other_formal_selector_names_remain_user_values(tmp_path, receiver, value):
    findings, results, stats = _observe(tmp_path, _source(receiver, "CustomSelector " + receiver), value)
    assert findings == results == []
    assert stats["parser_unavailable"] == 0


@pytest.mark.parametrize("receiver,value", [
    ("java.security.MessageDigest", "MD5"),
    ("java.security.SecureRandom", "SHA1PRNG"),
    ("javax.crypto.Cipher", "DES"),
], ids=["hash", "prng", "cipher"])
def test_canonical_spelling_with_formal_base_is_a_user_field_chain(tmp_path, receiver, value):
    source = _source(receiver, "Custom " + receiver.split(".")[0])
    source += ('class Custom { Custom security; Custom crypto; '
               'CustomSelector MessageDigest; CustomSelector SecureRandom; CustomSelector Cipher; }\n')
    findings, results, stats = _observe(tmp_path, source, value)
    assert findings == results == []
    assert stats["parser_unavailable"] == 0
