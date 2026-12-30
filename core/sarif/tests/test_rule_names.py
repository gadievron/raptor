"""Rule names in reports and stored records carry no folder of this computer."""

import json
import re
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from core.config import RaptorConfig
from core.sarif.rule_names import (
    current_rule_name, names_with_folder, rule_prefix, shorten_rule_names)

OWN = "engine.semgrep.rules.crypto.raptor.crypto.weak-hash.python"
ROOT = str(RaptorConfig.REPO_ROOT).lstrip("/").replace("/", ".")
STORED = f"{ROOT}.{OWN}"


def _dotted(folder: Path) -> str:
    return str(folder).lstrip("/").replace("/", ".")


def _sarif(name: str) -> str:
    return json.dumps({"runs": [{
        "tool": {"driver": {"name": "Semgrep OSS", "rules": [{
            "id": name, "name": name,
            "shortDescription": {"text": f"Semgrep Finding: {name}"}}]}},
        "invocations": [{"toolExecutionNotifications": [
            {"message": {"text": f"Timeout when running {name} on a.py"}}]}],
        "results": [{"ruleId": name, "message": {"text": "weak"},
                     "fingerprints": {"matchBasedId/v1": "abc_0"},
                     "locations": [{"physicalLocation": {
                         "artifactLocation": {"uri": "a.py"},
                         "region": {"startLine": 3, "snippet": {"text": f"x = '{name}'"}}}}]}],
    }]})


def test_own_rules_are_named_from_the_rules_folder_on():
    config = str(RaptorConfig.SEMGREP_RULES_DIR / "crypto")
    run = json.loads(shorten_rule_names(_sarif(STORED), config))["runs"][0]
    rule = run["tool"]["driver"]["rules"][0]
    assert rule == {"id": OWN, "name": OWN,
                    "shortDescription": {"text": f"Semgrep Finding: {OWN}"}}
    assert run["results"][0]["ruleId"] == OWN
    notice = run["invocations"][0]["toolExecutionNotifications"][0]
    assert notice["message"]["text"] == f"Timeout when running {OWN} on a.py"


def test_quoted_source_text_is_not_changed():
    config = str(RaptorConfig.SEMGREP_RULES_DIR / "crypto")
    run = json.loads(shorten_rule_names(_sarif(STORED), config))["runs"][0]
    region = run["results"][0]["locations"][0]["physicalLocation"]["region"]
    assert region["snippet"]["text"] == f"x = '{STORED}'"


@pytest.mark.parametrize("as_file", [False, True])
def test_other_rules_are_named_by_a_hash_and_their_place(tmp_path, as_file):
    (tmp_path / "sub").mkdir()
    rule_file = tmp_path / "sub" / "r.yaml"
    rule_file.write_text("rules: []\n", encoding="utf-8")
    config, expected = (rule_file, "my.rule") if as_file else (tmp_path, "sub.my.rule")
    expected = rule_prefix(str(config)) + expected
    assert re.fullmatch(r"extra\.[0-9a-f]{12}\.(sub\.)?my\.rule", expected)
    long_name = f"{_dotted(tmp_path)}.sub.my.rule"
    report = json.dumps({
        "results": [{"check_id": long_name, "path": f"{tmp_path}/a.py",
                     "extra": {"lines": f"# {long_name}"}}],
        "errors": [{"rule_id": long_name, "message": f"{long_name}. Then stopped"}],
        "time": {"rules": [long_name]}})
    data = json.loads(shorten_rule_names(report, str(config)))
    assert data["results"][0] == {"check_id": expected, "path": f"{tmp_path}/a.py",
                                  "extra": {"lines": f"# {long_name}"}}
    assert data["errors"][0] == {"rule_id": expected, "message": f"{expected}. Then stopped"}
    assert data["time"]["rules"] == [expected]


def _name_from(folder: Path, inner: str) -> str:
    folder.mkdir(parents=True, exist_ok=True)
    report = json.dumps({"results": [{"check_id": f"{_dotted(folder)}.{inner}"}]})
    once = shorten_rule_names(report, str(folder))
    assert shorten_rule_names(once, str(folder)) == once
    return json.loads(once)["results"][0]["check_id"]


def test_other_rules_never_share_a_name_with_another_folder_or_origin(tmp_path):
    names = [_name_from(tmp_path / "a", "sqli"), _name_from(tmp_path / "b", "sqli"),
             _name_from(tmp_path / "a", "python.lang.security.audit.x"),
             _name_from(tmp_path / "a", OWN),
             _name_from(tmp_path / "engine" / "semgrep" / "rules", "crypto.weak")]
    assert len(set(names)) == len(names)
    assert all(name.startswith("extra.") and current_rule_name(name) == name for name in names)
    assert not any(str(tmp_path.name) in name for name in names)


def test_a_name_without_its_folder_is_still_marked_as_from_another_folder(tmp_path):
    report = json.dumps({"results": [{"check_id": OWN}]})
    name = json.loads(shorten_rule_names(report, str(tmp_path)))["results"][0]["check_id"]
    assert name == rule_prefix(str(tmp_path)) + OWN


@pytest.mark.parametrize("config", ["auto", "p/default", "r/python.lang.x", "https://semgrep.dev/p/default"])
def test_names_of_fetched_rules_do_not_depend_on_the_current_folder(tmp_path, monkeypatch, config):
    monkeypatch.chdir(tmp_path)
    report = json.dumps({"results": [{"check_id": "python.lang.x"}]})
    assert shorten_rule_names(report, config) == report


def test_metadata_written_by_the_rule_author_is_not_a_rule_name(tmp_path):
    extra = {"message": "User input reaches sql here", "metadata": {
        "rule_id": "sql", "semgrep.dev": {"rule": {"rule_id": "pKU9LN"}}, "rules": ["here"]}}
    report = json.dumps({"results": [
        {"check_id": f"{_dotted(tmp_path)}.my.sqli", "extra": extra}]})
    result, = json.loads(shorten_rule_names(report, str(tmp_path)))["results"]
    assert result == {"check_id": rule_prefix(str(tmp_path)) + "my.sqli", "extra": extra}


@pytest.mark.parametrize("report", ["", "not json", '{"results": [{"check_id": "python.lang.x"}]}'])
def test_registry_names_and_unreadable_reports_come_back_unchanged(tmp_path, report):
    assert shorten_rule_names(report, "p/default") == report
    if not report.startswith("{"):
        assert shorten_rule_names(report, str(tmp_path)) == report


def test_a_run_reports_short_names_in_findings_and_saved_files(tmp_path, monkeypatch):
    from packages.semgrep import runner
    monkeypatch.setattr(runner, "is_available", lambda *_a: True)
    monkeypatch.setattr(runner, "scope_isolation_available", lambda *_a: True)
    rule = tmp_path / "rules" / "r.yaml"
    rule.parent.mkdir()
    rule.write_text("rules: []\n", encoding="utf-8")
    long_name = f"{_dotted(rule.parent)}.my.rule"

    def fake_semgrep(cmd, **_kwargs):
        Path(cmd[cmd.index("--json-output") + 1]).write_text(json.dumps({
            "version": "1.177.0", "results": [{"check_id": long_name}], "errors": [],
            "paths": {"scanned": ["a.py"]}}), encoding="utf-8")
        return SimpleNamespace(returncode=0, stdout=_sarif(long_name), stderr="")

    saved = tmp_path / "saved.json"
    result = runner.run_rule(tmp_path, str(rule), json_output_path=saved,
                             subprocess_runner=fake_semgrep)
    short = rule_prefix(str(rule)) + "my.rule"
    assert [finding.rule_id for finding in result.findings] == [short]
    assert json.loads(saved.read_text(encoding="utf-8"))["results"][0]["check_id"] == short
    assert json.loads(result.sarif)["runs"][0]["results"][0]["ruleId"] == short


def test_findings_of_an_older_report_get_the_current_name():
    from core.sarif.parser import parse_sarif_document
    finding, = parse_sarif_document(json.loads(_sarif(STORED)))
    assert (finding["rule_id"], finding["finding_id"]) == (OWN, "abc_0")


def test_stored_names_are_found_again():
    assert current_rule_name(STORED) == OWN
    assert current_rule_name(f"other.place.{OWN}") == f"other.place.{OWN}"
    assert set(names_with_folder(OWN)) >= {OWN, STORED}
    assert names_with_folder("py/sql-injection") == ("py/sql-injection",)


def test_scorecard_keeps_history_and_pin_of_a_stored_name(tmp_path):
    from core.llm.scorecard.scorecard import EventType, ModelScorecard, Policy
    path = tmp_path / "card.json"
    card = ModelScorecard(path)
    with card._with_lock() as data:
        cell = card._ensure_cell(data, "m", f"agentic:{STORED}")
        cell["policy_override"] = "force_fall_through"
    again = ModelScorecard(path)
    assert again.should_short_circuit(f"agentic:{OWN}", "m") == Policy.FALL_THROUGH
    again.record_event(f"agentic:{OWN}", "m", EventType.CHEAP_SHORT_CIRCUIT, "correct")
    assert [row.decision_class for row in again.get_stats()] == [f"agentic:{OWN}"]
    assert again.get_stat(f"agentic:{STORED}", "m").policy_override == "force_fall_through"
    assert again.reset(decision_class=f"agentic:{STORED}") == 1


def test_scorecard_takes_over_a_later_pin_of_the_long_name(tmp_path):
    from core.llm.scorecard.scorecard import EventType, ModelScorecard, Policy
    card = ModelScorecard(tmp_path / "card.json")
    short, long_name = f"agentic:{OWN}", f"agentic:{STORED}"
    card.record_event(short, "m", EventType.CHEAP_SHORT_CIRCUIT, "correct")
    with card._with_lock() as data:
        card._ensure_cell(data, "m", long_name)["policy_override"] = "force_fall_through"
    assert card.should_short_circuit(short, "m") == Policy.FALL_THROUGH
    card.set_policy_override(short, "m", "auto")
    assert card.should_short_circuit(short, "m") != Policy.FALL_THROUGH


def test_pin_for_full_analysis_wins_and_one_unpin_is_enough(tmp_path):
    from core.llm.scorecard.scorecard import ModelScorecard, Policy
    card = ModelScorecard(tmp_path / "card.json")
    short = f"agentic:{OWN}"
    card.set_policy_override(short, "m", "force_short_circuit")
    with card._with_lock() as data:
        card._ensure_cell(data, "m", f"agentic:{STORED}")["policy_override"] = "force_fall_through"
    assert card.should_short_circuit(short, "m") == Policy.FALL_THROUGH
    card.set_policy_override(short, "m", "auto")
    assert card.get_stat(short, "m").policy_override == "auto"
    assert ModelScorecard(card.path).get_stat(short, "m").policy_override == "auto"


@pytest.mark.fresh_process
def test_verdict_stored_under_the_long_name_still_counts(monkeypatch):
    from core.sage import hooks, rowmac
    monkeypatch.setattr(hooks, "current_rule_name", lambda name: name)
    client = MagicMock()
    client.propose.return_value = True
    where = ("/target", STORED, "src/a.py", "f")
    assert hooks.store_finding_verdict(*where, "a" * 12, "false_positive",
                                       evidence_tool="codeql:dataflow", client=client)
    monkeypatch.undo()
    content = client.propose.call_args.kwargs["content"]
    assert f"rule={STORED} " in rowmac.strip(content)[0]
    client.query.return_value = [{"content": content, "confidence": 0.9}]
    monkeypatch.setattr(hooks, "_get_client", lambda: client)
    found = hooks.recall_prior_finding_verdict("/target", OWN, "src/a.py", "f", "a" * 12)
    assert found is not None and found["verdict"] == "false_positive"
    primer, = hooks.recall_prior_fp_verdicts("/target", "src/a.py", "f")
    assert primer["rule"] == OWN
    row = SimpleNamespace(memory_id="1", content=content, status=None,
                          domain_tag=hooks._fp_domain("/target"))
    client.list_memories.return_value = SimpleNamespace(memories=[row], has_more=False)
    listed, = hooks.list_finding_verdict_rows("/target", OWN, "src/a.py", "f", client=client)
    assert listed["mac_verified"] is True


@pytest.mark.parametrize("comment", ["weak-hash.python", STORED])
def test_inline_comment_selects_the_rule_by_short_and_long_name(tmp_path, comment):
    from packages.semgrep.nosemgrep import extract_nosemgrep
    source = tmp_path / "a.py"
    source.write_text(f"x = 1  # nosemgrep: {comment}\n", encoding="utf-8")
    assert extract_nosemgrep(source, 1, rule_id=OWN) is not None
    assert extract_nosemgrep(source, 1, rule_id="other.rule") is None
    assert extract_nosemgrep(source, 1, rule_id="python") is None


def test_lost_pins_are_named_once(tmp_path):
    from core.llm.scorecard.renamed_pins import lost_pins_note
    from core.llm.scorecard.scorecard import ModelScorecard
    rules = tmp_path / "rules"
    rules.mkdir()
    path = tmp_path / "card.json"
    card = ModelScorecard(path)
    prefix = _dotted(rules)
    card.set_policy_override(f"agentic:{prefix}.sub.pinned", "m", "force_fall_through")
    card.set_policy_override(f"agentic:{prefix}.free", "m", "auto")
    card.set_policy_override(f"agentic:{STORED}", "m", "force_fall_through")
    card.set_policy_override("agentic:home.other.rules.x", "m", "force_fall_through")
    before = path.read_bytes()

    assert lost_pins_note([], path) == ""
    note = lost_pins_note([str(rules)], path)
    assert f"agentic:{rule_prefix(str(rules))}sub.pinned (m). Set them again" in note
    assert "\n" not in note and "free" not in note and "weak-hash" not in note
    assert prefix not in note and "home.other" not in note
    assert lost_pins_note([str(rules)], path) == ""
    assert path.read_bytes() == before


def test_messages_name_rule_files_without_their_folder(tmp_path):
    root = RaptorConfig.REPO_ROOT
    rule_file = tmp_path / "sub" / "r.yaml"
    rule_file.parent.mkdir()
    rule_file.write_text("rules: []\n", encoding="utf-8")
    message = (f"Malformed rule in {rule_file}; see {root}/engine/semgrep/rules/x.yaml "
               f"while scanning {tmp_path}/src/a.py")
    expected = f"{{}}; see engine/semgrep/rules/x.yaml while scanning {tmp_path}/src/a.py"
    for config, name in ((tmp_path, "sub/r.yaml"), (rule_file, "r.yaml")):
        data = json.loads(shorten_rule_names(json.dumps({
            "results": [{"check_id": "x", "extra": {"message": message}}],
            "errors": [{"path": str(rule_file), "message": message}]}), str(config)))
        assert data["errors"][0] == {
            "path": str(rule_file), "message": "Malformed rule in " + expected.format(name)}
        assert data["results"][0]["extra"]["message"] == message
        sarif = json.loads(shorten_rule_names(json.dumps({"runs": [{"invocations": [
            {"toolExecutionNotifications": [{"message": {"text": message}}]}]}]}), str(config)))
        notice = sarif["runs"][0]["invocations"][0]["toolExecutionNotifications"][0]
        assert notice["message"]["text"] == "Malformed rule in " + expected.format(name)


def test_coccinelle_reports_name_the_rule_file_without_its_folder(tmp_path):
    from packages.coccinelle.models import SpatchResult
    from packages.coccinelle.sarif import results_to_sarif
    own = RaptorConfig.REPO_ROOT / "engine" / "coccinelle" / "rules" / "lock.cocci"
    other = tmp_path / "mine.cocci"
    results = [SpatchResult(rule=path.stem, rule_path=str(path), returncode=1,
                            errors=[f"Rule file not found: {path}"]) for path in (own, other)]
    text = json.dumps(results_to_sarif(results, tmp_path / "target"))
    assert str(RaptorConfig.REPO_ROOT) not in text and str(tmp_path) not in text
    assert "emitted from engine/coccinelle/rules/lock.cocci" in text
    assert "Rule file not found: mine.cocci" in text
    assert results[1].rule_path == str(other)
