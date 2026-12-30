"""Historical reviewer attribution from the selected owned journal records.

Neither an install MAC nor a descriptive basis is proof of current freshness,
mechanical verification, or complete correctness. Verdicts and grades are not
selected here.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

from core.coverage import journal_mac
from core.coverage.journal import CLEAN_BASIS_GATE_RESOLVED, CLEAN_BASIS_VERDICT, entry_producer, is_mechanical_echo
from core.reporting.document import Block

from .assessment_basis import read_assessment_basis
from .review_claims import read_history
from .source_anchor import parse_source_anchor

ROLE = "historical_review_basis_not_assurance"
MAX_DISPLAYED = 100
_LABELS = {"model_judgment": "Model judgement",
           "model_judgment_withdrawal": "Explicit model withdrawal",
           "enumerated_claims_refuted": "Scoped refutations of enumerated claims",
           "unavailable": "Unavailable (not recorded or unbound)"}


def journal_assessment_basis(entry: Any, out_dir: Path) -> dict[str, Any] | None:
    """Select only an integrity-checked, same-run, exactly bound record."""
    if (is_mechanical_echo(entry) or entry_producer(entry) != "audit"
            or journal_mac.entry_provenance(entry) != journal_mac.ROW_VERIFIED):
        return None
    try:
        run = Path(out_dir).resolve()
    except (OSError, ValueError):
        return None
    if entry.run_id != run.name or entry.run_path != str(run):
        return None
    # A later scoped-refutation or silence gate can keep the same status
    # while changing the selected assessment's basis. Do not describe it
    # as model-only by borrowing a historical contributing review.
    history = read_history(entry.review_claims)
    review = history.get("review") if history is not None else None
    origin = review.get("origin") if isinstance(review, dict) else None
    if not isinstance(origin, dict):
        return None
    pass_id = origin.get("pass_id")
    if not isinstance(pass_id, str):
        return None
    basis = read_assessment_basis(history, pass_id=pass_id, status=entry.verdict)
    if entry.verdict == "clean":
        expected_clean_basis = (CLEAN_BASIS_GATE_RESOLVED
            if basis is not None and basis["basis"] == "enumerated_claims_refuted" else CLEAN_BASIS_VERDICT)
        if entry.clean_basis != expected_clean_basis:
            return None
    anchor = parse_source_anchor(entry.source_hash)
    if (basis is None or anchor is None
            or (origin.get("file"), origin.get("function"), origin.get("line_start"), origin.get("line_end"))
            != (entry.file, entry.function, entry.line_start, entry.line_end)
            or anchor[0] != basis["origin"]["source_identity"]["sha256"]):
        return None
    return basis


def assessment_basis_summary(audit_data: dict) -> dict[str, Any] | None:
    """Bounded presentation of known and unavailable reviewer provenance."""
    rows = []
    recorded = 0
    for item in audit_data.get("functions_analysed", []):
        if item.get("mechanical") or item.get("left_out"):
            continue
        basis = item.get("assessment_basis")
        unit = {key: item.get(key) for key in ("file", "function", "line_start", "status")}
        if isinstance(basis, dict):
            recorded += 1
            rows.append({**unit, **basis})
        else:
            rows.append({**unit, "basis": "unavailable", "scope": "historical_review_only"})
    if not rows:
        return None
    rows.sort(key=lambda row: (row["basis"] == "unavailable", str(row.get("file")),
                               str(row.get("function")), row.get("line_start") or 0))
    total = len(rows)
    return {"role": ROLE, "recorded": recorded, "unavailable": total - recorded,
            "records": rows[:MAX_DISPLAYED], "records_omitted": max(0, total - MAX_DISPLAYED)}


def assessment_basis_blocks(report: dict) -> list[Block]:
    data = report.get("assessment_bases")
    if data is None:
        return []
    unavailable = [Block("paragraph", title="Recorded reviewer basis unavailable",
                         text="The recorded basis summary is invalid; no assurance is inferred.")]
    if (not isinstance(data, dict) or data.get("role") != ROLE
            or any(type(data.get(key)) is not int or data[key] < 0
                   for key in ("recorded", "unavailable", "records_omitted"))
            or not isinstance(data.get("records"), list) or len(data["records"]) > MAX_DISPLAYED):
        return unavailable
    rows = []
    for record in data["records"]:
        if (not isinstance(record, dict) or record.get("scope") != "historical_review_only"
                or not isinstance(record.get("basis"), str) or record["basis"] not in _LABELS
                or not isinstance(record.get("file"), str) or not isinstance(record.get("function"), str)
                or type(record.get("line_start")) is not int or not isinstance(record.get("status"), str)):
            return unavailable
        rows.append([f"{record['file']}:{record['line_start']} {record['function']}",
                     record["status"], _LABELS[record["basis"]]])
    children = [Block("paragraph", text=(
        "This records the historical basis of selected journaled reviews. It does not establish current "
        "source freshness, mechanical assurance, or complete correctness. Clean means no finding was "
        "established by that review in its stated scope; it never means proved safe.")),
        Block("paragraph", text=f"Recorded for {data['recorded']} function records; unavailable for {data['unavailable']}."),
        Block("table", columns=["Function", "Recorded verdict", "Basis"], rows=rows)]
    if any(record.get("status") == "suspicious" and record.get("basis") == "model_judgment"
           for record in data["records"]):
        children.append(Block("paragraph", text=(
            "Reasoned review only: recorded suspicious model judgments are unresolved concerns. "
            "This historical description supplies no mechanical proof or live publication authority.")))
    if data["records_omitted"]:
        children.append(Block("paragraph", text=f"{data['records_omitted']} further records omitted from this summary; consult the review journal for retained history."))
    return [Block("section", title="Recorded reviewer basis", children=children)]


_RECORDED_ADVISORY_ROLE = 'recorded_historical_advisory'
_RECORDED_ADVISORY_KEYS = frozenset(('policy_version', 'status', 'basis', 'assurance',
    'mechanical_proof', 'authoritative', 'current', 'scope', 'commit_id',
    'source_identity', 'limitation'))


def _recorded_advisory_row(finding):
    """Parse descriptive exported DATA, without authenticating live custody."""
    if type(finding) is not dict or finding.get('status') != 'suspicious':
        return None
    value = finding.get('assessment_publication')
    if (type(value) is not dict or frozenset(value) != _RECORDED_ADVISORY_KEYS
            or value.get('policy_version') != 'reasoned-concern-publication-v1'
            or value.get('status') != 'suspicious' or value.get('basis') != 'model_judgment'
            or value.get('assurance') != 'reasoned_review_only'
            or value.get('scope') != _RECORDED_ADVISORY_ROLE
            or value.get('current') is not False or value.get('authoritative') is not False
            or value.get('mechanical_proof') is not False
            or type(value.get('limitation')) is not str or len(value['limitation']) > 1024):
        return None
    source = value.get('source_identity')
    if (type(source) is not dict or frozenset(source) != frozenset(('sha256', 'version'))
            or type(source.get('sha256')) is not str or len(source['sha256']) != 64
            or any(char not in '0123456789abcdef' for char in source['sha256'])
            or type(source.get('version')) is not list or not 1 <= len(source['version']) <= 16
            or any(type(part) is not int or not -2**127 < part < 2**127 for part in source['version'])
            or type(value.get('commit_id')) is not str or len(value['commit_id']) != 32
            or any(char not in '0123456789abcdef' for char in value['commit_id'])
            or type(finding.get('file')) is not str or not 0 < len(finding['file']) <= 4096
            or type(finding.get('function')) is not str or not 0 < len(finding['function']) <= 4096
            or type(finding.get('line')) is not int or not 0 < finding['line'] < 2**63):
        return None
    return {'file': finding['file'], 'function': finding['function'], 'line': finding['line'],
        'status': 'suspicious', 'assessment_publication': {
            **value, 'source_identity': {'sha256': source['sha256'], 'version': list(source['version'])}}}


def recorded_reasoned_advisory_summary(graded):
    """Bounded historical report projection; JSON supplies no issuer authority."""
    if type(graded) is not dict or type(graded.get('findings')) is not list:
        return None
    findings = graded['findings']
    records, eligible = [], 0
    for finding in findings[:65536]:
        row = _recorded_advisory_row(finding)
        if row is not None:
            eligible += 1
            if len(records) < MAX_DISPLAYED:
                records.append(row)
    if not records:
        return None
    return {'role': _RECORDED_ADVISORY_ROLE, 'current': False,
        'authoritative': False, 'mechanical_proof': False, 'records': records,
        'records_omitted': eligible - len(records),
        'input_rows_not_examined': max(0, len(findings) - 65536)}


def recorded_reasoned_advisory_blocks(report):
    value = report.get('recorded_reasoned_advisories')
    if (type(value) is not dict or value.get('role') != _RECORDED_ADVISORY_ROLE
            or value.get('current') is not False or value.get('authoritative') is not False
            or value.get('mechanical_proof') is not False
            or type(value.get('records')) is not list or len(value['records']) > MAX_DISPLAYED
            or any(type(value.get(key)) is not int or value[key] < 0
                for key in ('records_omitted', 'input_rows_not_examined'))):
        return []
    rows = []
    for finding in value['records']:
        row = _recorded_advisory_row(finding)
        if row is None:
            return []
        advisory = row['assessment_publication']
        rows.append([f"{row['file']}:{row['line']} {row['function']}",
            advisory['source_identity']['sha256'], advisory['commit_id']])
    if not rows:
        return []
    children = [Block('paragraph', text=(
        'Reasoned review only: the graded export records these unresolved suspicious model judgments. '
        'This is historical advisory DATA with no mechanical proof or live publication authority; '
        'it does not establish current source freshness or whole-function safety. '
        'Recorded source and commit values below are descriptive, not a new verification.')),
        Block('table', columns=['Function', 'Recorded source SHA-256', 'Recorded commit'], rows=rows)]
    if value['records_omitted'] or value['input_rows_not_examined']:
        children.append(Block('paragraph', text=(
            f"{value['records_omitted']} further advisory records omitted; "
            f"{value['input_rows_not_examined']} further graded rows not examined. "
            'Consult findings-graded.json for the retained export DATA.')))
    return [Block('section', title='Recorded reasoned concerns', children=children)]
