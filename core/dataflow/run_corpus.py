"""Replay corpus findings through a :class:`Validator` and emit a CSV
of per-finding outcomes.

The CSV is the input to :mod:`core.dataflow.corpus_metrics`, which
computes precision/recall/F1 and the per-FP-category distribution
that gates pivot decisions in the design doc.

By default the runner uses :class:`TrivialValidator` (the producer
baseline). Custom validators load from a ``module:ClassName`` import
spec — PR1 wires the LLM-backed validator that way.
"""

from __future__ import annotations

import argparse
import csv
import importlib
import stat
import sys
from io import StringIO
from pathlib import Path

from core.atomic_fs import write_bytes_atomically
from core.dataflow.finding import Finding
from core.dataflow.label import (
    GroundTruth,
    VERDICT_FALSE_POSITIVE,
    VERDICT_TRUE_POSITIVE,
)
from core.dataflow.validator import TrivialValidator, Validator, ValidatorVerdict
from core.source import read_text_capped
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Iterable


_DEFAULT_CORPUS_DIR = Path(__file__).resolve().parent / "corpus" / "findings"


CSV_HEADER: list[str] = [
    "finding_id",
    "producer",
    "rule_id",
    "label_verdict",
    "fp_category",
    "validator_verdict",
    "validator_label",
    "agreement",
]


def _read_corpus_json(path: Path) -> str:
    """Capped read of one corpus record; loud failure.

    Corpus rows are measurement input — a silently skipped or
    truncated row skews every rate computed downstream, so unreadable
    and over-cap both refuse instead of degrading.
    """
    got = read_text_capped(path, errors="strict")
    if got is None:
        msg = f"corpus record unreadable: {path}"
        raise OSError(msg)
    text, truncated = got
    if truncated:
        msg = f"corpus record over the read cap: {path}"
        raise OSError(msg)
    return text


def _iter_corpus(corpus_dir: Path) -> Iterable[tuple[Finding, GroundTruth]]:
    """Yield paired records, refusing mismatched or duplicate finding IDs."""
    seen_ids: set[str] = set()
    paths = sorted(corpus_dir.glob("*.json"))
    finding_paths = {p for p in paths if not p.name.endswith(".label.json")}
    for label_path in paths:
        if label_path.name.endswith(".label.json"):
            finding_path = label_path.with_name(label_path.name.removesuffix(".label.json") + ".json")
            if finding_path not in finding_paths:
                raise ValueError(f"orphan corpus label without finding: {label_path}")
    for fp in paths:
        if fp.name.endswith(".label.json"):
            continue
        finding = Finding.from_json(_read_corpus_json(fp))
        label_path = fp.with_suffix(".label.json")
        label = GroundTruth.from_json(_read_corpus_json(label_path))
        if label.finding_id != finding.finding_id:
            msg = (
                f"corpus finding/label id mismatch: {fp}: "
                f"finding {finding.finding_id!r}, label {label.finding_id!r}"
            )
            raise ValueError(msg)
        if finding.finding_id in seen_ids:
            raise ValueError(f"duplicate corpus finding_id {finding.finding_id!r}: {fp}")
        seen_ids.add(finding.finding_id)
        yield finding, label


def verdict_to_label(verdict: ValidatorVerdict) -> str:
    """Map a validator verdict to the corpus's verdict-label space."""
    if verdict == ValidatorVerdict.EXPLOITABLE:
        return VERDICT_TRUE_POSITIVE
    if verdict == ValidatorVerdict.NOT_EXPLOITABLE:
        return VERDICT_FALSE_POSITIVE
    return "uncertain"


def _classify_agreement(validator_label: str, ground_truth: str) -> str:
    if validator_label == "uncertain":
        return "uncertain"
    return "agree" if validator_label == ground_truth else "disagree"


def _csv_row_bytes(values: Iterable[object]) -> bytes:
    with StringIO(newline="") as stream:
        csv.writer(stream).writerow(values)
        return stream.getvalue().encode("utf-8")


def run(corpus_dir: Path, validator: Validator, output: Path) -> int:
    """Process every entry before publishing the complete measurement CSV.

    Returns the number of findings processed. Failures before publication
    retain the previous output. Destination symlinks are followed and the
    parent directory must exist. New CSVs are private; existing permission
    bits are retained.
    """
    output = output.resolve()
    if not output.parent.is_dir():
        raise FileNotFoundError(f"CSV output directory does not exist: {output.parent}")
    try:
        mode = stat.S_IMODE(output.stat().st_mode)
    except FileNotFoundError:
        mode = 0o600
    rows = 0

    def chunks() -> Iterable[bytes]:
        nonlocal rows
        yield _csv_row_bytes(CSV_HEADER)
        for finding, label in _iter_corpus(corpus_dir):
            verdict = validator.validate(finding)
            v_label = verdict_to_label(verdict)
            agreement = _classify_agreement(v_label, label.verdict)
            yield _csv_row_bytes([
                finding.finding_id,
                finding.producer,
                finding.rule_id,
                label.verdict,
                label.fp_category or "",
                verdict.value,
                v_label,
                agreement,
            ])
            rows += 1

    write_bytes_atomically(output, chunks(), mode=mode)
    return rows


def _load_validator(spec: str) -> Validator:
    """Load a validator from a ``module.path:ClassName`` import spec."""
    module_path, _, class_name = spec.partition(":")
    if not module_path or not class_name:
        msg = f"validator spec must be `module.path:ClassName`, got {spec!r}"
        raise ValueError(msg)
    # ``module_path`` is from the operator's ``--validator`` CLI
    # flag. The operator invoking RAPTOR can already execute any
    # Python; importing the validator they explicitly named adds
    # no privilege. Not a public API, not attacker-controllable.
    # nosemgrep: python.lang.security.audit.non-literal-import.non-literal-import
    module = importlib.import_module(module_path)
    cls = getattr(module, class_name)
    instance = cls()
    if not isinstance(instance, Validator):
        msg = (
            f"{spec!r} loaded but does not implement Validator protocol "
            f"(missing .validate(finding))"
        )
        raise TypeError(msg)
    return instance


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--corpus-dir",
        type=Path,
        default=_DEFAULT_CORPUS_DIR,
        help=f"Corpus findings directory (default: {_DEFAULT_CORPUS_DIR})",
    )
    parser.add_argument(
        "--output",
        type=Path,
        required=True,
        help="CSV output path",
    )
    parser.add_argument(
        "--validator",
        default=None,
        help=(
            "Validator import spec, e.g. `pkg.mod:Cls`. "
            "Default: core.dataflow.validator:TrivialValidator."
        ),
    )
    args = parser.parse_args(argv)

    if not args.corpus_dir.is_dir():
        print(f"corpus dir not found: {args.corpus_dir}", file=sys.stderr)
        return 2

    # Labels are written against exact upstream commits: any pinned
    # fixture clone that IS present must sit at its SOURCES.md pin
    # before the runner proceeds (absent clones are fine — in-tree
    # fixtures need none). A drifted clone silently mis-scores every
    # validator measured against the corpus.
    from core.dataflow.corpus_sources import (
        CorpusPinError,
        verify_present_pinned_clones,
    )
    try:
        verified = verify_present_pinned_clones()
    except CorpusPinError as exc:
        print(f"corpus fixture pin verification failed: {exc}",
              file=sys.stderr)
        return 2
    for src_name in verified:
        print(f"fixture clone verified at pin: {src_name}",
              file=sys.stderr)

    validator: Validator = (
        _load_validator(args.validator) if args.validator else TrivialValidator()
    )
    rows = run(args.corpus_dir, validator, args.output)
    print(f"Wrote {rows} rows to {args.output}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
