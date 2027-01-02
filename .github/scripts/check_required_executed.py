"""Required-executed family gate over a pytest lane's junit XML.

Self-contained, stdlib-only. Some test families are the ONLY dynamic
proof that a security-relevant lane works at all (the witness
compile-and-execute oracle, for one). Those families are gated on
runtime prerequisites — a compiler, a working sanitizer runtime — so a
provisioning change can silently convert the whole family to skips and
every run stays green while the lane it proves goes completely
unexercised. That is not hypothetical: the witness-execution family
skipped as a unit for its entire pre-provisioning history, so the
first run that executed it was also the first run that could fail.

The skip-budget gate cannot close this hole by itself: a baseline
recorded while the family was skipping treats "the family never runs"
as the budgeted norm. This gate pins the property directly: a family
listed in ``required_executed_manifest.json`` that appears in the
lane's junit must contain at least one EXECUTED (non-skipped) test,
and none of its skips may match the family's forbidden
provisioning-reason patterns.

A family entirely ABSENT from the junit passes with a notice: the
tier callers dispatch path-filtered subsets, so absence usually means
"this run did not collect those files". The manifest's file paths are
verified against the repo instead — a rename or deletion fails loudly
rather than letting the gate go vacuous. The enforcement point for
"the family actually ran" is therefore every run that collects the
family's files, which includes each full-collection dispatch.

Usage:
    python3 .github/scripts/check_required_executed.py \
        --junit-xml <file> [--junit-xml <file> ...] \
        [--manifest <path>] [--repo-root <path>]

Exit codes: 0 clean (including family-absent), 1 violation (family
file missing, family fully skipped, or a forbidden skip reason), 2
usage error — missing/unparseable junit XML or a missing/misshapen
manifest. A gate that passes on bad input is a hole, not a pass.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

DEFAULT_MANIFEST = (
    Path(__file__).resolve().parent / "required_executed_manifest.json"
)


def load_manifest(path: Path) -> dict[str, dict]:
    try:
        loaded = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ValueError(f"cannot read manifest at {path}: {exc}") from exc
    if not isinstance(loaded, dict) or not loaded:
        raise ValueError(f"manifest at {path} must be a non-empty JSON "
                         "object of family rows")
    for family, row in loaded.items():
        if not isinstance(row, dict):
            raise ValueError(f"manifest family {family!r} is not an object")
        files = row.get("files")
        if (not isinstance(files, list) or not files
                or any(not isinstance(f, str) for f in files)):
            raise ValueError(
                f"manifest family {family!r} needs a non-empty 'files' "
                "list of repo-relative test paths"
            )
        patterns = row.get("forbidden_skip_patterns", [])
        if not isinstance(patterns, list) or any(
            not isinstance(p, str) for p in patterns
        ):
            raise ValueError(
                f"manifest family {family!r}: 'forbidden_skip_patterns' "
                "must be a list of regex strings"
            )
        for pattern in patterns:
            try:
                re.compile(pattern)
            except re.error as exc:
                raise ValueError(
                    f"manifest family {family!r}: bad pattern "
                    f"{pattern!r}: {exc}"
                ) from exc
    return loaded


def _module_prefix(test_file: str) -> str:
    """Repo-relative test path → junit classname module prefix."""
    return test_file[:-3].replace("/", ".") if test_file.endswith(".py") \
        else test_file.replace("/", ".")


def collect_cases(junit_path: Path) -> list[tuple[str, str, str | None]]:
    """(classname, name, skip reason or None) per testcase record."""
    cases: list[tuple[str, str, str | None]] = []
    try:
        tree = ET.parse(junit_path)
    except (OSError, ET.ParseError) as exc:
        raise ValueError(
            f"cannot read junit XML at {junit_path}: {exc}"
        ) from exc
    for case in tree.getroot().iter("testcase"):
        skipped = case.find("skipped")
        reason: str | None = None
        if skipped is not None:
            # Pytest collection skips have no runtime skip type and carry
            # their actual reason in text, including class collection skips.
            if (skipped.get("type") is None
                    and skipped.get("message") == "collection skipped"
                    and skipped.text and skipped.text.strip()):
                reason = skipped.text.strip()
            else:
                reason = (skipped.get("message") or skipped.text or "").strip()
        cases.append((case.get("classname") or "",
                      case.get("name") or "", reason))
    return cases


def check_families(
    manifest: dict[str, dict],
    cases: list[tuple[str, str, str | None]],
    repo_root: Path,
) -> tuple[list[str], list[str]]:
    """Return (violations, notices)."""
    violations: list[str] = []
    notices: list[str] = []
    for family, row in sorted(manifest.items()):
        prefixes: list[str] = []
        for test_file in row["files"]:
            if not (repo_root / test_file).is_file():
                violations.append(
                    f"{family}: manifest file {test_file} does not exist "
                    "in the repo — renamed or deleted test families must "
                    "update required_executed_manifest.json, otherwise "
                    "this gate guards nothing"
                )
                continue
            prefixes.append(_module_prefix(test_file))
        matched_count = 0
        skipped = []
        for case in cases:
            classname, name, reason = case
            if any(classname == p or classname.startswith(p + ".")
                   or (not classname and reason is not None and name == p)
                   for p in prefixes):
                matched_count += 1
                if reason is not None:
                    skipped.append(case)
        if not matched_count:
            notices.append(
                f"{family}: not collected by this lane (path-filtered "
                "subset) — file presence verified, execution enforced "
                "on runs that collect it"
            )
            continue
        if len(skipped) == matched_count:
            violations.append(
                f"{family}: all {matched_count} collected test(s) were "
                "SKIPPED — the lane this family proves ran unexercised. "
                f"First skip reason: {skipped[0][2]!r}"
            )
            continue
        for pattern in row.get("forbidden_skip_patterns", []):
            compiled = re.compile(pattern)
            for classname, name, reason in skipped:
                if compiled.search(reason or ""):
                    violations.append(
                        f"{family}: {classname}::{name} skipped with a "
                        f"forbidden provisioning reason: {reason!r} "
                        f"(matches {pattern!r}) — fix the lane's "
                        "provisioning, do not re-budget the skip"
                    )
    return violations, notices


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--junit-xml", action="append", type=Path,
                    required=True, dest="junit_xml",
                    help="pytest --junitxml output (repeatable)")
    ap.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    ap.add_argument("--repo-root", type=Path,
                    default=Path(__file__).resolve().parents[2])
    args = ap.parse_args()

    try:
        manifest = load_manifest(args.manifest)
        cases: list[tuple[str, str, str | None]] = []
        for path in args.junit_xml:
            cases.extend(collect_cases(path))
    except ValueError as exc:
        print(f"[required-executed] {exc}", file=sys.stderr)
        return 2

    violations, notices = check_families(manifest, cases, args.repo_root)
    for notice in notices:
        print(f"[required-executed] NOTICE {notice}")
    if violations:
        for violation in violations:
            print(f"[required-executed] {violation}", file=sys.stderr)
        return 1
    print(f"[required-executed] {len(manifest)} family(s) checked over "
          f"{len(cases)} testcase record(s): clean.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
