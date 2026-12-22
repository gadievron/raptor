"""Workflow pipeline / pipefail guardrail.

Self-contained, stdlib-only. Flags any workflow ``run:`` step whose
script contains a shell PIPELINE (``cmd | cmd`` — the ``| tee log``
idiom is the recurring case) without pipefail protection. Composite
actions under ``.github/actions/`` are scanned too — a composite run
step must declare ``shell:``, and only the literal ``bash`` keyword
earns the implicit pipefail, so custom templates flag here (and an
omitted shell flags before GHA rejects it at run time) — keyed
``actions/<dir>/action.yml::runs::<step>``.

Why: GitHub Actions' DEFAULT shell for ``run:`` steps is ``bash -e``
only — no ``pipefail`` — so the exit code of everything left of a
pipe is swallowed and a failing gate quietly turns into a no-op
behind its ``| tee``. Protection is any of:

* ``shell: bash`` on the step — the BUILT-IN keyword makes GHA run
  ``bash --noprofile --norc -eo pipefail {0}``. Only the exact
  keyword counts: a custom template (``bash -x {0}``) does NOT get
  the implicit flags.
* ``set -o pipefail`` in the script body (any ``set`` line whose
  short-flag cluster ends in ``o`` followed by ``pipefail``, e.g.
  ``set -euo pipefail``).
* an explicit ``PIPESTATUS`` inspection — the author is reading the
  per-stage exit codes by hand. Only EXECUTABLE text earns this
  credit: ``PIPESTATUS`` inside a comment or a single-quoted literal
  never expands, so it proves nothing about the step's rc handling.

CI semantics (baseline pattern, cf. ``check_vocab_lists.py``):
findings are keyed ``<workflow>::<job>::<step name|index>`` and
compared against ``workflow_pipefail_baseline.json`` next to this
script. A key not in the baseline fails the run — protect the step,
or (deliberately, with a note) add the key to the baseline. Each
baseline row also records the step's unprotected PIPE COUNT: a
baselined step that gains a new pipe fails (the note reviewed the
pipes that existed when it was written, not ones added later behind
the step's standing exemption); a count above the observed one warns
as silent headroom. Baseline entries that no longer fire warn as
stale. A row without a recorded count is treated as count 0 — any
pipe fails until a note-preserving ``--write-baseline`` refresh
records the reviewed number.

The detector is line-based, not a full shell parse: quoted spans and
``${{ ... }}`` expressions are removed first (jq filters and GHA
expressions carry ``|``/``||`` that are not shell pipes), full-line
and trailing unquoted comments are dropped (word-boundary aware —
``${FILE#./}`` is not a comment), ``||`` is not a pipe. A single-line
``run:`` value that is one YAML-quoted scalar end to end is unwrapped
before detection (the quotes are YAML syntax, not shell quoting — the
pipe inside is live shell). Flow-style ``steps: [...]`` lists and
``- {...}`` step items are refused loudly (exit 2) rather than parsed
as zero steps. The pipefail
credit is line-ordered: only a ``set -o pipefail`` still in effect
when the pipe runs counts. Not covered: YAML anchors/aliases are not
expanded, so a run body reaching a step through an alias would be
invisible to the line parser (GHA workflow YAML does not currently
accept anchors, and no workflow here uses them; revisit if either
changes), and job/workflow-level ``defaults.run.shell`` is not
credited — a step relying on it flags loudly rather than passing
silently (none exist in the tree today).

Usage:
    python3 .github/scripts/check_workflow_pipefail.py            # CI
    python3 .github/scripts/check_workflow_pipefail.py --root <tree>
    python3 .github/scripts/check_workflow_pipefail.py --write-baseline

Exit codes: 0 clean (stale warnings only), 1 new findings, 2 usage
error.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import re
import sys
from pathlib import Path

DEFAULT_BASELINE = (
    Path(__file__).resolve().parent / "workflow_pipefail_baseline.json"
)

# Spans removed before pipe detection, in order: GHA expressions,
# then quoted strings (single first — inside single quotes a double
# quote is literal, and vice versa; sequential non-greedy removal is
# an approximation that errs toward removal, i.e. toward fewer
# findings on weird nesting).
_EXPR_RE = re.compile(r"\$\{\{.*?\}\}")
_SQUOTE_RE = re.compile(r"'[^']*'")
_DQUOTE_RE = re.compile(r'"[^"]*"')

# A set line whose short-flag cluster includes -o followed by
# pipefail (covers ``set -o pipefail``, ``set -eo pipefail``,
# ``set -euo pipefail``), or the long spelling.
_PIPEFAIL_RE = re.compile(
    r"^\s*set\s+(-[a-np-z]*o\s+pipefail|-o\s+pipefail)\b",
)

# The corresponding switch-OFF (``set +o pipefail``, ``set +euo
# pipefail``): a credit taken before the pipe stops counting if it
# was revoked before the pipe ran.
_PIPEFAIL_OFF_RE = re.compile(
    r"^\s*set\s+\+[a-np-z]*o\s+pipefail\b",
)

# Comment truncation point: ``#`` opens a bash comment only at line
# start or after whitespace — mid-word ``#`` is live syntax
# (``${FILE#./}`` parameter expansion, URL fragments), and cutting
# there hid real pipes on the rest of the line.
_COMMENT_RE = re.compile(r"(?:^|\s)#")


class UnsupportedFlowStyleError(ValueError):
    """A flow-style ``steps: [...]`` list never matches the block-form
    parser, so every pipe inside it would be invisible — fail loudly
    instead of silently parsing zero steps."""


def _strip_yaml_quotes(value: str) -> str:
    """Unwrap a single-line scalar that is ONE YAML quote pair end to
    end, returning the content the shell actually sees.

    ``run: "false | tee log"`` carries YAML quoting, not shell
    quoting — left intact, :func:`_has_pipe`'s shell-quote removal
    would erase the live pipe before detection. Interior shell quotes
    (``echo "a | b"``) are untouched: the opening character must be a
    quote and its matching close must end the value (a trailing YAML
    comment after the close is tolerated). YAML escapes are reduced
    just enough for pipe/quote detection (``\\x`` -> ``x`` inside
    double quotes, ``''`` -> ``'`` inside single quotes).
    """
    if len(value) < 2 or value[0] not in "'\"":
        return value
    quote = value[0]
    body: list[str] = []
    i = 1
    while i < len(value):
        ch = value[i]
        if quote == '"' and ch == "\\" and i + 1 < len(value):
            body.append(value[i + 1])
            i += 2
            continue
        if ch == quote:
            if quote == "'" and value[i + 1:i + 2] == "'":
                body.append("'")
                i += 2
                continue
            rest = value[i + 1:].strip()
            if not rest or rest.startswith("#"):
                return "".join(body)
            return value  # content after the close — not one scalar
        body.append(ch)
        i += 1
    return value  # unterminated quote — leave as-is


class Step:
    def __init__(self, workflow: str, job: str, index: int) -> None:
        self.workflow = workflow
        self.job = job
        self.index = index
        self.name = ""
        self.shell = ""
        self.run_body: list[str] = []
        #: Unprotected pipe count, filled by step_findings for every
        #: finding — the per-step magnitude the baseline records.
        self.pipes = 0

    @property
    def key(self) -> str:
        label = self.name if self.name else f"step-{self.index}"
        return f"{self.workflow}::{self.job}::{label}"


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


_yaml_spec = importlib.util.spec_from_file_location(
    'pipeline_workflow_source', Path(__file__).with_name('ci_workflow_yaml.py'),
)
workflow_source = importlib.util.module_from_spec(_yaml_spec)
_yaml_spec.loader.exec_module(workflow_source)

def parse_steps(workflow_name: str, text: str) -> list[Step]:
    """Extract every job's steps (name, shell, run body) without a
    YAML dependency (the lint lane installs only pytest; gate scripts
    are stdlib-only by convention). Assumes the repo's block style:
    ``jobs:`` at column 0, one key per line — the same assumption the
    other workflow-shape tests in .github/tests make.
    """
    lines = text.split("\n")
    steps: list[Step] = []

    jobs_at = None
    for i, ln in enumerate(lines):
        if ln.rstrip() == "jobs:":
            jobs_at = i
            break
    if jobs_at is None:
        return steps

    job_indent = None
    job_id = ""
    steps_indent = None       # indent of the "steps:" key in this job
    step_item_indent = None   # indent of each "- " step item
    current: Step | None = None
    run_indent = None         # indent of a step's "run:" key, while in body

    key_re = re.compile(r"^([A-Za-z0-9_-]+):")

    for ln in lines[jobs_at + 1:]:
        if ln.strip() == "" or ln.lstrip().startswith("#"):
            if current is not None and run_indent is not None:
                current.run_body.append("")
            continue
        ind = _indent(ln)
        stripped = ln.strip()

        # New top-level section after jobs: (e.g. nothing in practice).
        if ind == 0:
            break

        # Job boundary.
        if job_indent is None:
            job_indent = ind
        if ind == job_indent and key_re.match(stripped):
            job_id = key_re.match(stripped).group(1)
            steps_indent = None
            step_item_indent = None
            current = None
            run_indent = None
            continue

        # Inside a run body?
        if current is not None and run_indent is not None:
            if ind > run_indent:
                current.run_body.append(ln)
                continue
            run_indent = None  # body ended; fall through

        if stripped == "steps:":
            steps_indent = ind
            continue
        sm = key_re.match(stripped)
        if (sm and sm.group(1) == "steps"
                and stripped[len("steps:"):].lstrip().startswith("[")):
            raise UnsupportedFlowStyleError(
                f"{workflow_name}: job {job_id!r} uses a flow-style "
                f"`steps: [...]` list, which this lint cannot parse "
                f"(it would see zero steps) — rewrite in block form"
            )
        if steps_indent is None:
            continue
        if current is None and stripped.startswith("["):
            raise UnsupportedFlowStyleError(
                f"{workflow_name}: job {job_id!r} uses a flow-style "
                f"`steps:` list, which this lint cannot parse (it "
                f"would see zero steps) — rewrite in block form"
            )

        # New step item.
        if stripped.startswith("- ") or stripped == "-":
            if step_item_indent is None:
                step_item_indent = ind
            if ind == step_item_indent:
                current = Step(
                    workflow=workflow_name, job=job_id,
                    index=sum(
                        1 for s in steps if s.job == job_id
                    ),
                )
                steps.append(current)
                # A step can open with its first key on the dash line.
                stripped = stripped[1:].strip()
                if not stripped:
                    continue
                if stripped.startswith("{"):
                    raise UnsupportedFlowStyleError(
                        f"{workflow_name}: job {job_id!r} has a "
                        f"flow-style `- {{...}}` step, which this lint "
                        f"cannot parse (its keys would be invisible) — "
                        f"rewrite in block form"
                    )
                ind = ind + 2  # first-key position for the checks below

        if current is None:
            continue

        m = key_re.match(stripped)
        if m:
            keyname = m.group(1)
            value = stripped[len(keyname) + 1:].strip()
            if keyname == "name" and not current.name:
                current.name = value.strip("'\"")
            elif keyname == "shell":
                current.shell = value.strip("'\"")
            elif keyname == "run":
                if value in ("|", "|-", "|+", ">", ">-", ">+"):
                    run_indent = ind
                elif value:
                    # A fully quoted scalar is YAML syntax, not shell
                    # syntax — unwrap it so _has_pipe sees the pipe.
                    current.run_body.append(_strip_yaml_quotes(value))
    return steps



def parse_action_steps(action_name: str, text: str) -> list[Step]:
    """Composite-action variant of :func:`parse_steps`: one flat
    ``steps:`` list under ``runs:`` instead of per-job lists, so the
    literal ``runs`` stands in for the job in the finding key. Same
    block-style assumptions as the workflow parser.
    """
    lines = text.split("\n")
    steps: list[Step] = []

    runs_at = None
    for i, ln in enumerate(lines):
        if ln.rstrip() == "runs:":
            runs_at = i
            break
    if runs_at is None:
        return steps

    steps_indent = None
    step_item_indent = None
    current: Step | None = None
    run_indent = None

    key_re = re.compile(r"^([A-Za-z0-9_-]+):")

    for ln in lines[runs_at + 1:]:
        if ln.strip() == "" or ln.lstrip().startswith("#"):
            if current is not None and run_indent is not None:
                current.run_body.append("")
            continue
        ind = _indent(ln)
        stripped = ln.strip()

        # New top-level section after runs: — the block ended.
        if ind == 0:
            break

        # Inside a run body?
        if current is not None and run_indent is not None:
            if ind > run_indent:
                current.run_body.append(ln)
                continue
            run_indent = None  # body ended; fall through

        if stripped == "steps:":
            steps_indent = ind
            continue
        sm = key_re.match(stripped)
        if (sm and sm.group(1) == "steps"
                and stripped[len("steps:"):].lstrip().startswith("[")):
            raise UnsupportedFlowStyleError(
                f"{action_name}: flow-style `steps: [...]` list, which "
                f"this lint cannot parse (it would see zero steps) — "
                f"rewrite in block form"
            )
        if steps_indent is None:
            continue
        if current is None and stripped.startswith("["):
            raise UnsupportedFlowStyleError(
                f"{action_name}: flow-style `steps:` list, which this "
                f"lint cannot parse (it would see zero steps) — "
                f"rewrite in block form"
            )

        # New step item.
        if stripped.startswith("- ") or stripped == "-":
            if step_item_indent is None:
                step_item_indent = ind
            if ind == step_item_indent:
                current = Step(
                    workflow=action_name, job="runs", index=len(steps),
                )
                steps.append(current)
                stripped = stripped[1:].strip()
                if not stripped:
                    continue
                if stripped.startswith("{"):
                    raise UnsupportedFlowStyleError(
                        f"{action_name}: flow-style `- {{...}}` step, "
                        f"which this lint cannot parse (its keys would "
                        f"be invisible) — rewrite in block form"
                    )
                ind = ind + 2

        if current is None:
            continue

        m = key_re.match(stripped)
        if m:
            keyname = m.group(1)
            value = stripped[len(keyname) + 1:].strip()
            if keyname == "name" and not current.name:
                current.name = value.strip("'\"")
            elif keyname == "shell":
                current.shell = value.strip("'\"")
            elif keyname == "run":
                if value in ("|", "|-", "|+", ">", ">-", ">+"):
                    run_indent = ind
                elif value:
                    # A fully quoted scalar is YAML syntax, not shell
                    # syntax — unwrap it so _has_pipe sees the pipe.
                    current.run_body.append(_strip_yaml_quotes(value))
    return steps



def _pipe_count(line: str) -> int:
    _, code = _shell_line_views(_EXPR_RE.sub("", line))
    return code.replace("||", "").count("|")


def _has_pipe(line: str) -> bool:
    return _pipe_count(line) > 0


def _mask(match: re.Match[str]) -> str:
    """Length-preserving quote-span fill, so comment positions found in
    the masked text map back onto the original line."""
    s = match.group()
    return s[0] + "x" * (len(s) - 2) + s[-1]


def _pipestatus_credit(line: str) -> bool:
    """True when the line reads ``PIPESTATUS`` in EXECUTABLE text.

    The whole-body substring test credited a step whose only mention
    was a comment (``# TODO: check PIPESTATUS``) or a single-quoted
    literal that never expands — documentation of the gap passed as
    its fix. Single-quoted spans are masked out (``$`` is literal
    there); double-quoted content stays (``"${PIPESTATUS[0]}"``
    expands); the line is truncated at an unquoted comment. The quote
    masking is the same sequential approximation as :func:`_pipe_count`
    and errs toward masking, i.e. toward withholding the credit — a
    wrongly uncredited step flags loudly rather than passing silently.
    """
    squote_masked = _SQUOTE_RE.sub(_mask, line)
    comment_scan = _DQUOTE_RE.sub(_mask, squote_masked)
    m = _COMMENT_RE.search(comment_scan)
    executable = squote_masked[:m.start()] if m else squote_masked
    return "PIPESTATUS" in executable


def _unprotected_pipes(step: Step, *, pipefail_on: bool = False) -> int:
    """Count of pipes in the step's body without protection IN EFFECT
    at the pipe. The pipefail credit is line-ordered: a ``set -o
    pipefail`` AFTER the pipeline (or revoked by ``set +o pipefail``
    before it) protected nothing. PIPESTATUS stays a whole-body
    credit — an rc capture legitimately reads it after the pipe — but
    only from executable text (see :func:`_pipestatus_credit`).
    """
    if any(_pipestatus_credit(ln) for ln in step.run_body):
        return 0
    pipes = 0
    for ln in step.run_body:
        if _PIPEFAIL_RE.match(ln):
            pipefail_on = True
            continue
        if _PIPEFAIL_OFF_RE.match(ln):
            pipefail_on = False
            continue
        if not pipefail_on:
            pipes += _pipe_count(ln)
    return pipes



def step_findings(steps: list[Step]) -> list[Step]:
    findings = []
    for step in steps:
        if not step.run_body:
            continue
        if step.shell == "bash":
            continue
        if step.shell in ("pwsh", "powershell"):
            # Out of scope, not credited-safe: the gate polices bash's
            # missing pipefail, and the protections it can demand
            # (`set -o pipefail`, PIPESTATUS) are bash syntax a
            # PowerShell step cannot adopt. PowerShell pipelines have
            # no pipefail equivalent — native-command exit codes are
            # the author's job ($LASTEXITCODE) either way.
            continue
        pipes = _unprotected_pipes(step)
        if pipes:
            step.pipes = pipes
            findings.append(step)
    return findings


def scan_tree(root: Path) -> list[Step]:
    findings: list[Step] = []
    # *.y*ml: GHA accepts both .yml and .yaml workflow files.
    workflows = sorted((root / ".github" / "workflows").glob("*.y*ml"))
    for wf in workflows:
        steps = parse_steps(
            wf.name, wf.read_text(encoding="utf-8", errors="replace"),
        )
        findings.extend(step_findings(steps))
    # Repo-local composite actions: a composite run step must declare
    # shell:, and anything but the literal `bash` keyword is
    # pipefail-less (an omitted shell flags here before GHA rejects
    # it at run time); nothing else scans them (the workflow-shape
    # tests stop at the uses: boundary).
    actions_dir = root / ".github" / "actions"
    if actions_dir.is_dir():
        for af in sorted(actions_dir.rglob("action.y*ml")):
            steps = parse_action_steps(
                af.relative_to(root / ".github").as_posix(),
                af.read_text(encoding="utf-8", errors="replace"),
            )
            findings.extend(step_findings(steps))
    return findings



def load_baseline(path: Path) -> dict:
    try:
        loaded = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(loaded, dict):
        return {}
    return {k: v for k, v in loaded.items() if isinstance(v, dict)}


def write_baseline(path: Path, findings: list[Step]) -> None:
    """Note-preserving refresh, same contract as the other gates: for
    every key that survives, every field other than the regenerated
    ``pipes`` count carries over (the ``note`` a reviewer attached, and
    any field a future schema adds); new keys start with only their
    count, awaiting their note. A present-but-unreadable baseline
    refuses the rewrite."""
    old_entries: dict[str, dict] = {}
    if path.exists():
        try:
            loaded = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            print(
                f"[pipefail] refusing --write-baseline: cannot parse the "
                f"existing baseline at {path} ({exc}); fix or remove it "
                f"first — overwriting would erase every review note",
                file=sys.stderr,
            )
            raise SystemExit(2) from exc
        if isinstance(loaded, dict):
            old_entries = {
                k: v for k, v in loaded.items() if isinstance(v, dict)
            }
    entries = {
        f.key: {
            **{k: v for k, v in old_entries.get(f.key, {}).items()
               if k != "pipes"},
            "pipes": f.pipes,
        }
        for f in findings
    }
    path.write_text(
        json.dumps(entries, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--root", type=Path,
                    default=Path(__file__).resolve().parents[2])
    ap.add_argument("--baseline", type=Path, default=DEFAULT_BASELINE)
    ap.add_argument("--write-baseline", action="store_true",
                    help="write the current findings as the new baseline")
    args = ap.parse_args()

    if not (args.root / ".github" / "workflows").is_dir():
        print(f"[pipefail] no workflows under --root: {args.root}",
              file=sys.stderr)
        return 2

    try:
        findings = scan_tree(args.root)
    except UnsupportedFlowStyleError as exc:
        print(f"[pipefail] {exc}", file=sys.stderr)
        return 2
    by_key = {f.key: f for f in findings}

    if args.write_baseline:
        write_baseline(args.baseline, findings)
        print(f"[pipefail] wrote baseline with {len(by_key)} entries "
              f"to {args.baseline}")
        return 0

    baseline = load_baseline(args.baseline)
    new = [f for k, f in sorted(by_key.items()) if k not in baseline]
    # A baselined step that GAINS a pipe fails: the review note vouches
    # for the pipes that existed when it was written, not for new ones
    # riding in behind the step's standing exemption. A row without a
    # recorded count compares as 0 — fail-closed until a refresh
    # records the reviewed number.
    grown = [
        (f, baseline[k].get("pipes", 0))
        for k, f in sorted(by_key.items())
        if k in baseline and f.pipes > baseline[k].get("pipes", 0)
    ]
    # Symmetric headroom warn (cf. check_vocab_lists.py's shrunk lane):
    # a recorded count above the observed one lets the step grow back
    # with no tripwire.
    shrunk = [
        (f, baseline[k].get("pipes", 0))
        for k, f in sorted(by_key.items())
        if k in baseline and f.pipes < baseline[k].get("pipes", 0)
    ]
    stale = sorted(set(baseline) - set(by_key))

    for f, recorded in shrunk:
        print(f"[pipefail] WARN shrunk: {f.key} ({recorded} -> {f.pipes} "
              f"pipes) — the recorded count is silent growth headroom; "
              f"run --write-baseline (review notes are preserved) and "
              f"commit the refresh")
    for k in stale:
        print(f"[pipefail] WARN stale baseline entry (no longer fires): {k}")

    if new or grown:
        if new:
            print(f"[pipefail] {len(new)} workflow step(s) contain a shell "
                  f"pipeline without pipefail protection:")
            for f in new:
                print(f"  {f.key} ({f.pipes} pipe(s))")
        for f, recorded in grown:
            print(f"[pipefail] baselined step gained pipe(s): {f.key} "
                  f"({recorded} -> {f.pipes}) — the review note covers "
                  f"only the recorded pipes")
        print(
            "[pipefail] The default GHA shell is bash -e only — a pipe "
            "swallows the left side's exit code. Set `shell: bash` on "
            "the step (the built-in keyword adds -o pipefail) or open "
            "the script with `set -euo pipefail`; if the pipeline's "
            "exit code is deliberately non-gating, record the step in "
            ".github/scripts/workflow_pipefail_baseline.json with a "
            "review note (--write-baseline refreshes counts and "
            "preserves notes).",
        )
        return 1

    print(f"[pipefail] clean: no unprotected pipeline steps "
          f"({len(baseline)} baselined, {len(stale)} stale, "
          f"{len(shrunk)} shrunk).")
    return 0






def _shell_line_views(line: str) -> tuple[str, str]:
    """Return uncommented text and its quote-masked pipeline view.

    Keep positions and word boundaries while hiding quoted hashes/pipes;
    status inspection still needs the original (possibly quoted) text.
    This shares the detector's existing approximate quote grammar.
    """
    def mask(match):
        return "x" * len(match.group())

    code = _DQUOTE_RE.sub(mask, _SQUOTE_RE.sub(mask, line))
    comment = _COMMENT_RE.search(code)
    end = comment.start() if comment is not None else len(line)
    return line[:end], code[:end]


if __name__ == "__main__":
    sys.exit(main())
