"""Keep the CI controls docs tied to real repo controls."""

from __future__ import annotations

from copy import deepcopy
from functools import lru_cache
import sys
from unittest.mock import patch as _import_path_patch
from pathlib import Path

import pytest

# tomllib is stdlib on 3.11+; older interpreters need the `tomli` backport.
if sys.version_info >= (3, 11):
    import tomllib
else:  # pragma: no cover — env-dependent
    import tomli as tomllib


REPO = Path(__file__).resolve().parents[2]

with _import_path_patch.object(sys, "path", [str(REPO / '.github/scripts'), *sys.path]):
    import ci_workflow_yaml as _WORKFLOW_SOURCE

if (_WORKFLOW_SOURCE.__file__ is None
        or Path(_WORKFLOW_SOURCE.__file__).resolve()
        != (REPO / '.github/scripts/ci_workflow_yaml.py').resolve()):
    raise ImportError('workflow source reader belongs to a different checkout')


@lru_cache(maxsize=64)
def _parsed_workflow(text: str):
    """Keep the repeated directory scans bounded and sensitive to source changes."""
    return _WORKFLOW_SOURCE.load_mapping(text)


def _workflow(text: str):
    return deepcopy(_parsed_workflow(text))


def _workflow_files(directory: Path) -> list[Path]:
    """One flat workflow universe for every policy in this module."""
    return sorted(path for path in directory.iterdir()
                  if path.is_file() and path.name.endswith((".yml", ".yaml")))



def _job_run_scripts(jobs) -> dict[str, str]:
    assert isinstance(jobs, dict), 'literal job mapping required'
    result = {}
    for name,job in jobs.items():
        assert isinstance(job, dict), 'literal job required'
        items = job.get('steps', [])
        assert isinstance(items, list) and all(isinstance(item, dict) for item in items)
        scripts = [item['run'] for item in items if 'run' in item]
        assert all(isinstance(script, str) for script in scripts), 'literal run field required'
        result[name] = '\n'.join(line for script in scripts for line in script.splitlines()
                                 if not line.lstrip().startswith('#'))
    return result


def _workflow_job_scripts(path: Path) -> dict[str, str]:
    return _job_run_scripts(_workflow(path.read_text(encoding='utf-8')).get('jobs'))


def _read(relative: str) -> str:
    return (REPO / relative).read_text(encoding="utf-8")


def test_ruff_rules_live_in_root_pyproject() -> None:
    config = tomllib.loads(_read("pyproject.toml"))
    assert config["tool"]["ruff"]["target-version"] == "py313"
    rules = config["tool"]["ruff"]["lint"]["select"]
    assert isinstance(rules, list) and rules, "root Ruff rule selection must be explicit"
    assert all(isinstance(rule, str) and rule.strip() for rule in rules)


def test_lint_workflow_uses_ruff_config_instead_of_inline_rule_flags() -> None:
    jobs = _workflow(_read('.github/workflows/lint.yml'))['jobs']
    import re

    for name,body in _job_run_scripts({name: jobs[name] for name in ('ruff-pr', 'ruff-tree')}).items():
        assert 'ruff check --output-format=github' in body, f'missing Ruff command: {name}'
        assert re.search(r'(?:^|\s)--select(?:=|\s|$)', body) is None, (
            f'Ruff rule selection must come from pyproject.toml: {name}'
        )


def test_ruff_tree_owns_main_pushes_and_pr_lint_owns_proposals() -> None:
    jobs = _workflow(_read('.github/workflows/lint.yml'))['jobs']
    tree = jobs['ruff-tree']
    assert "github.event_name == 'push'" in tree.get('if', '')
    assert tree.get('needs') == ['command-metadata']
    assert "needs.command-metadata.outputs.ruff_run == 'true'" in tree.get('if', '')
    pr = jobs['ruff-pr']
    assert "github.event_name == 'pull_request'" in pr.get('if', '')
    assert "github.event_name == 'merge_group'" in pr.get('if', '')


def test_workflows_do_not_substitute_prior_runs_for_current_validation() -> None:
    for name in ("tests.yml", "lint.yml", "codeql.yml", "corpus-labels.yml"):
        workflow = _read(".github/workflows/" + name)
        assert "\n  pre_check:" not in workflow
        assert "needs.pre_check" not in workflow
        assert "should_skip" not in workflow
        assert "commits/${SHA}/pulls" not in workflow


def test_image_access_output_stays_with_scope_and_keeps_fork_fallback() -> None:
    jobs = _workflow(_read('.github/workflows/tests.yml'))['jobs']
    assert jobs['changes'].get('outputs', {}).get('pkg_access') == (
        "${{ github.event_name != 'pull_request' || "
        "github.event.pull_request.head.repo.full_name == github.repository }}"
    )
    conditions = []
    for job in jobs.values():
        assert isinstance(job, dict), 'literal job required'
        conditions.append(job.get('if', ''))
        items = job.get('steps', [])
        assert isinstance(items, list) and all(isinstance(item, dict) for item in items)
        conditions.extend(item.get('if', '') for item in items)
    assert all(isinstance(condition, str) for condition in conditions), 'literal conditions required'
    assert any("needs.changes.outputs.pkg_access == 'true'" in condition for condition in conditions)
    assert any("needs.changes.outputs.pkg_access != 'true'" in condition for condition in conditions)






def test_auto_pr_publishers_rebase_onto_main() -> None:
    """Every auto-PR publish workflow must replay its commit onto
    current main before force-pushing its ``auto/`` branch — a branch
    cut from the dispatch-time checkout goes stale when the crons run
    back-to-back, and a stale base turns any file overlap into a
    conflicted PR (recorded incident; the fix had been copied to five
    of the six publishers and skipped the one writing the most
    conflict-prone file). The universe is derived: any workflow
    carrying the family's force-with-lease branch push in a job's run fields
    is a member; rebase evidence must belong to that same job.
    The number of publishers may change when workflows are consolidated."""
    workflows_dir = REPO / ".github" / "workflows"
    # The family signature: a lease-guarded push of the workflow's own
    # PR branch (quoted "$BRANCH" variable or a literal branch name —
    # sca-self-bump spells its branch inline).
    push_marker = "git push --force-with-lease origin "
    publishers = {
        f'{path.name}:{name}': body
        for path in _workflow_files(workflows_dir)
        for name,body in _workflow_job_scripts(path).items()
        if push_marker in body
    }
    assert publishers, f'auto-PR publisher derivation went vacuous ({publishers})'
    missing = sorted(name for name,body in publishers.items() if 'git rebase origin/main' not in body)
    assert not missing, (
        f'auto-PR publisher job(s) without the fetch+rebase-onto-main '
        f'block: {missing}'
    )


def test_workflow_pytest_installs_use_the_single_source_pin() -> None:
    """Standalone pytest installs use the project pin, not a workflow copy.

    ci_tool_requirement.py reads its actual TOML dependency group so
    comments, examples and prereleases do not change the selected pin.
    """
    import re

    for wf in _workflow_files(REPO / ".github" / "workflows"):
        hand_pins = [pin for body in _workflow_job_scripts(wf).values() for pin in re.findall(
            r"(?:uv +pip|(?:python3? +-m +)?pip3?) +install[^\n]*pytest==\d\S*", body,
        )]
        assert not hand_pins, (
            f"{wf.name} hand-pins pytest ({hand_pins}) — install via "
            "ci_tool_requirement.py so pyproject.toml stays the single source"
        )


def test_readme_links_to_ci_controls_doc() -> None:
    readme = _read("README.md")
    assert "## How RAPTOR checks itself" in readme
    assert "docs/ci-controls.md" in readme


def _local_document_links(doc: str) -> set[Path]:
    """One scoped inline-link interpretation for path and workflow checks."""
    from urllib.parse import unquote, urlsplit

    # The page uses ordinary fenced examples and inline Markdown links.
    # Examples are not links; this is not a general Markdown/anchor validator.
    doc = _re.sub(r"(?ms)^[ \t]*(`{3,}|~{3,})[^\n]*\n.*?^[ \t]*\1[ \t]*(?:\n|$)", "", doc)
    doc = _re.sub(r"(`+).*?\1", "", doc, flags=_re.DOTALL)
    pattern = r"\]\((?:<([^>\n]+)>|([^\s)]+))(?:[ \t]+(?:\"[^\"\n]*\"|'[^'\n]*'))?[ \t]*\)"
    paths = set()
    root = REPO.resolve()
    for angle, plain in _re.findall(pattern, doc):
        target = urlsplit(angle or plain)
        if target.scheme or target.netloc or not target.path:
            continue  # External URLs and same-page anchors are not fetched.
        path = (REPO / "docs" / unquote(target.path)).resolve()
        assert path.is_relative_to(root), f"documented link escapes repository: {angle or plain}"
        paths.add(path)
    return paths


def test_documented_control_paths_exist() -> None:
    """Check this page's inline link targets, not a second path inventory."""
    root = REPO.resolve()
    paths = _local_document_links(_read("docs/ci-controls.md"))
    missing = sorted(str(path.relative_to(root)) for path in paths if not path.exists())
    assert not missing, f"CI controls docs link to missing paths: {missing}"



def test_every_workflow_is_referenced_in_ci_controls_doc() -> None:
    linked = _local_document_links(_read("docs/ci-controls.md"))
    missing = sorted(
        wf.name
        # The same exact .yml/.yaml universe as the security policies.
        for wf in _workflow_files(REPO / ".github/workflows")
        if wf.resolve() not in linked
    )
    assert not missing, (
        "workflows missing from docs/ci-controls.md (document them "
        f"with a local workflow link): {missing}"
    )


import re as _re

def _workflow_documentation_fixture(tmp_path):
    workflows = tmp_path / ".github/workflows"
    workflows.mkdir(parents=True)
    (workflows / "example.yaml").write_text(
        "name: Example\non:\n  schedule:\n    - cron: '0 0 * * *'\n"
        "jobs:\n  check:\n    runs-on: ubuntu-latest\n"
        "    steps:\n      - run: echo check\n"
    )
    docs = tmp_path / "docs"
    docs.mkdir()
    return docs / "ci-controls.md"


@pytest.mark.parametrize("documentation", [
    "Run [the checks](../.github/workflows/example.yaml) when investigating.\n",
    "| Check | Purpose |\n| [Example](../.github/workflows/example.yaml) | Inspect source |\n",
    "See [Example](../.github/workflows/example.yaml) for its triggers.\n",
])
def test_workflow_documentation_allows_rewording(tmp_path, monkeypatch, documentation):
    doc = _workflow_documentation_fixture(tmp_path)
    doc.write_text(documentation)
    monkeypatch.setitem(globals(), "REPO", tmp_path)
    test_every_workflow_is_referenced_in_ci_controls_doc()


@pytest.mark.parametrize("documentation", ["", "The example.yaml workflow checks source.\n"])
def test_workflow_documentation_still_requires_links(tmp_path, monkeypatch, documentation):
    doc = _workflow_documentation_fixture(tmp_path)
    doc.write_text(documentation)
    monkeypatch.setitem(globals(), "REPO", tmp_path)
    with pytest.raises(AssertionError, match="example.yaml"):
        test_every_workflow_is_referenced_in_ci_controls_doc()


def test_release_republishes_dockerhub_image_from_stamped_tag() -> None:
    """The versioned Docker Hub image must be built from the STAMPED
    tag. release.yml force-moves the release tag to its version-stamp
    commit with the workflow GITHUB_TOKEN, and token-initiated pushes
    never trigger workflows — so a tag-push build arm in
    dockerhub-publish would ship the PRE-stamp tree. Today that tree
    builds an identical image (the Dockerfile COPYs only
    requirements*.txt, no stamp target); the coupling holds so the
    versioned image is built from the ref it claims to be, and any
    future COPY of stamped files inherits correctness instead of
    silently shipping the previous version. The coupling is:
    release.yml dispatches dockerhub-publish with the tag AFTER the
    re-tag (workflow_dispatch is deliverable by GITHUB_TOKEN), and
    dockerhub-publish validates the tag input before it reaches
    checkout's ref. Nothing else pins this workflow-graph coupling —
    test_release_workflow.sh covers archives and stamping only."""
    release = _read(".github/workflows/release.yml")
    assert "gh workflow run dockerhub-publish.yml" in release
    assert "-f tag=" in release

    publish = _read(".github/workflows/dockerhub-publish.yml")
    # The dispatch input exists and is validated pre-checkout.
    assert "tag:" in publish
    assert "v[0-9]+\\.[0-9]+\\.[0-9]+" in publish
    assert (
        publish.index("INPUT_TAG")
        < publish.index("uses: actions/checkout")
    )
    # The versioned image is built only via the validated dispatch —
    # a tags: push arm would rebuild it from the pre-stamp commit.
    on_block = publish.split("\non:", 1)[1].split("\njobs:", 1)[0]
    assert "tags:" not in on_block, (
        "dockerhub-publish.yml grew a tag-push trigger back — the "
        "versioned image would build from the pre-stamp tag commit"
    )


def test_project_samples_collector_total_failure_reddens() -> None:
    # Partial failure proceeds to the diff/PR step; TOTAL failure
    # (nonzero collector exit AND no sample file changed) must fail
    # the step — an unconditional exit-code discard made a dead
    # collector (crash-at-import, all samples failed) read green
    # forever, the rot class the calibration refresh already guards.
    wf = _read(".github/workflows/refresh-sca-project-samples.yml")
    step = wf.split("- name: Collect samples", 1)[1].split("- name:", 1)[0]
    assert "rc=$?" in step
    assert 'exit "$rc"' in step
    assert "git diff --quiet -- packages/sca/data/calibration/project_samples/" in step
    assert "\n          true\n" not in step


def test_nightly_toolchain_installs_carry_refuse_backstops() -> None:
    """Both nightly workflows install external toolchains with
    continue-on-error (a transient mirror outage must not discard the
    tool-independent signal), and their tool-dependent test families
    skip-with-reason when the binaries are absent — so a persistently
    broken install reads as a green nightly with those families never
    executing. Each such workflow must carry the post-run
    refuse-backstop that verifies the tools actually landed
    (nightly.yml's pattern; nightly-self-test.yml lacked it)."""
    for wf in (
        ".github/workflows/nightly.yml",
        ".github/workflows/nightly-self-test.yml",
    ):
        text = _read(wf)
        assert "continue-on-error: true" in text, wf
        assert "Refuse a toolchain-less" in text, (
            f"{wf}: continue-on-error toolchain install without a "
            "refuse-backstop step — a broken install becomes "
            "permanent green skips"
        )
        assert "command -v r2" in text, wf
        assert "if: ${{ !cancelled() }}" in text, wf


# Write-capable default-token permission scopes. Universe ENTRY is
# shape-derived, never enumerated: ANY ``<scope>: write`` grant
# inside a permissions block — or the ``write-all`` umbrella — puts
# the holding job in the gate's universe. GitHub's documented scope
# vocabulary (GitHub Docs: "Controlling permissions for GITHUB_TOKEN"
# + workflow-syntax ``permissions:``; transcribed 2026-09-21:
# actions, attestations, checks, contents, deployments, discussions,
# id-token, issues, models, packages, pages, pull-requests,
# repository-projects, security-events, statuses) has grown before
# (attestations, models) and a typed alternation left every grant
# under a newer scope outside BOTH gates — a ``models: write`` job's
# default token escaped the walk entirely, recreating one level up
# the exact enumeration-bound entry that let ``packages: write``
# (push authority over the GHCR images every container-path CI tier
# then executes) and ``pull-requests: write`` / ``issues: write``
# escape the original contents-only filter. Scope names are matched
# generically; AUTHORITY stays default-deny in _SCOPE_PUBLISH_VERBS
# (an unknown scope enters the universe but blesses nothing).
_WRITE_SCOPE_RE = _re.compile(r"\b([\w-]+)\s*:\s*write\b")
# Grants are anchored on the token VALUE, any key name, any nesting
# level (step/job/workflow ``env:``, ``with: token:``, ...): matching
# only well-known env key names let a rename or a hoisted env block
# re-grant the token with the gate green.
_DEFAULT_TOKEN_RE = _re.compile(
    r"\$\{\{\s*(?:secrets\.GITHUB_TOKEN|github\.token)\s*\}\}"
)
# Publish/manage verbs PER SCOPE: a step is blessed only when its body
# performs a publish operation of a scope its job actually holds — a
# ``gh issue`` mention must not bless a step in a contents:write job
# (commenting on issues is not a publish operation that needs the
# contents scope), and vice versa. ``push --force`` covers
# release.yml's line-wrapped ``git -c http...extraheader \ push
# --force`` invocation. ``packages/container`` blesses the GHCR
# package-management API steps (visibility check, version retention)
# that legitimately carry the packages-scope token; like the heredoc
# boundary below, a parse step would need that coincidental path text
# to slip through. Scopes with NO row here (security-events, pages,
# ...) are default-deny: every grant in a job holding only such
# scopes is an offender until an adjudicated verb row is added.
_SCOPE_PUBLISH_VERBS: dict[str, str] = {
    # Reviewed wrapper: sync_main validates publication metadata, regenerates
    # trusted repository docs and performs a bounded fast-forward Git push.
    "contents": (
        r"git push|push --force|gh release|"
        r"^\s*python3 \.github/scripts/update_published_image_docs\.py --sync-main\s*$"
    ),
    "pull-requests": r"gh pr ",
    "packages": r"docker login|docker push|packages/container",
    "issues": r"gh issue ",
    # Creating a workflow_dispatch event is the actions scope's
    # publish operation (release.yml re-dispatches dockerhub-publish
    # from the stamped tag). `actions: read` jobs (run queries) never
    # enter the universe; a write grant is blessed only on the
    # dispatch step itself.
    # Reviewed publisher: validate live GitHub metadata and allocation evidence,
    # then requeue one unassigned job. Inspection without --apply stays denied.
    "actions": (
        r"gh workflow run|"
        r"^\s*python3 \.github/scripts/retry_macos_allocation\.py --apply\s*$"
    ),
}


def _scopes_at(lines: list[str], i: int) -> set[str]:
    """Write scopes granted by the ``permissions:`` key at ``lines[i]``
    (inline map, ``write-all``, or the indented block that follows).
    An explicit block granting nothing returns an empty set — a
    job-level block REPLACES the workflow default entirely."""
    ln = lines[i]
    indent = len(ln) - len(ln.lstrip())
    rest = ln.split("permissions:", 1)[1].split(" #", 1)[0].strip()
    scopes: set[str] = set()
    if rest:
        if "write-all" in rest:
            scopes.add("write-all")
        scopes.update(m.group(1) for m in _WRITE_SCOPE_RE.finditer(rest))
        return scopes
    for nxt in lines[i + 1:]:
        s = nxt.strip()
        if not s:
            continue
        if len(nxt) - len(nxt.lstrip()) <= indent:
            break
        if s.startswith("#"):
            continue
        m = _WRITE_SCOPE_RE.search(nxt.split(" #", 1)[0])
        if m:
            scopes.add(m.group(1))
        if "write-all" in nxt.split(" #", 1)[0]:
            scopes.add("write-all")
    return scopes


def _job_ranges(lines: list[str]) -> list[tuple[int, int]]:
    """[start, end) line ranges of every job under the ``jobs:`` key.
    Job ids are the mapping keys at the first child indent; anything
    deeper is job body, a dedent to ``jobs:``'s level ends the block."""
    ranges: list[tuple[int, int]] = []
    jobs_indent: int | None = None
    job_indent: int | None = None
    open_start: int | None = None
    for i, ln in enumerate(lines):
        stripped = ln.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(ln) - len(ln.lstrip())
        if jobs_indent is None:
            if _re.match(r"^jobs:\s*(#.*)?$", ln):
                jobs_indent = indent
            continue
        if indent <= jobs_indent:
            if open_start is not None:
                ranges.append((open_start, i))
                open_start = None
            jobs_indent = None
            job_indent = None
            continue
        if job_indent is None:
            job_indent = indent
        if indent == job_indent and _re.match(r"^\s*[\w.-]+:\s*(#.*)?$", ln):
            if open_start is not None:
                ranges.append((open_start, i))
            open_start = i
    if open_start is not None:
        ranges.append((open_start, len(lines)))
    return ranges


def _job_write_scopes(lines: list[str]) -> list[tuple[int, int, set[str]]]:
    """(start, end, effective write scopes) per job.

    Job-level ``permissions:`` blocks REPLACE the workflow-level block
    (GitHub's model); a job with no block inherits the workflow's.
    ``permissions:`` is only legal at workflow and job level, so any
    ``permissions:`` key at a job's body indent is that job's block —
    deeper spellings (step ``with:`` inputs, run-body text) are not.
    Workflows with NO permissions block anywhere inherit the repo
    default, which this repo keeps read-only (declared boundary)."""
    workflow_scopes: set[str] = set()
    ranges = _job_ranges(lines)
    for i, ln in enumerate(lines):
        if _re.match(r"^permissions:", ln) and not any(
            r[0] <= i < r[1] for r in ranges
        ):
            workflow_scopes = _scopes_at(lines, i)
            break
    out: list[tuple[int, int, set[str]]] = []
    for start, end in ranges:
        job_key_indent = len(lines[start]) - len(lines[start].lstrip())
        scopes = workflow_scopes
        body_indent: int | None = None
        for i in range(start + 1, end):
            ln = lines[i]
            s = ln.strip()
            if not s or s.startswith("#"):
                continue
            indent = len(ln) - len(ln.lstrip())
            if body_indent is None and indent > job_key_indent:
                body_indent = indent
            if (
                body_indent is not None
                and indent == body_indent
                and _re.match(r"^\s*permissions:", ln)
            ):
                scopes = _scopes_at(lines, i)
                break
        out.append((start, end, scopes))
    return out


def _publish_verbs_re(scopes: set[str]) -> _re.Pattern[str] | None:
    """Union publish-verb regex for the scopes a job holds (None =
    no blessed verbs; every grant in the job is then an offender)."""
    if "write-all" in scopes:
        parts = sorted(set(_SCOPE_PUBLISH_VERBS.values()))
    else:
        parts = sorted(
            {_SCOPE_PUBLISH_VERBS[s] for s in scopes
             if s in _SCOPE_PUBLISH_VERBS}
        )
    return _re.compile("|".join(parts)) if parts else None


def _step_ranges(lines: list[str]) -> list[tuple[int, int]]:
    """Step segmentation: [start, end) line ranges of every step.
    Anchored on the ``steps:`` key; list items are the dashes at
    the FIRST item's exact indent (deeper dashes are run-body
    content, shallower lines end the block — a block end also
    closes the last step so it can never swallow the next job's
    job-level ``env:``)."""
    steps: list[tuple[int, int]] = []
    steps_indent: int | None = None
    item_indent: int | None = None
    open_start: int | None = None
    for i, ln in enumerate(lines):
        stripped = ln.strip()
        if not stripped:
            continue
        indent = len(ln) - len(ln.lstrip())
        if steps_indent is not None:
            if indent <= steps_indent:
                if open_start is not None:
                    steps.append((open_start, i))
                    open_start = None
                steps_indent = None
                item_indent = None
            else:
                if stripped.startswith("- ") and (
                    item_indent is None or indent == item_indent
                ):
                    if item_indent is None:
                        item_indent = indent
                    if open_start is not None:
                        steps.append((open_start, i))
                    open_start = i
                continue
        if _re.match(r"^\s*steps:\s*(#.*)?$", ln):
            steps_indent = indent
            item_indent = None
    if open_start is not None:
        steps.append((open_start, len(lines)))
    return steps


def _default_token_offenders(workflows_dir: Path) -> tuple[list[str], int]:
    """(offender descriptions, grants checked) for every JOB in
    *workflows_dir* whose effective permissions hold a write-capable
    default token.

    Job-aware: a job's effective permissions are its own
    ``permissions:`` block when present, else the workflow-level one
    (GitHub's replace-not-merge model) — so a read-only job beside a
    write job (codeql.yml's scope jobs vs its upload job) is outside
    the universe, and a job-level write grant in a read-default
    workflow is inside it.

    Default-deny within the universe: ANY non-comment line carrying
    the default-token value must lie inside a step whose body performs
    a publish operation OF A SCOPE THE JOB HOLDS on a non-comment
    line. Everything else — job-level or workflow-level ``env:``
    (which hands the token to EVERY step), grants in steps without a
    publish command, grants under renamed keys or ``with:`` inputs,
    verbs of scopes the job does not hold — is an offender. A grant
    outside every job (workflow-level ``env:``) is an offender
    whenever ANY job of the workflow is in the universe. Step
    boundaries are anchored on the ``steps:`` key + list-dash
    indentation, not on first-key names (``name``/``id`` are optional
    and keys are order-free in GHA).
    """
    offenders: list[str] = []
    checked = 0
    # ``*.y*ml``: GHA accepts both workflow extensions — a .yaml
    # workflow must not escape the universe.
    for wf in _workflow_files(workflows_dir):
        lines = wf.read_text(encoding="utf-8").splitlines()
        jobs = _job_write_scopes(lines)
        if not any(scopes for _, _, scopes in jobs):
            continue
        steps = _step_ranges(lines)

        def _step_publishes(
            rng: tuple[int, int], verbs: _re.Pattern[str] | None
        ) -> bool:
            # Comments never bless a step: full-line comments are
            # skipped and trailing ``  # ...`` tails are stripped
            # before the publish match. Declared boundary: publish
            # text inside a heredoc or string literal in the run body
            # still matches (a token-granted parse step would need
            # that coincidental content to slip through — compound
            # accident, documented rather than parsed).
            if verbs is None:
                return False
            return any(
                verbs.search(body_ln.split(" #", 1)[0])
                for body_ln in lines[rng[0]:rng[1]]
                if not body_ln.lstrip().startswith("#")
            )

        for i, ln in enumerate(lines):
            if ln.lstrip().startswith("#"):
                continue
            if not _DEFAULT_TOKEN_RE.search(ln):
                continue
            job = next(
                (j for j in jobs if j[0] <= i < j[1]), None
            )
            if job is not None and not job[2]:
                continue  # read-only job — outside the universe
            checked += 1
            if job is None:
                offenders.append(
                    f"{wf.name}:{i + 1}: default-token grant outside "
                    f"any job (workflow scope, reaches the write "
                    f"job(s)): {ln.strip()}"
                )
                continue
            rng = next(
                (r for r in steps if r[0] <= i < r[1]
                 and job[0] <= r[0] < job[1]), None
            )
            if rng is None:
                offenders.append(
                    f"{wf.name}:{i + 1}: default-token grant outside "
                    f"any step (job scope, write-capable job): "
                    f"{ln.strip()}"
                )
            elif not _step_publishes(rng, _publish_verbs_re(job[2])):
                offenders.append(
                    f"{wf.name}:{i + 1}: default-token grant in a "
                    f"non-publish step of a write-capable job "
                    f"(scopes: {', '.join(sorted(job[2]))}): {ln.strip()}"
                )
    return offenders, checked


def test_write_token_confined_to_publish_steps() -> None:
    """In jobs holding a write-capable default token — ANY
    ``<scope>: write`` grant, not just contents — only publish steps
    of the granted scope(s) may carry it.

    Permissions are job-wide by GitHub's model, so the confinement IS
    the handoff: a run step that fetches and parses untrusted
    registry/network data with the default token in reach hands a
    credential that can push branches, open PRs, or push the GHCR
    images every container-path CI tier executes, to exactly the code
    most likely to hit a parsing bug (the sca-self-bump harden/bump
    phases carried one for rate limits alone).

    Declared boundaries: reusable-workflow / composite-action
    indirection (``secrets: inherit``, ``uses:`` inputs resolved in
    another file) is not followed — none is used by the write-
    permission workflows today; workflows with NO permissions block
    anywhere inherit the repo default, which this repo keeps
    read-only; publish text inside a heredoc or string literal can
    still bless a step (see _step_publishes), and so can a
    ``packages/container`` API path literal in a packages-scope job
    (same compound-accident class); write scopes with no
    _SCOPE_PUBLISH_VERBS row are default-deny (no step can be blessed
    in a job holding only those).
    """
    workflows_dir = REPO / ".github/workflows"
    assert _workflow_files(workflows_dir), "workflow discovery found no files"
    offenders, _ = _default_token_offenders(workflows_dir)
    assert not offenders, (
        "write-capable default token reachable outside publish steps:\n"
        + "\n".join(offenders)
        + "\n— confine the token to the push/PR/release steps (the "
        "refresh-sca-* pattern) so untrusted-data parsing runs tokenless"
    )


_CHECKOUT_USES_RE = _re.compile(r"^\s*(?:-\s+)?uses:\s*\S*actions/checkout")
_PERSIST_FALSE_RE = _re.compile(r"^\s*persist-credentials:\s*false\s*(#.*)?$")


def _checkout_persistence_offenders(
    workflows_dir: Path,
) -> tuple[list[str], int]:
    """(offender descriptions, checkout steps checked) — every
    ``actions/checkout`` step in a write-capable job must carry
    ``persist-credentials: false``.

    ``actions/checkout`` persists the default token into
    ``.git/config`` by DEFAULT (``persist-credentials: true``) — no
    token text appears anywhere in the workflow — handing every
    subsequent step of the job a push-capable credential. That is an
    ungated re-grant channel the token-VALUE gate above cannot see:
    one hoisted or new checkout without the opt-out re-hands the token
    to the untrusted-parsing phases with CI green. Before this arm the
    live write-permission workflows defended the channel only by hand
    (each carried the opt-out with a comment naming exactly this
    risk); nothing mechanical enforced it. Same job-aware universe as
    ``_default_token_offenders``: a checkout in a read-only job beside
    a write job persists only that job's read token and stays outside
    the gate's rationale.
    """
    offenders: list[str] = []
    checked = 0
    for wf in _workflow_files(workflows_dir):
        lines = wf.read_text(encoding="utf-8").splitlines()
        jobs = _job_write_scopes(lines)
        if not any(scopes for _, _, scopes in jobs):
            continue
        steps = _step_ranges(lines)
        for start, end in steps:
            job = next((j for j in jobs if j[0] <= start < j[1]), None)
            if job is None or not job[2]:
                continue
            uses_line = next(
                (
                    i for i in range(start, end)
                    if not lines[i].lstrip().startswith("#")
                    and _CHECKOUT_USES_RE.match(lines[i].split(" #", 1)[0])
                ),
                None,
            )
            if uses_line is None:
                continue
            checked += 1
            opted_out = any(
                _PERSIST_FALSE_RE.match(lines[i])
                for i in range(start, end)
                if not lines[i].lstrip().startswith("#")
            )
            if not opted_out:
                offenders.append(
                    f"{wf.name}:{uses_line + 1}: actions/checkout in a "
                    f"write-capable job (scopes: "
                    f"{', '.join(sorted(job[2]))}) without "
                    f"persist-credentials: false — the default persists "
                    f"the write token into .git/config for every "
                    f"subsequent step"
                )
    return offenders, checked


def test_checkout_persists_no_credentials_in_write_jobs() -> None:
    """Every ``actions/checkout`` step in a write-capable job carries
    ``persist-credentials: false`` — the credential-persistence
    default is an ungated re-grant channel the token-value gate cannot
    see (see _checkout_persistence_offenders)."""
    workflows_dir = REPO / ".github/workflows"
    assert _workflow_files(workflows_dir), "workflow discovery found no files"
    offenders, _ = _checkout_persistence_offenders(workflows_dir)
    assert not offenders, (
        "checkout credential persistence in write-capable job(s):\n"
        + "\n".join(offenders)
        + "\n— add `persist-credentials: false` to the checkout's "
        "`with:` block (see release.yml / sca-self-bump.yml for the "
        "explicit-token publish pattern that replaces it)"
    )


def test_checkout_persistence_gate_flags_hostile_shapes(tmp_path) -> None:
    """Both hostile spellings — persist-credentials unset (the
    actions/checkout DEFAULT) and an explicit true — must be
    offenders; the opted-out spelling and read-only-job checkouts must
    not."""
    default_checkout = """\
permissions:
  contents: write
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
      - name: parse untrusted registry data
        run: |
          python parse_registry.py
"""
    explicit_true = """\
permissions:
  packages: write
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - name: checkout
        uses: actions/checkout@v6
        with:
          persist-credentials: true
      - name: build image
        run: |
          docker build -t img .
"""
    for name, content in (
        ("default_checkout", default_checkout),
        ("explicit_true", explicit_true),
    ):
        wf_dir = tmp_path / name
        wf_dir.mkdir()
        (wf_dir / "hostile.yml").write_text(content, encoding="utf-8")
        offenders, checked = _checkout_persistence_offenders(wf_dir)
        assert checked == 1, f"{name}: checkout not even counted"
        assert offenders, f"{name}: persisting checkout passed the gate"

    opted_out = tmp_path / "opted_out"
    opted_out.mkdir()
    (opted_out / "ok.yml").write_text(
        """\
permissions:
  contents: write
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v6
        with:
          fetch-depth: 0
          persist-credentials: false
      - name: push
        env:
          GH_TOKEN: ${{ secrets.GITHUB_TOKEN }}
        run: |
          git push origin main
""",
        encoding="utf-8",
    )
    offenders, checked = _checkout_persistence_offenders(opted_out)
    assert checked == 1
    assert offenders == []

    read_job = tmp_path / "read_job"
    read_job.mkdir()
    (read_job / "split.yml").write_text(
        """\
permissions:
  contents: write
jobs:
  scope:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@v6
  publish:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v6
        with:
          persist-credentials: false
      - name: push
        env:
          GH_TOKEN: ${{ secrets.GITHUB_TOKEN }}
        run: |
          git push origin main
""",
        encoding="utf-8",
    )
    offenders, checked = _checkout_persistence_offenders(read_job)
    assert checked == 1  # only the write job's checkout is in-universe
    assert offenders == []


_HOSTILE_GRANT_WORKFLOWS = {
    # Job-level env: the token reaches EVERY step, including the
    # parse step — hoisting an env block during YAML cleanup is the
    # natural accidental regression.
    "job_level_env": """\
permissions: { contents: write }
jobs:
  j:
    runs-on: ubuntu-latest
    env:
      GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
    steps:
      - name: parse untrusted registry data
        run: |
          python parse_registry.py
""",
    # Workflow-level env, github.token spelling.
    "workflow_level_env": """\
permissions:
  contents: write
env:
  GH_TOKEN: ${{ github.token }}
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - name: parse untrusted registry data
        run: |
          python parse_registry.py
""",
    # Step whose FIRST key is env (name/id are optional, keys are
    # order-free): the grant must not be attributed to the preceding
    # publish step.
    "env_first_key_step": """\
permissions:
  contents: write
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - name: publish
        env:
          GH_TOKEN: ${{ secrets.GITHUB_TOKEN }}
        run: |
          git push origin main
      - env:
          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
        run: |
          curl -s https://registry.example/pkg.json | python3 parse.py
""",
    # Renamed key: the value is the credential, not the key name.
    "renamed_key": """\
permissions:
  contents: write
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - name: parse untrusted registry data
        env:
          MY_TOKEN: ${{ secrets.GITHUB_TOKEN }}
        run: |
          python parse_registry.py
""",
    # write-all holds contents:write without naming it.
    "write_all": """\
permissions: write-all
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - name: parse untrusted registry data
        env:
          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
        run: |
          python parse_registry.py
""",
    # A comment mentioning git push must not bless a parse step.
    "comment_publish_mention": """\
permissions:
  contents: write
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - name: parse untrusted registry data
        env:
          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
        run: |
          # a later step will git push the result
          python parse_registry.py
""",
    # ...nor a TRAILING comment on a code line.
    "trailing_comment_publish_mention": """\
permissions:
  contents: write
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - name: parse untrusted registry data
        env:
          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
        run: |
          python parse_registry.py  # a later job will git push the result
""",
    # A .yaml-extension workflow must not escape the gate's universe
    # (GHA accepts both spellings).
    "yaml_extension": """\
permissions:
  contents: write
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - name: parse untrusted registry data
        env:
          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
        run: |
          python parse_registry.py
""",
    # packages:write escaped the contents-only universe entirely — a
    # token that can push the CI deps image is a supply-chain write
    # into every subsequent run.
    "packages_write_parse_grant": """\
permissions:
  contents: read
  packages: write
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - name: parse untrusted registry data
        env:
          GH_TOKEN: ${{ github.token }}
        run: |
          curl -s https://registry.example/pkg.json | python3 parse.py
""",
    # pull-requests:write likewise.
    "pull_requests_write_parse_grant": """\
permissions:
  pull-requests: write
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - name: parse untrusted PR manifest
        env:
          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
        run: |
          python parse_manifest.py
""",
    # A scope OUTSIDE the gate's original 14-name alternation
    # (GitHub grew the vocabulary before: attestations, models) —
    # universe entry must be shape-derived (<scope>: write), else
    # every grant under a newer scope escapes the walk entirely.
    # No _SCOPE_PUBLISH_VERBS row exists for it, so default-deny
    # also means no step in the job can be blessed.
    "unlisted_scope_write_grant": """\
permissions:
  models: write
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - name: parse untrusted registry data
        env:
          GH_TOKEN: ${{ secrets.GITHUB_TOKEN }}
        run: |
          python parse_registry.py
""",
    # Job-level elevation in a read-default workflow: the write grant
    # lives on the job, not the workflow — a workflow-granular walk
    # misses it.
    "job_level_write_grant": """\
permissions:
  contents: read
jobs:
  j:
    runs-on: ubuntu-latest
    permissions:
      packages: write
    steps:
      - name: parse untrusted registry data
        env:
          GH_TOKEN: ${{ github.token }}
        run: |
          python parse_registry.py
""",
    # A publish verb of a scope the job does NOT hold must not bless
    # the step (gh issue is issues-scope; the job holds contents).
    "cross_scope_verb": """\
permissions:
  contents: write
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - name: parse then comment
        env:
          GH_TOKEN: ${{ github.token }}
        run: |
          python parse_registry.py
          gh issue comment 1 --body done
""",
}


def test_token_gate_flags_hostile_grant_shapes(tmp_path) -> None:
    """Every mechanically-valid grant shape that reaches non-publish
    code must be an offender — these are the shapes that previously
    escaped the gate."""
    for name, content in _HOSTILE_GRANT_WORKFLOWS.items():
        wf_dir = tmp_path / name
        wf_dir.mkdir()
        ext = "yaml" if name == "yaml_extension" else "yml"
        (wf_dir / f"hostile.{ext}").write_text(content, encoding="utf-8")
        offenders, checked = _default_token_offenders(wf_dir)
        assert checked >= 1, f"{name}: grant not even counted"
        assert offenders, f"{name}: hostile grant shape passed the gate"


def test_token_gate_accepts_publish_grant_and_skips_read_only(
    tmp_path,
) -> None:
    """Both directions: a publish-step grant in a write workflow is
    legitimate, and read-only workflows are outside the universe."""
    ok = tmp_path / "ok"
    ok.mkdir()
    (ok / "publish.yml").write_text(
        """\
permissions:
  contents: write
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - name: push branch
        env:
          GH_TOKEN: ${{ secrets.GITHUB_TOKEN }}
        run: |
          git push --force-with-lease origin refresh
""",
        encoding="utf-8",
    )
    offenders, checked = _default_token_offenders(ok)
    assert checked == 1
    assert offenders == []

    ro = tmp_path / "ro"
    ro.mkdir()
    (ro / "readonly.yml").write_text(
        """\
permissions:
  contents: read
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - name: registry login
        env:
          GITHUB_TOKEN: ${{ github.token }}
        run: |
          python parse_registry.py
""",
        encoding="utf-8",
    )
    offenders, checked = _default_token_offenders(ro)
    assert checked == 0
    assert offenders == []

    # Scope-matched publish grants are legitimate: docker login in a
    # packages:write job, gh issue in an issues:write job.
    pkg = tmp_path / "pkg"
    pkg.mkdir()
    (pkg / "image.yml").write_text(
        """\
permissions:
  contents: read
  packages: write
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - name: log in to GHCR
        env:
          GH_TOKEN: ${{ github.token }}
        run: |
          echo "$GH_TOKEN" | docker login ghcr.io -u x --password-stdin
      - name: check visibility
        env:
          GH_TOKEN: ${{ github.token }}
        run: |
          gh api "users/o/packages/container/img" --jq .visibility
""",
        encoding="utf-8",
    )
    offenders, checked = _default_token_offenders(pkg)
    assert checked == 2
    assert offenders == []

    iss = tmp_path / "iss"
    iss.mkdir()
    (iss / "reaudit.yml").write_text(
        """\
permissions:
  contents: read
  issues: write
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - name: open issue
        env:
          GH_TOKEN: ${{ secrets.GITHUB_TOKEN }}
        run: |
          gh issue create --title x --body y
""",
        encoding="utf-8",
    )
    offenders, checked = _default_token_offenders(iss)
    assert checked == 1
    assert offenders == []

    # Job-aware universe, accepts direction: a read-only job's grant
    # beside a write job is OUTSIDE the universe (codeql.yml's scope
    # jobs vs its upload job) — job-level permissions REPLACE the
    # workflow default.
    mixed = tmp_path / "mixed"
    mixed.mkdir()
    (mixed / "split.yml").write_text(
        """\
permissions:
  contents: write
jobs:
  scope:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      actions: read
    steps:
      - name: query prior runs
        env:
          GH_TOKEN: ${{ github.token }}
        run: |
          gh api repos/o/r/actions/runs
  publish:
    runs-on: ubuntu-latest
    steps:
      - name: push
        env:
          GH_TOKEN: ${{ secrets.GITHUB_TOKEN }}
        run: |
          git push origin main
""",
        encoding="utf-8",
    )
    offenders, checked = _default_token_offenders(mixed)
    assert checked == 1  # only the write job's grant is in-universe
    assert offenders == []


def test_image_docs_publish_wrapper_is_exact_and_scope_bound(tmp_path):
    cases = [
        ("python3 .github/scripts/update_published_image_docs.py --sync-main", "contents", False),
        ("python3 .github/scripts/update_published_image_docs.py", "contents", True),
        ("python3 .github/scripts/update_published_image_docs.py --sync-main-extra", "contents", True),
        ("python3 .github/scripts/update_published_image_docs.py --sync-main", "packages", True),
        ("# python3 .github/scripts/update_published_image_docs.py --sync-main", "contents", True),
    ]
    for index, (command, permission, rejected) in enumerate(cases):
        directory = tmp_path / str(index)
        directory.mkdir()
        (directory / "publish.yml").write_text(
            "permissions:\n  " + permission + ": write\njobs:\n  publish:\n"
            "    runs-on: ubuntu-latest\n    steps:\n      - name: docs\n"
            "        env:\n          GH_TOKEN: ${{ github.token }}\n"
            "        run: |\n          " + command + "\n",
            encoding="utf-8",
        )
        offenders, checked = _default_token_offenders(directory)
        assert checked == 1
        assert bool(offenders) is rejected, (command, permission, offenders)


def test_allocation_recovery_token_grant_requires_exact_publish_command(tmp_path) -> None:
    template = """permissions: {}
jobs:
  recover:
    permissions:
      actions: write
    steps:
      - env:
          GH_TOKEN: ${{ github.token }}
        run: |
          COMMAND
"""
    for command, accepted in (
        ("python3 .github/scripts/retry_macos_allocation.py --apply", True),
        ("python3 .github/scripts/retry_macos_allocation.py", False),
        ("python3 .github/scripts/retry_macos_allocation.py --apply --other", False),
        ("python3 .github/scripts/other.py --apply", False),
    ):
        (tmp_path / "recovery.yml").write_text(template.replace("COMMAND", command))
        offenders, checked = _default_token_offenders(tmp_path)
        assert checked == 1
        assert (not offenders) is accepted, command


@pytest.mark.parametrize('count, missing_rebase', [(1, False), (2, False), (6, True), (0, False)])
def test_publisher_guard_checks_members_not_a_fixed_workflow_count(
    tmp_path, monkeypatch, count, missing_rebase,
):
    workflows = tmp_path / '.github/workflows'
    workflows.mkdir(parents=True)
    for number in range(count):
        rebase = '' if missing_rebase and number == 0 else '          git rebase origin/main\n'
        (workflows / f'publisher-{number}.yml').write_text(
            'name: Owned publisher fixture\non: workflow_dispatch\n'
            'jobs:\n  update:\n    steps:\n      - run: |\n' + rebase
            + '          git push --force-with-lease origin "$BRANCH"\n'
        )
    # Invoke the actual CI assertion against owned source-only fixtures;
    # none of these publication commands is executed.
    monkeypatch.setitem(globals(), 'REPO', tmp_path)
    if not count or missing_rebase:
        with pytest.raises(AssertionError):
            test_auto_pr_publishers_rebase_onto_main()
    else:
        test_auto_pr_publishers_rebase_onto_main()



def _security_policy_tree(tmp_path, monkeypatch, policy, *, read_only=False, unsafe=False, copies=1):
    monkeypatch.setitem(globals(), 'REPO', tmp_path)
    workflows = tmp_path / '.github/workflows'
    workflows.mkdir(parents=True)
    text = '''permissions:
  contents: WRITE_LEVEL
jobs:
  owned:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@inert-fixture
        with:
          persist-credentials: false
      - name: Publish
        env:
          GH_TOKEN: ${{ github.token }}
        run: git push origin owned-fixture
'''.replace('WRITE_LEVEL', 'read' if read_only else 'write')
    if unsafe:
        text = (text.replace('git push origin owned-fixture', 'python parse_untrusted.py')
                if policy == 'token' else text.replace('persist-credentials: false', 'persist-credentials: true'))
    for i in range(copies):
        (workflows / f'owned-{i}.yaml').write_text(text)
    return workflows


@pytest.mark.parametrize('policy', ['token', 'checkout'])
@pytest.mark.parametrize('read_only', [False, True], ids=['one-publisher', 'read-only'])
def test_security_policies_do_not_require_two_members(tmp_path, monkeypatch, policy, read_only):
    _security_policy_tree(tmp_path, monkeypatch, policy, read_only=read_only)
    if policy == 'token':
        test_write_token_confined_to_publish_steps()
    else:
        test_checkout_persists_no_credentials_in_write_jobs()


@pytest.mark.parametrize('policy', ['token', 'checkout'])
def test_security_policy_still_rejects_unsafe_workflows(tmp_path, monkeypatch, policy):
    _security_policy_tree(tmp_path, monkeypatch, policy, unsafe=True, copies=2)
    if policy == 'token':
        with pytest.raises(AssertionError, match='write-capable default token reachable outside publish steps'):
            test_write_token_confined_to_publish_steps()
    else:
        with pytest.raises(AssertionError, match='checkout credential persistence in write-capable job'):
            test_checkout_persists_no_credentials_in_write_jobs()


@pytest.mark.parametrize('policy', ['token', 'checkout'])
def test_security_policy_still_requires_workflow_discovery(tmp_path, monkeypatch, policy):
    monkeypatch.setitem(globals(), 'REPO', tmp_path)
    (tmp_path / '.github/workflows').mkdir(parents=True)
    with pytest.raises(AssertionError):
        (test_write_token_confined_to_publish_steps if policy == 'token'
         else test_checkout_persists_no_credentials_in_write_jobs)()



def test_workflow_file_universe_uses_exact_flat_extensions(tmp_path):
    for name in ('one.yml', 'two.yaml', 'ignored.yexampleml', 'note.md'):
        (tmp_path / name).write_text('inert source only\n')
    (tmp_path / 'directory.yaml').mkdir()
    nested = tmp_path / 'nested'
    nested.mkdir()
    (nested / 'not-a-root-workflow.yml').write_text('inert\n')
    assert [p.name for p in _workflow_files(tmp_path)] == ['one.yml', 'two.yaml']


@pytest.mark.parametrize('policy', ['token', 'checkout'])
def test_unsafe_single_workflow_is_rejected_by_policy_not_population(tmp_path, monkeypatch, policy):
    _security_policy_tree(tmp_path, monkeypatch, policy, unsafe=True)
    if policy == 'token':
        with pytest.raises(AssertionError, match='write-capable default token reachable outside publish steps'):
            test_write_token_confined_to_publish_steps()
    else:
        with pytest.raises(AssertionError, match='checkout credential persistence in write-capable job'):
            test_checkout_persists_no_credentials_in_write_jobs()



@pytest.mark.parametrize('documentation,rejected', [
    ('[config](../pyproject.toml)', False),
    ('[missing](../.github/controls-doc-missing-fixture.txt)', True),
    ('[outside](../../controls-doc-outside-fixture.txt)', True),
    ('[external](https://example.invalid/no-network) and [section](#heading)', False),
    ('`[example](../missing-example.txt)`\n```text\n[example](../missing-example.txt)\n```\n', False),
])
def test_control_paths_are_derived_from_actual_document_links(monkeypatch, documentation, rejected):
    original = _read
    monkeypatch.setitem(globals(), '_read', lambda path: documentation if path == 'docs/ci-controls.md' else original(path))
    if rejected:
        with pytest.raises(AssertionError):
            test_documented_control_paths_exist()
    else:
        test_documented_control_paths_exist()


def test_document_links_support_owned_encoded_paths(tmp_path, monkeypatch):
    docs = tmp_path / 'docs'
    docs.mkdir()
    (tmp_path / 'my config.toml').write_text('inert metadata')
    (docs / 'ci-controls.md').write_text('[config](../my%20config.toml#section)\n')
    monkeypatch.setitem(globals(), 'REPO', tmp_path)
    test_documented_control_paths_exist()


@pytest.mark.parametrize('name', ['_tier.yml', 'ci-deps-image.yml', 'dockerhub-publish.yml', 'release.yml'])
@pytest.mark.parametrize('referenced', [False, True])
def test_workflow_documentation_needs_no_filename_exemptions(tmp_path, monkeypatch, name, referenced):
    workflow = tmp_path / '.github/workflows' / name
    workflow.parent.mkdir(parents=True)
    workflow.write_text('name: inert source fixture\n')
    docs = tmp_path / 'docs'
    docs.mkdir()
    (docs / 'ci-controls.md').write_text(f'[workflow](../.github/workflows/{name})\n' if referenced else 'No workflow link.\n')
    monkeypatch.setitem(globals(), 'REPO', tmp_path)
    if referenced:
        test_every_workflow_is_referenced_in_ci_controls_doc()
    else:
        with pytest.raises(AssertionError, match=name):
            test_every_workflow_is_referenced_in_ci_controls_doc()



def test_control_links_support_angle_paths_and_titles(tmp_path, monkeypatch):
    docs = tmp_path / 'docs'
    docs.mkdir()
    (tmp_path / 'my config.toml').write_text('inert metadata')
    (docs / 'ci-controls.md').write_text('[config](<../my config.toml> "configuration")\n')
    monkeypatch.setitem(globals(), 'REPO', tmp_path)
    test_documented_control_paths_exist()



@pytest.mark.parametrize('documentation,rejected', [
    ('[Example](../.github/workflows/example.yaml)', False),
    ('[Example](../.github/workflows/example.yaml "workflow")', False),
    ('[Example](<../.github/workflows/example.yaml>)', False),
    ('[Example](../.github/workflows/example.yaml#jobs)', False),
    ('[Example](../.github/workflows/example.yaml?plain=1)', False),
    ('[Example](../.github/workflows/example%2Eyaml)', False),
    ('`[Example](../.github/workflows/example.yaml)`', True),
    ('```markdown\n[Example](../.github/workflows/example.yaml)\n```\n', True),
    ('example.yaml is mentioned without a link', True),
    ('[Example](../.github/workflows/example.yaml', True),
    ('[Example](https://example.invalid/.github/workflows/example.yaml)', True),
])
def test_workflow_coverage_uses_link_targets_not_source_spelling(tmp_path, monkeypatch, documentation, rejected):
    doc = _workflow_documentation_fixture(tmp_path)
    doc.write_text(documentation)
    monkeypatch.setitem(globals(), 'REPO', tmp_path)
    if rejected:
        with pytest.raises(AssertionError, match='example.yaml'):
            test_every_workflow_is_referenced_in_ci_controls_doc()
    else:
        test_every_workflow_is_referenced_in_ci_controls_doc()


@pytest.mark.parametrize("variant", ["extra-job", "comment", "missing-pr", "equals-select"])
def test_ruff_command_contract_tracks_owners_not_population(monkeypatch, variant):
    workflow = _read(".github/workflows/lint.yml")
    if variant == "extra-job":
        workflow += "\n  other-lint:\n    steps:\n      - run: ruff check --output-format=github other\n"
    elif variant == "comment":
        workflow += "\n# ruff check --output-format=github is the documented output mode\n"
    elif variant == "missing-pr":
        workflow = workflow.replace("xargs -0 -r ruff check --output-format=github --", "echo omitted")
        workflow += "\n  unrelated:\n    steps:\n      - run: ruff check --output-format=github other\n"
    else:
        workflow = workflow.replace("ruff check --output-format=github", "ruff check --select=F821 --output-format=github", 1)
    original_read = _read
    monkeypatch.setitem(globals(), "_read", lambda path: workflow if path == ".github/workflows/lint.yml" else original_read(path))
    if variant in ("missing-pr", "equals-select"):
        with pytest.raises(AssertionError):
            test_lint_workflow_uses_ruff_config_instead_of_inline_rule_flags()
    else:
        test_lint_workflow_uses_ruff_config_instead_of_inline_rule_flags()


@pytest.mark.parametrize("rules", [
    '["F401", "F811", "F821", "F841", "F822"]',
    '["F841", "F821", "F811", "F401"]',
    '[]',
    '[""]',
    '"F401"',
])
def test_ruff_root_rule_selection_has_one_policy_owner(monkeypatch, rules):
    config = '[tool.ruff]\ntarget-version = "py313"\n[tool.ruff.lint]\nselect = ' + rules + '\n'
    original_read = _read
    monkeypatch.setitem(globals(), "_read", lambda path: config if path == "pyproject.toml" else original_read(path))
    if rules in ('[]', '[""]', '"F401"'):
        with pytest.raises(AssertionError):
            test_ruff_rules_live_in_root_pyproject()
    else:
        test_ruff_rules_live_in_root_pyproject()






@pytest.mark.parametrize('variant,accepted', [
    ('flow-jobs', True), ('output-env-decoy', False), ('image-condition-env-decoy', False),
    ('fallback-condition-env-decoy', False), ('wrong-output', False), ('block', True),
])
def test_owned_image_access_reads_actual_output_and_consumer_conditions(tmp_path, monkeypatch, variant, accepted):
    import json
    expression = "${{ github.event_name != 'pull_request' || github.event.pull_request.head.repo.full_name == github.repository }}"
    text = """name: owned image access
jobs:
  changes:
    outputs:
      pkg_access: EXPRESSION
    steps: []
  deps:
    steps: []
  image:
    if: needs.changes.outputs.pkg_access == 'true'
    steps: []
  fallback:
    if: needs.changes.outputs.pkg_access != 'true'
    steps: []
""".replace('EXPRESSION', expression)
    if variant == 'flow-jobs':
        text = json.dumps(_WORKFLOW_SOURCE.load_mapping(text))
    elif variant == 'output-env-decoy':
        text = text.replace('    outputs:\n      pkg_access:', '    outputs:\n      unrelated: owned\n    env:\n      pkg_access:')
    elif variant in {'image-condition-env-decoy', 'fallback-condition-env-decoy'}:
        operator = '==' if variant == 'image-condition-env-decoy' else '!='
        original = "    if: needs.changes.outputs.pkg_access " + operator + " 'true'"
        text = text.replace(original, '    if: false\n    env:\n      EXAMPLE: needs.changes.outputs.pkg_access ' + operator + " 'true'")
    elif variant == 'wrong-output':
        text = text.replace(expression, "${{ true }}")
    path = tmp_path / '.github/workflows/tests.yml'
    path.parent.mkdir(parents=True)
    path.write_text(text)
    monkeypatch.setitem(globals(), 'REPO', tmp_path)
    if accepted:
        test_image_access_output_stays_with_scope_and_keeps_fork_fallback()
    else:
        with pytest.raises((AssertionError, KeyError, ValueError)):
            test_image_access_output_stays_with_scope_and_keeps_fork_fallback()


@pytest.mark.parametrize('variant,accepted', [
    ('flow-jobs', True), ('push-env-decoy', True), ('push-comment-decoy', True),
    ('rebase-env-decoy', False), ('rebase-comment-decoy', False),
    ('rebase-sibling-job', False), ('missing-rebase', False), ('empty', False),
])
def test_owned_publisher_census_uses_same_job_run_evidence(tmp_path, monkeypatch, variant, accepted):
    import json
    directory = tmp_path / '.github/workflows'
    directory.mkdir(parents=True)
    script = 'git rebase origin/main\ngit push --force-with-lease origin "$BRANCH"'
    source = {'jobs': {'publisher': {'steps': [{'run': script}]}}}
    if variant in {'rebase-env-decoy', 'rebase-comment-decoy', 'rebase-sibling-job', 'missing-rebase'}:
        source['jobs']['publisher']['steps'][0]['run'] = 'git push --force-with-lease origin "$BRANCH"'
    if variant == 'rebase-env-decoy':
        source['jobs']['publisher']['env'] = {'EXAMPLE': 'git rebase origin/main'}
    elif variant == 'rebase-comment-decoy':
        source['jobs']['publisher']['steps'][0]['run'] = '# git rebase origin/main\n' + source['jobs']['publisher']['steps'][0]['run']
    elif variant == 'rebase-sibling-job':
        source['jobs']['other'] = {'steps': [{'run': 'git rebase origin/main'}]}
    elif variant == 'empty':
        source['jobs']['publisher']['steps'][0]['run'] = 'echo owned'
    (directory / 'publisher.yml').write_text(json.dumps(source))
    if variant in {'push-env-decoy', 'push-comment-decoy'}:
        body = {'env': {'EXAMPLE': 'git push --force-with-lease origin "$BRANCH"'}} if variant == 'push-env-decoy' else {'run': '# git push --force-with-lease origin "$BRANCH"'}
        (directory / 'example.yml').write_text(json.dumps({'jobs': {'example': {'steps': [body]}}}))
    monkeypatch.setitem(globals(), 'REPO', tmp_path)
    if accepted:
        test_auto_pr_publishers_rebase_onto_main()
    else:
        with pytest.raises((AssertionError, KeyError, ValueError)):
            test_auto_pr_publishers_rebase_onto_main()


@pytest.mark.parametrize('kind,accepted', [('environment', True), ('comment', True), ('actual-command', False)])
def test_owned_pytest_pin_census_ignores_noncommands(tmp_path, monkeypatch, kind, accepted):
    import json
    directory = tmp_path / '.github/workflows'
    directory.mkdir(parents=True)
    pin = 'pip install pytest==9.9.9'
    item = {'env': {'EXAMPLE': pin}, 'run': 'echo owned'} if kind == 'environment' else {'run': '# ' + pin if kind == 'comment' else pin}
    (directory / 'owned.yml').write_text(json.dumps({'jobs': {'owned': {'steps': [item]}}}))
    monkeypatch.setitem(globals(), 'REPO', tmp_path)
    if accepted:
        test_workflow_pytest_installs_use_the_single_source_pin()
    else:
        with pytest.raises(AssertionError):
            test_workflow_pytest_installs_use_the_single_source_pin()


def test_manual_sweep_covers_every_repo_invariant_detector() -> None:
    """The on-demand sweep must cover the same detectors as the change gate."""
    import re

    def _live_detector_scripts(jobs) -> set[str]:
        scripts = set()
        for body in _job_run_scripts(jobs).values():
            scripts.update(re.findall(r'python3 (\.github/scripts/check_\w+\.py)', body))
        return scripts

    lint_jobs = _workflow(_read('.github/workflows/lint.yml'))['jobs']
    lint_scripts = _live_detector_scripts({'repo-invariants': lint_jobs['repo-invariants']})
    sweep_jobs = _workflow(_read('.github/workflows/miswiring-scan.yml'))['jobs']
    sweep_scripts = _live_detector_scripts(sweep_jobs)
    # Per-run artifact checks cannot be replayed against the repository
    # in an on-demand source sweep. Their report wiring has its own tests.
    artifact_checks = {".github/scripts/check_skip_budget.py"}
    lint_scripts -= artifact_checks
    sweep_scripts -= artifact_checks
    # The identifier-list heuristic is useful for manual review but cannot
    # distinguish a schema from a target API vocabulary. It is not a gate.
    advisory = ".github/scripts/check_vocab_lists.py"
    assert advisory not in lint_scripts
    assert advisory in sweep_scripts
    sweep_scripts.remove(advisory)
    assert lint_scripts, "repo-invariants step extraction went vacuous"
    missing = sorted(lint_scripts - sweep_scripts)
    extra = sorted(sweep_scripts - lint_scripts)
    assert not missing, (
        f"repo-invariant detector(s) with no manual-sweep step: "
        f"{missing} — their stale-baseline warn lanes only appear in "
        "change logs; add the step(s) to miswiring-scan.yml"
    )
    assert not extra, (
        f"manual-sweep step(s) running detectors lint's repo-invariants "
        f"job dropped: {extra} — remove or re-gate them"
    )





import re as _re

# Scheduled workflows whose cadence is documented in PR-gate prose
# (a bullet naming the cron) rather than a scheduled-table row —
# their schedule is a secondary re-run of a control whose primary
# documentation home is the gates list. Each row needs a rationale;
# liveness is asserted (the prose line must still carry the link AND
# a cadence word), so a stale row cannot outlive its bullet.
_SCHEDULED_CADENCE_PROSE_DOCUMENTED = {
    # "Code scanning" bullet: the weekly cron is a re-run of the
    # PR/push CodeQL control.
    "codeql.yml": "code-scanning bullet names the weekly cron",
}

_CADENCE_WORD_RE = _re.compile(
    r"\b(daily|weekly|monthly|nightly|cron)\b", _re.IGNORECASE
)


def test_scheduled_workflows_keep_a_cadence_documented_reference() -> None:
    """Every workflow with a ``schedule:`` trigger must hold a doc
    reference IN CADENCE CONTEXT — a scheduled-table row (a ``|``
    table line carrying its link and a cadence word), or an
    adjudicated prose bullet with the same content. The whole-doc
    substring gate above is vacuous against row-stripping for
    multiply-referenced workflows (tests.yml carries 15 references;
    deleting its scheduled-table row passed), so the row/cadence
    grain is pinned separately here.

    Grain bound, stated honestly: only the SCHEDULED reference is
    pinned to its context. A multiply-referenced workflow's
    non-cadence rows (hardening-practices table, PR-gate bullets)
    can still be stripped with this gate green — pinning every
    reference's row membership would freeze the doc's prose. The
    cadence-word match strips the workflow's own filename first so
    nightly*/weekly_* names cannot self-satisfy it.
    """
    doc = _read("docs/ci-controls.md")
    lines = doc.splitlines()
    offenders: list[str] = []
    checked = 0
    for wf in _workflow_files(REPO / ".github/workflows"):
        events = _workflow(wf.read_text(encoding="utf-8")).get('on', {})
        if not isinstance(events, dict) or 'schedule' not in events:
            continue
        assert isinstance(events['schedule'], list) and events['schedule'], wf.name
        checked += 1
        link = f"(../.github/workflows/{wf.name})"

        def _cadence_line(ln: str) -> bool:
            return link in ln and bool(
                _CADENCE_WORD_RE.search(ln.replace(wf.name, ""))
            )

        if wf.name in _SCHEDULED_CADENCE_PROSE_DOCUMENTED:
            if not any(
                _cadence_line(ln) for ln in lines
                if not ln.lstrip().startswith("|")
            ):
                offenders.append(
                    f"{wf.name}: prose-documented adjudication went "
                    "stale (no non-table doc line carries its link + "
                    "a cadence word)"
                )
            continue
        if not any(
            _cadence_line(ln) for ln in lines
            if ln.lstrip().startswith("|")
        ):
            offenders.append(
                f"{wf.name}: scheduled workflow without a scheduled-"
                "table row (a | table line carrying its link and its "
                "cadence)"
            )
    assert checked >= 10, (
        f"scheduled-workflow enumeration broke (found {checked})"
    )
    assert not offenders, (
        "scheduled workflows lost their cadence-context doc row:\n"
        + "\n".join(offenders)
    )




def test_ci_lint_job_installs_its_test_subject_tools() -> None:
    """ci-lint-tests is the only owner of suites whose SUBJECTS are
    pytest-xdist (the wall-budget worker gates importorskip it) and
    ruff (the contact-gate tier tests shell out to it). Without the
    installs those suites skipped in every lane forever — nightly
    deselects them and no other lane collects the dirs. Pins come from
    pyproject.toml via the grep idiom."""
    text = (REPO / ".github" / "workflows" / "tests.yml").read_text(
        encoding="utf-8"
    )
    job = text.split("\n  ci-lint-tests:\n", 1)[1].split("\n  python-unit", 1)[0]
    install = job.split("- name: Install CI test dependencies", 1)[1].split("- name: ", 1)[0]
    assert "ci_tool_requirement.py pytest" in install
    for pin in ("pytest-xdist==", "ruff=="):
        assert f"$(grep -oE '{pin}[0-9.]+' pyproject.toml)" in install, (
            f"ci-lint-tests must install {pin.rstrip('=')} via the "
            "pyproject grep idiom"
        )
    # The reason the installs exist — if these subject suites move out
    # of the lane, re-home the installs with them.
    assert 'importorskip("xdist")' in (
        REPO / ".github" / "tests" / "test_wall_budget_marker.py"
    ).read_text(encoding="utf-8")
    assert "ruff" in (
        REPO / ".github" / "tests" / "test_contact_gate_tiers.py"
    ).read_text(encoding="utf-8")

    # Keep one bounded file-grouped invocation, with its original complete
    # selection and report. Later census and release owners stay separate.
    import shlex
    parsed = _workflow(text)["jobs"]["ci-lint-tests"]
    assert parsed["timeout-minutes"] == "5"
    owners = [step for step in parsed["steps"] if step.get("id") == "ci_tests"]
    assert len(owners) == 1
    argv = shlex.split(owners[0]["run"].replace("\\\n", " "))
    assert argv == [
        "python", "-m", "pytest", ".github/tests", ".github/scripts/tests",
        "-n", "2", "--dist", "loadfile", "--no-loadscope-reorder",
        "--durations=20", "--ignore=.github/tests/test_redos_idiom_census.py",
        "--junitxml=$RUNNER_TEMP/ci-lint.xml",
    ]


def test_source_invariant_sweep_is_manual_with_per_change_coverage() -> None:
    sweep = _workflow(_read('.github/workflows/miswiring-scan.yml')).get('on')
    assert isinstance(sweep, dict) and set(sweep) == {'workflow_dispatch'}
    lint = _workflow(_read('.github/workflows/lint.yml')).get('on')
    assert isinstance(lint, dict)
    assert {'pull_request', 'push', 'merge_group', 'workflow_dispatch'} <= set(lint)
    for options in lint.values():
        assert isinstance(options, dict) or options == '', 'literal event configuration required'
        if isinstance(options, dict):
            assert not {'paths', 'paths-ignore'} & set(options)


@pytest.mark.parametrize('variant,accepted', [
    ('flow-jobs', True), ('later-job-decoy', True), ('run-env-decoy', False),
    ('missing-detector', False), ('extra-detector', False),
    ('missing-advisory', False), ('empty-blocking', False), ('comment-decoy', False),
])
def test_owned_manual_sweep_parity_reads_only_job_run_fields(tmp_path, monkeypatch, variant, accepted):
    import json
    directory = tmp_path / '.github/workflows'
    directory.mkdir(parents=True)
    lint_steps = [{'run': 'python3 .github/scripts/check_owned.py'}]
    sweep_steps = [{'run': 'python3 .github/scripts/check_owned.py'},
                   {'run': 'python3 .github/scripts/check_vocab_lists.py'}]
    lint = {'jobs': {'repo-invariants': {'steps': lint_steps}}}
    sweep = {'jobs': {'owned': {'steps': sweep_steps}}}
    if variant == 'later-job-decoy':
        lint['jobs']['unrelated'] = {'steps': [{'run': 'python3 .github/scripts/check_other.py'}]}
    elif variant == 'run-env-decoy':
        sweep_steps[0] = {'env': {'EXAMPLE': 'python3 .github/scripts/check_owned.py'}, 'run': 'echo owned'}
    elif variant == 'missing-detector':
        sweep_steps.pop(0)
    elif variant == 'extra-detector':
        sweep_steps.append({'run': 'python3 .github/scripts/check_other.py'})
    elif variant == 'missing-advisory':
        sweep_steps.pop()
    elif variant == 'empty-blocking':
        lint_steps.clear()
        sweep_steps.pop(0)
    elif variant == 'comment-decoy':
        sweep_steps[0]['run'] = '# python3 .github/scripts/check_owned.py'
    def render(source):
        text = 'jobs:\n'
        for name,job in source['jobs'].items():
            text += '  ' + name + ':\n    steps:\n'
            for item in job['steps']:
                text += '      - name: Owned source\n'
                for key,value in item.items():
                    if isinstance(value, dict):
                        text += '        ' + key + ':\n'
                        for name,literal in value.items():
                            text += '          ' + name + ': ' + literal + '\n'
                    else:
                        text += '        ' + key + ': |\n' + ''.join('          ' + line + '\n' for line in value.splitlines())
        return text
    for name,source in [('lint.yml', lint), ('miswiring-scan.yml', sweep)]:
        (directory / name).write_text(json.dumps(source) if variant == 'flow-jobs' else render(source))
    monkeypatch.setitem(globals(), 'REPO', tmp_path)
    if accepted:
        test_manual_sweep_covers_every_repo_invariant_detector()
    else:
        with pytest.raises((AssertionError, KeyError, ValueError)):
            test_manual_sweep_covers_every_repo_invariant_detector()


@pytest.mark.parametrize('variant,accepted', [
    ('flow-jobs', True), ('rule-env-example', True), ('command-env-decoy', False),
    ('inline-rule-select', False), ('tree-condition-env-decoy', False),
    ('needs-env-decoy', False), ('scheduled-sweep', False), ('filtered-lint', False),
])
def test_owned_lint_policy_reads_actual_jobs_and_events(tmp_path, monkeypatch, variant, accepted):
    import json
    lint = """name: owned lint
on:
  pull_request:
  push:
  merge_group:
  workflow_dispatch:
concurrency: owned
jobs:
  ruff-pr:
    if: github.event_name == 'pull_request' || github.event_name == 'merge_group'
    needs: [command-metadata]
    steps:
      - run: ruff check --output-format=github .
  ruff-tree:
    if: github.event_name == 'push' && needs.command-metadata.outputs.ruff_run == 'true'
    needs: [command-metadata]
    steps:
      - run: ruff check --output-format=github .
  command-metadata:
    steps: []
"""
    sweep = 'name: owned sweep\non:\n  workflow_dispatch:\nconcurrency: owned\njobs: {}\n'
    if variant == 'flow-jobs':
        lint = json.dumps(_WORKFLOW_SOURCE.load_mapping(lint))
        sweep = json.dumps(_WORKFLOW_SOURCE.load_mapping(sweep))
    elif variant == 'rule-env-example':
        lint = lint.replace('    steps:', '    env:\n      EXAMPLE: --select F\n    steps:')
    elif variant == 'command-env-decoy':
        lint = lint.replace('      - run: ruff check --output-format=github .',
                            '      - env:\n          EXAMPLE: ruff check --output-format=github .\n        run: echo owned')
    elif variant == 'inline-rule-select':
        lint = lint.replace('ruff check --output-format=github .', 'ruff check --output-format=github --select F .')
    elif variant == 'tree-condition-env-decoy':
        literal = "github.event_name == 'push' && needs.command-metadata.outputs.ruff_run == 'true'"
        lint = lint.replace('    if: ' + literal, '    if: false\n    env:\n      EXAMPLE: ' + literal)
    elif variant == 'needs-env-decoy':
        lint = lint.replace('    needs: [command-metadata]', '    env:\n      EXAMPLE: "needs: [command-metadata]"')
    elif variant == 'scheduled-sweep':
        sweep = sweep.replace('  workflow_dispatch:', "  schedule:\n    - cron: '0 0 * * *'\n  workflow_dispatch:")
    elif variant == 'filtered-lint':
        lint = lint.replace('  push:', '  push:\n    paths: [owned/**]')
    directory = tmp_path / '.github/workflows'
    directory.mkdir(parents=True)
    (directory / 'lint.yml').write_text(lint)
    (directory / 'miswiring-scan.yml').write_text(sweep)
    monkeypatch.setitem(globals(), 'REPO', tmp_path)
    def verify_fields():
        test_lint_workflow_uses_ruff_config_instead_of_inline_rule_flags()
        test_ruff_tree_owns_main_pushes_and_pr_lint_owns_proposals()
        test_source_invariant_sweep_is_manual_with_per_change_coverage()
    if accepted:
        verify_fields()
    else:
        with pytest.raises((AssertionError, KeyError, ValueError)):
            verify_fields()

