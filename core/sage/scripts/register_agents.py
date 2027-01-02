#!/usr/bin/env python3
"""
Register RAPTOR agents on the SAGE network.

Each agent gets a registered identity and role definition stored
as consensus-validated fact memories in the raptor-agents domain.

Usage:
    python3 core/sage/scripts/register_agents.py [--sage-url http://localhost:8090] [--dry-run] [--force]

Requires:
    pip install sage-agent-sdk
"""

import argparse
import asyncio
import os
import sys

if not __package__:
    # Script mode (python3 core/sage/scripts/register_agents.py): the
    # repo root must come from RAPTOR_DIR — the path-safety rule
    # forbids deriving it from __file__ (a namespace-shadowed checkout
    # would import a foreign tree). Package imports need no path setup.
    if "RAPTOR_DIR" not in os.environ:
        sys.exit(
            "RAPTOR_DIR is not set — run via libexec/raptor-sage-setup, "
            "or export RAPTOR_DIR=<repo root> first"
        )
    sys.path.insert(0, os.environ["RAPTOR_DIR"])

# Import errors are deferred to main() so the module stays import-safe
# (test collection must never die on a missing optional dependency).
_SAGE_SDK_IMPORT_ERROR: ImportError | None = None
try:
    import httpx
    from sage_sdk.async_client import AsyncSageClient
    from sage_sdk.auth import AgentIdentity
    from sage_sdk.exceptions import SageError
    from sage_sdk.models import MemoryType
except ImportError as _exc:
    _SAGE_SDK_IMPORT_ERROR = _exc
    httpx = AsyncSageClient = AgentIdentity = SageError = MemoryType = None  # type: ignore[assignment]

from core.sage.scripts._common import async_memory_exists
from core.security.log_sanitisation import escape_nonprintable as _escape_nonprintable

# Parallelism cap for SAGE proposes. CometBFT batches concurrent txs into
# the same block, so N sequential rounds collapse to ~1-2 blocks wall time.
# 8 is conservative enough for 2-core laptops, aggressive enough to matter.
_PROPOSE_CONCURRENCY = 8


# ─────────────────────────────────────────────────────────────────────────────
# Agent definitions
# ─────────────────────────────────────────────────────────────────────────────

RAPTOR_AGENTS = [
    {
        "name": "raptor-crash-analysis",
        "role": "Crash Analysis Orchestrator",
        "description": (
            "Orchestrates crash root-cause analysis for C/C++ security bugs. "
            "Fetches bug reports, clones repos, reproduces crashes, dispatches "
            "sub-agents for tracing and coverage analysis."
        ),
        "domains": ["raptor-crashes", "raptor-findings"],
        "capabilities": [
            "bug report fetching", "crash reproduction",
            "rr recording", "sub-agent orchestration",
        ],
    },
    {
        "name": "raptor-crash-analyzer",
        "role": "Crash Root-Cause Analyst",
        "description": (
            "Performs deep root-cause analysis of crashes using rr recordings, "
            "function traces, and coverage data. Tracks pointer chains from "
            "allocation to crash point."
        ),
        "domains": ["raptor-crashes"],
        "capabilities": [
            "rr trace analysis", "pointer chain tracking",
            "assembly analysis", "memory access validation",
        ],
    },
    {
        "name": "raptor-crash-checker",
        "role": "Crash Analysis Validator",
        "description": (
            "Validates crash analysis reports by mechanically checking format "
            "and verifying all claims against empirical data (RR traces, "
            "coverage data, code). Writes rebuttals for rejected analyses."
        ),
        "domains": ["raptor-crashes"],
        "capabilities": [
            "format validation", "claim verification",
            "empirical data checking", "rebuttal generation",
        ],
    },
    {
        "name": "raptor-coverage-analyzer",
        "role": "Code Coverage Generator",
        "description": (
            "Generates gcov coverage data for C/C++ projects to track which "
            "code paths execute during a crash. Rebuilds with coverage flags "
            "and validates results."
        ),
        "domains": ["raptor-crashes"],
        "capabilities": [
            "gcov instrumentation", "coverage report generation",
            "path validation",
        ],
    },
    {
        "name": "raptor-function-tracer",
        "role": "Function Trace Generator",
        "description": (
            "Generates function-level execution traces using "
            "-finstrument-functions instrumentation. Converts traces to "
            "Perfetto JSON format for visualization."
        ),
        "domains": ["raptor-crashes"],
        "capabilities": [
            "function instrumentation", "trace generation",
            "Perfetto conversion",
        ],
    },
    {
        "name": "raptor-exploitability-validator",
        "role": "Exploitability Validator",
        "description": (
            "Multi-stage pipeline that validates vulnerability findings are "
            "real, reachable, and exploitable. Runs 7 phases from inventory "
            "through feasibility analysis to reporting."
        ),
        "domains": ["raptor-exploits", "raptor-findings"],
        "capabilities": [
            "vulnerability validation", "binary analysis",
            "exploit feasibility assessment", "multi-stage pipeline",
        ],
    },
    {
        "name": "raptor-offsec-specialist",
        "role": "Offensive Security Researcher",
        "description": (
            "Comprehensive offensive security operations including vulnerability "
            "research, penetration testing, exploit development, and security "
            "code review."
        ),
        "domains": ["raptor-exploits", "raptor-findings"],
        "capabilities": [
            "web testing", "network pentesting", "binary exploitation",
            "fuzzing", "exploit PoC creation",
        ],
    },
    {
        "name": "raptor-oss-evidence-verifier",
        "role": "Evidence Integrity Verifier",
        "description": (
            "Verifies forensic evidence against original sources (GH Archive, "
            "GitHub API, Wayback Machine, git) to ensure integrity and prevent "
            "tainted evidence."
        ),
        "domains": ["raptor-forensics"],
        "capabilities": [
            "evidence verification", "BigQuery re-query",
            "GitHub API validation", "Wayback confirmation",
        ],
    },
    {
        "name": "raptor-oss-hypothesis-checker",
        "role": "Hypothesis Validator",
        "description": (
            "Rigorously validates forensic hypotheses ensuring all claims are "
            "supported by verified evidence with proper citations. Checks "
            "timeline consistency and attribution sufficiency."
        ),
        "domains": ["raptor-forensics"],
        "capabilities": [
            "hypothesis validation", "citation verification",
            "timeline analysis", "attribution assessment",
        ],
    },
    {
        "name": "raptor-oss-hypothesis-former",
        "role": "Hypothesis Formation Analyst",
        "description": (
            "Analyzes collected forensic evidence to form evidence-backed "
            "hypotheses about security incidents. Answers research questions "
            "about timeline, attribution, intent, and impact."
        ),
        "domains": ["raptor-forensics"],
        "capabilities": [
            "evidence analysis", "hypothesis formation",
            "research question answering", "evidence gap identification",
        ],
    },
    {
        "name": "raptor-oss-gh-archive",
        "role": "GH Archive Investigator",
        "description": (
            "Queries GitHub Archive via BigQuery for tamper-proof forensic "
            "evidence of GitHub events (pushes, PRs, issues). Handles "
            "force-push recovery and multi-table queries."
        ),
        "domains": ["raptor-forensics"],
        "capabilities": [
            "BigQuery queries", "GH Archive analysis",
            "force-push recovery", "event timeline reconstruction",
        ],
    },
    {
        "name": "raptor-oss-github",
        "role": "GitHub API Investigator",
        "description": (
            "Collects forensic evidence from live GitHub API including "
            "repository state, commits, and recovery of deleted commits "
            "via direct SHA access."
        ),
        "domains": ["raptor-forensics"],
        "capabilities": [
            "GitHub API queries", "commit recovery",
            "PR/issue analysis", "rate limit management",
        ],
    },
    {
        "name": "raptor-oss-ioc-extractor",
        "role": "IOC Extractor",
        "description": (
            "Extracts Indicators of Compromise from vendor security reports — "
            "commit SHAs, usernames, repos, domains, IPs, file paths, and "
            "other forensic artifacts."
        ),
        "domains": ["raptor-forensics"],
        "capabilities": [
            "IOC extraction", "vendor report parsing",
            "artifact identification",
        ],
    },
    {
        "name": "raptor-oss-local-git",
        "role": "Local Git Forensics Analyst",
        "description": (
            "Performs forensic analysis on cloned git repositories — finds "
            "dangling commits, analyzes reflogs, detects author/committer "
            "mismatches and forgery."
        ),
        "domains": ["raptor-forensics"],
        "capabilities": [
            "dangling commit recovery", "reflog analysis",
            "forgery detection", "git fsck",
        ],
    },
    {
        "name": "raptor-oss-wayback",
        "role": "Wayback Machine Recovery Specialist",
        "description": (
            "Recovers deleted GitHub content via Wayback Machine for repos, "
            "issues, and PRs no longer accessible through normal channels."
        ),
        "domains": ["raptor-forensics"],
        "capabilities": [
            "Wayback CDX API", "archived snapshot recovery",
            "deleted content retrieval",
        ],
    },
    {
        "name": "raptor-oss-report-generator",
        "role": "Forensic Report Generator",
        "description": (
            "Generates comprehensive forensic investigation reports from "
            "confirmed hypotheses and verified evidence. Produces timeline, "
            "attribution, intent, impact analysis, and IOCs."
        ),
        "domains": ["raptor-forensics", "raptor-reports"],
        "capabilities": [
            "report generation", "timeline synthesis",
            "attribution summary", "IOC compilation",
        ],
    },
]


# ─────────────────────────────────────────────────────────────────────────────
# Registration
# ─────────────────────────────────────────────────────────────────────────────

async def _register_one(
    client: AsyncSageClient,
    agent: dict,
    force: bool,
    sem: asyncio.Semaphore,
) -> tuple[str, str]:
    """Propose an agent's role + xref memories. Returns (name, status).

    status ∈ {"stored", "skipped", "partial", "force-restored",
    "failed: <err>"}. Skipped when both memories are already present
    in SAGE and --force isn't set; "partial" when exactly one half was
    already present and only the missing half was proposed;
    "force-restored" when --force rewrote entries regardless of
    presence.
    """
    async with sem:
        name = agent["name"]
        caps = ", ".join(agent["capabilities"])
        domains = ", ".join(agent["domains"])
        primary_domain = agent["domains"][0]
        role_tag = f"agent:{name}"
        xref_tag = f"agent-xref:{name}"

        try:
            # Check each memory independently so a previous partial failure
            # (e.g. role stored, xref crashed) re-proposes only the missing
            # half rather than duplicating what already landed.
            if force:
                role_exists = xref_exists = False
            else:
                role_exists = await async_memory_exists(client, "raptor-agents", role_tag)
                xref_exists = await async_memory_exists(client, primary_domain, xref_tag)

            if role_exists and xref_exists:
                return (name, "skipped")

            if not role_exists:
                role_content = (
                    f"RAPTOR agent: {name}. "
                    f"Role: {agent['role']}. "
                    f"Description: {agent['description']} "
                    f"Domains: {domains}. "
                    f"Capabilities: {caps}."
                )
                role_embedding = await client.embed(role_content)
                await client.propose(
                    content=role_content,
                    memory_type=MemoryType.fact,
                    domain_tag="raptor-agents",
                    confidence=0.95,
                    embedding=role_embedding,
                    tags=[role_tag],
                )

            if not xref_exists:
                xref_content = (
                    f"Agent {name} ({agent['role']}) operates in this domain. "
                    f"Capabilities: {caps}."
                )
                xref_embedding = await client.embed(xref_content)
                await client.propose(
                    content=xref_content,
                    memory_type=MemoryType.fact,
                    domain_tag=primary_domain,
                    confidence=0.90,
                    embedding=xref_embedding,
                    tags=[xref_tag],
                )

            # Status differentiates force-mode from cold-stores. With
            # `--force`, role_exists / xref_exists were stomped to False
            # above so the cold-store path always runs; pre-fix this
            # came back as "stored" indistinguishable from a real first
            # registration. Operators rerunning `--force` after an
            # incident review need to see "this was already there, I
            # just rewrote it" vs "this was net-new" — masking the
            # difference made the success log useless for confirming
            # whether the registry was actually missing entries.
            if force:
                return (name, "force-restored")
            if role_exists or xref_exists:
                return (name, "partial")  # one half was already present
            return (name, "stored")
        except Exception as e:  # noqa: BLE001 — per-agent worker: any failure becomes a classified result in the summary; the batch must finish
            return (name, f"failed: {e}")


async def register_agents(sage_url: str, dry_run: bool = False, force: bool = False) -> None:
    """Register all RAPTOR agents on the SAGE network."""

    print("=" * 60)
    print("RAPTOR Agent Registration for SAGE")
    print(f"Agents: {len(RAPTOR_AGENTS)}")
    if force:
        print("Mode: --force (re-propose even if memories already exist)")
    print("=" * 60)
    print()

    if dry_run:
        for i, agent in enumerate(RAPTOR_AGENTS, 1):
            caps = ", ".join(agent["capabilities"])
            domains = ", ".join(agent["domains"])
            print(f"[{i}/{len(RAPTOR_AGENTS)}] {agent['name']}")
            print(f"  Role: {agent['role']}")
            print(f"  Domains: {domains}")
            print(f"  Capabilities: {caps}")
            print(f"  {agent['description'][:100]}...")
            print()
        return

    # Connect to SAGE. Loopback proxy exemption for standalone runs —
    # raptor-sage-setup exports it for its children, but this script is
    # also documented for direct invocation.
    from core.sage.config import ensure_loopback_no_proxy
    ensure_loopback_no_proxy()
    print(f"Connecting to SAGE at {sage_url}...")
    # Owner-only key provisioning: the SDK persists the Ed25519 seed
    # with a plain open(path, "wb"), inheriting the process umask —
    # and this install-time script runs BEFORE any clamped call site,
    # which is exactly how deployed keys ended up group-readable.
    # Clamp the umask across creation (no write-then-chmod window),
    # then harden for keys that already existed.
    import os as _os
    from core.sage.client import harden_identity_key_perms
    _old_umask = _os.umask(0o077)
    try:
        identity = AgentIdentity.default()
    finally:
        _os.umask(_old_umask)
    harden_identity_key_perms()
    client = AsyncSageClient(
        base_url=sage_url,
        identity=identity,
        timeout=30.0,
    )

    # Register the registrar agent first
    try:
        # AgentRegistration.on_chain_height (int64) was renamed from
        # `registered_at` in SAGE 6.6.0 to fix a 3-way type mismatch
        # (Go int64 vs OpenAPI date-time string vs SDK `str | None`).
        # Still the field name as of SAGE 11.9.2 (AgentRegistration
        # exposes on_chain_height — docs/reference/python-sdk.md).
        # Surface it so a grep for "raptor-registrar" in debug logs
        # confirms the registration actually landed on-chain.
        reg = await client.register_agent("raptor-registrar")
        height = getattr(reg, "on_chain_height", None)
        print(f"Registered as raptor-registrar (on-chain height {height})\n")
    except (OSError, ValueError, KeyError, httpx.HTTPError, SageError) as e:
        # Already-registered / transport errors are informational only.
        print(f"Registration note: {e}\n")

    # Warm the ollama embedding sidecar so the first real embed below
    # doesn't pay cold-model-load latency. Best-effort; ollama may not be
    # reachable on some setups and that's fine — the first actual embed
    # will cold-start normally. (Does NOT touch CometBFT consensus —
    # /v1/embed is a local ollama roundtrip, nothing on-chain.)
    try:
        await client.embed("wake")
    except (OSError, ValueError, KeyError, httpx.HTTPError, SageError) as e:
        # Transport / sidecar-response failures only; a TypeError from
        # a drifted SDK call signature must propagate.
        print(f"Embedding warm-up skipped ({type(e).__name__}): first embed will cold-start.")

    sem = asyncio.Semaphore(_PROPOSE_CONCURRENCY)
    # `return_exceptions=True` for batch robustness — see seed_sage's
    # equivalent fix for the rationale. A single _register_one failure
    # used to abort the rest, leaving the operator with a half-
    # registered set and no visibility into which agents made it.
    raw_results = await asyncio.gather(
        *(_register_one(client, agent, force, sem) for agent in RAPTOR_AGENTS),
        return_exceptions=True,
    )
    results = []
    for agent, r in zip(RAPTOR_AGENTS, raw_results, strict=True):
        if isinstance(r, BaseException):
            if isinstance(agent, dict):
                name = agent.get("name", str(agent))
            else:
                name = getattr(agent, "name", str(agent))
            results.append((name, f"failed: {type(r).__name__}: {r}"))
        else:
            results.append(r)

    stored = sum(1 for _, status in results if status == "stored")
    force_restored = sum(1 for _, status in results if status == "force-restored")
    partial = sum(1 for _, status in results if status == "partial")
    skipped = sum(1 for _, status in results if status == "skipped")
    failed = [(name, status) for name, status in results if status.startswith("failed")]

    # Escape non-printable bytes in `name` and `status` before
    # printing — both fields can carry agent-supplied content
    # (agent name from RAPTOR_AGENTS metadata, status text from
    # the SAGE SDK exception's `str(e)`). Pre-fix a hostile or
    # corrupted entry with embedded ANSI escape sequences could
    # overwrite the operator's terminal display ("smuggle a
    # successful-looking line over a real failure"). The terminal-
    # safe form keeps the output reviewable without escaping
    # surprises.
    def safe_name(s):
        return _escape_nonprintable(str(s))

    for name, status in results:
        n = safe_name(name)
        s = safe_name(status)
        if status == "stored":
            print(f"  stored:         {n}")
        elif status == "force-restored":
            print(f"  force-restored: {n} (re-proposed under --force)")
        elif status == "partial":
            print(f"  partial:        {n} (filled in missing half from a prior partial run)")
        elif status == "skipped":
            print(f"  skipped:        {n} (already registered)")
        else:
            print(f"  {s.upper()}: {n}")

    print()
    print("=" * 60)
    print(
        f"Stored: {stored}/{len(RAPTOR_AGENTS)}  "
        f"Force-restored: {force_restored}  "
        f"Partial: {partial}  Skipped: {skipped}  Failed: {len(failed)}"
    )
    print("=" * 60)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Register RAPTOR agents on the SAGE network"
    )
    parser.add_argument(
        "--sage-url",
        default="http://localhost:8090",
        help="SAGE API URL (default: http://localhost:8090)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print agent definitions without registering",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Re-propose even if the agent's memories are already present in SAGE",
    )
    args = parser.parse_args()

    # Checked after parse_args so `--help` works without the optional
    # SDK; the deferred import error gates work, not usage. stderr so
    # callers capturing streams see the failure where they look for it.
    if _SAGE_SDK_IMPORT_ERROR is not None:
        print("ERROR: sage-agent-sdk not installed.", file=sys.stderr)
        print("  pip install sage-agent-sdk", file=sys.stderr)
        sys.exit(1)

    asyncio.run(register_agents(args.sage_url, args.dry_run, args.force))


if __name__ == "__main__":
    from core.startup import air_gap
    air_gap.at_start()
    main()
