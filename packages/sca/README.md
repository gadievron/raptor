# `packages/sca` — Software Composition Analysis

Mechanical dependency-vulnerability scanner. Walks a project's manifests,
resolves dependencies (including transitives via cascade), queries OSV /
KEV / EPSS for known vulnerabilities, runs supply-chain heuristics
(typosquat, slopsquat / LLM-hallucinated-name bait, install hooks,
low-bus-factor, orphan-commit deps, payload-size anomalies,
workflow-signing posture, branch-protection posture), and emits
findings as markdown / SARIF / CycloneDX SBOM / SPDX SBOM.

The user-facing CLI is `bin/raptor-sca`. This README covers the
behaviour: what it scans, what it produces, and what flags adjust.

---

## Common workflows

```sh
# Scan a project, emit findings.json + report.md + SBOM under ./out/
raptor-sca /path/to/project

# Scan with a CI gate (exit 1 if any high-severity or KEV-listed CVE)
raptor-sca /path/to/project --fail-on-severity high --fail-on-kev

# Plan upgrades for vulnerable deps (read-only)
raptor-sca fix /path/to/project

# Apply the upgrade plan in-place
raptor-sca fix /path/to/project --apply --allow-major

# Pre-install safety verdict for a specific package
raptor-sca check PyPI django 4.2.10

# Inspect SBOM licence/notice evidence offline
raptor-sca sbom inspect sbom.cdx.json --out inventory

# Compare inventories and export retained original notices
raptor-sca sbom diff old/inventory.json new/inventory.json
raptor-sca sbom notices container-sbom.zip --out collected-notices
raptor-sca sbom why sbom.cdx.json example
raptor-sca sbom plan scan/sbom.cdx.json --findings scan/findings.json --out upgrade-plan
raptor-sca sbom verify-plan upgrade-plan/upgrade-plan.json rebuilt/sbom.cdx.json --findings rebuilt/findings.json
raptor-sca sbom collect --syft syft.json --oci-layout image-layout --out evidence

# Compare two findings.json files (CI baseline vs current)
raptor-sca diff baseline.json current.json
```

---

## SBOM inventory workflows

`raptor-sca sbom inspect` reads CycloneDX 1.5 / SPDX 2.3 JSON, RAPTOR evidence
bundles and saved inventory snapshots. It provides declaration/notice coverage,
supplied dependency relationships and available ownership/source evidence.
JSON snapshots retain complete package/source/subject projections and identify any selection; CSV
exports contain the selected records. `sbom diff` compares inventories without
collapsing ambiguous occurrences. `sbom notices` exports original bytes and
provenance to a new directory. These operations work offline; notice-text
updates are informational and missing evidence remains explicit.
See [SBOM inventory workflows](../../docs/sca.md#inspecting-sbom-inventories-and-collected-notices)
and `raptor-sca sbom --help`.

For scan profiles, completion coverage, streamed exports and the full
SBOM → upgrade → rebuild → verification workflow, see
[the SCA guide](../../docs/sca.md#choose-a-scan).
Use `sbom stats` for offline licence/notice/ecosystem distributions, including
separate GPL versions and compound expressions.

## Scan stages

The mechanical pipeline runs eight stages in order, each cancellable
with a `--no-*` flag:

| Stage | Default | Disable with | What it does |
|---|---|---|---|
| Discovery | on | — | Walk the project tree finding manifests + lockfiles |
| Parsing | on | — | Parse each manifest to a deduplicated dep list |
| Inline-installs | on | `--no-inline-installs` | Extract pip/apt/yum/dnf/apk install commands from Dockerfiles + devcontainer + shell + GHA workflows |
| Image-source scanning | on | `--no-image-scanning` | Fetch base-image SBOMs from OCI registries (Dockerfile FROM, compose `image:`, k8s `spec.containers[*].image`, GitLab CI `image:`) |
| Transitive resolution | on | `--no-resolve-transitive` | Run native resolvers (`pip-compile`, `npm install --package-lock-only`, `cargo update` in a temp copy, etc.) for manifests without lockfiles |
| OSV + KEV + EPSS | on | `--no-kev` / `--no-epss` | Query OSV.dev for advisories, CISA KEV for in-the-wild exploitation, FIRST.org for EPSS scores |
| Reachability | on | `--no-reachability` | Module-level + function-level: is the vulnerable code path imported / called? |
| Supply-chain heuristics | on | `--no-supply-chain` | Typosquat similarity, slopsquat (LLM-hallucinated-name shape), install-hook content review, low-bus-factor, recent-publish, maintainer-change, orphan-commit dep refs, payload-size spikes, workflow-signing posture, branch-protection posture, sentinel-package match |

LLM behavioural review and LLM triage are on by default (disable with
`--skip-review` / `--skip-triage`); the other LLM-driven stages
(maintainer review, slopsquat auditing, inline-install review, impact
analysis) are off unless explicitly enabled. The umbrella switch is
`--no-llm` (forces all off).

---

## Output files

A successful scan writes the following to `--out`:

| File | Format | Consumer |
|---|---|---|
| `findings.json` | JSON list of finding rows | Programmatic consumers (other RAPTOR tools, downstream CI). Canonical schema. |
| `report.md` | Markdown | Humans. Severity-sorted, KEV-flagged, dedup-grouped. |
| `report.html` | HTML | CI artefact uploads / compliance attachments. Enable with `--html`. |
| `sbom.cdx.json` | CycloneDX 1.5 + VEX | Dependency-Track, OWASP CycloneDX CLI, GitHub dependency review. |
| `sbom.spdx.json` | SPDX 2.3 | Operators that need SPDX over CycloneDX. Enable with `--spdx`; always preserves the full document for SPDX input. |
| `findings.sarif` | SARIF 2.1.0 | GitHub code-scanning, GitLab SAST, Sonar, etc. Suppressed findings emit a `suppressions` block. |
| `coverage-sca.json` | JSON | RAPTOR coverage layer (which files were examined). |

The `findings.json` schema is canonical for vulnerability and policy findings.
Standalone SBOM inspection uses versioned inventory/comparison JSON instead;
those records describe supplied inventory and evidence, not new vulnerability findings.

---

## Finding categories

| Category | `vuln_type` prefix | Source |
|---|---|---|
| Vulnerable dependency | `sca:vulnerable_dependency` | OSV.dev (with KEV / EPSS / GH-PoC enrichment) |
| Hygiene | `sca:hygiene:<kind>` | RAPTOR-internal heuristics (lockfile drift, pin too loose, unpinned, missing lockfile, dep declared in wrong scope, etc.) |
| Supply-chain | `sca:supply_chain:<kind>` | RAPTOR-internal heuristics (typosquat, slopsquat, install-hook risky, sentinel package match, low-bus-factor, version_publish age, orphan-commit deps, payload-size spike, workflow-signing posture, branch-protection posture, etc.) |
| License | `sca:license:<kind>` | License-policy violations (`license_restricted`, `license_mismatch`, etc.) |

Each finding row carries a `severity` (`info` / `low` / `medium` /
`high` / `critical`), a `description`, and a category-specific
`sca` block with the dep + advisory metadata.

---

## Ecosystems

OSV-queryable: PyPI, npm, Maven, Cargo (translated to `crates.io`
at the OSV boundary), Go, RubyGems, NuGet, Packagist.

C/C++ via vcpkg + ConanCenter; falls back to OSS-Fuzz when those
return no advisories. `.gitmodules` rows surface in the SBOM but
aren't OSV-queryable.

Inline-installs emit deps tagged `Debian` / `Red Hat` / `Alpine` /
`Homebrew` / `GitHub Actions` per the install-command surface
(only OSV-queryable for the subset OSV indexes; others appear in
the SBOM only).

### Manifest formats — modern coverage

Beyond the conventional one-file-per-project shapes
(`requirements.txt`, `package.json`, `Cargo.toml`, `pom.xml`,
`go.mod`, `Gemfile`, `composer.json`, etc.), the parsers handle
the modern centralised-version layouts that broke earlier
SCA tooling:

- **NuGet Central Package Management** —
  `Directory.Packages.props` + per-csproj versionless
  `<PackageReference>` entries are resolved via the hierarchical
  walk-up; `VersionOverride` and `GlobalPackageReference` shapes
  carry source-origin attribution for the bumper. `.sln`-referenced
  csproj files are pulled in from sibling subtrees the rglob walk
  doesn't reach.
- **MSBuild `Directory.Build.props`** inheritance — PackageReference
  rows declared higher in the tree resolve correctly into csproj
  files that don't redeclare them.
- **Gradle version catalogs** —
  `gradle/libs.versions.toml` is read for both `version.ref`
  accessors and inline shorthand; the `gradle_dsl` parser
  resolves `libs.foo.bar` references in `build.gradle.kts`.
  Plugins via `[plugins]` table emit as Maven coordinates
  (`<plugin_id>.gradle.plugin` marker artifact pattern).
- **Bumper rewriters** cover every read-side surface above —
  `raptor-sca bump` writes `Directory.Packages.props`
  `<PackageVersion>` updates, csproj `VersionOverride` /
  inline-version updates, and `libs.versions.toml` `[versions]`
  / inline-library / plugin updates, all atomic + mode-preserving.

### Risk-scoring coverage caveats

Findings are ranked by a calibrated risk score combining
KEV / EPSS / Exploit-DB / Metasploit / OSV-EVIDENCE / CISA
Vulnrichment (SSVC) signals. Per the 2026-05-22 validation
snapshot:

- **All 8 ecosystems pass the per-eco Spearman-ρ threshold**
  of 0.4. Global ρ across the 4,462-finding corpus is 0.634
  (post the 2026-05-22 ρ-aware refit); top-20 precision is
  saturated at 1.000.
- The 2026-05 CISA Vulnrichment SSVC integration filled the
  prior cold-start gap on **Cargo / NuGet / Packagist** —
  those ecosystems now carry SSVC-derived exploitation
  signals where their CVEs lacked KEV / EDB / MSF coverage.
  Per-eco ρ on those three: Cargo 0.667, NuGet 0.586,
  Packagist 0.554.

Within those numbers, ρ ~0.6 means "a randomly picked
exploited finding ranks higher than a randomly picked non-
exploited one ~80% of the time" — meaningfully better than
chance, but not "we know what we're doing." Treat top-of-list
ranking as reliable; treat deep-list ranking as advisory.
The risk score is one signal among many in each finding's
JSON output; operators can sort by any other field.

**C/C++ coverage** depends on OSV's `OSS-Fuzz` ecosystem
which indexes ~700 widely-used projects (curl / openssl /
libpng / sqlite / ffmpeg / …). Long-tail enterprise
libraries or less-popular projects may return no advisories
even when CVEs exist for them upstream. Direct GHSA-API
querying for C/C++ is on the post-release backlog — pull
forward when this gap bites.

**NVD CPE matching is not implemented** and is unlikely to
be — CPE's noise structurally outweighs its coverage gains
for the use cases SCA targets. If you need
deep-enterprise-CVE coverage that GHSA + OSS-Fuzz can't
satisfy, a different tool is the right answer.

---

## Fix mode

`raptor-sca fix <target>` reads a recent `findings.json` (or runs
the analyse pipeline first) and emits a `proposed/` directory of
manifest rewrites that bump every vulnerable dependency to the
smallest fix version above the installed one. Default is plan-only;
`--apply` writes in-place.

```sh
raptor-sca fix /path                  # Show the plan
raptor-sca fix /path --apply          # Apply rewrites
raptor-sca fix /path --apply --allow-major  # Allow major-version bumps
raptor-sca fix /path --cve-only --fix=GHSA-xxx-yyy --apply  # Restrict to one advisory
raptor-sca fix /path --cve-only --pin-only  # Skip wildcards / caret / range entries
raptor-sca fix /path --cve-only --validate-against=their-pr-manifest.txt  # Check Dependabot's plan
```

`--fix`, `--pin-only`, `--validate-against`, and `--format` belong to
the CVE-remediation backend, selected with `--cve-only` (or
`--findings`); without it, `fix` runs the dependency optimiser, whose
parser does not accept them.

Manifests the rewriter can't safely modify (Maven properties,
computed npm specifiers, etc.) get logged + skipped rather than
mangled.

---

## Caching

OSV / KEV / EPSS / OCI / registry-metadata responses are cached
under `~/.raptor/cache/sca/`. Default TTLs:

| Source | TTL | Why |
|---|---|---|
| OCI per-digest SBOM | forever | Digest is content-addressed |
| OCI tag → digest mapping | forever | Resolved digest is immutable |
| PyPI per-version `requires_dist` | forever | PyPI forbids re-publishing |
| OSV / KEV / EPSS | 24 h | New CVEs / exploitations land daily |
| Registry per-package version lists | 24 h | New versions publish |
| Failed manifest fetches (negative cache) | 1 h | Long enough to amortise across one CI sweep |

Force fresh client lookups with `--no-cache`. Reclaim disk space with
`raptor-sca clean-cache`; preview with `--dry-run`. Online scans also
perform periodic cleanup using the `tuning.json` disk budgets
`sca_cache_max_mb` (2048 MiB) and `sca_stress_cache_max_mb` (512 MiB).
The overall budget includes stress checkouts. Setting `sca_cache_max_mb`
to zero disables automatic cleanup; a zero stress budget removes all idle
stress checkouts. Cleanup removes ordinary entries older than 30 days and
whole stress projects older than seven days, then expired/oldest-used data
when over budget, targeting 80% of the limit. These are soft budgets checked
at most once per ten minutes after scans; active scans can exceed them.
Active scan data, fingerprint baselines, and SQLite databases are protected;
the latter two are outside the disposable budget. Offline scans do not
trigger cleanup. Manual `--max-size-mb 0` disables overall size pruning;
age and stress retention still apply. Use `--max-age`, `--stress-max-age`,
`--max-size-mb`, and `--stress-max-size-mb` to override cleanup defaults.

---

## CI integration

```sh
raptor-sca <target> --fail-on-severity high --fail-on-kev
```

Exit codes: `0` = below threshold, `1` = above threshold (build
fail), `2` = invalid args, `3` = internal error.

For pre-commit / PR-comment workflows see `raptor-sca fix --cve-only --format=pr-comment`.

---

## Sandbox + egress

`raptor-sca` reads the project with your own rights. `/agentic` and
`python3 packages/sca/agent.py --repo DIR --out DIR --sandbox full` read it in
a sandboxed child instead. That child can read the project and a few named
files, and write only the output folder, RAPTOR's cache and its logs. It gets
no model keys and no Docker logins, so LLM review and triage are off and
private images are read anonymously; the first lines and the summary say what
was left out. The launching process itself reads only the image names in
container and CI files, to know which registries to allow. If the sandbox
cannot start, nothing is scanned and the exit
code is 3. A profile without file limits (`network-only`) uses `full`;
`--sandbox none` and `--no-sandbox` mean no sandbox.

When invoked under `core.sandbox.run`, all egress flows through
the in-process proxy with `SCA_ALLOWED_HOSTS` as the hostname
allowlist (registries + vuln feeds + archive CDNs). Resolver
subprocesses (`pip-compile`, `npm`, `cargo`, etc.) get per-tool
allowlists from `packages/sca/resolvers/_proxy_hosts.py` —
operators on private mirrors override via
`~/.config/raptor/sca-proxy-hosts.json`.

The egress proxy is deny-by-default — a tool reaching off-allowlist
fails with a clear error. Operators discover gaps and update the
override config.

A project's `[tool.pip-tools]` settings are used for the options that
shape the result, such as extras, constraints and the resolver. An index
must be on an https host from this allowlist, otherwise the resolution
stops and names the host. `pip-args`, `python-executable`, certificates
and trusted hosts are not used; RAPTOR names such settings in its log.

---

## What raptor-sca does NOT do (by design)

- **No mass remediation across many projects** — `fix` is per-target.
- **No SaaS dependency.** Everything runs locally; no telemetry.
- **No pretend-confidence on transitives the resolver couldn't compute.**
  When a project lacks a lockfile and the resolver fails (network
  restricted, toolchain absent), transitives are listed with
  `confidence=low` and the operator decides.
- **No silent network calls in `--offline` mode.** OSV / KEV /
  EPSS / registry calls all skip; only cached data flows.
- **No mutation under `--apply` if the rewriter can't safely apply.**
  Skipped entries are logged with reasons.

---

## Where to look in the code

| Subsystem | File |
|---|---|
| CLI dispatch | `cli.py` |
| Pipeline orchestrator | `pipeline.py` |
| Discovery + parser dispatch | `discovery.py`, `parsers/` |
| OSV / KEV / EPSS clients | `osv.py` (KEV/EPSS live in `core/cve/`) |
| Native resolver wrappers | `resolvers/` |
| Reachability tiers | `reachability/` |
| Hygiene / supply-chain / license heuristics | `hygiene.py`, `supply_chain/`, `license.py` |
| Image-source scanning | `dockerfile_from.py` |
| Risk scoring | `risk.py` |
| Output emitters | `findings.py`, `report.py`, `report_html.py`, `sarif.py`, `sbom.py`, `sbom_spdx.py` |
| Calibration substrate | `calibration/` |
| Fix-mode rewriters | `update.py`, `_rewrite_*` helpers in same |
