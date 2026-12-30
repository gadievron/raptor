"""Opt-in external validation oracles for web findings.

External tools are useful as second opinions, not as a replacement for
RAPTOR's own web oracle. A validator match adds evidence. A no-match is only a
no-match; it never refutes a live finding by itself.

Supply-chain posture: nuclei never fetches or auto-updates templates.
The runner requires an operator-provisioned, pinned templates directory
(provision once, verify its digest at provision time) and always passes
``-duc`` (disable update check). The egress proxy would fail-close any
fetch attempt anyway; pre-provisioning makes it a clean skip instead of
a mid-run stall. ``-ni`` is a hard default: out-of-band testing against
third-party OAST servers conflicts with RAPTOR's egress and metadata
posture, permanently.
"""

from __future__ import annotations

import ipaddress
import json
import os
import shutil
import stat
import subprocess
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from core.atomic_fs import write_text_atomically
from core.logging import get_logger
from core.run.workdir import anonymous_workspace
from core.sandbox import run_untrusted_networked
from core.sandbox._capture import capture_truncated
from core.sandbox.tool_folders import tool_command, tool_folders
from core.security.redaction import redact_secrets
from packages.web.execution_policy import WebExecutionPolicy, WebPolicyError
from packages.web.harvest import harvest_regular_file, harvest_tree
from packages.web.models import WebFinding
from packages.web.outside_tools import incomplete_reason, left_out_reason, refused_connections
from packages.web.tool_adapters import web_tool_adapter

logger = get_logger()

# nuclei's message when no template is left to run; it then ends with exit code 1.
_NO_TEMPLATE = "no templates provided for scan"

# Finding class -> nuclei template tags. Per-finding validation runs the
# templates that could actually corroborate the class, not a broad
# severity sweep that burns the request budget on irrelevant noise.
TAGS_BY_VULN_TYPE: dict[str, str] = {
    "sqli": "sqli",
    "xss": "xss",
    "ssti": "ssti",
    "command_injection": "rce",
    "path_traversal": "lfi,traversal",
}

# Matches ffuf's DEFAULT_GUARDED_RATE: nuclei's own defaults (-rl 150,
# -c 25) are far hotter than anything else RAPTOR points at a target.
DEFAULT_RATE_LIMIT = 50


@dataclass(frozen=True)
class NucleiConfig:
    """Operator-tunable knobs for the nuclei validator."""

    templates_dir: Path | None = None
    severity: str = "medium,high,critical"
    rate_limit: int = DEFAULT_RATE_LIMIT
    concurrency: int = 10
    bulk_size: int = 10
    timeout: int = 10
    retries: int = 1
    max_runtime: int = 600
    headers: tuple[str, ...] = ()
    binary: str = "nuclei"
    store_responses: bool = True


class ExternalValidatorRunner:
    """Run selected external web validators against existing findings."""

    def __init__(
        self,
        *,
        base_url: str,
        out_dir: Path,
        policy: WebExecutionPolicy,
        reveal_secrets: bool = False,
        nuclei_config: NucleiConfig | None = None,
        user_agent: str | None = None,
        internal: bool = False,
        own_authority: bool = False,
    ) -> None:
        self.base_url = base_url
        self._internal = internal
        self._own_authority = own_authority
        self.out_dir = out_dir
        self.policy = policy
        self.reveal_secrets = reveal_secrets
        self.nuclei_config = nuclei_config or NucleiConfig()
        # The run's wire-profile UA, merged into the nuclei headers
        # file unless an operator header already names one. Measured:
        # a -H User-Agent wins over template-set UAs, so one header
        # covers the whole template run.
        if user_agent and not any(
            header.split(":", 1)[0].strip().lower() == "user-agent"
            for header in self.nuclei_config.headers
        ):
            from dataclasses import replace
            self.nuclei_config = replace(
                self.nuclei_config,
                headers=(f"User-Agent: {user_agent}",
                         *self.nuclei_config.headers),
            )

    def run(
        self,
        findings: Iterable[WebFinding],
        validators: Iterable[str],
    ) -> list[dict[str, Any]]:
        findings = list(findings)
        results: list[dict[str, Any]] = []
        for validator_id in dict.fromkeys(validators):
            adapter = web_tool_adapter(validator_id)
            if adapter.role != "validator" or adapter.execution != "external":
                results.append({
                    "tool": validator_id,
                    "status": "skipped",
                    "reason": "adapter is not an executable external validator",
                })
                continue
            left_out = left_out_reason(validator_id, self.base_url, internal=self._internal,
                                       own_authority=self._own_authority)
            if left_out:
                results.append({"tool": validator_id, "status": "skipped", "reason": left_out})
                continue
            if validator_id == "nuclei":
                results.extend(self._run_nuclei(findings))
        return results

    # -- nuclei ---------------------------------------------------------

    def _run_nuclei(self, findings: list[WebFinding]) -> list[dict[str, Any]]:
        config = self.nuclei_config
        adapter = web_tool_adapter("nuclei")
        binary_path = shutil.which(config.binary or adapter.binary or "nuclei")
        if not binary_path:
            return [{
                "tool": "nuclei",
                "status": "unavailable",
                "reason": "nuclei binary not found on PATH",
            }]
        # Same realpath rule as the ffuf engine: the sandbox binds and
        # visibility checks operate on the RESOLVED path.
        binary_path = os.path.realpath(binary_path)

        if config.templates_dir is None or not Path(config.templates_dir).is_dir():
            return [{
                "tool": "nuclei",
                "status": "unavailable",
                "reason": (
                    "no pinned nuclei templates directory; provision a "
                    "digest-verified release and pass it explicitly — the "
                    "supply-chain posture forbids fetched/auto-updated "
                    "templates"
                ),
            }]
        templates_dir = Path(os.path.realpath(config.templates_dir))

        # Authorize each unique target; denied targets are recorded and
        # excluded from the batch — never silently dropped.
        results: list[dict[str, Any]] = []
        targets: dict[str, set[str]] = {}
        # Remember denials: without this, every further finding on an
        # already-denied target re-authorized and appended a duplicate
        # "denied" row per finding.
        denied: set[str] = set()
        for finding in findings:
            target_url = finding.target_url or finding.url
            tags = TAGS_BY_VULN_TYPE.get(finding.vuln_type or "", "")
            if target_url in denied:
                continue
            if target_url in targets:
                if tags:
                    targets[target_url].update(tags.split(","))
                continue
            try:
                self.policy.authorize(
                    tool_id="nuclei",
                    url=target_url,
                    risk=adapter.risk,
                    action="external_validator",
                )
            except WebPolicyError as exc:
                denied.add(target_url)
                results.append({
                    "tool": "nuclei",
                    "target_url": self._redact(target_url),
                    "status": "denied",
                    "reason": str(exc),
                })
                continue
            targets[target_url] = set(tags.split(",")) if tags else set()

        if not targets:
            return results

        # Per-group batching for the local-network-access restriction:
        # -lna is a per-invocation flag, so ONE private-addressed target
        # in a mixed batch used to drop the RFC1918 pivot restriction
        # for every public target too. Private and public targets now
        # run as separate invocations, each with the right flag.
        private_targets = {
            url: tags for url, tags in targets.items()
            if self._is_private_host(url)
        }
        public_targets = {
            url: tags for url, tags in targets.items()
            if url not in private_targets
        }
        split = bool(private_targets and public_targets)
        if public_targets:
            results.extend(self._nuclei_batch(
                binary_path, templates_dir, public_targets,
                restrict_local=True, label="public" if split else "",
            ))
        if private_targets:
            results.extend(self._nuclei_batch(
                binary_path, templates_dir, private_targets,
                restrict_local=False, label="private" if split else "",
            ))
        return results

    def _nuclei_batch(
        self,
        binary_path: str,
        templates_dir: Path,
        targets: dict[str, set[str]],
        *,
        restrict_local: bool = True,
        label: str = "",
    ) -> list[dict[str, Any]]:
        """One sandboxed nuclei invocation over all authorized targets."""
        config = self.nuclei_config
        run_dir = self.out_dir / "external-validators"
        run_dir.mkdir(parents=True, exist_ok=True)
        suffix = f"-{label}" if label else ""

        stdout = ""
        stderr = ""
        returncode: int | None = None
        refused = 0
        timed_out = False
        output_cut = False
        # Anonymous workspace: the child's OS-level write grant is a
        # fresh throwaway scratch dir, never run_dir. run_dir's path
        # carries the run/project marker name, and both the mountinfo
        # root field of the writable bind and the fake-HOME path in
        # the child's environment re-leak the bind source path —
        # nuclei talks to live, possibly hostile targets, and a
        # fingerprinting target could attribute the analysis run from
        # either. The targets/headers files are STAGED into the
        # workspace (a readable_paths grant on their old run_dir
        # locations would re-leak the path through the same mountinfo
        # channel), the response store is HARVESTED out afterwards,
        # and the egress audit stream goes straight to run_dir
        # parent-side via events_output=. The workspace itself is
        # minted outside the branded raptor-<euid> temp family under a
        # neutral `.ws-` name, so the same channels cannot even
        # fingerprint the framework.
        with anonymous_workspace() as workspace:
            # Targets and credential headers ride 0600 files, never
            # argv (same /proc-cmdline channel the ffuf -config TOML
            # closes).
            targets_file = self._write_private(
                workspace / f"nuclei-targets{suffix}.txt",
                "\n".join(targets) + "\n",
            )
            headers_file: Path | None = None
            if config.headers:
                headers_file = self._write_private(
                    workspace / f"nuclei-headers{suffix}.txt",
                    "\n".join(config.headers) + "\n",
                )

            tags = sorted({
                tag for tagset in targets.values() for tag in tagset if tag
            })
            cmd = [
                tool_command(binary_path),
                "-l", str(targets_file),
                "-t", str(templates_dir),
                # Supply-chain / posture hard defaults. -dut (disallow
                # unsigned) is deliberately NOT passed: the pinned dir is
                # the operator's provenance gate, and RAPTOR-authored
                # replay templates are unsigned by construction.
                "-duc",
                "-ni",
                "-silent",
                "-jsonl",
                "-no-color",
                "-severity", config.severity,
                "-rl", str(config.rate_limit),
                "-c", str(config.concurrency),
                "-bs", str(config.bulk_size),
                "-timeout", str(config.timeout),
                "-retries", str(config.retries),
            ]
            if tags:
                cmd.extend(["-tags", ",".join(tags)])
            if headers_file is not None:
                cmd.extend(["-H", str(headers_file)])
            responses_dir: Path | None = None
            if config.store_responses:
                # Full request/response transcripts: the
                # evidence-or-it-didn't-happen artifact class.
                responses_dir = workspace / f"nuclei-responses{suffix}"
                cmd.extend(["-sresp", "-srd", str(responses_dir)])
            if restrict_local:
                # Keep templates from pivoting into RFC1918 space — only
                # for batches whose targets are not themselves private
                # (lab scans run in the no-restriction batch).
                cmd.append("-lna")

            proxy_hosts = sorted({
                (urlparse(url).hostname or "").lower() for url in targets
            } - {""})
            logger.info(
                "Running external validator nuclei against %d target(s), "
                "tags=%s",
                len(targets), ",".join(tags) or "-",
            )

            try:
                completed = run_untrusted_networked(
                    cmd,
                    # Throwaway write grant (see the workspace comment
                    # above) — never run_dir.
                    output=str(workspace),
                    # Durable home for proxy-events.jsonl + its MAC'd
                    # count sidecar. Parent-side only; left defaulting
                    # to output=, the egress audit record would be
                    # destroyed with the workspace.
                    events_output=str(run_dir),
                    # Same decoupling for --audit evidence (audit
                    # JSONL, degraded marker, floor-refusal records):
                    # their default home is `audit_run_dir or output`,
                    # and triage reads them from the same durable dir
                    # as the proxy events.
                    audit_run_dir=str(run_dir),
                    readable_paths=[str(templates_dir)],
                    proxy_hosts=proxy_hosts,
                    fake_home=True,
                    tool_paths=tool_folders(binary_path),
                    caller_label="web-validator-nuclei",
                    timeout=config.max_runtime,
                    capture_output=True,
                    text=True,
                )
                returncode = completed.returncode
                refused = refused_connections(completed)
                stdout = completed.stdout or ""
                stderr = completed.stderr or ""
                output_cut = capture_truncated(completed)[0]
            except subprocess.TimeoutExpired as exc:
                timed_out = True
                output_cut = capture_truncated(exc)[0]
                stdout = self._as_text(exc.stdout)
                stderr = self._as_text(exc.stderr)
                logger.warning(
                    "nuclei exceeded max runtime %ds; keeping partial output",
                    config.max_runtime,
                )
            finally:
                # Credentials do not persist at rest beyond the run —
                # the workspace teardown destroys the headers file on
                # every exit path. reveal_secrets keeps a debugging
                # copy, which must survive the teardown.
                if headers_file is not None and self.reveal_secrets:
                    harvest_regular_file(
                        headers_file, run_dir / headers_file.name,
                    )
                # Carry the transcripts out of the workspace on every
                # exit path — evidence-or-it-didn't-happen — then
                # scrub the kept copies. The stored transcripts dump
                # the FULL sent request — the -H credential headers
                # included — and every other channel is redacted
                # under reveal_secrets=False (headers file destroyed
                # with the workspace, stdout/stderr redacted);
                # leaving the operator's bearer token cleartext in
                # shared scan artifacts would make that guarantee
                # theater.
                if responses_dir is not None:
                    kept_responses = run_dir / responses_dir.name
                    harvest_tree(responses_dir, kept_responses)
                    if not self.reveal_secrets:
                        self._scrub_response_store(kept_responses)

        output_file = run_dir / f"nuclei-results{suffix}.jsonl"
        # Atomic write (planted-symlink defence at the predictable
        # artifact name — the reused run dir was child-writable before
        # the anonymous-workspace conversion, so legacy plants may
        # still sit there).
        write_text_atomically(output_file, self._redact(stdout))

        matches_by_target: dict[str, list[dict[str, Any]]] = {u: [] for u in targets}
        for line in stdout.splitlines():
            try:
                raw = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(raw, dict):
                continue
            info_raw = raw.get("info")
            info: dict[str, Any] = info_raw if isinstance(info_raw, dict) else {}
            matched_at = str(raw.get("matched-at") or raw.get("host") or "")
            record = {
                "template_id": raw.get("template-id"),
                "name": info.get("name"),
                "severity": info.get("severity"),
                "matched_at": self._redact(matched_at),
                "extracted_results": [
                    self._redact(item)
                    for item in (raw.get("extracted-results") or [])
                ],
                "curl_command": self._redact(raw.get("curl-command") or ""),
            }
            owner = self._attribute_target(matched_at, targets)
            matches_by_target.setdefault(owner, []).append(record)

        run_meta = {
            "binary": binary_path,
            "templates_dir": str(templates_dir),
            "returncode": returncode,
            "timed_out": timed_out,
            "tags": tags,
            "output_file": str(output_file),
            "stderr": self._redact(stderr.strip()),
        }
        incomplete = incomplete_reason("nuclei", returncode=returncode, timed_out=timed_out, refused=refused)
        if returncode and _NO_TEMPLATE in stderr:
            incomplete = self._no_template_reason(templates_dir)
        if output_cut:
            incomplete = (
                "nuclei printed more than RAPTOR can keep, so matches may be "
                "missing; limit the scan with --nuclei-severity"
            )
            logger.warning("%s", incomplete)
        results = []
        for target_url in targets:
            https = urlparse(target_url).scheme.lower() == "https"
            matches = matches_by_target.get(target_url, [])
            results.append({
                "tool": "nuclei",
                "target_url": self._redact(target_url),
                "status": "matched" if matches else "incomplete" if incomplete else "no_match",
                **({"reason": incomplete} if incomplete else {}),
                "evidence_kind": "template_match",
                **({"certificate_checked": False} if https else {}),
                "matches": matches,
                "run": run_meta,
                "note": "No-match is not a refutation of RAPTOR's own web oracle." + (
                    " nuclei does not check the certificate of the target." if https else ""),
            })
        return results

    # -- helpers --------------------------------------------------------

    def _no_template_reason(self, templates_dir: Path) -> str:
        """Why nuclei had nothing to run; it says the same for every cause."""
        if not any(path.suffix in (".yaml", ".yml") for path in templates_dir.rglob("*")):
            return f"there is no nuclei template in {templates_dir}; choose another folder with --nuclei-templates"
        return (
            f"nuclei has no template for this kind of finding in {templates_dir} with severity "
            f"{self.nuclei_config.severity}; the folder is set with --nuclei-templates, "
            "the severity with --nuclei-severity"
        )

    def _attribute_target(self, matched_at: str, targets: dict[str, Any]) -> str:
        """Attribute a JSONL record to the batch target that produced it."""
        # Longest URL-boundary prefix wins. A bare startswith over dict
        # order mis-filed evidence between batch targets: a match at
        # http://h:8080/login attributed to batch sibling http://h, and
        # http://h/apple/x to http://h/app — one target reported
        # "matched" while the actually-matched one read "no_match".
        best: str | None = None
        for target_url in targets:
            if not matched_at.startswith(target_url):
                continue
            if not ExternalValidatorRunner._url_boundary_match(
                    matched_at, target_url):
                continue
            if best is None or len(target_url) > len(best):
                best = target_url
        if best is not None:
            return best
        # nuclei's matched-at is often a bare "host:port" — urlparse
        # reads that as scheme "host" with no hostname, so host-based
        # attribution silently failed and the match survived only in
        # the raw jsonl while the target row read "no_match"
        # (evidence-loss direction). Prefix // so urlparse treats it
        # as a netloc.
        candidate = matched_at if "//" in matched_at else f"//{matched_at}"
        matched_host = (urlparse(candidate).hostname or "").lower()
        for target_url in targets:
            if (urlparse(target_url).hostname or "").lower() == matched_host:
                return target_url
        return matched_at or "unattributed"

    @staticmethod
    def _url_boundary_match(matched_at: str, target_url: str) -> bool:
        """True when *target_url* prefixes *matched_at* on a URL boundary.

        Exact match, or the next character starts a path/query/fragment.
        ``:`` only counts when the target carries no explicit port —
        otherwise http://h would swallow http://h:8080/login's match.
        """
        if len(matched_at) == len(target_url):
            return True
        nxt = matched_at[len(target_url)]
        if nxt in "/?#":
            return True
        return nxt == ":" and urlparse(target_url).port is None

    @staticmethod
    def _write_private(path: Path, content: str) -> Path:
        """Fresh 0600 inode; refuses to follow a pre-planted symlink."""
        path.unlink(missing_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
        return path

    # Transcript files are small (one request/response pair); anything
    # bigger is left unredacted-but-restricted rather than read whole.
    _MAX_SCRUB_BYTES = 8 * 1024 * 1024

    def _scrub_response_store(self, responses_dir: Path) -> None:
        """Redact credential material inside stored transcripts at rest
        and drop their permissions to 0600 (dirs 0700).

        The store was written by the (network-facing) child, so every
        entry is untrusted. Symlinks are skipped outright — following a
        planted link would chmod/read/REWRITE whatever it points at
        outside the store — and, because that lstat-class check leaves
        a swap window before any path-based chmod (``os.chmod`` follows
        symlinks; Linux has no lchmod), every permission drop and read
        goes through a file descriptor whose ``O_NOFOLLOW`` open
        re-refuses a link at the final component (ELOOP) and whose
        ``fstat`` pins the file type before ``fchmod``/read.
        """
        try:
            st_root = responses_dir.lstat()
        except OSError:
            return
        if not stat.S_ISDIR(st_root.st_mode):
            # A symlink (or anything else) where the store dir should
            # be means the child replaced it — walking through it would
            # scrub a tree of the child's choosing. Refuse.
            logger.debug(
                "response store %s is not a real directory; skipping scrub",
                responses_dir,
            )
            return
        try:
            entries = sorted(responses_dir.rglob("*"))
        except OSError:
            logger.debug("could not walk nuclei response store", exc_info=True)
            return
        self._restrict_store_dir(responses_dir)
        for entry in entries:
            try:
                st = entry.lstat()
            except OSError:
                logger.debug(
                    "could not scrub transcript %s", entry, exc_info=True,
                )
                continue
            if stat.S_ISLNK(st.st_mode):
                continue
            if stat.S_ISDIR(st.st_mode):
                self._restrict_store_dir(entry)
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            self._scrub_transcript(entry)

    @staticmethod
    def _restrict_store_dir(path: Path) -> None:
        """Drop one store directory to 0700 via an O_NOFOLLOW dir fd."""
        try:
            fd = os.open(
                path,
                os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
            )
        except OSError:
            logger.debug(
                "could not restrict response store dir %s", path,
                exc_info=True,
            )
            return
        try:
            os.fchmod(fd, 0o700)
        except OSError:
            logger.debug(
                "could not restrict response store dir %s", path,
                exc_info=True,
            )
        finally:
            os.close(fd)

    def _scrub_transcript(self, entry: Path) -> None:
        """Drop one transcript to 0600 and redact it, all on one fd."""
        from core.atomic_fs import open_hardened_read
        try:
            fd = open_hardened_read(entry)
        except OSError:
            logger.debug(
                "could not scrub transcript %s", entry, exc_info=True,
            )
            return
        try:
            os.fchmod(fd, 0o600)
            if os.fstat(fd).st_size > self._MAX_SCRUB_BYTES:
                return
            chunks: list[bytes] = []
            while True:
                chunk = os.read(fd, 1 << 20)
                if not chunk:
                    break
                chunks.append(chunk)
        except OSError:
            logger.debug(
                "could not scrub transcript %s", entry, exc_info=True,
            )
            return
        finally:
            os.close(fd)
        text = b"".join(chunks).decode("utf-8", errors="replace")
        redacted = redact_secrets(text)
        if redacted == text:
            return
        try:
            # Atomic replace swaps the directory ENTRY (rename never
            # follows a link at the destination), so a racing planted
            # symlink cannot steer the rewrite either.
            write_text_atomically(entry, redacted)
        except OSError:
            logger.debug(
                "could not scrub transcript %s", entry, exc_info=True,
            )

    @staticmethod
    def _is_private_host(url: str) -> bool:
        """Whether the target addresses private/internal space.

        Hostname-addressed internal targets ('http://intranet.example:8080')
        must classify by what they RESOLVE to: treating every DNS name
        as public passed -lna, nuclei refused the RFC1918 connections,
        and every template run reported a clean-looking 'no_match'
        without ever touching the target.
        """
        host = urlparse(url).hostname or ""
        if not host:
            return False
        if host == "localhost" or host.endswith(
            (".localhost", ".local", ".internal", ".home.arpa")
        ):
            return True
        try:
            return not ipaddress.ip_address(host).is_global
        except ValueError:
            pass
        import socket
        try:
            infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
        except OSError:
            return False
        for *_meta, sockaddr in infos:
            try:
                resolved = ipaddress.ip_address(sockaddr[0])
            except ValueError:
                continue
            if not resolved.is_global:
                return True
        return False

    @staticmethod
    def _as_text(raw: object) -> str:
        if isinstance(raw, bytes):
            return raw.decode("utf-8", errors="replace")
        return str(raw or "")

    def _redact(self, value: object) -> str:
        return redact_secrets(value, reveal_secrets=self.reveal_secrets)
