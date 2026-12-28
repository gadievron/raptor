"""OpenAnt integration — invoke OpenAnt via subprocess and collect output.

Runs OpenAnt as a subprocess with PYTHONPATH set to its core directory.
This avoids sys.path contamination: OpenAnt has its own `core/` package
that would shadow Raptor's if added to sys.path directly.

The subprocess exits 0 (no vulns) or 1 (vulns found) on success, 2 on error.
Output is written to out_dir; pipeline_output.json is the primary artifact.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

from core.atomic_fs import rmtree_hardened
from core.config import RaptorConfig
from core.json import load_json, save_json
from core.logging import get_logger
from core.run.scratch import scratch_dir

# Budget for OpenAnt's pipeline_output.json (produced over a hostile
# repo) — same ceiling as the run-artifact readers.
from core.coverage.record import RUN_ARTIFACT_MAX_BYTES as _OUTPUT_MAX_BYTES

# Maximum bytes to persist from OpenAnt subprocess stderr. Generous upper bound
# for any reasonable error trace; bounded so a misbehaving OpenAnt that spams
# stderr in a tight loop cannot fill the disk. Byte-true: the cap is
# measured on the encoded bytes (a char-count slice admitted up to 4x
# the budget in UTF-8) and the truncation notice fits INSIDE it.
STDERR_MAX_BYTES = 1_000_000  # 1 MiB

# Per-stream ceiling for subprocess output captured back into this
# parent (stdout is json.loads'd whole for the usage record; stderr
# feeds the persist cap above). The consent gate's own threat model
# has a hostile/consented core executing here — without a ceiling it
# buffered unbounded stream data in parent memory. Enforced via the
# sandbox's max_capture_bytes: a hard transient bound on the fork
# spawn backend, and a result-size clamp (truncation-marked) on the
# other lanes — bounding everything that flows downstream (parse,
# persist) even where the lane's own pipe buffering stays transient.
_CAPTURE_MAX_BYTES = 8 * 1024 * 1024

# Ceiling on a single commit/tree object read by the verified walk
# (and the provenance check's commit read). Genuine git metadata
# objects are kilobytes; the read is over an attacker-shipped store.
_OBJECT_MAX_BYTES = 64 * 1024 * 1024

# Languages exposed by OpenAnt's --language CLI flag.
# Zig and others may be auto-detected but are not valid --language values.
# Source: `openant scan --help` → `--language {auto,python,javascript,go,c,ruby,php}`
_OPENANT_CLI_LANGUAGES = {"auto", "python", "javascript", "go", "c", "ruby", "php"}

# RAPTOR model names → the pinned OpenAnt checkout's concrete model ids
# (utilities/model_config.py at OPENANT_PINNED_COMMIT: CLAUDE_SONNET /
# CLAUDE_OPUS). The pinned CLI has no --model flag — model selection is
# spelled as an llm-config PROFILE (--llm-config <name>, resolved from
# config.json under $XDG_CONFIG_HOME), whose entries bind concrete
# per-phase model ids. Advance this table WITH the pin: the pinned-CLI
# contract test compares it against the checkout's own constants.
_OPENANT_MODEL_IDS = {
    "sonnet": "claude-sonnet-4-6",
    "opus": "claude-opus-4-8",
}

# The pinned checkout's closed LLM phase set (utilities/llm/config.py:
# PHASES). A user-authored llm-config profile must bind EVERY phase
# explicitly — upstream rejects partial profiles, there is no
# per-phase fallback. RAPTOR binds its single selected model to all of
# them, preserving the old --model semantics (one model drives the
# whole pipeline). The per-phase capability is deliberately available
# but unused — a future multi-model mapping plugs in here.
_OPENANT_LLM_PHASES = (
    "analyze", "enhance", "verify", "report",
    "dynamic_test", "llm_reach", "app_context",
)

# Directory under the scan out_dir that the child's XDG_CONFIG_HOME
# points at (so <out_dir>/<this>/openant/config.json is the config the
# pinned CLI resolves).
_XDG_STAGE_DIRNAME = "openant-xdg"

# ---------------------------------------------------------------------------
# Dispatcher gateway (default credential posture)
# ---------------------------------------------------------------------------
# When this process runs under the RAPTOR LLM dispatcher
# (RAPTOR_LLM_SOCKET), the scan routes the child through the
# dispatcher's loopback TCP plane: a scoped child token is minted for
# the run and staged as a RAPTOR-owned provider entry the
# raptor-<model> profile binds. This is the DEFAULT posture whenever
# a dispatcher route exists — the child executes external code over
# an untrusted repository with network access, so it never sees the
# operator's raw credential unless the operator explicitly consents
# (config.direct_credential_consent, the --expose-api-key-to-child
# flag). Direct-credential hosts WITHOUT a dispatcher route refuse
# rather than silently injecting the raw key; keyless hosts without a
# dispatcher keep the pre-gateway behavior (the child's own startup
# probe reports the missing credential).

# RAPTOR-owned provider-entry key in the staged config. Like the
# raptor-<model> profile key, this name is reserved: an operator
# entry of the same name in the merged config is overwritten in the
# RUN-LOCAL staged copy only (their file is never touched).
_GATEWAY_PROVIDER_NAME = "raptor-gateway"
# Per-scan USD ceiling on the minted token. Not a cost estimate — a
# containment bound on what one child process can spend through the
# operator's key. Too low and a large repo's scan dies mid-run with
# an upstream 402 (the honest failure: the child reports the budget
# error and the run records hard_error); too high and a compromised
# or runaway child can burn that much before the TTL/revocation
# lands. Sized generously for a single-repo scan (the per-function
# analyze/enhance calls are prompt-bounded) while staying far under
# what an unbounded key exposes.
_GATEWAY_BUDGET_USD = 25.0
# Anti-runaway request cap (the USD budget above is the operative
# spend bound). OpenAnt makes a few LLM calls per analysed function,
# so scans legitimately clear the dispatcher's CC-child default of
# 1000; this cap only exists to kill a tight retry loop.
_GATEWAY_REQUEST_BUDGET = 10_000
# TTL slack past the subprocess timeout, covering spawn + teardown —
# same shape as the CC skill-pass mint (timeout + slack). The token
# is revoked explicitly at scan exit; the TTL is the backstop.
_GATEWAY_TTL_SLACK_S = 600

from .config import OPENANT_PINNED_COMMIT, OPENANT_UPSTREAM_URL, OpenAntConfig

logger = get_logger()


def _warn_unpinned_provenance(
    result: dict[str, Any], core_path: Path,
) -> dict[str, Any]:
    """One loud stderr warning for EVERY non-pinned provenance shape.

    ``matches is False`` (a git checkout at a different commit) is the
    cooperative-mistake shape; ``matches is None`` (not a git checkout
    at the documented ``libs/openant-core`` layout — tarball extract,
    deleted ``.git``, or an attacker-written directory) is the hostile
    shape. Warning only on the first left the second SILENT, which
    inverted the risk ordering: unverifiable provenance is the shape a
    planted core presents.
    """
    if result["matches"] is True:
        return result
    if result["matches"] is False:
        logger.warning(
            "OpenAnt checkout is at %s, integration is pinned to %s — "
            "schema drift possible; re-checkout the pinned commit or "
            "re-verify the translator's verdict enumeration",
            str(result["head"])[:12], OPENANT_PINNED_COMMIT[:12],
        )
    else:
        logger.warning(
            "OpenAnt core provenance UNVERIFIABLE — %s is not a git "
            "checkout at the documented libs/openant-core layout, so the "
            "pinned commit %s cannot be confirmed. A tampered or "
            "attacker-written core executes with network access; "
            "re-clone %s at the pin or verify the directory by hand",
            core_path, OPENANT_PINNED_COMMIT[:12], OPENANT_UPSTREAM_URL,
        )
    return result


def checkout_provenance(core_path: Path) -> dict[str, Any]:
    """Compare the openant-core checkout's HEAD against the pin.

    The checkout is INTERNET-SOURCED and operator-managed, so its
    .git/config is untrusted — the rev-parse goes through the strict
    read-only argv with the sanitised git env (same posture as the
    recall corpora's pinned-clone verification). Never raises, and
    EVERY non-pinned result warns loudly on stderr (mismatched commit
    AND unverifiable non-git / unexpected-layout shapes); recorded, not
    enforced here (an operator may deliberately run a newer OpenAnt;
    the translator keeps unknown verdicts visible instead of dropping
    them). The ``--openant-core`` consent gate is the enforcement
    point for the flag surface.

    ``matches`` derives from a HASH-VERIFIED read, never from bare
    ref resolution: ``rev-parse HEAD`` resolves whatever id
    ``.git/HEAD`` (or a packed ref) carries WITHOUT checking that the
    named object exists or hashes correctly, so a hostile core whose
    ``.git/HEAD`` simply contains the raw pin id — no objects at all
    — presented as pinned with zero warning, and on the env /
    auto-detect surface that warning is the only defense. The peel
    (``HEAD^{commit}``) forces git to read and parse the object
    (rc 128 on a missing or corrupt one), and the payload is
    additionally self-hashed in Python against the pin before
    ``matches`` may become True — a pin-id ref over an unverifiable
    commit is the hostile ``matches=None`` shape, warned like every
    other one.
    """
    import hashlib

    result: dict[str, Any] = {
        "pinned_commit": OPENANT_PINNED_COMMIT,
        "head": None,
        "matches": None,
    }
    try:
        from core.git.run import run_git

        def _git(*args: str) -> "subprocess.CompletedProcess[str]":
            # core.git.run.run_git: strict read-only argv, sanitised
            # env, byte-bounded capture (the checkout controls the
            # output size).
            return run_git(list(args), repo=core_path, timeout=30)

        # Layout guard: `git -C` discovers UPWARD, so a non-git
        # openant-core (tarball extract) sitting inside an unrelated
        # repository would otherwise record the ENCLOSING repo's HEAD
        # as OpenAnt provenance. Require the documented layout — the
        # checkout's toplevel carries core_path at libs/openant-core.
        top = _git("rev-parse", "--show-toplevel")
        toplevel = top.stdout.strip()
        if top.returncode != 0 or not toplevel:
            return _warn_unpinned_provenance(result, core_path)
        expected = Path(toplevel) / "libs" / "openant-core"
        if expected.resolve() != Path(core_path).resolve():
            return _warn_unpinned_provenance(result, core_path)

        proc = _git("rev-parse", "--verify", "HEAD^{commit}")
    except (OSError, subprocess.SubprocessError):
        return _warn_unpinned_provenance(result, core_path)
    head = proc.stdout.strip().lower()
    if proc.returncode != 0 or not head:
        return _warn_unpinned_provenance(result, core_path)
    result["head"] = head
    if head != OPENANT_PINNED_COMMIT:
        result["matches"] = False
        return _warn_unpinned_provenance(result, core_path)
    # Belt over git's parse-time check: self-hash the commit payload
    # against the pin (same discipline as the content survey) so
    # `matches: True` never rests on the attacker-shipped object
    # store alone.
    if len(head) == 40:
        hasher = hashlib.sha1
    elif len(head) == 64:
        hasher = hashlib.sha256
    else:
        return _warn_unpinned_provenance(result, core_path)
    try:
        # Size precheck first: a multi-GB fake object under the pin
        # name must fail closed unread, not buffer into this process.
        size_proc = _git("cat-file", "-s", head)
        try:
            size = int(size_proc.stdout.strip())
        except ValueError:
            return _warn_unpinned_provenance(result, core_path)
        if size_proc.returncode != 0 or size > _OBJECT_MAX_BYTES:
            return _warn_unpinned_provenance(result, core_path)
        # capture_cap above the size-gated maximum: the gate (not the
        # clip) is the DoS bound here, and a clipped payload would
        # only fail the self-hash with a confusing mismatch.
        raw = run_git(
            ["cat-file", "commit", head], repo=core_path, timeout=30,
            text=False, capture_cap=_OBJECT_MAX_BYTES + 4096,
        )
    except (OSError, subprocess.SubprocessError):
        return _warn_unpinned_provenance(result, core_path)
    h = hasher(b"commit %d\x00" % len(raw.stdout))
    h.update(raw.stdout)
    if raw.returncode != 0 or h.hexdigest() != head:
        return _warn_unpinned_provenance(result, core_path)
    result["matches"] = True
    return _warn_unpinned_provenance(result, core_path)


class OpenAntCoreConsentError(RuntimeError):
    """An explicit ``--openant-core`` path is not a clean checkout of
    the pinned commit and nothing authorizes running it."""


def _read_verified_object(
    git, top: Path, algo: str, otype: str, oid: str,
) -> bytes | None:
    """Raw payload of ``oid``, SELF-HASHED against its claimed name.

    git does NOT re-hash every object on ordinary reads: a loose (or
    packed) object file whose CONTENT was substituted under a genuine
    name is served as-is by ``ls-tree``/``cat-file`` (``git fsck``
    reports it as a hash mismatch, but the read path never checks).
    The object store of an attacker-shipped clone is therefore not in
    the trust base — every object this survey consumes is re-hashed
    in Python (``"<type> <len>\\0" + payload``) against the name its
    verified PARENT claimed, exactly the discipline the survey already
    applies to worktree blobs. Returns ``None`` (fail-closed) on a
    read failure or a hash mismatch. Alternates / replace refs /
    doctored packs cannot help an attacker here: wherever the bytes
    come from, they must hash to the requested name (replace refs are
    additionally pinned off via ``core.useReplaceRefs=false`` in the
    safe-git overrides).
    """
    import hashlib

    # Size precheck BEFORE the content read: the store is hostile, so
    # a multi-GB fake object stored under a genuine name would be
    # fully buffered here before the self-hash refuses it — a
    # gate-memory DoS. Genuine commits and trees are tiny; anything
    # claiming otherwise fails closed unread.
    size_proc = git(top, "cat-file", "-s", oid)
    try:
        size = int(size_proc.stdout.decode("ascii", "replace").strip())
    except ValueError:
        return None
    if size_proc.returncode != 0 or size > _OBJECT_MAX_BYTES:
        return None
    proc = git(top, "cat-file", otype, oid)
    if proc.returncode != 0:
        return None
    payload = proc.stdout
    hasher = hashlib.sha1 if algo == "sha1" else hashlib.sha256
    h = hasher(b"%s %d\x00" % (otype.encode("ascii"), len(payload)))
    h.update(payload)
    if h.hexdigest() != oid:
        return None
    return payload


def _parse_tree_payload(
    payload: bytes, oid_len: int,
) -> list[tuple[str, bytes, str]] | None:
    """Parse a raw tree payload into ``(mode, name, hex_oid)`` entries.

    Returns ``None`` on any structural anomaly (a VERIFIED tree from
    the genuine pinned commit is always well-formed, so an anomaly
    means the walk must fail closed). Entry names containing path
    separators or ``.``/``..`` are rejected outright — a genuine git
    tree never contains them.
    """
    entries: list[tuple[str, bytes, str]] = []
    i = 0
    n = len(payload)
    while i < n:
        sp = payload.find(b" ", i)
        if sp < 0:
            return None
        try:
            mode = payload[i:sp].decode("ascii")
        except UnicodeDecodeError:
            return None
        nul = payload.find(b"\x00", sp + 1)
        if nul < 0:
            return None
        name = payload[sp + 1:nul]
        if (not name or name in (b".", b"..") or b"/" in name
                or b"\\" in name):
            return None
        raw_oid = payload[nul + 1:nul + 1 + oid_len]
        if len(raw_oid) != oid_len:
            return None
        entries.append((mode, name, raw_oid.hex()))
        i = nul + 1 + oid_len
    return entries


def _survey_name(rel: str, platform: str | None = None) -> str:
    """Spelling used for the survey's untracked membership test.

    On macOS the filesystem hands back NFD spellings of names the
    tree stores in NFC — a byte-wise set difference then counts a
    genuinely clean tracked file as untracked (false-refusal
    direction). Fold to NFC on darwin only; elsewhere names compare
    byte-wise as before (Linux filesystems are normalization-
    preserving, and folding there could alias distinct names).
    """
    if (platform or sys.platform) == "darwin":
        import unicodedata
        return unicodedata.normalize("NFC", rel)
    return rel


# Ceiling on tree entries walked by the survey. The verified walk can
# only ever traverse the GENUINE pinned content (every tree self-hashes
# against the pin-anchored chain), so this is a robustness backstop,
# not a hostile-input bound; the genuine OpenAnt tree is a few thousand
# entries.
_TREE_WALK_MAX_ENTRIES = 1_000_000


def _verified_pinned_tree(
    git, top: Path, algo: str, pin: str,
) -> list[tuple[str, str, str]] | None:
    """Merkle-verified recursive listing of the PIN's tree.

    Anchors at the pinned commit id itself (never a ref): the commit
    payload is self-hashed against the pin, the root tree oid is taken
    from that verified payload, and every subtree payload is
    self-hashed against the oid its verified parent claimed before its
    listing is trusted. This extends the survey's Merkle discipline
    one level up — the landed survey hashed worktree blobs against
    HEAD's tree LISTING but took the listing from ``ls-tree``, which
    trusts attacker-shipped tree objects as stored (one substituted
    subtree object whose forged listing matched the hostile on-disk
    files passed the whole gate).

    Returns ``[(mode, blob_oid, relpath), ...]`` for every non-tree
    entry, or ``None`` when any object fails verification
    (fail-closed).
    """
    oid_len = 20 if algo == "sha1" else 32
    hex_len = oid_len * 2

    commit_payload = _read_verified_object(git, top, algo, "commit", pin)
    if commit_payload is None:
        return None
    first_line, _, _ = commit_payload.partition(b"\n")
    if not first_line.startswith(b"tree "):
        return None
    root_oid = first_line[5:].decode("ascii", "replace").strip().lower()
    if len(root_oid) != hex_len or any(
        c not in "0123456789abcdef" for c in root_oid
    ):
        return None

    listing: list[tuple[str, str, str]] = []
    stack: list[tuple[bytes, str]] = [(b"", root_oid)]
    total_entries = 0
    while stack:
        prefix, tree_oid = stack.pop()
        payload = _read_verified_object(git, top, algo, "tree", tree_oid)
        if payload is None:
            return None
        entries = _parse_tree_payload(payload, oid_len)
        if entries is None:
            return None
        total_entries += len(entries)
        if total_entries > _TREE_WALK_MAX_ENTRIES:
            return None
        for mode, name, entry_oid in entries:
            rel = name if not prefix else prefix + b"/" + name
            if mode == "40000":
                stack.append((rel, entry_oid))
            else:
                listing.append((mode, entry_oid, os.fsdecode(rel)))
    return listing


def _pinned_tree_deviations(core_path: Path) -> dict[str, int] | None:
    """Content-true worktree-vs-PIN deviation counts for a checkout
    whose HEAD already matched the pin.

    Returns ``{"modified": n, "untracked": m}`` (``{"modified": 0,
    "untracked": 0}`` when clean), or ``None`` when the survey itself
    fails — the gate treats ``None`` as unverifiable (fail-closed).
    ``modified`` counts tracked entries whose on-disk content, type,
    or executable bit deviates from the pin (missing files and
    unverifiable gitlink entries included); ``untracked`` counts every
    on-disk file that is not in the pin's tree — IGNORED and
    INDEX-STAGED FILES INCLUDED: the attacker controls ``.gitignore``
    and the shipped index alike, and an ignored or pre-staged
    stdlib-shadow module (or a poisoned ``__pycache__`` bytecode file)
    executes all the same.

    Deliberately NOT ``git status``/``git diff``: on an
    attacker-written clone the status machinery re-hashes worktree
    content through ``filter.<name>.clean`` commands (configured in
    the hostile ``.git/config`` + in-tree ``.gitattributes``), which
    the safe-git overrides document as un-neutralisable — the gate
    would execute hostile code BEFORE the consent decision it exists
    to enforce. And the INDEX is not in the trust base at all: the
    attacker ships ``.git/index`` too, so an index-derived untracked
    listing (``ls-files --others``) is blind to a shadow module the
    archive pre-staged with ``git add -f`` (in the index, not in
    HEAD). NEITHER IS THE OBJECT STORE: the attacker ships
    ``.git/objects`` too, and git serves a content-substituted object
    without re-hashing it, so an ``ls-tree`` listing is forgeable
    even when the commit id matched the pin. The survey therefore
    compares DISK against the PIN only, through
    :func:`_verified_pinned_tree`: the pinned commit object is
    self-hashed against the pin id, every tree object is self-hashed
    against the oid its verified parent claimed, a Python filesystem
    walk of the clone toplevel (minus ``.git``) supplies what is
    actually on disk, and tracked content is hashed in Python against
    the verified blob ids — no attacker-shipped byte participates in
    the verification chain unverified. This also defeats fabricated
    index stat data that fools stat-based diffs. Tracked blobs larger
    than the hashing cap fail closed as modified rather than being
    read.
    """
    import hashlib
    import stat as stat_mod

    # Cap on bytes hashed per tracked on-disk file. The verified
    # listing only ever names the genuine pinned content, so legit
    # blob sizes are upstream-bounded; an on-disk file claiming to be
    # larger fails closed without a read.
    max_hash_bytes = 64 * 1024 * 1024
    try:
        from core.git.run import run_git

        def _git(cwd: Path, *args: str) -> "subprocess.CompletedProcess[bytes]":
            # core.git.run.run_git: strict read-only argv, sanitised
            # env, byte-bounded capture. The cap sits above the
            # survey's size-gated object maximum — every content read
            # is preceded by a ``cat-file -s`` gate (the real DoS
            # bound), and a clipped payload would only fail its
            # self-hash with a confusing mismatch.
            return run_git(list(args), repo=cwd, timeout=120,
                           text=False,
                           capture_cap=_OBJECT_MAX_BYTES + 4096)

        fmt = _git(core_path, "rev-parse", "--show-object-format")
        algo = fmt.stdout.decode("ascii", "replace").strip() or "sha1"
        if fmt.returncode != 0 or algo not in ("sha1", "sha256"):
            return None
        toplevel_proc = _git(core_path, "rev-parse", "--show-toplevel")
        toplevel = toplevel_proc.stdout.decode("utf-8", "replace").strip()
        if toplevel_proc.returncode != 0 or not toplevel:
            return None
        top = Path(toplevel)
        # The WHOLE clone is surveyed, not just the openant-core
        # subtree — anchored at the PIN id, never at HEAD (an
        # attacker-shipped ref is not in the trust base either).
        listing = _verified_pinned_tree(_git, top, algo, OPENANT_PINNED_COMMIT)
        if listing is None:
            return None
    except (OSError, subprocess.SubprocessError):
        return None

    modified = 0
    tracked: set[str] = set()
    for mode, oid, rel_str in listing:
        tracked.add(rel_str)
        path = top / rel_str
        if mode not in ("100644", "100755", "120000"):
            # gitlink (submodule) or unknown mode: content cannot be
            # verified against the pin from here — fail closed.
            modified += 1
            continue
        try:
            st = os.lstat(path)
        except OSError:
            modified += 1  # tracked file missing / unreadable
            continue
        if mode == "120000":
            if not stat_mod.S_ISLNK(st.st_mode):
                modified += 1
                continue
            data = os.fsencode(os.readlink(path))
        else:
            if not stat_mod.S_ISREG(st.st_mode):
                modified += 1
                continue
            want_exec = mode == "100755"
            if bool(st.st_mode & 0o100) != want_exec:
                modified += 1
                continue
            # Size precheck BEFORE any read: an over-cap on-disk file
            # fails closed instead of being slurped (the verified blob
            # hash below catches any size mismatch either way).
            if st.st_size > max_hash_bytes:
                modified += 1
                continue
            try:
                data = path.read_bytes()
            except OSError:
                modified += 1
                continue
        hasher = hashlib.sha1 if algo == "sha1" else hashlib.sha256
        h = hasher(b"blob %d\x00" % len(data))
        h.update(data)
        if h.hexdigest() != oid:
            modified += 1

    # Untracked = ON DISK but not in the pin's tree, derived WITHOUT
    # the index: a filesystem walk (minus the toplevel .git)
    # set-differenced against the tree paths. Ignored and index-staged
    # files count the same as any other file the pinned commit does
    # not contain. Membership tests go through _survey_name so a
    # macOS filesystem's NFD spellings of tracked names do not count
    # clean files as deviations (refusal direction).
    tracked_names = {_survey_name(t) for t in tracked}
    untracked = 0
    try:
        for root, dirs, files in os.walk(top, followlinks=False):
            rel_root = os.path.relpath(root, top)
            if rel_root == ".":
                dirs[:] = [d for d in dirs if d != ".git"]
                # A `.git` FILE at the toplevel is the worktree-style
                # checkout marker (its pointed-to gitdir is what the
                # verified object reads above already went through) —
                # counting it untracked made genuinely clean
                # worktree-checkouts refuse-unless-consented, the same
                # false-refusal class as __pycache__.
                files = [f for f in files if f != ".git"]
            # Symlinks to directories are tree ENTRIES (link blobs) but
            # os.walk reports them in `dirs` and never descends: count
            # each one not in the pin's tree instead of losing it.
            for d in list(dirs):
                dpath = os.path.join(root, d)
                if os.path.islink(dpath):
                    dirs.remove(d)
                    drel = d if rel_root == "." else os.path.join(rel_root, d)
                    if _survey_name(drel) not in tracked_names:
                        untracked += 1
            for name in files:
                rel_file = name if rel_root == "." else os.path.join(rel_root, name)
                if _survey_name(rel_file) not in tracked_names:
                    untracked += 1
    except OSError:
        return None
    return {"modified": modified, "untracked": untracked}


def _refuse_core_of_the_project(core_path: Path, target_path: str | Path | None) -> None:
    """A core inside the scanned project is input; no consent makes it a tool."""
    from core.startup.project_path import from_project
    if target_path and from_project(core_path, target_path):
        from core.security.log_sanitisation import sanitise_for_terminal
        raise OpenAntCoreConsentError(
            f"The OpenAnt core lies in the scanned project and is not used: "
            f"{sanitise_for_terminal(str(core_path), max_len=200)}")


def enforce_core_consent(
    core_path: Path,
    *,
    consented: bool,
    target_path: str | Path | None = None,
) -> dict[str, Any]:
    """Consent gate for the ``--openant-core`` FLAG surface.

    The flag lives on pre-approved launcher argv, so without a gate it
    is prompt-free arbitrary code execution: the named directory's
    Python runs in a network-allowed subprocess with the Anthropic API
    key. A non-pinned core passed by flag therefore REFUSES at startup
    unless the operator consents — the per-run
    ``--openant-core-unpinned`` acknowledgement, or the project's
    standing ``config`` trust marker (the ``--trust-repo`` umbrella,
    same one-target rule as every marker consumer).

    Deliberately NOT applied to the ``$OPENANT_CORE`` env / auto-detect
    default: environment and project state are operator-owned surfaces
    (an env-prefixed command string breaks the pre-approved grant), and
    those paths keep the existing warn-not-refuse posture.

    A matching HEAD alone is CONTENT-BLIND — a hostile archive can
    vendor a nested clone at the pinned HEAD with tampered tracked
    files (or an untracked stdlib-shadow module; the child runs with
    the core on its import path) — so a pinned HEAD additionally
    requires a clean working tree (:func:`_pinned_tree_deviations`,
    untracked and ignored files included). A deviating or unverifiable
    tree refuses-unless-consented exactly like a wrong commit, with a
    loud warning that summarises deviation COUNTS only (never echoing
    attacker-controlled filenames).

    NAMED RESIDUAL — the venv contradiction: a functional install
    carries an untracked ``.venv/`` (the interpreter
    :func:`_find_venv_python` prefers) and ``__pycache__/``, so it
    never passes the gate clean; consenting then executes that
    untracked interpreter, which the survey can never verify. The
    survey deliberately does NOT exempt ``.venv/`` — an exemption
    would put an unverifiable interpreter inside the "clean" verdict,
    which is worse than consent fatigue. The re-clone remedy's silent
    language loss is warned at the ``sys.executable`` fallback; both
    trade-offs are documented on the command surface (openant.md).

    Returns the provenance record (already loudly warned when not a
    clean pinned checkout) when the run may proceed; raises
    :class:`OpenAntCoreConsentError` naming the risk and the escape
    hatches otherwise.
    """
    _refuse_core_of_the_project(core_path, target_path)
    provenance = checkout_provenance(core_path)
    dirty: dict[str, int] | None = None
    if provenance["matches"] is True:
        dirty = _pinned_tree_deviations(core_path)
        if dirty is not None and not (dirty["modified"] or dirty["untracked"]):
            provenance["worktree_clean"] = True
            provenance["consent"] = "clean-pinned"
            return provenance
        provenance["worktree_clean"] = False
        provenance["worktree_deviations"] = dirty
        if dirty is None:
            logger.warning(
                "OpenAnt checkout is at the pinned commit but its working "
                "tree could NOT be verified against the pinned content — "
                "treating it like a tampered checkout",
            )
        else:
            logger.warning(
                "OpenAnt checkout is at the pinned commit but its working "
                "tree DEVIATES from the pinned content — %d tracked "
                "file(s) modified/missing, %d untracked file(s) (ignored "
                "files included); a matching HEAD does not cover on-disk "
                "edits",
                dirty["modified"], dirty["untracked"],
            )
    if consented:
        provenance["consent"] = "operator-flag"
        return provenance
    from core.project.trust import resolve_repo_trust
    if resolve_repo_trust(None, target_path=target_path):
        provenance["consent"] = "trust-marker"
        return provenance
    from core.security.log_sanitisation import sanitise_for_terminal
    if provenance["matches"] is True and dirty is None:
        detail = (
            "it is at the pinned commit but its working tree could not "
            "be verified against the pinned content"
        )
    elif provenance["matches"] is True:
        detail = (
            f"it is at the pinned commit but its working tree deviates "
            f"from the pinned content ({dirty['modified']} tracked "  # type: ignore[index]
            f"file(s) modified/missing, {dirty['untracked']} untracked "  # type: ignore[index]
            f"file(s), ignored files included)"
        )
    elif provenance["matches"] is False:
        detail = (
            f"it is checked out at {str(provenance['head'])[:12]}, not the "
            f"pinned commit {OPENANT_PINNED_COMMIT[:12]}"
        )
    else:
        detail = (
            "its provenance is unverifiable — not a git checkout at the "
            "documented libs/openant-core layout"
        )
    raise OpenAntCoreConsentError(
        f"refusing --openant-core "
        f"{sanitise_for_terminal(str(core_path), max_len=200)}: {detail}. "
        f"An unverified core executes as arbitrary Python with network "
        f"access and the Anthropic API key. To run it anyway, consent "
        f"deliberately: re-run with --openant-core-unpinned, or set the "
        f"project's standing trust marker (/project trust config) — or "
        f"check the core out at the pin "
        f"({OPENANT_UPSTREAM_URL}@{OPENANT_PINNED_COMMIT[:12]})."
    )


def run_openant_scan(
    repo_path: str | Path,
    out_dir: str | Path,
    config: OpenAntConfig,
) -> dict[str, Any]:
    """Run OpenAnt scan and return a normalised result dict.

    Returns:
        pipeline_output_path (str | None)
        pipeline_output       (dict)
        token_usage           (dict)
        error                 (str | None)
        skipped               (bool)
        hard_error            (bool)  True when the scan was attempted and
                                      failed (timeout, launch failure,
                                      exit >= 2, missing output) — the
                                      target was NOT scanned. Absent/False
                                      on success. Not-configured cases
                                      raise RuntimeError instead (see
                                      ``_build_subprocess_env``).
    """
    repo_path = Path(repo_path)
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    # Run the core at its RESOLVED path. The documented install layout
    # is a symlink (<raptor-parent>/libs -> <clone>/libs), and the
    # symlink spelling breaks inside the mount-ns sandbox whenever it
    # crosses a directory the sandbox replaces (/tmp becomes a fresh
    # per-sandbox tmpfs, so a /tmp/libs/... cmd[0]/cwd exists on the
    # host but not in the child's view). PYTHONPATH already travels
    # resolved (_build_subprocess_env); cmd[0], cwd, and the tool_paths
    # bind must name the same real directory. Resolved BEFORE the
    # provenance/spawn-recheck reads below so every survey walks the
    # same real tree the child will execute.
    config.core_path = Path(config.core_path).resolve()
    if config.gate_provenance is not None:
        # The consent gate already surveyed this core: ITS enriched
        # record (worktree_clean / deviations / consent route) is the
        # record of note. Re-running the bare checkout_provenance here
        # both double-warned and REPLACED the gate's verdict with a
        # content-blind one — a consented tampered core was recorded
        # as pristine {matches: true}, the deviation surviving only as
        # a transient stderr warning.
        provenance = dict(config.gate_provenance)
    else:
        provenance = checkout_provenance(config.core_path)
        # No gate ran on this lane (env / auto-detect default), so the
        # content survey never executed: the record must say so
        # instead of reading as clean.
        provenance.setdefault("worktree_clean", "unknown")
    if config.expect_clean_pinned:
        drift = _spawn_recheck_failure(config.core_path)
        if drift is not None:
            result = _empty_result(drift, hard_error=True)
            result["core_provenance"] = provenance
            return result
    result = _run_subprocess(repo_path, out_dir, config)
    result["core_provenance"] = provenance
    return result


def _spawn_recheck_failure(core_path: Path) -> str | None:
    """Spawn-time re-verification for a run the consent gate admitted
    as a CLEAN PINNED checkout (no operator consent on file).

    The gate's verdict is computed at argv parse; the subprocess env
    is built at spawn — in /agentic an entire pattern-scan phase
    later. Content swapped in that window (shared or removable
    storage, any same-host writer) executed with network access and
    the API key on the strength of the stale verdict. Re-running the
    survey immediately before spawn narrows that window from
    minutes-to-hours to the recheck->exec instant (the residual race
    against a live concurrent writer is the attacker model, not a
    verification gap this function can close).

    Returns ``None`` when the core still verifies as a clean pinned
    checkout, else a hard-error message (the scan must NOT run).
    """
    prov = checkout_provenance(core_path)
    if prov["matches"] is not True:
        return (
            "OpenAnt core is no longer at the pinned commit at spawn "
            "time (it was a clean pinned checkout at the consent "
            "gate) — refusing to execute"
        )
    dirty = _pinned_tree_deviations(core_path)
    if dirty is None or dirty["modified"] or dirty["untracked"]:
        return (
            "OpenAnt core content changed between the consent gate "
            "and spawn — no longer a clean pinned checkout; refusing "
            "to execute"
        )
    return None


def will_mint_gateway(direct_consent: bool = False) -> bool:
    """Whether a scan run in THIS process would route the child through
    the dispatcher gateway (a dispatcher route, and no operator consent
    to direct-mode raw-key injection). Mirrors the mint predicate in
    :func:`_run_subprocess` — the forecast line's "before minting"
    placement keys on it. ``direct_consent`` is the run's
    ``direct_credential_consent`` value (the
    ``--expose-api-key-to-child`` flag)."""
    if not os.environ.get("RAPTOR_LLM_SOCKET"):
        return False
    return not (direct_consent and _operator_has_direct_credential())


def effective_model_id(model: str, direct_consent: bool = False) -> str:
    """The concrete model id this run's LLM calls will bill — the
    gateway-routed id on dispatcher-routed hosts (the install's
    Bedrock pin on that front), the pinned catalog id otherwise. This
    is the id the cost forecast prices. ``direct_consent`` as in
    :func:`will_mint_gateway`."""
    if will_mint_gateway(direct_consent):
        return _gateway_route(model)[1]
    return _OPENANT_MODEL_IDS[_normalized_model(model)]


def run_openant_parse(
    repo_path: str | Path,
    out_dir: str | Path,
    config: OpenAntConfig,
) -> dict[str, Any]:
    """Run the pinned CLI's ``parse`` step alone — the LLM-FREE phase
    (tree-sitter extraction; the pinned ``cmd_parse`` builds no LLM
    registry and dials nothing). Produces ``dataset.json`` in *out_dir*
    for the pre-spend unit census.

    Spawn posture is deliberately TIGHTER than the scan child's: no
    credential env var, no proxy route, and the network is blocked
    outright — a parse has no legitimate egress, and it executes the
    same external core over the same untrusted repo.

    Returns ``{"dataset": dict | None, "error": str | None}``; the
    dataset is the bounded-read ``dataset.json`` document on success.
    Never raises for child failures (the forecast is informational and
    must not block a run); configuration failures (missing core)
    propagate as RuntimeError exactly like the scan lane's env build.
    """
    repo_path = Path(repo_path)
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    config.core_path = Path(config.core_path).resolve()
    _refuse_core_of_the_project(config.core_path, repo_path)
    if config.expect_clean_pinned:
        drift = _spawn_recheck_failure(config.core_path)
        if drift is not None:
            return {"dataset": None, "error": drift}
    # gateway_active=True is the KEYLESS env shape: safe allowlist, no
    # ANTHROPIC_API_KEY, no proxy route — exactly what a no-egress
    # parse child should see. No llm-config staging: cmd_parse never
    # reads it.
    env = _build_subprocess_env(config, gateway_active=True)
    lang = (config.language if config.language in _OPENANT_CLI_LANGUAGES
            else "auto")
    cmd = [
        _find_venv_python(config.core_path), "-m", "openant",
        "parse", str(repo_path),
        "--output", str(out_dir),
        "--level", config.level,
        "--language", lang,
    ]
    logger.info(f"Running OpenAnt parse: {' '.join(str(c) for c in cmd)}")
    try:
        from core.sandbox.context import run as sandbox_run
        from core.sandbox.python_paths import python_tool_paths
        proc = sandbox_run(
            cmd,
            block_network=True,
            restrict_reads=True,
            target=str(repo_path),
            output=str(out_dir),
            tool_paths=[str(_tool_root(config.core_path))] + python_tool_paths(cmd[0]),
            caller_label="openant-parse",
            capture_output=True,
            text=True,
            max_capture_bytes=_CAPTURE_MAX_BYTES,
            timeout=config.timeout_seconds,
            env=env,
            env_caller_filtered=True,
            cwd=str(config.core_path),
        )
    except subprocess.TimeoutExpired:
        return {"dataset": None,
                "error": f"OpenAnt parse timed out after "
                         f"{config.timeout_seconds}s"}
    except Exception as exc:  # noqa: BLE001
        return {"dataset": None, "error": f"OpenAnt parse failed: {exc}"}
    if proc.stderr:
        try:
            _persist_capped(out_dir / "openant.parse.stderr.log",
                            proc.stderr)
        except OSError:
            pass
    if proc.returncode != 0:
        snippet = (proc.stderr or proc.stdout or "").strip()[:400]
        return {"dataset": None,
                "error": f"OpenAnt parse exited {proc.returncode}: "
                         f"{snippet}"}
    dataset = _load_json(out_dir / "dataset.json")
    if not dataset:
        return {"dataset": None,
                "error": f"OpenAnt parse produced no dataset.json in "
                         f"{out_dir}"}
    return {"dataset": dataset, "error": None}


def _run_subprocess(
    repo_path: Path,
    out_dir: Path,
    config: OpenAntConfig,
) -> dict[str, Any]:
    """Run OpenAnt as a subprocess with PYTHONPATH=config.core_path.

    Using PYTHONPATH (subprocess-scoped) instead of sys.path.insert prevents
    OpenAnt's `core/` package from shadowing Raptor's `core/` in this process.

    cwd is set to config.core_path so that Python's implicit '' sys.path entry
    (the working directory) resolves to openant-core rather than Raptor's repo
    root — which also contains a `core/` package and would otherwise shadow it.
    """
    # An unmigrated config must not lead to another credential source.
    from core.llm.litellm_migration import require_migrated
    require_migrated()

    # Credential posture, decided ONCE and threaded through env build
    # and staging: the credential-isolating dispatcher gateway is the
    # DEFAULT whenever a dispatcher route exists — the child scans an
    # untrusted repository with network access, so it gets a scoped,
    # budget-capped, revocable child token, never the operator's raw
    # key. Direct mode (raw ANTHROPIC_API_KEY in the child env) runs
    # only under explicit per-run consent
    # (config.direct_credential_consent, the
    # --expose-api-key-to-child flag). A direct credential with NO
    # dispatcher route and NO consent refuses — silently injecting
    # the raw key is the exposure this gate closes. Keyless WITHOUT a
    # dispatcher keeps the pre-gateway behavior (the child's own
    # startup probe reports the missing credential).
    gateway: dict[str, Any] | None = None
    direct = _operator_has_direct_credential()
    if not (direct and config.direct_credential_consent):
        try:
            gateway = _mint_gateway_credentials(config)
        except RuntimeError as e:
            # Dispatcher present but the gateway could not be armed —
            # fail the scan with the dispatcher's error instead of
            # paying to spawn a child that dies at its auth probe
            # with a misleading message.
            return _empty_result(
                f"OpenAnt dispatcher gateway unavailable: {e}",
                hard_error=True,
            )
        if gateway is None and direct:
            return _empty_result(
                "a direct Anthropic credential is configured but no "
                "dispatcher route exists to isolate it "
                "(RAPTOR_LLM_SOCKET unset) — refusing to inject the "
                "raw API key into the network-enabled OpenAnt child. "
                "Run through the RAPTOR launcher (the dispatcher "
                "gateway hands the child a scoped token instead), or "
                "consent to the exposure explicitly with "
                "--expose-api-key-to-child (/agentic: "
                "--openant-expose-api-key-to-child)",
                hard_error=True,
            )
    if gateway is None and direct:
        # Only reachable under explicit consent (the unconsented
        # direct-without-dispatcher case refused above; consented runs
        # skip the mint entirely) — say loudly that the raw key rides
        # into the child for this run.
        logger.warning(
            "openant: --expose-api-key-to-child consent — injecting "
            "the raw Anthropic API key into the network-enabled "
            "OpenAnt child's environment (direct mode; the "
            "dispatcher-gateway credential isolation is bypassed for "
            "this run)")
    if config.gateway_budget_usd is not None and gateway is None:
        # The operator asked for a raised gateway cap but this run
        # never mints: loud, so a raise typed on a direct-credential
        # host is not mistaken for a granted limit (the operator's
        # own key and its account limits apply instead).
        logger.warning(
            "openant: gateway budget override $%.2f has no effect on "
            "this run — the child is not gateway-minted (direct "
            "credential, or no dispatcher route)",
            float(config.gateway_budget_usd))
    if config.resume_seeded and gateway is not None:
        # Resume on a gateway host: the seeded checkpoint identity
        # sidecars carry the PRIOR dispatcher's loopback port in their
        # config_base_url; rebase them to this run's port (and nothing
        # else) so the upstream adopt gate compares real backend
        # identity instead of ephemeral transport plumbing — see
        # resume.rebase_gateway_fingerprints for the guard rails.
        from .resume import rebase_gateway_fingerprints
        rebase_gateway_fingerprints(out_dir, gateway["base_url"])
    try:
        env = _build_subprocess_env(config, gateway_active=gateway is not None)
        # Model selection: the child resolves `--llm-config raptor-<model>`
        # from $XDG_CONFIG_HOME/openant/config.json — point it at the
        # run-local staged copy (see _stage_llm_config for why not the
        # operator's real ~/.config file).
        env["XDG_CONFIG_HOME"] = str(
            _stage_llm_config(out_dir, config.model, gateway=gateway))
        return _spawn_and_collect(repo_path, out_dir, config, env)
    finally:
        # Both halves of the credential teardown, on EVERY exit path
        # (success, timeout, launch failure, staging failure): the
        # scrub removes the on-disk token/keys, the settlement revokes
        # the gateway token server-side.
        _scrub_stage(out_dir)
        if gateway is not None:
            _settle_gateway(gateway, out_dir)


def _spawn_and_collect(
    repo_path: Path,
    out_dir: Path,
    config: OpenAntConfig,
    env: dict[str, str],
) -> dict[str, Any]:
    """The sandboxed spawn + output collection half of
    :func:`_run_subprocess` (credential setup/teardown lives there)."""
    cmd = _build_command(repo_path, out_dir, config)

    logger.info(f"Running OpenAnt: {' '.join(str(c) for c in cmd)}")
    try:
        from core.sandbox.context import run as sandbox_run
        from core.sandbox.python_paths import python_tool_paths
        proc = sandbox_run(
            cmd,
            block_network=False,
            restrict_reads=True,
            target=str(repo_path),
            output=str(out_dir),
            # The core and clone-level assets are executable tool inputs,
            # so keep their existing read-only tool-root grant. The target
            # and output trees supply the repository and run-local staged
            # config. Read restriction does not grant the operator home or
            # parent material roots. The selected Python runtime below gets
            # only the existing helper's narrow tool grants, not its prefix
            # or HOME wholesale. This does not permit a fallback when
            # live key custody requires the enforced native backend.
            tool_paths=[str(_tool_root(config.core_path))] + python_tool_paths(cmd[0]),
            caller_label="openant",
            capture_output=True,
            text=True,
            max_capture_bytes=_CAPTURE_MAX_BYTES,
            timeout=config.timeout_seconds,
            env=env,
            # The env above IS get_safe_env-derived; the one
            # DANGEROUS_ENV_VARS member present (PYTHONPATH) is the
            # intentional, validated core-path override — strict_env
            # would strip it, so this acknowledgement is the honest
            # spelling of "filtered upstream" (and retires the per-run
            # operational-hygiene warning).
            env_caller_filtered=True,
            cwd=str(config.core_path),
        )
    except subprocess.TimeoutExpired:
        return _empty_result(
            f"OpenAnt timed out after {config.timeout_seconds}s",
            hard_error=True,
        )
    except Exception as exc:  # noqa: BLE001
        return _empty_result(f"OpenAnt launch failed: {exc}", hard_error=True)

    # Persist BOTH streams so debugging isn't capped at the truncated
    # snippet we surface to the caller (long warnings can push the
    # actual error past the truncation point). stdout matters as much
    # as stderr: the pinned CLI reports its errors as a
    # machine-readable JSON document on STDOUT ({"status": "error",
    # "errors": [...]}) with only progress lines on stderr — a
    # stderr-only capture loses the actual failure. Capped byte-true
    # at STDERR_MAX_BYTES (1 MiB) so a misbehaving subprocess cannot
    # fill the disk by spamming a stream in a tight loop (see
    # _persist_capped, which also owns the no-follow hardening: the
    # CHILD owns the writable out_dir while it runs, and a pre-planted
    # openant.*.log symlink would otherwise steer this UNSANDBOXED
    # parent into writing child-controlled bytes at a child-chosen
    # host path).
    def _persist_stream(content: str | None, name: str) -> None:
        if not content:
            return
        try:
            _persist_capped(out_dir / name, content)
        except OSError:
            pass

    _persist_stream(proc.stderr, "openant.stderr.log")

    if proc.returncode not in (0, 1):
        _persist_stream(proc.stdout, "openant.stdout.log")
        # Surface the cause, not just progress lines: stderr leads, and
        # the stdout tail JOINS whenever it parses as the upstream
        # error document — regardless of how chatty stderr was, since a
        # long progress line must not crowd the actual error out of the
        # snippet (pre-fix the snippet showed operators "[Scan] LLM
        # config: ..." while the real error sat in discarded stdout).
        snippet = (proc.stderr or "").strip()[:600]
        stdout_text = (proc.stdout or "").strip()
        join_stdout = len(snippet) < 40
        if not join_stdout and stdout_text:
            try:
                doc = json.loads(stdout_text)
                join_stdout = (isinstance(doc, dict)
                               and doc.get("status") == "error")
            except ValueError:
                pass
        if join_stdout and stdout_text:
            snippet = f"{snippet} | stdout: {stdout_text[-600:]}".strip(" |")
        return _empty_result(
            f"OpenAnt exited {proc.returncode}: {snippet} "
            f"(full streams in {out_dir}/openant.stderr.log and "
            f"openant.stdout.log)",
            hard_error=True,
        )

    pipeline_output_path = out_dir / "pipeline_output.json"
    pipeline_output = _load_json(pipeline_output_path)
    if not pipeline_output:
        return _empty_result(
            f"OpenAnt produced no pipeline_output.json in {out_dir}",
            hard_error=True,
        )

    token_usage = _extract_usage(proc.stdout, pipeline_output)
    return {
        "pipeline_output_path": str(pipeline_output_path),
        "pipeline_output": pipeline_output,
        "token_usage": token_usage,
        "error": None,
        "skipped": False,
    }


def _persist_stderr(out_dir: Path, stderr: str) -> None:
    """Write the subprocess stderr to ``openant.stderr.log`` —
    byte-true capped, hardened; see :func:`_persist_capped`, which
    the stdout error-document persist shares."""
    _persist_capped(out_dir / "openant.stderr.log", stderr)


def _persist_capped(path: Path, content: str) -> None:
    """Persist one subprocess stream, byte-true capped at
    :data:`STDERR_MAX_BYTES` with the truncation notice INSIDE the
    cap (a char-count slice admitted up to 4x the budget in UTF-8 and
    appended the notice past it). Explicit encoding: the content
    quotes hostile target text — an encoding-less write crashed under
    a C locale exactly when the content was non-ASCII. Written
    no-follow with the pre-existing name unlinked first: the CHILD
    owns the writable out_dir while it runs, and a pre-planted log
    symlink would otherwise steer this UNSANDBOXED parent into
    writing child-controlled bytes at a child-chosen host path."""
    raw = content.encode("utf-8", "replace")
    if len(raw) > STDERR_MAX_BYTES:
        notice = (
            f"\n\n[truncated — original was {len(raw)} bytes, "
            f"capped at {STDERR_MAX_BYTES}]\n"
        )
        keep = max(0, STDERR_MAX_BYTES - len(notice.encode("utf-8")))
        content = raw[:keep].decode("utf-8", "ignore") + notice
    try:
        path.unlink()
    except FileNotFoundError:
        pass
    fd = os.open(
        path,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
        0o644,
    )
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(content)


def _find_venv_python(core_path: Path) -> str:
    """Return the Python executable that has OpenAnt's tree-sitter bindings.

    BUG-R-017: sys.executable (Raptor's Python) lacks tree-sitter-c,
    tree-sitter-ruby, tree-sitter-php, tree-sitter-javascript. Those packages
    are only installed in OpenAnt's own venv at core_path/.venv/bin/python3.
    Prefer that venv Python; fall back to sys.executable if the venv is
    absent — LOUDLY: the consent gate's documented refusal remedy
    ("re-clone at the pin") produces exactly this venv-less shape, and a
    silent fallback silently dropped four languages from the scan.

    Versioned interpreter names are discovered by glob instead of a
    hand-picked list (which ended at python3.13 and silently missed a
    python3.14-only venv without a ``python3`` symlink).

    Uses os.access(path, os.X_OK) instead of .exists() to avoid returning a
    venv Python that exists on disk but is not executable (e.g., wrong mode bits).
    """
    bin_dir = core_path / ".venv" / "bin"
    versioned: list[tuple[int, str]] = []
    try:
        for entry in bin_dir.glob("python3.*"):
            suffix = entry.name[len("python3."):]
            if suffix.isdigit():
                versioned.append((int(suffix), entry.name))
    except OSError:
        pass
    names = ["python3",
             *(name for _, name in sorted(versioned, reverse=True)),
             "python"]
    for candidate in names:
        venv_python = bin_dir / candidate
        if os.access(venv_python, os.X_OK):
            return str(venv_python)
    logger.warning(
        "OpenAnt venv interpreter not found under %s — falling back to "
        "the launching Python (%s), which typically lacks the "
        "tree-sitter grammars for c, ruby, php and javascript "
        "(BUG-R-017): findings in those languages will be missed. "
        "Create the venv per the OpenAnt setup docs to restore them.",
        bin_dir, sys.executable,
    )
    return sys.executable


def _normalized_model(model: str) -> str:
    """Clamp *model* to the names the integration can translate.

    Both argv surfaces (/openant --model, /agentic --openant-model)
    already validate against {sonnet, opus}; the remaining unvalidated
    lane is ``OpenAntConfig.from_env`` reading a raw ``$OPENANT_MODEL``.
    An untranslatable name warns loudly and falls back to ``sonnet`` —
    the same warn-and-fall-back posture as ``config.env_choice`` —
    rather than shipping a profile the upstream provider would reject
    mid-scan.
    """
    if model in _OPENANT_MODEL_IDS:
        return model
    logger.warning(
        "OpenAnt model %r has no pinned model-id mapping "
        "(choices: %s); using sonnet",
        str(model)[:60], ", ".join(sorted(_OPENANT_MODEL_IDS)),
    )
    return "sonnet"


def _llm_profile_name(model: str) -> str:
    """The RAPTOR-owned llm-config profile name for *model*."""
    return f"raptor-{_normalized_model(model)}"


def _operator_has_direct_credential() -> bool:
    """Whether the CHILD can authenticate to Anthropic without the
    gateway.

    Direct surfaces, in the order the pinned upstream consumes them:
    ``$ANTHROPIC_API_KEY`` in this process's env (forwarded to the
    child; the SDK reads it when the provider entry carries no key),
    a key-bearing ``anthropic`` provider entry in the operator's
    config.json (the raptor-<model> profile binds provider
    ``"anthropic"``), or the legacy v1 top-level ``api_key`` (which
    upstream's parser projects into that same provider). A keyless
    ``anthropic`` entry (``api_key: null``) is NOT direct — the SDK
    falls back to the absent env var and dies at the startup probe,
    which is exactly the shape the gateway exists to serve.
    """
    if os.environ.get("ANTHROPIC_API_KEY"):
        return True
    src = _operator_config_path()
    if not src.exists():
        return False
    data = load_json(src, max_bytes=_OUTPUT_MAX_BYTES)
    if not isinstance(data, dict):
        return False
    if data.get("api_key"):
        return True
    providers = data.get("llm_providers")
    if isinstance(providers, dict):
        entry = providers.get("anthropic")
        if isinstance(entry, dict) and entry.get("api_key"):
            return True
    return False


def _mint_gateway_credentials(config: OpenAntConfig) -> dict[str, Any] | None:
    """Mint the run's scoped gateway credential + loopback route.

    Returns ``None`` when no dispatcher route exists in this process
    (``RAPTOR_LLM_SOCKET`` unset — direct ``raptor_openant.py``
    invocations, or the launcher's env-direct fallback). Raises
    ``RuntimeError`` when the dispatcher is present but the loopback
    enable or the mint is refused: the gateway is the default
    credential posture, so a failed mint is a hard error at the
    posture site — falling back to injecting the raw operator key
    would silently convert a dispatcher hiccup into a credential
    exposure, and on keyless hosts the dispatcher's own error beats
    the misleading auth failure the child would report.

    The token is scoped to THIS scan: model allowlist pinned to the
    run's model id, TTL sized to the subprocess timeout plus slack,
    USD budget and request cap per the constants above. The returned
    dict carries the secret ``token`` (staged-config-only — never log
    it), the loggable ``token_id``, the granted ``budget_usd``, and
    the ``base_url`` the pinned anthropic adapter dials (the SDK
    appends ``/v1/messages``, so the dispatcher's ``/anthropic``
    provider prefix rides the base URL path).
    """
    if not os.environ.get("RAPTOR_LLM_SOCKET"):
        return None
    from core.llm.dispatcher.client import (
        enable_child_loopback,
        mint_child_token,
    )
    port = enable_child_loopback()
    route, model_id = _gateway_route(config.model)
    budget_usd = _GATEWAY_BUDGET_USD
    request_budget = _GATEWAY_REQUEST_BUDGET
    if config.gateway_budget_usd is not None:
        budget_usd = float(config.gateway_budget_usd)
        # The anti-runaway request cap scales UP with the raised
        # budget (same requests-per-dollar headroom as the shipped
        # pair) instead of growing a second knob: a raised budget
        # behind the fixed 10k cap would trip requests-first on
        # exactly the large-tree scans the raise exists for,
        # silently defeating it. It never scales DOWN on a lowered
        # budget — the USD budget is the operative spend bound, and
        # shrinking the cap would promote the retry-loop backstop
        # into the binding limit.
        import math
        scaled = (_GATEWAY_REQUEST_BUDGET
                  * budget_usd / _GATEWAY_BUDGET_USD)
        if not math.isfinite(scaled):
            # The CLI validator refuses budgets in this range, but
            # programmatic callers set the config field directly —
            # fail the mint honestly (RuntimeError is this
            # function's documented failure contract, caught at the
            # posture site) instead of letting math.ceil's
            # OverflowError escape uncaught.
            raise RuntimeError(
                "gateway budget override too large to scale the "
                "anti-runaway request cap")
        request_budget = max(_GATEWAY_REQUEST_BUDGET, math.ceil(scaled))
    minted = mint_child_token(
        budget_usd=budget_usd,
        models=[model_id],
        ttl_s=int(config.timeout_seconds) + _GATEWAY_TTL_SLACK_S,
        request_budget=request_budget,
        label="openant",
    )
    logger.info(
        "openant: routing the child through the dispatcher gateway — "
        "the raw operator credential stays out of the child env "
        "(token %s, budget $%.2f, route %s, model %s)",
        minted["token_id"], float(minted.get("budget_usd") or 0.0),
        route, model_id,
    )
    return {
        "token": minted["token"],
        "token_id": minted["token_id"],
        "budget_usd": float(minted.get("budget_usd") or budget_usd),
        "base_url": f"http://127.0.0.1:{port}{route}",
        "model_id": model_id,
    }


def _gateway_route(model: str) -> tuple[str, str]:
    """Resolve the dispatcher front the gateway child dials:
    ``(provider path prefix, model id)``.

    The dispatcher fronts either the first-party API or Bedrock's
    Mantle leg, and the install-level truth for which is the same
    signal proxy-mode CC children trust: ``CLAUDE_CODE_USE_BEDROCK``
    (spawn_worker forwards the routing family into this process). On
    the Bedrock front the model id follows the CC adjudication too —
    the install's own model pin, Mantle-normalized: a Bedrock account
    serves what it is ENTITLED to, and requesting the integration's
    pinned catalog id there fails with an upstream permission error
    regardless of how correct the id is. The pin substitution is
    operator-owned input (their env), logged loudly below; only when
    no pin exists does the Mantle-normalized catalog id ride (and its
    entitlement failure surfaces honestly from upstream). The
    first-party front keeps the pinned catalog id unchanged.
    """
    pinned = _OPENANT_MODEL_IDS[_normalized_model(model)]
    if not os.environ.get("CLAUDE_CODE_USE_BEDROCK"):
        return "/anthropic", pinned
    from core.llm.bedrock_prefixes import mantle_model_id
    install_pin = os.environ.get("ANTHROPIC_MODEL", "").strip()
    if install_pin:
        model_id = mantle_model_id(install_pin)
        if model_id != mantle_model_id(pinned):
            logger.info(
                "openant: gateway rides the install's Bedrock model "
                "pin %s (requested %r maps to %s, which only the "
                "account's entitlements could serve)",
                model_id, str(model)[:40], mantle_model_id(pinned),
            )
        return "/bedrock/mantle", model_id
    return "/bedrock/mantle", mantle_model_id(pinned)


def _settle_gateway(gateway: dict[str, Any], out_dir: Path) -> None:
    """Post-run settlement for the gateway credential: read the
    dispatcher-booked spend, REVOKE the token server-side (the staged
    config scrub removes the on-disk copy; this kills the authority
    itself — a token that only died on disk could still be replayed
    by anything that read the stage while the child ran), log the
    ledger line, and persist the spend record for the operator.

    Best-effort by design — the scan outcome is already decided; a
    settlement failure warns and never masks it. The record carries
    the public token_id only, never the token value.
    """
    from core.llm.dispatcher.client import (
        child_token_spend,
        revoke_child_token,
    )
    spend: dict[str, Any] = {}
    try:
        spend = child_token_spend(gateway["token_id"])
    except (RuntimeError, OSError) as e:
        logger.warning("openant: gateway spend read failed: %s", e)
    try:
        revoke_child_token(gateway["token_id"])
    except (RuntimeError, OSError) as e:
        logger.warning(
            "openant: gateway token revoke failed (token %s expires by "
            "TTL): %s", gateway["token_id"], e,
        )
    logger.info(
        "openant: gateway spend $%.4f of $%.2f budget (%s requests, "
        "token %s)",
        spend.get("spent_usd") or 0.0, gateway["budget_usd"],
        spend.get("requests_made", "?"), gateway["token_id"],
    )
    try:
        # save_json is atomic (tempfile + rename) — a child-planted
        # symlink at this name is replaced, never followed.
        save_json(out_dir / "openant-gateway-spend.json", {
            "token_id": gateway["token_id"],
            "budget_usd": gateway["budget_usd"],
            "dispatcher_spent_usd": spend.get("spent_usd", 0.0),
            "requests_made": spend.get("requests_made", 0),
            "unpriced_requests": spend.get("unpriced_requests", 0),
            "last_model": spend.get("last_model"),
            "status": spend.get("status"),
        })
    except OSError as e:
        logger.warning(
            "openant: openant-gateway-spend.json write failed: %s", e,
        )


def _operator_config_path() -> Path:
    """The config.json the pinned CLI would resolve in THIS process's
    environment — mirrors upstream ``registry.default_config_path()``
    ($XDG_CONFIG_HOME/openant/config.json, else
    ~/.config/openant/config.json)."""
    xdg = os.environ.get("XDG_CONFIG_HOME", "").strip()
    base = Path(xdg) if xdg else Path.home() / ".config"
    return base / "openant" / "config.json"


def _stage_llm_config(
    out_dir: Path,
    model: str,
    gateway: dict[str, Any] | None = None,
) -> Path:
    """Stage a run-local OpenAnt config.json carrying RAPTOR's profile.

    The pinned CLI selects models via ``--llm-config <profile>`` read
    from ``$XDG_CONFIG_HOME/openant/config.json`` (no config-path CLI
    override exists at the pin). RAPTOR must therefore materialise a
    profile binding its selected model — this writes it to a RUN-LOCAL
    copy under *out_dir* and the subprocess env points
    ``XDG_CONFIG_HOME`` at it, deliberately NOT into the operator's
    real ``~/.config/openant/config.json``:

    * the operator's file is never mutated (no RAPTOR-authored entries
      left behind, no write races with concurrent runs or the
      operator's own ``openant llm-config`` edits);
    * the mount-ns sandbox lane binds only target/output/tool paths —
      ``~/.config`` is not in the child's filesystem view, a run-local
      file under the (bound, writable) out_dir always is.

    The operator's existing config is MERGED, not shadowed: providers
    and foreign llm-config profiles are copied verbatim so a custom
    ``anthropic`` provider entry (base_url, thinking policy) still
    applies; only the RAPTOR-owned keys are written — the
    ``raptor-<model>`` profile, plus (gateway posture only) the
    ``raptor-gateway`` provider entry. No credential is invented —
    in the direct posture the profile references provider
    ``"anthropic"``, which upstream synthesises from
    ``$ANTHROPIC_API_KEY`` when config.json defines no such provider;
    in the gateway posture the entry's api_key is the run's minted
    child token and its base_url the dispatcher's loopback plane
    (with the ``/anthropic`` provider prefix on the path — the SDK
    appends ``/v1/messages`` under it), so the profile binds
    ``raptor-gateway`` instead — and operator-authored provider
    api_keys merged from the real config are NULLED in the staged
    copy (non-credential fields kept), because the gateway posture's
    whole point is that the child never sees an operator credential.
    The staged copy may carry operator-authored provider api_keys
    (direct posture) and/or the scoped token (gateway posture), so
    the directory is created 0700 and the file written 0600 — and the
    whole stage is scrubbed the moment the child exits
    (:func:`_scrub_stage`), with the token ALSO revoked server-side
    (:func:`_settle_gateway`).

    Returns the staged XDG_CONFIG_HOME directory.
    """
    raw: dict[str, Any] = {"$schema_version": 2}
    src = _operator_config_path()
    if src.exists():
        data = load_json(src, max_bytes=_OUTPUT_MAX_BYTES)
        if isinstance(data, dict):
            raw = data
        else:
            # A malformed operator config would hard-error the upstream
            # scan anyway; staging a fresh one keeps the scan the
            # operator asked for running (their custom providers are
            # named in the warning, never silently dropped).
            logger.warning(
                "OpenAnt config %s is not a JSON object — staging a "
                "fresh run-local config without it (custom providers "
                "in that file will not apply to this run)", src,
            )
    configs = raw.get("llm_configs")
    if not isinstance(configs, dict):
        if configs is not None:
            logger.warning(
                "OpenAnt config %s: 'llm_configs' is not a JSON object "
                "— replacing it in the run-local staged copy", src,
            )
        configs = {}
        raw["llm_configs"] = configs
    model = _normalized_model(model)
    provider_name = "anthropic"
    model_id = _OPENANT_MODEL_IDS[model]
    if gateway is not None:
        provider_name = _GATEWAY_PROVIDER_NAME
        # The route-resolved id (see _gateway_route): the pinned
        # catalog id on the first-party front, the install's
        # Mantle-normalized pin on the Bedrock front.
        model_id = gateway["model_id"]
        providers = raw.get("llm_providers")
        if not isinstance(providers, dict):
            providers = {}
            raw["llm_providers"] = providers
        # Gateway posture is the credential-ISOLATING posture: the
        # child's only credential is the scoped token, so operator-
        # authored api_keys merged from the real config.json must not
        # ride into the child-readable staged copy (the child executes
        # external code over an untrusted repo — a key in its config
        # file is as exposed as one in its env). Provider entries keep
        # their non-credential fields (base_url, thinking policy);
        # only the key values are nulled, and only in the run-local
        # copy — the operator's file is untouched.
        _scrubbed = 0
        if raw.pop("api_key", None):  # legacy top-level credential
            _scrubbed += 1
        for _entry in providers.values():
            if isinstance(_entry, dict) and _entry.get("api_key"):
                _entry["api_key"] = None
                _scrubbed += 1
        if _scrubbed:
            logger.info(
                "openant: removed %d operator credential(s) from the "
                "run-local staged config — the gateway child's only "
                "credential is its scoped dispatcher token",
                _scrubbed)
        if _GATEWAY_PROVIDER_NAME in providers:
            # RAPTOR-owned namespace, like the raptor-<model> profile
            # key — replaced in the run-local copy only.
            logger.warning(
                "OpenAnt config defines provider %r — replacing it in "
                "the run-local staged copy (the name is RAPTOR-owned; "
                "the operator file is untouched)", _GATEWAY_PROVIDER_NAME,
            )
        providers[_GATEWAY_PROVIDER_NAME] = {
            "type": "anthropic",
            "api_key": gateway["token"],
            "base_url": gateway["base_url"],
        }
    configs[_llm_profile_name(model)] = {
        phase: {"provider": provider_name, "model": model_id}
        for phase in _OPENANT_LLM_PHASES
    }

    xdg_home = out_dir / _XDG_STAGE_DIRNAME
    # Fresh-recreate, never reuse: the CHILD owns the writable out_dir
    # while it runs — a hostile scan could replace a previous stage (or
    # any component inside it) with a symlink so the NEXT stage into
    # the same out_dir writes the merged operator config, provider keys
    # included, THROUGH the link into an attacker-chosen directory (and
    # chmods the victim). Remove whatever sits at the stage path
    # without following it, then build from nothing — the chmod then
    # only ever lands on a directory this call just created.
    _scrub_stage(out_dir)
    if os.path.lexists(xdg_home):
        raise OSError(f"could not remove previous OpenAnt config stage {xdg_home}")
    with scratch_dir("raptor-openant-config-", dir=out_dir) as scratch:
        tree = scratch / "xdg"
        tree.mkdir(mode=0o700)
        cfg_dir = tree / "openant"
        cfg_dir.mkdir()
        # Private directory before any content lands, then 0600 atomic
        # file write (save_json). Setup failure also removes partial
        # credentials.
        save_json(cfg_dir / "config.json", raw, mode=0o600)
        os.rename(tree, xdg_home)
    return xdg_home


def _scrub_stage(out_dir: Path) -> None:
    """Remove the staged XDG view once the child has exited.

    The staged config.json can carry operator-authored provider
    api_keys (merged in from the operator's real config). Nothing
    reads the stage after the subprocess exits, but the run directory
    outlives the run — it ships in /project export archives, whose zip
    transport strips the 0600 — so the key-bearing view is removed the
    moment the child no longer needs it. Best-effort by design: a
    scrub failure logs and never masks the scan result.
    """
    stage = out_dir / _XDG_STAGE_DIRNAME
    try:
        if stage.is_symlink() or (os.path.lexists(stage) and not stage.is_dir()):
            stage.unlink()
        elif stage.exists():
            rmtree_hardened(stage)
    except OSError:
        pass
    if os.path.lexists(stage):
        logger.warning(
            "openant: staged config scrub incomplete for %s — the "
            "file can carry operator provider keys; remove it by hand",
            stage,
        )


def _tool_root(core_path: Path) -> Path:
    """The directory the sandbox must bind for the OpenAnt toolchain.

    The pinned CLI reads clone-level assets — ``config/languages.json``
    (and ``config/models.json`` beside it) — located by an UPWARD
    search from the core module (``core/language_registry.py``,
    ``_search_upward``). In the documented monorepo layout those live
    two levels above the core (``<clone>/config/...`` with the core at
    ``<clone>/libs/openant-core``), so binding only the core directory
    leaves the mount-ns child unable to find them: the scan exits 2
    with upstream's "installation problem" error while the same
    invocation works outside the sandbox.

    The bound is STRUCTURAL, not a bare probe walk: the clone toplevel
    is accepted only when the documented monorepo shape holds (the
    core sits at ``<clone>/libs/openant-core``) and the anchor is
    neither the filesystem root nor the operator home. A probe-only
    upward walk (upstream's own is 6 levels) would let a core vendored
    two levels below ``/`` or ``$HOME`` bind that ENTIRE tree
    read-only into a network-enabled child on the strength of one
    stray, user-creatable ``config/languages.json``. When the shape
    does not hold, bind the core alone and let the child fail with
    upstream's own clear diagnostic (naming $OPENANT_LANGUAGES_CONFIG
    and the searched roots).
    """
    if (core_path / "config" / "languages.json").is_file():
        return core_path
    parent = core_path.parent
    clone = parent.parent
    if (
        parent.name == "libs"
        and _clone_anchor_ok(clone)
        and (clone / "config" / "languages.json").is_file()
    ):
        return clone
    return core_path


def _clone_anchor_ok(clone: Path) -> bool:
    """Whether *clone* may be bound wholesale as the toolchain root.

    Refuses the filesystem root and the operator home outright — even
    when the monorepo shape and the config probe both match, binding
    either would expose the entire tree read-only to a
    network-enabled child.
    """
    return clone != Path(clone.anchor) and clone != Path.home()


def _build_command(
    repo_path: Path,
    out_dir: Path,
    config: OpenAntConfig,
) -> list[str]:
    _refuse_core_of_the_project(config.core_path, repo_path)
    python_exe = _find_venv_python(config.core_path)
    # BUG-R-018: not all language names are valid --language CLI choices.
    # Languages like 'zig' are auto-detected but not exposed as CLI values.
    # Fall back to 'auto' for unrecognized language strings.
    lang = config.language if config.language in _OPENANT_CLI_LANGUAGES else "auto"
    cmd: list[str] = [
        python_exe, "-m", "openant",
        "scan", str(repo_path),
        "--output", str(out_dir),
        # The pinned CLI removed --model (an argv --model is an
        # unconditional argparse error); model selection travels as the
        # staged llm-config profile — see _stage_llm_config.
        "--llm-config", _llm_profile_name(config.model),
        "--level", config.level,
        "--language", lang,
        "--workers", str(config.workers),
        "--no-report",
    ]
    if not config.enhance:
        cmd.append("--no-enhance")
    if config.verify:
        cmd.append("--verify")
    return cmd


def _build_subprocess_env(
    config: OpenAntConfig,
    *,
    gateway_active: bool = False,
) -> dict[str, str]:
    if gateway_active:
        # Gateway posture: the child's only egress is the dispatcher's
        # loopback plane, so it gets NEITHER the proxy route (an
        # http_proxy var would steer the SDK's http://127.0.0.1 dial
        # into the egress proxy, which cannot reach this host's
        # loopback — and the child has no business learning the
        # egress topology it doesn't use) NOR a provider credential
        # env var (its credential is the scoped token inside the
        # staged config; the dispatcher holds the real key).
        safe = RaptorConfig.get_safe_env()
    else:
        # preserve_proxy: this child's entire purpose is provider-API
        # egress (OpenAnt calls the Anthropic API directly), so it gets
        # the operator's launch-time proxy route — same adjudication as
        # the dispatcher's own worker spawn, and unlike sandboxed TARGET
        # children (which get the default strip because they must not
        # learn the egress topology). Without it, a mandatory-egress-proxy
        # host resolves the profile, builds the adapter, and dies at the
        # first connection.
        safe = RaptorConfig.get_safe_env(preserve_proxy=True)
        safe["ANTHROPIC_API_KEY"] = os.environ.get("ANTHROPIC_API_KEY", "")
    # Resolve to absolute path so .. / symlinks / relative components cannot be
    # used to redirect Python's import resolution to an attacker-controlled dir
    # if OPENANT_CORE is set to an untrusted value.
    # Re-raise FileNotFoundError as RuntimeError so callers have a single
    # exception type to handle at the boundary (cleanup C-1 from /work-audit).
    try:
        resolved = config.core_path.resolve(strict=True)
    except FileNotFoundError as e:
        raise RuntimeError(
            f"OpenAnt core path does not exist: {config.core_path} "
            f"(set OPENANT_CORE to a valid libs/openant-core directory)"
        ) from e
    if not (resolved / "core" / "scanner.py").exists():
        raise RuntimeError(f"PYTHONPATH target {resolved} is not an openant-core directory")
    # Exactly the validated core path — never the ambient PYTHONPATH
    # tail. PYTHONPATH is on DANGEROUS_ENV_VARS (redirects Python
    # module imports); get_safe_env() drops it by design, and
    # re-appending the raw os.environ value re-opened the exact
    # env-poisoning lane the allowlist exists to close (the child runs
    # with network and ANTHROPIC_API_KEY). OpenAnt needs only its own
    # core directory on the path.
    safe["PYTHONPATH"] = str(resolved)
    return safe


def _load_json(path: Path) -> dict:
    """Bounded read of an OpenAnt output document (core.json.load_json
    already warns on parse failure / over-budget files)."""
    data = load_json(path, max_bytes=_OUTPUT_MAX_BYTES)
    return data if isinstance(data, dict) else {}


def _extract_usage(stdout: str, pipeline_output: dict) -> dict[str, Any]:
    try:
        data = json.loads(stdout)
        if isinstance(data, dict):
            usage = data.get("data", {}).get("usage")
            if usage:
                return usage
    except (json.JSONDecodeError, AttributeError):
        pass
    stats = pipeline_output.get("pipeline_stats") or {}
    costs = stats.get("costs") or {}
    total_cost = sum(
        v.get("actual", 0) for v in costs.values() if isinstance(v, dict)
    )
    return {"total_cost_usd": total_cost}


def _empty_result(error: str, *, hard_error: bool) -> dict[str, Any]:
    """Skipped-scan result. ``hard_error`` distinguishes an attempted
    scan that FAILED (the caller must not report the target as scanned
    clean) from a scan that never applied."""
    return {
        "pipeline_output_path": None,
        "pipeline_output": {"findings": []},
        "token_usage": {},
        "error": error,
        "skipped": True,
        "hard_error": hard_error,
    }
