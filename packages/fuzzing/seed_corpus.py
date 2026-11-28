"""Prepare deterministic fuzzing seed corpora from project fixtures.

The helper is intentionally conservative: it copies small parser/input fixtures into
kind-specific seed directories and records a manifest without printing or storing
file contents. Sensitive-looking files are skipped by default so generated corpora
can be shared with fuzzing runs and CI artifacts more safely.
"""

from __future__ import annotations

import hashlib
import logging
import os
import shutil
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING

from core.atomic_fs import write_new_bytes
from core.json import load_json, load_json_bounded, save_json
from core.paths import confine

if TYPE_CHECKING:
    from collections.abc import Iterable

logger = logging.getLogger(__name__)

TEXT_EXTENSIONS = {
    ".cfg": "text",
    ".conf": "text",
    ".csv": "csv",
    ".html": "html",
    ".htm": "html",
    ".ini": "text",
    ".json": "json",
    ".jsonl": "json",
    ".md": "text",
    ".svg": "xml",
    ".toml": "text",
    ".txt": "text",
    ".xml": "xml",
    ".yaml": "yaml",
    ".yml": "yaml",
}

BINARY_EXTENSIONS = {
    ".bmp",
    ".bin",
    ".gif",
    ".ico",
    ".jpg",
    ".jpeg",
    ".pdf",
    ".png",
    ".wasm",
    ".webp",
    ".zip",
}

SKIP_DIR_NAMES = {
    ".cache",
    ".git",
    ".hg",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    ".svn",
    ".tox",
    ".venv",
    "__pycache__",
    "build",
    "dist",
    "node_modules",
    "target",
    "venv",
}

SENSITIVE_EXACT_NAMES = {
    ".env",
    ".env.local",
    ".netrc",
    "credentials",
    "credentials.json",
    "id_dsa",
    "id_ecdsa",
    "id_ed25519",
    "id_rsa",
    "known_hosts",
    "secrets.json",
}

SENSITIVE_SUFFIXES = {
    ".crt",
    ".der",
    ".gpg",
    ".jks",
    ".key",
    ".kubeconfig",
    ".p12",
    ".pem",
    ".pfx",
}

SENSITIVE_SUBSTRINGS = (
    "access_token",
    "apikey",
    "api_key",
    "auth_token",
    "client_secret",
    "credential",
    "id_token",
    "password",
    "private_key",
    "refresh_token",
    "secret",
)

LOCKFILE_NAMES = {
    "bun.lockb",
    "composer.lock",
    "go.sum",
    "package-lock.json",
    "pnpm-lock.yaml",
    "poetry.lock",
    "yarn.lock",
}

DEFAULT_MAX_FILE_SIZE = 1024 * 1024
# Aggregate staging budgets: the per-file cap alone lets a hostile or
# merely enormous source tree multiply it by its file count (a million
# cap-sized fixtures = a terabyte staged). Lower file counts would
# truncate legitimate fixture-rich repos (test suites commonly carry
# low thousands of fixtures) and AFL corpora of a few thousand seeds
# are routine; higher counts add no fuzzing value — AFL/libFuzzer
# minimise the corpus anyway — while multiplying prep-time copy and
# hash cost. Fewer bytes than 256 MiB could truncate a legitimately
# binary-heavy fixture set (4096 files CAN legitimately reach a few
# hundred MiB under the 1 MiB per-file cap); more approaches the
# worst-case product (4096 x 1 MiB = 4 GiB) that the budget exists to
# keep off the campaign scratch (itself ceilinged at 50 GiB, shared
# with run output).
DEFAULT_MAX_TOTAL_FILES = 4096
DEFAULT_MAX_TOTAL_BYTES = 256 * 1024 * 1024
GENERATED_SEED_KINDS = set(TEXT_EXTENSIONS.values()) | {"binary"}

# Provenance stamp for manifests this generator writes; the reset path
# only deletes kind directories under a manifest carrying it.
GENERATED_SEED_CORPUS_SOURCE = "raptor_generated_seed_corpus"
BUILTIN_SEED_CORPUS_DIR = Path(__file__).resolve().parent / "data" / "seed_corpus"

# packages/fuzzing/seed_corpus.py → repo root is two levels up.
_REPO_ROOT = Path(__file__).resolve().parents[2]


def _portable_path(path: Path) -> str:
    """Repo-relative POSIX form for paths inside the checkout.

    Generated manifests can be committed (seeds/); an absolute path
    would embed the local checkout location into the repository.
    Paths outside the checkout (run output dirs) keep their absolute
    form — there is nothing stable to relativise them against.
    """
    try:
        return path.resolve().relative_to(_REPO_ROOT).as_posix()
    except (ValueError, OSError):
        return str(path)


@dataclass(frozen=True)
class SeedCorpusOptions:
    """Options for seed corpus preparation."""

    source_dir: Path
    out_dir: Path
    max_file_size: int = DEFAULT_MAX_FILE_SIZE
    include_lockfiles: bool = False
    # Aggregate staging budgets (rationale at the module constants):
    # per-file caps alone scale with the source tree's file count.
    max_total_files: int = DEFAULT_MAX_TOTAL_FILES
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES


def _is_under_interesting_dir(path: Path) -> bool:
    interesting = {
        "example",
        "examples",
        "fixture",
        "fixtures",
        "sample",
        "samples",
        "test",
        "tests",
    }
    return any(part.lower() in interesting for part in path.parts)


def _sensitive_reason(relative_path: Path) -> str | None:
    parts = [part.lower() for part in relative_path.parts]
    name = parts[-1]
    stem = Path(name).stem
    suffix = Path(name).suffix

    if name in SENSITIVE_EXACT_NAMES:
        return "sensitive filename"
    if suffix in SENSITIVE_SUFFIXES:
        return "sensitive file extension"
    if any(marker in name or marker in stem for marker in SENSITIVE_SUBSTRINGS):
        return "sensitive filename"
    if any(part in {".ssh", ".gnupg", "secrets", "credentials"} for part in parts[:-1]):
        return "sensitive directory"
    return None


def _classify_seed(relative_path: Path) -> str | None:
    suffix = relative_path.suffix.lower()
    if suffix in TEXT_EXTENSIONS:
        return TEXT_EXTENSIONS[suffix]
    if suffix in BINARY_EXTENSIONS and _is_under_interesting_dir(relative_path):
        return "binary"
    return None


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _iter_candidate_files(
    source_dir: Path, exclude_dir: Path | None = None
) -> Iterable[Path]:
    exclude_resolved = exclude_dir.resolve() if exclude_dir is not None else None
    for dirpath, dirnames, filenames in os.walk(source_dir, followlinks=False):
        current_dir = Path(dirpath).resolve()
        if exclude_resolved is not None and current_dir == exclude_resolved:
            dirnames[:] = []
            continue
        dirnames[:] = sorted(
            d
            for d in dirnames
            if d.lower() not in SKIP_DIR_NAMES
            and not (Path(dirpath) / d).is_symlink()
            and (
                exclude_resolved is None
                or (Path(dirpath) / d).resolve() != exclude_resolved
            )
        )
        for filename in sorted(filenames):
            yield Path(dirpath) / filename


def _is_relative_to(path: Path, parent: Path) -> bool:
    try:
        path.relative_to(parent)
        return True
    except ValueError:
        return False


def _is_git_repository_root(path: Path) -> bool:
    git_path = path / ".git"
    return git_path.is_dir() or git_path.is_file()


def _validate_output_directory(source_dir: Path, out_dir: Path) -> None:
    dangerous_paths = {Path(out_dir.anchor).resolve(), Path.home().resolve()}
    if out_dir in dangerous_paths:
        msg = "seed output directory is too broad or dangerous"
        raise ValueError(msg)
    if _is_git_repository_root(out_dir):
        msg = "seed output directory must not be a repository root"
        raise ValueError(msg)

    if out_dir == source_dir:
        msg = "seed output directory must not be the source directory"
        raise ValueError(msg)
    if _is_relative_to(source_dir, out_dir):
        msg = "seed output directory must not be an ancestor of the source directory"
        raise ValueError(msg)


def _reset_generated_output(out_dir: Path) -> None:
    """Remove files generated by previous corpus preparation runs.

    The CLI may be re-run against the same output directory while sources are
    changing. Deletion is provenance-gated (mirroring
    ``_reset_builtin_output``): the kind names (``text``, ``json``,
    ``binary``, ...) are common directory names, so an operator-chosen
    out_dir can legitimately contain same-named directories this helper
    never wrote. Only when the previous run's ``manifest.json`` proves
    the content is ours do we remove it; otherwise refuse loudly rather
    than destroy foreign data. A corrupt or provenance-less manifest is
    treated as foreign — the safe direction.
    """

    manifest_path = out_dir / "manifest.json"
    ours = False
    if manifest_path.is_file():
        previous = load_json(manifest_path, max_bytes=64 * 1024 * 1024)
        ours = (
            isinstance(previous, dict)
            and previous.get("source") == GENERATED_SEED_CORPUS_SOURCE
        )
        if not ours:
            msg = (
                f"refusing to reset {out_dir}: manifest.json was not "
                "written by the seed corpus generator — pick an empty "
                "or generator-owned output directory"
            )
            raise ValueError(msg)

    existing_kind_dirs = [
        kind for kind in sorted(GENERATED_SEED_KINDS)
        if (out_dir / kind).exists() or (out_dir / kind).is_symlink()
    ]
    if existing_kind_dirs and not ours:
        msg = (
            f"refusing to reset {out_dir}: {', '.join(existing_kind_dirs)} "
            "exist but no generator-written manifest.json proves they came "
            "from a previous corpus run — pick an empty or generator-owned "
            "output directory"
        )
        raise ValueError(msg)

    for kind in GENERATED_SEED_KINDS:
        kind_dir = out_dir / kind
        try:
            if kind_dir.is_dir() and not kind_dir.is_symlink():
                shutil.rmtree(kind_dir)
            else:
                kind_dir.unlink(missing_ok=True)
        except FileNotFoundError:
            pass

    manifest_path.unlink(missing_ok=True)


def prepare_seed_corpus(options: SeedCorpusOptions) -> dict:
    """Copy safe, deterministic seed inputs from ``source_dir`` into ``out_dir``.

    Returns the manifest dictionary and writes it to ``manifest.json``.
    """

    source_dir = options.source_dir.resolve()
    out_dir = options.out_dir.resolve()
    if not source_dir.is_dir():
        msg = f"source directory not found: {options.source_dir}"
        raise FileNotFoundError(msg)
    if options.max_file_size <= 0:
        msg = "max_file_size must be positive"
        raise ValueError(msg)
    if options.max_total_files <= 0:
        msg = "max_total_files must be positive"
        raise ValueError(msg)
    if options.max_total_bytes <= 0:
        msg = "max_total_bytes must be positive"
        raise ValueError(msg)

    _validate_output_directory(source_dir, out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    _reset_generated_output(out_dir)

    counters: dict[str, int] = {}
    seeds: list[dict] = []
    skipped: list[dict] = []
    total_bytes = 0
    # "files" | "bytes" | None — which aggregate budget stopped the
    # walk. On breach the walk BREAKS instead of continuing just to
    # record skips: per-path skip records are themselves unbounded
    # output on a huge tree, i.e. the very growth the budget bounds.
    budget_exhausted: str | None = None

    for path in _iter_candidate_files(source_dir, exclude_dir=out_dir):
        if len(seeds) >= options.max_total_files:
            budget_exhausted = "files"
            break
        try:
            if path.is_symlink() or not path.is_file():
                continue
            relative_path = path.relative_to(source_dir)
            relative_posix = relative_path.as_posix()

            if not options.include_lockfiles and path.name.lower() in LOCKFILE_NAMES:
                skipped.append({"path": relative_posix, "reason": "lockfile"})
                continue

            sensitive_reason = _sensitive_reason(relative_path)
            if sensitive_reason:
                skipped.append({"path": relative_posix, "reason": sensitive_reason})
                continue

            kind = _classify_seed(relative_path)
            if kind is None:
                skipped.append(
                    {"path": relative_posix, "reason": "unsupported file type"}
                )
                continue

            size = path.stat().st_size
            if size > options.max_file_size:
                skipped.append(
                    {"path": relative_posix, "reason": "too large", "size": size}
                )
                continue

            counters[kind] = counters.get(kind, 0) + 1
            destination_relative = (
                Path(kind) / f"seed-{counters[kind]:04d}{path.suffix.lower()}"
            )
            destination = out_dir / destination_relative
            # Vet the kind-dir chain before mkdir/write: the reset
            # above owns the known kind names, but the exclusive
            # create below hardens only the FINAL component and
            # mkdir(parents=True) follows a planted intermediate
            # symlink — belt-and-braces containment so a link
            # surviving into the reset→write window can never carry
            # the seed outside out_dir.
            if confine(out_dir, destination_relative.parent) is None:
                counters[kind] -= 1
                skipped.append({
                    "path": relative_posix,
                    "reason": "kind directory resolves outside the "
                              "output directory (planted symlink?)",
                })
                continue
            destination.parent.mkdir(parents=True, exist_ok=True)
            # Bounded copy, not copyfile: the source tree is the
            # SCANNED repo, and a file can grow between the stat
            # check above and the copy (corpus_manager's idiom).
            with path.open("rb") as fh:
                data = fh.read(options.max_file_size + 1)
            if len(data) > options.max_file_size:
                counters[kind] -= 1
                skipped.append(
                    {"path": relative_posix, "reason": "too large",
                     "size": len(data)}
                )
                continue
            if total_bytes + len(data) > options.max_total_bytes:
                counters[kind] -= 1
                budget_exhausted = "bytes"
                break
            # Exclusive create (replace=True unlinks a planted
            # symlink itself): out_dir is reused run output — a
            # dangling symlink at a deterministic seed-NNNN name
            # would route a plain write_bytes anywhere on disk.
            write_new_bytes(destination, data, replace=True)
            total_bytes += len(data)
            sha256 = _sha256_file(destination)
            seeds.append(
                {
                    "source": relative_posix,
                    "destination": destination_relative.as_posix(),
                    "kind": kind,
                    "size": len(data),
                    "sha256": sha256,
                }
            )
        except OSError as exc:
            try:
                rel = path.relative_to(source_dir).as_posix()
            except ValueError:
                rel = str(path)
            skipped.append({"path": rel, "reason": f"unreadable: {type(exc).__name__}"})

    if budget_exhausted is not None:
        logger.warning(
            "Seed corpus staging stopped early: aggregate %s budget "
            "exhausted after %d seeds / %d bytes (max_total_files=%d, "
            "max_total_bytes=%d) — remaining candidates were not staged",
            budget_exhausted, len(seeds), total_bytes,
            options.max_total_files, options.max_total_bytes,
        )

    manifest = {
        "source": GENERATED_SEED_CORPUS_SOURCE,
        "source_dir": _portable_path(source_dir),
        "out_dir": _portable_path(out_dir),
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "max_file_size": options.max_file_size,
        "max_total_files": options.max_total_files,
        "max_total_bytes": options.max_total_bytes,
        "include_lockfiles": options.include_lockfiles,
        "seed_count": len(seeds),
        "total_bytes": total_bytes,
        # Which aggregate budget (if any) truncated the walk; consumers
        # treating the corpus as exhaustive must check this.
        "aggregate_budget_exhausted": budget_exhausted,
        "skipped_count": len(skipped),
        "seeds": seeds,
        "skipped": skipped,
    }

    manifest_path = out_dir / "manifest.json"
    save_json(manifest_path, manifest, sort_keys=True)
    return manifest


def prepare_builtin_seed_corpus(out_dir: Path, profile: str = "default") -> dict:
    """Materialise RAPTOR's curated community seed corpus into ``out_dir``.

    The checked-in corpus is deliberately source-controlled and tiny. This helper
    copies it into a flat AFL/libFuzzer-friendly directory and writes a generated
    manifest with sizes and hashes for the exact seeds used by this run.
    """

    out_dir = Path(out_dir)
    # Dangerous-path check first (a read of the resolved path only —
    # its specific diagnostics must keep priority), then vet the NAME
    # before adopting resolve()'s answer: resolve follows a planted
    # symlink, pointing every write below (seeds, manifest.json via
    # os.replace) at an attacker-chosen directory.
    _validate_builtin_output_directory(out_dir.resolve())
    from packages.fuzzing.smt_seed import ensure_real_seed_dir
    refusal = ensure_real_seed_dir(out_dir)
    if refusal is not None:
        from core.security.log_sanitisation import sanitise_for_terminal
        msg = (
            f"refusing built-in seed corpus output at "
            f"{sanitise_for_terminal(str(out_dir))}: "
            f"{sanitise_for_terminal(refusal, max_len=200)}"
        )
        raise ValueError(msg)
    out_dir = out_dir.resolve()
    manifest_path = BUILTIN_SEED_CORPUS_DIR / "manifest.json"
    if not manifest_path.is_file():
        msg = f"built-in seed corpus manifest missing: {manifest_path}"
        raise FileNotFoundError(msg)

    try:
        # Repo-bundled data file; ValueError covers malformed JSON
        # and the byte-budget refusal.
        source_manifest = load_json_bounded(
            manifest_path, max_bytes=8 * 1024 * 1024,
        )
    except (ValueError, OSError) as exc:
        msg = f"malformed seed corpus manifest: {exc}"
        raise ValueError(msg) from exc
    seeds_config = source_manifest.get("seeds") or []
    if not isinstance(seeds_config, list):
        msg = "built-in seed corpus manifest has invalid seeds list"
        raise ValueError(msg)

    selected: list[tuple[dict, str, Path]] = []
    for item in seeds_config:
        profiles = set(item.get("profiles") or ["default"])
        if profile not in profiles and "default" not in profiles:
            continue

        name = str(item.get("name") or "").strip()
        path_str = str(item.get("path") or "").strip()
        if not name or "/" in name or "\\" in name or name in {".", ".."}:
            msg = f"invalid built-in seed name: {name!r}"
            raise ValueError(msg)
        if not path_str:
            msg = f"empty path for built-in seed: {name!r}"
            raise ValueError(msg)
        source_rel = Path(path_str)
        if source_rel.is_absolute() or ".." in source_rel.parts:
            msg = f"invalid built-in seed path: {source_rel}"
            raise ValueError(msg)

        source = BUILTIN_SEED_CORPUS_DIR / source_rel
        if not source.is_file() or source.is_symlink():
            msg = f"built-in seed missing: {source_rel}"
            raise FileNotFoundError(msg)

        selected.append((item, name, source_rel))

    if not selected:
        msg = f"built-in seed corpus profile produced no seeds: {profile}"
        raise ValueError(msg)

    out_dir.mkdir(parents=True, exist_ok=True)
    _reset_builtin_output(out_dir, {name for _, name, _ in selected})

    copied: list[dict] = []
    for item, name, source_rel in selected:
        source = BUILTIN_SEED_CORPUS_DIR / source_rel
        destination = out_dir / name
        # Exclusive-create copy: copyfile opens the destination with
        # O_TRUNC and follows a symlink surviving the reset (built-in
        # seeds are small repo-shipped files — whole-read is fine).
        write_new_bytes(destination, source.read_bytes(), replace=True)
        copied.append({
            "name": name,
            "source": source_rel.as_posix(),
            "destination": name,
            "kind": item.get("kind", "generic"),
            "description": item.get("description", ""),
            "size": destination.stat().st_size,
            "sha256": _sha256_file(destination),
        })

    manifest = {
        "source": "raptor_builtin_seed_corpus",
        "source_manifest": _portable_path(manifest_path),
        "version": source_manifest.get("version", 1),
        "profile": profile,
        "out_dir": _portable_path(out_dir),
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "seed_count": len(copied),
        "seeds": copied,
    }
    save_json(out_dir / "manifest.json", manifest, sort_keys=True)
    return manifest


def _validate_builtin_output_directory(out_dir: Path) -> None:
    dangerous_paths = {Path(out_dir.anchor).resolve(), Path.home().resolve()}
    if out_dir in dangerous_paths:
        msg = "built-in seed output directory is too broad or dangerous"
        raise ValueError(msg)
    if _is_git_repository_root(out_dir):
        msg = "built-in seed output directory must not be a repository root"
        raise ValueError(msg)


def _reset_builtin_output(out_dir: Path, seed_names: set[str]) -> None:
    """Provenance-gated reset, mirroring ``_reset_generated_output``:
    only content a generator-written ``manifest.json`` proves is ours
    may be deleted. Seed names are ordinary-looking filenames, so an
    operator-chosen out_dir can legitimately contain same-named
    entries this generator never wrote — on first contact (no
    manifest) or under a foreign/corrupt manifest, refuse loudly
    rather than destroy foreign data. Directories are NEVER removed
    recursively: this generator only ever writes flat seed FILES, so
    a colliding directory is foreign by construction.
    """
    generated_names = set(seed_names)
    existing_manifest = out_dir / "manifest.json"
    ours = False
    if existing_manifest.is_file():
        # Corrupt / oversize / non-object manifests are treated as
        # foreign — the safe direction.
        previous = load_json(existing_manifest, max_bytes=64 * 1024 * 1024)
        if not isinstance(previous, dict):
            previous = {}
        ours = previous.get("source") == "raptor_builtin_seed_corpus"
        if not ours:
            msg = (
                f"refusing to reset {out_dir}: manifest.json was not "
                "written by the built-in seed corpus generator — pick "
                "an empty or generator-owned output directory"
            )
            raise ValueError(msg)
        seeds = previous.get("seeds")
        for seed in seeds if isinstance(seeds, list) else []:
            if not isinstance(seed, dict):
                continue
            destination = str(seed.get("destination") or "")
            if destination and "/" not in destination and "\\" not in destination and ".." not in destination:
                generated_names.add(destination)

    colliding = [
        out_dir / name for name in sorted(generated_names)
        if (out_dir / name).exists() or (out_dir / name).is_symlink()
    ]
    if colliding and not ours:
        names = ", ".join(p.name for p in colliding)
        msg = (
            f"refusing to reset {out_dir}: {names} exist but no "
            "generator-written manifest.json proves they came from a "
            "previous corpus run — pick an empty or generator-owned "
            "output directory"
        )
        raise ValueError(msg)
    foreign_dirs = [
        p for p in colliding if p.is_dir() and not p.is_symlink()
    ]
    if foreign_dirs:
        names = ", ".join(p.name for p in foreign_dirs)
        msg = (
            f"refusing to reset {out_dir}: {names} are directories — "
            "the generator only writes flat seed files, so these were "
            "not written by a previous corpus run"
        )
        raise ValueError(msg)

    if ours:
        existing_manifest.unlink()
    for path in colliding:
        try:
            path.unlink()
        except OSError:
            # Best-effort: the copy that follows overwrites in place.
            pass


__all__ = [
    "DEFAULT_MAX_FILE_SIZE",
    "DEFAULT_MAX_TOTAL_BYTES",
    "DEFAULT_MAX_TOTAL_FILES",
    "SeedCorpusOptions",
    "prepare_builtin_seed_corpus",
    "prepare_seed_corpus",
]
