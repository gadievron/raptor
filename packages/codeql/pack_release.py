"""Choose the release of a CodeQL query pack that the installed CLI can read.

``codeql pack download <pack>`` takes the newest release. The packs are
published together with a CLI release, and an older CLI may be unable to read
a newer pack: the CLIs before 2.26.3 cannot read the registry entry of later
packs at all. Each entry names the CLI that published it, so the right release
can be looked up.
"""
from __future__ import annotations

import re
import time
from pathlib import Path
from typing import NamedTuple

from core.analysis.rule_versions import version_tuple
from core.logging import get_logger
from core.run.waiting_notice import too_new_queries_notice
from core.security.capped_read import read_capped_text

logger = get_logger()

_REGISTRY = "ghcr.io"
_CLI_VERSION = "com.github.codeql.cli.version"
#: All questions to the registry together; after this time the download goes on without an answer.
_LOOKUP_SECONDS = 30.0
_REQUEST_SECONDS = 10.0


class _LimitedHttp:
    """Give every request of the lookup only the time that is left."""

    def __init__(self, http) -> None:
        self._http = http
        self._deadline = time.monotonic() + _LOOKUP_SECONDS

    def request(self, method: str, url: str, **options):
        left = self._deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError(f"no answer within {_LOOKUP_SECONDS:g} s")
        options.update(timeout=min(_REQUEST_SECONDS, left), total_timeout=left, retries=1)
        return self._http.request(method, url, **options)


def _registry_client():
    from core.http import default_client
    from core.oci.client import OciRegistryClient
    # The standard packs are public, so no login of the user is looked up or sent.
    return OciRegistryClient(_LimitedHttp(default_client([_REGISTRY])), credentials_lookup=lambda _registry: None)


def _release_for(pack: str, cli: tuple[int, int, int], client) -> str | None:
    from core.oci.image_ref import parse_image_ref

    def published_by(tag: str) -> tuple[int, int, int] | None:
        entry = client.fetch_manifest(parse_image_ref(f"{_REGISTRY}/{pack}:{tag}")).parsed
        notes = entry.get("annotations")
        value = notes.get(_CLI_VERSION) if isinstance(notes, dict) else None
        return version_tuple(value) if isinstance(value, str) else None

    releases = sorted(
        (version, tag) for tag in client.list_tags(parse_image_ref(f"{_REGISTRY}/{pack}"))
        if tag.replace(".", "").isdecimal() and (version := version_tuple(tag)) is not None)
    if not releases:
        return None
    newest = published_by(releases[-1][1])
    if newest is None or newest <= cli:
        return None
    # Later releases come from later CLIs: search for the last one that is not too new.
    low, high = 0, len(releases) - 1
    while low < high:
        middle = (low + high) // 2
        made_by = published_by(releases[middle][1])
        # The oldest releases do not name their CLI.
        if made_by is None or made_by <= cli:
            low = middle + 1
        else:
            high = middle
    if low == 0 or published_by(releases[low - 1][1]) is None:
        return None
    return releases[low - 1][1]


def pack_for_cli(pack: str, cli_version: str | None) -> str:
    """``pack@release`` when the newest release is too new for the CLI, otherwise ``pack``."""
    cli = version_tuple(cli_version) if cli_version else None
    if cli is None or not pack.startswith("codeql/"):
        return pack
    try:
        release = _release_for(pack, cli, _registry_client())
    except Exception as exc:  # noqa: BLE001 - the plain download is still possible
        logger.debug("no release of %s looked up for CodeQL %s: %s", pack, cli_version, exc)
        return pack
    return f"{pack}@{release}" if release else pack


_PUBLISHED_BY = re.compile(r"^  cliVersion: *([0-9]{1,6}(?:\.[0-9]{1,6}){1,2}) *\r?$", re.MULTILINE)

_RELEASE_NAME = re.compile(r"[0-9]{1,6}(?:\.[0-9]{1,6}){1,2}")


class Replacement(NamedTuple):
    release: str | None
    notice: str


def _downloaded(pack: str, packages: Path) -> list[tuple[tuple[int, int, int], str, str]]:
    """Version, folder name and publishing CLI of each downloaded release, oldest first."""
    found = []
    try:
        folders = list((packages / pack).iterdir())
    except OSError:
        return []
    for folder in folders:
        version = version_tuple(folder.name) if _RELEASE_NAME.fullmatch(folder.name) else None
        try:
            text = read_capped_text(folder / "qlpack.yml", max_bytes=64 * 1024)
        except OSError:
            continue
        made_by = _PUBLISHED_BY.search(text or "")
        if version is not None and made_by:
            found.append((version, folder.name, made_by.group(1)))
    return sorted(found)


def instead_of_too_new(pack: str, cli_version: str | None, stderr: str, *, packages: Path,
                       ask_registry: bool) -> Replacement | None:
    """An older release of *pack*, if the CLI failed on a downloaded one from a later CLI.

    CodeQL takes the newest downloaded release, also when it fails on it
    and one that fits lies beside it.
    """
    cli = version_tuple(cli_version) if cli_version else None
    downloaded = _downloaded(pack, packages) if cli else []
    if not cli or not cli_version or not downloaded:
        return None
    _, newest, made_by = downloaded[-1]
    if (version_tuple(made_by) or cli) <= cli or f"/{pack}/{newest}/" not in stderr:
        return None
    fitting = [name for _, name, publisher in downloaded if (version_tuple(publisher) or cli) <= cli]
    release = fitting[-1] if fitting else None
    if release is None and ask_registry:
        release = pack_for_cli(pack, cli_version).partition("@")[2] or None
    return Replacement(release, too_new_queries_notice(cli_version, pack, newest, release))
