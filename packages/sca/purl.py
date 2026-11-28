"""``raptor-sca purl`` — tiny utility that prints a canonical purl.

Useful as glue for shell scripts: build cache keys, construct
CycloneDX ``bom-ref`` values, or hand the string to other tooling.

    raptor-sca purl npm   lodash                                  4.17.21
    raptor-sca purl PyPI  django                                  4.2.10
    raptor-sca purl Maven org.apache.logging.log4j:log4j-core     2.17.1
"""

from __future__ import annotations

import argparse
import sys

from .ecosystems import canonicalise, known_list
from .naming import pep503_name
from .parsers._base import build_purl
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Sequence


# Ecosystem → purl type, matching what the manifest parsers emit so
# CLI-built purls JOIN parser-produced ones (cache keys, CycloneDX
# bom-refs). Default for unlisted ecosystems: lowercase canonical name.
# "GitHub Actions" must be mapped explicitly — its lowercase form
# contains a space, which is not a legal purl type.
_PURL_TYPE_BY_ECOSYSTEM = {
    "PyPI": "pypi",
    "Go": "golang",
    "RubyGems": "gem",
    "Packagist": "composer",
    "ConanCenter": "conan",
    "GitHub Actions": "githubactions",
}


def main(argv: Sequence[str]) -> int:
    # Escaping-console chokepoint: this subcommand runs as its own
    # libexec-dispatched process; with no logging config,
    # logging.lastResort would relay WARNING+ foreign text
    # (resolver/registry text) to the TTY with a plain formatter.
    from .cli import _configure_logging  # local import: avoid cycle
    _configure_logging(0)
    args = _parse_args(argv)
    eco_canonical = canonicalise(args.ecosystem)
    if eco_canonical is None:
        print(
            f"raptor-sca purl: unknown ecosystem {args.ecosystem!r}; "
            f"expected one of {known_list()}",
            file=sys.stderr,
        )
        return 2
    if not _valid_name(args.name):
        print(
            f"raptor-sca purl: invalid package name {args.name!r}",
            file=sys.stderr,
        )
        return 2
    if not _valid_version(args.version):
        print(
            f"raptor-sca purl: invalid version {args.version!r}",
            file=sys.stderr,
        )
        return 2
    purl_type = _PURL_TYPE_BY_ECOSYSTEM.get(eco_canonical, eco_canonical.lower())
    name = args.name
    namespace: str | None = None
    if ":" in name:
        # Maven groupId:artifactId is the only colon coordinate shape;
        # the purl form puts the group in the NAMESPACE segment
        # (pkg:maven/group/artifact@v) exactly as parsers/pom.py emits
        # it — a verbatim "group:artifact" name never joins those.
        group, _, artifact = name.partition(":")
        if eco_canonical != "Maven" or not group or not artifact \
                or ":" in artifact:
            print(
                f"raptor-sca purl: invalid package name {args.name!r}",
                file=sys.stderr,
            )
            return 2
        namespace, name = group, artifact
    if eco_canonical == "PyPI":
        # Parsers emit PEP 503 canonical names (pkg:pypi/django, never
        # pkg:pypi/Django) — mirror them.
        name = pep503_name(name)
    if name.startswith("@"):
        # purl-spec: namespace segments are percent-encoded — the
        # scope's ``@`` must be ``%40`` (pkg:npm/%40types/node@...);
        # the raw spelling is not a canonical purl, which is this
        # utility's whole claim.
        name = "%40" + name[1:]
    print(build_purl(purl_type, name, args.version, namespace=namespace))
    return 0


def _valid_name(name: str) -> bool:
    """Reject path-traversal / shell-metachar / whitespace shapes.

    Allowed shapes:
      ``lodash``                    bare package name
      ``@types/node``               npm scoped (one leading @, one /)
      ``org.apache.foo:bar``        Maven groupId:artifactId
    """
    if not name or name in (".", ".."):
        return False
    if "\\" in name or ".." in name:
        return False
    if any(c in name for c in (" ", "\t", "\n", "\r")):
        return False
    _SHELL_METACHAR = set(";|&$`<>*?(){}[]!#~")
    if any(c in _SHELL_METACHAR for c in name):
        return False
    if "/" in name:
        # Only npm-scoped (@scope/name) is allowed to contain a slash.
        if not (name.startswith("@") and name.count("/") == 1):
            return False
    return True


def _valid_version(version: str) -> bool:
    """Reject path-traversal / whitespace / slash shapes in version."""
    if not version or version in (".", ".."):
        return False
    if "\\" in version or ".." in version or "/" in version:
        return False
    return not any(c in version for c in (" ", "\t", "\n", "\r"))


def _parse_args(argv: Sequence[str]) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        prog="raptor-sca purl",
        description="Print a canonical purl for the given dependency coords.",
    )
    p.add_argument("ecosystem",
                   help='ecosystem name (e.g., "npm", "PyPI", "Maven")')
    p.add_argument("name",
                   help='package name (Maven uses "groupId:artifactId")')
    p.add_argument("version", help="exact version")
    return p.parse_args(argv)


if __name__ == "__main__":               # pragma: no cover
    sys.exit(main(sys.argv[1:]))


__all__ = ["main"]
