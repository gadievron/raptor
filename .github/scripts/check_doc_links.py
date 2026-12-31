"""Check local Markdown links and ATX heading anchors without network access."""

import re
import sys
from collections.abc import Iterator
from functools import cache
from pathlib import Path
from urllib.parse import unquote

FENCE = re.compile(r" {0,3}(`{3,}|~{3,})")
CODE = re.compile(r"(`+).*?\1")
HEADING = re.compile(r" {0,3}#{1,6}\s+(.+)")
DESTINATION = r'(<[^>]+>|(?:[^\s()]|\([^()]*\))+)'
LINK = re.compile(r"(?<!\\)\[[^\]]*\]\(\s*" + DESTINATION + r"(?=[\s)])")
REFERENCE = re.compile(r" {0,3}\[[^\]]+\]:\s*" + DESTINATION)
EXTERNAL = re.compile(r"[a-zA-Z][a-zA-Z0-9+.\-]*:|//")


def prose(path: Path) -> Iterator[tuple[int, str]]:
    fence = ""
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if fence:
            if line.strip().startswith(fence) and not line.strip().strip(fence[0]):
                fence = ""
        elif match := FENCE.match(line):
            fence = match[1]
        else:
            yield number, line


def anchors(path: Path) -> set[str]:
    found = set()
    for _, line in prose(path):
        match = HEADING.match(line)
        if not match:
            continue
        title = re.sub(r"\s+#+$", "", match[1].strip())
        title = re.sub(r"\[([^]]+)\]\([^)]+\)", r"\1", title)
        base = re.sub(r"[^\w -]", "", title.lower()).replace(" ", "-")
        slug = base
        suffix = 0
        while slug in found:
            suffix += 1
            slug = f"{base}-{suffix}"
        found.add(slug)
    return found


def links(line: str) -> Iterator[str]:
    line = CODE.sub("", line)
    if reference := REFERENCE.match(line):
        yield reference[1].strip("<>")
    for match in LINK.finditer(line):
        yield match[1].strip("<>")


def check(root: Path) -> Iterator[str]:
    root = root.resolve()
    headings = cache(anchors)
    sources = [root / "README.md", root / "CONTRIBUTING.md"]
    sources.extend(sorted((root / "docs").rglob("*.md")))
    for source in sources:
        if not source.resolve().is_relative_to(root):
            yield f"{source.relative_to(root)}: outside repository"
            continue
        for number, line in prose(source):
            for url in links(line):
                if EXTERNAL.match(url):
                    continue
                address, _, fragment = url.partition("#")
                path = unquote(address.partition("?")[0])
                parent = root if path.startswith("/") else source.parent
                target = (parent / path.lstrip("/")).resolve() if path else source
                location = f"{source.relative_to(root)}:{number}"
                if not target.is_relative_to(root) or not target.exists():
                    yield f"{location}: missing local target {url}"
                elif fragment and target.is_file() and target.suffix.lower() == ".md":
                    if unquote(fragment) not in headings(target):
                        yield f"{location}: missing heading {url}"


def main(root: Path) -> int:
    errors = list(check(root))
    for error in errors:
        print(error, file=sys.stderr)
    return int(bool(errors))


if __name__ == "__main__":
    sys.exit(main(Path(__file__).resolve().parents[2]))
