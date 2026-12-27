"""One changed-file producer for test and CodeQL workflow scoping.

Keep both names of a rename. A capped or unrepresentable list has no output,
so the existing consumers retain full coverage. Transport and JSON failures
remain failures, not successful narrow selections. No GitHub writes occur.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys

COMPARE_CAP = 300
PR_CAP = 3000


def _gh(*args: str) -> str:
    # The job supplies authentication; never print its environment or token.
    return subprocess.run(["gh", *args], check=True, stdout=subprocess.PIPE,
                          text=True).stdout


def _pages(text: str):
    """gh --paginate --jq emits one JSON value for each response page."""
    decoder = json.JSONDecoder()
    position = 0
    while position < len(text):
        if text[position].isspace():
            position += 1
            continue
        value, position = decoder.raw_decode(text, position)
        yield value


def _entry_paths(entries):
    if not isinstance(entries, list):
        return None
    paths = []
    for entry in entries:
        if not isinstance(entry, dict):
            return None
        for field in ("filename", "previous_filename"):
            name = entry.get(field)
            if name is None and field == "previous_filename":
                continue
            if (not isinstance(name, str) or not name or name.strip() != name
                    or any(char in name for char in "\r\n\0")):
                return None
            paths.append(name)
    return paths


def changed_files(environ):
    event, repo = environ.get("EVENT", ""), environ.get("REPO", "")
    if event in ("pull_request", "pull_request_target"):
        text = _gh("api", "--paginate", f"repos/{repo}/pulls/{environ.get('PR_NUMBER', '')}/files?per_page=100",
                   "--jq", "[(. // [])[]? | {filename, previous_filename}]")
        pages = _pages(text)
    elif event == "push":
        base = environ.get("BEFORE", "")
        if not base or set(base) == {"0"}:
            return None
        verified = environ.get("VERIFIED_COMPARE", "")
        text = (Path(verified).read_text(encoding="utf-8") if verified else
                _gh("api", "--paginate", f"repos/{repo}/compare/{base}...{environ.get('AFTER', '')}",
                    "--jq", "{files: [(.files // [])[]? | {filename, previous_filename}]}"))
        pages = _pages(text)
    else:
        return None
    paths, count = [], 0
    for page in pages:
        if event == "push":
            if not isinstance(page, dict):
                return None
            entries = page.get("files", [])
            if not isinstance(entries, list):
                return None
        else:
            entries = page
        if not isinstance(entries, list):
            return None
        count += len(entries)  # Rename companions are not API entries.
        if count >= (COMPARE_CAP if event == "push" else PR_CAP):
            return None
        names = _entry_paths(entries)
        if names is None:
            return None
        paths.extend(names)
    return paths


def _log(message, *, error=False):
    try:
        print(message, file=sys.stderr if error else sys.stdout)
    except OSError:
        pass  # Diagnostics must not change the already determined scope/verdict.


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        args.out.unlink(missing_ok=True)
        paths = changed_files(os.environ)
        if paths is None:
            _log("::notice::Changed-file list unavailable, capped or unrepresentable; retaining full scope.")
            return 0
        args.out.write_text("".join(name + "\n" for name in paths), encoding="utf-8")
        with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as output:
            output.write(f"list={args.out}\n")
        _log(f"Changed files ({len(paths)}):")
        for name in paths:
            _log(json.dumps(name))
    except subprocess.CalledProcessError as error:
        _log(f"[changed-files] gh exited {error.returncode}", error=True)
        return error.returncode if error.returncode > 0 else 128 - error.returncode
    except (OSError, ValueError, KeyError) as error:
        _log(f"[changed-files] {type(error).__name__}; no scoped list published", error=True)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
