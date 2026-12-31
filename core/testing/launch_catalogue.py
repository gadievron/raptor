"""Read reviewed launch contracts without importing application packages."""

from __future__ import annotations

import argparse
import json
import re
import tempfile
from pathlib import Path

DIRECTORY = Path("core/testing/tests/data/cli_launch_contracts")
_METADATA = "metadata.json"
_FIELDS = {"path", "scope", "signature", "contract", "purpose", "count"}


def _unique(pairs: list) -> dict:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate launch catalogue field")
    return result


def _read(path: Path) -> dict:
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"Expected a regular catalogue file at {path}")
    result = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_unique)
    if not isinstance(result, dict):
        raise ValueError(f"Expected a JSON object in {path}")
    return result


def _filename(path: str) -> str:
    if (not isinstance(path, str) or "\\" in path or "\0" in path
            or any(part in {"", ".", ".."} for part in path.split("/"))):
        raise ValueError(f"Invalid catalogue path {path!r}")
    folder, separator, _ = path.partition("/")
    return f"folder-{folder}.json" if separator else "root.json"


def split(catalogue: dict) -> dict[str, dict]:
    """Group paths by folder, retaining the reviewed list order separately."""
    if (set(catalogue) != {"version", "note", "sources", "shell_routers", "sites"}
            or type(catalogue["version"]) is not int or catalogue["version"] != 1
            or not isinstance(catalogue["note"], str)
            or not isinstance(catalogue["sites"], list)):
        raise ValueError("Invalid launch catalogue schema")
    shards: dict[str, dict] = {}
    for kind in ("sources", "shell_routers"):
        if not isinstance(catalogue[kind], dict):
            raise ValueError(f"Expected a map of {kind}")
        for path, digest in sorted(catalogue[kind].items()):
            if not isinstance(digest, str) or not re.fullmatch("[0-9a-f]{64}", digest):
                raise ValueError(f"Invalid digest for {path}")
            shard = shards.setdefault(_filename(path), {"sources": {}, "shell_routers": {}, "sites": []})
            shard[kind][path] = digest

    seen = set()
    for index, row in enumerate(catalogue["sites"]):
        if (not isinstance(row, dict) or set(row) != _FIELDS
                or type(row["count"]) is not int or row["count"] < 1
                or not all(isinstance(row[k], str) for k in _FIELDS - {"count"})
                or not re.fullmatch("[0-9a-f]{64}", row["signature"])
                or row["path"] not in catalogue["sources"]):
            raise ValueError(f"Invalid or unwitnessed launch record {index}")
        key = tuple(sorted(row.items()))
        if key in seen:
            raise ValueError(f"Duplicate launch record {index}")
        seen.add(key)
        shards[_filename(row["path"])]["sites"].append({"index": index, **row})
    for shard in shards.values():
        shard["sites"].sort(key=lambda row: (row["path"], row["index"]))
    shards[_METADATA] = {
        "version": catalogue["version"], "note": catalogue["note"],
        "files": {name: {k: len(v) for k, v in shards[name].items()} for name in sorted(shards)},
    }
    return shards


def load(directory: Path = Path(__file__).resolve().parents[2] / DIRECTORY) -> dict:
    if directory.is_symlink() or not directory.is_dir():
        raise ValueError(f"Missing launch catalogue directory {directory}")
    meta = _read(directory / _METADATA)
    files = meta.get("files")
    if (not isinstance(files, dict) or _METADATA in files
            or {p.name for p in directory.iterdir()} != {*files, _METADATA}):
        raise ValueError("Missing or unexpected launch catalogue files")
    catalogue: dict = {"version": meta.get("version"), "note": meta.get("note"),
                       "sources": {}, "shell_routers": {}, "sites": []}
    indexed: dict[int, dict] = {}
    for name in files:
        shard = _read(directory / name)
        if set(shard) != {"sources", "shell_routers", "sites"} or not isinstance(shard["sites"], list):
            raise ValueError(f"Invalid fields in {name}")
        for kind in ("sources", "shell_routers"):
            pins = shard[kind]
            if (not isinstance(pins, dict) or list(pins) != sorted(pins)
                    or any(_filename(path) != name for path in pins)):
                raise ValueError(f"Unsorted or misplaced {kind} in {name}")
            catalogue[kind].update(pins)
        previous = ("", -1)
        for row in shard["sites"]:
            if not isinstance(row, dict):
                raise ValueError(f"Invalid record in {name}")
            index = row.pop("index", None)
            path = row.get("path", "")
            if (type(index) is not int or index in indexed or _filename(path) != name
                    or (path, index) <= previous):
                raise ValueError(f"Duplicate, unsorted or misplaced record in {name}")
            indexed[index] = row
            previous = (path, index)
    if sorted(indexed) != list(range(len(indexed))):
        raise ValueError("Missing launch record")
    catalogue["sites"] = [indexed[i] for i in range(len(indexed))]
    expected = split(catalogue)[_METADATA]
    if json.dumps(meta, sort_keys=True) != json.dumps(expected, sort_keys=True):
        raise ValueError("Launch catalogue contents disagree with metadata")
    return catalogue


def render(value: dict) -> str:
    return json.dumps(value, ensure_ascii=True, indent=2) + "\n"


def convert(source: Path, destination: Path) -> None:
    catalogue = _read(source)
    parts = split(catalogue)
    if destination.exists() or destination.is_symlink():
        raise FileExistsError(destination)
    with tempfile.TemporaryDirectory(dir=destination.parent) as temp:
        staging = Path(temp) / "catalogue"
        staging.mkdir()
        for name, value in parts.items():
            (staging / name).write_text(render(value), encoding="utf-8")
        if load(staging) != catalogue:
            raise ValueError("Conversion changed the reviewed catalogue")
        staging.rename(destination)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Convert a reviewed single-file launch catalogue")
    parser.add_argument("source", type=Path)
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    convert(args.source, args.destination)
