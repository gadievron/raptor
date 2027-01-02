"""Propose new Python launch witnesses. Never infer a review decision."""

from collections import Counter
import difflib
import json
from pathlib import Path
import tempfile


def _proposal(inventory, root, paths, data, selected):
    rows = inventory.inventory(root, paths)
    pins = inventory.source_witnesses(root, paths, rows)
    if set(pins) - data["sources"].keys() != selected:
        raise ValueError("Select exactly the new derived witnesses: " +
                         ", ".join(sorted(set(pins) - data["sources"].keys())))
    counts = Counter((r["path"], r["scope"], r["signature"]) for r in rows)
    for row in data["sites"]:
        counts[row["path"], row["scope"], row["signature"]] -= row["count"]
    sites = []
    for (path, scope, signature), count in sorted(counts.items()):
        if not count:
            continue
        if path not in selected or count < 0:
            raise ValueError(f"Existing launch contract changed in {path}")
        sites.append(dict(path=path, scope=scope, signature=signature, count=count,
                          contract="", purpose=""))
    return dict(sources={p: pins[p] for p in sorted(selected)}, sites=sites)


def _review(plan, review, contracts):
    expected = json.loads(json.dumps(plan))
    for row in expected["sites"]:
        row.pop("contract")
        row.pop("purpose")
    if not isinstance(review, dict) or not isinstance(review.get("sites"), list):
        raise ValueError("Expected the completed preview JSON")
    actual = json.loads(json.dumps(review))
    for row in actual["sites"]:
        if not isinstance(row, dict):
            raise ValueError("Expected a site record")
        purpose = row.pop("purpose", None)
        contract = row.pop("contract", None)
        if (not isinstance(purpose, str) or not purpose.strip()
                or not isinstance(contract, str) or contract not in contracts):
            raise ValueError("Every site needs a recognised contract and a nonempty purpose")
    if json.dumps(actual, sort_keys=True) != json.dumps(expected, sort_keys=True):
        raise ValueError("Review differs from current preview. Regenerate and review it.")
    return review["sites"]


def add(root, args, git, refresh, catalogue, checker):
    selected = set(args.paths)
    commit = git("rev-parse", "--verify", "--end-of-options", args.base + "^{commit}").decode().strip()
    entries = refresh._tree(git, commit)
    if not selected or len(selected) != len(args.paths) or selected.intersection(entries):
        raise ValueError("Select distinct new Python files only")
    for path in selected:
        if (not path.endswith(".py") or str(Path(path)) != path or Path(path).is_absolute()
                or ".." in Path(path).parts or "\\" in path):
            raise ValueError(f"Invalid witness path {path!r}")
    directory = root / catalogue.DIRECTORY

    expected = {Path(p).name for p in entries if Path(p).parent == catalogue.DIRECTORY}

    def snapshot(destination=None):
        # Git omits ignored files, including possible new shard destinations.
        if directory.resolve() != directory or {p.name for p in directory.iterdir()} != expected:
            raise ValueError("Unexpected live catalogue entries or missing files")
        if git("diff", "--cached", "--name-only", "-z", commit, "--", str(catalogue.DIRECTORY)):
            raise ValueError("Staged catalogue edits present")
        refresh._snapshot(root, entries, set(), git, destination, additions=selected)
        files = {}
        for path in selected:
            local = root / path
            if local.resolve() != local or not local.is_file():
                raise ValueError(f"Expected regular file {path}")
            files[path] = local.read_bytes()
        return files

    with tempfile.TemporaryDirectory() as temp:
        tree = Path(temp)
        files = snapshot(tree)
        target = tree / catalogue.DIRECTORY
        data = catalogue.load(target)
        failures = checker.closure_failures(tree, sorted(entries))
        if failures:
            raise ValueError("Reviewed catalogue failed closure: " + "\n".join(failures))
        for path, content in files.items():
            (tree / path).parent.mkdir(parents=True, exist_ok=True)
            (tree / path).write_bytes(content)
        paths = sorted([*entries, *selected])
        plan = _proposal(checker._load_inventory_module(root), tree, paths, data, selected)
        plan["base"] = commit
        if not args.review:
            if args.write:
                raise ValueError("--write requires a completed --review file")
            return json.dumps(plan, indent=2) + "\n"
        review = catalogue._read(args.review)
        data["sites"].extend(_review(plan, review, checker._CONTRACTS))
        data["sources"].update(plan["sources"])
        updates = {}
        diff = []
        for name, shard in catalogue.split(data).items():
            file = target / name
            before = file.read_bytes() if file.exists() else None
            after = catalogue.render(shard).encode()
            if before != after:
                updates[name] = before, after
                file.write_bytes(after)
                label = str(catalogue.DIRECTORY / name)
                diff.extend(difflib.unified_diff((before or b"").decode().splitlines(True),
                                                 after.decode().splitlines(True),
                                                 label if before else "/dev/null", label))
        if catalogue.load(target) != data:
            raise ValueError("Catalogue round trip failed")
        failures = checker.closure_failures(tree, paths)
        if failures:
            raise ValueError("Proposed catalogue failed closure: " + "\n".join(failures))

        def recheck():
            if snapshot() != files:
                raise ValueError("Inputs changed during review")

        if args.write:
            refresh._apply(directory, updates, recheck)
        return "".join(diff)
