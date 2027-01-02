"""Propose Python launch witness changes. Never infer a review decision."""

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
        plan = _proposal(checker.inventory, tree, paths, data, selected)
        plan["base"] = commit
        if not args.review:
            if args.write:
                raise ValueError("--write requires a completed --review file")
            return json.dumps(plan, indent=2) + "\n"
        review = catalogue._read(args.review)
        data["sites"].extend(_review(plan, review, checker._CONTRACTS))
        data["sources"].update(plan["sources"])
        def recheck():
            if snapshot() != files:
                raise ValueError("Inputs changed during review")

        return _install(tree, paths, data, directory, catalogue, checker, refresh, recheck, args.write)


def _install(tree, paths, data, directory, catalogue, checker, refresh, recheck, write, *, create=False):
    target = tree / catalogue.DIRECTORY
    updates = {}
    diff = []
    shards = catalogue.split(data)
    for name in sorted(set(shards) | {f.name for f in target.iterdir()}):
        file = target / name
        before = file.read_bytes() if file.exists() else None
        after = catalogue.render(shards[name]).encode() if name in shards else None
        if before == after:
            continue
        updates[name] = before, after
        if after is None:
            file.unlink()
        else:
            file.write_bytes(after)
        label = str(catalogue.DIRECTORY / name)
        diff.extend(difflib.unified_diff((before or b"").decode().splitlines(True),
                                         (after or b"").decode().splitlines(True),
                                         label if before else "/dev/null", label if after else "/dev/null"))
    if catalogue.load(target) != data:
        raise ValueError("Catalogue round trip failed")
    failures = checker.closure_failures(tree, paths)
    if failures:
        raise ValueError("Proposed catalogue failed closure: " + "\n".join(failures))
    if write and updates:
        if create:
            refresh._apply(directory, updates, recheck, create=True)
        else:
            refresh._apply(directory, updates, recheck)
    return "".join(diff)


def _changes(data, inventory, tree, paths, selected):
    rows = inventory.inventory(tree, paths)
    pins = inventory.source_witnesses(tree, paths, rows)
    old = data["sources"]
    changed = {p for p in set(old) | set(pins) if old.get(p) != pins.get(p)}

    def key(row):
        return row["path"], row["scope"], row["signature"]

    counts = Counter(key(row) for row in rows)
    previous = Counter()
    for row in data["sites"]:
        previous[key(row)] += row["count"]
    revised = {k for k in set(counts) | set(previous) if counts[k] != previous[k]}
    changed.update(k[0] for k in revised)
    if selected != changed:
        raise ValueError("Select exactly the affected paths: " + ", ".join(sorted(changed)))
    # Reclassify the whole group on count changes rather than guessing which
    # occurrence of an identical launch was removed.
    retired = [r for r in data["sites"] if key(r) in revised]
    keep = [r for r in data["sites"] if key(r) not in revised]
    proposed = [dict(path=p, scope=s, signature=h, count=counts[p, s, h], contract="", purpose="")
                for p, s, h in sorted(revised) if counts[p, s, h]]
    return dict(previous={p: old[p] for p in sorted(selected & old.keys())},
                sources={p: pins[p] for p in sorted(selected & pins.keys())},
                remove_sources=sorted(old.keys() - pins.keys()),
                retire_sites=retired, sites=proposed), keep, pins


def reconcile(root, args, git, refresh, catalogue, checker):
    """Review a clean descendant of a trusted base with unchanged catalogue."""
    def resolve(ref):
        return git("rev-parse", "--verify", "--end-of-options", ref + "^{commit}").decode().strip()

    base, head = resolve(args.base), resolve("HEAD")
    git("merge-base", "--is-ancestor", base, head)
    selected = set(args.paths)
    if not selected or len(selected) != len(args.paths) or not all(p.endswith(".py") for p in selected):
        raise ValueError("Select distinct Python paths")
    entries = refresh._tree(git, head)
    directory = root / catalogue.DIRECTORY
    expected = {Path(p).name for p in entries if Path(p).parent == catalogue.DIRECTORY}
    if git("diff", "--name-only", "-z", base, head, "--", str(catalogue.DIRECTORY),
           "core/testing/cli_launch_inventory.py", "core/testing/launch_catalogue.py",
           ".github/scripts/check_launch_contracts.py"):
        raise ValueError("Review catalogue or inventory tooling changes separately")

    def snapshot(destination=None):
        if resolve("HEAD") != head or git("diff", "--cached", "--name-only", "-z", head):
            raise ValueError("HEAD moved or staged changes present")
        if directory.resolve() != directory or {p.name for p in directory.iterdir()} != expected:
            raise ValueError("Unexpected live catalogue entries or missing files")
        refresh._snapshot(root, entries, set(), git, destination)

    with tempfile.TemporaryDirectory() as temp:
        tree = Path(temp)
        snapshot(tree)
        data = catalogue.load(tree / catalogue.DIRECTORY)
        paths = sorted(entries)
        plan, keep, pins = _changes(data, checker.inventory, tree, paths, selected)
        plan.update(base=base, head=head, confirm=False)
        if not args.review:
            if args.write:
                raise ValueError("--write requires a completed --review file")
            return json.dumps(plan, indent=2) + "\n"
        review = catalogue._read(args.review)
        if review.get("confirm") is not True:
            raise ValueError("Review additions, updates and removals and set confirm to true")
        plan["confirm"] = True
        data["sites"] = keep + _review(plan, review, checker._CONTRACTS)
        data["sources"] = pins
        return _install(tree, paths, data, directory, catalogue, checker, refresh, snapshot, args.write)


def generate(root, args, git, refresh, catalogue, checker):
    """Bootstrap a catalogue for a clean checkout with no existing records."""
    directory = root / catalogue.DIRECTORY
    legacy = directory.with_suffix(".json")
    head = git("rev-parse", "--verify", "HEAD^{commit}").decode().strip()
    entries = refresh._tree(git, head)
    paths = sorted(entries)

    def snapshot(destination=None):
        if (directory.resolve() != directory or legacy.exists() or legacy.is_symlink()
                or directory.exists() or directory.is_symlink()):
            raise ValueError("Existing or linked catalogue path. Review existing records separately.")
        if (git("rev-parse", "--verify", "HEAD^{commit}").decode().strip() != head
                or git("diff", "--cached", "--name-only", "-z", head)):
            raise ValueError("HEAD moved or staged changes present")
        refresh._snapshot(root, entries, set(), git, destination)

    with tempfile.TemporaryDirectory() as temp:
        tree = Path(temp)
        snapshot(tree)
        inventory = checker.inventory
        rows = inventory.inventory(tree, paths)
        pins = inventory.source_witnesses(tree, paths, rows)
        routers, unreadable = checker.shell_witnesses(tree, paths, inventory)
        if unreadable:
            raise ValueError("Unreadable shell routers: " + ", ".join(unreadable))
        counts = Counter((r["path"], r["scope"], r["signature"]) for r in rows)
        sites = [dict(path=p, scope=s, signature=h, count=count, contract="", purpose="")
                 for (p, s, h), count in sorted(counts.items())]
        plan = dict(head=head, sources=pins, shell_routers=routers, sites=sites, confirm=False)
        if not args.review:
            if args.write:
                raise ValueError("--write requires a completed --review file")
            return json.dumps(plan, indent=2) + "\n"
        review = catalogue._read(args.review)
        if review.get("confirm") is not True:
            raise ValueError("Review all witnesses and set confirm to true")
        plan["confirm"] = True
        data = dict(version=1, note="Reviewed launch contracts", sources=pins,
                    shell_routers=routers, sites=_review(plan, review, checker._CONTRACTS))
        (tree / catalogue.DIRECTORY).mkdir(parents=True)
        return _install(tree, paths, data, directory, catalogue, checker, refresh,
                        snapshot, args.write, create=True)
