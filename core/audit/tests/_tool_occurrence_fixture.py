"""Current physical-source fixtures for tool-dispatch tests; no authority bypass."""

from pathlib import Path


def bind_tool_occurrence(config, *, file="src/a.c", function="f", line_start=1):
    """Refresh through the maintained producer and return the actual excerpt."""
    from core.audit.refutation_source import capture_source_identity
    from core.inventory.builder import build_inventory

    root = Path(config.target_path)
    inventory = build_inventory(
        str(root), str(root / "tool-fixture-inventory"),
        parallel=False, scope=[file],
    )
    entry, = [row for row in inventory["files"] if row["path"] == file]
    item, = [row for row in entry["items"]
             if row["kind"] == "function" and row["name"] == function
             and row["line_start"] == line_start]
    data = (root / file).read_text()
    source = "".join(data.splitlines(keepends=True)[line_start - 1:item["line_end"]])
    identity = capture_source_identity(root, file, excerpt=source, line_start=line_start)
    assert identity is not None and identity.sha256 == entry["sha256"]
    config.inventory = inventory
    return source
