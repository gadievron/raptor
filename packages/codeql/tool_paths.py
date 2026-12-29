"""Read-only CodeQL distribution paths for sandboxed CLI execution."""
from pathlib import Path


def codeql_tool_paths(executable: str | None) -> list[str]:
    if not executable:
        return []
    root = Path(executable).resolve().parent
    from core.sandbox.tool_folders import holds_other_files
    # A disk of its own may hold the distribution at its top.
    if holds_other_files(root, disks=False):
        raise ValueError('CodeQL needs a dedicated installation directory; refusing to expose HOME, its ancestors or a folder that many programs share')
    return [str(root)]
