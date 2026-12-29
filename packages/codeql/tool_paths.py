"""Read-only CodeQL distribution paths for sandboxed CLI execution."""
from pathlib import Path


def codeql_tool_paths(executable: str | None) -> list[str]:
    if not executable:
        return []
    root = Path(executable).resolve().parent
    from core.sandbox.tool_folders import is_shared_folder
    if is_shared_folder(root):
        raise ValueError('CodeQL needs a dedicated installation directory; refusing to expose HOME, its ancestors or a folder that many programs share')
    return [str(root)]
