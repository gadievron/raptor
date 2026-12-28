"""Read a command that ``core.sandbox.settings.bind_settings`` built."""

_WRAPPER = ["/bin/sh", "-c"]


def split_settings(command: list[str]) -> tuple[dict[str, str], list[str]]:
    """Return the bound settings and the program's own command."""
    if command[:2] != _WRAPPER or "--" not in command:
        return {}, list(command)
    end = command.index("--")
    return dict(item.split("=", 1) for item in command[4:end]), command[end + 1:]
