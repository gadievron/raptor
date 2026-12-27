"""Parent-side paths whose contents read-restricted children do not need."""

from __future__ import annotations

import logging
import os
import stat
import subprocess


def require_key_descriptor_exclusion(descriptors, identities) -> None:
    """Refuse actual descriptors for held keys or their directory ancestors.

    The trusted parent obtains identities from original key custody, never
    from child DATA. A caller declaration cannot waive this check. Descriptors
    remain borrowed: this function neither reads nor closes them.
    """
    if not identities:
        return
    from .errors import SandboxSetupError
    from ._fd_sweep import require_plain_data_descriptor

    for descriptor in descriptors:
        try:
            info = os.fstat(descriptor)
        except (OSError, TypeError, ValueError) as error:
            raise SandboxSetupError(
                "protected-key descriptor admission could not be verified"
            ) from error
        if (info.st_dev, info.st_ino, stat.S_IFMT(info.st_mode)) in identities:
            raise SandboxSetupError(
                "child descriptor would expose protected key custody"
            )
        try:
            require_plain_data_descriptor(descriptor)
        except (OSError, TypeError, ValueError, OverflowError, MemoryError) as error:
            raise SandboxSetupError(
                "child descriptor capability is not admitted under key protection"
            ) from error


def require_key_mount_source_exclusion(descriptors, identities) -> None:
    """Check internal pinned bind objects, which never become target handles."""
    if not identities:
        return
    from .errors import SandboxSetupError

    for descriptor in descriptors:
        try:
            info = os.fstat(descriptor)
        except (OSError, TypeError, ValueError, OverflowError, MemoryError) as error:
            raise SandboxSetupError("protected-key bind source is uncertain") from error
        if (info.st_dev, info.st_ino, stat.S_IFMT(info.st_mode)) in identities:
            raise SandboxSetupError("bind source would expose protected key custody")
        from ._fd_sweep import require_local_data_filesystem

        try:
            require_local_data_filesystem(descriptor)
        except (OSError, TypeError, ValueError, OverflowError, MemoryError) as error:
            raise SandboxSetupError(
                "bind source filesystem is not admitted under key protection"
            ) from error


def prepare_key_descriptor_exclusion(kwargs):
    """Bind caller streams once and check all forwarded parent descriptors.

    This covers original inputs before dispatch. Backends must independently
    check their final duplicated streams and final grant objects. No guarantee
    about unregistered keys or hostile in-process FD replacement is made.
    """
    from core.security.mac_key import existing_key_launch_exclusions

    identities = existing_key_launch_exclusions()
    if not identities:
        return identities
    from .errors import SandboxSetupError

    descriptors = tuple(kwargs.get("pass_fds") or ())
    if "pass_fds" in kwargs:
        kwargs["pass_fds"] = descriptors
    descriptors = list(descriptors)
    if (kwargs.get("stdin") is None and kwargs.get("input") is None
            and os.isatty(0)):
        # An operator's terminal is never admitted. A caller that merely
        # inherited it did not ask to share it, so give the child no input
        # rather than refuse. An explicit terminal is still refused below.
        kwargs["stdin"] = subprocess.DEVNULL
    for index, name in enumerate(("stdin", "stdout", "stderr")):
        value = kwargs.get(name)
        if value is None:
            if name in ("stdout", "stderr") and kwargs.get("capture_output"):
                continue  # Backend-created pipes are checked after installation.
            if name == "stdin" and kwargs.get("input") is not None:
                continue
            descriptors.append(index)
        elif type(value) is int:
            if value >= 0:
                descriptors.append(value)
        else:
            try:
                descriptor = value.fileno()
                if type(descriptor) is not int or descriptor < 0:
                    raise ValueError("invalid stream descriptor")
            except (AttributeError, OSError, TypeError, ValueError) as error:
                raise SandboxSetupError(
                    "protected-key stream admission could not be verified"
                ) from error
            kwargs[name] = descriptor
            descriptors.append(descriptor)
    require_key_descriptor_exclusion(descriptors, identities)
    return identities


def require_config_outside_writable(paths, *, descriptors=()) -> None:
    """Refuse a writable grant that is the models config folder or above it.

    A child that can write there chooses the config of every later run, with
    or without a key or a config today. Callers leave out grants served by the
    launch's own private filesystem. ``descriptors`` are the objects actually
    pinned for the grants, checked by identity.
    """
    from core.security.config_location import ConfigLocationError, config_location
    from core.security.log_sanitisation import escape_nonprintable
    from .errors import SandboxSetupError

    host = [os.fspath(path) for path in paths if path]
    descriptors = tuple(descriptors)
    if not host and not descriptors:
        return
    try:
        location = config_location()
        refused = next((path for path in host if location.covered_by(path)), None)
        if refused is None and any(map(location.covered_by_descriptor, descriptors)):
            refused = "a folder that changed during setup"
    except (ConfigLocationError, OSError) as error:
        raise SandboxSetupError(
            f"writable folders could not be checked against the models config: {error}",
            "check that HOME and RAPTOR_CONFIG name folders you can read, then "
            "try again") from error
    if refused is None:
        return
    name = escape_nonprintable(refused)
    raise SandboxSetupError(
        f"the sandboxed program would be able to write to {name}, which holds or leads "
        f"to the models config location ({escape_nonprintable(location.file)}), and so "
        "could replace that config",
        "choose an output folder that does not contain the config, for example a "
        "subfolder of your home directory such as ~/raptor-out. If the folder named "
        "above is the temporary folder, set TMPDIR to another one, or point "
        "RAPTOR_CONFIG outside it")


def models_config_read_paths() -> tuple[str, ...]:
    """Snapshot the active config's spellings before changing child HOME/env.

    Resolve location only: never open the configuration or discover models.
    The LLM resolver remains the authority for RAPTOR_CONFIG and the default.
    Backends without an overriding read denial retain their existing policy.
    """
    from core.llm.detection import _models_config_path
    from core.llm.budget_errors import LLMBudgetExceededError

    try:
        path = _models_config_path()
        lexical = os.path.abspath(os.environ.get("RAPTOR_CONFIG") or os.fspath(path))
        resolved = os.path.realpath(path)
    except LLMBudgetExceededError:
        raise
    except (OSError, RuntimeError, ValueError):
        logging.getLogger(__name__).warning(
            "Sandbox: models config path could not be resolved; existing read policy retained"
        )
        return ()
    return tuple(dict.fromkeys((lexical, resolved)))


def key_protected_exec_environment(environment):
    """Apply the existing safe-name policy even to explicit child mappings.

    This is not content-based secret discovery: a trusted parent must not
    deliberately place secrets under innocent data names or in command text.
    """
    from core.config import RaptorConfig
    from core.llm.budget_errors import LLMBudgetExceededError
    from .errors import SandboxSetupError

    try:
        source = RaptorConfig.get_safe_env() if environment is None else dict(environment)
        credentials = frozenset(RaptorConfig._metadata_credential_names())
    except LLMBudgetExceededError:
        raise
    except (OSError, TypeError, ValueError, RuntimeError) as error:
        raise SandboxSetupError("protected child environment policy is unavailable") from error
    safe = {}
    for name, value in source.items():
        if type(name) is not str or type(value) is not str:
            raise SandboxSetupError("protected child environment requires text pairs")
        if not (name in RaptorConfig.SAFE_ENV_ALLOWLIST
                or name.startswith(RaptorConfig.SAFE_ENV_PREFIXES)):
            continue
        if (RaptorConfig.is_dangerous_env_name(name) or name in credentials
                or name.endswith(("_API_KEY", "_API_TOKEN"))
                or name in RaptorConfig.PROXY_ENV_VARS):
            continue
        safe[name] = value
    # These are original fixed isolation values, not caller overrides. The
    # native strict filter already recognizes this exact exception.
    safe.update(RaptorConfig.GIT_ENV_VARS)
    return safe
