"""Proxy settings the sandbox generates for a child's own egress bridge.

Every value is built here from a loopback port number. Nothing is copied from
the caller's or the operator's environment, so a setting made by this module
cannot carry a foreign address, a credential or a bypass list.
"""

from __future__ import annotations

import os
import stat


def child_proxy_environment(port, *, loopback_bridges=False):
    """Return the variables that lead a child to its proxy on ``port``."""
    if type(port) is not int or not 0 < port < 65536:
        raise ValueError("egress proxy port is invalid")
    url = f"http://127.0.0.1:{port}"
    # Bridged loopback services must be reached directly: the proxy refuses
    # loopback destinations. Nothing else may bypass it.
    no_proxy = "127.0.0.1,localhost" if loopback_bridges else ""
    return {
        "HTTPS_PROXY": url, "https_proxy": url,
        "HTTP_PROXY": url, "http_proxy": url,
        "NO_PROXY": no_proxy, "no_proxy": no_proxy,
        # JVM tools (Maven, Gradle, sbt — NOT CodeQL, which reads
        # lowercase https_proxy itself) ignore proxy env entirely
        # and need java.net sysprops. JAVA_TOOL_OPTIONS is picked
        # up by every HotSpot JVM, including Gradle's daemon.
        # Empty nonProxyHosts mirrors NO_PROXY="" — nothing
        # bypasses the chokepoint (the JVM default would bypass
        # localhost/127.*, and direct TCP is blocked anyway).
        # The JVM prints "Picked up JAVA_TOOL_OPTIONS: ..." on
        # stderr; harmless, and the value contains no secrets.
        "JAVA_TOOL_OPTIONS": (
            f"-Dhttp.proxyHost=127.0.0.1"
            f" -Dhttp.proxyPort={port}"
            f" -Dhttps.proxyHost=127.0.0.1"
            f" -Dhttps.proxyPort={port}"
            f" -Dhttp.nonProxyHosts="
        ),
    }


def bridged_proxy_environment(
        lane, port, *, private_network, loopback_bridges=False):
    """Return a key-protected child's proxy settings, or refuse the launch.

    ``lane`` is the unix socket this launch's proxy listens on; ``port`` is
    where the relay to it listens inside the child's own network namespace.
    Without that private namespace the port could belong to anybody. The lane
    must belong to this process's own running proxy, and from here on it denies
    every host outside its allowlist, in audit mode too.
    """
    from .errors import SandboxSetupError
    from .proxy import enforce_own_unix_lane

    if lane is None and port is None:
        return {}
    if not lane or not port or not private_network:
        raise SandboxSetupError(
            "live keys require the egress proxy's private network bridge")
    try:
        settings = child_proxy_environment(port, loopback_bridges=loopback_bridges)
        found = os.lstat(lane)
    except (OSError, ValueError) as error:
        raise SandboxSetupError("this launch's egress proxy is unavailable") from error
    if (not stat.S_ISSOCK(found.st_mode) or found.st_uid != os.geteuid()
            or not enforce_own_unix_lane(lane)):
        raise SandboxSetupError("this launch's egress proxy is unavailable")
    return settings
