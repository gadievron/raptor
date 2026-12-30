"""What a run of ffuf or nuclei can say about the target, and what it cannot.

Both reach the target through the sandbox's proxy, which carries https to
port 443 only. They end normally without having reached the target, so an
empty result alone does not mean that nothing was found.
"""
from __future__ import annotations

import re
from typing import Any

from packages.web.origin import origin_of

# ffuf counts anew for each job, and a recursion adds jobs.
_PROGRESS = re.compile(r"Progress: \[(\d+)/(\d+)\] :: Job \[(\d+)/\d+\][^\r\n]{0,200}?Errors: (\d+)")
# ffuf says these and still ends with exit code 0.
_ENDED_EARLY = (
    ("Maximum running time", "at its own time limit"),
    ("Getting an unusual amount of", "after too many refusals by the target"),
    ("Receiving spurious errors", "after too many failed requests"),
)


def left_out_reason(tool: str, url: str, *, internal: bool = False, own_authority: bool = False) -> str | None:
    """Why *tool* cannot be used for this target, or None if it can."""
    if own_authority:
        return f"{tool} does not check certificates, so it is not used together with --ca-file"
    if internal:
        return f"RAPTOR's sandbox keeps {tool} away from every internal address, also from the target"
    scheme, _host, port = origin_of(url)
    if (scheme, port) == ("https", 443):
        return None
    return f"{tool} reaches only https targets on port 443 from RAPTOR's sandbox; this target is {scheme} on port {port}"


def credentials_withheld(tool: str, *, given: bool, login: bool, origin_verify: bool) -> str | None:
    """Say which credentials that the scan has *tool* ran without, or None.

    ffuf and nuclei accept every certificate and have no option for a check, so
    whoever answers in place of an https target would receive what they send.
    *given* is False where RAPTOR holds the credentials back for that reason.
    """
    missing = ["login"] if login and (not given or tool == "nuclei") else []
    if origin_verify and not given:
        missing.append("X-Origin-Verify")
    if not missing:
        return None
    # nuclei takes no login from RAPTOR, on any connection.
    why = "RAPTOR passes no login on to it" if given else "it does not check the certificate of the target"
    return f"{tool} ran without {' and '.join(missing)}, because {why}"


def sends_unchecked(config: Any, url: str, *, checked: bool) -> str | None:
    """Tell the user that ffuf sends the values of *config* without a certificate check, or None.

    *checked* is False if the user switched the check off for the whole scan.
    """
    if not checked or origin_of(url)[0] != "https" or left_out_reason("ffuf", url):
        return None
    if config is None or not (config.headers or config.cookies or config.request_file):
        return None
    return ("ffuf cannot check the certificate of the target. It will send the headers and cookies "
            "that you gave it to whoever answers.")


def refused_connections(completed: Any) -> int:
    """How many connections of the sandboxed program the proxy refused."""
    events = (getattr(completed, "sandbox_info", None) or {}).get("proxy_events") or []
    return sum(str(event.get("result", "")).startswith("denied") for event in events)


def incomplete_reason(tool: str, *, returncode: int | None, timed_out: bool, refused: int = 0,
                      stderr: str = "", stderr_cut: bool = False) -> str | None:
    """Why the result of a finished run does not cover all of its requests, or None."""
    if timed_out:
        return f"{tool} was stopped at its time limit"
    if returncode:
        return f"{tool} ended with exit code {returncode}"
    if refused:
        return f"the sandbox's proxy refused {refused} connection(s) of {tool}"
    if stderr_cut:
        return f"{tool} printed more messages than RAPTOR can keep, so it is not known whether it finished"
    jobs = {job: (int(done), int(total), int(errors)) for done, total, job, errors in _PROGRESS.findall(stderr)}
    done, total, errors = (sum(numbers) for numbers in zip(*jobs.values())) if jobs else (0, 0, 0)
    if done and errors >= done:
        return f"none of the {done} request(s) of {tool} got an answer"
    early = next((why for text, why in _ENDED_EARLY if f"[WARN] {text}" in stderr), None)
    if early or done < total:
        return f"{tool} ended {early or 'early'}, with {done} of {total} requests done"
    if errors * 20 >= done > 0:
        return f"{errors} of the {done} requests of {tool} got no answer"
    return None
