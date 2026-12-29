"""The parts of a run that follow the scan.

When one of them fails, what the run has found so far must still reach its
report. The part counts as not done: never as passed, and never as an answer
about a finding. It is not tried again, in particular not with less protection.
"""
from __future__ import annotations

import logging
from collections.abc import Callable
from typing import TypeVar

from core.reporting.outcome import Gap
from core.sandbox.errors import (
    SandboxDisableRefusedError, SandboxLaunchCancelledError, SandboxSetupError)
from core.security.log_sanitisation import sanitise_for_terminal

logger = logging.getLogger(__name__)
T = TypeVar("T")

AGAIN = "See the messages above, then run the command again."


def ends_run(error: BaseException) -> bool:
    """Whether nothing more may be started after *error*.

    Most refusals concern one start, and every later start is checked again by
    itself. Three concern the run: a request to switch the sandbox off that was
    refused, a start that was withdrawn, and a start of which nobody knows
    whether the program ran without its limits.
    """
    return (isinstance(error, (SandboxDisableRefusedError, SandboxLaunchCancelledError))
            or (isinstance(error, SandboxSetupError) and error.setup_category == "!"))


def _reason(error: BaseException) -> str:
    if isinstance(error, SandboxSetupError):
        text = error.reason
    else:
        text = str(error) if type(error) is RuntimeError and str(error) else f"{type(error).__name__}: {error}"
    return sanitise_for_terminal(" ".join(str(text).split()), max_len=300).rstrip(".")


class RunSteps:
    """Runs the steps after the scan and keeps what did not get done."""

    def __init__(self) -> None:
        self.failed: list[Gap] = []
        self.not_started: list[str] = []
        #: Raised again once the report is written.
        self.final: BaseException | None = None
        self.first: BaseException | None = None
        #: The answers so far, by finding, should the analysis break off later.
        self.answers: dict[str, dict] = {}

    def run(self, name: str, call: Callable[[], T], *, effect: str = "", stop: bool = False) -> T | None:
        """The result of *call*, or None when the step failed or may not start.

        *name* starts a sentence ("The data flow check"); *effect* says what
        its absence means for the findings. With *stop* a failure ends the
        run: nothing that follows can do without this step.
        """
        if self.final is not None:
            self.not_started.append(name)
            return None
        try:
            return call()
        except (Exception, SandboxSetupError) as error:  # noqa: BLE001 — named in the report
            self.record(name, error, effect=effect, stop=stop)
            return None

    def record(self, name: str, error: BaseException, *, effect: str = "", stop: bool = False) -> None:
        """Note a failure; with *stop* no later step is started."""
        refused = isinstance(error, SandboxSetupError)
        logger.warning("%s did not finish: %s", name, _reason(error), exc_info=not refused)
        what = f"{name} did not finish: {'the sandbox refused to start a program (' if refused else ''}"
        what += _reason(error) + (")." if refused else ".")
        remedy = " ".join(str(getattr(error, "instructions", "") or "").split())
        self.failed.append(Gap(f"{what} {effect}".strip(),
                               sanitise_for_terminal(remedy, max_len=600) or AGAIN))
        self.first = self.first or error
        if self.final is None and (stop or ends_run(error)):
            self.final = error

    @property
    def gaps(self) -> list[Gap]:
        gaps = list(self.failed)
        if self.not_started:
            names = ", ".join(name[0].lower() + name[1:] for name in dict.fromkeys(self.not_started))
            gaps.append(Gap(f"Not started, because the run had to stop: {names}.", AGAIN))
        return gaps


__all__ = ["RunSteps", "ends_run"]
