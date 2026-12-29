"""A step after the scan may fail; the run's report may not be lost."""
import pytest

from core.reporting.steps import RunSteps
from core.sandbox.errors import (
    SandboxDisableRefusedError, SandboxLaunchCancelledError, SandboxSetupError)


def _raise(error):
    raise error


def test_a_refused_step_is_named_and_the_next_one_runs():
    steps = RunSteps()
    refused = SandboxSetupError("bind source would expose protected key custody", "move the tool")
    assert steps.run("The data flow check", lambda: _raise(refused), effect="Nothing is confirmed.") is None
    assert steps.run("Writing the patches", lambda: 3) == 3
    (gap,) = steps.gaps
    assert gap.what == ("The data flow check did not finish: the sandbox refused to start a program "
                        "(bind source would expose protected key custody). Nothing is confirmed.")
    assert gap.next_step == "move the tool"
    assert steps.final is None and steps.first is refused


@pytest.mark.parametrize("error", [
    SandboxDisableRefusedError("no consent"), SandboxLaunchCancelledError("withdrawn"),
    SandboxSetupError("no confirmation", setup_category="!")])
def test_a_refusal_that_concerns_the_run_starts_nothing_more(error):
    steps, started = RunSteps(), []
    steps.run("The data flow check", lambda: _raise(error))
    steps.run("Writing the patches", lambda: started.append(1))
    assert steps.final is error and not started
    assert steps.gaps[-1].what == "Not started, because the run had to stop: writing the patches."


@pytest.mark.parametrize("error", [KeyboardInterrupt(), SystemExit(3)])
def test_a_stop_by_the_user_passes_through(error):
    with pytest.raises(type(error)):
        RunSteps().run("Writing the patches", lambda: _raise(error))


def test_text_from_an_error_cannot_control_the_terminal():
    steps = RunSteps()
    steps.run("Writing the patches", lambda: _raise(ValueError("a\x1b]0;x\x07\nb")))
    assert "\x1b" not in steps.gaps[0].what and "\n" not in steps.gaps[0].what


def test_a_step_that_the_rest_needs_ends_the_run_when_it_fails():
    steps, error = RunSteps(), ValueError("broken")
    assert steps.run("The preparation of the findings", lambda: _raise(error), stop=True) is None
    assert steps.final is error
