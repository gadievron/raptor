"""The signing keys an /agentic process loads before its first sandboxed launch.

A launch hides every key loaded so far from its child. A key first needed after
a launch may be refused, and that refusal marks the whole process as failed. So
each /agentic process loads, before it launches anything, the keys it will need
later, and only those: a key that is not used is not brought into memory.

Left out, because no launch comes before their first use or they are not used:

* resume state and checklist frame: loaded at the start of every run anyway;
* verdict: read only for a finding that carries ``manual_override``. Scanner
  output never does, so only an agent that is given findings loads it.
"""

from __future__ import annotations


def prepare_main(*, analysis: bool, models: bool, sequential: bool, sca_review: bool,
                 exploits: bool, journal: bool) -> None:
    """For ``raptor_agentic.py``, whose first launch is the scan stage.

    *analysis*: something analyses the findings, a model called through its API
    (*models*) or Claude Code. With *sequential* that happens in the agent's
    own process, which prepares its own keys; the deep dependency stage
    (*sca_review*) still calls the model here.
    """
    _memory_key()
    if analysis and journal:
        # Signs the entry of each analysed finding; with *sequential* it checks
        # the agent's entries for the coverage in the closing summary.
        _journal_key()
    if not models:
        return
    if not sequential or sca_review:
        prepare_models()
    if sequential and exploits:
        # The closing summary verifies the evidence the agent's exploits left.
        _witness_key()


def prepare_agent(*, exploits: bool, journal: bool, findings: bool = False) -> None:
    """For ``packages/llm_analysis/agent.py`` when it calls models itself.

    It runs Coccinelle in the sandbox before its first model call. *findings*:
    it is given the findings of an earlier validation instead of SARIF files.
    """
    _memory_key()
    prepare_models()
    if journal:
        # Signs the entry of each analysed finding.
        _journal_key()
    if exploits:
        # Signs the evidence of each exploit, and checks that of earlier ones
        # before it is shown to the model as an example.
        _witness_key()
    if findings:
        # These may carry a manual override, which counts only if it is signed.
        from core.run import verdict_mac
        verdict_mac.prepare_for_run()


def prepare_models() -> None:
    """The keys of every command that calls models itself."""
    from core.llm import cache_integrity
    from core.llm.scorecard import integrity as scorecard

    # Every model answer is counted in the scorecard, which is signed.
    scorecard.prepare_for_run()
    # Every cached answer is signed, and checked before reuse (if caching is on).
    cache_integrity.prepare_for_run()


def _memory_key() -> None:
    """Checks and signs the entries of SAGE; nothing is loaded if it is off."""
    from core.sage import rowmac

    rowmac.prepare_for_run()


def _journal_key() -> None:
    from core.coverage import journal_mac

    journal_mac.prepare_for_run()


def _witness_key() -> None:
    from core.witness import provenance

    provenance.prepare_for_run()
