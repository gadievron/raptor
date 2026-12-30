"""Load the keys an audit is going to use before it runs its first tool.

After a tool, a new key is accepted only from the thread that ran the last one,
and only if every tool ended cleanly. With several review threads, or after a
tool that was stopped at its time limit, a key used for the first time is
refused, and from then on this process signs nothing: model calls are paid, but
their reviews cannot be recorded. A key that was loaded before the first tool is
kept from every tool and stays usable in every thread.

Only keys that this audit will use are loaded, each under its own condition. A
key file that is unusable turns off only the feature it belongs to, with a
warning. A refusal by the key protection itself is passed on unchanged.
"""

from __future__ import annotations

import logging
import os
from pathlib import Path
import shutil
from typing import Any

logger = logging.getLogger(__name__)


def _sweeps_c_files(checklist: Any) -> bool:
    """Whether a Coccinelle sweep can run: the tool is there, and C or C++ is."""
    from core.inventory.languages import detect_language
    from packages.coccinelle.runner import is_available

    files = checklist.get("files") if isinstance(checklist, dict) else None
    return is_available() and any(
        (entry.get("language") or detect_language(str(entry.get("path") or ""))) in ("c", "cpp")
        for entry in files or () if isinstance(entry, dict))


def _refines_specs(checklist: Any) -> bool:
    """Whether learned specs can be saved: that takes a function and a tool to
    check them with, Joern or CodeQL. Without one the audit skips that phase."""
    from core.audit.joern_backend import joern_available
    from core.config import RaptorConfig

    files = checklist.get("files") if isinstance(checklist, dict) else None
    return (any(entry.get("items") or entry.get("functions")
                for entry in files or () if isinstance(entry, dict))
            and (joern_available() or bool(
                RaptorConfig.CODEQL_ENABLED
                and (os.environ.get("CODEQL_CLI") or shutil.which("codeql")))))


def load_run_keys(out_dir: Path, checklist: Any) -> None:
    """Call in `run` and in `resume`, on the main thread, before the first tool."""
    if _sweeps_c_files(checklist):
        # Sweep results are kept for a resume and signed with this key. Opening
        # the run's checkpoint here also warns when the key is unusable, and
        # remembers that, so that no sweep asks again.
        from core.audit import sweep_checkpoint
        sweep_checkpoint.prepare_for_run()
        sweep_checkpoint.checkpoint_for_run(out_dir)

    # Every audit records how reliable its models were, and signs that file with
    # this key; no option of an audit turns that off.
    from core.llm.scorecard import integrity
    if not integrity.prepare_for_run():
        logger.warning("no usable scorecard key: this audit does not record how "
                       "reliable its models were in a form that is trusted later")

    # Specs learned in earlier runs of the project are read, new ones saved.
    from core.iris.api import prepare_for_run
    prepare_for_run(out_dir, writes=_refines_specs(checklist))

    # What the audit learns is stored in SAGE, and earlier entries are checked.
    from core.sage import rowmac
    rowmac.prepare_for_run()

    # Confirmed findings are added to the signed list of verified outcomes.
    from core.labeled_attempts import trail_provenance
    trail_provenance.prepare_for_run()
    _load_graph_keys(out_dir)


def _load_graph_keys(out_dir: Path) -> None:
    """The keys that check a stored code graph, or the graph of an earlier binary
    analysis of this target, if there is one."""
    from core.audit.binary_bridge import find_binary_run_dirs
    from core.run.metadata import load_run_metadata
    from core.understand_graph.store import graph_path_for_run
    from packages.binary_analysis import graph_store

    try:
        meta = load_run_metadata(out_dir)
        target = (meta.get("target_path") or meta.get("target")) if isinstance(meta, dict) else None
        code = graph_path_for_run(out_dir, target).is_file()
        binary = any(
            graph_store.graph_path_for_run(run).is_file()
            for run in find_binary_run_dirs(out_dir, target_path=Path(target) if target else None))
    except (OSError, ValueError):
        logger.warning("the stored graphs could not be examined", exc_info=True)
        return
    if code:
        from core.understand_graph import integrity
        integrity.prepare_for_run()
    if binary:
        graph_store.prepare_for_run()
