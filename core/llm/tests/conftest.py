"""Per-directory test infra for ``core.llm`` tests.

The egress-reset fixture (proxy-env/OLLAMA_HOST hermeticity for tests
that construct real LLMClients) moved to the package-level conftest —
``core/llm/conftest.py`` — so the sibling test trees
(``dispatcher/tests``, ``scorecard/tests``, ``tool_use/tests``) are
covered too. Its history and load-bearing mechanics live on
``core.testing.reset_llm_egress_state``'s docstring.
"""

from __future__ import annotations

import os

import pytest

from core.testing.tempdirs import isolated_test_dir


@pytest.fixture(autouse=True)
def _private_fixture_files():
    """Create fixture files private (umask 0o077) for every test in
    this directory.

    Many tests here write keyed ``models.json`` fixtures with plain
    ``write_text``, whose mode otherwise inherits the RUNNER's umask
    (frequently 0644/0664) — and the models-config permission gate
    (``core.llm.models_config_perm``) fail-closes on a
    group/other-readable file that carries inline API keys. Pinning
    the umask keeps those fixtures hermetic against the runner's
    environment; tests exercising the gate itself set an explicit
    loose mode with ``chmod`` after creation, which wins over umask.
    """
    old = os.umask(0o077)
    try:
        yield
    finally:
        os.umask(old)



@pytest.fixture(autouse=True)
def _isolate_scorecard():
    """Suppress this owner's direct flushes without forcing client import."""
    import sys
    import types
    from importlib._bootstrap import _ModuleLockManager

    name = "core.llm.client"
    fields = types.ModuleType.__dict__["__dict__"]
    with pytest.MonkeyPatch.context() as patch:
        patched = set()

        def isolate(module):
            if not finder.active:
                return
            if not isinstance(module, types.ModuleType):
                raise ImportError("scorecard isolation requires the real client module")
            client = fields.__get__(module, types.ModuleType).get("LLMClient")
            if client is None:
                raise ImportError("scorecard isolation requires the completed client class")
            if client not in patched:
                patch.setattr(client, "flush_usage_to_scorecard", lambda self, **kwargs: None)
                patched.add(client)

        class OwnerLoader:
            def __init__(self, spec):
                self.spec = spec
                self.original = spec.loader

            def create_module(self, spec):
                spec.loader = self.original
                try:
                    module = self.original.create_module(spec)
                except BaseException:
                    # No exec follows: leave the original failed-import metadata.
                    raise
                else:
                    spec.loader = self
                    return module

            def exec_module(self, module):
                self.spec.loader = self.original
                if module.__loader__ is self:
                    module.__loader__ = self.original
                # The original code sees its original loader and spec metadata.
                self.original.exec_module(module)
                isolate(module)

            def __getattr__(self, attr):
                return getattr(self.original, attr)

        class OwnerFinder:
            active = True

            def find_spec(self, fullname, path=None, target=None):
                if fullname != name or not self.active:
                    return None
                chain = tuple(sys.meta_path)
                position = next((index for index, entry in enumerate(chain) if entry is self), None)
                if position is None:
                    return None
                # Continue after this finder, preserving earlier finders and
                # allowing nested owners to delegate without mutual recursion.
                for existing in chain[position + 1:]:
                    method = getattr(existing, "find_spec", None)
                    if method is None:
                        continue
                    spec = method(fullname, path, target)
                    if spec is not None:
                        loader = spec.loader
                        if (loader is None or not callable(getattr(loader, "create_module", None))
                                or not callable(getattr(loader, "exec_module", None))):
                            raise ImportError("scorecard isolation requires a module-exec client loader")
                        spec.loader = OwnerLoader(spec)
                        return spec
                return None

        finder = OwnerFinder()
        try:
            # This lock only waits for an existing import; it never imports the
            # client. It also serializes later imports/reloads with retirement.
            with _ModuleLockManager(name):
                sys.meta_path.insert(0, finder)
                module = sys.modules.get(name)
                if module is not None:
                    isolate(module)
            yield
        finally:
            with _ModuleLockManager(name):
                finder.active = False
                sys.meta_path[:] = [entry for entry in sys.meta_path if entry is not finder]
                patch.undo()


@pytest.fixture
def monkeypatch(_isolate_scorecard, _scrub_dispatcher_route, monkeypatch):
    """Keep body patches inside the fixture guards' lifetimes."""
    try:
        yield monkeypatch
    finally:
        monkeypatch.undo()


@pytest.fixture(autouse=True)
def _isolated_cache_mac_key(tmp_path_factory, monkeypatch):
    """Point XDG_DATA_HOME at a per-test tmp dir.

    Every ``LLMClient`` cache write now mints an HMAC key under
    ``$XDG_DATA_HOME/raptor/llm-cache-mac.key``
    (``core.llm.cache_integrity``); without this isolation, any test
    that constructs a client would lazily create — or depend on — the
    developer's real key file. Same pattern as
    ``core/llm/scorecard/tests/conftest.py``.
    """
    monkeypatch.setenv(
        "XDG_DATA_HOME", str(isolated_test_dir(tmp_path_factory, "xdg-data")),
    )




@pytest.fixture(autouse=True)
def _reset_operator_primary_override():
    """Snapshot + reset ``_operator_primary_override`` around every
    test in this directory.

    Defense-in-depth against tests elsewhere in the pytest session
    that invoke an operator-facing CLI in-process. Concretely,
    ``packages/code_understanding/tests/test_libexec_trajectory_e2e``
    imports ``libexec/raptor-understand`` and runs ``main()`` with
    ``--model fake-haiku-x``; that CLI pins the override to a fake
    anthropic ModelConfig. Without this reset the pinned model
    persists in module state and every subsequent core/llm test
    that expects the default resolution chain sees the leaked
    override instead — CI failed with three provider-preference
    tests returning ``fake-haiku-x`` when they expected other
    providers.
    """
    import core.llm.config as cfg
    saved = getattr(cfg, "_operator_primary_override", None)
    cfg._operator_primary_override = None
    try:
        yield
    finally:
        cfg._operator_primary_override = saved


@pytest.fixture(autouse=True)
def _scrub_dispatcher_route():
    """Strip an ambient ``RAPTOR_LLM_SOCKET`` for every test in this
    directory.

    The credential-isolation dispatcher route wins over direct SDK
    construction inside ``create_provider`` and the provider
    constructors, so a socket path leaked into the environment (e.g.
    pytest run from a shell inside a RAPTOR-launched session) flips
    every direct-provider assertion (anthropic/openai routes in
    test_llm_callbacks_providers, test_turn_track_usage_and_factory)
    to the dispatcher path. Tests that exercise the dispatcher route
    on purpose set the var with ``monkeypatch.setenv`` inside the test
    body, which runs after this autouse scrub and wins."""
    with pytest.MonkeyPatch.context() as patch:
        patch.setenv("RAPTOR_LLM_SOCKET", "")
        patch.delenv("RAPTOR_LLM_SOCKET", raising=False)
        yield


@pytest.fixture
def sysprompt_cache(tmp_path, monkeypatch):
    """Own prompt-cache state and disk paths without a process-wide ticker."""
    import threading
    from core.atomic_fs import rmtree_hardened
    from core.llm import cc_adapter
    from core.run import scratch, tmp_reaper

    parent = tmp_path / "prompt-cache"
    parent.mkdir()
    original_scratch = scratch.scratch_dir
    monkeypatch.setattr(cc_adapter, "_sysprompt_cache", {})
    monkeypatch.setattr(cc_adapter, "_sysprompt_dir", None)
    monkeypatch.setattr(cc_adapter, "_sysprompt_owner_pid", None)
    monkeypatch.setattr(cc_adapter, "_sysprompt_lock", threading.Lock())
    monkeypatch.setattr(tmp_reaper, "_RUNTIME_DIR_PREFIXES", set())
    monkeypatch.setattr(scratch, "_keepalive_paths", set())
    monkeypatch.setattr(scratch, "keepalive_register", lambda p: scratch._keepalive_paths.add(str(p)))
    monkeypatch.setattr(scratch, "keepalive_unregister", lambda p: scratch._keepalive_paths.discard(str(p)))
    monkeypatch.setattr(scratch, "scratch_dir", lambda prefix, **kw: original_scratch(prefix, dir=parent, **kw))
    try:
        yield cc_adapter
    finally:
        try:
            cc_adapter._cleanup_sysprompt_cache()
            assert not scratch._keepalive_paths, "prompt-cache keepalive was not released"
        finally:
            rmtree_hardened(parent)
