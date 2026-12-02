"""Coordinator DATA observations must not retain their weak key or values."""
import gc
from threading import Thread
from weakref import ref
from core.audit import source_question_refinement as scheduling


def test_coordinator_weak_observation_does_not_retain_runtime_cycle():
    class Data:pass
    runtime=Data();config=Data();config.runtime=runtime
    thread=Thread()
    captured=Data()
    def bind(context):
        def target():return context
        return target
    target=bind(captured)
    # Model actual ownership edges: Thread kwargs->config/runtime and target
    # closure->captured context. Only the map is under test; no issuer/factory.
    thread._kwargs={'config':config,'knowledge_runtime':runtime}
    thread._target=target
    probes=[ref(value) for value in (runtime,config,thread,target,captured)]
    with scheduling._LOCK:
        scheduling._COORDINATORS[runtime]=(ref(config),ref(thread),ref(target))
    del runtime,config,thread,target,captured
    gc.collect()
    assert all(probe() is None for probe in probes)


def test_foreign_target_descriptor_is_not_read():
    # Pure type gate must reject before __wrapped__/other dynamic descriptors.
    class Foreign:
        def __getattribute__(self,name):raise AssertionError('foreign callback')
    assert scheduling.should_defer_optional_refinement(Foreign(),Foreign(),{},Foreign()) is False
