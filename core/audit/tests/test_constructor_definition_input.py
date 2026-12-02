"""UNRUN source foundation controls: target text is never imported or executed."""
import ast
import pytest
from core.audit.constructor_definition_input import capture_constructor_definition
from core.audit.python_definition_effects import binds_name, closed_definition_scope

ORDINARY="class Target:\n    def __init__(self, value):\n        self.value = value\n"


def test_measured_original_ordinary_definition_and_current_source(tmp_path):
    path=tmp_path/"owned.py";path.write_text(ORDINARY)
    value=capture_constructor_definition(tmp_path,"owned.py",2)
    assert value is not None and value.class_name=="Target"
    ctx={"file":"owned.py","function":"__init__","line_start":2}
    assert value.current(ctx,tmp_path)
    path.write_text(ORDINARY+"# later source revision\n")
    assert not value.current(ctx,tmp_path)


@pytest.mark.parametrize("source,line",[
    ("class Target(Base):\n    def __init__(self): pass\n",2),
    ("@decorate\nclass Target:\n    def __init__(self): pass\n",3),
    ("class Target:\n    @decorate\n    def __init__(self): pass\n",3),
    (ORDINARY+"Target = Replacement\n",2),
    (ORDINARY+"alias = Target\n",2),
    ("exec('unknown')\n"+ORDINARY,3),
    ("from anywhere import *\n"+ORDINARY,3),
    ("class Target:\n    def __new__(cls): pass\n    def __init__(self): pass\n",3),
])
def test_unmodeled_definition_or_binding_remains_unavailable(tmp_path,source,line):
    (tmp_path/"owned.py").write_text(source)
    assert capture_constructor_definition(tmp_path,"owned.py",line) is None


def test_missing_and_wrong_occurrence_do_not_manufacture_definition(tmp_path):
    assert capture_constructor_definition(tmp_path,"missing.py",2) is None
    (tmp_path/"owned.py").write_text(ORDINARY)
    assert capture_constructor_definition(tmp_path,"owned.py",1) is None
    value=capture_constructor_definition(tmp_path,"owned.py",2)
    assert not value.current({"file":"other.py","function":"__init__","line_start":2},tmp_path)


def test_definition_predicate_is_closed_and_name_binding_includes_deletion():
    assert closed_definition_scope(ast.parse(ORDINARY))
    assert not closed_definition_scope(ast.parse("value = side_effect()"))
    assert any(binds_name(node,"Target") for node in ast.walk(ast.parse("del Target")))


def test_real_original_primary_producer_accepts_definition_without_caller_claim(tmp_path):
    from core.audit.tests.test_original_primary_source_foundation import original_case
    from core.audit import primary_review_input as primary
    path,config,runtime,ctx,calls,original=original_case(tmp_path)
    path.write_text(ORDINARY)
    ctx.update(function="__init__",line_start=2,line_end=3,
        source="    def __init__(self, value):\n        self.value = value\n",callers=[])
    outcome=runtime.wrap_primary_source_review(original)(ctx,config)
    assert len(calls)==1 and outcome is not None
    receipt=calls[0][1]
    assert receipt.constructor_definition.class_name=="Target"
    assert receipt.constructor_definition.source_identity==receipt.source.source_identity
    assert receipt.constructor_context is None
    assert calls[0][2] is True
    assert primary._primary_delivery_complete(receipt) is False
    assert primary._primary_delivery_observation(receipt)["recorded"] is True
    with pytest.raises(primary.SourceFoundationUnavailable):
        primary._require_completion_or_publication(outcome)


@pytest.mark.parametrize("field,value",[("callers",[{"file":"unverified.py"}]),
                                      ("_constructor_context_frame",object()),
                                      ("class_references",[])])
def test_missing_real_caller_obligations_never_upgrade_to_definition_success(tmp_path,field,value):
    from core.audit.tests.test_original_primary_source_foundation import original_case
    path,config,runtime,ctx,calls,original=original_case(tmp_path)
    path.write_text(ORDINARY)
    ctx.update(function="__init__",line_start=2,line_end=3,
        source="    def __init__(self, value):\n        self.value = value\n")
    ctx[field]=value
    with pytest.raises(ValueError,match="original_input_unavailable"):
        runtime.wrap_primary_source_review(original)(ctx,config)
    assert calls==[]
