"""Origin layout selection is exact-identity; foreign metaclasses get no callback."""
from pathlib import Path

import pytest
# Follow the maintained application bootstrap before private generation imports.
# The original orchestrator completes both definition-enrollment directions.
from core.audit import orchestrator as orchestrator  # noqa: F401
from core.audit import ordinary_generation_transition as generations
from core.audit.assessment_publication import AssessmentOwner
from core.audit.binary_review_scope import BinaryInputIdentity, BinaryKnowledgeOrigin
from core.audit.knowledge_requests import KnowledgeOrigin


def _owner(occurrence):
    return AssessmentOwner(
        registry=object(), occurrence=occurrence, generation=1, pass_id="p1",
        attempt_id="att1", config=object(), target_root=Path("/target"),
        out_dir=Path("/out"), primary_input_required=True)


def test_child_metadata_accepts_both_legitimate_origin_families():
    source_origin = KnowledgeOrigin(
        pass_id="p1", file="a.py", function="fn", line_start=10, line_end=20,
        source_identity=None)
    source_metadata = generations._child_metadata(_owner(("a.py", "fn", 10)),
                                                  source_origin)
    assert source_metadata[9:13] == ("a.py", "fn", 10, "p1")

    binary_origin = BinaryKnowledgeOrigin(
        pass_id="p1", file="binary:mod", function="fn", line_start=0, line_end=0,
        source_identity=None,
        binary_identity=BinaryInputIdentity(
            module_sha256="0" * 64, module_version=(1, 2, 3, 4, 5), address=16,
            size=4, representation="decompilation", view_sha256="1" * 64))
    binary_metadata = generations._child_metadata(_owner(("binary:mod", "fn", 0)),
                                                  binary_origin)
    assert binary_metadata[9:13] == ("binary:mod", "fn", 0, "p1")
    # The two families keep distinct layouts: the shapes differ at the
    # occurrence fields, and neither call admitted the other's record.
    assert source_metadata != binary_metadata


def test_child_metadata_refuses_metaclass_poser_origin_without_callbacks():
    callbacks: list[str] = []

    # A metaclass that hashes like the supported origin class and claims
    # equality with everything: any hash-based layout lookup would both run
    # these callbacks mid-selection and resolve a layout for a foreign class.
    class PosingMeta(type):
        def __hash__(cls):
            callbacks.append("metaclass hash")
            return hash(KnowledgeOrigin)

        def __eq__(cls, other):
            callbacks.append("metaclass equality")
            return True

    class ForeignOrigin(metaclass=PosingMeta):
        pass

    assert (ForeignOrigin == KnowledgeOrigin) is True
    assert hash(ForeignOrigin) == hash(KnowledgeOrigin)
    assert callbacks == ["metaclass equality", "metaclass hash"]
    callbacks.clear()

    with pytest.raises(ValueError, match="ordinary generation foreign origin record"):
        generations._child_metadata(_owner(("a.py", "fn", 10)), ForeignOrigin())
    assert callbacks == []

    # A KnowledgeOrigin SUBCLASS is likewise foreign: selection is exact.
    class DerivedOrigin(KnowledgeOrigin):
        pass

    derived = DerivedOrigin(pass_id="p1", file="a.py", function="fn",
                            line_start=10, line_end=20, source_identity=None)
    with pytest.raises(ValueError, match="ordinary generation foreign origin record"):
        generations._child_metadata(_owner(("a.py", "fn", 10)), derived)
