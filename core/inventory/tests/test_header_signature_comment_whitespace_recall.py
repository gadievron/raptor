"""Header declaration comments are lexical whitespace, not source loss."""
from collections import OrderedDict
from importlib import import_module
import pytest
from core.inventory.header_functions import build_header_function_index, lookup_header_function
from core.testing.module_state import isolated_module_state

@pytest.fixture(autouse=True)
def private_cache():
    module = import_module("core.inventory.header_functions")
    with isolated_module_state(module, {"_cache": OrderedDict()}, lock=module._cache_lock):
        yield

def test_signature_comment_retains_original_source(tmp_path):
    source = "static inline int /* API note */ answer(void) { return 7; }\n"
    (tmp_path / "util.h").write_text(source)
    indexed = build_header_function_index(tmp_path)
    found = lookup_header_function(tmp_path, "answer")
    assert "answer" in indexed
    assert indexed["answer"] == ("util.h", source.rstrip("\n"))
    assert found == indexed["answer"]

@pytest.mark.parametrize("signature", [
    "static /* qualifier */ inline int answer(void)",
    "static inline int answer/* name */(void)",
    "static inline int answer(void)/* body */",
    "static inline int /* first\nsecond */ answer(void)",
    "static inline int answer(/* arguments */void)",
])
def test_signature_boundaries(tmp_path, signature):
    source = signature + " { return 7; }\n"
    (tmp_path / "util.h").write_text(source)
    indexed = build_header_function_index(tmp_path)
    assert indexed["answer"] == ("util.h", source.rstrip("\n"))

@pytest.mark.parametrize("source", [
    "/* static int phantom(void) { return 1; } */\n",
    'static const char text[] = "int phantom(void) { return 1; }";\n',
    "static int /* declaration */ phantom(void);\n",
])
def test_nondefinitions_stay_absent(tmp_path, source):
    (tmp_path / "util.h").write_text(source)
    indexed = build_header_function_index(tmp_path)
    assert "phantom" not in indexed

def test_original_literal_source_preserved(tmp_path):
    source = 'static int ordinary(void) { return "{"[0]; }\n'
    (tmp_path / "util.h").write_text(source)
    indexed = build_header_function_index(tmp_path)
    assert indexed["ordinary"] == ("util.h", source.rstrip("\n"))
