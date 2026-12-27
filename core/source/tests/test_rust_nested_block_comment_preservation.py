"""Pure Rust source text handling, no Rust program is executed."""
import pytest
from core.source.strip import strip_comments, strip_c_comments

@pytest.mark.parametrize("source,expected", [('fn run() { /* outer /* inner */ still_outer */ let x = 1; }', 'fn run() {  let x = 1; }'), ('a /* one /* two /* three */ two */ one */ b', 'a  b'), ('a /* " /* nested */ " outer */ b', 'a  b'), ('a /* outer /* inner */ tail', 'a '), ('fn run() { /* a /* b */ c */ } // outside\n', 'fn run() {  } \n'), ('a/*x/*y*/z*/b/*p/*q*/r*/c', 'abc'), ('fn run() { /* flat */ }', 'fn run() {  }'), ('let text = "/* outer /* inner */ tail */";', 'let text = "/* outer /* inner */ tail */";')], ids=['nested', 'three', 'quote-in-comment', 'unfinished', 'line-after', 'two-comments', 'ordinary', 'literal'])
def test_rust_nested_comment_boundaries(source, expected):
    result = strip_comments(source, "owned.rs")
    assert result == expected

@pytest.mark.parametrize("filename", ["owned.c", "owned.cpp", "owned.go"], ids=["c", "cpp", "go"])
def test_other_language_comments_remain_nonnested(filename):
    source = "a /* outer /* inner */ tail */ b"
    direct = strip_c_comments(source)
    dispatched = strip_comments(source, filename)
    assert direct == "a  tail */ b"
    assert dispatched == direct

def test_uppercase_rust_extension_uses_existing_dispatch_normalization():
    result = strip_comments("a /* outer /* inner */ tail */ b", "owned.RS")
    assert result == "a  b"
