"""Physical header matcher contracts across committed nonbacktracking runs."""
import re
import pytest
from core.inventory.extractors import PerlExtractor
from core.inventory.perl_literal import _PACKAGE
from core.inventory.objc_headers import _IMPLEMENTATION

_OLD_SUB = re.compile(r"^\s*sub\s+([A-Za-z_]\w*(?:::[A-Za-z_]\w*)*)(?![\w']|::)")
_OLD_PACKAGE = re.compile(r"[ \t]*package[ \t]+[A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)*[ \t]*;[ \t]*")
_OLD_IMPLEMENTATION = re.compile(r"[ \t]+([^\W\d]\w*)(?:[ \t]*\([ \t]*([^\W\d]\w*)?[ \t]*\))?[ \t\r]*$", re.UNICODE)

def _matched(match):
    return None if match is None else (match.span(), match.groups())

@pytest.mark.parametrize('name', ['work', 'A::work', 'A::B::café', 'A::', "A'work", 'A::::work', 'A::9work', '_' + 'x'*1024])
@pytest.mark.parametrize('suffix', [' {}', ' :lvalue {}', '($) {}', ';', "'", '::', ''])
def test_perl_sub_commit_preserves_exact_name_and_header_span(name, suffix):
    line = '  sub ' + name + suffix
    assert _matched(PerlExtractor._SUB_RE.match(line)) == _matched(_OLD_SUB.match(line))

@pytest.mark.parametrize('name', ['A', 'A::B', 'A::', 'A::::B', 'A::9B', 'a'*1024])
@pytest.mark.parametrize('suffix', [';', '  ;\t', '  1.0;', ' {', 'X', ''])
def test_perl_package_commit_preserves_fullmatch(name, suffix):
    line = '\tpackage ' + name + suffix
    assert _matched(_PACKAGE.fullmatch(line)) == _matched(_OLD_PACKAGE.fullmatch(line))

@pytest.mark.parametrize('tail', [' A', ' A ()', ' A (Category)', ' A (  )\r', ' A ( café )', ' A (', ' A (' + ' '*2048 + '!', ' A (' + ' '*2048 + ')', ' A ' + ' '*2048 + '!', ' A (Category) junk'])
def test_objc_container_preserves_positional_fullmatch_groups(tail):
    # Actual consumer fullmatches a suffix using nonzero pos/endpos, not \A.
    source = '@implementation' + tail + '\nnext'
    end = source.index('\n')
    assert _matched(_IMPLEMENTATION.fullmatch(source, 15, end)) == _matched(_OLD_IMPLEMENTATION.fullmatch(source, 15, end))
