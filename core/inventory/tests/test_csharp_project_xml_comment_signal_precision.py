"""C# descriptor comments cannot supply active library or application hints."""
import hashlib
import os
from pathlib import Path

import pytest
from core.inventory import library_detection as library


@pytest.fixture(autouse=True)
def _original_source():
    root=Path(__file__).resolve().parents[3]
    actual=Path(library.__file__).resolve()
    assert actual==root/'core/inventory/library_detection.py'
    pins=tuple(os.environ.get(key) for key in ('ANALYSIS_CSPROJ_CONTEXT_ROOT','ANALYSIS_CSPROJ_CONTEXT_SHA256'))
    if any(value is not None for value in pins):
        assert all(pins), 'partial C# context diagnostics'
        assert Path(pins[0]).resolve()==root
        assert hashlib.sha256(actual.read_bytes()).hexdigest()==pins[1]


def _detect(tmp_path,text):
    path=tmp_path/'A.csproj'
    original=text.encode('utf-8')
    path.write_bytes(original)
    kind,reason=library.detect_target_kind(tmp_path)
    enabled,_=library.detect_library_target(tmp_path)
    assert path.read_bytes()==original
    return kind,enabled,reason


@pytest.mark.parametrize('actual',['Exe','WinExe'])
def test_comment_library_cannot_override_actual_application_element(tmp_path,actual):
    text='<Project Sdk="Microsoft.NET.Sdk"><!-- <OutputType>Library</OutputType> --><PropertyGroup><OutputType>'+actual+'</OutputType></PropertyGroup></Project>'
    kind,enabled,reason=_detect(tmp_path,text)
    assert kind=='application' and enabled is False
    assert 'OutputType='+actual in reason


@pytest.mark.parametrize('comment',['<OutputType>Exe</OutputType>','Sdk="Microsoft.NET.Sdk.Web"'])
def test_comment_application_cannot_override_real_library(tmp_path,comment):
    kind,enabled,_reason=_detect(tmp_path,'<Project Sdk="Microsoft.NET.Sdk"><!-- '+comment+' --><PropertyGroup><OutputType>Library</OutputType></PropertyGroup></Project>')
    assert kind=='library' and enabled is True


def test_comment_only_sdk_or_outputtype_cannot_supply_positive_signal(tmp_path):
    kind,enabled,_reason=_detect(tmp_path,'<Project><!-- Sdk="Microsoft.NET.Sdk" <OutputType>Library</OutputType> --></Project>')
    assert kind=='unknown' and enabled is False


@pytest.mark.parametrize('text,expected,enabled',[
    ('<Project><OutputType>Library</OutputType></Project>','library',True),
    ('<Project><OutputType>Exe</OutputType></Project>','application',False),
    ('<Project><OutputType>WinExe</OutputType></Project>','application',False),
    ('<Project Sdk="Microsoft.NET.Sdk"></Project>','library',True),
    ('<Project Sdk="Microsoft.NET.Sdk.Web"></Project>','application',False),
    ('<Project Sdk="Microsoft.NET.Sdk.Worker"></Project>','application',False),
])
def test_plain_existing_descriptor_signals_unchanged(tmp_path,text,expected,enabled):
    kind,actual,_reason=_detect(tmp_path,text)
    assert kind==expected and actual is enabled


def test_multiline_comments_and_quoted_tag_end_preserve_context(tmp_path):
    source='<Project Label="a > b" Sdk="Microsoft.NET.Sdk">\n<!-- first\n<OutputType>Library</OutputType>\n--><PropertyGroup><OutputType>Exe</OutputType></PropertyGroup></Project>'
    kind,enabled,_reason=_detect(tmp_path,source)
    assert kind=='application' and enabled is False


@pytest.mark.parametrize('prefix',[
    '<?notice example="<!-- <OutputType>Library</OutputType> -->"?>',
    '<![CDATA[<!-- <OutputType>Library</OutputType> -->]]>',
    '<!DOCTYPE Project [<!ENTITY example "<OutputType>Library</OutputType>">]>',
])
def test_unsupported_xml_lexical_forms_keep_entire_old_hint_view(tmp_path,prefix):
    # PI/CDATA are legal inside the root; DTD belongs in the prolog.
    source=(prefix+'<Project><OutputType>Exe</OutputType></Project>'
            if prefix.startswith('<!DOCTYPE') else
            '<Project>'+prefix+'<OutputType>Exe</OutputType></Project>')
    assert library._csproj_comment_context(source) is None
    # Explicit unqualified legacy limitation, not correct XML interpretation.
    kind,enabled,_reason=_detect(tmp_path,source)
    assert kind=='library' and enabled is True


@pytest.mark.parametrize('source',[
    '<Project><!-- unclosed <OutputType>Library</OutputType>',
    '<Project><!-- invalid -- comment --><OutputType>Library</OutputType></Project>',
    '<Project Label="unterminated><OutputType>Library</OutputType>',
])
def test_malformed_context_is_not_partially_masked(source):
    assert library._csproj_comment_context(source) is None


def test_comment_ending_hyphen_keeps_whole_original_hint_view(tmp_path):
    source='<Project><!-- <OutputType>Library</OutputType> ---><OutputType>Exe</OutputType></Project>'
    # The first --> leaves a terminal hyphen in the body: malformed XML.
    # Decline the entire contextual view, never partially mask this comment.
    assert library._csproj_comment_context(source) is None
    kind,enabled,reason=_detect(tmp_path,source)
    assert kind=='library' and enabled is True
    assert 'OutputType=Library' in reason
