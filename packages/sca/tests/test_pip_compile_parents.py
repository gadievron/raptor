"""Parent identities in pip-compile annotations."""

from packages.sca.transitive import _extract_pip_compile_via


def test_inline_parent_list_keeps_commas_inside_extras():
    blob = (
        b"Child.Pkg[x,y]==1.0\n"
        b"    # via alpha[a,b], beta, My__App[one, two], -r requirements.in\n"
    )
    assert _extract_pip_compile_via(blob) == {
        "child-pkg": ["alpha", "beta", "my-app"],
    }


def test_continuation_parents_can_start_with_or_equal_via():
    blob = (
        b"child==1.0\n"
        b"    # via\n"
        b"    #   viaduct\n"
        b"    #   via\n"
        b"    #   via_tools[a,b]\n"
        b"    #   -r requirements.in\n"
        b"other==2.0\n"
        b"    # viaduct\n"
    )
    assert _extract_pip_compile_via(blob) == {
        "child": ["viaduct", "via", "via-tools"],
    }
