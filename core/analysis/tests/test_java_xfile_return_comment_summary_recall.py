"""One direct-return comment-trivia admission gap, not a broader body binder."""
import pytest
from core.analysis import const_fold_java as folder
from core.analysis.java_xfile_const import make_xfile_resolver
from core.analysis.cfg_builder_java import build_java_intraproc_cfg
from core.analysis.dataflow import reaching_defs


def _owned_tree(tmp_path, member, expression="Cfg.fixed()", *, extra=""):
    package = tmp_path / "app"
    package.mkdir()
    class_source = "package app; public class Cfg {\n" + member + "\n}\n" + extra
    (package / "Cfg.java").write_text(class_source, encoding="utf-8")
    caller_source = ("package app; public class Caller { void m(java.io.PrintWriter out, int raw) {\n"
                     "Object result = " + expression + ";\nout.println(result);\n} }\n")
    caller = package / "Caller.java"
    caller.write_text(caller_source, encoding="utf-8")
    resolver = make_xfile_resolver(str(caller), str(tmp_path))
    assert resolver is not None and resolver.ok, "original readable-caller grammar/index required"
    index = folder.JavaConstIndex(caller_source, (1, caller_source.count("\n") + 1),
                                  java_file_path=str(caller), repo_root=str(tmp_path))
    assert index.ok and index.xfile is not None and index.xfile.ok
    rhs = index.rhs_at(2, "result")
    assert rhs is not None and rhs.text == expression.encode("utf-8")
    assert rhs.start_point[0] == 1
    return resolver, index, rhs, caller_source, caller


@pytest.mark.parametrize("body", [
    "return /* note */ 6;", "return 6 /* note */;",
    "return // note\n6;", "return /* before */ 6 /* after */;",
    "/* body */ return /* return-child */ 6; /* sibling */",
    "return /* return 7; class Other {} */ 6;",
    "return 6;", "/* old direct-body comment */ return 6;",
])
@pytest.mark.parametrize("mode", ["resolver", "raw-fold", "indexed-fold"])
def test_actual_single_return_summary_and_original_fold_consumers_ignore_only_comment_trivia(tmp_path, body, mode):
    resolver, index, rhs, _source, _caller = _owned_tree(tmp_path, "public static int fixed() { " + body + " }")
    if mode == "resolver":
        value = resolver.resolve_method("Cfg", "fixed", 0, False)
    elif mode == "raw-fold":
        value = folder.fold_expr(rhs, lambda _name, _depth: folder.REFUSE, xfile_resolver=resolver)
    else:
        value = folder.fold_expr_at(None, rhs, rhs, index)
    matches = type(value) is int and value == 6
    assert matches, "expected exact int6; actual=" + ascii(value)


@pytest.mark.parametrize("body,expected", [
    ('return /*comment*/ "safe";', "safe"),
    ('return "safe" /*comment*/;', "safe"),
    ('return //comment\n true;', True),
])
def test_original_literal_types_and_comments_after_return_expression(tmp_path, body, expected):
    return_type = "boolean" if type(expected) is bool else "String"
    resolver, _index, _rhs, _source, _caller = _owned_tree(tmp_path, "public static " + return_type + " fixed() { " + body + " }")
    value = resolver.resolve_method("Cfg", "fixed", 0, False)
    matches = type(value) is type(expected) and value == expected
    assert matches, "expected=" + ascii(expected) + "; actual=" + ascii(value)


@pytest.mark.parametrize("member,expression", [
    ("static int fixed(int p) { return /*unknown*/ p; }", "Cfg.fixed(raw)"),
    ("static int fixed() { int value=6; return value; }", "Cfg.fixed()"),
    ("static int fixed() { java.util.function.IntSupplier unused=()->{return 7;}; return 6; }", "Cfg.fixed()"),
    ("static int fixed() { java.util.function.IntSupplier unused=()->{return 6;}; return 6; }", "Cfg.fixed()"),
    ("static int fixed() { class Local { int nested(){return 7;} } return 6; }", "Cfg.fixed()"),
    ("static int fixed() { if (true) {return 6;} else {return 7;} }", "Cfg.fixed()"),
    ("static int fixed(int p) { return /*unknown*/ p+1; }", "Cfg.fixed(raw)"),
    ("static int fixed() {return /*unknown*/ missing;}", "Cfg.fixed()"),
    ("static int fixed() { return /*multiple*/ 6, 7; }", "Cfg.fixed()"),
    ("static void fixed() { return /*no-expression*/; }", "Cfg.fixed()"),
    ("static int fixed() {return /*literal*/6;} static int fixed(int n) {return 6;}", "Cfg.fixed()"),
])
def test_unknown_multi_expression_overloaded_and_multi_statement_contracts_still_refuse(tmp_path, member, expression):
    resolver, index, rhs, _source, _caller = _owned_tree(tmp_path, member, expression)
    assert resolver.resolve_method("Cfg", "fixed", 1 if "raw" in expression else 0, False) is folder.REFUSE
    assert folder.fold_expr_at(None, rhs, rhs, index) is folder.REFUSE


def test_sibling_nested_owner_return_cannot_replace_the_actual_declared_method(tmp_path):
    member = ('static class Other { static int fixed() { return 7; } }\n'
              'static int fixed() { return /*own*/ 6; }')
    resolver, _index, _rhs, _source, _caller = _owned_tree(tmp_path, member)
    assert resolver.resolve_method("Cfg", "fixed", 0, False) == 6


def test_existing_unicode_translation_refusal_is_not_weakened_by_comment_filter(tmp_path):
    member = r'/* \u0063 */ static int fixed() { return /*own*/ 6; }'
    resolver, index, rhs, _source, _caller = _owned_tree(tmp_path, member)
    assert resolver.resolve_method("Cfg", "fixed", 0, False) is folder.REFUSE
    assert folder.fold_expr_at(None, rhs, rhs, index) is folder.REFUSE


def test_real_cfg_rd_and_source_bound_index_composition_use_the_correct_summary(tmp_path):
    _resolver, _index, _rhs, _source, caller = _owned_tree(tmp_path, 'static int fixed() { return /*own*/ 6; }')
    source = ('package app; public class Caller { void m(java.io.PrintWriter out) {\n'
              'int result = Cfg.fixed();\nint forwarded = result + 1;\n'
              'out.println(forwarded);\n} }\n')
    caller.write_text(source, encoding="utf-8")
    index = folder.JavaConstIndex(source, (1, source.count("\n") + 1),
                                  java_file_path=str(caller), repo_root=str(tmp_path))
    assert index.ok and index.xfile is not None and index.xfile.ok
    rhs = index.rhs_at(3, "forwarded")
    assert rhs is not None and rhs.text == b"result + 1" and rhs.start_point[0] == 2
    cfg = build_java_intraproc_cfg(source, "m")
    assert cfg is not None, "original Java CFG required"
    sink = next(node for node in cfg.nodes() if node.label == "out.println(forwarded);")
    rd = reaching_defs(cfg)
    assert {node.label for node in rd.at(sink, "result")} == {"int result = Cfg.fixed();"}
    value = folder.fold_expr_at(rd, sink, rhs, index)
    matches = type(value) is int and value == 7
    assert matches, "actual cross-file index/CFG/RD fold must be exact int7, got=" + ascii(value)
    # The CFG builder API has no source-root/current-file input and does not
    # automatically attach this xfile resolver. No automatic CFG pruning claim.
