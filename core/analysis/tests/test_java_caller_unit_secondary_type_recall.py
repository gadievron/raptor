"""Already-admitted caller-unit declaring types join the existing candidate set."""
import hashlib
from pathlib import Path
import pytest
from core.analysis import const_fold_java as folder
from core.analysis import java_xfile_const as xfile
from core.analysis.cfg_builder_java import build_java_intraproc_cfg
from core.analysis.dataflow import reaching_defs


_DEFAULT_HELPER = 'class Helper { static int fixed() { return /* own */ 6; } }'


def _tree(tmp_path, *, package="p", expression="Helper.fixed()", imports="", members="", parameters="", prefix="", helper=_DEFAULT_HELPER):
    directory = tmp_path / package if package else tmp_path
    directory.mkdir(exist_ok=True)
    source = (("package " + package + ";\n" if package else "") + imports + "\n"
              + "class Client { " + members + " void m(java.io.PrintWriter out"
              + (", " + parameters if parameters else "") + ") {\n" + prefix
              + "\nint result = " + expression + ";\nout.println(result);\n} }\n" + helper + "\n")
    caller = directory / "Client.java"
    caller.write_text(source, encoding="utf-8")
    return source, caller


def _resolver(caller, root):
    resolver = xfile.make_xfile_resolver(str(caller), str(root))
    assert resolver is not None and resolver.ok, "original readable-caller grammar/index required"
    return resolver


def _indexed(source, caller, root):
    index = folder.JavaConstIndex(source, (1, source.count("\n") + 1),
                                  java_file_path=str(caller), repo_root=str(root))
    assert index.ok and index.xfile is not None and index.xfile.ok
    line = source[:source.index("int result")].count("\n") + 1
    rhs = index.rhs_at(line, "result")
    expression = source[source.index("int result = ") + len("int result = "):].split(";", 1)[0]
    assert rhs is not None and rhs.text == expression.encode("utf-8")
    assert rhs.start_point[0] == line - 1
    return folder.fold_expr_at(None, rhs, rhs, index)


@pytest.mark.parametrize("package,chain", [("p", "Helper"), ("p", "p.Helper"), ("", "Helper")])
@pytest.mark.parametrize("mode", ["resolver", "indexed-fold"])
def test_secondary_top_level_type_is_the_actual_current_unit_owner_without_matching_filename(tmp_path, package, chain, mode):
    source, caller = _tree(tmp_path, package=package, expression=chain + ".fixed()")
    assert not (caller.parent / "Helper.java").exists()
    if mode == "resolver":
        value = _resolver(caller, tmp_path).resolve_method(chain, "fixed", 0, False)
    else:
        value = _indexed(source, caller, tmp_path)
    matches = type(value) is int and value == 6
    assert matches, "expected exact int6 from admitted unit, actual=" + ascii(value)


def test_primary_filename_owner_is_not_counted_twice(tmp_path, monkeypatch):
    source, caller = _tree(tmp_path, expression="Client.fixed()",
                           members="static int fixed() { return 9; }")
    monkeypatch.setattr(xfile, "_MAX_DECLARING_CANDIDATES", 1)
    assert _resolver(caller, tmp_path).resolve_method("Client", "fixed", 0, False) == 9
    assert _indexed(source, caller, tmp_path) == 9


def test_current_unit_is_not_reread_or_reparsed_to_discover_its_secondary_owner(tmp_path, monkeypatch):
    _source, caller = _tree(tmp_path)
    before = hashlib.sha256(caller.read_bytes()).hexdigest()
    real_read = xfile._read_java_source
    reads = []
    def observed_read(root, path):
        reads.append(Path(path).resolve())
        return real_read(root, path)
    monkeypatch.setattr(xfile, "_read_java_source", observed_read)
    resolver = _resolver(caller, tmp_path)
    assert reads == [caller.resolve()]
    real_glob = Path.rglob
    patterns = []
    def observed_glob(root, pattern):
        patterns.append(pattern)
        return real_glob(root, pattern)
    monkeypatch.setattr(Path, "rglob", observed_glob)
    assert resolver.resolve_method("Helper", "fixed", 0, False) == 6
    assert reads == [caller.resolve()]
    assert patterns == ["Helper.java"]  # Existing name lookup only, no extra scan.
    assert hashlib.sha256(caller.read_bytes()).hexdigest() == before


def test_existing_visible_external_same_owner_is_ambiguous_never_overridden(tmp_path):
    source, caller = _tree(tmp_path)
    (caller.parent / "Helper.java").write_text('package p; class Helper {static int fixed(){return 7;}}')
    assert _resolver(caller, tmp_path).resolve_method("Helper", "fixed", 0, False) is folder.REFUSE
    assert _indexed(source, caller, tmp_path) is folder.REFUSE


def test_unrelated_package_candidate_keeps_original_package_filter(tmp_path):
    source, caller = _tree(tmp_path)
    directory = tmp_path / "q"
    directory.mkdir()
    (directory / "Helper.java").write_text('package q; class Helper {static int fixed(){return 7;}}')
    assert _resolver(caller, tmp_path).resolve_method("Helper", "fixed", 0, False) == 6
    assert _indexed(source, caller, tmp_path) == 6


@pytest.mark.parametrize("imports", [
    "import q.Helper;", "import q.Helper; import p.Helper;",
    "import static q.Values.Helper;", "import static q.Values.*;",
])
def test_conflicting_import_or_unknown_static_value_cannot_invent_unit_type_binding(tmp_path, imports):
    source, caller = _tree(tmp_path, imports=imports)
    assert _resolver(caller, tmp_path).resolve_method("Helper", "fixed", 0, False) is folder.REFUSE
    assert _indexed(source, caller, tmp_path) is folder.REFUSE


_OTHER = 'class Other { int fixed() { return 7; } }'


@pytest.mark.parametrize("kwargs", [
    {"parameters": "Other Helper", "helper": _DEFAULT_HELPER + _OTHER},
    {"members": "Other Helper;", "helper": _DEFAULT_HELPER + _OTHER},
    {"parameters": "Other unknown", "prefix": "Other Helper = unknown;", "helper": _DEFAULT_HELPER + _OTHER},
    {"members": "static class Helper {static int fixed(){return 7;}}"},
    {"prefix": "class Helper {static int fixed(){return 7;}}"},
])
def test_indexed_callsite_value_member_and_local_type_shadow_guards_remain(tmp_path, kwargs):
    source, caller = _tree(tmp_path, **kwargs)
    assert _indexed(source, caller, tmp_path) is folder.REFUSE


@pytest.mark.parametrize("helper", [
    'class Helper {static int fixed(){return 6;}} class Helper {static int fixed(){return 7;}}',
    'class Helper {static int fixed(){return 6;}',
    r'/* \u0063 */ class Helper {static int fixed(){return 6;}}',
    'class Helper {static int fixed(){int n=6;return n;}}',
    'class Helper {static int fixed(int p){return p;}}',
    'class Helper {static int fixed(){return 6;} static int fixed(int n){return 6;}}',
])
def test_unknown_duplicate_incomplete_unicode_arity_and_body_contracts_refuse(tmp_path, helper):
    _source, caller = _tree(tmp_path, helper=helper)
    resolver = xfile.make_xfile_resolver(str(caller), str(tmp_path))
    assert resolver is not None, "original parser availability required"
    assert resolver.resolve_method("Helper", "fixed", 0, False) is folder.REFUSE


def test_classcache_cannot_mix_distinct_caller_unit_packages_or_canonical_names(tmp_path):
    _left_source, left = _tree(tmp_path, package="p")
    _right_source, right = _tree(tmp_path, package="q", helper='class Helper {static int fixed(){return 8;}}')
    left_resolver = _resolver(left, tmp_path)
    right_resolver = _resolver(right, tmp_path)
    assert left_resolver.resolve_method("q.Helper", "fixed", 0, False) is folder.REFUSE
    assert left_resolver.resolve_method("p.Helper", "fixed", 0, False) == 6
    assert left_resolver.resolve_method("Helper", "fixed", 0, False) == 6
    assert right_resolver.resolve_method("Helper", "fixed", 0, False) == 8
    assert right_resolver.resolve_method("q.Helper", "fixed", 0, False) == 8


def test_new_unit_candidate_obeys_zero_candidate_and_existing_classcache_caps(tmp_path, monkeypatch):
    _source, caller = _tree(tmp_path)
    resolver = _resolver(caller, tmp_path)
    monkeypatch.setattr(xfile, "_MAX_DECLARING_CANDIDATES", 0)
    assert resolver.resolve_method("Helper", "fixed", 0, False) is folder.REFUSE
    monkeypatch.setattr(xfile, "_MAX_DECLARING_CANDIDATES", 8)
    resolver = _resolver(caller, tmp_path)
    monkeypatch.setattr(xfile, "_MAX_CLASS_CACHE", 1)
    assert resolver.resolve_method("Unknown", "fixed", 0, False) is folder.REFUSE
    assert resolver.resolve_method("Helper", "fixed", 0, False) is folder.REFUSE


def test_original_current_source_unavailable_is_not_replaced_by_a_root_guess(tmp_path):
    _source, caller = _tree(tmp_path)
    caller.unlink()
    resolver = xfile.make_xfile_resolver(str(caller), str(tmp_path))
    assert resolver is not None, "original parser availability required"
    assert not resolver.ok
    assert resolver.resolve_method("Helper", "fixed", 0, False) is folder.REFUSE


def test_real_cfg_rd_and_source_bound_index_composition_use_secondary_type(tmp_path):
    _source, caller = _tree(tmp_path)
    source = ('package p; class Client { void m(java.io.PrintWriter out) {\n'
              'int base = Helper.fixed();\nint forwarded = base + 1;\n'
              'out.println(forwarded);\n} }\n' + _DEFAULT_HELPER + '\n')
    caller.write_text(source, encoding="utf-8")
    index = folder.JavaConstIndex(source, (1, source.count("\n") + 1),
                                  java_file_path=str(caller), repo_root=str(tmp_path))
    assert index.ok and index.xfile is not None and index.xfile.ok
    rhs = index.rhs_at(3, "forwarded")
    assert rhs is not None and rhs.text == b"base + 1" and rhs.start_point[0] == 2
    cfg = build_java_intraproc_cfg(source, "m")
    assert cfg is not None
    sink = next(node for node in cfg.nodes() if node.label == "out.println(forwarded);")
    rd = reaching_defs(cfg)
    assert {node.label for node in rd.at(sink, "base")} == {"int base = Helper.fixed();"}
    value = folder.fold_expr_at(rd, sink, rhs, index)
    matches = type(value) is int and value == 7
    assert matches, "expected actual source-bound int7, got=" + ascii(value)


def _full_index(source, caller, root):
    index = folder.JavaConstIndex(source, (1, source.count("\n") + 1),
                                  java_file_path=str(caller), repo_root=str(root))
    assert index.ok and index.xfile is not None and index.xfile.ok
    line = source[:source.index("int result")].count("\n") + 1
    rhs = index.rhs_at(line, "result")
    assert rhs is not None and rhs.start_point[0] == line - 1
    return index, rhs


@pytest.mark.parametrize("prime_type_query", [False, True])
def test_type_cache_cannot_bypass_raw_gate_and_raw_refusal_cannot_poison_indexed(tmp_path, prime_type_query):
    source, caller = _tree(tmp_path)
    index, rhs = _full_index(source, caller, tmp_path)
    resolver = index.xfile
    if prime_type_query:
        assert resolver.resolve_method("Helper", "fixed", 0, False) == 6
    assert folder.fold_expr(rhs, lambda _name, _depth: folder.REFUSE, xfile_resolver=resolver) is folder.REFUSE
    assert resolver.requires_indexed_receiver("Helper") is True
    assert resolver.resolve_method("Helper", "fixed", 0, False) == 6
    native = folder.fold_expr_at(None, rhs, rhs, index)
    assert type(native) is int and native == 6
    assert folder.fold_expr(rhs, lambda _name, _depth: folder.REFUSE, xfile_resolver=resolver) is folder.REFUSE


@pytest.mark.parametrize("call", ["Helper.fixed()", "p.Helper.fixed()"])
def test_canonical_aliases_and_case_keys_do_not_borrow_legacy_provenance(tmp_path, call):
    source, caller = _tree(tmp_path, expression=call)
    index, rhs = _full_index(source, caller, tmp_path)
    resolver = index.xfile
    assert resolver.resolve_method("Helper", "fixed", 0, False) == 6
    assert resolver.requires_indexed_receiver("helper") is None
    assert resolver.requires_indexed_receiver("p.helper") is None
    assert resolver.requires_indexed_receiver("Helper") is True
    assert resolver.requires_indexed_receiver("p.Helper") is True
    assert folder.fold_expr(rhs, lambda _name, _depth: folder.REFUSE, xfile_resolver=resolver) is folder.REFUSE
    assert folder.fold_expr_at(None, rhs, rhs, index) == 6


def test_legacy_observed_filename_route_preserves_primary_raw_fold(tmp_path):
    source, caller = _tree(tmp_path, expression="Client.fixed()", members="static int fixed(){return 9;}")
    index, rhs = _full_index(source, caller, tmp_path)
    resolver = index.xfile
    assert resolver.requires_indexed_receiver("Client") is False
    assert folder.fold_expr(rhs, lambda _name, _depth: folder.REFUSE, xfile_resolver=resolver) == 9
    assert folder.fold_expr_at(None, rhs, rhs, index) == 9


def test_actual_filename_observation_preserves_foreign_raw_route(tmp_path):
    source, caller = _tree(tmp_path, helper="")
    (caller.parent / "Helper.java").write_text('package p; class Helper {static int fixed(){return 8;}}')
    index, rhs = _full_index(source, caller, tmp_path)
    resolver = index.xfile
    assert resolver.requires_indexed_receiver("Helper") is False
    assert folder.fold_expr(rhs, lambda _name, _depth: folder.REFUSE, xfile_resolver=resolver) == 8
    assert folder.fold_expr_at(None, rhs, rhs, index) == 8


def test_nonmatching_multidot_filename_cannot_fabricate_legacy_route(tmp_path):
    source, caller = _tree(tmp_path)
    renamed = caller.with_name("Helper.extra.java")
    caller.rename(renamed)
    index, rhs = _full_index(source, renamed, tmp_path)
    resolver = index.xfile
    assert resolver.requires_indexed_receiver("Helper") is True
    assert resolver.resolve_method("Helper", "fixed", 0, False) == 6
    assert folder.fold_expr(rhs, lambda _name, _depth: folder.REFUSE, xfile_resolver=resolver) is folder.REFUSE
    assert folder.fold_expr_at(None, rhs, rhs, index) == 6


def test_cached_declaration_does_not_override_real_formal_value_shadow(tmp_path):
    source, caller = _tree(tmp_path, parameters="Other Helper", helper=_DEFAULT_HELPER + _OTHER)
    index, rhs = _full_index(source, caller, tmp_path)
    resolver = index.xfile
    assert resolver.resolve_method("Helper", "fixed", 0, False) == 6
    assert folder.fold_expr(rhs, lambda _name, _depth: folder.REFUSE, xfile_resolver=resolver) is folder.REFUSE
    assert folder.fold_expr_at(None, rhs, rhs, index) is folder.REFUSE


def test_native_exact_creation_receiver_uses_its_real_secondary_type(tmp_path):
    source, caller = _tree(tmp_path, prefix="Other receiver = new Other();",
                           expression="receiver.fixed()", helper=_DEFAULT_HELPER + _OTHER)
    index, rhs = _full_index(source, caller, tmp_path)
    resolver = index.xfile
    assert resolver.resolve_method("Other", "fixed", 0, False) == 7
    assert resolver.requires_indexed_receiver("Other") is True
    native = folder.fold_expr_at(None, rhs, rhs, index)
    assert type(native) is int and native == 7


@pytest.mark.parametrize("prime_method", [False, True])
def test_new_secondary_field_cache_never_grants_public_field_value_or_poison_own_method(tmp_path, prime_method):
    helper = 'class Helper {static final int SAFE=6; static int fixed(){return SAFE;}}'
    source, caller = _tree(tmp_path, expression="Helper.SAFE", helper=helper)
    index, rhs = _full_index(source, caller, tmp_path)
    resolver = index.xfile
    if prime_method:
        assert resolver.resolve_method("Helper", "fixed", 0, False) == 6
    assert resolver.resolve_field("Helper", "SAFE", False) is folder.REFUSE
    assert resolver.requires_indexed_receiver("Helper") is True
    assert resolver.resolve_field("Helper", "SAFE", False) is folder.REFUSE
    assert folder.fold_expr(rhs, lambda _name, _depth: folder.REFUSE, xfile_resolver=resolver) is folder.REFUSE
    assert folder.fold_expr_at(None, rhs, rhs, index) is folder.REFUSE
    assert resolver.resolve_method("Helper", "fixed", 0, False) == 6


def test_legacy_foreign_field_route_is_unchanged(tmp_path):
    source, caller = _tree(tmp_path, expression="Helper.SAFE", helper="")
    (caller.parent / "Helper.java").write_text('package p; class Helper {static final int SAFE=6;}')
    index, rhs = _full_index(source, caller, tmp_path)
    resolver = index.xfile
    assert resolver.resolve_field("Helper", "SAFE", False) == 6
    assert resolver.requires_indexed_receiver("Helper") is False
    assert folder.fold_expr(rhs, lambda _name, _depth: folder.REFUSE, xfile_resolver=resolver) == 6
    assert folder.fold_expr_at(None, rhs, rhs, index) == 6


def test_unreadable_observable_external_candidate_prevents_local_uniqueness(tmp_path, monkeypatch):
    source, caller = _tree(tmp_path)
    foreign = caller.parent / "Helper.java"
    foreign.write_text('package p; class Helper {static int fixed(){return 7;}}')
    real_read = xfile._read_java_source
    def unavailable_candidate(root, path):
        if Path(path).resolve() == foreign.resolve():
            return None
        return real_read(root, path)
    monkeypatch.setattr(xfile, "_read_java_source", unavailable_candidate)
    assert _resolver(caller, tmp_path).resolve_method("Helper", "fixed", 0, False) is folder.REFUSE
    assert _indexed(source, caller, tmp_path) is folder.REFUSE


def test_incomplete_or_overbudget_caller_snapshot_is_not_new_type_authority(tmp_path):
    _source, caller = _tree(tmp_path)
    caller.write_text("// metadata\n" * 257 + caller.read_text())
    assert _resolver(caller, tmp_path).resolve_method("Helper", "fixed", 0, False) is folder.REFUSE


@pytest.mark.parametrize("secondary", [False, True])
@pytest.mark.parametrize("fact", [None, "false", 0, 1])
def test_missing_or_malformed_new_protocol_is_explicitly_fail_closed_even_when_value_cached(tmp_path, monkeypatch, secondary, fact):
    source, caller = _tree(tmp_path, helper=_DEFAULT_HELPER if secondary else "")
    if not secondary:
        (caller.parent / "Helper.java").write_text('package p; class Helper {static int fixed(){return 6;}}')
    index, rhs = _full_index(source, caller, tmp_path)
    resolver = index.xfile
    assert resolver.resolve_method("Helper", "fixed", 0, False) == 6
    # Negative protocol mutation on a genuine original resolver, not a fake
    # source/backend or a copied positive implementation/value oracle.
    if fact is None:
        monkeypatch.setattr(resolver, "requires_indexed_receiver", None)
    else:
        monkeypatch.setattr(resolver, "requires_indexed_receiver", lambda _name: fact)
    assert folder.fold_expr(rhs, lambda _name, _depth: folder.REFUSE, xfile_resolver=resolver) is folder.REFUSE
    assert folder.fold_expr_at(None, rhs, rhs, index) is folder.REFUSE


def test_real_lookup_failure_cannot_borrow_cached_method_value(tmp_path, monkeypatch):
    source, caller = _tree(tmp_path)
    index, rhs = _full_index(source, caller, tmp_path)
    resolver = index.xfile
    assert resolver.resolve_method("Helper", "fixed", 0, False) == 6
    def unavailable_lookup(_chain):
        raise OSError("owned negative lookup fault")
    monkeypatch.setattr(resolver, "_locate_class", unavailable_lookup)
    assert resolver.requires_indexed_receiver("Helper") is None
    assert folder.fold_expr(rhs, lambda _name, _depth: folder.REFUSE, xfile_resolver=resolver) is folder.REFUSE
    assert folder.fold_expr_at(None, rhs, rhs, index) is folder.REFUSE


@pytest.mark.parametrize("prime", [False, True])
@pytest.mark.parametrize("owner", ["class Client extends Base", "class Client implements Parent"])
def test_new_unit_route_does_not_borrow_lexical_binding_proof_for_inherited_value_owner(tmp_path, prime, owner):
    source, caller = _tree(tmp_path, helper=_DEFAULT_HELPER + _OTHER
                           + " class Base { Other Helper=new Other(); }"
                           + " interface Parent { Other Helper=new Other(); }")
    source = source.replace("class Client {", owner + " {", 1)
    caller.write_text(source)
    index, rhs = _full_index(source, caller, tmp_path)
    resolver = index.xfile
    # Public declaration query names the TYPE, not the call-site expression.
    if prime:
        assert resolver.resolve_method("Helper", "fixed", 0, False) == 6
    assert resolver.requires_indexed_receiver("Helper") is None
    assert folder.fold_expr(rhs, lambda _name, _depth: folder.REFUSE, xfile_resolver=resolver) is folder.REFUSE
    assert folder.fold_expr_at(None, rhs, rhs, index) is folder.REFUSE
    assert resolver.resolve_method("Helper", "fixed", 0, False) == 6
    assert folder.fold_expr_at(None, rhs, rhs, index) is folder.REFUSE


def test_legacy_foreign_route_keeps_original_contract_with_inherited_owner(tmp_path):
    source, caller = _tree(tmp_path, helper=" class Base {}")
    source = source.replace("class Client {", "class Client extends Base {", 1)
    caller.write_text(source)
    (caller.parent / "Helper.java").write_text('package p; class Helper {static int fixed(){return 6;}}')
    index, rhs = _full_index(source, caller, tmp_path)
    assert index.xfile.requires_indexed_receiver("Helper") is False
    assert folder.fold_expr_at(None, rhs, rhs, index) == 6
