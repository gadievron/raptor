"""Repeated scalar spellings cannot establish generated-kernel ownership."""
import pytest
from core.inventory.perlasm import pl_kernel_items
from core.inventory.extractors import FunctionInfo


def _rows(items):
    return [(item.name, item.line_start, item.line_end,
             item.metadata.attributes) for item in items]


@pytest.mark.parametrize("first,later", [("one", "two"), ("two", "one"), ("one", "one")])
def test_repeated_scalar_never_borrows_a_value_for_earlier_heredoc(first, later):
    source = ('$prefix="' + first + '";\n'
              '$code=<<EOF;\n'
              '${prefix}_kernel:\n ret\n.size ${prefix}_kernel,.-${prefix}_kernel\nEOF\n'
              '$prefix="' + later + '";\n'
              '$code.=<<EOF;\n'
              'literal_kernel:\n ret\n.size literal_kernel,.-literal_kernel\nEOF\n')
    items = pl_kernel_items(source, {first + '_kernel', later + '_kernel', 'literal_kernel'})
    assert _rows(items) == [('literal_kernel', 9, 11, ['perlasm_kernel:literal_kernel'])]
    assert FunctionInfo.from_dict(items[0].to_dict()).to_dict() == items[0].to_dict()


def test_one_ambiguous_variable_refuses_only_dependent_labels():
    source = ('$prefix="one";\n$mode="fast";\n$prefix="two";\n'
              '$code=<<EOF;\n'
              '${prefix}_${mode}_kernel:\n ret\n.size ${prefix}_${mode}_kernel,.-${prefix}_${mode}_kernel\n'
              '${mode}_kernel:\n ret\n.size ${mode}_kernel,.-${mode}_kernel\n'
              'literal_kernel:\n ret\n.size literal_kernel,.-literal_kernel\nEOF\n')
    items = pl_kernel_items(source, {'one_fast_kernel', 'two_fast_kernel', 'fast_kernel', 'literal_kernel'})
    assert _rows(items) == [
        ('${mode}_kernel', 8, 10, ['perlasm_kernel:fast_kernel']),
        ('literal_kernel', 11, 13, ['perlasm_kernel:literal_kernel'])]
    for item in items:
        assert item.signature == item.name + '()'
        assert FunctionInfo.from_dict(item.to_dict()).to_dict() == item.to_dict()


def test_single_assignment_and_literal_metadata_spans_remain_exact():
    source = ('$prefix="one";\n$code=<<EOF;\n'
              '${prefix}_kernel:\n ret\n.size ${prefix}_kernel,.-${prefix}_kernel\n'
              'literal_kernel:\n ret\n.size literal_kernel,.-literal_kernel\nEOF\n')
    assert _rows(pl_kernel_items(source, {'one_kernel', 'literal_kernel'})) == [
        ('${prefix}_kernel', 3, 5, ['perlasm_kernel:one_kernel']),
        ('literal_kernel', 6, 8, ['perlasm_kernel:literal_kernel'])]


def test_unmatched_computed_assignment_is_an_explicit_legacy_limit():
    # This repair only rejects repeated SIMPLE MATCHED assignments. It does
    # not interpret computed assignments or claim a general Perl binding proof.
    source = ('$prefix="one";\n$prefix=compute();\n$code=<<EOF;\n'
              '${prefix}_kernel:\n ret\n.size ${prefix}_kernel,.-${prefix}_kernel\nEOF\n')
    assert _rows(pl_kernel_items(source, {'one_kernel'})) == [
        ('${prefix}_kernel', 4, 6, ['perlasm_kernel:one_kernel'])]
    assert pl_kernel_items(source, set()) == []
