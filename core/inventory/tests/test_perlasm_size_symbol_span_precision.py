"""Pure source-span tests: no Perl, assembler, generator, or target execution."""
import pytest
from core.inventory.perlasm import pl_kernel_items
from core.inventory.extractors import FunctionInfo


@pytest.mark.parametrize("foreign", [
    ".size kernel_table,.-kernel_table",
    ".size prekernel,.-prekernel",
    ".size other,kernel-other",
    ".sizeish kernel,.-kernel",
    "# .size kernel,.-kernel",
    ".size kernel.extra,.-kernel.extra",
])
def test_size_first_operand_owns_kernel_span(foreign):
    source = "$code = <<'ASM';\nkernel:\n .byte 0\n" + foreign + "\n ret\n\t.size\tkernel , .-kernel\nASM\n"
    items = pl_kernel_items(source, {"kernel"})
    assert len(items) == 1
    item = items[0]
    assert (item.name, item.line_start, item.line_end, item.signature) == ("kernel", 2, 6, "kernel()")
    assert item.metadata.attributes == ["perlasm_kernel:kernel"]
    assert FunctionInfo.from_dict(item.to_dict()).to_dict() == item.to_dict()


def test_interpolated_raw_size_symbol_and_seen_preserved():
    source = '$prefix="aes";\n${prefix}_kernel:\n.size ${prefix}_kernel_table,.-${prefix}_kernel_table\n.size ${prefix}_kernel,.-${prefix}_kernel\n${prefix}_kernel:\n.size ${prefix}_kernel,.-${prefix}_kernel\n'
    items = pl_kernel_items(source, {"aes_kernel"})
    assert len(items) == 1
    assert (items[0].name, items[0].line_start, items[0].line_end) == ("${prefix}_kernel", 2, 4)
    assert items[0].metadata.attributes == ["perlasm_kernel:aes_kernel"]


def test_size_fallback_next_definition_and_eof_preserved():
    source = "kernel:\n ret\nother:\n ret\n"
    items = pl_kernel_items(source, {"kernel", "other"})
    assert [(i.name, i.line_start, i.line_end) for i in items] == [("kernel", 1, 2), ("other", 3, 5)]
    assert pl_kernel_items(source, set()) == []
    assert pl_kernel_items("${unknown}_kernel:\n ret\n", {"kernel"}) == []
