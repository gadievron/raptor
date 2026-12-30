"""Exploits and patches of an analysis end up in the folders the user is told about."""

from unittest.mock import Mock

import pytest

from packages.llm_analysis import generated_code
from packages.llm_analysis.generated_code import code_block, save_generated_code


def _files(folder):
    return sorted(path.relative_to(folder).as_posix() for path in folder.rglob("*") if path.is_file())


@pytest.mark.parametrize(("answer", "expected"), [
    ("Text\n```python\nprint(1)\n```\n", ("print(1)", "python")),
    ("```bash\nrun\n```\n```c\nint main;\n```\n", ("int main;", "c")),
    ("```rust\nfn main() {}\n```\n", ("fn main() {}", "rust")),
    ("see ```c inline", ("see ```c inline", "")),
])
def test_the_code_is_taken_out_of_the_answer(answer, expected):
    assert code_block(answer) == expected


def test_each_exploit_and_patch_becomes_a_file(tmp_path):
    saved = save_generated_code([
        {"finding_id": "S-0", "rule_id": "r", "file_path": "a.py", "start_line": 3, "end_line": 3,
         "exploit_code": "```python\nprint(1)\n```", "patch_code": "```diff\n-a\n+b\n```\n\x1b[2J"},
        {"finding_id": "S-1", "exploit_code": "no fence"},
        {"finding_id": "S-2", "exploit_code": " ", "patch_code": None}, None], tmp_path)
    assert (saved.exploits, saved.patches, saved.lost, saved.error) == (2, 1, 0, None)
    assert _files(tmp_path) == ["exploits/S-0_exploit.py", "exploits/S-1_exploit.txt", "patches/S-0_patch.md"]
    assert (tmp_path / "exploits/S-0_exploit.py").read_text(encoding="utf-8") == "print(1)\n"
    patch = (tmp_path / "patches/S-0_patch.md").read_text(encoding="utf-8")
    assert "**Lines:** 3\n" in patch and "-a\n+b" in patch and "\x1b" not in patch


def test_the_file_of_a_patch_says_what_its_check_has_found(tmp_path):
    save_generated_code([
        {"finding_id": "S-0", "patch_code": "-a", "patch_gate": {
            "format": "unified-diff", "scope": "OUT-OF-SCOPE HUNKS", "out_of_scope_hunks": ["other.c:9"],
            "apply": "failed", "added_later": 1}},
        {"finding_id": "S-1", "patch_code": "-a"}], tmp_path)
    checked, unchecked = ((tmp_path / f"patches/S-{n}_patch.md").read_text(encoding="utf-8") for n in range(2))
    assert "- apply: failed" in checked and "OUT-OF-SCOPE HUNKS" in checked and "other.c:9" in checked
    assert "This patch was not checked." in unchecked


def test_findings_with_similar_names_keep_a_file_each(tmp_path):
    saved = save_generated_code([{"finding_id": name, "exploit_code": name} for name in ("a/b", "a_b")], tmp_path)
    assert saved.exploits == len(_files(tmp_path)) == 2


def test_a_finding_cannot_choose_the_folder(tmp_path):
    save_generated_code([{"finding_id": "../../up", "exploit_code": "x"}], tmp_path / "out")
    file, = _files(tmp_path)
    assert file.startswith("out/exploits/")


def test_a_file_that_cannot_be_saved_is_counted_and_the_others_are_kept(tmp_path, monkeypatch):
    write = Mock(side_effect=[OSError("disk full"), None])
    monkeypatch.setattr(generated_code, "write_text_atomically", write)
    saved = save_generated_code([{"finding_id": str(n), "exploit_code": "x"} for n in range(2)], tmp_path)
    assert (saved.exploits, saved.lost, str(saved.error)) == (1, 1, "disk full")


def test_without_code_no_folder_appears(tmp_path):
    save_generated_code([{"finding_id": "S-0"}], tmp_path / "out")
    assert not (tmp_path / "out").exists()
