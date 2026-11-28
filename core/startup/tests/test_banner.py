"""Tests for core.startup.banner version injection.

The banner asset carries a ``__VERSION__`` placeholder; ``read_logo`` injects
the live version at render time and re-pads the box so the border stays
aligned regardless of the version string's length (a clone's git-describe
string is much longer than a clean release number)."""

from core.startup import banner


def _version_line(text: str) -> str:
    return next(ln for ln in text.splitlines() if "Based on Claude Code" in ln)


def test_injects_version_with_leading_v_and_preserves_box_width():
    line = _version_line(banner.read_logo("3.0.0-1786-g7fcf38ea"))
    assert "v3.0.0-1786-g7fcf38ea" in line   # leading 'v' added
    assert "__VERSION__" not in line          # placeholder consumed
    assert line.startswith("║") and line.endswith("║")
    assert len(line) == 77                    # box width unchanged


def test_clean_release_number_keeps_box_width():
    line = _version_line(banner.read_logo("3.0.0"))
    assert "v3.0.0" in line
    assert len(line) == 77


def test_does_not_double_the_v_prefix():
    line = _version_line(banner.read_logo("v3.0.0"))
    assert "vv" not in line
    assert "v3.0.0" in line


def test_overlong_version_still_closes_the_box():
    # Pathologically long string: box can't keep width 77 but must stay closed.
    line = _version_line(banner.read_logo("9" * 60))
    assert line.endswith("║")


def test_empty_version_leaves_placeholder_untouched():
    line = _version_line(banner.read_logo(""))
    assert "__VERSION__" in line


class TestToolUpdateFootnote:
    _TOOL_RESULTS = [
        ("afl++", True),
        ("semgrep 1.79.0", True),
        ("z3", True),
    ]

    def test_asterisk_appended_to_updatable_tool(self):
        out = banner.format_banner(
            "", "quote", self._TOOL_RESULTS, [], [], [], [], [],
            tool_updates={"semgrep"},
        )
        assert "semgrep 1.79.0*" in out

    def test_no_asterisk_when_no_updates(self):
        out = banner.format_banner(
            "", "quote", self._TOOL_RESULTS, [], [], [], [], [],
            tool_updates=set(),
        )
        assert "semgrep 1.79.0 ✓" in out
        assert "*" not in out

    def test_non_updatable_tool_unchanged(self):
        out = banner.format_banner(
            "", "quote", self._TOOL_RESULTS, [], [], [], [], [],
            tool_updates={"semgrep"},
        )
        assert "afl++ ✓" in out
        assert "z3 ✓" in out


class TestRenderEscaping:
    """format_banner output reaches the operator terminal AND the
    persisted .startup-output file verbatim: every line is escaped at
    render time so tainted inputs (probe warnings, cached versions)
    cannot smuggle raw ANSI/OSC/bidi bytes into either sink."""

    def test_warning_with_ansi_is_escaped(self):
        out = banner.format_banner(
            "", "quote", [], ["codeql unavailable \x1b[2J\x9bK"],
            [], [], [], [],
        )
        assert "\x1b" not in out
        assert "\x9b" not in out
        assert "\\x1b[2J" in out
        assert "codeql unavailable" in out

    def test_tool_version_with_control_bytes_is_escaped(self):
        out = banner.format_banner(
            "", "quote", [("semgrep 1.0\x1b]0;owned\x07", True)],
            [], [], [], [], [],
        )
        assert "\x1b" not in out
        assert "\x07" not in out
        assert "semgrep 1.0" in out

    def test_bidi_override_is_escaped(self):
        out = banner.format_banner(
            "", "quote", [], [], [], [], ["env ‮thing"], [],
        )
        assert "‮" not in out
        assert "\\u202e" in out

    def test_plain_banner_untouched(self):
        logo = "║ RAPTOR ║\n║ box    ║"
        out = banner.format_banner(
            logo, "Hack the planet!", [("semgrep 1.79.0", True)],
            [], [], [], ["py ✓"], [],
            project_line="project: demo",
        )
        assert logo in out
        assert "semgrep 1.79.0 ✓" in out
        assert "raptor:~$ Hack the planet!" in out
