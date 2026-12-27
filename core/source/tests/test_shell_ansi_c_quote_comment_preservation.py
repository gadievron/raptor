"""Pure source API; target shell is never executed."""
import pytest
from core.source.strip import strip_comments, strip_shell_comments

@pytest.mark.parametrize("source,expected", [("value=$'can\\'t # payload' # outside\n", "value=$'can\\'t # payload' \n"), ("value=pre$'can\\'t # payload' # outside\n", "value=pre$'can\\'t # payload' \n"), ("value=$'a\\\\' # outside\n", "value=$'a\\\\' \n"), ("value=$'can\\'t # unfinished\n", "value=$'can\\'t # unfinished\n"), ("value='can\\' # outside\n", "value='can\\' \n"), ("value=\\$'can\\' # outside\n", "value=\\$'can\\' \n"), ("value=\\\\$'can\\'t # payload' # outside\n", "value=\\\\$'can\\'t # payload' \n"), ("value=$$'can\\' # outside\n", "value=$$'can\\' \n")], ids=['primary', 'word', 'pairs', 'incomplete', 'ordinary', 'escaped-dollar', 'even-dollar', 'pid'])
def test_quote_boundaries(source, expected):
    direct = strip_shell_comments(source)
    dispatched = strip_comments(source, "owned.bash")
    assert direct == expected
    assert dispatched == expected
    assert direct.count("\n") == source.count("\n")
