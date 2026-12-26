"""Pure account-byte validation, not account origin or backend admission.

No local-account selector, registration reader or issuer API is called.
UID/GID parameters are synthetic function inputs, not trusted host identity.
"""
import pytest
from core.config._journal_account_location import AccountLocationRefused, _parse_local_account

_ROW = b"fixture:x:1001:77:synthetic:/synthetic-home:/bin/false\n"


def _parse(data):
    return _parse_local_account(data, uid=1001, gid=88)


@pytest.mark.parametrize("extra", [0, 1])
def test_account_comment_record_limit_precedes_skip(extra):
    data = b"#" + b"A" * (16383 + extra) + b"\n" + _ROW
    if extra:
        with pytest.raises(AccountLocationRefused):
            _parse(data)
    else:
        assert _parse(data).home == "/synthetic-home"


def _valid_exact_byte_limit():
    remaining = 1048576 - len(_ROW)
    chunks = []
    while remaining:
        size = min(16385, remaining)
        chunks.append(b"\n" if size == 1 else b"#" + b"A" * (size - 2) + b"\n")
        remaining -= size
    result = b"".join(chunks) + _ROW
    assert len(result) == 1048576
    return result


@pytest.mark.parametrize("extra", [0, 1])
def test_account_aggregate_byte_limit_with_valid_records(extra):
    # Accepted exact-limit baseline; the one extra empty LF record would
    # satisfy the line/record/schema conditions without the aggregate cap.
    data = _valid_exact_byte_limit() + b"\n" * extra
    if extra:
        with pytest.raises(AccountLocationRefused):
            _parse(data)
    else:
        assert _parse(data).home == "/synthetic-home"


def test_account_parser_retains_supplied_gid_not_primary_gid():
    account = _parse(_ROW)
    assert (account.uid, account.gid, account.home) == (1001, 88, "/synthetic-home")


def test_account_parser_refuses_ambiguous_uid_instead_of_first_row():
    assert _parse(_ROW).home == "/synthetic-home"
    with pytest.raises(AccountLocationRefused):
        _parse(_ROW + _ROW.replace(b"fixture:", b"second:"))
