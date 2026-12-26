"""The SMT JSON decoder consumes the byte storage it bounds."""

import pytest

from core.audit._json_protocol import decode


@pytest.mark.parametrize("behavior", ["replace", "raise"])
def test_decode_reads_stored_bytes(behavior: str) -> None:
    class Payload(bytes):
        def decode(self, encoding: str = "utf-8", errors: str = "strict") -> str:
            if behavior == "raise":
                raise RuntimeError("custom payload decoder must not run")
            return '{"count":0}'

    payload = Payload(b'{"count":7}')
    assert decode(payload, 11) == {"count": 7}


def test_decode_bounds_stored_byte_length() -> None:
    class Payload(bytes):
        def __len__(self) -> int:
            return 0

    with pytest.raises(ValueError, match="byte budget"):
        decode(Payload(b"{}"), 1)


def test_decode_retains_stored_utf8_error() -> None:
    class Payload(bytes):
        def decode(self, encoding: str = "utf-8", errors: str = "strict") -> str:
            return "{}"

    with pytest.raises(UnicodeDecodeError):
        decode(Payload(b"\xff"), 1)
