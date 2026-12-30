"""The certificate authorities that the user names with ``--ca-file``.

They come in addition to the usual ones, so that a target or a login host with
an ordinary certificate keeps working. The file is read once. Its content is
used for the whole run, whatever happens to the file later. Dates and host
names are checked as always.
"""

from __future__ import annotations

import re
import ssl
from typing import Any

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.ssl_ import create_urllib3_context

from core.source.gated import ReadBudgetExceededError, read_bytes_gated

#: The authorities of a whole system take about a quarter of this.
MAX_BYTES = 1024 * 1024
_CERTIFICATE = re.compile(r"-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\s]+-----END CERTIFICATE-----")

NO_BROWSER = ("--browser cannot be used together with --ca-file: the browser does not know the authority, "
              "and RAPTOR does not switch the certificate check off instead")


class _WithAuthorities(HTTPAdapter):
    """Connections that know the additional authorities, directly and through a proxy."""

    def __init__(self, certificates: str) -> None:
        self._context = create_urllib3_context()
        self._context.load_verify_locations(cadata=certificates)
        super().__init__()

    def init_poolmanager(self, *args: Any, **options: Any) -> None:
        super().init_poolmanager(*args, **options, ssl_context=self._context)

    def proxy_manager_for(self, proxy: str, **options: Any) -> Any:
        return super().proxy_manager_for(proxy, **options, ssl_context=self._context)


class Authorities:
    """The certificates of one file, as they were when it was read."""

    def __init__(self, path: str) -> None:
        """Raises ValueError, with a text for the user, for a file that cannot be used."""
        try:
            text = read_bytes_gated(path, MAX_BYTES).decode("ascii", errors="replace")
        except ReadBudgetExceededError:
            raise ValueError(f"the file is larger than {MAX_BYTES // 1024} KiB") from None
        except ValueError:
            raise ValueError("this is not a regular file") from None
        except OSError as error:
            raise ValueError(f"the file cannot be read: {error.strerror}") from None
        if "PRIVATE KEY-----" in text:
            raise ValueError("the file contains a private key. Name a file with certificates only")
        found = _CERTIFICATE.findall(text)
        if not found:
            raise ValueError("the file contains no certificate in PEM form (-----BEGIN CERTIFICATE-----)")
        self._certificates = "\n".join(found)
        try:
            if len(found) != text.count("-----BEGIN CERTIFICATE-----"):
                raise ValueError
            for certificate in found:
                ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).load_verify_locations(cadata=certificate)
        except (ValueError, ssl.SSLError):
            raise ValueError("a certificate in the file is damaged") from None

    def use_in(self, session: requests.Session) -> None:
        session.mount("https://", _WithAuthorities(self._certificates))


def certificate_problem(error: BaseException, *, named: bool) -> str | None:
    """What to tell the user about a refused certificate; None for another error."""
    if not isinstance(error, requests.exceptions.SSLError):
        return None
    text = str(error)
    if "CERTIFICATE_VERIFY_FAILED" not in text and "certificate verify failed" not in text:
        return None
    if "expired" in text or "not yet valid" in text:
        return "a certificate of the target is outside its period of validity"
    if "mismatch" in text or "not valid for" in text:
        return "the certificate of the target belongs to another host name"
    if not re.search(r"self[- ]signed|unable to get (local )?issuer|unable to verify the first", text):
        return "the certificate of the target was refused"
    if named:
        return "no authority in --ca-file, and none of the usual ones, has issued the certificate of the target"
    return ("the authority that issued the certificate of the target is unknown. If it is your own, name its "
            "certificate with --ca-file FILE. --insecure would switch the check off for the whole scan")
