"""Private exception metadata after all owned-retirement attempts.

This helper has no filesystem operations or caller-authority meaning. It
reads the builtin BaseException traceback field through its retained C
getset descriptor, not a subclass attribute/property. Callers attempt all
required resource retirements before asking for metadata, so a metadata fault
cannot skip a later owned close. This is ordinary trusted-module behavior,
not protection against hostile mutation of this module's definitions.
"""

from types import GetSetDescriptorType as _GetSetDescriptorType

_BASE_EXCEPTION = BaseException
_TRACEBACK_DESCRIPTOR = _BASE_EXCEPTION.__dict__["__traceback__"]
_TRACEBACK_GET = _GetSetDescriptorType.__get__


def exception_state(error):
    """Return the original exception and builtin traceback, without hooks.

    Call only after all resource-retirement attempts. Keeping the original
    exception object preserves identity/type/selection priority; no notes or
    values from the error are rendered. Traceback capture occurs after
    retirement, so this is not an immutable pre-cleanup traceback snapshot.
    """
    return error, _TRACEBACK_GET(_TRACEBACK_DESCRIPTOR, error, _BASE_EXCEPTION)
