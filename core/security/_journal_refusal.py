"""Terminal original journal-protection refusals.

This type carries failure only: no issuer, key/root authority, native policy
receipt, completion permission or fallback capability is created by it.
"""

from contextlib import contextmanager
import importlib
import sys


class JournalProtectionRefused(RuntimeError):
    """An original protection condition must not demote execution."""


class JournalProtectionCheckFailed(JournalProtectionRefused):
    """Ordinary RuntimeError transport of one original protection exception.

    This grants no permission or native policy receipt. Protected budget and
    interrupt cleanup precedence remains the existing ordinary-error contract.
    """
    def __init__(self, original):
        if not isinstance(original, Exception):
            raise TypeError("original protection exception required")
        from core.llm.budget_errors import LLMBudgetExceededError
        if isinstance(original, (JournalProtectionRefused, LLMBudgetExceededError)):
            raise original  # Never lower an existing typed/protected failure.
        super().__init__("original journal protection check failed")
        self.original = original
        self._original_tb = BaseException.__traceback__.__get__(original, type(original))
        self._original_cause = BaseException.__cause__.__get__(original, type(original))
        self._original_context = BaseException.__context__.__get__(original, type(original))
        self._original_suppressed = BaseException.__suppress_context__.__get__(original, type(original))

@contextmanager
def original_journal_protection_check():
    """Transport failures from a FIRST-PARTY protection operation only.

    This yields no authority, root, receipt or successful-admission value.
    Original callers must place the WHOLE relevant owner/protection scope
    inside it, including entry and retirement, not environmental execution.
    No DATA callback or policy claim is accepted by this boundary.
    """
    from core.llm.budget_errors import LLMBudgetExceededError
    try:
        yield
    except (JournalProtectionRefused, LLMBudgetExceededError):
        raise
    except Exception as original:
        raise JournalProtectionCheckFailed(original) from None


def loaded_original_module(name):
    """Return an already loaded module, never one another thread is half way
    through importing.

    ``sys.modules`` publishes a module before its body has run. Reading it
    directly let one thread see another thread's unfinished import and fail
    with AttributeError. The import system waits for that thread instead. A
    module nobody has imported is still not imported here: absence means the
    invocation has no such owner, and discovering one is not this helper's job.
    """
    published = sys.modules.get(name)
    if published is None:
        return None
    try:
        module = importlib.import_module(name)
        if module is not published:
            # The other import failed and this call repeated it. The new copy
            # knows nothing about an owner the first one may have recorded.
            raise ImportError(f"{name} was replaced while it was being checked")
    except Exception as original:
        raise JournalProtectionCheckFailed(original) from None
    return module
