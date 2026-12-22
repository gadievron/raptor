"""Terminal original journal-protection refusals.

This type carries failure only: no issuer, key/root authority, native policy
receipt, completion permission or fallback capability is created by it.
"""

from contextlib import contextmanager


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

    def reraise_original(self):
        original = self.original
        # Optional diagnostics must never prevent restoration of the primary.
        # Accept only builtin containers so note discovery cannot invoke an
        # arbitrary iterator or consume an unbounded iterable.
        try:
            notes = getattr(self, "__notes__", ())
            notes = notes[:32] if type(notes) in (list, tuple) else ()
        except BaseException:
            notes = ()
        for note in notes:
            try:
                if note not in getattr(original, "__notes__", ()):
                    BaseException.add_note(original, note)
            except BaseException:
                pass  # Diagnostics never replace the selected primary.
        try:
            # Same original object/failure frames; transport adds frames.
            raise BaseException.with_traceback(original, self._original_tb)
        finally:
            # Avoid retaining an original<->carrier automatic context cycle.
            BaseException.__cause__.__set__(original, self._original_cause)
            BaseException.__context__.__set__(original, self._original_context)
            BaseException.__suppress_context__.__set__(original, self._original_suppressed)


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
