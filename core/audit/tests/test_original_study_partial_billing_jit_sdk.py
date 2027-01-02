"""UNRUN genuine source-study/native partial-return callback-zero controls."""
import pytest
from core.audit.tests.test_original_study_protected_multiround_sdk import (
    test_actual_study_protected_history_and_two_rounds as _exercise,
    sdk_clients as sdk_clients,
)


@pytest.mark.slow
@pytest.mark.fresh_process
@pytest.mark.parametrize('window',['capture','billing','history'])
@pytest.mark.parametrize('mutation',['code','defaults','alias'])
def test_original_partial_billing_reader_return_window(
        tmp_path,monkeypatch,sdk_clients,window,mutation):
    _exercise(tmp_path,monkeypatch,sdk_clients,3,False,'partial-unknown',7,None,
        billing_jit_window=window,billing_jit_mutation=mutation)
