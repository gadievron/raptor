from packages.web.execution_policy import WebExecutionPolicy, WebPolicyError


def test_policy_writes_scope_receipt_and_allows_in_scope_active_actions():
    policy = WebExecutionPolicy.for_target("https://example.test/app")

    policy.authorize(
        tool_id="raptor-http",
        url="https://example.test/search?q=1",
        risk="active",
        action="http_request",
    )

    report = policy.report()
    assert report["scope_receipt"]["allowed_origins"] == ["https://example.test"]
    assert report["scope_receipt"]["approval_level"] == "active"
    assert report["summary"]["allowed_actions"] == 1


def test_policy_blocks_off_scope_origin_before_action_runs():
    policy = WebExecutionPolicy.for_target("https://example.test")

    try:
        policy.authorize(
            tool_id="raptor-http",
            url="https://evil.test/",
            risk="active",
            action="http_request",
        )
    except WebPolicyError as exc:
        assert "outside scope receipt" in str(exc)
    else:  # pragma: no cover - explicit failure reads better here
        raise AssertionError("off-scope action should have been denied")

    assert policy.report()["summary"]["denied_actions"] == 1


def test_policy_requires_explicit_approval_for_intrusive_tools():
    policy = WebExecutionPolicy.for_target("https://example.test", approval_level="active")

    try:
        policy.authorize(
            tool_id="sqlmap",
            url="https://example.test/item?id=1",
            risk="intrusive",
            action="external_validator",
        )
    except WebPolicyError as exc:
        assert "only approves active actions" in str(exc)
    else:  # pragma: no cover
        raise AssertionError("intrusive tool should have been denied")

    approved = WebExecutionPolicy.for_target(
        "https://example.test",
        approval_level="active",
        approved_tools=["sqlmap"],
    )
    approved.authorize(
        tool_id="sqlmap",
        url="https://example.test/item?id=1",
        risk="intrusive",
        action="external_validator",
    )
    assert approved.report()["summary"]["allowed_actions"] == 1



def test_client_records_authorized_requests_in_policy_audit(tmp_path):
    from packages.web.client import WebClient
    from packages.web.execution_policy import WebExecutionPolicy

    policy = WebExecutionPolicy.for_target("https://example.test")
    client = WebClient("https://example.test", execution_policy=policy)
    try:
        url = client._build_url("login")
    finally:
        client.close()

    assert url == "https://example.test/login"
    report = policy.report()
    assert report["summary"]["allowed_actions"] == 1
    assert report["recent_decisions"][0]["action"] == "http_request"
    assert report["recent_decisions"][0]["tool_id"] == "raptor-http"


def test_audit_recording_is_atomic_under_concurrent_authorizers():
    from core.testing.threads import retiring_threads

    # The common-paths thread pool authorizes concurrently; unlocked
    # Counter/deque mutation in _record lost audit-telemetry counts.
    import threading

    policy = WebExecutionPolicy.for_target(
        "https://t.example", approval_level="active",
    )

    def _authorize_many():
        for _ in range(500):
            policy.authorize(
                tool_id="raptor-http",
                url="https://t.example/x",
                risk="passive",
                action="http_request",
            )

    threads = [threading.Thread(target=_authorize_many) for _ in range(8)]
    with retiring_threads(threads, release=lambda: None, timeout=30):
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=30)

    assert policy.report()["summary"]["total_actions"] == 4000


def test_report_is_consistent_while_authorize_runs_concurrently():
    """report() is called mid-scan while pool threads are still
    authorizing. It must take the record lock for a one-shot snapshot:
    the unlocked read iterated the live Counter several times (allowed
    + denied drifting away from total) and iterating the audit deque
    during a concurrent append raises RuntimeError. Asserts the real
    invariant (conservation per report, exact final totals) — never
    timing-dependent win counts."""
    import threading

    policy = WebExecutionPolicy.for_target("https://example.test")
    threads = 8
    actions_per_thread = 50
    start = threading.Event()
    errors: list[BaseException] = []

    def worker(worker_id: int) -> None:
        start.wait()
        try:
            for n in range(actions_per_thread):
                policy.authorize(
                    tool_id=f"tool-{worker_id}-{n}",
                    url="https://example.test/path",
                    risk="active",
                    action="http_request",
                )
        except BaseException as exc:  # pragma: no cover - failure detail
            errors.append(exc)

    pool = [
        threading.Thread(target=worker, args=(t,), daemon=True)
        for t in range(threads)
    ]
    for t in pool:
        t.start()
    start.set()
    try:
        for _ in range(200):
            summary = policy.report()["summary"]
            assert (
                summary["allowed_actions"] + summary["denied_actions"]
                == summary["total_actions"]
            )
    finally:
        for t in pool:
            t.join(timeout=30)

    assert not errors
    assert all(not t.is_alive() for t in pool)
    final = policy.report()["summary"]
    assert final["total_actions"] == threads * actions_per_thread
    assert final["allowed_actions"] == threads * actions_per_thread
    assert final["denied_actions"] == 0
