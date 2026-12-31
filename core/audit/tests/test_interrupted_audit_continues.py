"""A real audit, stopped in the middle of a model call, is resumed to its end.

The real command runs, with a local stand-in for the model. It is stopped three
times in a row, by SIGKILL, SIGTERM and SIGINT, each time while a review waits
for its answer. Then it runs to the end. No part of the audit is replaced.
"""

import http.server
import json
import os
import re
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from core.audit.record import load_verified_audit_log

pytestmark = [
    pytest.mark.slow,
    pytest.mark.fresh_process(seconds=3600),  # Each test starts several audits.
    pytest.mark.skipif(sys.platform != "linux", reason="POSIX signals and Linux launch protection"),
]
REPO = Path(__file__).resolve().parents[3]
TARGET = "import subprocess\n" + "".join(f'''

def handle_{number}(name, limit):
    path = "/srv/{number}/" + name
    for _ in range(limit):
        subprocess.run("cat " + path, shell=True)
    return path
''' for number in range(3))
UNIT = re.compile(r"## unit\.py:(handle_\d)")


def _fill(schema, root):
    """A plain answer that fits the requested JSON schema."""
    if "$ref" in schema:
        schema = root[schema["$ref"].split("/")[1]][schema["$ref"].split("/")[-1]]
    options = [item for item in schema.get("anyOf", schema.get("oneOf", ()))
               if item.get("type") != "null"]
    if options:
        return _fill(options[0], root)
    if "enum" in schema:
        return next((word for word in ("suspicious", "high") if word in schema["enum"]),
                    schema["enum"][0])
    kind = schema.get("type")
    if kind == "object" or "properties" in schema:
        return {key: _fill(value, root) for key, value in schema.get("properties", {}).items()}
    simple = {"array": [], "integer": 1, "number": 0.5, "boolean": True}
    return simple.get(kind, "The name reaches a shell command (CWE-78).")


class _Model(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self):
        super().__init__(("127.0.0.1", 0), _Answer)
        self.prompts, self.answered, self.first = [], 0, None
        self.hold, self.waiting, self.drop = True, threading.Event(), threading.Event()
        self.holds = lambda unit, text: unit != self.first
        self.fields = lambda unit, text: {}  # What an answer says beyond the plain one.
        self.refuses = lambda unit, text: False


class _Answer(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def _send(self, value, status=200):
        data = json.dumps(value).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self._send({"object": "list", "data": [{"id": "gpt-4.1-mini", "object": "model"}]})

    def do_POST(self):
        request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        text = str(request["messages"][-1]["content"])
        found = UNIT.search(text)
        unit, model = found and found.group(1), self.server
        model.prompts.append(unit)
        model.first = model.first or unit
        if model.hold and model.holds(unit, text):
            drop = model.drop
            model.waiting.set()
            drop.wait(300)
            self.close_connection = True
            return  # No answer: the cost of this call stays unknown.
        if model.refuses(unit, text):
            self._send({"error": {"message": "The request is not accepted.", "type": "invalid_request_error"}}, 400)
            return
        message, finish = {"role": "assistant", "content": "Nothing more to add."}, "stop"
        schema = ((request.get("response_format") or {}).get("json_schema") or {}).get("schema")
        if schema:
            message["content"] = json.dumps(_fill(schema, schema) | model.fields(unit, text))
        if request.get("tools"):
            tool = request["tools"][0]["function"]
            message, finish = {"role": "assistant", "content": None, "tool_calls": [{
                "id": "call", "type": "function", "function": {"name": tool["name"],
                "arguments": json.dumps(_fill(tool["parameters"], tool["parameters"])
                                        | model.fields(unit, text))}}]}, "tool_calls"
        model.answered += 1
        self._send({"id": "answer", "object": "chat.completion", "created": 1,
                    "model": "gpt-4.1-mini",
                    "choices": [{"index": 0, "message": message, "finish_reason": finish}],
                    "usage": {"prompt_tokens": 100, "completion_tokens": 50, "total_tokens": 150}})


@pytest.fixture
def audit(tmp_path):
    """Start ``raptor-audit`` with dummy settings and only the stand-in model."""
    model = _Model()
    threading.Thread(target=model.serve_forever, daemon=True).start()
    tmp_path.chmod(0o755)
    for name in ("home", "data", "config", "tmp"):
        (tmp_path / name).mkdir(mode=0o700)
    settings = tmp_path / "config" / "models.json"
    settings.write_text(json.dumps({"models": [{
        "provider": "openai", "model": "gpt-4.1-mini", "api_key": "dummy",
        "api_base": f"http://127.0.0.1:{model.server_port}/v1"}]}))
    settings.chmod(0o600)
    (tmp_path / "target").mkdir()
    (tmp_path / "target" / "unit.py").write_text(TARGET)
    env = {
        "PATH": f"{Path(sys.executable).parent}:/usr/bin:/bin", "LANG": "C.UTF-8",
        "HOME": str(tmp_path / "home"), "XDG_DATA_HOME": str(tmp_path / "data"),
        "TMPDIR": str(tmp_path / "tmp"), "RAPTOR_DIR": str(REPO), "_RAPTOR_TRUSTED": "1",
        "RAPTOR_CONFIG": str(settings), "RAPTOR_CC_TRANSPORT_DISABLED": "1",
        "OLLAMA_HOST": "http://127.0.0.1:9", "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONPATH": os.environ.get("PYTHONPATH", ""),
    }
    children = []

    def start(*args, script=REPO / "libexec" / "raptor-audit"):
        log = tmp_path / f"log{len(children)}"
        with log.open("w") as stream:
            child = subprocess.Popen(
                [sys.executable, str(script), *map(str, args)],
                env=env, cwd=script.parents[1], stdin=subprocess.DEVNULL, stdout=stream,
                stderr=subprocess.STDOUT, start_new_session=True,
                # A test run in the background ignores SIGINT and would pass that on.
                preexec_fn=lambda: signal.signal(signal.SIGINT, signal.SIG_DFL))
        children.append(child)
        return child, log

    yield model, start, tmp_path / "target", tmp_path / "out"
    model.drop.set()
    for child in children:
        if child.poll() is None:
            os.killpg(child.pid, signal.SIGKILL)
        child.wait()
    model.shutdown()
    model.server_close()


def _json(path):
    return json.loads(path.read_text())


def _calls(out, stage):
    return [row for row in load_verified_audit_log(out)
            if row.get("action") == "llm_attempt_accounting" and row.get("stage") == stage]


def _start_command(target, out):
    return ["run", target, "--out", out, "--max-cost", "5", "--max-workers", "1",
            "--model", "gpt-4.1-mini", "--unit-model-call-limit", "12", "--no-supervisor-bound"]


def _stop_during_a_call(model, child, log, stop, meanwhile=lambda: None):
    until = time.monotonic() + 1500
    while not model.waiting.wait(0.2):
        assert child.poll() is None and time.monotonic() < until, log.read_text()[-4000:]
    meanwhile()
    child.send_signal(stop)
    if stop == signal.SIGKILL:
        child.wait(60)
    model.drop.set()
    child.wait(300)
    model.waiting, model.drop = threading.Event(), threading.Event()


def _used_seconds(pid):
    """CPU time of a process and of its children that ended."""
    fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[11:15]
    return sum(map(int, fields)) / os.sysconf("SC_CLK_TCK")


def _exit_code(child, log):
    """Wait for the audit. If it hangs or takes too long, say what it was doing.

    On a busy computer it may take long, but it goes on using CPU time.
    """
    begin = moved = time.monotonic()
    used = 0.0
    while (code := child.poll()) is None:
        time.sleep(0.2)
        now, seconds = time.monotonic(), _used_seconds(child.pid)  # It is not reaped yet, so this exists.
        if seconds > used + 1:
            moved, used = now, seconds
        if now - moved > 300 or now - begin > 1500:
            break
    else:
        return code
    size = log.stat().st_size
    child.send_signal(signal.SIGUSR1)  # Every command prints its stacks then.
    time.sleep(3)
    text = log.read_bytes()
    before, stacks = (part.decode(errors="replace") for part in (text[:size][-4000:], text[size:][:12000]))
    pytest.fail(f"the audit did not end in {now - begin:.0f} s, with {used:.0f} s of CPU time, the last of it "
                f"{now - moved:.0f} s ago\n--- log\n{before}\n--- stacks\n{stacks}", pytrace=False)


def _ended(start, code, message, *args):
    child, log = start("resume", *args)
    assert _exit_code(child, log) == code and message in " ".join(log.read_text().split()), (
        log.read_text()[-4000:])
    return log.read_text()


@pytest.mark.fresh_process
def test_three_stops_during_a_model_call_and_then_the_end(audit, tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    model, start, target, out = audit
    command = _start_command(target, out)
    stops = (signal.SIGKILL, signal.SIGTERM, signal.SIGINT)

    def refuse_a_second_process():
        # It must not take over the live run and its open call.
        other, other_log = start("resume", out, "--no-supervisor-bound")
        assert other.wait(300) == 1 and "lock" in other_log.read_text().lower()

    for number, stop in enumerate(stops, 1):
        seen = len(model.prompts)
        child, log = start(*command)
        _stop_during_a_call(model, child, log, stop,
                            refuse_a_second_process if number > 1 else lambda: None)
        if number > 1:  # The finished review is kept; only the open one is asked again.
            assert model.first not in model.prompts[seen:]
        assert _json(out / ".raptor-run.json")["status"] != "completed", log.read_text()[-4000:]
        command = ["resume", out, "--no-supervisor-bound"]
        if number == 2:
            command += ["--max-cost", "6"]  # The operator raises the limit.
    held = len(_calls(out, "admitted")) - len(_calls(out, "reported"))
    assert held >= len(stops)

    model.hold = False
    text = _ended(start, 0, "Terminated: complete", out, "--no-supervisor-bound")
    assert _json(out / ".raptor-run.json")["status"] == "completed"
    reviewed = {json.loads(line)["function"]: json.loads(line)["verdict"]
                for line in (out / "review-journal.jsonl").read_text().splitlines()}
    assert reviewed == dict.fromkeys(("handle_0", "handle_1", "handle_2"), "suspicious")

    # Every answered call is booked once; the open ones stay unknown, as estimates.
    admitted, reported = _calls(out, "admitted"), _calls(out, "reported")
    assert len(reported) == model.answered and len(admitted) - len(reported) == held
    ledger, known = _json(out / "cost-breakdown.json"), sum(row["cost_usd"] for row in reported)
    assert known > 0 and ledger["totals"]["total_spend_usd"] == pytest.approx(known, abs=1e-4)
    open_calls = ledger["interrupted_calls"]
    assert len(open_calls) == held and {row["settlement"] for row in open_calls} == {"unknown"}
    settled = {row["attempt"]["attempt_id"] for row in reported}
    amounts = {row["attempt"]["attempt_id"]: row["attempt"]["reservation_usd"]
               for row in admitted if row["attempt"]["attempt_id"] not in settled}
    assert {row["attempt_id"]: row["estimated_usd"] for row in open_calls} == amounts
    assert min(amounts.values()) > 0 and "(estimate, the full reservation)" in text


def _start_with_one_call_each(target, out, functions):
    (target / "unit.py").write_text(TARGET.split(f"\n\ndef handle_{functions}")[0])
    command = _start_command(target, out)
    command[command.index("--unit-model-call-limit") + 1] = "1"
    return command


def _raised_limits(out):
    return [row["unit_model_call_limit"] for row in load_verified_audit_log(out)
            if row.get("action") == "audit_model_call_limit"]


@pytest.mark.fresh_process
def test_a_function_that_used_up_its_calls_is_reviewed_with_a_higher_limit(audit, tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    model, start, target, out = audit
    _stop_during_a_call(model, *start(*_start_with_one_call_each(target, out, 2)), signal.SIGKILL)
    held = model.prompts[-1]
    model.hold, asked = False, len(model.prompts)
    settings = (out / "audit-run-config.json").read_bytes()
    text = _ended(start, 0, f"resume {out} --unit-model-call-limit 2", out, "--no-supervisor-bound")
    assert held not in model.prompts[asked:] and f"unit.py:{held}" in text
    assert _json(out / ".raptor-run.json")["status"] == "interrupted"

    asked = len(model.prompts)
    _ended(start, 0, "Terminated: complete", out, "--no-supervisor-bound", "--unit-model-call-limit", "2")
    assert model.prompts[asked:] == [held]  # The finished review is not asked again.
    assert _json(out / ".raptor-run.json")["status"] == "completed"
    assert (out / "audit-run-config.json").read_bytes() == settings and _raised_limits(out) == [2]
    assert len(_calls(out, "admitted")) - len(_calls(out, "reported")) == 1


@pytest.mark.fresh_process
def test_a_higher_limit_is_for_one_resume_and_counts_earlier_calls(audit, tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    model, start, target, out = audit
    model.first = "nothing"  # Every call is held.
    _stop_during_a_call(model, *start(*_start_with_one_call_each(target, out, 1)), signal.SIGKILL)
    more = ["resume", out, "--no-supervisor-bound", "--unit-model-call-limit"]
    _stop_during_a_call(model, *start(*more, "2"), signal.SIGKILL)
    assert model.prompts == ["handle_0"] * 2 and _raised_limits(out) == [2]
    _ended(start, 1, "can only raise that. Give --unit-model-call-limit 2 or more", *more[1:], "1")
    text = _ended(start, 1, f"resume {out} --unit-model-call-limit 3", out, "--no-supervisor-bound")
    assert "no model review succeeded" in text and len(model.prompts) == 2


@pytest.mark.fresh_process
def test_limits_and_altered_settings_after_a_stop(audit, tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    model, start, target, out = audit
    _stop_during_a_call(model, *start(*_start_command(target, out)), signal.SIGKILL)
    model.hold = False

    # The held amount alone uses up this limit: refused, and still resumable.
    before = (out / ".raptor-run.json").read_bytes()
    _ended(start, 1, "error: not resumed", out, "--max-cost", "0.1")
    moved = out.rename(tmp_path / "moved")
    _ended(start, 1, f"Its signed records belong to {out}.", moved)
    moved.rename(out)
    assert (out / ".raptor-run.json").read_bytes() == before

    # A lower limit, reached because of the held amounts, does not end the run.
    _ended(start, 1, "Spending limit reached, with $", out, "--max-cost", "0.2", "--no-supervisor-bound")
    assert _json(out / ".raptor-run.json")["status"] == "interrupted"

    # Altered settings cannot lift the limit or add a database; the run goes on.
    settings = _json(out / "audit-run-config.json")
    settings.update(max_cost_usd=1000.0, codeql_db_paths=[str(tmp_path / "planted")])
    (out / "audit-run-config.json").write_text(json.dumps(settings))
    text = _ended(start, 0, "Terminated: complete", out, "--no-supervisor-bound")
    assert "says $5.00" in text and "Applying $5.00 for this segment" in text
    assert "CodeQL database paths are not signed for this run folder" in " ".join(text.split())


FAILING_WRITE = """
import runpy, sys
sys.path.insert(0, {repo!r})
if {kind!r} == "checkpoint":
    from core.audit import knowledge_resume_event_storage as storage
    real, seen = storage.append_authenticated_data_event, []

    def append(*args, **kwargs):
        seen.append(kwargs["kind"])
        if seen.count("consumption_reserved") == 4 and kwargs["kind"] == "consumption_reserved":
            raise storage.ResumeStorageUncertain("resume_event_short_write")
        return real(*args, **kwargs)
    storage.append_authenticated_data_event = append
elif {kind!r} == "key":
    from core.audit.attempt_reservations import AttemptReservations
    from core.run import verdict_mac
    from core.security import mac_key
    real, seen = AttemptReservations.finish, []

    @mac_key._guard_key_launch
    def lost_result():
        # A normal timeout proves cleanup. Lose the dispatch result instead,
        # without starting a child that could outlive this test.
        raise ChildProcessError("tool exit status unavailable")

    def finish(*args, **kwargs):
        answer = real(*args, **kwargs)
        seen.append(1)
        if len(seen) == 2:
            try:
                lost_result()
            except ChildProcessError:
                pass
            try:
                verdict_mac.key_usable()
            except mac_key.ExistingKeyRefused as error:
                print("First verdict key refused:", error, file=sys.stderr)
        return answer
    AttemptReservations.finish = finish
else:
    from core.audit import attempt_reservations as reservations
    from core.security.mac_key import ParentDataExclusionRefused
    real, seen = reservations.persist_spend_floor, []

    def persist(*args, **kwargs):
        seen.append(1)
        if len(seen) == 2:
            raise ParentDataExclusionRefused("live or uncertain launch")
        return real(*args, **kwargs)
    reservations.persist_spend_floor = persist
sys.argv = [{command!r}, *sys.argv[1:]]
runpy.run_path({command!r}, run_name="__main__")
"""


@pytest.mark.fresh_process
@pytest.mark.parametrize("kind, cause", [
    ("checkpoint", "checkpoint could not be written: resume_event_short_write"),
    ("key", "this process can sign no further records, because its key protection refused"),
    ("costs", "record of model costs could not be saved or signed")])
def test_an_audit_whose_record_failed_can_be_resumed(audit, tmp_path, monkeypatch, kind, cause):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    model, start, target, out = audit
    model.hold = False
    script = tmp_path / "failing.py"
    script.write_text(FAILING_WRITE.format(
        kind=kind, repo=str(REPO), command=str(REPO / "libexec" / "raptor-audit")))
    child, log = start(*_start_command(target, out), script=script)
    code, text = _exit_code(child, log), " ".join(log.read_text().split())
    assert code == 1 and cause in text, log.read_text()[-4000:]
    assert _json(out / ".raptor-run.json")["status"] == "interrupted"
    before = model.answered
    assert 0 < before == len(_calls(out, "reported"))
    _ended(start, 0, "Terminated: complete", out, "--no-supervisor-bound")
    assert model.answered > before and len(_calls(out, "reported")) == model.answered
    reviewed = {json.loads(line)["function"] for line in
                (out / "review-journal.jsonl").read_text().splitlines()}
    assert reviewed == {"handle_0", "handle_1", "handle_2"}
