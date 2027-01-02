"""The air gap mode: how it is turned on, and that nothing turns it off."""

import os
import subprocess
import sys
from pathlib import Path

import pytest

from core.sandbox import cli, context, state
from core.sandbox.errors import SandboxSetupError
from core.startup import air_gap, policy_file

ROOT = Path(__file__).resolve().parents[3]


@pytest.fixture
def machine_file(monkeypatch, tmp_path):
    path = tmp_path / "policy.toml"
    monkeypatch.setattr(policy_file, "files", lambda: (path, tmp_path / "none"))
    monkeypatch.delenv(policy_file.AIR_GAP_VARIABLE, raising=False)
    policy_file.current.cache_clear()
    yield path
    policy_file.current.cache_clear()


@pytest.fixture
def on(machine_file):
    machine_file.write_text("[protection]\nair_gap = true\n")
    return machine_file


@pytest.mark.parametrize("value,expected", [
    ("1", True), ("on", True), ("perhaps", True), ("0", False), ("", False)])
def test_the_variable_turns_it_on(machine_file, monkeypatch, value, expected):
    monkeypatch.setenv("RAPTOR_AIRGAP", value)
    assert bool(air_gap.source()) == expected


def test_no_variable_turns_off_what_the_file_says(on, monkeypatch):
    monkeypatch.setenv("RAPTOR_AIRGAP", "0")
    assert air_gap.source() == str(on)


def test_what_it_implies_reaches_every_program(on):
    environment = {"RAPTOR_SEMGREP_OFFLINE": "0", "RAPTOR_ALLOW_DEGRADED_UNTRUSTED": "1"}
    assert "air gap mode" in policy_file.at_start(environment)
    air_gap.switch_on(environment)
    assert environment == dict.fromkeys(("RAPTOR_AIRGAP", *air_gap.IMPLIED), "1")
    from core.config import RaptorConfig
    os.environ["RAPTOR_AIRGAP"] = "1"
    try:
        assert RaptorConfig.get_safe_env()["RAPTOR_AIRGAP"] == "1"
    finally:
        del os.environ["RAPTOR_AIRGAP"]


def test_off_changes_nothing(machine_file, monkeypatch):
    monkeypatch.setattr(air_gap, "guard", lambda: pytest.fail("the mode is off"))
    before = dict(os.environ)
    air_gap.at_start()
    assert os.environ == before and air_gap.refusal("x") == "" and policy_file.full_sandbox_message("x") == ""


def test_a_wrong_value_in_the_file_stops(machine_file):
    machine_file.write_text('[protection]\nair_gap = "yes"\n')
    with pytest.raises(policy_file.PolicyError, match="line 2: air_gap must be true or false"):
        air_gap.source()


@pytest.mark.parametrize("host,ours", [
    ("0.0.0.0", True), ("127.0.0.1", True), ("127.8.0.1", True), ("[::1]", True), ("::ffff:127.0.0.1", True), ("localhost.", True),
    ("10.0.0.5", False), ("example.com", False), ("localhost.example.com", False),
    ("127.0.0.1.example.com", False), ("2130706433", False), ("", False)])
def test_what_counts_as_this_computer(host, ours):
    assert air_gap.is_this_computer(host) is ours


def test_options_for_less_protection_are_refused(on, monkeypatch):
    monkeypatch.setattr(state, "_cli_sandbox_disabled", True)
    with pytest.raises(SandboxSetupError, match="air gap mode"), context.sandbox():
        pass
    assert "air gap mode" in cli.full_sandbox_message("--audit")


@pytest.mark.linux_native
@pytest.mark.credential_free_process
@pytest.mark.parametrize("options", [
    {"disabled": True}, {"profile": "none"}, {"block_network": False}, {"profile": "target_run"},
    {"block_network": False, "allowed_tcp_ports": [443]}])
def test_no_start_keeps_the_network(on, tmp_path, options):
    names = "print([row.split(':')[0].strip() for row in open('/proc/net/dev') if ':' in row])"
    if not context.check_net_available():
        with pytest.raises(SandboxSetupError, match="cannot take the network away"), context.sandbox(**options):
            pass
        return
    with context.sandbox(**options) as run:
        done = run([sys.executable, "-I", "-c", names], capture_output=True, text=True, cwd="/")
    assert done.stdout.strip() == "['lo']", done.stderr


def test_the_launcher_starts_no_session(tmp_path):
    done = subprocess.run([sys.executable, "-I", "-S", "-B", str(ROOT / "core/startup/policy_file.py")],
                          env={"RAPTOR_AIRGAP": "1", "HOME": str(tmp_path)}, capture_output=True, text=True,
                          timeout=30, check=False)
    assert done.returncode == 1 and "no session can start: the air gap mode is on" in done.stderr


@pytest.mark.parametrize("session", [True, False])
def test_raptor_py_refuses_in_an_agent_session(session, tmp_path):
    environment = {"PATH": os.environ["PATH"], "HOME": os.environ.get("HOME", str(tmp_path)),
                   **({"CLAUDECODE": "1"} if session else {})}
    done = subprocess.run([sys.executable, str(ROOT / "raptor.py"), "--airgap", "--version"], env=environment,
                          capture_output=True, text=True, timeout=60, check=False)
    assert ("not possible in a Claude Code or Codex session" in done.stderr) == session
    assert (done.returncode == 0) != session


@pytest.mark.parametrize("command,refused", [
    (["git", "clone", "https://example.com/a"], "git clone"), (["git", "-C", "/tmp", "pull"], "git pull"),
    (["git", "fetch", "git@example.com:a/b", "/tmp"], "git fetch"), (["git", "clone", "/tmp", "x"], ""),
    (["git", "log"], ""), (["/usr/bin/gh", "api"], "gh"), (["gh", "--version"], ""), ("curl https://a", "curl"),
    (["docker", "run", "x"], "docker"), (["docker", "ps", "-a"], ""), (["docker", "pull", "x"], "docker"),
    (["claude", "-p"], "claude"), (["unshare", "--net", "git", "clone", "https://a"], ""), ([], "")])
def test_which_programs_need_the_network(command, refused):
    assert air_gap._needs_the_network(command) == refused


_TRIES = """
import asyncio, json, os, socket, subprocess, sys, urllib.request
sys.path.insert(0, sys.argv[1])
from core.startup import air_gap
air_gap.at_start()
listener = socket.create_server(("127.0.0.1", 0))
ours = listener.getsockname()[1]
def datagram():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as link:
        link.sendto(b"x", ("192.0.2.7", 53))
def refused(attempt):
    try:
        attempt()
    except OSError as exc:
        reason = getattr(exc, "reason", exc)
        return isinstance(reason, air_gap.AirGapRefusedError)
    return False
found = [refused(lambda: socket.create_connection(("192.0.2.7", 443), timeout=5)),
         refused(lambda: socket.create_connection(("example.invalid", 443), timeout=5)),
         refused(lambda: urllib.request.urlopen("http://example.invalid/", timeout=5)),
         refused(lambda: asyncio.run(asyncio.open_connection("192.0.2.8", 80))),
         refused(datagram),
         refused(lambda: subprocess.run(["curl", "http://example.invalid/"]))]
socket.create_connection(("127.0.0.1", ours)).close()
socket.create_connection(("localhost", ours)).close()
subprocess.run(["true"], check=True)
print(json.dumps(found))
"""


def test_the_programs_own_connections_are_refused_and_recorded(tmp_path):
    run = tmp_path / "run"
    run.mkdir()
    (run / ".raptor-run.json").write_text("{}")
    done = subprocess.run([sys.executable, "-c", _TRIES, str(ROOT)], capture_output=True, text=True, timeout=60,
                          check=False, env={"PATH": os.environ["PATH"], "HOME": str(tmp_path),
                                            "RAPTOR_AIRGAP": "1", "RAPTOR_RUN_FOLDER": str(run)})
    assert done.stdout.strip() == str([True] * 6).lower(), done.stderr
    assert "A connection to example.invalid is refused: the air gap mode is on (RAPTOR_AIRGAP)" in done.stderr
    from core.sandbox.own_connections import collect
    record = collect(run)
    assert record["connected"] == 0 and record["refused"] >= 6
    assert {"192.0.2.7", "192.0.2.8", "example.invalid", "curl"} <= {row["host"] for row in record["hosts"]}


def test_work_that_needs_the_internet_is_refused_first(on):
    assert "downloads and builds" in air_gap.only_online("raptor-cve-env")
    assert air_gap.only_online("raptor_openant.py") and not air_gap.only_online("raptor-audit")
    assert "192.0.2.7 on another computer is refused" in air_gap.refuse_host("192.0.2.7")
    assert air_gap.refuse_host("127.0.0.1") == ""
    from core.git.clone import clone_repository
    with pytest.raises(ValueError, match="air gap mode"):
        clone_repository("https://github.com/gadievron/raptor", Path("/tmp/x/y"))


@pytest.mark.parametrize("arguments,says", [
    (["openant", "--repo", "."], "asks a Claude model"),
    (["web", "--url", "https://example.com/"], "example.com on another computer"),
    (["frida", "--target", "1", "--template", "api-trace", "--host", "192.0.2.7"], "192.0.2.7 on another computer")])
def test_commands_say_so_before_they_start(arguments, says, tmp_path):
    done = subprocess.run([sys.executable, str(ROOT / "raptor.py"), *arguments], capture_output=True, text=True,
                          env={"PATH": os.environ["PATH"], "HOME": str(tmp_path), "RAPTOR_AIRGAP": "1",
                               "RAPTOR_OUT_DIR": str(tmp_path / "out")}, timeout=90, check=False)
    assert done.returncode not in (0, None) and says in done.stdout + done.stderr, done.stdout + done.stderr


def test_sca_is_offline(on):
    from packages.sca import default_client
    from packages.sca.verify import _parse_args
    assert _parse_args(["x", "--proposed", "y"]).offline is True
    with pytest.raises(Exception, match="network call refused"):
        default_client(offline=True).get_json("https://example.com/")


@pytest.mark.parametrize("provider,address,name,kept", [
    ("openai", "http://127.0.0.1:8000/v1", "m", True), ("openai", "http://10.0.0.5:8000/v1", "m", False),
    ("anthropic", None, "claude-x", False), ("claudecode", None, "claude-x", False),
    ("ollama", "http://localhost:11434", "llama3", True), ("ollama", "http://10.0.0.5:11434", "llama3", False),
    ("ollama", "http://localhost:11434", "big:cloud", False)])
def test_only_a_model_on_this_computer_is_asked(on, monkeypatch, provider, address, name, kept):
    from core.llm import egress
    from core.llm.config import LLMConfig, ModelConfig
    from core.llm.providers import create_provider
    for variable in ("ANTHROPIC_BASE_URL", "OPENAI_BASE_URL"):
        monkeypatch.delenv(variable, raising=False)
    model = ModelConfig(provider=provider, model_name=name, api_key="dummy", api_base=address)
    assert egress.leaves_this_computer(model) is not kept
    if not kept:
        with pytest.raises(egress.LLMAirGapError, match="Configure a model server on this computer"):
            create_provider(model)
    main = ModelConfig(provider="openai", model_name="main", api_key="dummy", api_base="http://127.0.0.1:8000/v1")
    config = LLMConfig(primary_model=main, fallback_models=[model], specialized_models={"x": model})
    assert (config.fallback_models, config.specialized_models.get("x")) == (([model], model) if kept else ([], None))


@pytest.mark.linux_native
def test_the_web_listener_hears_only_this_computer(on):
    from packages.web.scanner import _parse_oob_listen
    assert _parse_oob_listen("8000") == ("127.0.0.1", 8000)
    assert _parse_oob_listen("127.0.0.1:8000") == ("127.0.0.1", 8000)
    with pytest.raises(ValueError, match="air gap mode is on"):
        _parse_oob_listen("0.0.0.0:8000")
