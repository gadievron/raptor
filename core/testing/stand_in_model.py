"""A local stand-in for an OpenAI-compatible model, for tests of real commands.

It answers every request with the smallest JSON that fits the requested
schema, reporting a NULL dereference. ``mode`` can be changed at any time:
``ok``, ``http`` (server error), ``status:<code>`` (that error without a
reason), ``key`` (rejected API key), ``junk``
(answers that fit no schema), or ``junk:<function>`` for such answers only to
reviews of that function. ``clean`` names functions that it judges clean; they
state that they rely on ``callee``. ``reviews`` lists the reviewed functions,
``groups`` those of each request that reviews several short functions at once.
``follow_ups`` is the reading list of every review; without it the answers
contain requests for information that RAPTOR cannot use.
"""
from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import threading

REPO = Path(__file__).resolve().parents[2]


def answer(schema, name="", root=None, *, clean=False, callee="", follow_ups=None):
    """A minimal value for *schema*."""
    root = root or schema

    def part(value, key):
        return answer(value, key, root, clean=clean, callee=callee, follow_ups=follow_ups)

    if follow_ups is not None and name in ("reading_list", "language_reference_requests"):
        return list(follow_ups) if name == "reading_list" else []
    if "$ref" in schema:
        kind, key = schema["$ref"].split("/")[1:]
        schema = root[kind][key]
    if "anyOf" in schema:
        return part(next(item for item in schema["anyOf"] if item.get("type") != "null"), name)
    if "enum" in schema:
        wanted = ("clean", "none", "low") if clean else ("suspicious",)
        return next((word for word in wanted if word in schema["enum"]), schema["enum"][0])
    kind = schema.get("type")
    kind = kind[0] if isinstance(kind, list) else kind
    if "properties" in schema:
        return {key: part(value, key) for key, value in schema["properties"].items()}
    if kind == "array":
        if clean and name == "relies_on" and callee:
            return [{**part(schema["items"], ""), "callee": callee,
                     "assumption": "the callee checks its argument"}]
        return [part(schema["items"], name)] if schema.get("items") and not clean else []
    if kind in ("integer", "number"):
        return 1
    if kind == "boolean":
        return not clean
    if "cwe" in name:
        return "" if clean else "CWE-476"
    if name == "status":
        return "clean" if clean else "suspicious"
    return "Checked: no problem found." if clean else (
        "The pointer p is dereferenced after the null check failed in read_value, "
        "a NULL pointer dereference (CWE-476) at line 4.")


def _group_entries(text: str) -> list[tuple[str, str, str]]:
    # Only the last digit of the item number matters. Matching a single
    # digit avoids scanning the rest of a long number at every position.
    return re.findall(r"\d\. (\S+?):(\w+):(\d+)-", text)


class StandInModel:
    """Serve on a loopback port for as long as the context is open."""

    def __init__(self, mode="ok", *, clean=(), callee="", follow_ups=None):
        self.mode, self.requests = mode, 0
        self.clean, self.callee, self.reviews = frozenset(clean), callee, []
        self.groups: list[list[str]] = []
        self.texts: list[str] = []
        self.follow_ups = follow_ups
        self.on_request = lambda: None
        owner = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def send(self, body, status=200):
                data = json.dumps(body).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                self.send({"object": "list", "data": []})

            def do_POST(self):
                raw = self.rfile.read(int(self.headers["Content-Length"])).decode()
                owner.requests += 1
                owner.on_request()
                mode = owner.mode
                if mode == "key":
                    return self.send({"error": {"message": "invalid key", "type":
                                                "invalid_request_error", "code": "invalid_api_key"}}, 401)
                if mode.startswith("status:"):
                    return self.send({"error": {"message": "stand-in refusal"}}, int(mode[7:]))
                if mode == "http":
                    return self.send({"error": {"message": "stand-in failure"}}, 400)
                request = json.loads(raw)
                # A review prompt names its function in its last such heading.
                text = "\n".join(str(item["content"]) for item in request["messages"])
                owner.texts.append(text)
                function = (re.findall(r"^## \S+:(\w+)$", text, re.M) or [""])[-1]
                if function:
                    owner.reviews.append(function)
                group = re.search(r"JSON array of exactly \d+ objects", text)
                if group:
                    value = [{"file": file, "function": name, "line_start": int(line), "body": "Checked.",
                              "status": "clean" if name in owner.clean else "suspicious"}
                             for file, name, line in _group_entries(text)]
                    owner.groups.append([item["function"] for item in value])
                    return self.send({
                        "id": "x", "object": "chat.completion", "created": 1, "model": request["model"],
                        "choices": [{"index": 0, "finish_reason": "stop", "message": {
                            "role": "assistant", "content": json.dumps(value)}}],
                        "usage": {"prompt_tokens": 100, "completion_tokens": 50, "total_tokens": 150}})
                if mode.startswith("junk:"):
                    mode = "junk" if mode[5:] == function else "ok"
                style = {"clean": function in owner.clean, "callee": owner.callee,
                         "follow_ups": owner.follow_ups}
                schema = ((request.get("response_format") or {}).get("json_schema") or {}).get("schema")
                # After an unusable answer the client asks in plain text, schema included.
                asked = text.rpartition("Respond with JSON matching this schema:\n```json\n")
                if schema is None and asked[1]:
                    schema = json.loads(asked[2].partition("\n```")[0])
                value = {"unusable": True} if mode == "junk" else answer(schema, **style) if schema else None
                message = {"role": "assistant", "content": json.dumps(value) if value else "Suspicious."}
                if request.get("tools"):
                    tool = request["tools"][0]["function"]
                    message = {"role": "assistant", "content": None, "tool_calls": [{
                        "id": "c1", "type": "function", "function": {
                            "name": tool["name"], "arguments": json.dumps(
                                value or answer(tool["parameters"], **style))}}]}
                return self.send({
                    "id": "x", "object": "chat.completion", "created": 1, "model": request["model"],
                    "choices": [{"index": 0, "message": message, "finish_reason": "stop"}],
                    "usage": {"prompt_tokens": 100, "completion_tokens": 50, "total_tokens": 150}})

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self._server.server_port}/v1"

    def __enter__(self):
        threading.Thread(target=self._server.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *_error):
        self._server.shutdown()
        self._server.server_close()


def audit_command(root: Path, model: StandInModel, *arguments: str, timeout=900, without=(), settings=None,
                  command="raptor-audit"):
    """Run the real ``raptor-audit``, or another *command* of ``libexec``, with
    private data, only this model, and no model CLI.

    *without* names Python packages that the command finds not installed, and
    *settings* gives further environment variables.
    """
    absent = root / "absent"
    absent.mkdir(mode=0o700, exist_ok=True)
    for name in without:
        (absent / f"{name}.py").write_text(f"raise ModuleNotFoundError({name!r}, name={name!r})\n")
    for name in ("home", "data", "config", "bin"):
        (root / name).mkdir(mode=0o700, exist_ok=True)
    config = root / "config" / "models.json"
    config.write_text(json.dumps({"models": [{
        "provider": "openai", "model": "gpt-4.1-mini", "api_key": "dummy", "api_base": model.url}]}))
    config.chmod(0o600)
    python = root / "bin" / "python3"
    python.write_text(f'#!/bin/sh\nexec {shlex.quote(sys.executable)} "$@"\n')
    python.chmod(0o700)
    return subprocess.run(
        [sys.executable, str(REPO / "libexec" / command), *arguments],
        env={"PATH": f"{python.parent}:/usr/bin:/bin", "HOME": str(root / "home"),
             "XDG_DATA_HOME": str(root / "data"), "RAPTOR_DIR": str(REPO),
             "RAPTOR_CONFIG": str(config), "OLLAMA_HOST": "http://127.0.0.1:9",
             "PYTHONPATH": str(absent) if without else "", "LANG": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1", "_RAPTOR_TRUSTED": "1",
             **(settings or {})},
        cwd=os.fspath(REPO), stdin=subprocess.DEVNULL, capture_output=True, text=True,
        timeout=timeout)
