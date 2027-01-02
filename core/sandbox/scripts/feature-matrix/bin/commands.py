#!/usr/bin/env python3
"""Run RAPTOR's own commands in this container, as a user would.

Only the ``semgrep`` and ``codeql`` programs are replaced; each reports one
known finding in a tiny project. ``image`` is the published container image
under stock Docker: there ``semgrep`` is the one of the image, without a
network. The image holds only a launcher for CodeQL, so that stays replaced.
With ``-options`` the container was started as docs/sandbox.md says for
RAPTOR's full sandbox, so codeql has to analyse the project there.
The result is a junit file, like that of the test tiers, so that report.py
counts a wrong answer as a failure.

Usage: commands.py REPO RESULTS docker|docker-options|podman|podman-options|image|image-options
"""

import json
import os
import socket
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

LIMIT = 300  # seconds for one command
_SARIF = json.dumps({"version": "2.1.0", "runs": [{
    "tool": {"driver": {"name": "NAME", "rules": [{"id": "known"}]}},
    "invocations": [{"executionSuccessful": True}],
    "results": [{"ruleId": "known", "message": {"text": "known finding"}, "locations": [{"physicalLocation": {
        "artifactLocation": {"uri": "app.py"}, "region": {"startLine": 1}}}]}]}]})
_SEMGREP = f"""#!/bin/sh
case "$*" in *--version*) echo 1.150.0; exit 0;; esac
for a in "$@"; do
  [ "$before" = --json-output ] && echo '{{"version":"1.150.0","results":[],"errors":[],"paths":{{"scanned":[]}}}}' > "$a"
  before=$a
done
cat <<'X'
{_SARIF.replace("NAME", "Semgrep OSS")}
X
"""
_CODEQL = f"""#!/bin/sh
case "$1 $2" in
  "resolve languages") echo 'python (/x)'; exit 0;;
  "resolve queries") echo "[$(find "$3" -name '*.ql' | sed 's/.*/"&"/' | paste -s -d ,)]"; exit 0;;
  "resolve "*) echo '{{}}'; exit 0;;
  "database create")
    for a in "$@"; do case "$a" in /*|*-db) db=$a; break;; esac; done
    mkdir -p "$db/db-python"
    printf 'primaryLanguage: python\\nfinalised: true\\n' > "$db/codeql-database.yml"; exit 0;;
  "pack download") mkdir -p "$HOME/.codeql/packages/$3"; exit 0;;
  "database analyze") for a in "$@"; do case "$a" in --output=*) out=${{a#*=}};; esac; done
cat > "$out" <<'X'
{_SARIF.replace("NAME", "CodeQL")}
X
    ;;
  *) case "$*" in *json*) echo '{{"version":"2.23.8"}}';; *) echo 'CodeQL command-line toolchain release 2.23.8.';; esac;;
esac
"""


class Wrong(Exception):
    """A command did not do what a user needs."""


def expect(condition: bool, text: str) -> None:
    if not condition:
        raise Wrong(text)


class Commands:
    def __init__(self, repo: Path, engine: str, folder: Path, proxy: str) -> None:
        self.repo, self.engine, self.folder = repo, engine, folder
        self.target = folder / "project"
        programs = folder / "programs"
        for path in (self.target, programs, folder / "home", folder / "tmp"):
            path.mkdir(mode=0o700)
        (self.target / "app.py").write_text("import os\nprint(os.name)\n")
        replaced = {"codeql": _CODEQL, "semgrep": _SEMGREP}
        if engine.startswith("image"):
            del replaced["semgrep"]
            # In two parts, so that no scanner takes this file for a leak.
            (self.target / "app.py").write_text("KEY = '" + "AK" "IA" + "Q" * 16 + "'\n")
        for name, text in replaced.items():
            (programs / name).write_text(text)
            (programs / name).chmod(0o755)
        self.env = {
            "HOME": str(folder / "home"), "TMPDIR": str(folder / "tmp"), "LANG": "C.UTF-8", "TERM": "dumb",
            "PATH": os.pathsep.join([str(programs), str(Path(sys.executable).parent), "/usr/bin", "/bin"]),
            # RAPTOR asks whether the first hop to the rule packs answers. This one does, and leads nowhere.
            "HTTPS_PROXY": proxy, "HTTP_PROXY": proxy, "NO_PROXY": "127.0.0.1,localhost",
        }
        if engine.startswith("image"):
            # As the user finds it: the paths of the image, and no way to the rule packs.
            self.env = {name: value for name, value in self.env.items() if "PROXY" not in name}
            self.env["PATH"] = os.pathsep.join([str(programs), os.environ["PATH"]])
            if "PYTHONPATH" in os.environ:
                self.env["PYTHONPATH"] = os.environ["PYTHONPATH"]

    def run(self, command: str, *options: str) -> tuple[int, str, Path]:
        from core.security.log_sanitisation import sanitise_for_terminal

        out = Path(tempfile.mkdtemp(prefix=f"{command}-", dir=self.folder)) / "out"
        done = subprocess.run(
            [sys.executable, str(self.repo / "raptor.py"), command, "--repo", str(self.target), "--out", str(out),
             *options], env=self.env, cwd=self.folder / "home", stdin=subprocess.DEVNULL, capture_output=True, text=True,
            timeout=LIMIT)
        text = done.stdout + done.stderr
        shown = sanitise_for_terminal(text[-6000:], max_len=12_000, preserve_newlines=True)
        print(f"--- {command}: exit {done.returncode}\n{shown}", flush=True)
        return done.returncode, text, out

    def scan(self) -> str:
        code, text, out = self.run("scan", "--policy_groups", "secrets")
        # The image has no way to the rule packs, and a scan without them says so.
        due = 4 if self.engine.startswith("image") else 0
        expect(code == due, f"scan ended with {code}, not {due}")
        metrics = json.loads((out / "scan_metrics.json").read_text())
        status = metrics["execution_status"]
        expect(not due or status == "partial", f"scan calls itself {status}, not partial")
        expect(metrics["total_findings"] == 1, f"scan reports {metrics['total_findings']} findings, not 1")
        expect(metrics["semgrep_failed_packs"] == [], f"rule packs failed: {metrics['semgrep_failed_packs']}")
        weaker = "without namespace isolation" in text
        if self.engine in ("docker", "image"):
            expect(weaker, "scan does not say that its isolation is weaker")
        if self.engine in ("docker-options", "image-options"):
            expect(not weaker, "scan ran with weaker isolation although the container allows more")
            expect("stay unsigned" not in text, "RAPTOR could not use its signing keys, so this proves too little")
        return "reported the known finding"

    def codeql(self) -> str:
        code, text, out = self.run("codeql")
        # Stock Docker allows no private view of the files, which RAPTOR's
        # signing key needs. Whoever makes it work there changes this line.
        # With the options of docs/sandbox.md it has to work there.
        # Podman's defaults differ between versions: it may work or refuse.
        allowed = {"docker-options": (0,), "image-options": (0,), "podman": (0, 3), "podman-options": (0, 3)}.get(self.engine, (3,))
        expect(code in allowed, f"codeql ended with {code}, not {' or '.join(map(str, allowed))}")
        if code == 3:
            expect("RAPTOR's own signing key" in text, "codeql does not name the reason for its refusal")
            expect("models config is present" not in text, "codeql blames a models config that is not there")
            if self.engine == "podman-options":
                print("::warning::codeql refused in Podman although it had the options that RAPTOR names", flush=True)
            return "refused with 3 and named the signing key"
        # Every pass over the project writes a file of its own.
        found = {(row["ruleId"], row["locations"][0]["physicalLocation"]["artifactLocation"]["uri"])
                 for path in out.rglob("codeql_*.sarif")
                 for run in json.loads(path.read_text())["runs"] for row in run["results"]}
        expect(found == {("known", "app.py")}, f"codeql reports {sorted(found)}, not the known finding")
        return "reported the known finding"


def main() -> int:
    repo, results, engine = Path(sys.argv[1]).resolve(), Path(sys.argv[2]), sys.argv[3]
    if engine not in ("docker", "docker-options", "podman", "podman-options", "image", "image-options"):
        raise SystemExit(f"unknown engine: {engine}")
    sys.path.insert(0, str(repo))
    suite = ET.Element("testsuite", name="commands")
    failures = 0
    with tempfile.TemporaryDirectory() as folder, socket.create_server(("127.0.0.1", 0)) as listener:
        commands = Commands(repo, engine, Path(folder), f"http://127.0.0.1:{listener.getsockname()[1]}")
        # The second scan shows that a refused codeql leaves nothing behind that stops it.
        steps = (("scan", commands.scan), ("codeql", commands.codeql), ("scan_after_codeql", commands.scan))
        for name, step in steps:
            case = ET.SubElement(suite, "testcase", classname=f"commands.{engine}", name=name)
            try:
                answer = step()
            except (Wrong, OSError, ValueError, KeyError, subprocess.TimeoutExpired) as error:
                failures += 1
                reason = f"{type(error).__name__}: {error}"
                ET.SubElement(case, "failure", message=reason)
                print(f"FAILED {name}: {reason}", flush=True)
            else:
                print(f"ok {name}: {answer}", flush=True)
    suite.set("tests", str(len(steps)))
    suite.set("failures", str(failures))
    root = ET.Element("testsuites")
    root.append(suite)
    ET.ElementTree(root).write(results / "junit-1.xml")
    # As in the test tiers, report.py judges the junit file. No report.py runs beside the image.
    return 1 if failures and engine.startswith("image") else 0


if __name__ == "__main__":
    raise SystemExit(main())
