# Air gap mode

In air gap mode RAPTOR makes no connection that leaves your computer. Use it
for code that must not go to a cloud model or to any other service.

```bash
python3 raptor.py --airgap scan --repo /path/to/code
```

Work in your own terminal. The mode cannot be used in a Claude Code or Codex
session, because the session itself sends what it reads to its provider.

## Turn it on

| How | For |
|---|---|
| `--airgap` after `raptor.py` | one command |
| `RAPTOR_AIRGAP=1` | everything you start from this shell |
| `air_gap = true` in a [policy file](configuration.md#policy-file) | you, or everyone who uses the computer |

One of them is enough. `RAPTOR_AIRGAP=0` does not turn off what a policy file
turns on. The mode needs the [full sandbox](sandbox.md#containment-floor), so
options for a weaker sandbox are refused.

## Prepare while you have a network

1. Semgrep rule packs: `python3 engine/semgrep/tools/cache-packs.py`.
2. CodeQL and its query packs: see [airgapped setup](codeql.md#airgapped-setup).
3. Data for `/sca`: scan a project once with
   `python3 raptor.py sca --repo /path/to/code --use-offline-db`.
4. A model on this computer, for example in [Ollama](llm.md), as the main model.
5. The dependencies of the projects that you want to build.

Then check:

```bash
python3 raptor.py --airgap doctor
```

It tries the protection, and lists what is missing.

Preparing needs the network, so the tools for it, `raptor-sage-setup` included,
do not download anything while the mode is on.

## What works

| Command | In air gap mode |
|---|---|
| `scan`, `codeql`, `fuzz`, `frida` | Work with what is stored on the computer. Repository addresses, and `--host` of `frida`, are refused. |
| `agentic`, `audit` | Need a model on this computer. Without one, `agentic` gives the scan results only. Models on other computers are left out, so a second opinion may be missing; the report says so. |
| `sca` | Uses stored data, as with `--offline`. The report names data that is missing. |
| `web` | Only targets on this computer, and without `--browser`. |
| `openant`, `cve-diff`, `cve-env` | Refused: they need the internet. |

## What the result means

Every run ends with a line on its connections, and `egress-summary.json` in the
run folder lists each one that was made or refused. RAPTOR can speak only for
itself and for the programs it starts. It does not see

- containers,
- what your model server does with a request,
- connections made inside compiled libraries.

Proxy settings such as `HTTPS_PROXY` are ignored in this mode, because a proxy
on this computer would pass requests on.

If nothing may leave the computer under any circumstances, also unplug the
network or block it with a firewall.
