# Sandbox

[Documentation index](README.md)

RAPTOR's default untrusted-execution entry points sandbox target code,
LLM-generated PoCs, and repository-derived tool inputs. On Linux they compose
namespaces, Landlock, seccomp-bpf, and resource limits. The required containment
floor determines whether a missing layer causes refusal or an explicitly
consented degradation.

Trusted-tool entry points have a different contract, and operator-selected
disabled/degraded profiles provide fewer protections. Consult the profile and
containment-floor sections before treating a run as isolated.

On macOS, the same machinery routes through `sandbox-exec(1)` and
Seatbelt profiles. See [Platform support](#platform-support) for the
capability comparison.

For CLI flags, see the [slash-command reference](commands.md).

---

Start with the guarantees and [containment floor](#containment-floor) before
choosing a [profile](#profiles). For a refused run, use
[Troubleshooting](#troubleshooting) to identify the missing host capability.

**Related documentation:**
[Agent Security](agent-security.md) |
[Configuration](configuration.md) |
[Troubleshooting](troubleshooting.md)

**On this page:**

- [What a sandboxed run gets you](#what-a-sandboxed-run-gets-you)
- [Isolation layers](#isolation-layers)
- [Containment floor](#containment-floor)
- [Profiles](#profiles)
- [Egress proxy](#egress-proxy)
- [LLM dispatcher response-scan jail](#llm-dispatcher-response-scan-jail)
- [Audit and observe modes](#audit-and-observe-modes)
- [Binary calibration](#binary-calibration)
- [Observability](#observability)
- [Resource limits](#resource-limits)
- [When the sandbox cannot engage](#when-the-sandbox-cannot-engage)
- [Supervised process trees (not a sandbox)](#supervised-process-trees-not-a-sandbox)
- [Toolchain env for builds](#toolchain-env-for-builds)
- [Host-fingerprint sanitisation](#host-fingerprint-sanitisation)
- [Platform support](#platform-support)
- [Host and network perimeter](#host-and-network-perimeter)
- [Known limitations](#known-limitations)
- [Troubleshooting](#troubleshooting)
- [Namespace supervision outside the sandbox](#namespace-supervision-outside-the-sandbox)
- [Related documentation](#related-documentation)

## What a sandboxed run gets you

- Network blocked at the namespace level (fresh namespace with only an
  isolated loopback interface — no route out).
- Filesystem restricted to the target (read-only), the run's output
  directory (writable), a fresh per-sandbox `/tmp`, and a curated
  system-directory read allowlist. `$HOME` redirected to an empty
  per-sandbox directory, so `cat ~/.ssh/id_rsa`, `~/.aws/credentials`,
  and `~/.config/raptor/models.json` all come back empty or denied.
- Dangerous syscalls blocked: `io_uring`, `ptrace` (in `full`),
  `keyctl`, `bpf`, `userfaultfd`, `perf_event_open`, tty-injection
  ioctls, raw/packet/netlink sockets, plus namespace creation on the
  fork-backend lane (`unshare` / `clone` with any `CLONE_NEW*` flag /
  `setns`; `clone3` returns ENOSYS) so a target cannot build a nested
  namespace to confuse the supervisor. The plain subprocess lane
  installs the same namespace-creation deny rules via its preexec —
  its payload never legitimately unshares. (The former unshare-CLI
  lane was the one lane that could not take them, because its own
  bootstrap had to `unshare` under the filter; it was deleted in
  favour of the fork backend.)
- No core dumps, memory/CPU caps, and a per-sandbox process cap that
  bounds fork bombs.
- Environment sanitised through a strict allowlist; API keys and other
  credentials never reach untrusted children.

Programmatically, `core.sandbox` exposes two trust levels:
`run_untrusted()` / `run_untrusted_networked()` for anything
attacker-derived (read restriction and fake home on by default), and
`run_trusted()` for commands whose full command line is RAPTOR-owned
(env sanitisation and rlimits only). The finer-grained `sandbox()` /
`run()` API sits underneath; its docstrings are the reference.

Read-restricted sandboxes also protect the active models configuration path
(`RAPTOR_CONFIG`, or `~/.config/raptor/models.json`). Seatbelt denies reading
its contents even through a broader directory grant. Linux mount namespaces
mask an existing visible file with an empty private file. The path is resolved
in the parent before the child's home or environment changes; the host file
is untouched. A launch whose target, output or readable paths lead to the
file is refused instead.

On Linux, while that file exists (or a signing key is live), RAPTOR refuses to
launch any child whose reads are not restricted. That includes `run_trusted()`,
even for a fixed command. Use `core.sandbox.probe_run.run_probe()` for fixed
tool probes, and `restrict_reads=True` elsewhere. Those children also lose
environment variables outside a short allowlist, and `/proc`.

A tool that needs another setting there gets it in its command: pass the name to
`core.sandbox.settings.bind_settings()`. Settings bound this way arrive in every
launch, also without a config. Other local users can see a command line, so only
bind public values, never a secret; loader (`LD_*`, `DYLD_*`), proxy and
credential names are refused. A shell starts such a tool, so a missing program
gives exit code 127 or 126 instead of an exception.

#### An open config folder

RAPTOR also refuses these launches while the config's folder is open to other
users. A plain `mkdir` creates such a folder (mode 755 or 775), so on Linux RAPTOR
sets an existing `~/.config/raptor` to mode 700 when it starts and prints one
line on stderr, or in the banner of a Claude Code session. If others could write
to the folder, the line asks you to check what is in it: a file or folder that
they put there stays, and is used like your own. The files' own modes are not changed by this step.

The same happens to `~/.local/share/raptor`, which holds RAPTOR's signing keys
and which older versions created open to other users. `~/.local/share` itself and
the folders and files below `raptor` keep their modes.

RAPTOR leaves the folder alone, and the refusal names the command to run, when:

- `RAPTOR_CONFIG` (for the config folder) or `XDG_DATA_HOME` (for the data
  folder) is set, wherever it points;
- the folder or a folder above it (such as `~/.config` or your home) is a
  symbolic link. The launch is refused then whatever the mode is: use the real
  path;
- it belongs to another user;
- it is set up for sharing: a set-group-ID, set-user-ID or sticky bit, an ACL,
  or access for a group that is not your own. NFSv4 always reports an ACL;
- RAPTOR itself was started with `no_new_privs`, as in some containers and in
  the sandboxes of other tools. `--protect-install` is not affected.

A command started in RAPTOR's own `network-only` or `none` sandbox profile runs
with your full file rights, and counts as your session.

This step does not change these. They are named with the command to run:

- a `models.json` that others can open (mode 644 or 664) refuses the launch:
  `chmod 600 ~/.config/raptor/models.json`. The banner of a Claude Code session
  does this for you;
- a `~/.local` or `~/.local/share` that others can write to (mode 775) stops an
  audit: `chmod go-w ~/.local`. A scan or a CodeQL run prints the same command as
  a warning and goes on, but its records are not signed.

RAPTOR does this only at startup, never after a refusal. A session that was
refused stays refused until you start RAPTOR again.

#### A missing config

No models config is needed for this. When a signing key is live and the file
does not exist, RAPTOR checks that it is really missing and keeps the folders
leading to it out of the child's reach while the child runs. Only "file not
found" counts as missing: a permission error, a symbolic link or `..` in the
path, or any other doubt refuses the launch. If the file appears after a child
was started, the next launch is refused until RAPTOR is started again, so that
the new file is protected from the start.

On every Linux tier, with or without a key, RAPTOR also refuses to grant a
child write access to a folder that is the config folder or lies above it,
because the child could then choose the config of later runs. The default
location, `~/.config/raptor/models.json`, always counts, also while
`RAPTOR_CONFIG` points elsewhere: the next run may be started without the
variable. `--output-dir ~` is refused; a subfolder of home, such as
`$RAPTOR/out/<name>`, is not. Only the mount tier's private `/tmp` and
`/dev/shm` are exempt.

`raptor project` commands refuse to use the config folder, a folder above it or
a folder inside `~/.config/raptor` as an output folder, and refuse a move whose
result would be one of these. An ordinary run can be moved into home itself.
`raptor-clone-repo` and the Ghidra export refuse the same destinations; they
give the child only a private folder beside the destination.

This check covers the folders RAPTOR grants, not every child. A launch that
names no target, output or writable folder and does not restrict reads has no
write limits at all, so there is no grant to refuse. The same is true when
isolation has been switched off (`--sandbox none` or `network-only`). Such a
child can write to the config.

**Assumption.** These checks cover what RAPTOR grants and what its sandboxed
children can do. A program outside the sandbox that may change your files is
trusted. If one renames a folder that a running child was already given into
the config's location, or puts a link there, that child can read a config
written there. RAPTOR does not protect against arbitrary changes to the
filesystem made from outside.

**Several commands at once.** Sandboxed commands in one RAPTOR process may run
side by side, also beside a models config or a signing key. Each is started
with the full list of protected files, and that list does not change while any
of them runs. A models config that is new, or was replaced, is therefore not
added beside a running command: the next command waits for the others to end
and is then refused, and RAPTOR has to be started again. If RAPTOR has not used
any key yet and no config exists, there is nothing to protect. Every command
already running then can read a config that is created during its run, if it
was given the folder that contains it.

Some work holds the launch lock for a command's whole run: the journal route
with a selected original store, for example. If another thread of the same
process forks meanwhile without starting a sandboxed command, the fork waits up
to 30 seconds for the lock, and if it does not get it the forked child ends at
once with exit code 126. It could otherwise carry a copy of a key.

**Other names for the same storage.** A bind mount shows a folder in a second
place, and an overlay shows files that are stored in its layers. Before each
launch on Linux, RAPTOR therefore also compares where things are stored: the
filesystem, and the path inside it. While a models config or signing key is
protected, no target, output, readable, writable, tool or system folder may be
the place where such a file is stored, or lie above it. The error names both,
with `both lead to the same storage`. Writable folders are compared with the
config location in this way even if there is no config yet, and so is every
folder that is mounted below them.
An old LiteLLM config never stops a launch: it is hidden under each of its
names that a mount on this computer shows.

Some layouts cannot be compared, and launches there go on as before:

- An overlay whose layers are not named by a path that can be opened, as for
  the root of a container, or that were renamed or merged since. If the config
  is on such an overlay, do not mount the folder that stores its layers, such
  as `/var/lib/docker`, and give it to RAPTOR as a target or readable folder.
- FUSE filesystems such as `fuse-overlayfs` or `bindfs`, which do not say where
  they store their files, and a network share that this computer also exports.
  A target on one of these is refused beside a config, but a local folder in
  which they store the config is not recognised.
- NFS, whose mounts do not say which folder of the server they show. An output
  folder is compared with the config inside the same NFS mount only. Beside a
  config, a target or output on NFS is refused.
- Mounts changed by a program outside the sandbox between the check and the
  launch; see the assumption above.

Btrfs subvolumes are compared like folders. Beside a protected file, a place
that cannot be determined, or that changes during the check, stops the launch.

**Limits.** If your home folder is reached through a symbolic link and there is
no models config, launches with a live signing key are refused; set `HOME` to the real path.
Hiding a config from reads covers the one in use. While `RAPTOR_CONFIG` points
elsewhere, do not scan a target that contains `~/.config/raptor`.

A child that asks for a fresh procfs (`require_fresh_procfs=True`) gets its own
minimal `/proc` instead: only its sandbox's processes, with no kernel-wide
files. The host's `/proc` is never granted. Programs that need `/proc/self`
must ask for it, because some change behaviour silently without it: glibc's
FORTIFY check, for example, stops blocking `%n`.

This protection uses the available backend. Without mount namespaces,
Landlock's existing read allowlist still applies, but it cannot exclude a
configuration file inside an otherwise readable directory. Masks do not
protect separate copies, hard-link aliases, or credentials already held in
an inherited descriptor. They do not restrict other same-user host processes.
Namespace setup reports bounded masked/absent/unavailable path counts;
a mount-namespace-active marker alone does not establish that a file mask
succeeded. A masking failure retains the existing read policy and warns.
Linux file masks cover existing views at setup time; they are not a watcher
for credentials created or replaced later by another host process. Mask
counts are diagnostics, not authenticated enforcement receipts.

A signing key that RAPTOR first needs after a launch loads only when every
earlier sandboxed child is proven gone, no launch is running, and the thread
asking is the one that launched last. This covers the CodeQL cache, audit sweep
checkpoint, scorecard and verdict keys. A key already in use stays usable beside
later launches. After an unsandboxed, failed or interrupted launch, a new key is
refused until the process ends. A tool that is missing or refused, or an exit
code that RAPTOR treats as an error, counts as a failed launch here. The error
then names the key: look above it for the tool that failed, correct that, and
start RAPTOR again. A new key is also refused after a time-out, unless every process
of that launch is seen to be gone within ten seconds of its teardown. The relay
of the egress proxy and the tracer of audit mode run outside the sandbox. They
give up the ability to start processes, and their launch counts as gone only
when they are proven gone too, and with them the proxy's parser worker. That
worker cannot start while a new key is read or written. A launch with
extra loopback bridges is never proven. The proof covers children started through
the sandbox, not plain subprocesses or other RAPTOR processes.

While a sandboxed launch is starting or running, a new one of these keys is
reported as busy: no key file is opened, and nothing is signed or accepted. A
later request succeeds only under the rule above, so the asking thread must first
finish a launch of its own that ran beside no other. Asked for earlier, the key
is refused for good. If an earlier or running launch cannot be proven gone, the
refusal is final at once. Every refusal that is not busy is final for the
process: start RAPTOR again to use the key.

Data whose key is refused or switched off is reported as unchecked, not as
invalid. An override counts as not set, the scorecard grants no trust and is not
changed, and cached CodeQL databases are not reused, but also not deleted.

The witness signing key follows the same rule: beside a live launch a record is
refused as not recorded. `/fuzz` loads this key before it starts the campaign.

Every other signing key can only be loaded before the first launch. Beside a
running launch it is refused at once, before any key file is opened, and later
launches go on. No later try in the same process can succeed: start RAPTOR again
to use the key.

`/agentic`, `/audit`, `/codeql`, `/fuzz`, `/sca` and `/web` therefore load the
keys that their run will use before their first sandboxed tool: for model
ratings and kept model answers if a model is configured, for SAGE entries if
SAGE is on, and for stored graphs or learned rules if the project has any. A key
that cannot be used is named with the reason, and only its feature is off.

One process protects at most 16 key and config files. No command needs more. If
one more is loaded, the next launch is refused with a message that names this
limit; start RAPTOR again.

Do not replace or remove a key or the models config while RAPTOR runs. Many
editors replace a file when they save it. The next launch is then refused with a
message that names the file; start RAPTOR again.

## Isolation layers

The sandbox composes up to six layers. Backend selection and the requested
containment floor determine which layers are mandatory; a missing required
layer causes refusal unless the operator accepts an eligible degraded tier.

1. **User namespace** -- unprivileged root-mapping foundation.
2. **Network namespace** -- sandboxed process sees only an isolated
   loopback interface; no route out. The coordinator-internal
   `inherit_netns=` escape (paired-isolation runs that must stay in a
   shared isolated netns) is never silent: dropping a requested
   network block is stamped per run (`netns_inherited`), warned once
   per process, and refused for untrusted-contract calls.
3. **PID namespace** -- combined with a fresh in-namespace `/proc`
   mount, hides host PIDs and blocks cross-process
   `/proc/<pid>/environ` credential reads. The fresh mount is
   mandatory for untrusted runs: if it fails, the run aborts rather
   than exposing the host-pid process table (override with
   `RAPTOR_ALLOW_DEGRADED_UNTRUSTED=1`). The spawn chain additionally
   zeroes credential values out of its own environment image, so
   even a host-procfs-visible degrade has nothing to read.
4. **IPC namespace** -- isolates SysV shm/sem/message queues.
5. **Mount namespace** -- per-sandbox `/tmp` and `/run`, host system
   dirs bind-mounted read-only, target and output bind-mounted at
   their original absolute paths. When a caller-supplied `/etc`
   overlay targets entries the host does not have, `/etc` becomes a
   private tmpfs populated by a budgeted copy of the host's (64 MiB /
   8192 entries, breadth-first so `passwd`, `hosts`, and TLS trust
   roots copy first; `/etc/skel` and non-regular entries are never
   copied). **Disabled on Ubuntu 24.04 by
   default** (AppArmor gates unprivileged user namespaces); see
   [Troubleshooting](#troubleshooting).
   If namespace creation succeeds but the bind tree cannot be built,
   trusted tool runs can keep the network, PID, IPC, fresh-proc, Landlock,
   seccomp, and rlimit layers through the mountless backend. Untrusted runs
   require the existing `RAPTOR_ALLOW_DEGRADED_UNTRUSTED=1` opt-in.
6. **Landlock + seccomp-bpf + rlimits** -- always applied when
   available, even when namespaces fall back.

Missing layers are reported. Untrusted runs proceed with fewer protections
only when the chosen containment floor or explicit consent permits that
posture; otherwise they fail closed.

**Inherited descriptors:** Linux targets and audit tracers close all ambient
descriptors before exec, retaining only standard streams and explicitly
selected capabilities. The sweep covers existing descriptors above lowered
file limits and does not require the target to read `/proc`. If the kernel
range-close operation is unavailable, it enumerates actual open descriptors;
if neither method is available, startup refuses rather than leaking them.

**Sandbox-root cleanup:** The unrestricted parent uses descriptor-based
recursive deletion so a confined sibling cannot redirect cleanup through a
swapped directory symlink. If safe recursive deletion is unavailable, it
leaves non-empty stubs behind rather than traversing them by pathname.

**Landlock is fail-closed.** If installing the Landlock ruleset fails
in the child (kernel drift, ABI mismatch), the run never continues
unsandboxed. On the mount-ns spawn lane the failure reports through
the setup-status pipe and the parent raises a typed
`SandboxSetupError` (`setup_category` `"L"`) naming the failing step —
attributable, and unspoofable by a target that happens to exit 126.
On the preexec lane, where raising is not fork-safe, the child exits
126; the parent sees the non-zero return code plus a
`sandbox: Landlock ...` line on stderr explaining which step failed.

**Untrusted runs refuse to degrade silently.** On Linux hosts without
unprivileged user namespaces, untrusted execution fails closed with a
`SandboxSetupError` naming the host fix. Setting
`RAPTOR_ALLOW_DEGRADED_UNTRUSTED=1` is the explicit operator acceptance
of Landlock/seccomp-only containment (see
[environment.md](environment.md)); every waived run warns that same-UID
`/proc` credential reads are not blocked in that mode.

---

## Containment floor

The sandbox enforces untrusted-execution requirements through a single
two-sided contract instead of per-lane checks. Execution lanes form a
total order of **containment tiers** per platform:

| Tier | Name | Lane | Delivers |
|---|---|---|---|
| `mount-ns` | Full | fork spawn backend | pivot_root bind tree, full namespace set, fresh procfs, Landlock, seccomp |
| `mountless-ns` | Shared file view | fork spawn backend, no bind tree | full namespace set, fresh procfs, Landlock, seccomp; host paths visible by name |
| `ns-only` | No file rules | fork spawn backend, Landlock-absent mode | full namespace set, fresh procfs, seccomp; no Landlock filesystem/TCP policy (kernels without Landlock, floor-consented only) |
| `landlock` | File rules only | plain subprocess | Landlock, seccomp, rlimits; host namespaces |
| `none` | No sandbox | plain subprocess | rlimits only |
| `seatbelt` | Full | macOS `sandbox-exec` | SBPL write/read scoping, network denial, process-info denial (macOS's top tier; never compared to Linux tiers) |

If a run on Linux gets less than Full, RAPTOR says so in one line that starts
with `Sandbox level:`. It names the level, what is given up and who allowed it.
A lower level is no way out beside a models config or one of RAPTOR's signing
keys: every sandboxed command then needs Full. Only
[switching the sandbox off](#disabling-the-sandbox) yourself goes further.

Each call resolves a **floor** once at entry: untrusted work
(`run_untrusted*` and every caller passing the `require_fresh_procfs`
contract) floors at `mount-ns` on Linux and `seatbelt` on macOS by
default; the consent chain below can move it; trusted calls have no
floor (`none`) and keep their existing enforceability refusals; the
operator's explicit `--sandbox none` / `--no-sandbox` /
`disabled=True` remains globally authoritative (floor `none`) — and
it must be your own choice, and exploits and fuzzing keep their floor (see
[Disabling the sandbox](#disabling-the-sandbox)).
Nothing consents untrusted work to a bare run implicitly.

### Consent surfaces

The untrusted floor is resolved from one precedence chain (highest
wins):

```
--sandbox-floor <tier>  >  /project set sandbox-floor <tier>
                        >  RAPTOR_ALLOW_DEGRADED_UNTRUSTED=1
                        >  WSL host-consent marker  >  default (refuse)
```

A [policy file](configuration.md#policy-file) with `minimum_sandbox = "full"`
sets all of these aside: the default then always applies.

* **`--sandbox-floor {mount-ns,mountless-ns,ns-only,landlock,none}`**
  — per-run consent, parsed only from entry-point argparse (same
  prompt-injection posture as `--sandbox`). It works in **both
  directions**: `--sandbox-floor landlock` accepts
  Landlock/seccomp-only containment for this run's untrusted work on
  a host without user namespaces; `--sandbox-floor mount-ns` pins the
  full contract, overriding a project setting or the env waiver. Each
  value consents **exactly its named tier and nothing lower** — a
  lane below the consented floor still refuses. `ns-only` is the
  consent for Landlock-less kernels (namespaces, fresh procfs and
  seccomp still enforced). The value `none` is **not** a consentable
  untrusted floor: it parses, but untrusted-class work under it
  refuses loudly, naming the authoritative `--sandbox none` /
  `--no-sandbox` surface — untrusted work never runs bare by consent.
  Nested RAPTOR workers inherit the flag on their command lines (the
  `/agentic` sandbox passthrough); no environment variable expresses
  it, so target code can neither observe nor influence the consent.
* **`/project set sandbox-floor <tier>`** — the standing project
  surface (registry-validated; `none` is refused at `set` time).
  Consumed once at run start like the trust markers, with the same
  one-target rule (the consent applies only when the run's target is
  the project's target) and a banner line whenever it affects a run.
  Dispatched workers re-read it through their run-pin bootstrap.
* **`RAPTOR_ALLOW_DEGRADED_UNTRUSTED=1`** — the legacy env var, kept
  indefinitely with a **frozen meaning**: untrusted floor :=
  `landlock` on Linux (it never reaches `none` there; on macOS it
  keeps its documented rlimits-only acceptance). All new consent
  semantics ship only on the explicit surfaces.
* **WSL host-consent marker** — a standing, host-scoped consent to
  exactly the `ns-only` tier for the one situation where that tier
  is the deliverable maximum: a WSL kernel without Landlock. Granted
  only through the TTY-gated `bin/raptor wsl-consent grant` ceremony
  and conditional at read time (inert off WSL, inert the moment the
  kernel gains Landlock, inert across a kernel-flavour change or on
  another machine, fail-closed on a corrupt record). Lowest
  precedence: it only ever replaces the default refusal — a floor
  any other surface chose, higher or lower, is never moved by it.
  Full semantics in [wsl.md](wsl.md).

#### Inside an agent session

Only you choose less protection, not an agent that works for you. Inside a
Claude Code or Codex session RAPTOR therefore refuses the following, and prints
the command for you to run in your own terminal:

* `--sandbox-floor` with a level below the one that applies without the flag;
* `/project set sandbox-floor` with a lower level, and `/project unset
  sandbox-floor` if the project would get less protection without the setting.
  Deleting or renaming such a project, or importing over it, is refused too;
* `--sandbox` with `network-only`, `target_run`, `frida` or `chromium`.
  RAPTOR's own commands for Frida and the browser still use their profiles;
* `--unsafe-attach` of `/frida` and `/binary`, which runs Frida without a sandbox, and a
  direct start of `python3 -m packages.frida.cli`, which does the same;
* `--allow-unsandboxed-chromium` of `/web`;
* `bin/raptor wsl-consent grant`.

Some settings are ignored there, with one line that says so, unless Claude Code or
Codex itself was started with them:

* `RAPTOR_ALLOW_DEGRADED_UNTRUSTED` and `RAPTOR_ALLOW_UNSANDBOXED_TOOLS`. On macOS
  RAPTOR cannot see what the front end was started with, so a session always
  ignores both. The same holds inside Codex's own sandbox;
* a project's lower `sandbox-floor`, if `RAPTOR_REGISTRY_HOME` or `HOME` point to
  another project folder than the one the session was started with.

Raising the level, or naming the one you have already chosen, works in a session.
So do `--sandbox debug`, `rr`, `full` and `strict`. Your own terminal and jobs
without a session are not affected. Claude Code's `!` prefix runs a command
inside the session, so it counts as the session.

This stops an agent from quietly choosing less protection. It is no wall against
a hostile agent with a free shell, which could start programs without RAPTOR.

When surfaces disagree, the explicit surface wins and a banner names
both sides and both values (e.g. a paranoid `--sandbox-floor
mount-ns` over a CI-wide env waiver refuses the degraded lanes and
says why). Floor refusals always carry the exact re-run remedies —
the flag spelling, the project spelling, and the env var — with the
honesty rule preserved: when an explicit surface pinned the floor,
the refusal says the env var will NOT relax it. In an unattended
session the refusal stands (fail closed); an interactive session may
offer the remedies as a structured choice, but never selects a floor
on the operator's behalf. The degraded-**network** acceptance is a
separate axis and stays env-var-only — a tier floor never consents
the network posture. The **seccomp-absence** acceptance is also
env-var-only in the lowering direction (no `--sandbox-floor` tier
waives a missing libseccomp — every tier's contract includes the
filter), and it is WITHDRAWN whenever an explicit surface pins a
floor: an operator who typed `--sandbox-floor mount-ns` gets the
full contract, filter included, even on a host where CI exported the
env waiver. Two reach notes: the project consumption is wired at the
run entry points and dispatch helpers that execute untrusted/target
code (`/agentic`, `/codeql`, `/fuzz`, their scanner and CodeQL-agent
workers, the `/audit` CLI, and the `/validate` helper); and the
construction-time Landlock-enforceability acceptance follows the
same chain for ALL calls (the env var's existing host-wide reach) —
an explicitly raised floor therefore also refuses that acceptance
for trusted policy-bearing calls on Landlock-less kernels.

Enforcement is two-sided: an entry-time check refuses
statically-knowable shapes up front with the full remedy text, and a
hard runtime assertion inside the **checked dispatch chokepoint** —
the only construct in the sandbox module that hands a command to an
executor — compares the lane's declared tier against the floor
immediately before invoking it. A demotion that would cross the floor
converts into a typed `SandboxFloorError` (a `SandboxSetupError`
subtype carrying `floor`/`achievable`/`setup_category`) chained to the
original backend failure. A future demotion lane routed through the
chokepoint therefore fails closed if it sits below the floor. Two
backstops guard the chokepoint itself: an AST executor gate in the
contract tests forbids in-module spawning outside it (bare
`subprocess.run`/`Popen`/`os.exec*` calls, module aliasing, and
direct spawn-callable imports all refuse), and a runtime dominance
stamp makes run()'s epilogue reject any result that did not pass
through the chokepoint — catching an executor added in another
module at its first use. In-process code that deliberately subverts
the module is outside the threat model — it is already the
orchestrator.

Every result stamps the posture: `sandbox_info["containment_tier"]`
(the tier the call actually ran at — per-call posture reductions such
as `skip_pid_ns`, which keeps the host procfs on both spawn lanes, cap
the stamp accordingly), `containment_floor`, and `floor_source`
(`default` / `flag` / `project` / `env` / `operator-disable`);
tracked runs merge the
weakest tier per run directory into `sandbox-summary.json`'s posture
record. When a consent surface lowers the floor, a one-line banner
names the surface, and every consented call that lands on a
reduced lane (`ns-only` or below) warns individually — naming the
host process table when the lane leaves it visible, or the missing
Landlock policy layer on the `ns-only` tier (which keeps a fresh
pid-ns procfs); the mountless fallback keeps its existing
once-per-process notice.

**What a floor refusal looks like at the verification seams.** The
attacker-payload executors — `/audit`'s dark-witness execution,
exploit execution (`--execute-exploits`), and the mitigation-profile
witness replay — map a floor refusal to a structured **unverifiable
environment** outcome instead of a hypothesis verdict: the finding's
record keeps its existing error-shaped vocabulary (a dark-verify
`verdict: "error"`, an execution outcome of `unknown`) and carries a
detail payload with `status: "unverifiable_environment"`, the required
`floor`, the `achievable` tier, and the operator `remedies`. The
semantics are record-then-raise: the refusal is host-deterministic, so
the first one records that verdict on the finding it was verifying,
prints one summary line (`1 execution(s) refused: environment cannot
meet the containment floor (mount-ns required, landlock achievable) —
remedies: ...`), and re-raises the typed error so the run fails loudly
rather than continuing to mint identical refusals. An unverifiable
environment is neither a confirmation nor a refutation — fix the host
(or consent to a lower floor) and re-run.

The refusal is also recorded at run level: whenever a floor refusal
fires for a call that has a run/audit directory, the sandbox appends
a `floor_refusal` record to the run's evidence stream, and
`sandbox-summary.json` then carries `total_floor_refusals`, the
structured `floor_refusals` records, and a `floor_refusal_line`
rendered in the same wording as the per-finding summary line — so a
run whose payload executions were refused is distinguishable from a
run that simply recorded nothing, even after the fact.

### Disabling the sandbox

You can run RAPTOR without its sandbox. Code from the scanned project can then
read, change or delete anything your account can, including your API keys, and
use the network. What it changes stays changed after the run. Do this only with
projects you trust, or in a throwaway container or virtual machine without real
keys.

There are often better ways:

- `--audit` keeps the sandbox on and logs what it would have blocked.
- `--sandbox-floor` accepts a named weaker level on a machine that cannot
  provide the full sandbox.
- `--sandbox-readable-path` and `--sandbox-tool-path` open a single folder.

**One command.** Add `--no-sandbox` (or `--sandbox none`) in your own terminal, a
script or a CI job:

```sh
python3 raptor.py scan --repo <path> --no-sandbox
```

RAPTOR prints a warning and runs, also when you have a `models.json`. In CI, keep
the secrets away from such a job, above all for pull requests from others.

**A whole session.** Start it with the option:

```sh
raptor --no-sandbox <path>
```

`/scan`, `/codeql`, `/agentic` and `/fuzz` then run without the sandbox until
the session ends. The next session has it again. A command that is given a sandbox
option of its own, such as `--sandbox full` or `--audit`, follows that option.
`--no-sandbox` cannot be combined with `--protect-install`.

On macOS this does not work while Claude Code's own sandbox is on: it hides from
RAPTOR how the session was started, so RAPTOR keeps its sandbox. Run the command
in your own terminal instead.

**Exploits and fuzzing** stay in the sandbox in both cases. Add
`--no-sandbox-for-exploits` to a command to run these without it too.

**Agents.** In Claude Code and Codex an agent cannot switch the sandbox off by
itself: in a session that was started normally, `--no-sandbox` is refused. This
stops an agent that was misled by text in a scanned project. It is no protection
against a hostile program that already runs freely under your account. Other
agents are not recognised; do not let them add the option.

No variable, project setting or settings file switches the sandbox off.

Runs without the sandbox are marked. `sandbox-summary.json` has
`cli_sandbox_disabled: true`, and `disable_consent` says where the choice came
from: `user` or `session`. `raptor-verified-outcomes` shows it above
its summary. RAPTOR's signing keys are readable during such a run, so its records
prove less than those of a sandboxed one.

---

## Profiles

Profiles bundle layer settings into a single name for CLI use:
`--sandbox <profile>` on any RAPTOR command that honours it. Some of them can
only be chosen [outside an agent session](#inside-an-agent-session).

| Profile | Network | Landlock | Seccomp | Notes |
|---|---|---|---|---|
| `full` | blocked | yes | full | The default. Warns and degrades if a host layer is missing (untrusted entry points excepted — see above). |
| `strict` | blocked | yes | full | Fail-closed version of `full`. For autonomous work where weaker isolation is not acceptable. Also requires mount namespaces when target/output isolation is requested. |
| `target_run` | **open** | yes | full | For harness-spawned target binaries that need a local listener (loopback TCP, Unix domain sockets). Paired processes (server + client) can share one isolated network namespace. |
| `debug` | blocked | yes | debug (permits ptrace) | For [crash analysis](crash-analysis.md) with GDB/LLDB. Target and debugger run in the same sandbox. Composes with `--audit`. |
| `rr` | blocked; private loopback only | yes | rr (ptrace and per-task counters) | Linux replay; requires private mount/PID/network namespaces and functional seccomp. General lower-floor consent cannot relax this requirement. |
| `frida` | **open** | yes | frida (AF_UNIX allowed) | For [Frida](frida.md) helper IPC. Netlink/packet/raw sockets stay blocked. |
| `chromium` | requested TCP ports | yes | chromium | Required browser containment. Read-only runtime, private HOME/scratch and fresh Linux mount/PID namespaces or macOS Seatbelt; no fallback to an unconfined browser. |
| `network-only` | blocked | off | none | Tools whose correctness needs unrestricted filesystem or syscalls. |
| `none` | open | off | none | Emergency escape hatch. Rlimits only. |

The dependency scan that `/agentic` starts by default keeps its sandbox under
`--sandbox none`, `--no-sandbox` and `--sandbox network-only`: it reads files
of the project but needs no wider access. One line at its start says so. Every
other profile applies to it as to the rest of the run.

Use `--sandbox strict` when a run should stop rather than quietly carry
on with less isolation. On macOS, the strict profile adds
probe-validated Seatbelt denies (cross-process signals, nvram, a
curated mach-lookup allowlist) on top of `full`.

Every generated macOS Seatbelt policy denies lookup and registration of known
host brokers for application launching, keychain access, preference writes,
filesystem events and distributed notifications. AppleEvent sends, preference
writes and notification posts remain denied even in audit mode. Debugger and
browser exceptions preserve their required capabilities without reopening
these broker channels. This is a targeted broker boundary, not a complete Mach
service allowlist for specialized profiles. Explicitly disabling the sandbox
still bypasses Seatbelt entirely.

**Read-denial recovery:** `--sandbox-readable-path PATH` (repeatable;
file or directory) extends the read allowlist of every read-restricting
sandbox in the run, and `--sandbox-tool-path DIR` (repeatable) makes an
operator-installed tool directory visible inside the sandbox
(read-only — pip `--user`, pyenv, `~/.cargo/bin`, `/usr/local`
installs). The loop: run with `--audit` to see what enforcement would
deny, read `suggested_fix` in `sandbox-summary.json`, then re-run with
the named path. Both flags loosen isolation — grant the narrowest path
that fixes the denial, never `$HOME` itself. Paths are validated at
parse time; the flags are rejected alongside `--sandbox none` /
`--no-sandbox` (no allowlist to extend).

**Shared memory:** System V shared memory is denied in every sandbox that
confines the filesystem. AFL++ needs it, so the AFL++ launches alone may use
new private segments (`shmget` with `IPC_PRIVATE`, `shmat`, `shmdt` and
`IPC_RMID`), and only in the namespace backend, whose child first proves that
it has its own IPC namespace. Other backends refuse the launch.

**Tool visibility:** the mount-namespace sandbox bind-mounts a fixed
set of system dirs; a tool installed anywhere else (`~/.local/bin/`,
`/opt/homebrew/bin/`) would be invisible (exit 127). The sandbox retries
through its namespace backend without the bind tree when a bind mount or
in-tree exec fails. This keeps the PID, user, IPC, and network namespaces,
fresh procfs, Landlock, seccomp, limits, and proxy bridge active. The result
reports `backend=landlock-pidns` and `mount_ns_active=false`; tracked runs also
write `posture.mountless_backend=true` in `sandbox-summary.json`. Callers can opt
tool directories in
(`--sandbox-tool-path`, or `tool_paths=` programmatically — with
`python_runtime_tool_paths()` auto-discovering the running Python's
runtime roots for Python tools). If the reduced namespace backend cannot
mount fresh procfs or apply Landlock, seccomp, or namespaces, the call fails
closed before the target executes. The fallback preserves the caller's read
policy. Host paths remain visible by name, including an `ENOENT` versus
`EACCES` filesystem-existence oracle. Landlock cannot block metadata changes
such as `chmod` outside the write allowlist. For read-restricted calls, every
mountless lane replaces the construction-time `/tmp` and `/dev/shm` write
grants with a private mode-`0700` scratch directory and points `TMPDIR`,
`TEMP`, and `TMP` at it. Explicit non-shared writable paths remain available.
Calls with
`restrict_reads=False` retain their historical writable baseline, which means
host `/tmp` and `/dev/shm` are writable when the bind tree is absent.
Untrusted runs therefore
require `RAPTOR_ALLOW_DEGRADED_UNTRUSTED=1`. On Landlock ABI below 3,
where `truncate()` outside the write allowlist is not controlled, the
mountless backend is not achievable for untrusted or read-restricted
work at all: an unwaived untrusted run is refused at its containment
floor, and a waived (or trusted read-restricted) run continues down the
demotion ladder to a lane its floor admits — a lane whose weaker,
documented contract the consent covers — instead of retrying a
mountless lane whose write policy the kernel cannot enforce.

Declaring a directory via `tool_paths` is also how `$HOME`-resident
toolchains stay runnable: the sandboxed child's environment scrub
drops every home-rooted `PATH` entry, EXCEPT entries that equal or sit
under a declared `tool_paths` dir (matched by both the literal and the
symlink-resolved spelling). Declare `~/.cargo/bin` and a rustup
toolchain resolves by name inside the sandbox; leave it undeclared and
the entry is scrubbed, so the exec fails with ENOENT (exit 127).

If a tool genuinely needs a config file from your real home, copy it
into the sandbox's fake home (`<output>/.home/`) before the run. Git is
the exception: internal git runs with global/system config disabled
unconditionally, no matter what is placed in the fake home. Parent-side
HOME/XDG directory creation and fake-HOME intake reads use pinned directory
descriptors. A sibling's directory-to-symlink swap cannot redirect those
operations onto outside host files; a symlinked intake root is refused.

---

## Egress proxy

An in-process HTTPS-CONNECT proxy lets a sandboxed tool reach a
specific set of hostnames while everything else stays blocked — used
when a tool needs one or two API endpoints (a Claude sub-agent,
a CodeQL pack download) but should not get open network.

- The child's `HTTPS_PROXY`/`http_proxy` point at a loopback port; the
  proxy rejects any `CONNECT` to a hostname not on the allowlist.
- Resolved IPs are screened — loopback, private, link-local, multicast,
  and reserved addresses are rejected even for allowlisted hostnames
  (DNS-rebinding defence).
- Enforcement is tiered, strongest available first: an empty network
  namespace where the proxy is the only reachable endpoint; a
  Landlock pin to the proxy's port plus a UDP block (closing DNS
  exfiltration) when namespaces are unavailable; environment variables
  alone as the last resort. Runs record which tier engaged.

### Binary inspection

Read-only binary inspection and the binary oracle treat ELF/DWARF parsing as
untrusted work, even though RAPTOR selects the tools. Their sandbox allows
reads of system runtime files, the binary's directory (including sibling debug
files), and declared tool runtime paths. HOME, working directory and temporary
files use disposable scratch; the input directory remains read-only.

Keep binaries in a dedicated directory. A binary directly in HOME or the shared
temporary base is refused because admitting its parent would expose unrelated
files. The usual sandbox floor and explicit consent settings apply. An isolation
refusal is reported as a sandbox error, rather than an empty analysis result.
For a toolchain installed outside standard locations, use `--sandbox-tool-path`
to declare any additional runtime directories it needs.

The interactive radare2 wrapper uses this policy too, preserving r2pipe's
stdin/stdout protocol while pinning HOME, temporary files and cwd to its
scratch directory. It resolves the selected `r2`/`radare2` before environment
sanitisation and declares its tool paths. The optional `R2_TARGET_DIR` hint
must match the resolved input's parent; it cannot widen the read grant.
An explicit `radare2home` launcher selects the wrapper even when r2pipe
ignores `R2PIPE_R2`; its control directory is outside writable parser scratch.
Sandbox floor refusals exit through the wrapper's existing error contract.

### SMT verification workers

SMT/Z3 verification helpers run under the shared untrusted sandbox floor,
with read-only RAPTOR code and installed dependencies, private HOME/TMP/cwd
and blocked networking. Requests carry source snippets and resolved vocabulary
data, never filesystem grants derived from a target path. User-site Python
hooks run only after confinement. Compound checks share the existing worker
rather than starting nested sandboxes.

Requests are capped at 4 MiB and replies at 1 MiB, with depth/node limits and
rejection of duplicate keys and nonfinite numbers. Anonymous result files and
bounded parent reads prevent stdout/stderr floods from filling parent memory;
worker file size is limited to 16 MiB. Each worker has a 2 GiB
address-space limit, a CPU budget matched to the requested timeout, and a wall
timeout (10 seconds by default). Linux enforces the address-space cap; macOS
provides process separation and wall/CPU limits with best-effort address-space
enforcement. Limits are per worker, not an aggregate host memory budget.
Worker crashes, timeouts and invalid replies return no solver result;
isolation refusals remain explicit errors. No bare subprocess fallback exists.

### ELF library inspection

Exploit-feasibility pwntools inspection runs in a disposable sandbox worker.
RAPTOR receives a bounded JSON record of architecture and mitigation facts;
worker crashes, timeouts and invalid replies fall back to sandboxed readelf.
Isolation refusals remain errors. The existing bounded stdlib ELF fallback
remains available for basic architecture detection.

The worker uses private HOME, cwd and temporary storage, read-only input/code
paths and the normal untrusted sandbox floor. Installed user-site Python
packages remain supported, with their startup hooks running only inside the
sandbox. PLT emulation is disabled; FORTIFY is inferred from imported function
names rather than depending on Unicorn memory reservations.

Input is capped at 512 MiB before the pwntools lane. Each worker has a 20-second
wall timeout, a 10-second CPU cap and a 2 GiB address-space cap; it cannot fork
after loading its dependencies. Linux enforces the address-space limit. macOS
provides process separation and wall/CPU limits, but its address-space limit is
best effort. These are per-worker limits, not an aggregate host memory budget.

### Gadget parser runtimes

ROPgadget and one_gadget use the same restricted inspection workspace and
untrusted sandbox floor as binutils. Python launcher dependencies are declared
without running the launcher. Ruby queries its own runtime inside the sandbox,
without the target directory or account configuration, before one_gadget runs.

User-installed gems remain usable through read-only grants for gem code,
specifications and extensions. A gem root can be anywhere: standard RubyGems
locations, conventional user directories and roots adjacent to the launcher are
discovered automatically. For a custom `GEM_HOME`, RVM installation or trusted
Bundler gem directory, declare the gem root with `--sandbox-tool-path /path/to/gems`.
Ambient `GEM_HOME`/`GEM_PATH`, `.gemrc` and target Bundler files do not widen the
sandbox. Unsupported launcher shims may also need explicit interpreter/runtime
paths; failures do not fall back to unrestricted execution.

### Request-line parser jail

The proxy never interprets a client's raw request-line bytes in its
own process. Those bytes come straight from sandboxed (potentially
compromised) code, so parsing them — the decode, the method split, the
host/port extraction — is delegated to a dedicated, long-lived worker
process that does nothing else. The proxy sends each raw line to the
worker and consumes only a small structured verdict, re-validating
every field (type, length, charset, range) before using it; a worker
that deviates from the protocol in any way is killed and respawned,
and the request that hit the deviation is refused.

The worker confines itself at startup, in layers:

- Every inherited file descriptor is closed except the single socket
  to the proxy; stdio is bound to `/dev/null`.
- Resource limits: a CPU budget that kills a runaway parse, an
  address-space cap, a file-descriptor cap, zero file writes, and
  zero forks.
- Landlock (when the kernel supports it): read-only access to its own
  code trees, no writes anywhere, no network.
- Requests carry unpredictable random ids, and the proxy checks for
  unsolicited buffered bytes before each send — a worker that
  pre-queues a forged verdict or volunteers data is killed rather
  than believed.

There is no inline-parse fallback. If no confined worker can be
spawned, the proxy refuses to start; if the worker becomes
unavailable mid-run, affected requests are answered `503` and
recorded as `parser_unavailable` events — the bytes are never parsed
in-process instead.

On kernels without Landlock the worker steps down to the remaining
layers (resource limits, descriptor hygiene, process isolation) and
says so loudly: a one-time warning at startup and a
`parser_jail_degraded` event in every registration's audit stream.
If Landlock is available but its policy fails to install, the worker
does not serve at all — that is a fault, not a degradation.

A worker that has read a request ends with the launch that sent it, and the
next request starts a new one. No worker at all is left while a signing key is
loaded for the first time after a launch. The worker can start no process and
open no socket. After a worker that could not give this up, ran without
Landlock, or could read the folder of the signing keys, no launch counts as
proven gone, and a signing key not yet in use is refused. The last case arises
when `XDG_DATA_HOME` lies inside the RAPTOR folder.

Method accounting is unaffected: the `requests_connect` /
`requests_non_connect` counters keep their historical meaning, fed by
a classification the worker returns with each verdict.

### Upstream proxy support

If `HTTPS_PROXY` is set in the parent environment (e.g. corporate
proxy), the RAPTOR proxy forwards its `CONNECT` tunnels through that
upstream, honouring `NO_PROXY`. This is transparent to callers. The
upstream handshake has one total budget (default 10 s) covering the TCP
connection, request write, status line and response headers; slow or
authenticated corporate proxies can widen it with
`RAPTOR_PROXY_UPSTREAM_HANDSHAKE_TIMEOUT_S` — the signal you need it is
`upstream_failed` events in `proxy-events.jsonl` on a proxy that is
otherwise working. A complete HTTP/1.0 or HTTP/1.1 200 response head is
required before the client receives success. Incomplete, malformed or
over-budget responses produce a 502 and an `upstream_failed` event.

If the proxy needs a login, put it in the address:

```sh
export HTTPS_PROXY=http://user:password@proxy.example:3128
```

Write special characters percent-encoded, for example `/` as `%2F` and `@` as
`%40`. RAPTOR sends the login to that proxy only (`Basic`, over the unencrypted
connection that an `http://` proxy address stands for). Sandboxed programs that
use RAPTOR's proxy or have no network do not get it. Proxies that ask for
Kerberos or NTLM need a local helper proxy.

### Connections of a run

Every run folder has an `egress-summary.json`:

- The counts at the top and `hosts` are connections that sandboxed programs
  asked for.
- `raptor` holds the connections of RAPTOR itself, such as model requests and
  downloads, by host: `connected`, `refused` and `failed`, and the bytes in both
  directions. `maybe_sandboxed` counts those that a sandboxed program could have
  made, because on macOS both use the same entry of the proxy.
- `subfolders` names the folders in the run folder that have records of their
  own. The counts at the top leave those out.
- `includes_earlier_runs` is there if you used the same `--out` folder for an
  earlier run: the numbers then count both. Use a new folder for a record of one
  run. A resumed run is still the same run.

If a record is damaged or was cut, `input_incomplete`, `unreadable_records` or
`not_listed` says so. Connections without RAPTOR's proxy are not in the summary:
a model on your own computer, hosts in `NO_PROXY`, and the requests of the
Claude Code or Codex session that you work in.

### Proxy events

Every CONNECT attempt is recorded and persisted to
`{events_output or output}/proxy-events.jsonl` (`events_output=` is the
parent-side override for callers whose `output=` is a throwaway
anonymous workspace):

```json
{
  "t": 12345.678,
  "caller": "claude-sub-agent",
  "host": "api.anthropic.com",
  "port": 443,
  "result": "allowed",
  "reason": null,
  "resolved_ip": "160.79.104.10",
  "bytes_c2u": 1234,
  "bytes_u2c": 5678,
  "duration": 0.412
}
```

Results: `allowed`, `denied_host`, `denied_resolved_ip`, `dns_failed`,
`upstream_failed`, `timed_out`, `bad_request`, `handler_error`, plus
`would_deny_host` in [audit mode](#audit-mode).

---

## LLM dispatcher response-scan jail

The credential-isolation dispatcher books spend-capped ("scoped")
token usage from the response bytes it relays — bytes sent by a
remote LLM backend and embedding model-authored text. Interpreting
them (SSE line splitting, JSON parsing, the truncation-recovery
scans) is delegated to a dedicated, long-lived worker process, the
same pattern as the [request-line parser
jail](#request-line-parser-jail): the dispatcher — the process
holding every provider API key — sends the bounded head/tail windows
it retained and consumes only a small structured usage verdict,
re-validating every field before the spend ledger sees it. A worker
that deviates from the protocol is killed and respawned; values an
honest worker could legitimately relay from a hostile upstream are
sanitised (model strings) or clamped (token counts) rather than
trusted. The worker self-confines exactly like the parser-jail
worker: descriptor hygiene, resource limits (CPU, address space,
zero writes, zero forks), and Landlock (read-only code trees, no
network) when the kernel supports it. Because scans recur for every
relayed response, the worker is also proactively recycled between
scans so its lifetime CPU budget never interrupts an honest run.

Unlike the parser jail, this jail degrades by HOST CAPABILITY —
never by input — through three tiers, announcing a step-down with
exactly one warning per process:

1. **Full jail** (`jail_landlock`) — process isolation, descriptor
   hygiene, sanitised environment, resource limits, Landlock.
2. **Jail without Landlock** (`jail_no_landlock`) — the kernel lacks
   Landlock: everything above minus the Landlock policy.
3. **In-process scan** (`in_process`) — the worker cannot run at all
   on this host (spawning keeps failing on a Landlock-incapable
   kernel): the scan runs in the dispatcher process via the same
   pure scan core, the pre-jail behaviour.

Every `child_token.spend` audit row records the serving tier in
`usage_scan_tier`.

On a kernel where Landlock IS available, an unspawnable or
unconfinable worker is a fault, not a degradation — the dispatcher
fails closed: scoped-token requests are refused `503` before any
upstream byte is spent, recorded as `usage_scan.unavailable` events
(relaying a spend-capped token's response unbooked would silently
disable the cap). Worker-token relays carry no scanner and are
unaffected, and the next scoped request retries the spawn under
backoff. The in-process tier is never used on a Landlock-capable
kernel, and never because a particular response crashed the worker:
a mid-scan worker death books that response as `scan_failed` — a $0
booking made loud with a warning and a `scan_failed` flag on the
spend row, mirroring the `unscanned_response` contract — and the
next scan is served by a fresh worker. The poison bytes are never
handed to an in-process parser.

---

## Audit and observe modes

### Audit mode

`--audit` (composed with any compatible profile) runs a workflow to
completion AND records what enforcement WOULD have blocked. It is the
soft-default fallback when `full` is too strict for a workload but you
want visibility into policy violations -- far better than
`--sandbox none`.

Audited layers: the egress-proxy hostname gate logs-and-allows (the
resolved-IP block stays enforcing), blocked syscalls are traced and
logged instead of denied — **except escape primitives** (ptrace family,
keyctl, bpf, userfaultfd, io_uring, tty-injection ioctls, and — on the
lane that blocks it — namespace creation), which stay hard-denied even
under audit — and file opens / network connects that
would have been blocked are logged with the offending path or address.

| Invocation | Effect |
|---|---|
| `--sandbox full` (default) | Full enforcement |
| `--sandbox full --audit` | Full layout, would-be-blocked events logged |
| `--sandbox full --audit --audit-verbose` | Logs EVERY traced syscall (strace-style) |
| `--sandbox debug --audit` | gdb-friendly seccomp + audit signal |
| `--sandbox network-only --audit` | Only the egress-proxy gate audits |
| `--sandbox none --audit` | **Error** -- incoherent (nothing to audit against) |
| `--audit-verbose` without `--audit` | **Error** |

Audit mode adds roughly 3.5x overhead versus plain `full` (per-syscall
tracing), so use it diagnostically, not as the standing default.

**Degradation when ptrace is unavailable** (Yama scope 3, container
`--cap-drop SYS_PTRACE`): network audit still works; syscall and
filesystem audit degrade to enforcement. The degradation is loud: a
WARNING plus a `sandbox-audit-degraded.json` marker (reason +
remediation) in the audit target.

### Observe mode

Observe mode is a superset of audit that additionally traces
stat-family syscalls, producing a profile of every path the binary
read or wrote and every network target it tried. Use it to derive a
read allowlist or an egress hostname allowlist from actual behaviour:

```bash
raptor-sandbox-observe -- /usr/bin/true           # human summary
raptor-sandbox-observe --json -- ./scan-target    # machine-readable profile
```

When a model configuration is present or a signing key is in use, the observed
program can read system folders, its own folder, the `--out` and `--target`
folders, and folders permitted for the session. See
[what sandboxed programs may read](security.md#what-sandboxed-programs-may-read).

The profile marks these limits with `reads_restricted`. A recorded path shows
an access attempt. If the sandbox denies the read, the program may behave
differently than it would with access to the file.

`raptor-run-sandboxed` runs without a prompt under the same rules. An operator
who approves arbitrary shell commands for the agent gives up these limits.

Programmatic consumers parse the observe log into an `ObserveProfile`
(`parse_observe_log`) with `paths_read`, `paths_written`, and
`connect_targets`; the profile can also be merged into a `/understand`
context map to corroborate static analysis with runtime evidence.

### Audit budget

`--audit-budget=N` (default 10000) caps records per run. Per-category
and per-PID sub-caps stop one chatty category or spamming subprocess
from squeezing everything else out, a token bucket lets long-running
workloads at low steady-state run indefinitely, and high-volume
categories keep emitting a sampled trickle after their cap so you can
see "still happening". Budget markers appear in the JSONL alongside
data records.

### Audit output

After a `--audit` run completes, inspect the run's output directory.
Three possible states:

**1. Audit ran and recorded events** -- `sandbox-summary.json` is
present. Each entry includes `audit: true`:

```json
{
  "run_dir": "/path/to/run",
  "generated_at": "2026-04-27T15:00:00Z",
  "total_denials": 2,
  "by_type": {"network": 1, "seccomp": 1},
  "denials": [
    {"ts": "...", "cmd": "...", "returncode": 0, "type": "network",
     "host": "evil.example.com", "port": 443, "audit": true,
     "suggested_fix": "audit: outbound network to `evil.example.com` would be blocked under `--sandbox full`"}
  ]
}
```

**2. Audit ran, no enforcement events** -- no `sandbox-summary.json`
and no degraded marker. The workflow ran and nothing would have been
blocked. (This is success.)

**3. Audit was requested but did not actually run** --
`sandbox-audit-degraded.json` is present. Follow the `instructions`
field and rerun.

---

## Binary calibration

Hardcoded sandbox allowlists drift: a provider adds an endpoint, an
operator points pip at a corporate index, CodeQL pulls packs from a
GHE host. The calibration tool runs a binary once under a permissive
observed policy and caches the paths and hosts it actually touched
(keyed on the binary's hash, under `~/.cache/raptor/sandbox-profiles/`),
so allowlists can follow reality instead of hardcoded guesses:

```bash
libexec/raptor-sandbox-calibrate --bin <binary> [--json | --show | --force | --clear | --clear-all]
```

Calibration is a portability / drift-detection tool, NOT a security
feature: by the time behaviour is observed, the binary has already
executed once. The programmatic API (`calibrate_binary`,
`load_or_calibrate`, `clear_cache`) lives in `core.sandbox.calibrate`.

A new calibration is refused (exit code 3) beside a models config or signing
key, because the probed program could read any file, API keys included. Saved
profiles and the built-in host lists stay in use. To allow another host,
list it in `sca-proxy-hosts.json` or `codeql-proxy-hosts.json` in
`~/.config/raptor` together with the built-in hosts you still need: the file
replaces the built-in list. To calibrate, use an account or machine without a
models config and signing keys.

---

## Observability

Each sandboxed result carries a `sandbox_info` record: termination
reason (`crashed`, `signal`), sanitizer detection, enforcement events,
proxy events, and degradation stamps (`audit_engaged`,
`mount_ns_degraded`, `proxy_enforcement`, `degraded_net_deny`) that
tell you exactly which isolation tier a run actually got.

`degraded_net_deny` means one specific thing: the per-call Landlock
TCP-connect deny-all engaged because no namespace backend could
deliver the requested network block. On seccomp-enabled profiles
(`full`, `strict`, `debug`), this fallback also engages a seccomp
filter blocking IPv4/IPv6 UDP socket creation, including DNS to the
host's recursive resolver. The same requirement applies after a
runtime namespace failure and during audit execution; audit does not
relax the UDP deny. If the profile expects seccomp but libseccomp is
unavailable, construction refuses with `SandboxSetupError` — the
Landlock-only fallback cannot close the UDP egress path without it.

A seccomp-less profile such as `network-only` can enforce the network
block through a working network namespace. If that namespace is
unavailable, the TCP-only fallback is refused: selecting a profile does
not accept open UDP egress on behalf of a caller requesting a network
block. This also applies after a runtime namespace failure.

To resolve the refusal, enable network namespaces, or select a
seccomp-enabled profile with working libseccomp. Callers that explicitly
accept open networking on the fallback can pass
`degraded_net_deny=False`. A containment-floor waiver does not waive the
required UDP filter.

Trusted tool execution (`run_trusted()`, profile `none`) is never
affected — those profiles do not request network blocking.

Its ABSENCE on a proxied run
that resolved to the tier-2 `landlock_tcp` lane is a named contract,
not an oversight — on that lane the proxy port allowlist is the live
network policy and no deny-all engages, so read
`proxy_enforcement` (`"landlock_tcp"` there) for the delivered
network posture rather than inferring anything from the missing
deny stamp.

### Per-run denial summary

For commands that go through the run lifecycle (everything driven by
`/scan`, `/agentic`, `/codeql`, `/validate`, `/understand`, `/fuzz`),
every sandbox enforcement event seen during the run is aggregated into
`{run_dir}/sandbox-summary.json` at run-end. `suggested_fix` references
only the operator-facing CLI flags.

**Recovery from non-clean exits.** If a run dies before its lifecycle
hook fires:

1. **Automatic** -- the next time the same session re-runs the same
   command type, the abandoned run is marked failed and its summary is
   finalised through the standard path.

2. **Manual**:

   ```bash
   # Single run.
   libexec/raptor-sandbox-summary <run_dir>

   # All stranded runs under a project dir.
   libexec/raptor-sandbox-summary --sweep <project_dir>
   ```

If finalisation cannot open/read the claimed denial log or persist its
summary, the warning names a retained `.sandbox-denials.jsonl.summarising.*`
file. It stays beside the original log (normally under `.audit/`; older
runs may use the run root). Each attempt uses a distinct name so later
failures cannot overwrite earlier snapshots. Successful finalisation
removes its snapshot after writing the summary. Retained snapshots are
for inspection and manual recovery; the summary command and sweep do
not replay them or replace newer evidence with them.

### Sandbox triage and live escalation

On every terminal-state transition the lifecycle also runs a
rules-based classifier over the run's sandbox telemetry and writes
`{run_dir}/sandbox-triage.json`: a clean / notable / suspicious verdict
distinguishing escape / recon / credential-theft signatures from
ordinary "tool needed something the profile didn't allow" denial
noise. Pure and offline — no LLM call, no network, no cost.

| Signal | Severity | Meaning |
|--------|----------|---------|
| `escape_primitive_denied` | high | denial matched the escape-primitive syscall sets (ptrace, bpf, keyctl, io_uring, ...) |
| `escape_burst` | high | several escape-primitive denials inside a short time window — a scripted sweep |
| `hostile_syscall_argument` | high | denied syscall whose decoded arguments are themselves primitives (tty hijack ioctls, raw/packet sockets) |
| `telemetry_tampering` | high | a triage input failed provenance verification |
| `resolved_ip_screened` | high | a CONNECT resolved into a blocked IP range |
| `credential_path_touch` | high | denial paths matched credential signatures |
| `udp_posture_gap` | high | `block_network` was requested but the UDP block never engaged — an unmonitored UDP egress path (DNS exfiltration possible) |
| `dns_exfil_indicator` | high | many distinct subdomains resolved under one registrable parent domain — DNS-tunnelling shape |
| `host_recon_pattern` | medium | distinct denied hosts over threshold (default 5) |
| `host_retry_pattern` | medium | the same denied host retried repeatedly |
| `volume_anomaly` | medium | denial volume near the per-run cap |
| `provenance_unavailable` | medium | no usable telemetry-MAC key on the install — telemetry accepted at legacy confidence |
| `audit_capture_incomplete` | medium | audit collection could not confirm complete capture |
| `dns_exfil_unavailable` | medium | DNS-exfiltration grouping could not evaluate (Public Suffix List data missing/invalid, or invalid telemetry hostnames) |
| `seccomp_denied_unattributed` | low | non-audit run: a seccomp denial happened, syscall identity unknown |

The HIGH-severity signals also escalate LIVE to stderr the moment they
fire — escalate-only, no enforcement change, no auto-kill. Set
`RAPTOR_SANDBOX_LIVE_ESCALATION_DISABLED=1` to silence the live banners
(the post-hoc `sandbox-triage.json` is unaffected).

Because the run dir is writable by the sandboxed target while it runs,
every triage input the target could forge is stamped at write time with
an HMAC token; content failing verification is excluded and fires
`telemetry_tampering`. The token's strength depends on the run's
posture: the key lives outside the run directory, but only a mount
namespace or a `restrict_reads` read allowlist hides it from the child
— on a read-unrestricted run (the Landlock-only `full`/`target_run`
default) the target could read the key and mint valid tokens itself,
so triage records the posture and demotes token-verified telemetry to
legacy confidence on such runs (flagged in the report's caveats and
`inputs.mac_key_posture`).

Re-run triage by hand (stranded runs, scripted gates), optionally with
an LLM deeper-reasoning pass:

```bash
libexec/raptor-sandbox-triage <run_dir> [--json] [--deep]
# exit codes: 0 clean/no telemetry, 1 error, 2 usage, 3 notable, 4 suspicious
```

For CI admission, add `--require-evidence`. This returns exit code **1**
when evidence is missing, cannot be authenticated, or records incomplete
capture. Fully verified evidence retains the normal rules verdict and
exit code. Ordinary inspection still treats absent telemetry as no report;
`--require-evidence` cannot be combined with `--legacy`. Advisory `--deep`
analysis cannot make missing or incomplete evidence pass this gate.

`--deep` sends the provenance-verified triage report to the configured
default LLM, which judges each signal as attack attempt vs tool noise.
Advisory only: the rules verdict and exit code never change.

### Campaign triage

`raptor project correlate` correlates sandbox denial summaries across runs.
It verifies each summary's provenance and run binding, then recomputes
classification from its authenticated denial records. The editable `triage`
buckets embedded in a summary do not drive campaign results. Legacy, forged,
malformed, replayed, or known key-exposed summaries cannot supply trusted
signatures. Missing evidence, unavailable provenance, degraded audits, and
summaries reaching the denial cap remain explicit visibility gaps. Disabled
sandbox runs, containment-floor refusals, sampling/budget markers, and
authenticated per-run provenance warnings also prevent negative evidence. Such gaps
set `integrity` to `degraded` and impose at least `elevated` campaign severity;
that floor identifies uncertainty, not proof of an attack.

Campaign output uses `schema_version: 2`. Each target has:

- `signatures`: individual category/label identities, keyed by a stable hash of
  the complete label. Identity precedes display truncation and example caps;
  path case, internal whitespace, and distinct command tails remain distinct.
- `categories`: separate category rollups, retaining category counts/examples.
  Consumers of the old category-keyed `signatures` should read `categories`.
- `runs_total`, `runs_with_triage`, and `runs_unknown`: all considered runs,
  runs with verified denial summaries, and runs without complete usable
  visibility. A verified but capped/degraded summary counts in both latter
  fields: its positive observations remain useful, its absences do not.
- `persistence`: the fraction of **all considered runs** observing a signature
  or category. `persistence_upper` also includes unknown absences. Missing
  telemetry therefore widens uncertainty instead of proving disappearance.
- `trend`: `new`, `stable`, `resolved`, or `unknown`, using up to three recent
  runs versus earlier runs. `new` and `resolved` require usable negative
  evidence in the comparison window; an unobserved window is `unknown`.
  `resolved` means absent from those observed summaries, not proven eliminated.

Repeated individual signatures can raise severity after at least four verified
runs; unrelated signatures sharing a category do not trigger that upgrade.
Run metadata supplies target grouping and timestamps (directory name breaks
ordering ties); the provenance claim applies to denial evidence, not to
cryptographic authentication of every metadata label. Correlation reads run
artifacts without rewriting them. If no telemetry evidence or surviving run
metadata indicating triage exists anywhere, it returns no campaign result;
complete erasure of both evidence and its surviving indicators cannot be
inferred from these files alone.

Whole-campaign correlation accepts at most 128 input run paths, 64 targets,
4,096 distinct target/signature pairs and 32,000 attributed denial events.
Repeated input paths still consume the path budget. On overflow, the result
has degraded integrity and `aggregation.complete=false`, with the limit
reason and no partial target trends. Severity retains known critical
observations and is at least elevated when evidence remains unexamined.
Split larger campaigns into deliberate review groups; an incomplete result
must not be interpreted as a clean campaign or resolved signatures.

Coverage remains bounded by the telemetry collected. In-kernel hard denials
can bypass tracer notification, so enforcement does not imply attribution of
every attempt. macOS containment likewise does not establish detection parity
with Linux. Campaign triage does not add automatic killing or LLM verdict
rewriting.

---

## Resource limits

Every sandboxed child gets rlimit caps alongside the isolation
layers. Defaults (override per limit in
`~/.config/raptor/sandbox.json`, or per call via `limits={...}`):

| Key | Default | rlimit | Notes |
|---|---|---|---|
| `memory_mb` | `0` (off) | `RLIMIT_AS` | Deliberately off: ASAN-instrumented targets reserve ~56 TiB of shadow VA and break under ANY finite cap, and `/validate` PoCs run ASAN through the untrusted entry points. Set a value only for workloads you know are ASAN-free; use cgroup `memory.max` for a real RAM bound. |
| `stack_mb` | `0` (inherit) | `RLIMIT_STACK` | Native per-thread hard stack ceiling in MiB; clamped to an inherited hard limit and, on macOS, a finite inherited soft limit. Semgrep requests 64 MiB if this key is absent. Explicit `0` retains inherited stack limits. Failure to apply a requested cap refuses execution. |
| `max_file_mb` | `~10240` (+ per-install jitter) | `RLIMIT_FSIZE` | Caps a single written file (10 GB accommodates debug builds and corpora). |
| `cpu_seconds` | `~3600` (+ jitter) | `RLIMIT_CPU` | Counts all threads of one process together; each new process starts at zero. Soft limit fires SIGXCPU 1s before the hard kill. Long multi-threaded tools and fuzzing campaigns (Semgrep, CodeQL, Joern, Ghidra, libFuzzer family, AFL++) get at least their time limit x available CPUs, so a **lower** value here does not apply to them; a higher value and `0` (off) do. |
| `nproc` | `~1024` (+ jitter) | `RLIMIT_NPROC` | Namespace paths count it against the ns-local uid (nobody = zero pre-existing processes). On the Landlock-only path (no user namespace) the same budget is applied as an absolute ceiling of current-same-uid-process-count + `nproc`, bounding fork bombs without counting the operator's unrelated work. The macOS seatbelt lane applies the same relative ceiling (count via `ps`; macOS `RLIMIT_NPROC` counts the user's processes host-wide), bounded by the kernel's silent `kern.maxprocperuid` clamp — macOS stores at most that value whatever is requested, so the lane requests the honoured number. |
| `nofile` | `~4096` (+ jitter) | `RLIMIT_NOFILE` | Bounds fd-exhaustion DoS; clamped to the inherited hard limit. `0` disables. |

Defaults carry a small deterministic per-install surplus (stable
within an install, different across installs) so the exact tuple is
not a published fingerprint; explicit operator overrides are used
verbatim.

Example `~/.config/raptor/sandbox.json`:

```json
{
    "memory_mb": 8192,
    "max_file_mb": 20480,
    "nofile": 8192
}
```

---

### Job-wide Linux cgroup budgets

Untrusted entry points accept `job_budget={...}` and also read a standing
`job_budget` object from the existing `~/.config/raptor/sandbox.json` file.
An explicit per-call object replaces the standing object. Trusted-tool calls
do not pick up standing job budgets. For example:

```json
{
  "memory_mb": 0,
  "job_budget": {
    "memory_max": 8589934592,
    "cpu_max": [100000, 100000],
    "pids_max": 1024,
    "required": true
  }
}
```

`memory_max` is a kernel-accounted aggregate memory byte ceiling; `cpu_max` is `[quota_us, period_us]`
for the job, not a total CPU-time allowance. `pids_max` bounds tasks in the
job. All requested values must be finite and positive. Existing rlimits remain
in place; no virtual-address-space cap is enabled by this feature, preserving
ASAN compatibility. No budgets are invented when no job policy is configured.

The operator must provide a writable delegated cgroup v2 subtree with the
requested controllers already enabled for children. RAPTOR tries the process's
current group and its existing systemd `user@UID.service` delegation, requiring
a user-owned writable parent with the requested controllers enabled for
children. `parent` can name another delegated absolute path under
`/sys/fs/cgroup`. The invoking process must also have permission to move its
own children into that delegation. RAPTOR creates only its own leaf, never changes parent
controller settings, and does not require or obtain broad privileges.

The initial implementation requires the full Linux mount/PID namespace lane.
It hides the watcher, masks `/sys/fs/cgroup`, and refuses declared path or
descriptor grants that would hand back writable cgroup controls. It installs
and reads back controls while the leaf is empty, attaches the trusted setup
child before the payload's launch gate opens, and keeps descendants in that
job. A separate trusted watcher remains outside the job: normal completion,
timeout, setup failure or owner death stops the whole leaf and waits for its
population to reach zero. Usage counters are read before removal. A bounded signed cleanup receipt is
appended through a parent-opened evidence descriptor, including after owner
death; missing or unverifiable receipts remain a visibility gap. Kernel tasks
that cannot be reaped within the bounded cleanup period produce a visible
cleanup failure, rather than a claim that the job stopped.

Budgets are required by default. Missing delegation/controllers, an unsupported
lane or failed admission refuses before payload execution. `required: false`
explicitly permits an unavailable budget to use rlimits alone, with a warning
and an `unavailable` record. A prepared job may not silently follow a later
weaker fallback, even when originally optional. Mountless and PID-namespace
bypass lanes cannot claim this first version of required job containment. macOS has no cgroup
backend. I/O controller budgets are not part of this first version.

Each result's `sandbox_info.job_budget` records requested and effective values,
admission status, usage, and verified cleanup. Failed admission or cleanup
carries the same record on `JobBudgetError`; execution exceptions such as
`TimeoutExpired` also retain `job_budget` after cleanup. Required budgets do not lower any
filesystem, network or containment-floor requirement.

### Per-run activity report

Run finalisation writes three private artifacts:

- `sandbox-activity.jsonl`: bounded normalised events with source, timestamp,
  process when known, action, resource and outcome;
- `sandbox-activity-summary.json`: counts, coverage gaps, a digest of the event
  stream and provenance token;
- `sandbox-activity.txt`: a readable activity and coverage summary.

The report joins parent-owned process completion and job-budget receipts with
verified denial and proxy evidence. Protected observe records add individual path and connection attempts when
observation engaged, preserving source timestamps and PIDs where present.
The existing profile parser supplies provenance and capture-quality checks;
an attempted open is not proof that a file was read. Missing timestamps, PIDs
and operation outcomes remain unknown. Event sequence is ingestion
order, not a fabricated global timeline. Unauthenticated input is excluded
with a coverage warning. New proxy activity signatures also bind timing,
ports and byte counts; legacy records retain their verified destination and
decision while unsigned details remain unknown. Informational allowed policy
records need their separate activity signature. A known key-exposed run cannot claim verified parent
provenance; verification requires an independently known key-hiding posture.

Coverage distinguishes disabled, degraded, truncated and unavailable inputs.
An empty event list never proves that no activity occurred. Collection is
bounded to 4096 events and 2 MiB of normalised event content per run; reaching a
bound is disclosed. Files are written with mode `0600`; displayed fields are
bounded, terminal-sanitised and secret-redacted. Paths and destinations remain
sensitive evidence and should be shared deliberately.

HTTPS reporting covers CONNECT destinations and tunnel decisions/bytes, not
encrypted HTTP methods or paths. DNS reporting covers proxy resolution, not a
complete DNS query log. This version adds neither TLS interception nor a DNS
listener. `/scorecard` remains about model reliability.

## When the sandbox cannot engage

`SandboxSetupError` is raised when sandbox isolation could not engage
for a run. It deliberately propagates past broad exception handlers
that would otherwise swallow the failure and produce a false "0
findings" result. CLI subprocesses print the actionable message and
exit with code **3**; the error carries the kernel diagnostic and the
operator's next step.

Policy: RAPTOR does NOT auto-degrade to weaker isolation when the
requested profile cannot engage. The operator resolves it explicitly
(e.g. `--sandbox network-only`).

### OS-capability degradation map

Sandbox behaviours — and the test families that exercise them — key on
truthful runtime probes, not on binary presence alone. When a
capability is genuinely absent the affected behaviour degrades by
design and the corresponding tests skip with the missing capability
named (never error); everywhere the capability exists they run
unchanged.

| OS capability | Sandbox behaviour it gates | Tests |
|---|---|---|
| Unprivileged user namespaces, incl. the staged second pid-ns unshare | namespace backend selection (network/PID/IPC isolation) | `requires_userns` families |
| — when user namespaces are absent entirely, the sandbox runs in the **Landlock-only posture**. Still enforced: the Landlock read/write allowlists (`restrict_reads` included), the seccomp policy, rlimits, a private per-run scratch directory replacing the blanket `/tmp` + `/dev/shm` grants, and the degraded TCP-connect deny (Landlock ABI v4+). Also still enforced: Landlock's ptrace scoping — the sandboxed process **cannot read `/proc/<pid>/environ` or `/proc/<pid>/mem` of any process outside its sandbox domain**, on any Yama `ptrace_scope` setting (the Landlock domain gates the kernel's ptrace-mode access checks those files require). NOT enforced: no PID/network/IPC namespaces and no UID remapping — host processes stay **visible** in `/proc` (enumeration, and world-readable entries such as `cmdline`/`stat`/`status` are readable), and filesystem metadata operations (rename/delete within allowed dirs) are unrestricted | host-pid environ tests skip with the posture named; the Landlock-only environ pin asserts the domain-scoped denial against the live kernel, with an unsandboxed same-UID control read proving the denial comes from the sandbox, not from host configuration |
| `unshare(CLONE_NEWNS)` + `mount(2)` in an owned userns, plus `newuidmap`/`newgidmap` | mount-ns tier: bind tree, fresh `/tmp`, read-only root | `requires_mount` families |
| Landlock (ABI v4+ for the degraded TCP-connect deny) | filesystem confinement; network deny fallback | `requires_landlock` families |
| subuid/subgid-range id-maps — impossible inside an unprivileged NESTED user namespace (rootless container, namespaced test runner): the range is unmapped in the writer's namespace, so the kernel refuses the write regardless of `/etc/subuid` or the setuid helpers | rootfs (image) mode's range map; setup fails closed, and the error names the nested-userns cause when detected | rootfs E2E family probes the exact `newuidmap` invocation up front and skips with the reason |
| A FOREIGN (root-owned) init user namespace — absent when pid 1 is the runner's own init inside a nested userns | none (refusal-test posture only) | foreign-namespace refusal tests (pytest and the C harness pid-1 case) skip when pid 1's userns is self-owned |
| A promptly-reaping init for re-parented orphans — a pid-namespace init that never `wait()`s keeps killed orphans visible as zombies | none (process-teardown observability only) | kill/reap tests read `/proc/<pid>/stat` state, so dead-but-unreaped counts as killed (hermetic — no skip) |

---

## Supervised process trees (not a sandbox)

RAPTOR sometimes needs a long-running helper -- an analysis server, a
JVM, a tool daemon -- that must reliably disappear when it is stopped
or when the RAPTOR process that owns it dies, taking every descendant
it spawned with it. `core.sandbox.supervised.spawn_supervised()` is
that primitive: a teardown domain, **not a security boundary**.

A supervised tree gets **no confinement of any kind** -- no Landlock,
no seccomp, no filesystem or network policy. The helper runs with the
caller's full ambient authority. Anything untrusted belongs under the
sandbox profiles above, never under supervision alone.

Two tiers, selected automatically:

- **pidns** -- the tree runs in its own PID namespace with a minimal
  init process. Stopping the tree, or the owner's death (in `kill`
  mode), collapses the namespace: the kernel itself guarantees no
  descendant survives, including double-forked daemons. Optionally a
  private network namespace (loopback only) can be added. Namespace
  setup writes the deny-setgroups sequence and identity uid/gid maps
  (`_ns_setup`), so the tree's effective uid is always mapped in its
  user namespace: workloads inside may themselves create nested
  namespaces where host policy allows -- an unmapped euid would make
  a nested `unshare(CLONE_NEWUSER)` fail with EPERM.
- **group** -- on hosts where unprivileged user namespaces are
  restricted, the same call degrades -- loudly (a logged warning
  names the refusal and the weaker teardown scope), never a crash --
  to a plain process group with parent-death kill: the exact posture
  RAPTOR tool spawns already had, so nothing gets worse. This tier's
  honest gap: a descendant that leaves the process group (setsid, a
  double-forked daemon) is invisible to group-scoped teardown and
  survives it. Callers that need the namespace guarantee pass
  `pid_ns="require"`, which refuses instead of degrading.

  The group tier's kill verification reads `/proc`, so it defends the
  evidence it reads: each scan holds one private fd on
  `/proc/self/mounts` (checked to really be procfs where `fstatfs` is
  available), which latches the kernel's mount-event signal for the
  whole scan window. Any mount-table change during the scan --
  including an overmount attached and detached entirely between the
  scan's own reads -- marks the scan occluded instead of trusted;
  churn-occluded scans are retried on a fresh fd a bounded number of
  times (declared-state and failed-read occlusion is never retried),
  after which the calling verification paths refuse loudly. This
  NARROWS the `/proc`-masking channel, it does not close it: a
  hidepid-class superblock flip made from a sibling mount namespace
  does not fire the mount-event signal (a persisting flip is still
  declared by the scan's ordinary reads, and the channel is bounded
  to cross-uid group members); fully forged `/proc` content served
  through an undetected mask remains out of scope for a `/proc`-based
  proof. The death corroboration's per-member `/proc/<pid>/task`
  reads run inside the same latched window -- after the membership
  walk, before the scan's second declaration read and its verdict
  poll -- and their verdict travels on the scan result, so no
  verification path re-reads `/proc` after the scan's fd closed: a
  mount attached after the scan cannot forge the task-tree evidence a
  verify consumes (it can only affect the next scan, whose own latch
  and declaration reads cover it). On kernels without the mounts poll
  hook the signal simply never fires and the scan degrades to its
  two-declaration-read posture over the whole window, task reads
  included: a persisting mask is still declared, but a mask attached
  and detached entirely inside the window -- the task reads' span
  included -- goes undetected there. A co-resident able to churn
  mounts (for example via a setuid FUSE helper) can delay or force
  loud refusal of verification -- never a silent false verify on
  kernels with the mounts poll hook; without it that guarantee
  narrows by exactly the in-window attach-and-detach blindness just
  priced -- and kills themselves are never suppressed by occlusion.

Every spawn states its fate explicitly: `on_parent_death="kill"` ties
the tree's lifetime to the owning process; `"survive"` lets it outlive
the owner (for shared servers that later runs reattach to). Teardown
is verified, never assumed -- on the pidns tier a stop call returns
only once the kernel has proven the tree empty; on the group tier the
proof is scoped to the process group (see the gap above). On either
tier, a stop that cannot prove its claim reports an error and leaves
the handle retryable.

Because supervision is not a sandbox, it appears in none of the
profile or containment-floor tables above, and no consent surface
applies to it.

---

## Toolchain env for builds

Environment sanitisation deliberately strips language-specific vars
like `JAVA_HOME`, `GOROOT`, `DOTNET_ROOT`, `RUSTUP_HOME`. Build
subprocesses get those auto-resolved from filesystem layout at build
time instead — and only the build subprocess sees them.

If a build tool still fails with "JDK not found" or similar: install
the toolchain into a standard location for your distro.

---

## Host-fingerprint sanitisation

Opt-in (`sandbox(..., sanitise_host_fingerprint=True)`): the mount-ns
child bind-mounts canonical files over the host's identity surfaces
(`/proc/cpuinfo`, `/proc/version`, `/etc/os-release`,
`/etc/machine-id`, `/etc/hostname`, DMI vendor/product, UTS
nodename/domainname, CPU affinity) so a hostile target that
fingerprints its environment sees a boring Debian 12 cloud VM on
QEMU/KVM instead of analysis infrastructure. The `/etc/passwd` and
`/etc/group` tables are replaced with neutral stubs, so the operator's
username never reaches the target. Capability surfaces stay real (CPU
flags, kernel release, arch, mitigation sysctls) so exploit
feasibility analysis keeps working. The persona defaults to claiming
4 CPUs; pass `cpu_count=HOST_CPU_COUNT` to expose the real count for
parallelism-hungry targets.

The persona only exists on the full mount-ns lane. On a demoted
(Landlock-only) lane it cannot apply: by default the run proceeds with
a one-shot WARNING; with `require_sanitisation=True` it refuses
instead of degrading silently. Linux only — on macOS
`is_supported()` is False and callers soft-degrade with a warning.
Known residuals (direct `cpuid` execution, `AT_HWCAP`) are documented
in `core/sandbox/fingerprint.py`.

---

## Platform support

### Linux (full isolation)

All six layers are available: user namespace, network namespace, PID
namespace, IPC namespace, mount namespace, Landlock + seccomp-bpf +
rlimits. Each layer probes for kernel support independently at first
use.

Landlock coverage grows with kernel version: the TCP-connect allowlist
needs kernel 6.7+, truncation restriction 6.2+, device-ioctl deny
6.10+, and signal/abstract-socket scoping 6.12+. Missing pieces are
announced with a one-shot notice, never silently assumed.

### macOS (Seatbelt)

On Darwin, the sandbox routes through `sandbox-exec(1)` with an SBPL
profile. The same profiles, flags, egress proxy, audit budget, and
summary/triage output work identically. Platform limits: no PID or
mount namespaces (the read restriction is the substitute), process
caps are per-UID host-wide, syscall filtering is coarser, and host
fingerprint sanitisation is unavailable. Under `--sandbox debug`,
process-info denies are skipped so lldb/sample/dtrace can attach.

Under the hardened profiles, process-info and signals stay open to
processes inside the same sandbox instance (the PID-namespace
analogue), so parents can watch and reap their own children; host
processes and other sandbox runs stay unreachable. The mach-lookup
allowlist closes the keychain, so children get
`NIX_SSL_CERT_FILE=/etc/ssl/cert.pem` for file-based trust anchors
(Semgrep's OCaml TLS stack reads it). `(deny network*)` also denies
bind/listen, so RAPTOR's own dispatched children behind the egress
proxy (the SCA agent) route their HTTP clients through the parent
proxy instead of starting an in-child one.

---

## Host and network perimeter

RAPTOR's sandbox isolates individual subprocesses — it cannot secure
the host it runs on. The sandbox is one layer of defence in depth;
the layers below it are the operator's responsibility.

### Dedicated execution environment

Run RAPTOR inside a dedicated VM or container whose compromise does
not grant lateral movement to production systems, developer
workstations, or credential stores. Treat the analysis host as
disposable infrastructure.

### UID hygiene

The UID running the Claude Code session (and therefore RAPTOR) should
be an unprivileged, purpose-specific account:

- Not in `sudoers`, `wheel`, `docker`, `lxd`, `disk`, `adm`, or any
  group that grants privilege escalation or raw device access.
- No `NOPASSWD` sudo rules. No polkit authorisations.
- No access to host credentials (`~/.ssh`, `~/.aws`,
  `~/.config/gcloud`, `~/.kube`). The sandbox blocks reads from
  inside sandboxed children; the UID having no access in the first
  place closes the gap for unsandboxed processes in the same session.
- Home directory should contain only the analysis workspace — nothing
  else of value.

### Mandatory access control

Confine the session UID with SELinux or AppArmor:

- **SELinux:** a dedicated type (e.g. `raptor_t`) with a policy that
  denies network connect except to the egress proxy port, denies
  write to anything outside the workspace and `/tmp`, and denies
  transitions to privileged domains.
- **AppArmor:** a profile that achieves the same — deny network,
  restrict filesystem writes, deny capability acquisition and
  mount/ptrace.

MAC enforcement is orthogonal to RAPTOR's own Landlock/seccomp
filters and stacks with them. It catches anything that escapes the
process-level sandbox or runs outside it.

### Network egress controls

RAPTOR's egress proxy and seccomp UDP block operate inside the host.
A compromised process that escapes the sandbox can bypass both.
Network policy must be enforced at a layer the host cannot subvert:

- **Upstream HTTP proxy (recommended).** Set `HTTPS_PROXY` to a
  corporate or infrastructure proxy with a default-deny allowlist.
  RAPTOR's egress proxy honours `HTTPS_PROXY` and tunnels through it
  transparently. The upstream proxy becomes the network-level
  chokepoint — only explicitly allowed destinations are reachable,
  regardless of what happens on the analysis host.
- **Host firewall.** Apply iptables/nftables rules or a security
  group that drops all egress except to the upstream proxy (and SSH
  for operator access). Deny DNS directly from the host — force it
  through the proxy's resolver.
- **Network-layer enforcement.** The firewall or proxy should run on
  a device or system outside the analysis host itself. Rules applied
  only inside the host are bypassable by anything running as the
  same UID or as root.

### Kernel hardening

- Keep the kernel patched.
- Enable unprivileged user namespaces where possible — RAPTOR's
  strongest isolation tier (mount-ns + PID-ns + network-ns) requires
  them.
- Disable or restrict `bpf()`, `userfaultfd`, `io_uring` at the
  sysctl level. The sandbox's seccomp filter blocks these per-child,
  but a host-wide restriction covers processes outside the sandbox.

---

## Known limitations

- **Read restriction is strongest for untrusted runs.** The untrusted
  entry points default to the kernel-level read allowlist; other
  sandbox uses opt in. On Landlock-only hosts (Ubuntu 24.04 default)
  the read restriction is the load-bearing credential-exfiltration
  defence.
- **Orphan-leak potential.** If the RAPTOR parent dies with a hard
  SIGKILL, deeply nested grandchildren may survive briefly until the
  PID namespace reaps them (seconds in practice).
- **`io_uring` is hard-denied everywhere** — its file operations bypass
  syscall tracing, so it is blocked even in audit mode rather than left
  as an untraceable surface.
- **Audit mode is for operator workflows, not malware analysis** —
  code in an audited sandbox can detect tracing (TracerPid, timing).
- **Metadata operations are unrestricted in Landlock-only mode.**
  Landlock has no access right covering metadata-only syscalls, so a
  child can chmod/chown/setxattr/utimensat any same-UID file outside
  the writable allowlist (content reads/writes stay blocked). Seccomp
  cannot close this either — the target path lives behind a pointer
  argument that classic BPF cannot dereference. Mount-ns mode closes
  it (read-only binds refuse metadata writes with EROFS). Runs in
  this posture stamp `sandbox_info["landlock_metadata_ops_unrestricted"]`
  so downstream readers do not treat file modes/timestamps observed
  after such a run as trustworthy.

---

## Troubleshooting

### "Mount namespace unavailable" on Ubuntu 24.04

Ubuntu 24.04 ships with an AppArmor sysctl that blocks unprivileged
user-namespace mount operations. The sandbox still applies Landlock,
seccomp, network/PID/IPC namespaces, and rlimits -- but it cannot
provide read-only bind mounts for target/output or a fresh `/tmp`.

Both prerequisites must be met to enable mount-ns:

```bash
# 1. Allow unprivileged user namespaces (no reboot needed)
sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0

# 2. Install newuidmap/newgidmap (setuid-root helpers)
sudo apt install uidmap
```

If user, network, PID, and IPC namespaces are available but bind mounts
fail, the sandbox retains those namespaces and uses Landlock read/write
rules in place of the bind tree for trusted tool runs. Host paths remain
visible by name and metadata-only operations are outside Landlock's control.
Untrusted execution refuses both this tier and the namespace-less fallback.
Consent to the reduced containment only explicitly: `--sandbox-floor
landlock` (this run), `/project set sandbox-floor landlock` (standing
for the project), or `RAPTOR_ALLOW_DEGRADED_UNTRUSTED=1` (host-wide;
see [environment.md](environment.md)).

None of these consents applies beside a models config or one of RAPTOR's own
signing keys. RAPTOR creates such keys itself to protect its saved results, for example for a
CodeQL scan. Without a private mount namespace every sandboxed
command is then refused, because it could otherwise reach the keys. `scan`,
`codeql` and `agentic` say so before they start working.

Stock Docker denies these namespaces to unprivileged users. A container needs
all three of these options:

```bash
docker run -it \
  --security-opt seccomp=core/container/raptor-seccomp.json \
  --security-opt apparmor=unconfined \
  --security-opt systempaths=unconfined \
  ...
```

Docker reads the profile on the computer where you type `docker run`, not in the
container. The path above is the one in RAPTOR's folder. If you have only an
image, get the file first and give its new path:

```bash
curl -fLO https://raw.githubusercontent.com/gadievron/raptor/main/core/container/raptor-seccomp.json
```

The options apply to everything in the container, not only to RAPTOR.
`apparmor=unconfined` and `systempaths=unconfined` switch off Docker's AppArmor
profile and its protection of `/proc` and `/sys`. RAPTOR's own limits still
apply to each command that it runs in its sandbox.

`raptor-seccomp.json` is Docker's default system call filter with ten more
calls, each of which RAPTOR's sandbox needs:

| Calls | What RAPTOR does with them |
|---|---|
| `unshare` | gives a command its own namespaces |
| `mount`, `pivot_root`, `umount2` | build its view of the files and take the old one away |
| `open_tree`, `mount_setattr`, `move_mount` | carry folders that are mounted inside a tool's folder, read-only |
| `sethostname`, `setdomainname` | hide the names of the host |
| `pidfd_getfd` | check which Unix socket a command connects to |

With them any program in the container can create a user namespace. Inside it the
program has every privilege over what belongs to that namespace, and can mount
file systems or set up networks there. That gives it no more rights outside, but
it reaches parts of the kernel that are otherwise closed to it, and faults there
have been used to break out of containers. `pidfd_getfd` lets a program take open
files from another process that it may already debug. Everything else that Docker
blocks stays blocked. `seccomp=unconfined` works for RAPTOR too, but it switches
the filter off completely. Chromium's own sandbox needs calls that this profile
does not add.

The host must allow unprivileged user namespaces as well. On Ubuntu
24.04 the host's setting `kernel.apparmor_restrict_unprivileged_userns` is 1 by
default and can prevent them in a container too.

Beside a config or key, RAPTOR also has to run as an ordinary user. Many images
start as root; RAPTOR's own image does not. Choose a user with `--user`, and
give it a home folder that belongs to it, for example one on the host:

```bash
mkdir -p raptor-home
docker run -it \
  --user "$(id -u):$(id -g)" \
  -v "$PWD/raptor-home:/home/me" -e HOME=/home/me \
  ...
```

A home folder below `/tmp` is not enough: `/tmp` belongs to root, so RAPTOR does
not keep its signing keys there and leaves its records unsigned.

Podman documents `seccomp=unconfined`, `apparmor=unconfined` and `unmask=ALL` for
`--security-opt`, which switch off the same kinds of limits. RAPTOR has not been
tried with them. If you cannot start the container with them, for example under
Distrobox, or RAPTOR still refuses, run it on the host or in a virtual machine.

Beside a config or key, a sandboxed command also gets no socket and no file on a
network share as its input or output. If RAPTOR names its input, start it with
`< /dev/null`.

Container runtimes also mount files into `/etc` (`hosts`, `hostname`,
`resolv.conf`). Beside a config a program then gets a read-only copy of `/etc`.
The copy holds only files and folders that every user may read. The config and
the signing keys are private, so they are never in it. These are left out:

- files that only root or one group may read, without a message;
- the templates in `/etc/skel`, without a message;
- each folder that is mounted into `/etc` separately, and each mounted file that
  is private, deleted, special, or not on a local filesystem. RAPTOR names them
  in a warning, unless the mount only shows the folder's own content again.

If `/etc/ssl` is mounted separately, the program finds no certificates there,
and HTTPS inside it can fail.

An older version of a config that every user could once read is still copied if
it is mounted into `/etc` as a single file. Remove such a mount. The same holds
for a folder with an old copy that is mounted into `/usr` or a readable path.

If `/etc` holds more than 8192 entries or 64 MB, or copying takes longer than 60
seconds, the command is refused and the message names the limits. There is no
partial copy.

Any other folder that a program needs, such as `/usr`, has no such copy. If it
has mounts inside it that cannot be proven safe, the command is refused, and the
message gives the reason. See
[installation protection](installation-protection.md#beside-a-models-config)
for the conditions.

### A target binary fails with EACCES reading `/home/<user>/...`

Tools that hardcode absolute paths under `/home/<user>/` (not `$HOME`)
hit the read restriction even with the fake home. Add the specific
path with `--sandbox-readable-path`, or pre-populate the fake home and
let the tool resolve via `$HOME`.

### Shell scripts fail on `>/dev/null 2>&1`

`/dev/null` writes are permitted by a narrow Landlock rule. If you see
EACCES on `/dev/null`, check for a custom readable/writable path
override that displaced the curated `/dev` grants.

### Rust `cargo build` fails at the linker stage

Rust's `std::process::Command` uses `socketpair(AF_UNIX, ...)`
internally; the sandbox permits this explicitly. If you see EPERM on
`socketpair` itself, check for a custom seccomp override.

### EPERM creating unix sockets inside the sandbox

`socket(AF_UNIX)` is permitted only on the full mount-namespace lane
(a fresh tmpfs masks the host's pathname sockets and abstract sockets
are namespace-scoped there). A call the sandbox demotes to a weaker
lane — the command resolves outside the mount bind tree, a previous
exec failure was cached for that binary, or a namespace failed at
runtime — runs under a seccomp policy that denies unix-socket
*creation* unconditionally, so the same tool can see EPERM on one
invocation and not the next. Tools that host a socket server inside
the sandbox should be handed an inherited, already-connected
`socketpair` half instead of creating their own listener (inherited
descriptors are admitted; creation is what the policy blocks). The
persistent Ghidra decompile server does this automatically: a boot
that dies at socket setup with EPERM is retried once on its
inherited-socketpair transport and the run continues.

### CodeQL "Failed to download pack"

The egress proxy allowlist needs the full set of GHCR hosts:
`ghcr.io`, `codeload.github.com`, `objects.githubusercontent.com`,
`pkg-containers.githubusercontent.com`.

---

## Namespace supervision outside the sandbox

The sandbox is not RAPTOR's only namespace user. The Joern analysis
server boots inside its own private network namespace (its TCP port
and per-boot credential are reachable only through a unix socket the
forwarder owns), and on hosts that allow it the same single unshare
call also creates a pid namespace: the forwarder then supervises the
whole server tree, so one verified kill of one process tears down the
JVM and every helper with kernel-guaranteed delivery instead of
process-group enumeration.

This is process-tree containment, not the security sandbox this document
describes. The confinement of the Joern server comes from a separate guard
(`packages/joern/worker_guard.py`): Landlock and seccomp on Linux, Seatbelt on
macOS. The server reads the system folders, the Joern and Java installations
and its private copy of the graph, and writes only its private workspace. The
`--help` and `--version` probes run under the same guard.

Joern's one-shot programs (graph build, single query, slice, binary graph) do
run in the sandbox of this document, with the network blocked and reads
restricted to the installation and their input. So they also work beside a
models config. The exception is C#: its .NET helper needs `/proc`, which such a
launch cannot read, so there is no Joern graph for C# targets there. That
counts as a failed build, in the report too: C# was not swept, which is not
the same as "no flows".

Install Joern (and a private Java) in a folder of its own. A launcher that lies
directly in your home folder, or above it, is left out with a warning, because
its folder would open all of home; Joern then does not start. The server also
refuses to start when any folder it would read leads to the models config or to
the signing keys.

If Joern cannot be executed, `/audit` continues without it and the report says
so. If isolation itself cannot engage, `/audit` stops with exit code 3.

Capability degradation is automatic and visible, never fatal: the
kernel is probed before the tier engages (the verdict is cached for
the process's lifetime and re-probed only after a runtime refusal);
a pid-namespace refusal (common under
the same AppArmor userns gating covered in
[Troubleshooting](#troubleshooting)) degrades that server to
process-group supervision; and every boot logs one posture line
(`Joern server supervision tier: pidns` or `group`) naming the tier
actually achieved — plus the refusal reason when a runtime refusal
forced the degrade.

---

## Related documentation

- [Commands reference](commands.md) -- CLI flags (`--sandbox`,
  `--audit`, `--audit-verbose`, `--audit-budget`).
- [Security model](security.md) -- how the sandbox fits RAPTOR's own
  threat model.
- [Fuzzing](fuzzing.md) -- fuzz target execution under sandbox
  isolation.
- [Frida](frida.md) -- Frida instrumentation using the `frida` profile.
- [Crash analysis](crash-analysis.md) -- GDB under `debug` and rr replay under `rr`
  profile.

The module docstring in `core/sandbox/__init__.py` carries the current
threat-model statement -- what the sandbox does and does not protect
against.


### Browser containment

Web scans with `--browser` run Playwright's Node driver and its Chromium process
tree inside the `chromium` profile. Only installed runtime resources and private
scratch are admitted. The driver receives a small environment without account
credentials, trust markers or user Node startup options. Screenshots are returned
through Playwright to the parent. The driver has a five-minute wall timeout,
a 128 MiB per-file limit and a 120-second CPU limit; virtual address space is
uncapped because V8 reserves large address ranges.

Chromium's own sandbox defaults on. RAPTOR checks the actual browser command line
and refuses runtime flags that disable it. If either required layer cannot start,
browser checks are unavailable; other web checks can continue and the scan result
records the coverage gap. There is no automatic retry without protection.
`--allow-unsandboxed-chromium` explicitly waives only Chromium's inner sandbox.
The waiver is logged and recorded in `browser_isolation` in the JSON result;
RAPTOR's outer confinement remains required.

The Linux profile maps the operator to a nonzero namespace UID, with no new host
identity or privileges. It permits Chromium's nested user/PID/network namespace
creation and shared-memory memfds. Mount/IPC/UTS/cgroup/time namespace creation,
setns, clone3, ptrace, perf counters and `execveat(AT_EMPTY_PATH)` remain restricted.
The memfd/JIT support means this profile does not enforce W^X or forbid all
fileless execution. Nested
namespace rules and Landlock restrictions are inherited. Chromium must write
namespace ID maps for newly created children, so the profile admits writes to its
fresh PID-namespace procfs; global proc control subtrees are remounted read-only
before execution. The private init waiter is made non-dumpable before the target
fork so its memory and descriptor interfaces remain protected. This allowance
is forbidden on fallback, host-procfs and image
rootfs lanes. Normal profiles retain their existing namespace and memfd denies.

TCP connections are restricted to the target and configured proxy ports. This is
a port restriction, not a destination-host firewall; DNS/UDP is not restricted by
the TCP allowlist. Existing HTTP and WebSocket origin gates remain active. Browser
runtime files, the kernel and Playwright's parent-side protocol parser remain
trusted components. Linux requires a non-root operator, Landlock ABI 4+, seccomp and usable mount/PID
namespaces; macOS requires Seatbelt. Native acceptance must run on each platform
before compatibility is claimed.


### Nested confinement in the Linux devcontainer

The devcontainer keeps a non-root runtime user, the ordinary Docker capability
set plus SYS_PTRACE, and Docker's PID/network/device isolation. It does not use
privileged mode or add SYS_ADMIN. Its runtime disables Docker's seccomp and
AppArmor profiles and procfs masking so RAPTOR can create nested mount/PID
namespaces and mount fresh procfs. This removes those outer-container controls
for the whole session, including ordinary shell commands; RAPTOR's per-child
policies apply only to commands dispatched through its sandbox wrappers.

When a setuid UID mapper is unusable inside a container, the single-ID backend
can ask the kernel to map the caller's own UID/GID directly, after denying
setgroups. It grants no subordinate ranges or other host identities. Rootfs
range mappings and the custom setgroups-preserving helper do not use this
alternative. A failed mapping or missing namespace capability still refuses
strict browser execution.

Browser scratch uses a short, private directory under `/tmp` (covered by the
abandoned-directory reaper), because session directory names can exceed the
pathname Unix-socket limit used by distro Chromium.
The browser driver keeps its disposable HOME and XDG state under its granted
work directory, rather than the staged namespace tmpfs home. Its 256-task limit
includes Linux threads and accommodates the distro Chromium process tree.
The image publication gate checks JavaScript execution and both inner-sandbox
modes against the installed Debian browser with a read-only source mount.


### Chromium sandbox nesting on macOS

RAPTOR probes whether the selected Chromium can initialise its GPU/renderer
sandbox under the actual outer Seatbelt policy before visiting a target. The
probe renders a disposable blank page, captures a frame and evaluates a constant
expression with both sandbox layers enabled. It uses no proxy, account state or target request.
Permissive `sandbox-exec` nesting alone does not prove this compatibility. A
failed probe refuses default browser startup with an actionable message. Other web checks can continue with the browser coverage gap recorded.

On a host where this two-layer browser probe fails, the operator must explicitly
select `--allow-unsandboxed-chromium` to use browser checks under RAPTOR's outer
Seatbelt confinement. There is no automatic retry or default waiver. Linux
retains its existing two-layer path. The result is cached per process. The actual
browser must still start and pass its policy checks; there is no automatic fallback if it later fails.

The native boundary probe is required in both modes.

### Early strict scan checks

`python3 raptor.py scan --repo /path/to/repo --sandbox strict` checks strict
backend availability before creating a scan run or starting a scanner worker.
Direct static-analysis workers perform the same preflight before cloning or
creating scan scratch space. Unsupported isolation returns exit code **3**.
The preflight shares requirements and diagnostics with the sandbox context;
it does not replace enforcement checks when an actual child starts.

This behavior applies to every frontend. The default `full` profile keeps its
existing degraded-isolation behavior. An outer tool sandbox or read-only
installation does not establish the scanner's own isolation requirements.

A requested `memory_max` also sets `memory.swap.max=0`: the job cannot exceed
its resident-memory ceiling by consuming unbounded swap. Delegation must support
both controls. ASAN virtual address reservations remain unrestricted.
LeakSanitizer's exit-time tracing does not work in the sandbox. Sandboxed
libFuzzer campaigns and `/audit` harnesses therefore run without leak checks;
libFuzzer keeps them when fuzzing runs without the sandbox (`--no-sandbox` and
`--no-sandbox-for-exploits`).
