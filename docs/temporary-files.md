# Temporary files and cleanup

[Documentation index](README.md)

RAPTOR keeps analysis results in the configured output directory. Temporary
files have a separate lifetime and may be removed when their work finishes.

The launcher selects a temporary base from `RAPTOR_WORK_DIR`, then `TMPDIR`.
With neither set, Linux uses `/tmp` and macOS uses its OS-provided private
temporary directory. An unusable explicit base fails startup. Each launcher
session gets a private subdirectory; the operator's base directory remains
owned by the operator and is never recursively removed by RAPTOR.

Direct helper invocations preserve their initial `TMPDIR`. They clean only
operation directories they create, without taking ownership of that base.

**Related documentation:**
[Installation protection](installation-protection.md) |
[Environment variables](environment.md) |
[Joern](joern.md)

**On this page:**

- [Inspect and clean session scratch](#inspect-and-clean-session-scratch)
- [Optional cgroup tracking on Linux](#optional-cgroup-tracking-on-linux)

## Inspect and clean session scratch

Inspect recorded launcher scratch without starting a frontend:

```bash
bin/raptor cleanup --list
bin/raptor cleanup --dry-run
```

These commands work even if the current `TMPDIR` is unusable. Run them with
the same account and `RAPTOR_REGISTRY_HOME` override as the original launch.
They locate custom temporary bases through private ownership records rather
than searching the installation or every directory under `/tmp`.

By default, cleanup inspects up to 1,000 session records, including when you
use `--list` or `--dry-run`. If you see `record limit reached`, increase
`--limit` (1 to 10,000) or use `--session SESSION_ID` to select one record.

Normal cleanup requires recorded process-tree closure or prior authorisation
to remove the session's scratch:

```bash
bin/raptor cleanup
bin/raptor cleanup --session SESSION_ID
```

A missing PID or old timestamp is insufficient proof. `retained` means RAPTOR
cannot establish that the directory is unused. `cleanup-error` means removal
could not finish, for example because permissions changed or a mount remains.
A later cleanup can retry an interrupted removal.

For scripts, check the output as well as the exit status. Cleanup can exit
with `0` even if it reaches the record limit or retains sessions. It exits
with `1` for an invalid record, a registry access failure or a removal error,
and `2` for invalid command arguments.

If you have independently verified that a retained session is no longer
needed, explicitly authorize removing that one session:

```bash
bin/raptor cleanup --session SESSION_ID --force
```

This can interrupt processes still using its scratch. It does not bypass
filesystem identity checks, follow symlinks, remove another session, or delete
an operator-supplied temporary base. Copy anything you want to keep into a
durable output directory before removing session scratch.

## Optional cgroup tracking on Linux

```text
raptor: session process tracking unavailable; temporary files will be retained. Details: bin/raptor cleanup --list
```

Run `bin/raptor cleanup --list` with the same account and `RAPTOR_REGISTRY_HOME`
setting you used at launch. Find the session ID from the exit notice and
check the failed operation, error message and `errno` if available. Leave
`retained` files in place until you know no program still needs them.
Then follow [Inspect and clean session scratch](#inspect-and-clean-session-scratch).

If tracking is unavailable or RAPTOR cannot attach the command to a cgroup,
RAPTOR continues without a confirmation prompt. Older scripts can still pass
`--allow-degraded-cleanup`. Tracking sets no CPU, memory or process-count
limits. Each analysis tool’s sandbox and resource requirements still apply.

For tracking, use a writable cgroup v2 delegation on a kernel with
`cgroup.kill`. If you lack a delegation, RAPTOR can request a temporary one
through `/usr/bin/systemd-run` without sudo or persistent service changes.

- If the user bus is unavailable, try a normal login with a running systemd
  user manager. Check that `DBUS_SESSION_BUS_ADDRESS` points to your login’s
  bus. If unset, check for `bus` in `XDG_RUNTIME_DIR` (default
  `/run/user/<uid>`). SSH, sudo, services and containers can change bus
  access and cgroup permissions.
- If the cgroup mount is read-only, use a host session or a container with
  a writable delegation. Do not loosen permissions across the host cgroup tree.

At exit, RAPTOR tries to stop remaining processes in the tracked cgroup. An
unrestricted frontend can start work outside that group, so RAPTOR retains
scratch even when the group is empty. After a supervisor crash, normal
cleanup also keeps files whose use is uncertain. A missing PID or an empty
process group does not prove that the files are safe to remove.
