# Installation protection

[Documentation index](README.md)

On Linux, start RAPTOR with:

```bash
bin/raptor --protect-install
```

This experimental, opt-in mode makes RAPTOR's installation and launch control
metadata read-only for the session and its descendants. It is an independent
backstop to RAPTOR's tool sandboxes: direct filesystem writes cannot patch the installed helpers, hooks, skills,
rules, or Python modules, even after a tool sandbox is bypassed.
It also protects the Python interpreter and installed library paths selected
by the launcher: those of the `python3` found first on `PATH`, for example an
active virtual environment. If that program does not set up the protection,
RAPTOR refuses to start. Updating those dependencies requires an ordinary session.

Your home directory, Claude account and settings, editor state, projects, and
temporary files retain their normal filesystem permissions. Existing `HOME`,
`CLAUDE_CONFIG_DIR`, `EDITOR`, and `VISUAL` settings are preserved. No account
state is copied, moved, or redirected. Remove `--protect-install` on your next
launch to edit or update RAPTOR normally.

**Related documentation:**
[Installation](installation.md) |
[Sandbox](sandbox.md) |
[Agent security](agent-security.md) |
[Temporary files and cleanup](temporary-files.md)

**On this page:**

- [What stays writable](#what-stays-writable)
- [Requirements and installation layout](#requirements-and-installation-layout)
- [Beside a models config](#beside-a-models-config)
- [Status and troubleshooting](#status-and-troubleshooting)

## What stays writable

RAPTOR's `out/`, the selected `RAPTOR_OUT_DIR`, and private session scratch stay
writable. Generated programs can still execute where tool policies permit;
output is not mounted `noexec`. Files under the installation outside designated
writable output stay read-only, including project-local frontend settings.

The installation's parent directories have their names pinned by private bind
mounts, preventing a descendant from renaming an ancestor and substituting a
new installation at the expected pathname. Their other contents remain writable
according to normal permissions, including Claude's atomic configuration saves,
locks, and Vim history. Known bind-mount aliases of installed files are sealed
too. These mounts exist only inside the protected process tree.

## Requirements and installation layout

Protection requires Linux user, mount, and PID namespaces and recursive
`mount_setattr` support (Linux 5.12 or newer). Host security policy may disable
these facilities. Initially, installation, dependency mounts, and their ancestor directories must use local
ext2/3/4, XFS, tmpfs, ramfs, or F2FS filesystems. Other filesystems, including
OverlayFS, Btrfs, ZFS, remote mounts, and loop-backed images, are not yet
supported: writable backing
paths can invalidate a pathname-only read-only guarantee. If requested
protection cannot be established, RAPTOR refuses
to start rather than silently continuing unprotected. This mode is unavailable
on macOS; ordinary launches and session scratch continue to work there.

Installation files must be independent copies, without hardlinks. A writable
hardlink elsewhere would otherwise provide a route around a read-only mount.
Startup checks file metadata for such links and fails with the affected path.
It does not hash the entire installation for this check. For uv-managed
dependencies, install using copy mode, for example:

```bash
uv sync --locked --link-mode copy --reinstall
```

External targets of installation symlinks also become protected. Do not link
writable user state into the installation as if it were installed content.
Keep the installation in its own directory, rather than using the home directory
itself as the installation root. Python bytecode is prepared before protection;
source-matching caches are reused and protected descendants do not write caches.

Protected RAPTOR helper startup also narrows Python's search path to declared,
read-only installation and dependency paths. Writable output, scratch and
unrelated search paths are removed; writable bytecode-cache prefixes are
cleared. Installed user-site dependencies remain available when their paths
are protected. Ordinary launches retain their existing import behavior.
This is startup import hygiene, not a Python sandbox: it cannot undo hooks
that ran before RAPTOR's bootstrap or stop running code from changing import
machinery, calling `exec()`, or loading code explicitly.

## Beside a models config

With a `models.json`, RAPTOR hides that file from every program it launches.
In a protected session the interpreter's and RAPTOR's own folders are separate
mounts, and folders such as `/usr` can only be shown to a program together with
them. RAPTOR does so only when it can prove, for every one of those mounts,
that it is read-only, receives no mounts from elsewhere, and cannot show a
protected file. Otherwise the launch stops with `key protection refuses a
nested mount:` and the reason. (`/etc` needs no such proof: if it has mounts
inside it, the program gets a copy of its public files.) A mount inside a folder
that you allow a program to read stays visible to it, with and without
`--protect-install`. The launch stops when:

- the config, a signing key, or a folder above them is not on ext2/3/4, XFS,
  F2FS or tmpfs, for example with a home directory on Btrfs, ZFS, OverlayFS or
  a network share;
- that filesystem is on a loop device, or on another virtual block device
  without a disk beneath it that Linux reports;
- the path to the config crosses a bind mount whose source is another folder;
- a folder needed by the program holds a mount of any other filesystem type,
  such as `/proc`, autofs or FUSE, or a mount hidden beneath another one (what
  WSL itself mounts in `/usr/lib/wsl` and `/usr/lib/modules` is not refused, but
  hidden from the program);
- a mount elsewhere on the filesystem of the config or a key is hidden beneath
  a different one.

The first three are resolved by keeping the config and RAPTOR's data folder,
usually `~/.config/raptor` and `~/.local/share/raptor`, on a plain local
filesystem without such a bind mount. A folder with separate mounts inside it
still cannot be the target or the writable output of a launch beside a models
config.

## Status and troubleshooting

RAPTOR's in-session startup banner confirms when kernel protection is active.
Denied writes normally report `Read-only file system`; applications may wrap or
suppress that error. Preserve tool stderr when reporting a failure. There is no
separate activity monitor or guaranteed notification for every attempted write.

Nested tool sandboxes retain their own enforcement. Protection adds no network
policy and does not make ordinary user configuration immutable. A compromised
frontend can still modify writable settings or ordinary user files; this mode
is installation integrity, not complete session containment. It cannot constrain
an independent process outside the protected tree or a kernel compromise.
Services outside the tree, including user services started through IPC, can
still act on behalf of a compromised process; this mode does not isolate IPC.

In-session `/audit` reviews cannot save results in this mode: `raptor-audit
record` refuses because the system account file no longer appears to belong to
root inside the protected session. Use an ordinary session for them. See
[journal registration](audit.md#one-time-journal-registration-linux).

Protected session lists are local to that launch; project definitions and the
active project bookmark remain shared.

Closing the frontend ends its protected process tree. The outside cleanup
controller retains its host view and removes session scratch only after verified
termination. If termination cannot be verified, inspect retained scratch with
`bin/raptor cleanup --list`.

For acceptance testing with an existing account, an independent configuration
copy remains useful. Select that copy explicitly with `CLAUDE_CONFIG_DIR`; it is
not required for normal protected launches. Never overwrite or migrate your live
Claude settings just to test protection.
