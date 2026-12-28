#!/usr/bin/env bash
# Shared dangerous-env-var strip list for `bin/raptor` and `bin/cve-diff`.
#
# Lives in `core/security/` next to its Python siblings:
#   * core/config.RaptorConfig.DANGEROUS_ENV_VARS — canonical Python list
#   * core/security/env_sanitisation.strip_env_vars() — Python helper
#     that strips them when spawning subprocesses
#
# This `.sh` is the launcher-side equivalent: it strips the same
# variables BEFORE the Python interpreter even starts, so a hostile
# parent env can't inject code via LD_PRELOAD / PYTHONSTARTUP / etc.
# during Python's own boot. Putting all three artefacts under
# `core/security/` means a `git grep DANGEROUS_ENV_VARS` over that
# directory surfaces the canonical list regardless of which language
# layer is enforcing.
#
# This file is SOURCED, not executed. It declares the canonical set of
# environment variables that execute attacker code INSIDE the
# launcher → Python → Claude Code chain (or, for cve-diff, inside the
# launcher → Python → cve-diff agent chain).
#
# Pre-fix the two launchers maintained their own near-identical strip
# lists:
#   * bin/raptor stripped 30+ vars (the canonical set + a handful of
#     newer additions: LD_DEBUG, LD_PROFILE, NODE_*, MALLOC_*)
#   * bin/cve-diff stripped 13 vars (a strict subset, missing the
#     newer additions)
#
# The drift was real: when LD_DEBUG/LD_PROFILE/LD_PROFILE_OUTPUT
# were added to bin/raptor, bin/cve-diff was NOT updated —
# operators running cve-diff had a wider attack surface than
# operators running raptor. The shared fragment closes that gap and
# guarantees future additions land in both launchers atomically.
#
# Do NOT add variables here that only affect SUBPROCESSES (git config,
# JAVA_TOOL_OPTIONS, shell rc vars, editor/pager, Kerberos). Those
# are handled by `core.config.get_safe_env()` when we spawn children;
# stripping them in the launcher would needlessly break the operator's
# legitimate environment.
#
# Exported-function hardening. bash imports `BASH_FUNC_<name>%%` env
# entries as shell functions at startup, and (outside POSIX mode)
# function lookup precedes EVERY builtin — a hostile parent env
# exporting a function named `unset` therefore both executed attacker
# code from this very loop and silently neutralised the strip. No
# builtin name is safe to call until precedence is restored, so the
# fragment leans only on primitives an exported function cannot
# shadow: reserved words, variable assignment/expansion (SYNTAX, not
# command lookup), and — once `POSIXLY_CORRECT=1` is assigned —
# special builtins, which POSIX command search finds BEFORE functions
# (`unset` is one). From there: clear any shadow on the two regular
# builtins used below (`declare`, `read` — regular builtins rank
# below functions even in POSIX mode), then drop every EXPORTED
# function outright. In a launcher chain an exported function can
# only have arrived via env import (the launchers export none); each
# one is a PATH-grade command shadow, and `unset -f` removes both the
# function and its export so children do not re-import it.
#
# Boundary (documented, not defended): a fully hostile parent env
# also owns PATH itself — redirecting `python3` to an attacker binary
# is a different primitive this fragment never claimed to close. The
# claim here is narrower and now holds: the strip loop executes no
# attacker code, the listed variables are truly gone, and no imported
# function survives into the launcher or its children.
_raptor_had_posix=${POSIXLY_CORRECT+set}
POSIXLY_CORRECT=1
unset -f unset declare read 2>/dev/null || :
while read -r _raptor_decl _raptor_flags _raptor_fname; do
    case $_raptor_decl:$_raptor_flags in
        declare:*x*) unset -f "$_raptor_fname" 2>/dev/null || : ;;
    esac
done <<RAPTOR_FUNC_SWEEP
$(declare -F)
RAPTOR_FUNC_SWEEP
unset _raptor_decl _raptor_flags _raptor_fname

for _raptor_strip_var in \
    LD_PRELOAD LD_LIBRARY_PATH LD_AUDIT \
    LD_DEBUG LD_PROFILE LD_PROFILE_OUTPUT \
    DYLD_INSERT_LIBRARIES DYLD_LIBRARY_PATH \
    DYLD_FALLBACK_LIBRARY_PATH DYLD_FRAMEWORK_PATH \
    GCONV_PATH \
    PYTHONSTARTUP PYTHONPATH PYTHONHOME PYTHONUSERBASE \
    PYTHONBREAKPOINT PYTHONINSPECT \
    OPENSSL_CONF SSLKEYLOGFILE \
    NODE_OPTIONS NODE_PATH NODE_EXTRA_CA_CERTS \
    MALLOC_CONF JE_MALLOC_CONF MALLOC_CHECK_ MALLOC_PERTURB_ \
    BASH_ENV ENV ; do
    unset "$_raptor_strip_var"
done
unset _raptor_strip_var

# Take the tool folders of the project off PATH: a python3, git or claude found
# there is input and not RAPTOR's tool. The project is what the arguments name,
# else the active project, and the folder RAPTOR is started in. The Python side
# (core/startup/project_path.py) does the same for every program; the rules are
# described there, and project_path.txt holds the names for both.
_raptor_markers=() _raptor_environments=() _raptor_roots=() _raptor_targets=() _raptor_own=()
_raptor_system=' ' _raptor_shared=' ' _raptor_results=' ' _raptor_words=' '
while read -r _raptor_kind _raptor_name; do
    case "$_raptor_kind" in
        marker) _raptor_markers+=("$_raptor_name") ;;
        environment) _raptor_environments+=("$_raptor_name") ;;
        system) _raptor_system="$_raptor_system$_raptor_name " ;;
        shared) _raptor_shared="$_raptor_shared$_raptor_name " ;;
        results) _raptor_results="$_raptor_results$_raptor_name " ;;
        word) _raptor_words="$_raptor_words$_raptor_name " ;;
    esac
done < "${BASH_SOURCE[0]%/*}/project_path.txt"
unset _raptor_kind _raptor_name
if [ "${#_raptor_markers[@]}" = 0 ]; then
    echo "raptor: core/security/project_path.txt is missing or damaged" >&2
    exit 1
fi

# HOME can point into the project; without it, ~ is the account's home.
_raptor_home="$(unset HOME; CDPATH= cd -- ~ 2>/dev/null && pwd -P)" || _raptor_home=
case "$_raptor_home" in
    ''|/) _raptor_home="$(CDPATH= cd -- "${HOME:-/}" 2>/dev/null && pwd -P)" || _raptor_home=/ ;;
esac

_raptor_holds_home() { _raptor_inside "$_raptor_home" "$1"; }
_raptor_is_shared() { case "$_raptor_shared" in *" $1 "*) return 0 ;; esac; return 1; }
_raptor_is_system() { case "$_raptor_system" in *" $1 "*) return 0 ;; esac; return 1; }

# A system folder, or one like ~/.local/bin, ~/bin, ~/go/bin.
_raptor_holds_shared_tools() {
    _raptor_is_system "$1" && return 0
    case "$1" in "$_raptor_home"/*/bin|"$_raptor_home"/*/shims|"$_raptor_home"/bin|"$_raptor_home"/shims) ;; *) return 1 ;; esac
    case "${1#"$_raptor_home"/}" in bin|shims|.*|go/bin) return 0 ;; esac
    return 1
}

# By name, and by identity for bind mounts and folders that ignore case.
_raptor_inside() {
    local at="$1"
    [ "$2" = / ] && return 0
    case "$1/" in "$2"/*) return 0 ;; esac
    while [ -n "$at" ]; do
        [ "$at" -ef "$2" ] && return 0
        at="${at%/*}"
    done
    return 1
}

# REPLY is the main checkout, if $1 is a git worktree of it.
_raptor_main_checkout() {
    local link=
    REPLY=
    [ -f "$1/.git" ] && [ -r "$1/.git" ] || return 0
    IFS= read -r link < "$1/.git" || :
    case "$link" in gitdir:*/worktrees/*) ;; *) return 0 ;; esac
    link="${link#gitdir:}"
    link="${link#"${link%%[! ]*}"}"
    case "$link" in /*) ;; *) link="$1/$link" ;; esac
    link="${link%/worktrees/*}"
    [ -f "$link/HEAD" ] || return 0
    link="$(CDPATH= cd -- "$link" 2>/dev/null && pwd -P)" || return 0
    REPLY="${link%/.git}"
}

# $1: "scanned", "start" (only the folder the user works in) or "file" (the
# folder of a single file). $2: a folder, spelled in full.
_raptor_add_projects() {
    local kind="$1" at="$2" first=1 marker add
    _raptor_targets+=("$at")
    while [ -n "$at" ]; do
        if _raptor_holds_home "$at"; then
            if [ -n "$first" ] && [ "$kind" = scanned ]; then _raptor_roots+=("$at"); fi
            return 0
        fi
        add=
        if [ -n "$first" ] && [ "$kind" = scanned ]; then
            add=1
        elif ! _raptor_is_shared "$at"; then
            if [ -n "$first" ]; then
                [ "$kind" = file ] && _raptor_holds_shared_tools "$at" || add=1
            fi
            # Everybody's folder, such as /tmp, is not a project (sticky bit).
            if [ -z "$add" ] && [ ! -k "$at" ]; then
                for marker in "${_raptor_markers[@]}"; do
                    if [ -e "$at/$marker" ] || [ -L "$at/$marker" ]; then add=1; break; fi
                done
            fi
        fi
        if [ -n "$add" ]; then _raptor_roots+=("$at"); fi
        _raptor_main_checkout "$at"
        if [ -n "$REPLY" ] && ! _raptor_holds_home "$REPLY"; then _raptor_roots+=("$REPLY"); fi
        first=
        at="${at%/*}"
    done
}

# $1: "scanned" or "start". $2: an existing path. Both its spelling and the
# place its links lead to count.
_raptor_add_target() {
    local kind="$1" path="$2" folder place hops=0
    case "$path" in /*) ;; *) path="$PWD/$path" ;; esac
    while [ -e "$path" ]; do
        folder="$path"
        if [ ! -d "$path" ]; then kind=file; folder="${path%/*}/"; fi
        place="$(CDPATH= cd -- "$folder" 2>/dev/null && pwd)" || return 0
        _raptor_add_projects "$kind" "$place"
        folder="$(CDPATH= cd -- "$folder" 2>/dev/null && pwd -P)" || return 0
        if [ "$folder" != "$place" ]; then _raptor_add_projects "$kind" "$folder"; fi
        if [ "$kind" != file ] || [ ! -L "$path" ] || [ "$hops" -ge 32 ]; then return 0; fi
        hops=$((hops + 1))
        place="$(command -p readlink "$path")" || return 0
        case "$place" in /*) path="$place" ;; *) path="${path%/*}/$place" ;; esac
    done
}

# REPLY is the text of key $2 at the top level of RAPTOR's own JSON file $1. A
# value with a backslash is left to the Python side.
_raptor_recorded() {
    local line
    REPLY=
    [ -f "$1" ] && [ -r "$1" ] || return 0
    while IFS= read -r line; do
        case "$line" in
            '  "'"$2"'": "'*)
                line="${line#*: \"}"
                case "$line" in *\\*) return 0 ;; esac
                REPLY="${line%\"*}"
                return 0 ;;
        esac
    done < "$1"
}

# $1: the name of a RAPTOR project, or nothing for the active one.
_raptor_add_named_project() {
    local folder="${RAPTOR_REGISTRY_HOME:-${HOME:-}/.raptor}/projects" name="$1"
    if [ -z "$name" ]; then
        [ -L "$folder/.active" ] || return 0
        name="$(command -p readlink "$folder/.active")" || return 0
        name="${name##*/}"
        name="${name%.json}"
    fi
    case "$name" in ''|-|.*|*/*) return 0 ;; esac
    _raptor_recorded "$folder/$name.json" target
    case "$REPLY" in /*) _raptor_add_target scanned "$REPLY" ;; esac
}

_raptor_add_arguments() {
    local argument option= value rest part path at results named=
    for argument in "$@"; do
        value="$argument"
        case "$argument" in
            -*=*) option="${argument%%=*}"; value="${argument#*=}" ;;
            -*) option="$argument"; continue ;;
        esac
        results=
        case "$_raptor_results" in *" $option "*) results=1 ;; esac
        case "$option" in -p|--project) _raptor_add_named_project "$value"; named=1 ;; esac
        case "$_raptor_words" in
            *" $option "*) case "$value" in */*|.*|'~'*) ;; *) option=; continue ;; esac ;;
        esac
        option=
        value="${value#file://}"
        # The whole value, then each part of a list with commas.
        part="$value"
        case "$value" in *,*) rest="$value," ;; *) rest= ;; esac
        while :; do
            case "$part" in '~/'*) part="${HOME:-}/${part#??}" ;; '~') part="${HOME:-}" ;; esac
            for path in "$part" "${RAPTOR_CALLER_DIR:-.}/$part"; do
                [ -n "$part" ] && [ -e "$path" ] || continue
                if [ -z "$results" ]; then _raptor_add_target scanned "$path"; named=1; fi
                # The target of the run that the path is or lies in.
                case "$path" in /*) at="$path" ;; *) at="$PWD/$path" ;; esac
                while [ -n "$at" ]; do
                    if [ -f "$at/.raptor-run.json" ]; then
                        _raptor_recorded "$at/.raptor-run.json" target_path
                        case "$REPLY" in /*) _raptor_add_target scanned "$REPLY"; named=1 ;; esac
                        break
                    fi
                    at="${at%/*}"
                done
                case "$part" in /*) break ;; esac
            done
            [ -n "$rest" ] || break
            part="${rest%%,*}"
            rest="${rest#*,}"
        done
    done
    [ -n "$named" ] || _raptor_add_named_project ''
}

# Is $1 a project folder that $2 lies in? RAPTOR's own checkout runs here
# already: only a folder below it counts, targets often lie in its out folder.
_raptor_in_project() {
    local own below=
    _raptor_inside "$2" "$1" || return 1
    for own in "${_raptor_own[@]}"; do
        if _raptor_inside "$2" "$own"; then below=1; fi
    done
    [ -n "$below" ] || return 0
    below=
    for own in "${_raptor_own[@]}"; do
        if _raptor_inside "$own" "$1"; then return 1; fi
        if _raptor_inside "$1" "$own"; then below=1; fi
    done
    [ -n "$below" ]
}

# $1: a folder of PATH, spelled in full.
_raptor_from_project() {
    local root at="$1" holder name target
    for root in ${_raptor_roots[@]+"${_raptor_roots[@]}"}; do
        if _raptor_in_project "$root" "$1"; then return 0; fi
    done
    # A tool environment beside or above the target.
    while [ -n "$at" ]; do
        holder=
        case "$at" in */node_modules) holder="${at%/*}" ;; esac
        for name in "${_raptor_environments[@]}"; do
            if [ -e "$at/$name" ]; then holder="${at%/*}"; fi
        done
        while [ -n "$holder" ]; do
            if ! _raptor_holds_home "$holder" && ! _raptor_is_shared "$holder" && [ ! -k "$holder" ]; then
                for target in ${_raptor_targets[@]+"${_raptor_targets[@]}"}; do
                    if _raptor_inside "$target" "$holder" && _raptor_in_project "$holder" "$1"; then return 0; fi
                done
            fi
            # Several environments can lie in a hidden folder, such as .tox.
            case "${holder##*/}" in .*) holder="${holder%/*}" ;; *) break ;; esac
        done
        at="${at%/*}"
    done
    return 1
}

_raptor_leave_out() {
    local rest="${PATH-/usr/bin:/bin}:" kept= left= entry place real
    while [ -n "$rest" ]; do
        entry="${rest%%:*}"
        rest="${rest#*:}"
        case "$entry" in
            /*)
                place="$(CDPATH= cd -- "$entry" 2>/dev/null && pwd)" || place="${entry%/}"
                real="$(CDPATH= cd -- "$entry" 2>/dev/null && pwd -P)" || real="$place"
                if _raptor_is_system "$real" ||
                        { ! _raptor_from_project "$place" && { [ "$real" = "$place" ] || ! _raptor_from_project "$real"; }; }; then
                    kept="$kept${kept:+:}$entry"
                    continue
                fi ;;
        esac
        left="$left${left:+, }${entry:-.}"
    done
    [ -n "$left" ] || return 0
    PATH="${kept:-/bin:/usr/bin}"
    export PATH
    printf 'raptor: not using programs from the scanned project; left out: %s\n' "${left//[![:print:]]/}" >&2
}

_raptor_own=("$(CDPATH= cd -- "${BASH_SOURCE[0]%/*}/../.." 2>/dev/null && pwd -P)")
_raptor_main_checkout "${_raptor_own[0]}"
if [ -n "$REPLY" ]; then _raptor_own+=("$REPLY"); fi
_raptor_add_target start .
_raptor_add_arguments "$@"
_raptor_leave_out

# Leave POSIX mode only if this fragment enabled it.
if [ "$_raptor_had_posix" != set ]; then
    unset POSIXLY_CORRECT
fi
unset _raptor_had_posix
