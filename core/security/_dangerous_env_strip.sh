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
# the active project, and the folder RAPTOR is started in. The Python side
# (core/startup/project_path.py) does the same for every program; the rules are
# described there, and project_path.txt holds the names for both.
#
# Except _raptor_leave_out, these functions run in one subshell. It changes its
# folder to resolve paths: a new process for each entry of PATH takes too long.

_raptor_read_names() {
    local kind name
    _raptor_markers=() _raptor_environments=()
    _raptor_system=' ' _raptor_shared=' ' _raptor_results=' ' _raptor_words=' ' _raptor_scanned=' ' _raptor_scans=' '
    while read -r kind name; do
        case "$kind" in
            marker) _raptor_markers+=("$name") ;;
            environment) _raptor_environments+=("$name") ;;
            system) _raptor_system="$_raptor_system$name " ;;
            shared) _raptor_shared="$_raptor_shared$name " ;;
            results) _raptor_results="$_raptor_results$name " ;;
            word) _raptor_words="$_raptor_words$name " ;;
            scanned) _raptor_scanned="$_raptor_scanned$name " ;;
            scans) _raptor_scans="$_raptor_scans$name " ;;
        esac
    done < "$1/project_path.txt"
    if [ "${#_raptor_markers[@]}" = 0 ] || [ "${#_raptor_environments[@]}" = 0 ]; then
        echo "raptor: core/security/project_path.txt is missing or damaged" >&2
        exit 1
    fi
}

# _raptor_place is folder $1 as it is spelled, _raptor_real is where its links
# lead: for link/.. these are two unrelated folders.
_raptor_resolve() {
    _raptor_place= _raptor_real=
    if cd -- "$1" 2>/dev/null; then _raptor_place="$PWD"; fi
    if cd -P -- "$1" 2>/dev/null; then _raptor_real="$PWD"; fi
    case "$_raptor_place" in //*) _raptor_place="/${_raptor_place##//}" ;; esac
    case "$_raptor_real" in //*) _raptor_real="/${_raptor_real##//}" ;; esac
    [ -n "$_raptor_real" ]
}

_raptor_holds_home() { _raptor_inside "$_raptor_home" "$1"; }
_raptor_is_shared() { case "$_raptor_shared" in *" $1 "*) return 0 ;; esac; return 1; }
_raptor_is_system() { case "$_raptor_system" in *" $1 "*) return 0 ;; esac; return 1; }

_raptor_has_marker() {
    local marker
    for marker in "${_raptor_markers[@]}"; do
        if [ -e "$1/$marker" ] || [ -L "$1/$marker" ]; then return 0; fi
    done
    return 1
}

# A folder like /tmp: with the sticky bit, and everybody can write to it.
# It can be reached through a link, as /tmp on macOS, which ls -L follows.
_raptor_is_everybodys() {
    [ -k "$1" ] || return 1
    case "$(command -p ls -Lldn -- "$1" 2>/dev/null)" in d???????w*) return 0 ;; esac
    return 1
}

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
    _raptor_resolve "$link" || return 0
    REPLY="${_raptor_real%/.git}"
}

_raptor_add_root() {
    local root
    for root in ${_raptor_roots[@]+"${_raptor_roots[@]}"}; do
        if [ "$root" = "$1" ]; then return 0; fi
    done
    _raptor_roots+=("$1")
}

# $1: "scanned", "start" (only the folder the user works in) or "file" (the
# folder of a single file). $2: a folder, spelled in full.
_raptor_add_projects() {
    local kind="$1" at="$2" first=1 add
    _raptor_targets+=("$at")
    while [ -n "$at" ]; do
        if _raptor_holds_home "$at"; then
            if [ -n "$first" ] && [ "$kind" = scanned ]; then _raptor_add_root "$at"; fi
            return 0
        fi
        add=
        if [ -n "$first" ] && [ "$kind" = scanned ]; then
            add=1
        elif ! _raptor_is_shared "$at"; then
            if [ -n "$first" ]; then
                [ "$kind" = file ] && _raptor_holds_shared_tools "$at" || add=1
            fi
            if [ -z "$add" ] && _raptor_has_marker "$at" && ! _raptor_is_everybodys "$at"; then add=1; fi
        fi
        if [ -n "$add" ]; then _raptor_add_root "$at"; fi
        _raptor_main_checkout "$at"
        if [ -n "$REPLY" ] && ! _raptor_holds_home "$REPLY"; then _raptor_add_root "$REPLY"; fi
        first=
        at="${at%/*}"
    done
}

# $1: "scanned" or "start". $2: a path, spelled in full.
_raptor_add_target() {
    local kind="$1" path="$2" folder place real link hops=0
    while [ -e "$path" ]; do
        folder="$path"
        if [ ! -d "$path" ]; then kind=file; folder="${path%/*}/"; fi
        _raptor_resolve "$folder" || return 0
        place="$_raptor_place" real="$_raptor_real"
        _raptor_add_projects "$kind" "$real"
        if [ -n "$place" ] && [ "$place" != "$real" ]; then _raptor_add_projects "$kind" "$place"; fi
        if [ "$kind" != file ] || [ ! -L "$path" ] || [ "$hops" -ge 32 ]; then return 0; fi
        hops=$((hops + 1))
        # The dot keeps a line break at the end of the name.
        link="$(command -p readlink "$path" && echo .)" || return 0
        link="${link%??}"
        case "$link" in /*) path="$link" ;; *) path="${path%/*}/$link" ;; esac
    done
}

# REPLY is the text of key $2 at the top level of RAPTOR's own JSON file $1.
_raptor_recorded() {
    local line text problem
    REPLY=
    [ -f "$1" ] && [ -r "$1" ] || return 0
    while IFS= read -r line; do
        case "$line" in '  "'"$2"'": "'*) ;; *) continue ;; esac
        line="${line#*: \"}"
        line="${line%\"*}"
        text=
        while :; do
            case "$line" in *\\*) ;; *) break ;; esac
            text="$text${line%%\\*}"
            line="${line#*\\}"
            case "$line" in
                \"*) text="$text\"" ;;
                \\*) text="$text\\" ;;
                /*) text="$text/" ;;
                *)
                    problem="has a control character in its name; rename it"
                    case "$line" in
                        u00[01]*|u007[Ff]*) ;;
                        u*) problem="is written with the escape \\${line:0:5}; write that character itself" ;;
                    esac
                    printf 'raptor: the folder recorded in %s %s\n' "${1//[![:print:]]/}" "${problem//[![:print:]]/}" >&2
                    exit 1 ;;
            esac
            line="${line#?}"
        done
        REPLY="$text$line"
        return 0
    done < "$1"
}

# $1: the name of a RAPTOR project, or nothing for the active one.
_raptor_add_named_project() {
    local folder="${RAPTOR_REGISTRY_HOME:-${HOME:-}/.raptor}/projects" name="$1"
    case "$folder" in /*) ;; *) return 0 ;; esac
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

# The target of the run that path $1 is or lies in. $2 is not empty if the path
# is scanned: a run file in there is the project's own text. A record never
# takes the user's tools away as a scan of the home folder does.
_raptor_add_run() {
    local at="$1" folder="$1"
    [ -d "$folder" ] || folder="${folder%/*}/"
    while [ -n "$at" ]; do
        if [ -f "$at/.raptor-run.json" ] &&
                ! { [ -n "$2" ] && { [ "$at" -ef "$folder" ] || _raptor_has_marker "$at"; }; }; then
            _raptor_recorded "$at/.raptor-run.json" target_path
            case "$REPLY" in /*) ;; *) return 0 ;; esac
            if _raptor_resolve "$REPLY" && _raptor_holds_home "$_raptor_real"; then return 0; fi
            _raptor_add_target scanned "$REPLY"
            return 0
        fi
        at="${at%/*}"
    done
}

_raptor_add_arguments() {
    local argument option= value rest part path results scans= scanned caller="${RAPTOR_CALLER_DIR:-$_raptor_start}"
    case "$caller" in /*) ;; *) caller="$_raptor_start/$caller" ;; esac
    case "$_raptor_scans" in *" ${0##*/} "*) scans=1 ;; esac
    for argument in "$@"; do
        value="$argument"
        case "$argument" in
            -*=*) option="${argument%%=*}"; value="${argument#*=}" ;;
            -*) option="$argument"; continue ;;
        esac
        results=
        case "$_raptor_results" in *" $option "*) results=1 ;; esac
        case "$option" in -p|--project) if [ -n "$value" ]; then _raptor_add_named_project "$value"; fi ;; esac
        case "$_raptor_words" in
            *" $option "*) case "$value" in */*|.*|'~'*) ;; *) option=; continue ;; esac ;;
        esac
        scanned=
        if [ -z "$results" ]; then scanned="$scans"; fi
        case "$_raptor_scanned" in *" $option "*) scanned=1 ;; esac
        if [ -z "$option" ]; then scans=; fi
        case "$_raptor_scanned" in *" $argument "*) scans=1 ;; esac
        option=
        value="${value#file://}"
        # The whole value, then each part of a list with commas.
        part="$value"
        case "$value" in *,*) rest="$value," ;; *) rest= ;; esac
        while :; do
            case "$part" in '~/'*) part="${HOME:-}/${part#??}" ;; '~') part="${HOME:-}" ;; esac
            for path in "$_raptor_start/$part" "$caller/$part"; do
                case "$part" in '') break ;; /*) path="$part" ;; esac
                [ -e "$path" ] || continue
                if [ -z "$results" ]; then _raptor_add_target scanned "$path"; fi
                _raptor_add_run "$path" "$scanned"
                case "$part" in /*) break ;; esac
                [ "$caller" != "$_raptor_start" ] || break
            done
            [ -n "$rest" ] || break
            part="${rest%%,*}"
            rest="${rest#*,}"
        done
    done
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

# A folder like ~/work that holds RAPTOR's checkout beside the projects, and is
# no project itself: an environment there can be the one made for RAPTOR.
_raptor_is_beside_raptor() {
    local own
    for own in "${_raptor_own[@]}"; do
        if [ "$own" != "$1" ] && _raptor_inside "$own" "$1"; then ! _raptor_has_marker "$1"; return; fi
    done
    return 1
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
            if [ -e "$at/$name" ] || [ -L "$at/$name" ]; then holder="${at%/*}"; fi
        done
        while [ -n "$holder" ]; do
            for target in ${_raptor_targets[@]+"${_raptor_targets[@]}"}; do
                if _raptor_inside "$target" "$holder" && _raptor_in_project "$holder" "$1" &&
                        ! _raptor_holds_home "$holder" && ! _raptor_is_shared "$holder" &&
                        ! _raptor_is_everybodys "$holder" && ! _raptor_is_beside_raptor "$holder"; then
                    return 0
                fi
            done
            # Several environments can lie in a hidden folder, such as .tox.
            case "${holder##*/}" in .*) holder="${holder%/*}" ;; *) break ;; esac
        done
        at="${at%/*}"
    done
    return 1
}

# If something is left out: prints it in one line, then the rest of PATH and a dot.
_raptor_split_path() {
    local rest="${PATH-/usr/bin:/bin}:" kept= left= entry place real shown home="${HOME-}"
    unset CDPATH
    _raptor_start="${PWD-}"
    _raptor_roots=() _raptor_targets=() _raptor_own=()
    _raptor_resolve "${BASH_SOURCE[0]%/*}" || exit 1
    _raptor_read_names "$_raptor_real"
    _raptor_own=("${_raptor_real%/core/security}")
    _raptor_main_checkout "${_raptor_own[0]}"
    if [ -n "$REPLY" ]; then _raptor_own+=("$REPLY"); fi

    # HOME can point into the project; without it, ~ is the account's home.
    unset HOME
    _raptor_resolve ~ || :
    HOME="$home"
    case "$_raptor_real" in ''|/) _raptor_resolve "${HOME:-/}" || _raptor_real=/ ;; esac
    _raptor_home="$_raptor_real"

    _raptor_add_target start "$_raptor_start"
    for place in "${RAPTOR_CALLER_DIR:-}" "${RAPTOR_SESSION_TARGET:-}"; do
        case "$place" in ''|"$_raptor_start") continue ;; /*) ;; *) place="$_raptor_start/$place" ;; esac
        _raptor_add_target start "$place"
    done
    _raptor_add_arguments "$@"
    _raptor_add_named_project ''

    while [ -n "$rest" ]; do
        entry="${rest%%:*}"
        rest="${rest#*:}"
        case "$entry" in
            /*)
                _raptor_resolve "$entry" || :
                place="${_raptor_place:-${entry%/}}"
                real="${_raptor_real:-$place}"
                if _raptor_is_system "$real" ||
                        { ! _raptor_from_project "$place" && { [ "$real" = "$place" ] || ! _raptor_from_project "$real"; }; }; then
                    kept="$kept${kept:+:}$entry"
                    continue
                fi ;;
        esac
        shown="${entry:-.}"
        shown="${shown//[![:print:]]/}"
        left="$left${left:+, }${shown:-a name that cannot be shown}"
    done
    [ -z "$left" ] || printf '%s\n%s.' "$left" "${kept:-/bin:/usr/bin}"
}

# The arguments name the project, like those of a program of RAPTOR.
_raptor_leave_out() {
    local found left line_break='
'
    found="$(_raptor_split_path "$@")" || exit 1
    [ -n "$found" ] || return 0
    left="${found%%"$line_break"*}"
    found="${found#*"$line_break"}"
    PATH="${found%.}"
    _RAPTOR_LEFT_OUT="$left"  # For the message about missing dependencies.
    export PATH _RAPTOR_LEFT_OUT
    printf 'raptor: not using programs from the scanned project; left out: %s\n' "$left" >&2
}

_raptor_leave_out "$@"

# Leave POSIX mode only if this fragment enabled it.
if [ "$_raptor_had_posix" != set ]; then
    unset POSIXLY_CORRECT
fi
unset _raptor_had_posix
