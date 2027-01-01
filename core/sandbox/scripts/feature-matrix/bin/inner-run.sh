#!/bin/sh
# In-container lane executor. Runs as the image's unprivileged `runner`
# user (uid 1001). Mounted ro at /harness; results dir mounted rw at
# /results; pristine repo tarball ro at /repo.tar.
#
# Steps: probe -> extract repo -> select venv -> run tier -> record rc.
# Exits non-zero only on HARNESS errors; test failures are conveyed via
# junit xml + pytest-N.rc files so the driver can tell the two apart.
set -eu
umask 022

RES=/results
LANE="${SXV_LANE:?}"
TIER="${SXV_TIER:-default}"

echo "[inner] lane=$LANE tier=$TIER uid=$(id -u) kernel=$(uname -r)"

# --- 1. empirical feature probe (system python3, before anything else) --
python3 /harness/probe.py > "$RES/probe.json" 2> "$RES/probe.err" || {
    echo "PROBE_FAILED rc=$?" >> "$RES/probe.err"
    echo "[inner] FATAL: probe failed" >&2
    exit 3
}

# --- 2. pristine repo ---------------------------------------------------
WORK="$HOME/work/raptor/raptor"
mkdir -p "$WORK"
cd "$WORK"
tar -xf /repo.tar
echo "[inner] repo: $(git rev-parse --short HEAD 2>/dev/null || echo '?') at $WORK"

# --- 3. venv: reuse image-baked when lockfile hash matched ---------------
if [ "${SXV_REQHASH_MATCH:-0}" = "1" ] && [ -x "$WORK/.venv/bin/python" ]; then
    VENV="$WORK/.venv"
    echo "[inner] venv: image-baked (lockfile hash match)"
else
    echo "[inner] venv: lockfile drift -> building fresh (see uv.log)"
    if command -v uv >/dev/null 2>&1; then
        _UV=uv
    else
        echo "[inner] uv not on PATH, installing via pip"
        "${MATRIX_PY:?}" -m pip install --no-cache-dir "uv==0.12.6"
        _UV="${MATRIX_PY:?} -m uv"
    fi
    UV_PROJECT_ENVIRONMENT="$HOME/venv-fresh" \
        $_UV sync --locked --python "${MATRIX_PY:?}" \
        > "$RES/uv.log" 2>&1 || { echo "[inner] FATAL: uv sync failed" >&2; exit 4; }
    VENV="$HOME/venv-fresh"
fi

# --- 4. CI-shaped env, proxy vars dropped before tests ------------------
# (proxy vars are only needed for pip; CI runners have no proxy env and
# RAPTOR's egress code reads these, so they must not leak into the tier)
unset http_proxy https_proxy no_proxy HTTP_PROXY HTTPS_PROXY NO_PROXY || true
export RAPTOR_MAX_TEST_SECONDS=10
# Stock docker has no mount namespace, so every sandboxed command beside the
# session's models config is refused. The tests listed for such a host in
# core/testing/credential_free_tests.json run without that config instead.
if [ "$LANE" = default ]; then
    export RAPTOR_PYTEST_NO_MOUNT_NAMESPACE=1
fi
PATH="$VENV/bin:$PATH"
export PATH
# Private temp folders outside /tmp, as in the ordinary CI jobs. The session's
# models config lives there, and a launch that may write to /tmp is rightly
# refused while /tmp holds that config.
TEMP_ROOT="$(mktemp -d "$HOME/raptor-ci-XXXXXX")"
mkdir -m 700 "$TEMP_ROOT/tmp" "$TEMP_ROOT/pytest"
export TMPDIR="$TEMP_ROOT/tmp" PYTEST_DEBUG_TEMPROOT="$TEMP_ROOT/pytest"

# --- 5. tier ------------------------------------------------------------
run_pytest() {
    n="$1"; shift
    echo "[inner] pytest invocation $n: $*"
    rc=0
    "$VENV/bin/python" -m pytest "$@" -n auto --dist loadfile -p no:cacheprovider -r fE \
        --junitxml="$RES/junit-$n.xml" > "$RES/pytest-$n.out" 2>&1 || rc=$?
    echo "$rc" > "$RES/pytest-$n.rc"
    echo "[inner] pytest invocation $n exit=$rc"
}

case "$TIER" in
    default)
        # fast sandbox tier: unit + non-e2e (pytest.ini already deselects
        # integration- and slow-marked tests)
        run_pytest 1 core/sandbox/tests \
            --ignore=core/sandbox/tests/test_e2e_sandbox.py
        ;;
    e2e)
        # adds test_e2e_sandbox.py + integration-marked sandbox tests
        # (-m overrides the pytest.ini deselection, keeps `not slow`)
        run_pytest 1 core/sandbox/tests -m "not slow"
        ;;
    full)
        # e2e sandbox shape + the whole fast tier (CI: pytest core packages)
        run_pytest 1 core/sandbox/tests -m "not slow"
        run_pytest 2 core packages --ignore=core/sandbox/tests
        ;;
    commands)
        # RAPTOR's own commands on a tiny project, with stand-in scanners
        "$VENV/bin/python" /harness/commands.py "$WORK" "$RES" "${SXV_ENGINE:?}"
        ;;
    *)
        echo "[inner] FATAL: unknown tier '$TIER'" >&2
        exit 5
        ;;
esac

echo "[inner] done"
