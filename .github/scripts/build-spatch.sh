#!/usr/bin/env bash
# Put the pinned Coccinelle release on PATH: the build that is already in
# PREFIX when it works, otherwise a new one.
# Usage: build-spatch.sh [PREFIX]   (a folder that the caller can write)
#        build-spatch.sh --pin      (only print the pinned version and commit)
set -euo pipefail
build_root="$(mktemp -d "$RUNNER_TEMP/coccinelle-build.XXXXXX")"
prefix="${1:-$build_root/install}"
# Keep the existing image recipe as the single release/commit pin authority.
python - .github/docker/ci-deps.Dockerfile > "$build_root/pin" <<'PY_SPATCH_PIN'
from pathlib import Path
import re
import sys
source = Path(sys.argv[1]).read_text().replace('\\\n', ' ')
versions = re.findall(r'git clone --depth 1 --branch ([0-9]+\.[0-9]+\.[0-9]+)\s+https://github.com/coccinelle/coccinelle\b', source)
commits = re.findall(r'test "\$\(git -C /tmp/coccinelle rev-parse HEAD\)"\s*=\s*"([0-9a-f]{40})"', source)
if len(versions) != 1 or len(commits) != 1:
    raise SystemExit('one pinned Coccinelle image recipe is required')
if './configure --enable-python --with-python=/usr/bin/python3' not in source:
    raise SystemExit('the image system-Python scripting configuration is required')
print(versions[0], commits[0])
PY_SPATCH_PIN
if [[ "${1:-}" == --pin ]]; then
  cat "$build_root/pin"
  exit
fi
read -r version commit < "$build_root/pin"
printf '%s\n' \
  '@r@' \
  'position p;' \
  '@@' \
  'chroot(...)@p;' \
  '' \
  '@script:python depends on r@' \
  'p << r.p;' \
  '@@' \
  'print("COCCIRESULT:canary")' \
  > "$build_root/canary.cocci"
printf 'int main(void)\n{\n    chroot("/jail");\n    return 0;\n}\n' > "$build_root/canary.c"
# Without Python scripting spatch finds nothing and still succeeds.
check() (
  cd "$build_root"
  "$prefix/bin/spatch" --version &&
    "$prefix/bin/spatch" --sp-file "$build_root/canary.cocci" "$build_root/canary.c" --no-show-diff \
      | grep -qx 'COCCIRESULT:canary'
)
if [[ -e "$prefix/bin/spatch" || -L "$prefix/bin/spatch" ]]; then
  if check; then
    printf '%s\n' "$prefix/bin" >> "$GITHUB_PATH"
    exit
  fi
  echo "The build in $prefix does not work; building again."
  rm -rf "${prefix:?}"/*
fi
sudo bash .github/scripts/with-ubuntu-apt.sh packages \
  git ca-certificates ocaml ocaml-findlib make gcc \
  autoconf automake pkg-config patch python3 python3-dev jq build-essential
git clone --depth 1 --branch "$version" \
  https://github.com/coccinelle/coccinelle "$build_root/source"
test "$(git -C "$build_root/source" rev-parse HEAD)" = "$commit"
cd "$build_root/source"
./autogen
./configure --enable-python --with-python=/usr/bin/python3 \
  --prefix="$prefix"
make -j"$(nproc)"
make install
check
printf '%s\n' "$prefix/bin" >> "$GITHUB_PATH"
echo "built=true" >> "${GITHUB_OUTPUT:-/dev/null}"
