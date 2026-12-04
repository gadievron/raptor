#!/usr/bin/env bash
# Provision signed Ubuntu dependencies with bounded independent mirror fallback.
set -euo pipefail
mode=${1:?expected packages, playwright or packages-playwright}
shift
playwright_python=
case "$mode" in
  packages) (($#)) || exit 64 ;;
  playwright)
    [[ $# == 1 && $1 == /* && -x $1 ]] || exit 64
    playwright_python=$1
    shift
    ;;
  packages-playwright)
    [[ $# -ge 2 && $1 == /* && -x $1 ]] || exit 64
    playwright_python=$1
    shift
    ;;
  *) exit 64 ;;
esac
requested_count=$#
requested_packages=("$@")
# Read the running Ubuntu release: do not turn a resolute runner into noble.
. /etc/os-release
[[ ${ID:-} == ubuntu && ${VERSION_CODENAME:-} =~ ^[a-z][a-z0-9]*$ ]] || exit 65
[[ $(dpkg --print-architecture) == amd64 ]] || exit 65
[[ -r "/usr/share/keyrings/ubuntu-archive-keyring.gpg" ]] || exit 65
apt_work=$(mktemp -d "/tmp/raptor-ci-apt.XXXXXXXX")
trap 'rm -rf -- "$apt_work"' EXIT
# apt's unprivileged downloader must traverse this owned, source-only tree.
chmod 755 "$apt_work"
mkdir -m 755 "$apt_work/archives"
for stage in primary fallback; do
  mkdir -m 755 "$apt_work/$stage"
  stage_dir=$apt_work/$stage
  mkdir -m 755 "$stage_dir/lists"
  if [[ $stage == primary ]]; then
    archive=https://archive.ubuntu.com/ubuntu
    security=https://security.ubuntu.com/ubuntu
  else
    archive=https://mirrors.kernel.org/ubuntu
    security=$archive
  fi
  for pocket in "$VERSION_CODENAME" "$VERSION_CODENAME-updates" "$VERSION_CODENAME-security"; do
    uri=$archive
    [[ $pocket != *-security ]] || uri=$security
    printf 'deb [signed-by=/usr/share/keyrings/ubuntu-archive-keyring.gpg] %s %s main restricted universe multiverse\n' "$uri" "$pocket"
  done > "$stage_dir/sources.list"
  cat > "$stage_dir/apt.conf" <<APT
Dir::Etc::sourcelist "$stage_dir/sources.list";
Dir::Etc::sourceparts "-";
Dir::State::lists "$stage_dir/lists";
Dir::Cache::archives "$apt_work/archives";
Acquire::http::Timeout "20";
Acquire::https::Timeout "20";
Acquire::Retries "2";
Acquire::AllowInsecureRepositories "false";
Acquire::AllowDowngradeToInsecureRepositories "false";
APT::Get::AllowUnauthenticated "false";
APT::Update::Error-Mode "any";
APT
  export APT_CONFIG=$stage_dir/apt.conf
  printf 'Ubuntu dependency setup: stage=%s release=%s archive=%s\n' "$stage" "$VERSION_CODENAME" "$archive" >&2
  # Per-connection limits alone multiply across all package downloads.
  # Bound acquisition so an unavailable primary cannot consume the step's
  # entire budget. No dpkg operation runs inside these timeout groups.
  if timeout --signal=TERM --kill-after=5s 45s apt-get -o APT::Update::Error-Mode=any update; then
    # Bash 3.2 treats expansion of an empty array as unset under nounset.
    packages=()
    package_count=$requested_count
    if ((requested_count)); then
      packages=("${requested_packages[@]}")
    fi
    if [[ -n $playwright_python ]]; then
      # Playwright 1.60 reports its apt simulation as a checked package list.
      # Parse data only: never evaluate a shell command from tool output.
      if plan=$(timeout --signal=TERM --kill-after=5s 15s \
          "$playwright_python" -m playwright install-deps --dry-run chromium); then
        plan_status=0
      else
        plan_status=$?
      fi
      if [[ $plan_status == 0 && $plan == 'All system dependencies are installed.' ]]; then
        :
      elif [[ $plan_status == 1 ]]; then
        # Parse in this shell: Bash 3.2 has no mapfile, and a pipeline
        # would discard the validated package array in a subshell.
        header='^Missing system dependencies \(([1-9][0-9]*)\):$'
        plan_count=0
        expected_count=
        while IFS= read -r line; do
          if [[ -z $expected_count ]]; then
            if [[ ! $line =~ $header ]]; then
              printf 'Unexpected Playwright dependency plan; refusing package install\n' >&2
              exit 65
            fi
            expected_count=${BASH_REMATCH[1]}
            continue
          fi
          package=${line#'  '}
          if [[ $line != "  $package" \
                || ! $package =~ ^[a-z0-9][a-z0-9+.-]*(:[a-z0-9][a-z0-9-]*)?$ ]]; then
            printf 'Invalid package in Playwright dependency plan\n' >&2
            exit 65
          fi
          packages+=("$package")
          plan_count=$((plan_count + 1))
          package_count=$((package_count + 1))
        done <<< "$plan"
        if [[ $expected_count != "$plan_count" ]]; then
          printf 'Unexpected Playwright dependency plan; refusing package install\n' >&2
          exit 65
        fi
      else
        printf 'Playwright dependency planning failed status=%s\n' "$plan_status" >&2
        [[ $plan_status != 0 ]] || plan_status=65
        exit "$plan_status"
      fi
    fi
    ((package_count)) || exit 0
    if timeout --signal=TERM --kill-after=5s 90s apt-get install -y --no-install-recommends \
        --download-only -- "${packages[@]}"; then
      # The same scoped archive cache supplies the offline install. Let
      # package configuration finish; mirror retries cannot fix dpkg errors.
      if apt-get install -y --no-install-recommends --no-download -- "${packages[@]}"; then
        exit 0
      else
        status=$?
        printf 'Ubuntu dependency setup: offline install failed status=%s\n' "$status" >&2
        exit "$status"
      fi
    else
      status=$?
      printf 'Ubuntu dependency setup: stage=%s acquisition failed status=%s\n' "$stage" "$status" >&2
    fi
  else
    status=$?
    printf 'Ubuntu dependency setup: stage=%s index refresh failed status=%s\n' "$stage" "$status" >&2
  fi
done
printf 'Ubuntu dependency setup failed on both signed archive routes\n' >&2
exit "$status"
