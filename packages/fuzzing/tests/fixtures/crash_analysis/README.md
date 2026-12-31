# /crash-analysis local fixture

A self-contained test fixture for verifying the crash-analysis pipeline
without depending on a remote bug tracker or git repository.

## Contents

- `crashme.c` — heap-use-after-free triggered by specific stdin input
- `bug-report.json` — pre-built report in the schema crash-report-fetcher produces

## Setup

The /crash-analysis command expects a bug-tracker URL and a git repo URL.
To use this fixture locally, skip the fetch stage and supply the pre-built
`bug-report.json` directly:

    # Initialise a local git repo
    mkdir -p /tmp/crashme-repo && cd /tmp/crashme-repo
    git init && cp <this-dir>/crashme.c .
    git add crashme.c && git commit -m "initial"

    # Copy the pre-built bug report into the output directory
    cp <this-dir>/bug-report.json "$OUTPUT_DIR/"

    # Build with ASAN
    gcc -g -O0 -fsanitize=address -o crashme crashme.c

    # Reproduce the crash
    echo crash | ./crashme

ASAN reports heap-use-after-free at `crashme.c:21` (printf after free).
The root cause is the `free(buf)` on line 18 followed by a read of `buf`
on line 21.
