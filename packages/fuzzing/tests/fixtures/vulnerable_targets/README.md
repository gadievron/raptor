# Vulnerable test targets for /fuzz E2E testing

Small C programs with known vulnerabilities that read from **stdin**,
suitable for AFL/AFL++ fuzzing.

## Programs

| File | Vulnerability | CWE |
|------|--------------|-----|
| `vuln_stack_stdin.c` | Stack buffer overflow via `strcpy` | CWE-120 |
| `vuln_format_stdin.c` | Format string via `printf(input)` | CWE-134 |
| `vuln_heap_stdin.c` | Heap overflow via unbounded `memcpy` | CWE-122 |

## Compilation

Standard (for crash testing):

    gcc -o vuln_stack -g -O0 -fno-stack-protector -z execstack -no-pie vuln_stack_stdin.c

AFL-instrumented (for fuzzing):

    afl-clang-fast -o vuln_stack_afl -g -O0 -fno-stack-protector -z execstack -no-pie vuln_stack_stdin.c

## Usage with /fuzz

    /fuzz --binary vuln_stack_afl --input-mode stdin --sandbox target_run --duration 60
