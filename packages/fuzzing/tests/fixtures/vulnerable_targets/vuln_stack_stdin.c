/* Stack buffer overflow via stdin — /fuzz E2E test target.
   Compile: gcc -o vuln_stack -g -O0 -fno-stack-protector -z execstack -no-pie vuln_stack_stdin.c */
#include <stdio.h>
#include <string.h>

void vulnerable(void) {
    char buf[32];
    char input[256];
    if (fgets(input, sizeof(input), stdin) == NULL)
        return;
    strcpy(buf, input);
}

int main(void) {
    vulnerable();
    return 0;
}
