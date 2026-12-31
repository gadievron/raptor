/* Heap buffer overflow via stdin — /fuzz E2E test target.
   Compile: gcc -o vuln_heap -g -O0 -fno-stack-protector -z execstack -no-pie vuln_heap_stdin.c */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void vulnerable(void) {
    char *buf = malloc(32);
    if (!buf) return;
    char input[256];
    if (fgets(input, sizeof(input), stdin) == NULL) {
        free(buf);
        return;
    }
    memcpy(buf, input, strlen(input));
    free(buf);
}

int main(void) {
    vulnerable();
    return 0;
}
