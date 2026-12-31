/* Format string vulnerability via stdin — /fuzz E2E test target.
   Compile: gcc -o vuln_format -g -O0 -fno-stack-protector -z execstack -no-pie vuln_format_stdin.c */
#include <stdio.h>

void vulnerable(void) {
    char input[256];
    if (fgets(input, sizeof(input), stdin) == NULL)
        return;
    printf(input);
}

int main(void) {
    vulnerable();
    return 0;
}
