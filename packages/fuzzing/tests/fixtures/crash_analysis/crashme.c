/* Heap-use-after-free — /crash-analysis E2E test target.
   Build with ASAN: gcc -g -O0 -fsanitize=address -o crashme crashme.c
   Trigger:         echo crash | ./crashme */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(void) {
    char input[64];
    if (fgets(input, sizeof(input), stdin) == NULL)
        return 0;

    char *buf = malloc(32);
    if (!buf) return 1;
    strncpy(buf, input, 31);
    buf[31] = '\0';

    free(buf);

    if (strcmp(input, "crash\n") == 0)
        printf("after free: %s\n", buf);

    return 0;
}
