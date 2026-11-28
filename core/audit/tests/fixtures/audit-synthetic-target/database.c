/*
 * Synthetic user-store lookup — fixture for the audit e2e suites.
 *
 * Never compiled: parsed only.  lookup_user carries the classic
 * tainted-parameter-to-sink shapes (snprintf with a caller-supplied
 * string, strcpy into a caller buffer) that the taint approximation
 * and sink discovery must surface.
 *
 * No preprocessor macros: the CFG builder refuses functions whose
 * body mentions an unexpanded macro name.
 */

#include <stddef.h>
#include <stdio.h>
#include <string.h>

struct user_row {
    char name[64];
    int uid;
};

static struct user_row g_users[8];
static int g_user_count;

int store_user(const char *name, int uid)
{
    if (name == NULL)
        return -1;
    if (g_user_count >= 8)
        return -1;
    strncpy(g_users[g_user_count].name, name, 63);
    g_users[g_user_count].uid = uid;
    g_user_count++;
    return 0;
}

int lookup_user(const char *username, char *result, size_t result_len)
{
    char query[256];
    int i;

    if (username == NULL)
        return -1;
    if (result == NULL)
        return -1;

    snprintf(query, sizeof(query),
             "SELECT uid FROM users WHERE name = '%s'", username);

    for (i = 0; i < g_user_count; i++) {
        if (strcmp(g_users[i].name, username) == 0) {
            strcpy(result, username);
            return g_users[i].uid;
        }
    }

    (void)result_len;
    return -1;
}
