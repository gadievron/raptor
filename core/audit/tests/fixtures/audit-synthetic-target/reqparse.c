/*
 * Synthetic HTTP request parser — fixture for the audit e2e suites.
 *
 * Never compiled: parsed only (tree-sitter call graph, CFG builder,
 * taint approximation).  The shapes are deliberate test subjects:
 *
 *   - parse_headers: cyclomatic complexity above the block-review
 *     threshold, several branches on the caller-supplied buffer, and
 *     memcpy sinks fed directly by the tainted parameter.
 *   - to_lowercase: trivially simple — must NOT trigger block review.
 *   - is_valid_method: calls only comparison helpers — must be
 *     sink-unreachable (scope narrowing subject).
 *
 * No preprocessor macros: the CFG builder refuses functions whose
 * body mentions an unexpanded macro name.
 */

#include <stddef.h>
#include <string.h>
#include <ctype.h>

struct header {
    char name[64];
    char value[256];
};

struct request {
    char method[16];
    struct header headers[32];
    int header_count;
    int keep_alive;
};

/* Comparison helper for the sink-free validator below. */
static int method_matches(const char *candidate, const char *expected)
{
    return strcmp(candidate, expected) == 0;
}

/* Sink-free validator: no dangerous calls, no path to one.  The
 * parameter must not feed a memory-sink-shaped callee directly
 * (even strcmp counts as a mechanical taint flow), so comparison
 * goes through method_matches. */
int is_valid_method(const char *method)
{
    if (method_matches(method, "GET"))
        return 1;
    if (method_matches(method, "POST"))
        return 1;
    if (method_matches(method, "HEAD"))
        return 1;
    return 0;
}

/* Simple helper: complexity far below the block-review threshold. */
void to_lowercase(char *name)
{
    size_t i;

    for (i = 0; name[i] != '\0'; i++)
        name[i] = (char)tolower((unsigned char)name[i]);
}

/* Complex parser: CC > 10, taint-dependent branches, memcpy sinks. */
int parse_headers(char *buf, size_t len, struct request *req)
{
    size_t i = 0;
    size_t start;
    size_t name_len;
    size_t value_len;

    req->header_count = 0;
    req->keep_alive = 0;

    if (len == 0)
        return -1;

    memcpy(req->method, buf, sizeof(req->method) - 1);

    while (i < len) {
        if (buf[i] == '\r') {
            i++;
            continue;
        }
        if (buf[i] == '\n') {
            i++;
            continue;
        }

        start = i;
        while (i < len && buf[i] != ':')
            i++;
        if (i >= len)
            return -1;
        name_len = i - start;
        if (name_len >= sizeof(req->headers[0].name))
            name_len = sizeof(req->headers[0].name) - 1;
        memcpy(req->headers[req->header_count].name,
               buf + start, name_len);
        to_lowercase(req->headers[req->header_count].name);

        i++;
        while (i < len && buf[i] == ' ')
            i++;
        start = i;
        while (i < len && buf[i] != '\r' && buf[i] != '\n')
            i++;
        value_len = i - start;
        if (value_len >= sizeof(req->headers[0].value))
            value_len = sizeof(req->headers[0].value) - 1;
        memcpy(req->headers[req->header_count].value,
               buf + start, value_len);

        if (strcmp(req->headers[req->header_count].name,
                   "connection") == 0)
            req->keep_alive = 1;

        req->header_count++;
        if (req->header_count >= 32)
            break;
    }

    return req->header_count;
}
