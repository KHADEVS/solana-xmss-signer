/*
 * libFuzzer harness: xmsstool's command line, the one place where this
 * project reads hex typed by someone. The input is the arguments, one per
 * line; each is handed over as a heap string of its exact length, so that
 * AddressSanitizer sees one byte too many.
 *
 * Built and run by scripts/test_fuzz.sh.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define main tool_main
#include "../../tools/xmsstool.c"
#undef main

#define MAX_ARGS 10

int LLVMFuzzerInitialize(int *argc, char ***argv);
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void) argc;
    (void) argv;
    /* What the tool prints is not what is looked at here. */
    if (!freopen("/dev/null", "w", stdout)) {
        abort();
    }
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static char name[] = "xmsstool";
    char *args[MAX_ARGS + 2];
    int n = 0, i;
    size_t start = 0, at;

    args[n++] = name;
    for (at = 0; at <= size && n <= MAX_ARGS; at++) {
        if (at == size || data[at] == '\n') {
            size_t len = at - start;
            char *arg = malloc(len + 1);

            if (!arg) {
                abort();
            }
            if (len) {
                memcpy(arg, data + start, len);
            }
            arg[len] = 0;
            /* An argument cannot hold a zero byte: the input ends before it. */
            if (strlen(arg) != len) {
                free(arg);
                break;
            }
            args[n++] = arg;
            start = at + 1;
        }
    }
    args[n] = NULL;
    /* `pk` builds a whole tree and bs04's search tries millions of salts:
     * both too slow to run a million times, and their arguments are read by
     * the code the other commands go through. */
    if (n >= 2 && strcmp(args[1], "pk") != 0 &&
        !(n >= 3 && strcmp(args[1], "search") == 0 && strcmp(args[2], "bs04") == 0)) {
        tool_main(n, args);
    }
    for (i = 1; i < n; i++) {
        free(args[i]);
    }
    return 0;
}
