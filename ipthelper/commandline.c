#include "commandline.h"

#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

char **split_commandline(const char *command, int *argc)
{
    size_t length, i;
    char **argv, *output;
    char quote = '\0';
    int count = 0, started = 0;

    if (argc == NULL) {
        errno = EINVAL;
        return NULL;
    }
    *argc = 0;
    if (command == NULL) {
        errno = EINVAL;
        return NULL;
    }

    length = strlen(command);
    if (length > INT_MAX || length >= SIZE_MAX / (sizeof(char *) + 1)) {
        errno = E2BIG;
        return NULL;
    }
    /* At most length arguments, plus the terminating NULL. Each input byte
     * contributes at most one output byte, including argument terminators. */
    argv = malloc((length + 1) * (sizeof(char *) + 1));
    if (argv == NULL) return NULL;
    output = (char *)(argv + length + 1);

    for (i = 0; i < length; ++i) {
        char c = command[i];
        char next = command[i + 1];
        if (quote == '\0' && isspace((unsigned char)c)) {
            if (started) {
                *output++ = '\0';
                ++count;
                started = 0;
            }
            continue;
        }
        if (!started) {
            argv[count] = output;
            started = 1;
        }

        /* Match ArgumentHelper's quoting dialect, including escaped single
         * quotes and backslashes inside single-quoted arguments. */
        if (c == '\\' && next != '\0' &&
            (next == '\\' || next == quote ||
             (quote == '\0' && (isspace((unsigned char)next) || next == '\'' || next == '"')))) {
            *output++ = command[++i];
        } else if (quote != '\0') {
            if (c == quote) quote = '\0';
            else *output++ = c;
        } else if (c == '\'' || c == '"') {
            quote = c;
        } else {
            *output++ = c;
        }
    }

    if (quote != '\0') {
        free(argv);
        errno = EINVAL;
        return NULL;
    }
    if (started) {
        *output = '\0';
        ++count;
    }
    argv[count] = NULL;
    *argc = count;
    return argv;
}
