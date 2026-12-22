#include "commandline.h"

#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void check(const char *input, int expected_count, const char **expected)
{
    int count = -1;
    char **argv = split_commandline(input, &count);
    assert(argv != NULL);
    if (count != expected_count) {
        fprintf(stderr, "Argument count for [%s]: expected %d, got %d\n", input, expected_count, count);
        abort();
    }
    for (int i = 0; i < count; ++i) {
        if (strcmp(argv[i], expected[i]) != 0) {
            fprintf(stderr, "Argument %d for [%s]: expected [%s], got [%s]\n",
                i, input, expected[i], argv[i]);
            abort();
        }
    }
    assert(argv[count] == NULL);
    free(argv);
}

int main(void)
{
    const char *whitespace[] = { "a", "b", "c" };
    const char *empty[] = { "", "", "x" };
    const char *quotes[] = { "two words", "O'Brien", "path\\name" };
    const char *escaped[] = { "it's", "say \"hi\"", "a b" };
    const char *literal[] = { "$HOME", "${HOME}", "*.c", "~", ";", "|", "&", ">" };
    const char *substitution[] = { "prog", "$(printf", "TOKEN)", "`printf", "TOKEN`" };
    const char *comments[] = { "iptables", "-A", "INPUT", "-m", "comment", "--comment", "$(printf TOKEN) `printf TOKEN`", "-j", "ACCEPT" };
    const char *joined[] = { "prefix two words suffix", "back\\slash", "trailing\\" };
    int count;

    check(" \t\r\n", 0, NULL);
    check("", 0, NULL);
    check("a\tb  c\n", 3, whitespace);
    check("'' \"\" x", 3, empty);
    check("'two words' \"O'Brien\" path\\name", 3, quotes);
    check("'it\\'s' \"say \\\"hi\\\"\" a\\ b", 3, escaped);
    check("$HOME ${HOME} *.c ~ ; | & >", 8, literal);
    check("prog $(printf TOKEN) `printf TOKEN`", 5, substitution);
    check("iptables -A INPUT -m comment --comment '$(printf TOKEN) `printf TOKEN`' -j ACCEPT", 9, comments);
    check("prefix' two words 'suffix back\\\\slash trailing\\", 3, joined);

    errno = 0;
    count = -1;
    assert(split_commandline("'unterminated", &count) == NULL);
    assert(count == 0 && errno == EINVAL);
    assert(split_commandline("\"unterminated\\\"", &count) == NULL);
    assert(split_commandline(NULL, &count) == NULL);
    assert(split_commandline("anything", NULL) == NULL);

    /* Exercise the argument-vector and output-buffer bounds. */
    {
        size_t length = 65535;
        char *input = malloc(length + 1);
        char **argv;
        assert(input != NULL);
        memset(input, 'x', length);
        input[length] = '\0';
        argv = split_commandline(input, &count);
        assert(argv != NULL && count == 1 && strlen(argv[0]) == length);
        free(argv);
        for (size_t i = 1; i < length; i += 2) input[i] = ' ';
        argv = split_commandline(input, &count);
        assert(argv != NULL && count == 32768 && argv[count] == NULL);
        free(argv);
        free(input);
    }
    puts("Native command-line tokenizer tests passed.");
    return 0;
}
