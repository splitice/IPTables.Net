#ifndef IPTHELPER_COMMANDLINE_H
#define IPTHELPER_COMMANDLINE_H

/* Split quoting and escaping without shell expansion. The returned arguments
 * and their strings share one allocation, released with free(argv).
 * On error, return NULL, set errno, and leave *argc at zero. */
char **split_commandline(const char *command, int *argc);

#endif
