// Enable the current guest group and keep its binding through exec and fork.
#define _GNU_SOURCE
#include <stdio.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc < 2) {
        fputs("usage: withnetwork PROGRAM [ARG ...]\n", stderr);
        return 2;
    }
    if (syscall(3901) < 0) {
        perror("withnetwork");
        return 1;
    }
    execvp(argv[1], argv + 1);
    perror(argv[1]);
    return 127;
}
