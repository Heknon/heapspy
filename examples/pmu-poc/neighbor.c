/* A noisy neighbour: streams through a large buffer forever, evicting the
 * shared L3 and using memory bandwidth. One process per CPU it runs on.
 * Build: cc -O2 -o neighbor neighbor.c */
#include <stdlib.h>
#include <stdint.h>
#include <stdio.h>

int main(int argc, char **argv) {
    size_t mb = argc > 1 ? strtoul(argv[1], 0, 10) : 512;
    size_t n = mb * 1024 * 1024 / sizeof(uint64_t);
    uint64_t *buf = malloc(n * sizeof(uint64_t));
    if (!buf) { perror("malloc"); return 1; }
    for (size_t i = 0; i < n; i++) buf[i] = i;
    volatile uint64_t sink = 0;
    for (;;) {
        /* One write per cache line: every line is pulled in and dirtied. */
        for (size_t i = 0; i < n; i += 8) { buf[i] += 1; }
        sink += buf[n / 2];
    }
}
