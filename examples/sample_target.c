/*
 * sample_target.c - clean demo binary for NeuroCloak's obfuscate-bin command.
 *
 * Build:
 *     gcc -O2 -o sample_target examples/sample_target.c
 * Poison:
 *     neurocloak obfuscate-bin ./sample_target -o ./sample_target.nc
 * Verify (should still run):
 *     ./sample_target.nc 12345
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static uint64_t fnv1a(const char *s)
{
    uint64_t hash = 0xcbf29ce484222325ULL;
    while (*s) {
        hash ^= (uint8_t)*s++;
        hash *= 0x100000001b3ULL;
    }
    return hash;
}

static int collatz_steps(long n)
{
    int steps = 0;
    while (n != 1 && steps < 1000) {
        n = (n % 2 == 0) ? n / 2 : 3 * n + 1;
        steps++;
    }
    return steps;
}

int main(int argc, char **argv)
{
    const char *seed_str = (argc > 1) ? argv[1] : "neurocloak";
    long seed = strtol(seed_str, NULL, 10);
    if (seed <= 0) {
        seed = (long)(fnv1a(seed_str) % 1000L) + 1L;
    }

    printf("fnv1a(\"%s\") = 0x%016llx\n",
           seed_str, (unsigned long long)fnv1a(seed_str));
    printf("collatz(%ld) converges in %d steps\n", seed, collatz_steps(seed));
    return 0;
}
