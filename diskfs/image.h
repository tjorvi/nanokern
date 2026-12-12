// NANODSK1. Little endian, 16 KiB superblock, then repeating 4 MiB groups.
// DB, WAL and rollback journal each get one 256 KiB stripe per group.
// The remaining thirteen stripes are contiguous file data. Holes cost no blocks.
#pragma once
#include <stdint.h>

enum { SUPER = 16384, STRIPE = 262144, GROUP = 16 * STRIPE };
enum { DB, WAL, JOURNAL, DATA };
typedef struct {
    char magic[8];
    uint64_t length[DATA];
} ImageHeader;

static inline uint64_t image_offset(int stream, uint64_t pos) {
    uint64_t width = stream == DATA ? 13 * STRIPE : STRIPE;
    return SUPER + (pos / width) * GROUP + stream * STRIPE + pos % width;
}
