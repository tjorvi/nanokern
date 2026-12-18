// Exercise the runner's descriptor validation independently of the driver.
#include <assert.h>
#include <stdio.h>
#include "../src/runner/macos/VirtQueue.h"

int main(void) {
    _Alignas(16) uint8_t mem[2048] = {0};
    NanoQueue q = {mem, 0, sizeof mem, 0, 128, 256, 8, 0};
    assert(nano_queue_valid(&q));
    q.desc = UINT64_MAX - 15;
    assert(!nano_queue_valid(&q));
    q.desc = 0;
    q.size = 7;
    assert(!nano_queue_valid(&q));
    q.size = 8;
    NanoDesc *d = (NanoDesc *)mem;
    d[0] = (NanoDesc){512, 16, 1, 1};
    d[1] = (NanoDesc){1024, 512, 1, 2};
    d[2] = (NanoDesc){544, 1, 2, 0};
    mem[512] = 1; // OUT
    FILE *image = tmpfile();
    assert(image);
    int fd = fileno(image);
    assert(nano_block_io(&q, fd, 1, 1, 0) == 1 && mem[544] == 1);
    assert(lseek(fd, 0, SEEK_END) == 0);
    d[1].next = 0;
    assert(!nano_block_io(&q, fd, 1, 0, 0));
    d[1].next = 2;
    d[1].addr = 2000;
    assert(nano_block_io(&q, fd, 1, 0, 0) == 1 && mem[544] == 1);
    d[1].addr = 1024;
    mem[520] = 1;
    assert(nano_block_io(&q, fd, 1, 0, 0) == 1 && mem[544] == 1);
    mem[520] = 0;
    assert(lseek(fd, 0, SEEK_END) == 0);
    // A single valid request across a 16-bit index wrap.
    q.consumed = UINT16_MAX;
    mem[1024] = 42;
    assert(nano_block_drain(&q, fd, 1, 0) == 1);
    assert(q.consumed == 0 && mem[544] == 0);
    uint8_t byte;
    assert(pread(fd, &byte, 1, 0) == 1 && byte == 42);
    mem[130] = 9;
    assert(nano_block_drain(&q, fd, 1, 0) == -1);
    fclose(image);
    puts("block queue checks passed");
}
