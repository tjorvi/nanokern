// A bounded modern split virtqueue. Addresses are guest physical, confined
// to this device's DMA window. Snapshot the chain before starting host I/O.
#include <stdatomic.h>
#include <stdint.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <string.h>

typedef struct {
    uint64_t addr;
    uint32_t len;
    uint16_t flags, next;
} NanoDesc;

typedef struct {
    uint8_t *memory;
    uint64_t base, length;
    uint64_t desc, avail, used;
    uint16_t size, consumed;
} NanoQueue;

static inline uint8_t *nano_dma(NanoQueue *q, uint64_t addr, uint64_t len) {
    uint64_t start = addr - q->base;
    if (start > q->length || len > q->length - start) return NULL;
    return q->memory + start;
}

static inline int nano_queue_valid(NanoQueue *q) {
    unsigned n = q->size;
    return n && n <= 8 && !(n & (n-1)) && !(q->desc % 16) &&
        !(q->avail % 2) && !(q->used % 4) && nano_dma(q, q->desc, n*16) &&
        nano_dma(q, q->avail, 6 + n*2) && nano_dma(q, q->used, 6 + n*8);
}

// IN, OUT and FLUSH. One data segment, as advertised by SEG_MAX.
// A malformed chain without a safe status byte returns zero used bytes.
static inline uint32_t nano_block_io(NanoQueue *q, int fd, uint64_t capacity,
                                     int ro, uint16_t head) {
    NanoDesc d[3];
    unsigned count = 0;
    for (;;) {
        if (head >= q->size || count == 3) return 0;
        NanoDesc *part = &d[count++];
        memcpy(part, nano_dma(q, q->desc + 16*head, 16), 16);
        if (!(part->flags & 1)) break;
        head = part->next;
    }
    NanoDesc last = d[count-1];
    if (count < 2 || last.len != 1 || last.flags != 2) return 0;
    uint8_t *status = nano_dma(q, last.addr, 1);
    if (!status) return 0;
    *status = 1; // IOERR
    struct { uint32_t type, reserved; uint64_t sector; } req;
    void *header = nano_dma(q, d[0].addr, sizeof req);
    if (!header || d[0].flags != 1 || d[0].len != sizeof req) return 1;
    memcpy(&req, header, sizeof req);
    if (req.type == 4) {
        if (count == 2 && (ro || fcntl(fd, F_FULLFSYNC) == 0 || fsync(fd) == 0)) *status = 0;
        return 1;
    }
    if (req.type > 1) { *status = 2; return 1; } // UNSUPP
    int write = req.type == 1;
    if (count != 3 || (write && ro) || d[1].flags != (write ? 1 : 3)) return 1;
    uint32_t n = d[1].len;
    uint8_t *data = nano_dma(q, d[1].addr, n);
    if (!data || !n || n > 4 * 1024 * 1024 || n % 512 ||
        req.sector >= capacity || n / 512 > capacity - req.sector) return 1;
    uint64_t offset = req.sector * 512;
    for (uint32_t done = 0; done < n;) {
        ssize_t rc = write ? pwrite(fd, data + done, n - done, offset + done)
                           : pread(fd, data + done, n - done, offset + done);
        if (rc < 0 && errno == EINTR) continue;
        if (rc <= 0) return 1;
        done += rc;
    }
    *status = 0;
    return write ? 1 : n + 1;
}

// A release store publishes both the data and the used element before IRQ.
static inline int nano_block_drain(NanoQueue *q, int fd, uint64_t capacity, int ro) {
    uint16_t *avail = (uint16_t *)nano_dma(q, q->avail, 4);
    uint16_t *used = (uint16_t *)nano_dma(q, q->used, 4);
    uint16_t end = __atomic_load_n(avail+1, __ATOMIC_ACQUIRE);
    if ((uint16_t)(end - q->consumed) > q->size) return -1;
    if (q->consumed == end) return 0;
    while (q->consumed != end) {
        unsigned slot = q->consumed % q->size;
        uint16_t head = avail[2+slot];
        uint32_t elem[2] = { head, nano_block_io(q, fd, capacity, ro, head) };
        memcpy(used + 2 + 4*slot, elem, sizeof elem);
        ++q->consumed;
        __atomic_store_n(used+1, q->consumed, __ATOMIC_RELEASE);
    }
    return !(avail[0] & 1);
}
