// SQLite file operations shared by host and native DiskFS. Each backend
// supplies byte-range I/O and exclusive ownership of its image, and
// write_end: a write after which the stream holds nothing, so a backend that
// writes whole sectors may fill the rest of the last one with zeros.
#include "image.h"

typedef struct {
    sqlite3_file base;
    int fd, stream;
    uint64_t size;
} File;

// A backend that defines DEFER_LENGTHS has one image and saves a stream's
// growth in the image header only when SQLite syncs, which is when SQLite
// needs it: data past a saved length is lost in a crash, as unsynced data
// may be. Shrinking is saved at once. Without it, every change is saved.
#ifdef DEFER_LENGTHS
static uint64_t lengths[DATA];
static int lengths_known, lengths_unsaved;
#endif

static int identify(const char *name, File *f) {
    const char *suffix = select_image(name, &f->fd);
    if (!suffix) return SQLITE_CANTOPEN;
    if (!*suffix) f->stream = DB;
    else if (!strcmp(suffix, "-wal")) f->stream = WAL;
    else if (!strcmp(suffix, "-journal")) f->stream = JOURNAL;
    else return SQLITE_CANTOPEN;
    ImageHeader h;
    if (read_some(f->fd, &h, sizeof h, 0) != sizeof h || memcmp(h.magic, "NANODSK1", 8))
        return SQLITE_NOTADB;
    f->size = h.length[f->stream];
#ifdef DEFER_LENGTHS
    if (!lengths_known) { memcpy(lengths, h.length, sizeof lengths); lengths_known = 1; }
    f->size = lengths[f->stream];
#endif
    return f->size <= INT64_MAX / 16 ? SQLITE_OK : SQLITE_CORRUPT;
}

#ifdef DEFER_LENGTHS
// All three lengths, in one write to the image's first sector.
static int save_lengths(int fd) {
    if (!lengths_unsaved) return SQLITE_OK;
    int rc = write_all(fd, (const char *)lengths, sizeof lengths, 8);
    if (rc == SQLITE_OK) lengths_unsaved = 0;
    return rc;
}
#endif

static int resize(File *f, uint64_t size) {
    if (size == f->size) return SQLITE_OK;
#ifdef DEFER_LENGTHS
    int grows = size > f->size;
    lengths[f->stream] = f->size = size;
    lengths_unsaved = 1;
    return grows ? SQLITE_OK : save_lengths(f->fd);
#else
    int rc = write_all(f->fd, (const char *)&size, sizeof size, 8 + 8 * f->stream);
    if (rc != SQLITE_OK) return rc;
    f->size = size;
    return SQLITE_OK;
#endif
}

static int transfer(File *f, char *buf, int n, sqlite3_int64 off, int writing) {
    if (off < 0 || n < 0 || off > INT64_MAX / 16 - n) return SQLITE_IOERR;
    while (n) {
        int take = STRIPE - off % STRIPE;
        if (take > n) take = n;
        uint64_t pos = image_offset(f->stream, off);
        if (writing) {
            int rc = (uint64_t)off + take >= f->size ? write_end(f->fd, buf, take, pos)
                                                     : write_all(f->fd, buf, take, pos);
            if (rc != SQLITE_OK) return rc;
        } else {
            if ((uint64_t)off >= f->size) {
                memset(buf, 0, n);
                return SQLITE_IOERR_SHORT_READ;
            }
            if ((uint64_t)take > f->size - off) take = f->size - off;
            int got = read_some(f->fd, buf, take, pos);
            if (got <= 0) return SQLITE_IOERR_READ;
            take = got;
        }
        off += take;
        buf += take;
        n -= take;
    }
    return writing && (uint64_t)off > f->size ? resize(f, off) : SQLITE_OK;
}

// SQLite appends a log frame as a 24-byte header and then its page, two
// writes. The header is held back and goes out with the page, as one. Every
// other operation sends a held write first.
enum { HOLD = 32, JOINED = 8192 };
static struct { File *file; sqlite3_int64 off; int n; char bytes[HOLD]; } held;
static char joined[HOLD + JOINED];

static int release(void) {
    File *f = held.file;
    if (!f) return SQLITE_OK;
    held.file = NULL;
    return transfer(f, held.bytes, held.n, held.off, 1);
}

static int read_db(sqlite3_file *f, void *buf, int n, sqlite3_int64 off) {
    int rc = release();
    return rc != SQLITE_OK ? rc : transfer((File *)f, buf, n, off, 0);
}
static int write_db(sqlite3_file *file, const void *buf, int n, sqlite3_int64 off) {
    File *f = (File *)file;
    if (held.file == f && off == held.off + held.n && n > 0 && n <= JOINED) {
        memcpy(joined, held.bytes, held.n);
        memcpy(joined + held.n, buf, n);
        held.file = NULL;
        return transfer(f, joined, held.n + n, held.off, 1);
    }
    int rc = release();
    if (rc != SQLITE_OK) return rc;
    if (f->stream == WAL && n > 0 && n <= HOLD && off >= 0) {
        held.file = f;
        held.off = off;
        held.n = n;
        memcpy(held.bytes, buf, n);
        return SQLITE_OK;
    }
    return transfer(f, (char *)buf, n, off, 1);
}
static int truncate_db(sqlite3_file *file, sqlite3_int64 size) {
    int held_rc = release();
    if (held_rc != SQLITE_OK) return held_rc;
    File *f = (File *)file;
    if (size < 0 || size > INT64_MAX / 16) return SQLITE_IOERR_TRUNCATE;
    uint64_t old = f->size;
    int rc = resize(f, size);
    if (rc != SQLITE_OK) return rc;
    // Release only this stream's blocks. The other streams may extend past it.
    for (uint64_t off = size; off < old; ) {
        uint64_t n = STRIPE - off % STRIPE;
        if (n > old - off) n = old - off;
        if (!discard_range(f->fd, image_offset(f->stream, off), n)) break;
        off += n;
    }
    return SQLITE_OK;
}
static int size_db(sqlite3_file *file, sqlite3_int64 *out) {
    int rc = release();
    *out = ((File *)file)->size;
    return rc;
}
static int sync_db(sqlite3_file *file, int flags) {
    int rc = release();
#ifdef DEFER_LENGTHS
    if (rc == SQLITE_OK) rc = save_lengths(((File *)file)->fd);
#endif
    return rc != SQLITE_OK ? rc : sync_image(((File *)file)->fd);
}
static int close_db(sqlite3_file *file) { return release(); }
static int lock(sqlite3_file *file, int mode) { return SQLITE_OK; }
static int reserved(sqlite3_file *file, int *out) { *out = 0; return SQLITE_OK; }
static int control(sqlite3_file *file, int op, void *arg) { return SQLITE_NOTFOUND; }
static int sector(sqlite3_file *file) { return 4096; }


static int open_db(sqlite3_vfs *v, const char *name, sqlite3_file *file, int flags, int *out) {
    static const sqlite3_io_methods methods = {
        .iVersion = 1, .xClose = close_db, .xRead = read_db, .xWrite = write_db,
        .xTruncate = truncate_db, .xSync = sync_db, .xFileSize = size_db,
        .xLock = lock, .xUnlock = lock, .xCheckReservedLock = reserved,
        .xFileControl = control, .xSectorSize = sector, .xDeviceCharacteristics = capabilities,
    };
    int rc = identify(name, (File *)file);
    if (rc != SQLITE_OK) return rc;
    file->pMethods = &methods;
    if (out) *out = flags;
    return SQLITE_OK;
}
static int delete_db(sqlite3_vfs *v, const char *name, int sync) {
    if (release() != SQLITE_OK) return SQLITE_IOERR_DELETE;
    File f;
    int rc = identify(name, &f);
    if (rc != SQLITE_OK || f.stream == DB) return SQLITE_IOERR_DELETE;
    rc = truncate_db(&f.base, 0);
    return rc == SQLITE_OK && sync ? sync_db(&f.base, 0) : rc;
}
static int access_db(sqlite3_vfs *v, const char *name, int flags, int *out) {
    if (release() != SQLITE_OK) return SQLITE_IOERR_ACCESS;
    File f;
    int rc = identify(name, &f);
    if (rc != SQLITE_OK) return rc;
    *out = f.stream == DB || f.size != 0;
    return SQLITE_OK;
}
static int path(sqlite3_vfs *v, const char *name, int n, char *out) {
    if (strlen(name) >= (size_t)n) return SQLITE_CANTOPEN;
    memcpy(out, name, strlen(name) + 1);
    return SQLITE_OK;
}

static void configure_image_vfs(sqlite3_vfs *vfs) {
    vfs->iVersion = 1;
    vfs->zName = "nanodisk";
    vfs->szOsFile = sizeof(File);
    vfs->xOpen = open_db;
    vfs->xDelete = delete_db;
    vfs->xAccess = access_db;
    vfs->xFullPathname = path;
}
