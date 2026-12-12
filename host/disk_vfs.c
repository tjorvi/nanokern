// SQLite VFS for the Python DiskFS owner. Python holds a flock on the image
// for the entire connection and passes a borrowed descriptor as /nano/<fd>.
// EXCLUSIVE locking keeps SQLite's WAL index in process memory.
#include <sqlite3ext.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include "../diskfs/image.h"

typedef struct {
    sqlite3_file base;
    int fd, stream;
    uint64_t size;
} File;

static int identify(const char *name, File *f) {
    int end = 0;
    if (!name || sscanf(name, "/nano/%d%n", &f->fd, &end) != 1 || f->fd < 0)
        return SQLITE_CANTOPEN;
    const char *suffix = name + end;
    if (!*suffix) f->stream = DB;
    else if (!strcmp(suffix, "-wal")) f->stream = WAL;
    else if (!strcmp(suffix, "-journal")) f->stream = JOURNAL;
    else return SQLITE_CANTOPEN;
    ImageHeader h;
    if (pread(f->fd, &h, sizeof h, 0) != sizeof h || memcmp(h.magic, "NANODSK1", 8))
        return SQLITE_NOTADB;
    f->size = h.length[f->stream];
    return f->size <= INT64_MAX / 16 ? SQLITE_OK : SQLITE_CORRUPT;
}

static int write_all(int fd, const char *buf, int n, uint64_t off) {
    while (n) {
        ssize_t done = pwrite(fd, buf, n, off);
        if (done < 0 && errno == EINTR) continue;
        if (done <= 0) return errno == ENOSPC ? SQLITE_FULL : SQLITE_IOERR_WRITE;
        buf += done;
        off += done;
        n -= done;
    }
    return SQLITE_OK;
}

static int resize(File *f, uint64_t size) {
    if (size == f->size) return SQLITE_OK;
    int rc = write_all(f->fd, (const char *)&size, sizeof size, 8 + 8 * f->stream);
    if (rc != SQLITE_OK) return rc;
    f->size = size;
    return SQLITE_OK;
}

static int transfer(File *f, char *buf, int n, sqlite3_int64 off, int writing) {
    if (off < 0 || n < 0 || off > INT64_MAX / 16 - n) return SQLITE_IOERR;
    while (n) {
        int take = STRIPE - off % STRIPE;
        if (take > n) take = n;
        uint64_t pos = image_offset(f->stream, off);
        if (writing) {
            int rc = write_all(f->fd, buf, take, pos);
            if (rc != SQLITE_OK) return rc;
        } else {
            if ((uint64_t)off >= f->size) {
                memset(buf, 0, n);
                return SQLITE_IOERR_SHORT_READ;
            }
            if ((uint64_t)take > f->size - off) take = f->size - off;
            ssize_t got = pread(f->fd, buf, take, pos);
            if (got < 0 && errno == EINTR) continue;
            if (got <= 0) return SQLITE_IOERR_READ;
            take = got;
        }
        off += take;
        buf += take;
        n -= take;
    }
    return writing && (uint64_t)off > f->size ? resize(f, off) : SQLITE_OK;
}

static int read_db(sqlite3_file *f, void *buf, int n, sqlite3_int64 off) {
    return transfer((File *)f, buf, n, off, 0);
}
static int write_db(sqlite3_file *f, const void *buf, int n, sqlite3_int64 off) {
    return transfer((File *)f, (char *)buf, n, off, 1);
}
static int truncate_db(sqlite3_file *file, sqlite3_int64 size) {
    File *f = (File *)file;
    if (size < 0 || size > INT64_MAX / 16) return SQLITE_IOERR_TRUNCATE;
    uint64_t old = f->size;
    int rc = resize(f, size);
    if (rc != SQLITE_OK) return rc;
    // Release only this stream's blocks. The other streams may extend past it.
    for (uint64_t off = size; off < old; ) {
        uint64_t n = STRIPE - off % STRIPE;
        if (n > old - off) n = old - off;
        fpunchhole_t hole = { .fp_offset = image_offset(f->stream, off), .fp_length = n };
        if (fcntl(f->fd, F_PUNCHHOLE, &hole)) break;
        off += n;
    }
    return SQLITE_OK;
}
static int size_db(sqlite3_file *file, sqlite3_int64 *out) {
    *out = ((File *)file)->size;
    return SQLITE_OK;
}
static int sync_db(sqlite3_file *file, int flags) {
    return fsync(((File *)file)->fd) ? SQLITE_IOERR_FSYNC : SQLITE_OK;
}
static int close_db(sqlite3_file *file) { return SQLITE_OK; }
static int lock(sqlite3_file *file, int mode) { return SQLITE_OK; }
static int reserved(sqlite3_file *file, int *out) { *out = 0; return SQLITE_OK; }
static int control(sqlite3_file *file, int op, void *arg) { return SQLITE_NOTFOUND; }
static int sector(sqlite3_file *file) { return 4096; }
static int capabilities(sqlite3_file *file) { return 0; }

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
    File f;
    int rc = identify(name, &f);
    if (rc != SQLITE_OK || f.stream == DB) return SQLITE_IOERR_DELETE;
    rc = truncate_db(&f.base, 0);
    return rc == SQLITE_OK && sync ? sync_db(&f.base, 0) : rc;
}
static int access_db(sqlite3_vfs *v, const char *name, int flags, int *out) {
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

int sqlite3_extension_init(sqlite3 *db, char **error, const sqlite3_api_routines *api) {
    static sqlite3_vfs vfs;
    vfs = *api->vfs_find(NULL);
    vfs.iVersion = 1;
    vfs.zName = "nanodisk";
    vfs.szOsFile = sizeof(File);
    vfs.xOpen = open_db;
    vfs.xDelete = delete_db;
    vfs.xAccess = access_db;
    vfs.xFullPathname = path;
    int rc = api->vfs_register(&vfs, 0);
    return rc == SQLITE_OK ? SQLITE_OK_LOAD_PERMANENTLY : rc;
}
