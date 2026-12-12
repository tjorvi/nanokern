// One immutable, checkpointed database per worker. The runner supplies bytes,
// never SQL. An active WAL would require a different mount protocol.
#include "sqlite3.h"
#include "image.h"
#include <stdint.h>
#include <string.h>

extern int storage_read(uint64_t offset, void *dst, int n);
static ImageHeader header;

static int db_read(sqlite3_file *f, void *dst, int n, sqlite3_int64 offset) {
    if (offset < 0 || n < 0) return SQLITE_IOERR_READ;
    memset(dst, 0, n);
    while (n) {
        if ((uint64_t)offset >= header.length[DB]) return SQLITE_IOERR_SHORT_READ;
        int take = STRIPE - offset % STRIPE;
        if (take > n) take = n;
        if ((uint64_t)take > header.length[DB] - offset) take = header.length[DB] - offset;
        if (storage_read(image_offset(DB, offset), dst, take) != take) return SQLITE_IOERR_READ;
        offset += take;
        dst = (char *)dst + take;
        n -= take;
    }
    return SQLITE_OK;
}

static int db_size(sqlite3_file *f, sqlite3_int64 *size) {
    *size = header.length[DB];
    return SQLITE_OK;
}

uint64_t data_offset(uint64_t page) {
    return image_offset(DATA, page * SUPER);
}

static int close_db(sqlite3_file *f) { return SQLITE_OK; }
static int lock(sqlite3_file *f, int mode) { return SQLITE_OK; }
static int reserved(sqlite3_file *f, int *out) { *out = 0; return SQLITE_OK; }
static int control(sqlite3_file *f, int op, void *arg) { return SQLITE_NOTFOUND; }
static int sector(sqlite3_file *f) { return 4096; }
static int characteristics(sqlite3_file *f) { return SQLITE_IOCAP_IMMUTABLE; }

static int open_db(sqlite3_vfs *v, const char *name, sqlite3_file *f, int flags, int *out) {
    static const sqlite3_io_methods methods = {
        .iVersion = 1, .xClose = close_db, .xRead = db_read, .xFileSize = db_size,
        .xLock = lock, .xUnlock = lock, .xCheckReservedLock = reserved,
        .xFileControl = control, .xSectorSize = sector, .xDeviceCharacteristics = characteristics,
    };
    if (!(flags & SQLITE_OPEN_MAIN_DB) || !(flags & SQLITE_OPEN_READONLY)
        || !name || strcmp(name, "meta.sqlite")) return SQLITE_CANTOPEN;
    if (out) *out = SQLITE_OPEN_READONLY;
    f->pMethods = &methods;
    return SQLITE_OK;
}

static int path(sqlite3_vfs *v, const char *name, int n, char *out) {
    if (strlen(name) >= (size_t)n) return SQLITE_CANTOPEN;
    memcpy(out, name, strlen(name) + 1);
    return SQLITE_OK;
}

static int access_db(sqlite3_vfs *v, const char *name, int flags, int *out) {
    *out = flags != SQLITE_ACCESS_READWRITE && !strcmp(name, "meta.sqlite");
    return SQLITE_OK;
}

int sqlite3_os_init(void) {
    static sqlite3_vfs vfs = {
        .iVersion = 1, .szOsFile = sizeof(sqlite3_file), .mxPathname = 64,
        .zName = "volume", .xOpen = open_db, .xAccess = access_db, .xFullPathname = path,
    };
    return sqlite3_vfs_register(&vfs, 1);
}
int sqlite3_os_end(void) { return SQLITE_OK; }

static sqlite3_stmt *child, *info, *extent;

int mount_db(void) {
    static _Alignas(16) unsigned char heap[4 * 1024 * 1024];
    sqlite3 *db = NULL;
    if (storage_read(0, &header, sizeof header) != sizeof header ||
        memcmp(header.magic, "NANODSK1", 8) || !header.length[DB] ||
        header.length[DB] > INT64_MAX / 16 || header.length[WAL] || header.length[JOURNAL]) return 0;
    if (sqlite3_config(SQLITE_CONFIG_HEAP, heap, sizeof heap, 64) ||
        sqlite3_initialize() ||
        sqlite3_open_v2("meta.sqlite", &db, SQLITE_OPEN_READONLY, NULL)) return 0;
    sqlite3_stmt *check = NULL;
    if (sqlite3_prepare_v2(db, "SELECT count(*) FROM meta WHERE (key='version' AND value=1)"
                               " OR (key='page_size' AND value=16384)", -1, &check, NULL) ||
        sqlite3_step(check) != SQLITE_ROW || sqlite3_column_int(check, 0) != 2) return 0;
    sqlite3_finalize(check);
    return !sqlite3_prepare_v2(db, "SELECT ino FROM dirents WHERE parent=? AND name=?", -1, &child, NULL)
        && !sqlite3_prepare_v2(db, "SELECT size FROM inodes WHERE ino=? AND (mode & 61440)=32768", -1, &info, NULL)
        && !sqlite3_prepare_v2(db, "SELECT dev_page FROM extents WHERE ino=? AND file_page=?", -1, &extent, NULL);
}

// DiskFS stores nonnegative values. Keep an absent row distinct from I/O failure.
static int64_t scalar(sqlite3_stmt *s, int64_t ino, int bind_result) {
    int64_t value = -2;
    if (!bind_result && !sqlite3_bind_int64(s, 1, ino)) {
        int rc = sqlite3_step(s);
        if (rc == SQLITE_DONE) value = -1;
        if (rc == SQLITE_ROW && sqlite3_column_int64(s, 0) >= 0)
            value = sqlite3_column_int64(s, 0);
    }
    sqlite3_reset(s);
    sqlite3_clear_bindings(s);
    return value;
}

int64_t lookup(int64_t parent, const void *name, int len) {
    return scalar(child, parent, sqlite3_bind_blob(child, 2, name, len, SQLITE_STATIC));
}
int64_t file_size(int64_t ino) { return scalar(info, ino, SQLITE_OK); }
int64_t dev_page(int64_t ino, int64_t page) {
    return scalar(extent, ino, sqlite3_bind_int64(extent, 2, page));
}
