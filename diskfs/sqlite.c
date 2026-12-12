// One connection and one exclusive block device per native worker.
#include "sqlite3.h"
#include <stdint.h>
#include <string.h>

extern int storage_read(uint64_t offset, void *dst, int n);
extern int storage_write(uint64_t offset, const void *src, int n);
extern int storage_flush(void);
static int writable;

static const char *select_image(const char *name, int *fd) {
    *fd = 0;
    return name && !strncmp(name, "volume", 6) ? name + 6 : NULL;
}
static int read_some(int fd, void *buf, int n, uint64_t off) {
    return storage_read(off, buf, n);
}
static int write_all(int fd, const char *buf, int n, uint64_t off) {
    if (!writable) return SQLITE_READONLY;
    return storage_write(off, buf, n) ? SQLITE_OK : SQLITE_IOERR_WRITE;
}
static int sync_image(int fd) { return storage_flush() ? SQLITE_OK : SQLITE_IOERR_FSYNC; }
static int discard_range(int fd, uint64_t off, uint64_t len) { return 0; }
static int capabilities(sqlite3_file *file) { return writable ? 0 : SQLITE_IOCAP_IMMUTABLE; }

#include "vfs.h"

uint64_t data_offset(uint64_t page) { return image_offset(DATA, page * SUPER); }

// Seed SQLite's WAL salts from the virtual counter. No cryptographic use.
static int randomness(sqlite3_vfs *v, int n, char *out) {
    for (int i = 0; i < n; i += 8) {
        uint64_t ticks;
        __asm__ volatile("isb; mrs %0, cntvct_el0" : "=r"(ticks));
        memcpy(out + i, &ticks, n - i < 8 ? n - i : 8);
    }
    return n;
}
int sqlite3_os_init(void) {
    static sqlite3_vfs vfs = { .mxPathname = 64, .xRandomness = randomness };
    configure_image_vfs(&vfs);
    return sqlite3_vfs_register(&vfs, 1);
}
int sqlite3_os_end(void) { return SQLITE_OK; }

static sqlite3 *db;
static sqlite3_stmt *child, *info, *extent;

int mount_db(int rw) {
    static _Alignas(16) unsigned char heap[4 * 1024 * 1024];
    writable = rw;
    ImageHeader header;
    if (storage_read(0, &header, sizeof header) != sizeof header ||
        memcmp(header.magic, "NANODSK1", 8) || !header.length[DB] ||
        header.length[DB] > INT64_MAX / 16 || (!rw && (header.length[WAL] || header.length[JOURNAL]))) return 0;
    if (sqlite3_config(SQLITE_CONFIG_HEAP, heap, sizeof heap, 64) ||
        sqlite3_initialize() ||
        sqlite3_open_v2("volume", &db, rw ? SQLITE_OPEN_READWRITE : SQLITE_OPEN_READONLY, NULL)) return 0;
    if (rw && sqlite3_exec(db, "PRAGMA locking_mode=EXCLUSIVE; PRAGMA journal_mode=WAL;"
                                "PRAGMA synchronous=FULL", NULL, NULL, NULL)) return 0;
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

static int exec_sql(const char *sql) {
    return sqlite3_exec(db, sql, NULL, NULL, NULL) == SQLITE_OK;
}

int begin_write(void) { return writable && exec_sql("BEGIN IMMEDIATE"); }
void abort_write(void) { exec_sql("ROLLBACK"); }

// Reserve the lowest recycled page or extend the high water mark. All
// allocator changes and the inode update commit in the same transaction.
int64_t allocate_page(int64_t ino, int64_t index) {
    sqlite3_stmt *s = NULL;
    const char *pick = "SELECT coalesce((SELECT min(dev_page) FROM free_pages),"
                       "(SELECT value FROM meta WHERE key='next_page'))";
    if (sqlite3_prepare_v2(db, pick, -1, &s, NULL)) return -1;
    int64_t page = sqlite3_step(s) == SQLITE_ROW ? sqlite3_column_int64(s, 0) : -1;
    sqlite3_finalize(s);
    if (page < 0 || page > INT64_MAX / (2 * SUPER)) return -1;
    if (!exec_sql("DELETE FROM free_pages WHERE dev_page=(SELECT min(dev_page) FROM free_pages)"))
        return -1;
    if (!sqlite3_changes(db) && (!exec_sql("UPDATE meta SET value=value+1 WHERE key='next_page'")
                                || !sqlite3_changes(db))) return -1;
    if (sqlite3_prepare_v2(db, "INSERT INTO extents VALUES (?,?,?)", -1, &s, NULL)) return -1;
    int ok = !sqlite3_bind_int64(s, 1, ino) && !sqlite3_bind_int64(s, 2, index)
          && !sqlite3_bind_int64(s, 3, page) && sqlite3_step(s) == SQLITE_DONE;
    sqlite3_finalize(s);
    return ok ? page : -1;
}

int commit_write(int64_t ino, int64_t end, int64_t now) {
    sqlite3_stmt *s = NULL;
    const char *sql = "UPDATE inodes SET size=max(size,?2),mtime_ns=?3,ctime_ns=?3 WHERE ino=?1";
    if (sqlite3_prepare_v2(db, sql, -1, &s, NULL)) return 0;
    int ok = !sqlite3_bind_int64(s, 1, ino) && !sqlite3_bind_int64(s, 2, end)
          && !sqlite3_bind_int64(s, 3, now) && sqlite3_step(s) == SQLITE_DONE && sqlite3_changes(db);
    sqlite3_finalize(s);
    return ok && exec_sql("COMMIT");
}

int sync_db_image(void) {
    return !writable || (storage_flush() &&
        sqlite3_wal_checkpoint_v2(db, "main", SQLITE_CHECKPOINT_TRUNCATE, NULL, NULL) == SQLITE_OK &&
        storage_flush());
}

int unmount_db(void) {
    sqlite3_finalize(child);
    sqlite3_finalize(info);
    sqlite3_finalize(extent);
    return sync_db_image() && sqlite3_close(db) == SQLITE_OK;
}
