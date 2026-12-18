// One connection and one exclusive block device per native worker.
#include "sqlite3.h"
#include <stdint.h>
#include <string.h>

extern int storage_read(uint64_t offset, void *dst, int n);
extern int storage_write(uint64_t offset, const void *src, int n);
extern int storage_write_end(uint64_t offset, const void *src, int n);
extern int storage_push(void);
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
static int write_end(int fd, const char *buf, int n, uint64_t off) {
    if (!writable) return SQLITE_READONLY;
    return storage_write_end(off, buf, n) ? SQLITE_OK : SQLITE_IOERR_WRITE;
}
static int sync_image(int fd) { return storage_flush() ? SQLITE_OK : SQLITE_IOERR_FSYNC; }
static int discard_range(int fd, uint64_t off, uint64_t len) { return 0; }
static int capabilities(sqlite3_file *file) { return writable ? 0 : SQLITE_IOCAP_IMMUTABLE; }

// One image, and the block driver's writes cost a round trip each.
#define DEFER_LENGTHS
#include "vfs.h"

// The same namespace implementation can back an ephemeral mount. Its
// database is in memory and its data pages never reach the block driver.
static int ephemeral;
uint64_t data_offset(uint64_t page) {
    return ephemeral ? page * SUPER : image_offset(DATA, page * SUPER);
}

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

typedef struct {
    sqlite3 *conn;
    sqlite3_stmt *lookup, *info, *extent;
    int rw;
    int64_t next_ino, next_page, free_count;
    int meta_dirty; // bit 0: next_ino, bit 1: next_page
    int64_t saved_ino, saved_page, saved_free;
    int saved_dirty;
} Database;
static Database mounts[2];
static Database *cur = &mounts[0];

// Every statement the VFS runs is a string literal, so its address names
// it. A connection compiles each one the first time and keeps it, reset and
// unbound between runs (limits.rs, files::STATEMENTS: mirror it there).
// Past that many, a new statement fails and so does its operation (-EIO).
#define STATEMENTS 128
static const char *kept_sql[2][STATEMENTS];
static sqlite3_stmt *kept[2][STATEMENTS];
// Where the file server counts compiles and runs; nowhere until it says.
static uint64_t uncounted[2];
static uint64_t *prepared = &uncounted[0], *runs = &uncounted[1];
void count_statements(uint64_t *compiles, uint64_t *uses) { prepared = compiles; runs = uses; }

static sqlite3_stmt *statement(const char *sql) {
    // By the connection in use, so a statement never runs on another.
    int index = db && db == mounts[1].conn;
    int i = (int)(((uintptr_t)sql >> 3) % STATEMENTS);
    const char **keys = kept_sql[index];
    for (int n = 0; n < STATEMENTS; n++, i = (i + 1) % STATEMENTS) {
        if (keys[i] == sql) { ++*runs; return kept[index][i]; }
        if (keys[i]) continue;
        sqlite3_stmt *s = NULL;
        if (sqlite3_prepare_v3(db, sql, -1, SQLITE_PREPARE_PERSISTENT, &s, NULL) || !s) return NULL;
        keys[i] = sql;
        kept[index][i] = s;
        ++*prepared;
        ++*runs;
        return s;
    }
    return NULL;
}

// Ready a kept statement for its next run, releasing what it holds.
static void done(sqlite3_stmt *s) {
    sqlite3_reset(s);
    sqlite3_clear_bindings(s);
}

static void forget_statements(int index) {
    for (int i = 0; i < STATEMENTS; i++) {
        sqlite3_finalize(kept[index][i]);
        kept[index][i] = NULL;
        kept_sql[index][i] = NULL;
    }
}

void select_db(int index) {
    cur = &mounts[index];
    db = cur->conn; child = cur->lookup; info = cur->info; extent = cur->extent;
    writable = cur->rw;
    ephemeral = index;
}

// memsys5 rounds each allocation up to a power of two, so a 16 KiB disk
// page with its header takes 32 KiB. The block worker keeps a small static
// heap. The file server lends a larger one from its grant before the first
// mount, as EL1 RAM cannot hold it: the disk's page cache (cache_size below)
// takes half, and tmpfs volumes and statements share the rest.
static _Alignas(16) unsigned char static_heap[4 * 1024 * 1024];
static void *heap = static_heap;
static int heap_size = sizeof static_heap;

void use_heap(void *base, int size) { heap = base; heap_size = size; }

static int init_db(void) {
    static int ready;
    if (!ready) ready = !sqlite3_config(SQLITE_CONFIG_HEAP, heap, heap_size, 64) && !sqlite3_initialize();
    return ready;
}

static int prepare_mount(int index);

int mount_tmp(void) {
    if (mounts[1].conn) return 1;
    writable = 1;
    if (!init_db()) return 0;
    db = NULL;
    child = info = extent = NULL;
    if (sqlite3_open(":memory:", &db)) goto fail;
    const char *schema =
        "CREATE TABLE meta(key TEXT PRIMARY KEY,value INTEGER) WITHOUT ROWID;"
        "INSERT INTO meta VALUES('next_ino',2),('next_page',0);"
        "CREATE TABLE inodes(ino INTEGER PRIMARY KEY,mode,uid DEFAULT 0,gid DEFAULT 0,nlink,"
        "size DEFAULT 0,atime_ns,mtime_ns,ctime_ns,birthtime_ns,target,volume INTEGER);"
        "INSERT INTO inodes VALUES(1,17407,0,0,2,0,0,0,0,0,NULL,1);"
        "CREATE TABLE dirents(parent,name,ino,PRIMARY KEY(parent,name)) WITHOUT ROWID;"
        // The root inode is a stable volume identity even through binds.
        "CREATE INDEX by_volume ON inodes(volume);"
        "CREATE TRIGGER inherit_volume AFTER INSERT ON dirents BEGIN"
        " UPDATE inodes SET volume=(SELECT volume FROM inodes WHERE ino=new.parent)"
        " WHERE ino=new.ino AND volume IS NULL; END;"
        "CREATE TABLE extents(ino,file_page,dev_page,PRIMARY KEY(ino,file_page)) WITHOUT ROWID;"
        "CREATE TABLE xattrs(ino,name,value,PRIMARY KEY(ino,name)) WITHOUT ROWID;"
        "CREATE TABLE free_pages(dev_page INTEGER PRIMARY KEY);"
        "CREATE TABLE freeing(dev_page INTEGER PRIMARY KEY);";
    if (!sqlite3_exec(db, schema, NULL, NULL, NULL) && prepare_mount(1)) return 1;
fail:
    forget_statements(1);
    sqlite3_finalize(child);
    sqlite3_finalize(info);
    sqlite3_finalize(extent);
    sqlite3_close(db);
    select_db(0);
    return 0;
}

int mount_db(int rw) {
    writable = rw;
    lengths_known = lengths_unsaved = 0; // Read them from this mount's image.
    ImageHeader header;
    if (storage_read(0, &header, sizeof header) != sizeof header ||
        memcmp(header.magic, "NANODSK1", 8) || !header.length[DB] ||
        header.length[DB] > INT64_MAX / 16 || (!rw && (header.length[WAL] || header.length[JOURNAL]))) return 0;
    if (!init_db() ||
        sqlite3_open_v2("volume", &db, rw ? SQLITE_OPEN_READWRITE : SQLITE_OPEN_READONLY, NULL)) return 0;
    if (rw && sqlite3_exec(db, "PRAGMA locking_mode=EXCLUSIVE; PRAGMA journal_mode=WAL;"
                                "PRAGMA synchronous=NORMAL;"
                                // Restart the log at its start after a checkpoint, so
                                // that its frames append (see write_end in vfs.h).
                                "PRAGMA journal_size_limit=0;"
                                // Pages freed by the running transaction wait here
                                // until it commits. See commit_changes.
                                "CREATE TEMP TABLE freeing(dev_page INTEGER PRIMARY KEY);"
                                "CREATE TABLE IF NOT EXISTS xattrs(ino,name,value,PRIMARY KEY(ino,name)) WITHOUT ROWID",
                                NULL, NULL, NULL)) return 0;
    // Half the heap at memsys5's rounding, or SQLite's default for the small one.
    if (heap_size > (int)sizeof static_heap) {
        char pragma[48];
        sqlite3_snprintf(sizeof pragma, pragma, "PRAGMA cache_size=-%d", heap_size / 4096);
        if (sqlite3_exec(db, pragma, NULL, NULL, NULL)) return 0;
    }
    sqlite3_stmt *check = NULL;
    if (sqlite3_prepare_v2(db, "SELECT count(*) FROM meta WHERE (key='version' AND value=1)"
                               " OR (key='page_size' AND value=16384)", -1, &check, NULL) ||
        sqlite3_step(check) != SQLITE_ROW || sqlite3_column_int(check, 0) != 2) return 0;
    sqlite3_finalize(check);
    return prepare_mount(0);
}

static int load_counters(Database *m) {
    sqlite3_stmt *s = NULL;
    int ok = 1;
    if (sqlite3_prepare_v2(db, "SELECT value FROM meta WHERE key='next_ino'", -1, &s, NULL)
        || sqlite3_step(s) != SQLITE_ROW) ok = 0;
    else m->next_ino = sqlite3_column_int64(s, 0);
    sqlite3_finalize(s); s = NULL;
    if (ok && (sqlite3_prepare_v2(db, "SELECT value FROM meta WHERE key='next_page'", -1, &s, NULL)
        || sqlite3_step(s) != SQLITE_ROW)) ok = 0;
    else if (ok) m->next_page = sqlite3_column_int64(s, 0);
    sqlite3_finalize(s); s = NULL;
    if (ok && (sqlite3_prepare_v2(db, "SELECT count(*) FROM free_pages", -1, &s, NULL)
        || sqlite3_step(s) != SQLITE_ROW)) ok = 0;
    else if (ok) m->free_count = sqlite3_column_int64(s, 0);
    sqlite3_finalize(s);
    m->meta_dirty = 0;
    return ok;
}

static int prepare_mount(int index) {
    int ok = !sqlite3_prepare_v2(db, "SELECT ino FROM dirents WHERE parent=? AND name=?", -1, &child, NULL)
        && !sqlite3_prepare_v2(db, "SELECT size FROM inodes WHERE ino=? AND (mode & 61440) IN (32768,4096)", -1, &info, NULL)
        && !sqlite3_prepare_v2(db, "SELECT dev_page FROM extents WHERE ino=? AND file_page=?", -1, &extent, NULL);
    if (ok) {
        mounts[index] = (Database){db,child,info,extent,writable,0,0,0,0,0,0,0,0};
        cur = &mounts[index];
        ok = load_counters(cur);
    }
    return ok;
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
int64_t lookup_mode(int64_t parent, const void *name, int len, int64_t *mode) {
    sqlite3_stmt *s = statement(
        "SELECT d.ino,i.mode FROM dirents d JOIN inodes i ON d.ino=i.ino"
        " WHERE d.parent=?1 AND d.name=?2");
    if (!s) return -2;
    int64_t value = -2;
    if (!sqlite3_bind_int64(s, 1, parent) && !sqlite3_bind_blob(s, 2, name, len, SQLITE_STATIC)) {
        int rc = sqlite3_step(s);
        if (rc == SQLITE_DONE) value = -1;
        if (rc == SQLITE_ROW && sqlite3_column_int64(s, 0) >= 0) {
            value = sqlite3_column_int64(s, 0);
            *mode = sqlite3_column_int64(s, 1);
        }
    }
    done(s);
    return value;
}
int64_t inode_mode(int64_t ino) {
    sqlite3_stmt *s = statement("SELECT mode FROM inodes WHERE ino=?1");
    return s ? scalar(s, ino, SQLITE_OK) : -2;
}
int64_t file_size(int64_t ino) { return scalar(info, ino, SQLITE_OK); }
int64_t dev_page(int64_t ino, int64_t page) {
    return scalar(extent, ino, sqlite3_bind_int64(extent, 2, page));
}

// One statement, run to completion.
static int exec_sql(const char *sql) {
    sqlite3_stmt *s = statement(sql);
    if (!s) return 0;
    int rc;
    while ((rc = sqlite3_step(s)) == SQLITE_ROW) {}
    done(s);
    return rc == SQLITE_DONE;
}

// A writable volume keeps one running transaction. Operations that can
// roll back alone use a savepoint; ones that only fail on EIO skip it.
int begin_tx(void) {
    return writable && (!sqlite3_get_autocommit(db) || exec_sql("BEGIN IMMEDIATE"));
}
int begin_write(void) {
    cur->saved_ino = cur->next_ino;
    cur->saved_page = cur->next_page;
    cur->saved_free = cur->free_count;
    cur->saved_dirty = cur->meta_dirty;
    return begin_tx() && exec_sql("SAVEPOINT op");
}
void abort_write(void) {
    cur->next_ino = cur->saved_ino;
    cur->next_page = cur->saved_page;
    cur->free_count = cur->saved_free;
    cur->meta_dirty = cur->saved_dirty;
    exec_sql("ROLLBACK TO op") && exec_sql("RELEASE op");
}
int end_write(void) { return exec_sql("RELEASE op"); }
int in_transaction(void) { return !sqlite3_get_autocommit(db); }
// Only the persistent volume batches. An ephemeral one commits each operation.
int batching(void) { return writable && !ephemeral; }

// Reserve the lowest recycled page or extend the high water mark. All
// allocator changes and the inode update commit in the same transaction.
int64_t allocate_page(int64_t ino, int64_t index) {
    int64_t page = -1;
    if (cur->free_count > 0) {
        sqlite3_stmt *s = statement("SELECT min(dev_page) FROM free_pages");
        if (!s) return -1;
        if (sqlite3_step(s) == SQLITE_ROW && sqlite3_column_type(s, 0) != SQLITE_NULL)
            page = sqlite3_column_int64(s, 0);
        done(s);
        if (page >= 0) {
            if (!(s = statement("DELETE FROM free_pages WHERE dev_page=?1"))) return -1;
            int ok = !sqlite3_bind_int64(s, 1, page) && sqlite3_step(s) == SQLITE_DONE;
            done(s);
            if (!ok) return -1;
            cur->free_count--;
        } else {
            cur->free_count = 0;
        }
    }
    if (page < 0) {
        page = cur->next_page;
        if (page < 0 || page > INT64_MAX / (2 * SUPER)) return -1;
        cur->next_page = page + 1;
        cur->meta_dirty |= 2;
    }
    if (page < 0 || page > INT64_MAX / (2 * SUPER)) return -1;
    sqlite3_stmt *s = statement("INSERT INTO extents VALUES (?,?,?)");
    if (!s) return -1;
    int ok = !sqlite3_bind_int64(s, 1, ino) && !sqlite3_bind_int64(s, 2, index)
          && !sqlite3_bind_int64(s, 3, page) && sqlite3_step(s) == SQLITE_DONE;
    done(s);
    return ok ? page : -1;
}

int extend_file(int64_t ino, int64_t end, int64_t now) {
    sqlite3_stmt *s = statement("UPDATE inodes SET size=max(size,?2),mtime_ns=?3,ctime_ns=?3 WHERE ino=?1");
    if (!s) return 0;
    int ok = !sqlite3_bind_int64(s, 1, ino) && !sqlite3_bind_int64(s, 2, end)
          && !sqlite3_bind_int64(s, 3, now) && sqlite3_step(s) == SQLITE_DONE && sqlite3_changes(db);
    done(s);
    return ok;
}

int commit_changes(void);

// Clean the image: commit, then fold the WAL into the database.
int sync_db_image(void) {
    return ephemeral || !writable || (storage_flush() && commit_changes() &&
        sqlite3_wal_checkpoint_v2(db, "main", SQLITE_CHECKPOINT_TRUNCATE, NULL, NULL) == SQLITE_OK &&
        release() == SQLITE_OK && save_lengths(0) == SQLITE_OK && storage_flush());
}

int unmount_db(void) {
    int synced = sync_db_image();
    forget_statements(0);
    sqlite3_finalize(child);
    sqlite3_finalize(info);
    sqlite3_finalize(extent);
    return synced && sqlite3_close(db) == SQLITE_OK;
}

#include "namespace.h"
