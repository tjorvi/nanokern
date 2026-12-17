// SQLite VFS for the Python DiskFS owner. Python holds a flock on the image
// for the entire connection and passes a borrowed descriptor as /nano/<fd>.
// EXCLUSIVE locking keeps SQLite's WAL index in process memory.
#include <sqlite3ext.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <stdint.h>

static const char *select_image(const char *name, int *fd) {
    int end = 0;
    if (!name || sscanf(name, "/nano/%d%n", fd, &end) != 1 || *fd < 0) return NULL;
    return name + end;
}

static int read_some(int fd, void *buf, int n, uint64_t off) {
    ssize_t got;
    do { got = pread(fd, buf, n, off); } while (got < 0 && errno == EINTR);
    return (int)got;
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

static int discard_range(int fd, uint64_t off, uint64_t n) {
    fpunchhole_t hole = { .fp_offset = off, .fp_length = n };
    return fcntl(fd, F_PUNCHHOLE, &hole) == 0;
}
static int sync_image(int fd) { return fsync(fd) ? SQLITE_IOERR_FSYNC : SQLITE_OK; }
static int capabilities(sqlite3_file *file) { return 0; }

// Files on the host write any byte range as it is.
static int write_end(int fd, const char *buf, int n, uint64_t off) { return write_all(fd, buf, n, off); }

#include "vfs.h"

int sqlite3_extension_init(sqlite3 *db, char **error, const sqlite3_api_routines *api) {
    static sqlite3_vfs vfs;
    vfs = *api->vfs_find(NULL);
    configure_image_vfs(&vfs);
    int rc = api->vfs_register(&vfs, 0);
    return rc == SQLITE_OK ? SQLITE_OK_LOAD_PERMANENTLY : rc;
}
