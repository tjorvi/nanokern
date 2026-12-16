// SQLite operations for one mounted volume. Names are blobs, including
// non-UTF8 Linux filenames. The caller serializes namespace transactions.
typedef int64_t I64;

static int change(const char *sql, I64 a, I64 b, I64 c, I64 d,
                  const void *bytes, int len) {
    sqlite3_stmt *s = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &s, NULL)) return 0;
    I64 args[] = {a,b,c,d};
    int ok = 1, count = sqlite3_bind_parameter_count(s);
    for (int i = 1; i <= count && i <= 4; ++i)
        ok &= !sqlite3_bind_int64(s, i, args[i-1]);
    if (count == 5) ok &= !sqlite3_bind_blob(s, 5, bytes, len, SQLITE_STATIC);
    ok = ok && sqlite3_step(s) == SQLITE_DONE;
    sqlite3_finalize(s);
    return ok;
}

#define update(sql,a,b,c,d) change(sql,a,b,c,d,NULL,0)

// A page freed in the running transaction stays out of free_pages until
// the free commits: reused sooner, a crash could leave the old file
// pointing at the new file's data. On failure the whole running
// transaction is gone.
int commit_changes(void) {
    if (sqlite3_get_autocommit(db)) return 1;
    if (exec_sql("INSERT INTO free_pages SELECT dev_page FROM freeing; DELETE FROM freeing")
        && exec_sql("COMMIT")) return 1;
    if (!sqlite3_get_autocommit(db)) exec_sql("ROLLBACK");
    return 0;
}

// Ten inode fields and the number of allocated pages, followed by the
// symlink target. Return the target length, or a negative errno.
int inode_info(I64 ino, I64 *out) {
    sqlite3_stmt *s = NULL;
    const char *sql = "SELECT ino,mode,uid,gid,nlink,size,atime_ns,mtime_ns,ctime_ns,birthtime_ns,"
        "(SELECT count(*) FROM extents WHERE ino=?1),target FROM inodes WHERE ino=?1";
    if (sqlite3_prepare_v2(db, sql, -1, &s, NULL)) return -5;
    int result = -5;
    if (!sqlite3_bind_int64(s, 1, ino)) {
        int rc = sqlite3_step(s);
        if (rc == SQLITE_DONE) result = -2;
        if (rc == SQLITE_ROW) {
            for (int i = 0; i < 11; i++) out[i] = sqlite3_column_int64(s, i);
            const void *target = sqlite3_column_blob(s, 11);
            int n = sqlite3_column_bytes(s, 11);
            if (n <= 4096 && (!n || target)) {
                if (n) memcpy(out + 11, target, n);
                result = n;
            }
        }
    }
    sqlite3_finalize(s);
    return result;
}

// Keyset pagination. Never split a directory entry across replies.
int directory(I64 parent, unsigned char *buf, int capacity, int keylen) {
    sqlite3_stmt *s = NULL;
    const char *sql = "SELECT d.ino,i.mode,d.name FROM dirents d JOIN inodes i ON d.ino=i.ino"
                      " WHERE d.parent=? AND d.name>? ORDER BY d.name";
    if (sqlite3_prepare_v2(db, sql, -1, &s, NULL)) return -5;
    int used = 0;
    if (sqlite3_bind_int64(s, 1, parent) || sqlite3_bind_blob(s, 2, buf, keylen, SQLITE_TRANSIENT))
        used = -5;
    while (used >= 0) {
        int rc = sqlite3_step(s);
        if (rc == SQLITE_DONE) break;
        if (rc != SQLITE_ROW) { used = -5; break; }
        I64 ino = sqlite3_column_int64(s, 0);
        const void *name = sqlite3_column_blob(s, 2);
        int n = sqlite3_column_bytes(s, 2);
        if (!name || n < 1 || n > 255) { used = -5; break; }
        if (used + 10 + n > capacity) break;
        memcpy(buf + used, &ino, 8);
        buf[used+8] = (sqlite3_column_int(s, 1) >> 12) & 15;
        buf[used+9] = n;
        memcpy(buf + used + 10, name, n);
        used += 10 + n;
    }
    sqlite3_finalize(s);
    return used;
}

static int touch_parent(I64 parent, I64 delta, I64 now) {
    return update("UPDATE inodes SET nlink=nlink+?2,ctime_ns=?3,mtime_ns=?3"
                  " WHERE ino=?1 AND (mode & 61440)=16384", parent,delta,now,0)
        && sqlite3_changes(db);
}

I64 add_entry(I64 parent, const unsigned char *name, int len, int mode,
              int target_len, I64 source, I64 now) {
    int dir = (mode & 61440) == 16384;
    if (!touch_parent(parent, dir, now)) return -5;
    if (source) {
        if (!update("UPDATE inodes SET nlink=nlink+1,ctime_ns=?2 WHERE ino=?1 AND (mode & 61440)!=16384",
                    source,now,0,0) || !sqlite3_changes(db)) return -5;
    } else {
        if (!change("INSERT INTO inodes(ino,mode,nlink,size,atime_ns,mtime_ns,ctime_ns,birthtime_ns,target)"
                    " SELECT value,?1,?2,?3,?4,?4,?4,?4,?5 FROM meta WHERE key='next_ino'",
                    mode,1+dir,target_len,now,target_len ? name+len : NULL,target_len)
            || !sqlite3_changes(db)) return -5;
        source = sqlite3_last_insert_rowid(db);
        if (!exec_sql("UPDATE meta SET value=value+1 WHERE key='next_ino'")) return -5;
    }
    return change("INSERT INTO dirents(parent,ino,name) VALUES(?1,?2,?5)",
                  parent,source,0,0,name,len) ? source : -5;
}

int remove_entry(I64 parent, const void *name, int len, I64 ino, int dir, I64 now) {
    return touch_parent(parent, -dir, now)
        && change("DELETE FROM dirents WHERE parent=?1 AND ino=?2 AND name=?5",
                  parent,ino,0,0,name,len) && sqlite3_changes(db)
        && update("UPDATE inodes SET nlink=nlink-?2,ctime_ns=?3 WHERE ino=?1",ino,1+dir,now,0);
}

// A zero link count is durable while descriptions still reference the node.
// On recovery all old descriptions are gone.
int collect_orphans(I64 ino) {
    return update("INSERT INTO freeing SELECT dev_page FROM extents WHERE ino IN"
                  " (SELECT ino FROM inodes WHERE nlink=0 AND (?1=0 OR ino=?1))",ino,0,0,0)
        && update("DELETE FROM extents WHERE ino IN"
                  " (SELECT ino FROM inodes WHERE nlink=0 AND (?1=0 OR ino=?1))",ino,0,0,0)
        && update("DELETE FROM xattrs WHERE ino IN"
                  " (SELECT ino FROM inodes WHERE nlink=0 AND (?1=0 OR ino=?1))",ino,0,0,0)
        && update("DELETE FROM inodes WHERE nlink=0 AND (?1=0 OR ino=?1)",ino,0,0,0);
}

int resize_inode(I64 ino, I64 size, I64 now) {
    I64 first = size / SUPER + !!(size % SUPER);
    return update("INSERT INTO freeing SELECT dev_page FROM extents WHERE ino=?1 AND file_page>=?2",ino,first,0,0)
        && update("DELETE FROM extents WHERE ino=?1 AND file_page>=?2",ino,first,0,0)
        && update("UPDATE inodes SET size=?2,mtime_ns=?3,ctime_ns=?3 WHERE ino=?1",ino,size,now,0);
}

int attributes(I64 ino, int field, I64 a, I64 b, I64 now) {
    switch (field) {
    case 0: return update("UPDATE inodes SET mode=(mode & 61440) | (?2 & 4095),ctime_ns=?3 WHERE ino=?1",
                          ino,a,now,0);
    case 1: return update("UPDATE inodes SET uid=coalesce(nullif(?2,4294967295),uid),"
                          "gid=coalesce(nullif(?3,4294967295),gid),ctime_ns=?4 WHERE ino=?1",ino,a,b,now);
    case 2: return update("UPDATE inodes SET atime_ns=?2,mtime_ns=?3,ctime_ns=?4 WHERE ino=?1",ino,a,b,now);
    default: return 0;
    }
}

// All tmpfs instances share a page allocator and one in-memory connection.
// Runtime roots are independent trees. No changes to the persistent format.
I64 tmp_root(int mode, I64 uid, I64 gid, I64 now) {
    if (!update("INSERT INTO inodes(ino,mode,uid,gid,nlink,atime_ns,mtime_ns,ctime_ns,birthtime_ns,volume)"
                " SELECT value,?1,?2,?3,2,?4,?4,?4,?4,value FROM meta WHERE key='next_ino'",
                mode,uid,gid,now) || !sqlite3_changes(db)) return -1;
    I64 root = sqlite3_last_insert_rowid(db);
    return exec_sql("UPDATE meta SET value=value+1 WHERE key='next_ino'") ? root : -1;
}

int drop_tmp(I64 root) {
    return root > 1
        && update("INSERT INTO freeing SELECT dev_page FROM extents WHERE ino IN"
                  " (SELECT ino FROM inodes WHERE volume=?1)",root,0,0,0)
        && update("DELETE FROM extents WHERE ino IN (SELECT ino FROM inodes WHERE volume=?1)",root,0,0,0)
        && update("DELETE FROM xattrs WHERE ino IN (SELECT ino FROM inodes WHERE volume=?1)",root,0,0,0)
        && update("DELETE FROM dirents WHERE parent IN (SELECT ino FROM inodes WHERE volume=?1)",root,0,0,0)
        && update("DELETE FROM inodes WHERE volume=?1",root,0,0,0);
}

I64 tmp_used(I64 root) {
    sqlite3_stmt *s = NULL;
    const char *sql = "SELECT count(*) FROM inodes JOIN extents USING(ino) WHERE volume=?";
    if (sqlite3_prepare_v2(db,sql,-1,&s,NULL)) return -1;
    I64 n = scalar(s,root,SQLITE_OK);
    sqlite3_finalize(s);
    return n;
}

I64 used_pages(void) {
    sqlite3_stmt *s = NULL;
    if (sqlite3_prepare_v2(db,"SELECT count(*) FROM extents",-1,&s,NULL)) return -5;
    I64 n = sqlite3_step(s) == SQLITE_ROW ? sqlite3_column_int64(s,0) : -5;
    sqlite3_finalize(s);
    return n;
}

// The link count, -1 for no such inode or -2 for an error.
I64 link_count(I64 ino) {
    sqlite3_stmt *s = NULL;
    if (sqlite3_prepare_v2(db,"SELECT nlink FROM inodes WHERE ino=?",-1,&s,NULL)) return -2;
    I64 links = scalar(s, ino, SQLITE_OK);
    sqlite3_finalize(s);
    return links;
}

// The caller has checked for cycles and incompatible targets. If a target
// exists, its removal and this move are in the same transaction.
int move_entry(I64 from, I64 to, I64 ino, int dir, const unsigned char *names,
               int oldlen, int newlen, I64 now) {
    return touch_parent(from, -dir, now) && touch_parent(to, dir, now)
        && change("DELETE FROM dirents WHERE parent=?1 AND ino=?2 AND name=?5",
                  from,ino,0,0,names,oldlen) && sqlite3_changes(db)
        && change("INSERT INTO dirents(parent,ino,name) VALUES(?1,?2,?5)",
                  to,ino,0,0,names+oldlen,newlen)
        && update("UPDATE inodes SET ctime_ns=?2 WHERE ino=?1",ino,now,0,0);
}

// Extended attributes per inode. Older read-only images may lack the table, in
// which case get returns -ENODATA (-61) and list returns 0.
int xattr_set(I64 ino, const void *name, int nlen, const void *val, int vlen, int flags, I64 now) {
    if (flags) {
        sqlite3_stmt *q = NULL;
        if (sqlite3_prepare_v2(db, "SELECT 1 FROM xattrs WHERE ino=?1 AND name=?2", -1, &q, NULL)) return -5;
        int rc = SQLITE_ERROR;
        if (!sqlite3_bind_int64(q, 1, ino) && !sqlite3_bind_blob(q, 2, name, nlen, SQLITE_STATIC))
            rc = sqlite3_step(q);
        sqlite3_finalize(q);
        if (rc != SQLITE_ROW && rc != SQLITE_DONE) return -5;
        if ((flags & 1) && rc == SQLITE_ROW) return -17;  // XATTR_CREATE -> EEXIST
        if ((flags & 2) && rc == SQLITE_DONE) return -61; // XATTR_REPLACE -> ENODATA
    }
    sqlite3_stmt *s = NULL;
    if (sqlite3_prepare_v2(db, "INSERT OR REPLACE INTO xattrs(ino,name,value) VALUES(?1,?2,?3)", -1, &s, NULL)) return -5;
    int ok = !sqlite3_bind_int64(s, 1, ino)
        && !sqlite3_bind_blob(s, 2, name, nlen, SQLITE_STATIC)
        && !sqlite3_bind_blob(s, 3, val, vlen, SQLITE_STATIC)
        && sqlite3_step(s) == SQLITE_DONE;
    sqlite3_finalize(s);
    if (!ok) return -5;
    return update("UPDATE inodes SET ctime_ns=?2 WHERE ino=?1", ino, now, 0, 0) ? 0 : -5;
}

int xattr_get(I64 ino, const void *name, int nlen, void *out, int cap) {
    sqlite3_stmt *s = NULL;
    if (sqlite3_prepare_v2(db, "SELECT value FROM xattrs WHERE ino=?1 AND name=?2", -1, &s, NULL)) return -61;
    int result = -5;
    if (!sqlite3_bind_int64(s, 1, ino) && !sqlite3_bind_blob(s, 2, name, nlen, SQLITE_STATIC)) {
        int rc = sqlite3_step(s);
        if (rc == SQLITE_DONE) result = -61; // ENODATA
        else if (rc == SQLITE_ROW) {
            const void *val = sqlite3_column_blob(s, 0);
            int n = sqlite3_column_bytes(s, 0);
            if (cap == 0) result = n;
            else if (n > cap) result = -34; // ERANGE
            else {
                if (n && val) memcpy(out, val, n);
                result = n;
            }
        }
    }
    sqlite3_finalize(s);
    return result;
}

int xattr_list(I64 ino, unsigned char *out, int cap) {
    sqlite3_stmt *s = NULL;
    if (sqlite3_prepare_v2(db, "SELECT name FROM xattrs WHERE ino=?1 ORDER BY name", -1, &s, NULL)) return 0;
    int total = 0;
    if (sqlite3_bind_int64(s, 1, ino)) total = -5;
    while (total >= 0) {
        int rc = sqlite3_step(s);
        if (rc == SQLITE_DONE) break;
        if (rc != SQLITE_ROW) { total = -5; break; }
        const void *name = sqlite3_column_blob(s, 0);
        int n = sqlite3_column_bytes(s, 0);
        if (n <= 0 || !name) continue;
        if (cap > 0) {
            if (total + n + 1 > cap) { total = -34; break; }
            memcpy(out + total, name, n);
            out[total + n] = 0;
        }
        total += n + 1;
    }
    sqlite3_finalize(s);
    return total;
}

int xattr_remove(I64 ino, const void *name, int nlen, I64 now) {
    sqlite3_stmt *s = NULL;
    if (sqlite3_prepare_v2(db, "DELETE FROM xattrs WHERE ino=?1 AND name=?2", -1, &s, NULL)) return -5;
    int ok = !sqlite3_bind_int64(s, 1, ino)
        && !sqlite3_bind_blob(s, 2, name, nlen, SQLITE_STATIC)
        && sqlite3_step(s) == SQLITE_DONE;
    sqlite3_finalize(s);
    if (!ok) return -5;
    if (!sqlite3_changes(db)) return -61; // ENODATA
    return update("UPDATE inodes SET ctime_ns=?2 WHERE ino=?1", ino, now, 0, 0) ? 0 : -5;
}
