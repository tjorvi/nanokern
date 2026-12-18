// SQLite operations for one mounted volume. Names are blobs, including
// non-UTF8 Linux filenames. The caller serializes namespace transactions.
typedef int64_t I64;

static int change(const char *sql, I64 a, I64 b, I64 c, I64 d,
                  const void *bytes, int len) {
    sqlite3_stmt *s = statement(sql);
    if (!s) return 0;
    I64 args[] = {a,b,c,d};
    int ok = 1, count = sqlite3_bind_parameter_count(s);
    for (int i = 1; i <= count && i <= 4; ++i)
        ok &= !sqlite3_bind_int64(s, i, args[i-1]);
    if (count == 5) ok &= !sqlite3_bind_blob(s, 5, bytes, len, SQLITE_STATIC);
    ok = ok && sqlite3_step(s) == SQLITE_DONE;
    done(s);
    return ok;
}

#define update(sql,a,b,c,d) change(sql,a,b,c,d,NULL,0)

// A page freed in the running transaction stays out of free_pages until
// the free commits: reused sooner, a crash could leave the old file
// pointing at the new file's data. On failure the whole running
// transaction is gone.
int commit_changes(void) {
    if (sqlite3_get_autocommit(db)) return 1;
    int ok = 1;
    if (cur->meta_dirty & 1)
        ok = ok && update("UPDATE meta SET value=?1 WHERE key='next_ino'", cur->next_ino, 0, 0, 0);
    if (cur->meta_dirty & 2)
        ok = ok && update("UPDATE meta SET value=?1 WHERE key='next_page'", cur->next_page, 0, 0, 0);
    int64_t added = 0;
    if (ok && exec_sql("INSERT INTO free_pages SELECT dev_page FROM freeing")) {
        added = sqlite3_changes(db);
        ok = exec_sql("DELETE FROM freeing") && exec_sql("COMMIT")
            && (ephemeral || (save_lengths(0) == SQLITE_OK && storage_push()));
    } else {
        ok = 0;
    }
    if (ok) {
        cur->free_count += added;
        cur->meta_dirty = 0;
        return 1;
    }
    if (!sqlite3_get_autocommit(db)) exec_sql("ROLLBACK");
    load_counters(cur);
    return 0;
}

// Ten inode fields and the number of allocated pages, followed by the
// symlink target. Return the target length, or a negative errno.
int inode_info(I64 ino, I64 *out) {
    sqlite3_stmt *s = statement("SELECT ino,mode,uid,gid,nlink,size,atime_ns,mtime_ns,ctime_ns,birthtime_ns,"
        "(SELECT count(*) FROM extents WHERE ino=?1),target FROM inodes WHERE ino=?1");
    if (!s) return -5;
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
    done(s);
    return result;
}

// Keyset pagination. Never split a directory entry across replies.
int directory(I64 parent, unsigned char *buf, int capacity, int keylen) {
    sqlite3_stmt *s = statement("SELECT d.ino,i.mode,d.name FROM dirents d JOIN inodes i ON d.ino=i.ino"
                                " WHERE d.parent=? AND d.name>? ORDER BY d.name");
    if (!s) return -5;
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
    done(s);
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
        source = cur->next_ino++;
        cur->meta_dirty |= 1;
        sqlite3_stmt *s = statement(
            "INSERT INTO inodes(ino,mode,nlink,size,atime_ns,mtime_ns,ctime_ns,birthtime_ns,target)"
            " VALUES(?1,?2,?3,?4,?5,?5,?5,?5,?6)");
        if (!s) return -5;
        int ok = !sqlite3_bind_int64(s, 1, source) && !sqlite3_bind_int64(s, 2, mode)
              && !sqlite3_bind_int64(s, 3, 1 + dir) && !sqlite3_bind_int64(s, 4, target_len)
              && !sqlite3_bind_int64(s, 5, now)
              && !sqlite3_bind_blob(s, 6, target_len ? name + len : NULL, target_len, SQLITE_STATIC)
              && sqlite3_step(s) == SQLITE_DONE;
        done(s);
        if (!ok) return -5;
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
    I64 root = cur->next_ino++;
    cur->meta_dirty |= 1;
    sqlite3_stmt *s = statement(
        "INSERT INTO inodes(ino,mode,uid,gid,nlink,atime_ns,mtime_ns,ctime_ns,birthtime_ns,volume)"
        " VALUES(?1,?2,?3,?4,2,?5,?5,?5,?5,?1)");
    if (!s) return -1;
    int ok = !sqlite3_bind_int64(s, 1, root) && !sqlite3_bind_int64(s, 2, mode)
          && !sqlite3_bind_int64(s, 3, uid) && !sqlite3_bind_int64(s, 4, gid)
          && !sqlite3_bind_int64(s, 5, now) && sqlite3_step(s) == SQLITE_DONE;
    done(s);
    return ok ? root : -1;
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
    sqlite3_stmt *s = statement("SELECT count(*) FROM inodes JOIN extents USING(ino) WHERE volume=?");
    return s ? scalar(s,root,SQLITE_OK) : -1;
}

I64 used_pages(void) {
    sqlite3_stmt *s = statement("SELECT count(*) FROM extents");
    if (!s) return -5;
    I64 n = sqlite3_step(s) == SQLITE_ROW ? sqlite3_column_int64(s,0) : -5;
    done(s);
    return n;
}

// The link count, -1 for no such inode or -2 for an error.
I64 link_count(I64 ino) {
    sqlite3_stmt *s = statement("SELECT nlink FROM inodes WHERE ino=?");
    return s ? scalar(s, ino, SQLITE_OK) : -2;
}

// The caller has checked for cycles and incompatible targets. If a target
// exists, its removal and this move are in the same transaction.
int move_entry(I64 from, I64 to, I64 ino, int dir, const unsigned char *names,
               int oldlen, int newlen, I64 now) {
    if (from == to) {
        if (!touch_parent(from, 0, now)) return 0;
    } else if (!touch_parent(from, -dir, now) || !touch_parent(to, dir, now)) {
        return 0;
    }
    sqlite3_stmt *s = statement(
        "UPDATE dirents SET parent=?1,name=?2 WHERE parent=?3 AND ino=?4 AND name=?5");
    if (!s) return 0;
    int ok = !sqlite3_bind_int64(s, 1, to) && !sqlite3_bind_blob(s, 2, names + oldlen, newlen, SQLITE_STATIC)
          && !sqlite3_bind_int64(s, 3, from) && !sqlite3_bind_int64(s, 4, ino)
          && !sqlite3_bind_blob(s, 5, names, oldlen, SQLITE_STATIC)
          && sqlite3_step(s) == SQLITE_DONE && sqlite3_changes(db);
    done(s);
    return ok && update("UPDATE inodes SET ctime_ns=?2 WHERE ino=?1", ino, now, 0, 0);
}

// Extended attributes per inode. Older read-only images may lack the table, in
// which case get returns -ENODATA (-61) and list returns 0.
int xattr_set(I64 ino, const void *name, int nlen, const void *val, int vlen, int flags, I64 now) {
    if (flags) {
        sqlite3_stmt *q = statement("SELECT 1 FROM xattrs WHERE ino=?1 AND name=?2");
        if (!q) return -5;
        int rc = SQLITE_ERROR;
        if (!sqlite3_bind_int64(q, 1, ino) && !sqlite3_bind_blob(q, 2, name, nlen, SQLITE_STATIC))
            rc = sqlite3_step(q);
        done(q);
        if (rc != SQLITE_ROW && rc != SQLITE_DONE) return -5;
        if ((flags & 1) && rc == SQLITE_ROW) return -17;  // XATTR_CREATE -> EEXIST
        if ((flags & 2) && rc == SQLITE_DONE) return -61; // XATTR_REPLACE -> ENODATA
    }
    sqlite3_stmt *s = statement("INSERT OR REPLACE INTO xattrs(ino,name,value) VALUES(?1,?2,?3)");
    if (!s) return -5;
    int ok = !sqlite3_bind_int64(s, 1, ino)
        && !sqlite3_bind_blob(s, 2, name, nlen, SQLITE_STATIC)
        && !sqlite3_bind_blob(s, 3, val, vlen, SQLITE_STATIC)
        && sqlite3_step(s) == SQLITE_DONE;
    done(s);
    if (!ok) return -5;
    return update("UPDATE inodes SET ctime_ns=?2 WHERE ino=?1", ino, now, 0, 0) ? 0 : -5;
}

int xattr_get(I64 ino, const void *name, int nlen, void *out, int cap) {
    sqlite3_stmt *s = statement("SELECT value FROM xattrs WHERE ino=?1 AND name=?2");
    if (!s) return -61;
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
    done(s);
    return result;
}

int xattr_list(I64 ino, unsigned char *out, int cap) {
    sqlite3_stmt *s = statement("SELECT name FROM xattrs WHERE ino=?1 ORDER BY name");
    if (!s) return 0;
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
    done(s);
    return total;
}

int xattr_remove(I64 ino, const void *name, int nlen, I64 now) {
    sqlite3_stmt *s = statement("DELETE FROM xattrs WHERE ino=?1 AND name=?2");
    if (!s) return -5;
    int ok = !sqlite3_bind_int64(s, 1, ino)
        && !sqlite3_bind_blob(s, 2, name, nlen, SQLITE_STATIC)
        && sqlite3_step(s) == SQLITE_DONE;
    done(s);
    if (!ok) return -5;
    if (!sqlite3_changes(db)) return -61; // ENODATA
    return update("UPDATE inodes SET ctime_ns=?2 WHERE ino=?1", ino, now, 0, 0) ? 0 : -5;
}
