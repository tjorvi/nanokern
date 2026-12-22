#!/usr/bin/env python3
"""Create or populate a NANOFS01 sparse image from host files/directories.

Usage:
  nanofs/pack.py create OUTPUT.nfs [SIZE_GB=4] [HOST_PATH:/guest/path ...]
  nanofs/pack.py add IMAGE.nfs HOST_PATH:/guest/path ...
"""
import mmap
import os
import stat
import struct
import sys

DEFAULT_SIZE_GB = 4
MAGIC = b"NANOFS01"
PAGE = 4096
PTRS = PAGE // 8  # 512
GROUP = 4  # Pages in one of the guest's 16 KiB pages.
INLINE_MAX = 40
DIR_HDR = 16
ENT_HDR = 14
DIR_PROMOTE = 2
FLAG_INLINE = 1

SB_FMT = "<8sIIQQQQQQQQQQQ"  # 104 bytes
INO_FMT = "<QIIIIQqqqQBB6sQQ40s"  # 128 bytes
assert struct.calcsize(INO_FMT) == 128


def hash_name(name: bytes) -> int:
    h = 0x811C9DC5
    for b in name:
        h = ((h ^ b) * 0x01000193) & 0xFFFFFFFF
    return h


class Image:
    def __init__(self, path: str, create_size: int | None = None, inode_cap: int = 262144):
        self.hardlinks = {}
        self.spare = []  # Pages skipped to align a group, for whatever needs one.
        if create_size is not None:
            fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_TRUNC, 0o644)
            os.ftruncate(fd, create_size)
            self.fd = fd
            self.size = create_size
            self.mm = mmap.mmap(fd, create_size)
            self.inode_cap = inode_cap
            self.inode_offset = 65536
            self.data_offset = self.inode_offset + inode_cap * 128
            self.next_ino = 2
            self.next_page = 1
            self.free_head = 0
            self.free_count = 0
            self.gen = 1
            # Root inode 1
            self._write_inode(1, 0o040755, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, b"")
            self.flush_sb()
        else:
            fd = os.open(path, os.O_RDWR)
            self.fd = fd
            self.size = os.fstat(fd).st_size
            self.mm = mmap.mmap(fd, self.size)
            sb0 = struct.unpack_from(SB_FMT, self.mm, 0)
            sb1 = struct.unpack_from(SB_FMT, self.mm, PAGE)
            sb = sb1 if (sb1[0] == MAGIC and (sb0[0] != MAGIC or sb1[3] > sb0[3])) else sb0
            assert sb[0] == MAGIC and sb[1] == PAGE
            (_, _, _, self.gen, _, self.inode_cap, self.inode_offset, self.data_offset,
             self.next_ino, self.next_page, self.free_head, self.free_count, _, _) = sb

    def close(self):
        self.flush_sb()
        self.mm.close()
        os.close(self.fd)

    def flush_sb(self):
        self.gen += 1
        sb = struct.pack(
            SB_FMT, MAGIC, PAGE, 0, self.gen, self.size // PAGE,
            self.inode_cap, self.inode_offset, self.data_offset,
            self.next_ino, self.next_page, self.free_head, self.free_count, 1, 0,
        )
        slot = self.gen & 1
        self.mm[slot * PAGE : slot * PAGE + len(sb)] = sb

    def _pg_off(self, pg: int) -> int:
        return self.data_offset + (pg - 1) * PAGE

    def alloc_group(self) -> int:
        """The first of GROUP pages that lie in one 16 KiB page of the image,
        which a VM can map into programs where it is."""
        while self._pg_off(self.next_page) % (GROUP * PAGE):
            self.spare.append(self.next_page)
            self.next_page += 1
        pg = self.next_page
        if self._pg_off(pg + GROUP) > self.size:
            raise ValueError("image full")
        self.next_page += GROUP
        return pg

    def alloc_page(self) -> int:
        if self.spare:
            return self.spare.pop()
        pg = self.next_page
        self.next_page += 1
        if self._pg_off(pg) + PAGE > self.size:
            raise ValueError("image full")
        return pg

    def _read_inode(self, ino: int):
        return list(struct.unpack_from(INO_FMT, self.mm, self.inode_offset + ino * 128))

    def _write_inode(self, ino, mode, nlink, uid, gid, size, atime, mtime, ctime,
                     root_page, depth, flags, blocks, gen, inline: bytes):
        padded = inline[:INLINE_MAX].ljust(INLINE_MAX, b"\x00")
        struct.pack_into(
            INO_FMT, self.mm, self.inode_offset + ino * 128,
            ino, mode, nlink, uid, gid, size, atime, mtime, ctime,
            root_page, depth, flags, b"\x00" * 6, blocks, gen, padded,
        )

    def _chain_insert(self, head: int, ino: int, h: int, dt: int, name: bytes):
        need = (ENT_HDR + len(name) + 7) & ~7
        pg, pages = head, 0
        while pg:
            pages += 1
            off = self._pg_off(pg)
            used = struct.unpack_from("<H", self.mm, off + 8)[0]
            if used < DIR_HDR:
                used = DIR_HDR
            if used + need <= PAGE:
                struct.pack_into("<QIBB", self.mm, off + used, ino, h, len(name), dt)
                self.mm[off + used + ENT_HDR : off + used + ENT_HDR + len(name)] = name
                cnt = struct.unpack_from("<H", self.mm, off + 10)[0] + 1
                struct.pack_into("<HH", self.mm, off + 8, used + need, cnt)
                return head, pages
            pg = struct.unpack_from("<Q", self.mm, off)[0]
        fresh = self.alloc_page()
        off = self._pg_off(fresh)
        struct.pack_into("<QHH", self.mm, off, head, DIR_HDR + need, 1)
        struct.pack_into("<QIBB", self.mm, off + DIR_HDR, ino, h, len(name), dt)
        self.mm[off + DIR_HDR + ENT_HDR : off + DIR_HDR + ENT_HDR + len(name)] = name
        return fresh, pages + 1

    def _dir_promote(self, parent: int):
        rec = self._read_inode(parent)
        old_head = rec[9]
        table = self.alloc_page()
        toff = self._pg_off(table)
        pg = old_head
        while pg:
            off = self._pg_off(pg)
            raw = bytes(self.mm[off : off + PAGE])
            nxt, used = struct.unpack_from("<QH", raw, 0)
            pos = DIR_HDR
            while pos + ENT_HDR <= used:
                nlen = raw[pos + 12]
                step = (ENT_HDR + nlen + 7) & ~7
                if pos + step > used:
                    break
                ino, h, _, dt = struct.unpack_from("<QIBB", raw, pos)
                if ino:
                    b = h & (PTRS - 1)
                    bhead = struct.unpack_from("<Q", self.mm, toff + b * 8)[0]
                    new_head, _ = self._chain_insert(bhead, ino, h, dt, raw[pos + ENT_HDR : pos + ENT_HDR + nlen])
                    struct.pack_into("<Q", self.mm, toff + b * 8, new_head)
                pos += step
            pg = nxt
        rec[9] = table
        rec[10] = 1
        struct.pack_into(INO_FMT, self.mm, self.inode_offset + parent * 128, *rec)

    def dir_insert(self, parent: int, name: bytes, ino: int, mode: int):
        h = hash_name(name)
        dt = (mode >> 12) & 15
        rec = self._read_inode(parent)
        root, depth = rec[9], rec[10]
        if depth == 0:
            new_head, pages = self._chain_insert(root, ino, h, dt, name)
            rec[9] = new_head
            rec[5] += 1
            struct.pack_into(INO_FMT, self.mm, self.inode_offset + parent * 128, *rec)
            if pages > DIR_PROMOTE:
                self._dir_promote(parent)
        else:
            toff = self._pg_off(root)
            b = h & (PTRS - 1)
            bhead = struct.unpack_from("<Q", self.mm, toff + b * 8)[0]
            new_head, _ = self._chain_insert(bhead, ino, h, dt, name)
            struct.pack_into("<Q", self.mm, toff + b * 8, new_head)
            rec[5] += 1
            struct.pack_into(INO_FMT, self.mm, self.inode_offset + parent * 128, *rec)

    def dir_lookup(self, parent: int, name: bytes) -> int | None:
        rec = self._read_inode(parent)
        root, depth = rec[9], rec[10]
        if not root:
            return None
        h = hash_name(name)
        pg = root if depth == 0 else struct.unpack_from("<Q", self.mm, self._pg_off(root) + (h & (PTRS - 1)) * 8)[0]
        while pg:
            off = self._pg_off(pg)
            nxt, used = struct.unpack_from("<QH", self.mm, off)
            pos = DIR_HDR
            while pos + ENT_HDR <= used:
                nlen = self.mm[off + pos + 12]
                step = (ENT_HDR + nlen + 7) & ~7
                if pos + step > used:
                    break
                ino, eh = struct.unpack_from("<QI", self.mm, off + pos)
                if ino and nlen == len(name) and eh == h and self.mm[off + pos + ENT_HDR : off + pos + ENT_HDR + nlen] == name:
                    return ino
                pos += step
            pg = nxt
        return None

    def write_file_bytes(self, ino: int, data: bytes):
        n = len(data)
        if n == 0:
            return 0, 0, 0, 0, b""
        if n <= INLINE_MAX:
            return 0, 0, FLAG_INLINE, 0, data
        pages = []
        whole = n - n % (GROUP * PAGE)
        for off in range(0, whole, GROUP * PAGE):
            chunk = data[off : off + GROUP * PAGE]
            if any(chunk):
                pg = self.alloc_group()
                po = self._pg_off(pg)
                self.mm[po : po + len(chunk)] = chunk
                pages.extend((off // PAGE + i, pg + i) for i in range(GROUP))
        for off in range(whole, n, PAGE):
            chunk = data[off : off + PAGE]
            if any(chunk):
                pg = self.alloc_page()
                po = self._pg_off(pg)
                self.mm[po : po + len(chunk)] = chunk
                pages.append((off // PAGE, pg))
        if not pages:
            return 0, 0, 0, 0, b""
        max_idx = pages[-1][0]
        if max_idx == 0:
            return pages[0][1], 0, 0, 1, b""
        if max_idx < PTRS:
            root = self.alloc_page()
            ro = self._pg_off(root)
            for idx, pg in pages:
                struct.pack_into("<Q", self.mm, ro + idx * 8, pg)
            return root, 1, 0, len(pages), b""
        root = self.alloc_page()
        ro = self._pg_off(root)
        l1s = {}
        for idx, pg in pages:
            hi, lo = divmod(idx, PTRS)
            if hi not in l1s:
                l1 = self.alloc_page()
                l1s[hi] = l1
                struct.pack_into("<Q", self.mm, ro + hi * 8, l1)
            struct.pack_into("<Q", self.mm, self._pg_off(l1s[hi]) + lo * 8, pg)
        return root, 2, 0, len(pages), b""

    def alloc_inode(self):
        if self.next_ino >= self.inode_cap:
            raise ValueError("inode table full")
        self.next_ino += 1
        return self.next_ino - 1

    def mkdir_p(self, guest_path: str) -> int:
        cur = 1
        for part in [p.encode() for p in guest_path.split("/") if p]:
            nxt = self.dir_lookup(cur, part)
            if nxt is None:
                nxt = self.alloc_inode()
                self._write_inode(nxt, 0o040755, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, b"")
                self.dir_insert(cur, part, nxt, 0o040755)
                rec = self._read_inode(cur)
                rec[2] += 1
                struct.pack_into(INO_FMT, self.mm, self.inode_offset + cur * 128, *rec)
            cur = nxt
        return cur

    def add_host_path(self, host_path: str, guest_path: str):
        st = os.lstat(host_path)
        if stat.S_ISDIR(st.st_mode):
            directory = self.mkdir_p(guest_path)
            rec = self._read_inode(directory)
            rec[1] = st.st_mode
            rec[6:9] = st.st_atime_ns, st.st_mtime_ns, st.st_ctime_ns
            struct.pack_into(INO_FMT, self.mm, self.inode_offset + directory * 128, *rec)
            for name in sorted(os.listdir(host_path)):
                self.add_host_path(os.path.join(host_path, name), guest_path.rstrip("/") + "/" + name)
            return
        parent_path, leaf = os.path.split(guest_path.rstrip("/"))
        parent = self.mkdir_p(parent_path)
        name_b = leaf.encode()
        if self.dir_lookup(parent, name_b) is not None:
            print(f"pack.py: kept the {guest_path} already there", file=sys.stderr)
            return
        key = st.st_dev, st.st_ino
        if stat.S_ISREG(st.st_mode) and key in self.hardlinks:
            ino = self.hardlinks[key]
            rec = self._read_inode(ino)
            rec[2] += 1
            struct.pack_into(INO_FMT, self.mm, self.inode_offset + ino * 128, *rec)
            self.dir_insert(parent, name_b, ino, rec[1])
            return
        ino = self.alloc_inode()
        if stat.S_ISLNK(st.st_mode):
            data = os.readlink(host_path).encode()
            mode = stat.S_IFLNK | 0o777
        elif stat.S_ISREG(st.st_mode):
            if st.st_size > PAGE * PTRS * PTRS:
                raise ValueError(f"file exceeds NanoFS page tree: {host_path}")
            if st.st_nlink > 1:
                self.hardlinks[key] = ino
            with open(host_path, "rb") as f:
                data = f.read()
            mode = stat.S_IFREG | (st.st_mode & 0o7777)
        else:
            return
        root, depth, flags, blocks, inline = self.write_file_bytes(ino, data)
        self._write_inode(ino, mode, 1, 0, 0, len(data), st.st_atime_ns, st.st_mtime_ns, st.st_ctime_ns,
                          root, depth, flags, blocks, 1, inline)
        self.dir_insert(parent, name_b, ino, mode)


def main():
    if len(sys.argv) < 3:
        print(__doc__.strip(), file=sys.stderr)
        sys.exit(2)
    cmd = sys.argv[1]
    if cmd == "create":
        dst = sys.argv[2]
        rest = sys.argv[3:]
        size_gb = DEFAULT_SIZE_GB
        if rest and ":" not in rest[0]:
            size_gb = int(rest.pop(0))
        img = Image(dst, create_size=size_gb * (1 << 30))
        for spec in rest:
            host, guest = spec.split(":", 1)
            img.add_host_path(host, guest)
        img.close()
    elif cmd == "add":
        img = Image(sys.argv[2])
        for spec in sys.argv[3:]:
            host, guest = spec.split(":", 1)
            img.add_host_path(host, guest)
        img.close()
    else:
        sys.exit(2)


if __name__ == "__main__":
    main()
