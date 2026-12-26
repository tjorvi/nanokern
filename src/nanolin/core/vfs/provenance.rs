// Connection policy sees kernel group IDs, independent of the Linux PID
// namespace. Fork captures the parent's then-current image. Exec replaces
// the head, never a record already held by a child or socket. Only the VFS
// event loop writes these records. No process table lookups in smoltcp.
use super::*;
use crate::limits::net::{ORIGINS, SOCKETS};

// Index plus one. Zero ends a chain. A missing record is never a root.
type Link = u32;
const MISSING: Link = Link::MAX;

#[derive(Clone, Copy)]
struct Image {
    group: usize,
    generation: u64,
    device: u64,
    inode: i64,
    parent: Link, // next free record when refs == 0
    refs: u32,
}

#[derive(Clone, Copy, Default)]
struct Origin {
    creator: Link,
    connection: Link, // initiator for connect, accepting process for accept
}

// Zero initialized with the rest of the VFS.
pub(super) struct Provenance {
    images: [Image; ORIGINS],
    next: Link,
    free: Link,
    generation: u64,
    current: [Link; GROUPS],
    sockets: [Origin; SOCKETS],
}

impl Provenance {
    fn retain(&mut self, link: Link) -> Link {
        if link != 0 && link != MISSING {
            self.images[link as usize - 1].refs += 1;
        }
        link
    }

    fn release(&mut self, mut link: Link) {
        while link != 0 && link != MISSING {
            let image = &mut self.images[link as usize - 1];
            image.refs -= 1;
            if image.refs != 0 { break }
            let parent = image.parent;
            image.parent = self.free;
            self.free = link;
            link = parent;
        }
    }

    fn install(&mut self, t: usize, group: usize, generation: u64, device: u64, inode: i64, parent: Link) {
        let link = if self.free != 0 {
            let link = self.free;
            self.free = self.images[link as usize - 1].parent;
            link
        } else if (self.next as usize) < ORIGINS {
            self.next += 1;
            self.next
        } else {
            self.current[t] = MISSING;
            return
        };
        self.retain(parent);
        self.images[link as usize - 1] = Image { group, generation, device, inode, parent, refs: 1 };
        self.current[t] = link;
    }

    pub fn root(&mut self, t: usize, group: usize) {
        self.install(t, group, 0, 0, 0, 0);
    }

    pub fn fork(&mut self, parent: usize, child: usize, group: usize) {
        self.exit(child);
        let link = self.current[parent];
        if link == MISSING || link == 0 {
            self.current[child] = MISSING;
            return
        }
        let image = self.images[link as usize - 1];
        self.install(child, group, image.generation, image.device, image.inode, link);
    }

    pub fn exec(&mut self, t: usize, group: usize, device: u64, inode: i64) {
        let link = self.current[t];
        if link == MISSING || link == 0 { return }
        let parent = self.images[link as usize - 1].parent;
        self.generation += 1;
        if self.images[link as usize - 1].refs == 1 {
            self.images[link as usize - 1] = Image {
                group, generation: self.generation, device, inode, parent, refs: 1,
            };
        } else {
            self.install(t, group, self.generation, device, inode, parent);
            self.release(link);
        }
    }

    pub fn exit(&mut self, t: usize) {
        let link = core::mem::take(&mut self.current[t]);
        self.release(link);
    }

    pub fn created(&mut self, i: usize, t: usize) {
        self.sockets[i].creator = self.retain(self.current[t]);
    }

    pub fn accepted(&mut self, i: usize, listener: usize, t: usize) {
        self.sockets[i].creator = self.retain(self.sockets[listener].creator);
        self.connected(i, t);
    }

    pub fn connected(&mut self, i: usize, t: usize) {
        self.disconnected(i);
        self.sockets[i].connection = self.retain(self.current[t]);
    }

    pub fn disconnected(&mut self, i: usize) {
        let old = core::mem::take(&mut self.sockets[i].connection);
        self.release(old);
    }

    pub fn closed(&mut self, i: usize) {
        let origin = core::mem::take(&mut self.sockets[i]);
        self.release(origin.creator);
        self.release(origin.connection);
    }

    // Only the bound dispatcher may ask. Emit creator, connection and
    // current owner in one snapshot. Each list ends in a zero group.
    pub fn describe(&self, t: usize, i: usize, active: bool, token: Token, addr: usize, len: usize) -> Reply {
        let socket = self.sockets[i];
        let connection = if active { socket.connection } else { 0 };
        if socket.creator == 0 || self.current[t] == 0 { return Err(ENOMEM) }
        let mut used = 0;
        for mut link in [socket.creator, connection, self.current[t]] {
            loop {
                if link == MISSING { return Err(ENOMEM) }
                let words = if link == 0 { [0u64; 4] } else {
                    let image = self.images[link as usize - 1];
                    [image.group as u64, image.generation, image.device, image.inode as u64]
                };
                let bytes = words.map(u64::to_le_bytes);
                if len != 0 {
                    if len - used < core::mem::size_of_val(&bytes) { return Err(ERANGE) }
                    copy_out(token, addr.checked_add(used).ok_or(EFAULT)?, bytes.as_flattened())?;
                }
                used += core::mem::size_of_val(&bytes);
                if link == 0 { break }
                link = self.images[link as usize - 1].parent;
            }
        }
        Ok(used as i64)
    }
}
