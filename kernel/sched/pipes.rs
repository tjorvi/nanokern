// Each endpoint has one owner and therefore at most one blocked caller.
pub(super) use super::limits::native::{PIPES as COUNT, PIPE_BYTES as CAPACITY};

#[derive(Clone, Copy, PartialEq)]
pub(super) enum End { Read, Write }

impl End {
    pub fn from_handle(handle: usize) -> Self {
        if handle & 1 == 0 { Self::Read } else { Self::Write }
    }
}

pub(super) struct Table {
    pub slots: [Pipe; COUNT],
    last_read_handle: usize,
}

impl Table {
    pub const fn new() -> Self {
        Self { slots: [Pipe::EMPTY; COUNT], last_read_handle: 0 }
    }

    pub fn create(&mut self, owner: usize) -> Option<usize> {
        let pipe = self.slots.iter_mut().find(|p| p.reader == 0 && p.writer == 0)?;
        let handle = self.last_read_handle.checked_add(2)?;
        if handle + 1 == usize::MAX { return None }
        self.last_read_handle = handle;
        *pipe = Pipe { handle, reader: owner, writer: owner, ..Pipe::EMPTY };
        Some(handle)
    }

    pub fn lookup(&self, handle: usize, end: End, owner: usize) -> Option<usize> {
        if End::from_handle(handle) != end { return None }
        self.slots.iter().position(|p| p.handle == (handle & !1) && p.owner(end) == owner)
    }
}

#[derive(Clone, Copy)]
pub(super) struct Pipe {
    handle: usize,
    reader: usize,
    pub writer: usize,
    waiting_reader: usize,
    waiting_writer: usize,
    bytes: [u8; CAPACITY],
    head: usize,
    len: usize,
}

impl Pipe {
    const EMPTY: Self = Self { handle: 0, reader: 0, writer: 0, waiting_reader: 0,
        waiting_writer: 0, bytes: [0; CAPACITY], head: 0, len: 0 };

    pub fn owner(&self, end: End) -> usize {
        match end { End::Read => self.reader, End::Write => self.writer }
    }

    pub fn close(&mut self, end: End) -> usize {
        match end {
            End::Read => { self.reader = 0; core::mem::take(&mut self.waiting_writer) }
            End::Write => { self.writer = 0; core::mem::take(&mut self.waiting_reader) }
        }
    }

    // None means the caller is now waiting. Otherwise return the byte
    // count (or error) and the peer to enqueue, if any.
    pub fn read(&mut self, dst: &mut [u8]) -> Option<(usize, usize)> {
        if self.len == 0 {
            if self.writer == 0 { return Some((0, 0)) }
            self.waiting_reader = self.reader;
            return None;
        }
        let count = dst.len().min(self.len);
        for byte in &mut dst[..count] {
            *byte = self.bytes[self.head];
            self.head = (self.head + 1) % CAPACITY;
        }
        self.len -= count;
        Some((count, core::mem::take(&mut self.waiting_writer)))
    }

    pub fn write(&mut self, src: &[u8]) -> Option<(usize, usize)> {
        if self.reader == 0 { return Some((usize::MAX, 0)) }
        let count = src.len().min(CAPACITY - self.len);
        if count == 0 {
            self.waiting_writer = self.writer;
            return None;
        }
        for &byte in &src[..count] {
            self.bytes[(self.head + self.len) % CAPACITY] = byte;
            self.len += 1;
        }
        Some((count, core::mem::take(&mut self.waiting_reader)))
    }
}
