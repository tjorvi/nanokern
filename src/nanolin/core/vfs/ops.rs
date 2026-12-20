// Shared VFS backend opcodes, error codes, and open file handle record.
pub(crate) const LOOKUP: i64 = 1;
pub(crate) const ADD: i64 = 2;
pub(crate) const REMOVE: i64 = 3;
pub(crate) const INFO: i64 = 4;
pub(crate) const LIST: i64 = 5;
pub(crate) const OPEN: i64 = 6;
pub(crate) const CLOSE: i64 = 7;
pub(crate) const READ: i64 = 8;
pub(crate) const WRITE: i64 = 9;
pub(crate) const SEEK: i64 = 10;
pub(crate) const SYNC: i64 = 11;
pub(crate) const SYNC_CLEAN: i64 = 0;
pub(crate) const SYNC_COMMIT: i64 = 1;
pub(crate) const SYNC_DATA: i64 = 2;
pub(crate) const USED: i64 = 12;
pub(crate) const RESIZE: i64 = 13;
pub(crate) const ATTR: i64 = 14;
pub(crate) const RENAME: i64 = 15;
pub(crate) const XATTR_SET: i64 = 16;
pub(crate) const XATTR_GET: i64 = 17;
pub(crate) const XATTR_LIST: i64 = 18;
pub(crate) const XATTR_REMOVE: i64 = 19;

pub(crate) const EIO: i64 = -5;
pub(crate) const EINVAL: i64 = -22;
pub(crate) const PAGE: u64 = 16384;
pub(crate) use crate::limits::files::TRANSFER_BYTES as BUF_MAX;
pub(crate) const RAM_BASE: usize = 0x8000_0000;
pub(crate) const RAM_BYTES: usize = 256 << 20;
pub(crate) const RAM_PAGES: i64 = (RAM_BYTES as u64 / PAGE) as i64;
pub(crate) type Reply = Result<i64, i64>;

pub(crate) use crate::limits::files::STORAGE_HANDLES as FILES;

#[derive(Clone, Copy, Default)]
pub(crate) struct File { pub(crate) ino: i64, pub(crate) pos: i64 }
