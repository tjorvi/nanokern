// Private SVC numbers shared by the EL0 mailbox and its kernel endpoint.
pub const REPLY_RECEIVE: usize = 0; // Token zero means receive only.
pub const FORWARD_RECEIVE: usize = 1;
pub const READ: usize = 2;
pub const WRITE: usize = 3;
pub const REPLY: usize = 4;
pub const LIVE: usize = 5;
pub const WAIT_RECEIVE: usize = 6;
pub const LOG: usize = 7; // Console output: x0 address, x1 length in the server's memory.
// With token zero, x1 says what a receive returned instead of a request.
pub const REVOKED: usize = 0; // Recheck retained tokens.
pub const NOTICE: usize = 1;  // A supervisor's notice in x5-x8.
pub const LOST: usize = 2;    // Notices overflowed and some were dropped.
pub const EXITED: usize = 3;  // A supervised process is gone: ID and status in x5-x6.
