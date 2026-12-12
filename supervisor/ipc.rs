// Private SVC numbers shared by the EL0 mailbox and its kernel endpoint.
pub const REPLY_RECEIVE: usize = 0; // Token zero means receive only.
pub const FORWARD_RECEIVE: usize = 1;
pub const READ: usize = 2;
pub const WRITE: usize = 3;
pub const REPLY: usize = 4;
pub const LIVE: usize = 5;
pub const WAIT_RECEIVE: usize = 6;
