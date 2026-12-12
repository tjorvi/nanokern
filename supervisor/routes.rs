// Linux endpoint registrations shared by the server and the personality.
// Only calls listed here need a switch into the server's address space.
pub const NANOSLEEP: usize = 101;
pub const GETPID: usize = 172;
pub const ROUTES: &[usize] = &[GETPID, NANOSLEEP];
