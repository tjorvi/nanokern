// Linux endpoint registrations shared by the server and the personality.
// Only calls listed here need a switch into the server's address space.
pub const INPUT: &[usize] = &[63,65,207,212];
pub const OUTPUT: &[usize] = &[64,66,206,211];
pub const CONTROL: &[usize] = &[201,202,203,204,205,208,209,210,242];
pub const INTERNET: usize = 0;
// Guest-only launcher request. Enable the caller, never a supplied PID.
pub const WITH_NETWORK: usize = 3901;
pub const MEMBER_TAG: usize = 0x4d42 << 48;
pub const TO_NET: usize = 0x4d43 << 48;
pub const INSTALL: usize = 0x4d44 << 48;
pub const TAG_MASK: usize = 0xffff << 48;
pub const FUTEX: usize = 98;
pub const NANOSLEEP: usize = 101;
pub const GETPID: usize = 172;
pub const ROUTES: &[usize] = &[FUTEX, GETPID, NANOSLEEP];

// Optional second mailbox. The filesystem server decides which mounts
// and descriptors it owns. All other calls continue down the chain.
pub const FILES: &[usize] = &[
    WITH_NETWORK,3900,19,20,26,74,85,180,198,199,202,212,242,243,280,424,434,438,
    5,6,7,8,9,10,11,12,13,14,15,16,17,23,24,25,29,32,33,34,35,36,37,38,39,40,41,
    43,44,45,46,47,48,49,50,51,52,53,54,55,56,57,59,61,62,63,64,65,66,67,68,69,
    70,71,72,73,76,78,79,80,81,82,83,88,93,94,166,222,223,227,276,279,291,439,452,
    21,27,28,221,267,281,285,436,
    // Sockets, epoll waits: the VFS serves pipes and socketpairs without the service.
    22,204,205,207,208,209,210,441,
    // Unix socket paths on guest volumes: bind, connect, sendto, sendmsg.
    200,203,206,211,
    201, // listen, which only the VFS's own sockets answer
    // syslog, whose log the VFS keeps without the service.
    116,
    // timerfd_settime, timerfd_gettime and sendmmsg on its own descriptors.
    86,87,269,
];
