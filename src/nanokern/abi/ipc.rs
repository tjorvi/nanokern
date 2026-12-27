// Private SVC numbers shared by the EL0 mailbox and its kernel endpoint.
pub const REPLY_RECEIVE: usize = 0; // Token zero means receive only.
pub const FORWARD_RECEIVE: usize = 1;
// Copies from and to a delivered caller's memory. A failure leaves the
// caller's address that could not be reached in x1, or zero.
pub const READ: usize = 2;
pub const WRITE: usize = 3;
pub const REPLY: usize = 4;
pub const LIVE: usize = 5;
pub const WAIT_RECEIVE: usize = 6;
pub const LOG: usize = 7; // Console output: x0 address, x1 length in the server's memory.
// A delivered caller's saved registers and FP state, as CONTEXT_BYTES at x1
// in the server's memory: read with x2 zero, replaced otherwise.
pub const CONTEXT: usize = 8;
pub const CONTEXT_BYTES: usize = 816;
// Asks to see the thread with ID x0 before it next returns to EL0: a
// check call, and any wait it registered with CHECK ends.
pub const NUDGE: usize = 9;
// Pass a retained request down its chain and resume the server
// without receiving another request (like REPLY).
pub const FORWARD: usize = 10;
// Posts the words in x0-x3 as a notice to the other private server.
pub const POST: usize = 11;
// How many of x2 pages from address x1 on have memory in the thread group
// with ID x0.
pub const RESIDENT: usize = 17;
// Set a thread group's first-touch page budget (usize::MAX for unlimited).
pub const BUDGET: usize = 18;
// Query a thread group's accumulated CPU time in microseconds.
pub const CPU_TIME: usize = 19;
// Return a delivered call to this endpoint's FIFO with a continuation
// in x1. Invalidate the token and receive the next message.
pub const REQUEUE_RECEIVE: usize = 20;
// Takes x1 pages of the NanoFS image from physical address x0 on, as programs
// map them, out of every address space. None is in use once it returns.
pub const RECALL: usize = 21;
// How many pages of the host window's private part are free, and in x1 how
// many there are.
pub const FRAMES: usize = 22;
// The answer the server is about to give a caller may be given again, to the
// callers of one context, without asking it. x1 is ANSWER_BYTES of words:
// which of the arguments x2 (bit 0) and x3 (bit 1) matter, the call number
// (32 bits) and the context (16 bits), the result, x2 and x3, then the text
// at x1, which ends in a zero. FORGET ends all of these.
pub const REMEMBER: usize = 23;
pub const ANSWER_BYTES: usize = 128;
pub const FORGET: usize = 24;
// The bytes of x1 pages from x0 on, as in RECALL, are about to change. No
// program maps them. EL1 cleans them again before they next run as code.
pub const CHANGED: usize = 25;
// Private publisher. x0 = group, x1 = key, x2 = opaque value (0 removes), x3 = set slot.
pub const SET_MEMBER: usize = 26;
pub const POST_TO: usize = 27;
// The supervisor acts on a live caller token. A descriptor publisher may
// query a group's binding but cannot attach a service.
pub const CONFIGURE: usize = 28;
pub const BINDING: usize = 29;
// The broker holds a delivered token. Its caller must own the ticket
// in argument zero. A service never supplies a target process ID.
pub const PEER: usize = 30;
pub const PEER_READ: usize = 31;
pub const PEER_COPY: usize = 32;
pub const PEER_REPLY: usize = 33;
// Non-reused identity of a delivered request's sender as a service owner.
pub const SENDER: usize = 34;
// Read an exported word. Nonzero x2 also subscribes before sampling.
// Passing x1 = MAX ends this publisher's subscription to the mailbox.
pub const OBSERVE: usize = 35;
// Take a service's interrupted request back into the supervisor mailbox.
// The service cannot originate a check or choose its continuation.
pub const PEER_CHECK: usize = 36;
// Descriptor publisher notice [0, SERVICE_EXIT, service_id, 0].
pub const SERVICE_EXIT: usize = usize::MAX;
pub const ATTACH: usize = 0;
pub const ATTACHED: usize = 1;
pub const POOL_FULL: usize = 2;
// With token zero, x1 says what a receive returned instead of a request.
pub const REVOKED: usize = 0; // Recheck retained tokens.
pub const NOTICE: usize = 1;  // A supervisor's notice in x5-x8.
pub const LOST: usize = 2;    // Notices overflowed and some were dropped.
pub const EXITED: usize = 3;  // A supervised process is gone: ID and status in x5-x6.
