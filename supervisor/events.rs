// Scheduler notifications. A wait selects any combination of these bits.
// TIMER fires at the wait's deadline. CHECK and MESSAGE are conditions:
// a wait registered while one holds is woken at once.
pub const TIMER: usize = 1;
pub const CHECK: usize = 2;   // The supervisor asked to see the thread.
pub const MESSAGE: usize = 4; // The thread's native inbox is not empty.
pub const DEVICE: usize = 8; // The assigned device interrupt is asserted.
