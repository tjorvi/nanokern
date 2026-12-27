// Copied once from the trusted personality server. Integer fields only,
// no borrowed pointers. Name a fresh image or the caller’s own listener.
use crate::limits::native::{FLAT_WINDOWS, SELECTOR_WORDS};

#[derive(Clone, Copy, Default)]
#[repr(C)]
pub struct Window {
    pub number: u8,
    pub address: u8,
    pub length: u8,
    pub direction: u8, // 0 absent, 1 handler reads, 2 handler writes
    // Nonzero means the corresponding one-based argument must be null.
    pub absent: u8,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Spec {
    pub calls: [usize; SELECTOR_WORDS],
    pub windows: [Window; FLAT_WINDOWS],
    pub key_arg: usize,
    pub key_mask: usize,
    pub hit: usize,
    pub open: usize,
    pub values: usize,
    pub tag_mask: usize,
    pub relay: usize,
    pub listener: usize,
    pub image: usize,
    pub context: usize,
    pub failure: usize,
}

impl Spec {
    pub fn contains(&self, n: usize) -> bool {
        let bits = usize::BITS as usize;
        self.calls
            .get(n / bits)
            .is_some_and(|w| w & (1 << (n % bits)) != 0)
    }
}
