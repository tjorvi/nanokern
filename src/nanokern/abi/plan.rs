// Copied once from the trusted personality server. All fields are words,
// no borrowed pointers. A plan never names an endpoint.
use crate::limits::native::SELECTOR_WORDS;

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Spec {
    pub calls: [usize; SELECTOR_WORDS],
    pub key_arg: usize,
    pub key_mask: usize,
    pub hit: usize,
    pub open: usize,
    pub values: usize,
    pub tag_mask: usize,
    pub relay: usize,
    pub install: usize,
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
