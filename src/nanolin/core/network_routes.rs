// Shared by Linux EL0 code. EL1 knows none of these selectors or tags.
pub const INPUT: &[usize] = &[63,65,207,212];
pub const OUTPUT: &[usize] = &[64,66,206,211];
pub const CONTROL: &[usize] = &[201,202,203,204,205,208,209,210,242];
// One indexed descriptor publisher per tree. The context is chosen by
// the supervisor: 0 for a private stack, MAX for automatic networking,
// GENERIC for a guest device with no Internet-specific continuations.
pub const DESCRIPTORS: usize = 0;
pub const GENERIC: usize = 1;
pub const MEMBER_TAG: usize = 0x4d42 << 48;
pub const TO_PROVIDER: usize = 0x4d43 << 48;
pub const TAG_MASK: usize = 0xffff << 48;
