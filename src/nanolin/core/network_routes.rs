// Shared by Linux EL0 code. EL1 knows none of these selectors or tags.
pub const INPUT: &[usize] = &[63,65,207,212];
pub const OUTPUT: &[usize] = &[64,66,206,211];
pub const CONTROL: &[usize] = &[201,202,203,204,205,208,209,210,242];
// One indexed descriptor publisher per tree. The context identifies the
// launcher across exec. Its low bit selects VFS creation for the automatic
// stack. A guest device has no Internet-specific continuations.
pub const DESCRIPTORS: usize = 0;
pub const GENERIC: usize = 1;
pub const MEMBER_TAG: usize = 0x4d42 << 48;
pub const TO_PROVIDER: usize = 0x4d43 << 48;
pub const TAG_MASK: usize = 0xffff << 48;

pub fn network_owner(group: usize, automatic: bool) -> usize {
    (group << 1) | automatic as usize
}

// Nanolin messages. Control goes from a bound dispatcher to its inherited
// provider. Reports go from that provider to the broker on a live ticket.
pub const CONTROL_FCNTL: usize = 0x4e505243;
pub const SOCKETS_VIEW: usize = 13;
pub const TOPOLOGY: usize = 19;
pub const NET_USED: usize = 20;
pub const VERDICT: usize = 21;
pub const MANAGE: usize = 27;
pub const RULES: usize = 28;
pub const REPORT: usize = 3920;
pub const CONNECTED: usize = 1;
pub const DISCONNECTED: usize = 2;
pub const DECIDE: usize = 3;
pub const MANAGER_EXIT: usize = 3;
// The fixed wire layout of guest_nat.QUESTION and ANSWER.
pub const FLOW_BYTES: usize = 48;
