// seccomp filters without the host service. The dispatcher checks a program
// and installs it on a thread (delegate::SECCOMP). A policy is a stack of
// programs, by the number of its last; the thread's is with its signal
// state, which follows it through clone, fork and exec. Once a group has
// one, the kernel brings its calls here before anyone else, and passing one
// on is an ordinary forward.
use crate::abi::{Message, Request, Token, CONTEXT_BYTES};
use crate::{handoff, signal};
use crate::limits::seccomp::{INSTRUCTIONS, POLICIES};

pub const MAX_PROGRAM: usize = 4096; // BPF_MAXINSNS
// The kernel's operation that sends a group's calls here first
// (kernel/chain/supervisor.rs).
const FILTER: usize = 13;
const ARCH: u32 = 0xc000_00b7; // AUDIT_ARCH_AARCH64
const KILL: u32 = 0;
const SIGSYS: usize = 31;
const ENOSYS: usize = (-38isize) as usize;

// struct sock_filter: the code, two jump offsets, and a constant.
type Instruction = [u8; 8];

// `below` is the policy it was added to, or zero. One with no program is free.
#[derive(Clone, Copy)]
struct Policy { start: u32, len: u32, below: u16, used: bool }
const NONE: Policy = Policy { start: 0, len: 0, below: 0, used: false };

struct State { code: [Instruction; INSTRUCTIONS], policies: [Policy; POLICIES] }
static mut STATE: State = State { code: [[0; 8]; INSTRUCTIONS], policies: [NONE; POLICIES] };
fn state() -> &'static mut State { unsafe { &mut *(&raw mut STATE) } }

impl State {
    fn policy(&self, number: usize) -> Option<&Policy> {
        number.checked_sub(1).and_then(|i| self.policies.get(i)).filter(|p| p.len != 0)
    }

    fn program(&self, p: &Policy) -> &[Instruction] { &self.code[p.start as usize..][..p.len as usize] }

    // Drops the policies that no thread has, and closes the gaps.
    fn collect(&mut self) {
        self.policies.iter_mut().for_each(|p| p.used = false);
        signal::policies(|mut number| while number != 0 {
            let p = &mut self.policies[number - 1];
            if core::mem::replace(&mut p.used, true) { break }
            number = p.below as usize;
        });
        for p in self.policies.iter_mut().filter(|p| !p.used) { *p = NONE; }
        let mut end = 0;
        let mut from = 0;
        // Programs that several policies share move together.
        while let Some(start) = self.policies.iter().filter(|p| p.len != 0 && p.start >= from).map(|p| p.start).min() {
            let len = self.policies.iter().find(|p| p.len != 0 && p.start == start).unwrap().len;
            self.code.copy_within(start as usize..(start + len) as usize, end as usize);
            for p in self.policies.iter_mut().filter(|p| p.len != 0 && p.start == start) { p.start = end; }
            end += len;
            from = start + len;
        }
    }

    // Where new code goes.
    fn end(&self) -> usize { self.policies.iter().map(|p| (p.start + p.len) as usize).max().unwrap_or(0) }
}

// Adds a program of the dispatcher's to a thread's policy, and gives the
// result to all of its group if asked to (SECCOMP_FILTER_FLAG_TSYNC). False
// if there is no room.
pub fn install(token: Token, address: usize, count: usize, group: usize, tid: usize, all: bool) -> Option<bool> {
    let s = state();
    if count == 0 || count > MAX_PROGRAM { return Some(false) }
    if s.end() + count > INSTRUCTIONS || s.policies.iter().all(|p| p.len != 0) { s.collect(); }
    let end = s.end();
    if end + count > INSTRUCTIONS { return Some(false) }
    if !token.read(address, s.code[end..end + count].as_flattened_mut()) { return None }
    let below = signal::policy(tid) as u16;
    // Containers mostly bring the same program.
    let same = s.policies.iter().find(|p| p.len as usize == count && s.program(p) == &s.code[end..end + count]).map(|p| p.start);
    let new = Policy { start: same.unwrap_or(end as u32), len: count as u32, below, used: true };
    let k = match s.policies.iter().position(|p| p.len == new.len && p.start == new.start && p.below == below) {
        Some(k) => k,
        None => {
            let Some(k) = s.policies.iter().position(|p| p.len == 0) else { return Some(false) };
            s.policies[k] = new;
            k
        }
    };
    signal::set_policy(group, if all { 0 } else { tid }, k + 1);
    Some(true)
}

// Has the kernel bring the group's calls here, after a thread got a policy
// or became the only one. The word names the policy if all have the same.
pub fn subscribe(group: usize, tid: usize) -> [usize; 4] {
    let policy = if signal::one_policy(group) { signal::policy(tid) } else { 0 };
    [FILTER, group, handoff::SECCOMP | policy, 0]
}

// A call of a group with a policy, before anyone has seen it.
pub fn check(req: Request) -> Message {
    let s = state();
    let mut number = match req.handoff & handoff::VALUE { 0 => signal::policy(req.tid), n => n };
    let mut data = [0u32; 16];
    data[0] = req.number as u32;
    data[1] = ARCH;
    for (i, a) in req.args.iter().enumerate() {
        data[4 + 2 * i] = *a as u32;
        data[5 + 2 * i] = (*a >> 32) as u32;
    }
    let mut pc = None;
    let mut result = 0x7fff_0000; // SECCOMP_RET_ALLOW
    while let Some(p) = s.policy(number) {
        let found = run(s.program(p), &data, &mut || *pc.get_or_insert_with(|| program_counter(&req)));
        // The action that denies most wins, then the latest program's.
        if ((found & 0xffff_0000) as i32) < (result & 0xffff_0000) as i32 { result = found; }
        number = p.below as usize;
    }
    match result >> 16 {
        0x7fff | 0x7ffc => req.token.forward_and_receive(), // ALLOW, LOG
        0x0005 => req.token.reply_and_receive(-((result & 0xffff).min(4095) as isize) as usize, &[]), // ERRNO
        0x7ff0 => req.token.reply_and_receive(ENOSYS, &[]), // TRACE, and nobody does
        0x0003 => {
            let pc = pc.unwrap_or_else(|| program_counter(&req));
            let number = req.number as u64 | (ARCH as u64) << 32;
            signal::denied(req, SIGSYS, signal::Info { code: 1, words: [pc, number] }) // TRAP
        }
        _ => signal::kill(req.token, SIGSYS),
    }
}

fn program_counter(req: &Request) -> u64 {
    let mut context = [0u8; CONTEXT_BYTES];
    if !req.token.context(&mut context) { return 0 }
    u64::from_le_bytes(context[32 * 8..33 * 8].try_into().unwrap())
}

// Runs a classic BPF program over the call's struct seccomp_data. Jumps only
// go forward, so it ends. What the dispatcher should not have let through
// denies the call.
fn run(code: &[Instruction], data: &[u32; 16], pc: &mut dyn FnMut() -> u64) -> u32 {
    let (mut a, mut x, mut memory, mut at) = (0u32, 0u32, [0u32; 16], 0usize);
    while let Some(&[c0, c1, jt, jf, k @ ..]) = code.get(at) {
        let (op, k) = (u16::from_le_bytes([c0, c1]), u32::from_le_bytes(k));
        at += 1;
        let operand = if op & 8 != 0 { x } else { k };
        match op & 7 {
            class @ (0 | 1) => { // LD, LDX
                let value = match op & 0xe0 {
                    0x00 => k,
                    0x20 if matches!(k, 8 | 12) => (pc() >> (8 * (k - 8))) as u32,
                    0x20 if k % 4 == 0 && k < 64 => data[k as usize / 4],
                    0x60 if k < 16 => memory[k as usize],
                    0x80 => 64,
                    _ => return KILL,
                };
                if class == 0 { a = value } else { x = value }
            }
            class @ (2 | 3) => { // ST, STX
                let Some(m) = memory.get_mut(k as usize) else { return KILL };
                *m = if class == 2 { a } else { x };
            }
            4 => a = match op & 0xf0 { // ALU
                0x00 => a.wrapping_add(operand),
                0x10 => a.wrapping_sub(operand),
                0x20 => a.wrapping_mul(operand),
                0x30 | 0x90 if operand == 0 => return KILL,
                0x30 => a / operand,
                0x40 => a | operand,
                0x50 => a & operand,
                0x60 => a.wrapping_shl(operand),
                0x70 => a.wrapping_shr(operand),
                0x80 => a.wrapping_neg(),
                0x90 => a % operand,
                0xa0 => a ^ operand,
                _ => return KILL,
            },
            5 => at += match op & 0xf0 { // JMP
                0x00 => k as usize,
                test => {
                    let holds = match test {
                        0x10 => a == operand,
                        0x20 => a > operand,
                        0x30 => a >= operand,
                        0x40 => a & operand != 0,
                        _ => return KILL,
                    };
                    (if holds { jt } else { jf }) as usize
                }
            },
            6 => return if op & 0x18 == 0x10 { a } else { k }, // RET
            _ => if op & 0xf8 == 0 { x = a } else { a = x }, // TAX, TXA
        }
    }
    KILL
}
