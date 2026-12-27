// The adapter runs with only the public guest service operations.
// Keys, flags and last-published readiness are private to this worker.
use super::*;
use crate::abi::provider::{self, Request as Incoming};
use crate::limits::{ipc::WAITING_CALLS, net::SOCKETS};
use crate::routes::*;
use core::sync::atomic::{AtomicUsize, Ordering::Release};

static STATUS: [AtomicUsize; SOCKETS] = [const { AtomicUsize::new(0) }; SOCKETS];
static mut WATCHED: bool = false;

static mut DIRTY: inet::Marks = inet::Marks::NONE;
#[derive(Clone, Copy)]
struct Pending {
    call: ipc::Call,
    key: usize,
}

// Separate options keep an unused slot zero-initialized. Nesting the
// question inside Option<Pending> put the whole table in the worker image.
#[derive(Clone, Copy)]
struct Slot {
    pending: Option<Pending>,
    question: Option<[u8; FLOW_BYTES]>,
}
impl Slot {
    const EMPTY: Self = Self {
        pending: None,
        question: None,
    };
    fn take(&mut self) -> Pending {
        core::mem::replace(self, Self::EMPTY).pending.unwrap()
    }
}
static mut WAIT: [Slot; WAITING_CALLS] = [Slot::EMPTY; WAITING_CALLS];

pub(super) fn dirty(i: usize) {
    unsafe { (&mut *(&raw mut DIRTY)).add(i) }
}
fn readiness(fs: &Vfs, i: usize) -> usize {
    (fs.inet_generation(i) as usize) << 32 | fs.inet_ready(i) as usize
}
fn publish(fs: &mut Vfs) {
    let mut changed = false;
    while let Some(i) = unsafe { (&mut *(&raw mut DIRTY)).take() } {
        let key = fs.files[i].route.1;
        if key != 0 {
            let bits = readiness(fs, i);
            if fs.files[i].cursor != bits {
                fs.files[i].cursor = bits;
                STATUS[i].store(bits, Release);
                changed = true;
            }
        }
    }
    if changed && unsafe { WATCHED } {
        unsafe { WATCHED = provider::changed() }
    }
}
fn call(fs: &mut Vfs, c: &mut ipc::Call, key: usize) -> Reply {
    let i = key % SOCKETS;
    if key == 0 || fs.files[i].route.1 != key {
        return Err(EBADF);
    }
    fs.ipc.progress = c.done;
    dirty(i);
    let result = fs.inet_fd(c, i, i);
    c.done = fs.ipc.progress;
    result
}
fn release(fs: &mut Vfs, i: usize) {
    fs.files[i] = EMPTY;
    fs.inet_release(i);
}

// For an opening call VFS issues the fd. Keep the slot and a monotonically
// increasing incarnation in the key. A delayed close cannot hit a new socket.
fn finish(fs: &mut Vfs, c: &ipc::Call, source: usize, result: Reply, seq: &mut usize) {
    let ticket = c.token.0;
    if let Ok(i) = result
        && matches!(c.number, 198 | 202 | 242)
    {
        let i = i as usize;
        if *seq == usize::MAX / SOCKETS {
            release(fs, i);
            provider::reply(ticket, ENFILE as usize);
            return;
        }
        *seq += 1;
        let key = *seq * SOCKETS + i;
        let how = match c.number {
            198 => c.args[1],
            242 => c.args[3],
            _ => 0,
        };
        let flags = how & 0o2004000;
        let bits = readiness(fs, i);
        fs.files[i].flags = 2 | (flags & 0o4000);
        fs.files[i].route.1 = key;
        fs.files[i].cursor = bits;
        publish(fs);
        STATUS[i].store(bits, Release);
        // INET publication exchanges the listener key for the canonical
        // inode, network and uid. Only the broker sees process ancestry.
        let mut info = [source, 0];
        if provider::descriptor(ticket, key, flags, i, info.as_mut_ptr() as usize) {
            fs.published(i, info, c.number != 198);
        } else {
            release(fs, i);
            provider::reply(ticket, EBADF as usize);
        }
    } else {
        publish(fs);
        let value = result.unwrap_or_else(|e| e);
        if value == -32 || value == -4 {
            if provider::interrupt(ticket, value as isize) {
                return;
            }
        }
        provider::reply(ticket, value as usize);
    }
}

// Return a slot only if the caller is still live and needs more work.
// A policy wait owns the original ticket. No syscall restart, and no
// socket-wide answer that another writer could accidentally consume.
fn retain(fs: &mut Vfs, mut p: Pending, result: Reply, seq: &mut usize) -> Slot {
    let ticket = p.call.token.0;
    let mut question = None;
    if result == Err(ipc::ASK) {
        let bytes = fs.question();
        let status = provider::report(ticket, DECIDE, p.key, &bytes);
        if status != 0 {
            finish(fs, &p.call, p.key, Err(status as i64), seq);
            return Slot::EMPTY;
        }
        question = Some(bytes);
    } else if result != Err(ipc::BLOCK) {
        finish(fs, &p.call, p.key, result, seq);
        return Slot::EMPTY;
    }
    // A slow policy must still allow signals and socket timeouts. Reuse
    // the caller's original deadline across decisions and retries.
    if p.call.deadline == usize::MAX {
        p.call.deadline = ipc::deadline(fs.inet_timeout(p.key % SOCKETS, p.call.number));
    }
    if provider::arm(ticket, p.call.deadline) {
        return Slot {
            pending: Some(p),
            question,
        };
    }
    Slot::EMPTY
}

fn control(
    fs: &mut Vfs,
    r: Incoming,
    wait: &mut [Slot],
    count: &mut usize,
    seq: &mut usize,
) -> Reply {
    let [_, _, op, key, addr, len] = r.args;
    let token = Token(r.ticket);
    match op {
        TOPOLOGY => {
            topology::replace(token, addr, len)?;
            fs.inet_rerouted();
            Ok(0)
        }
        RULES => {
            inet::set_rules(key != 0);
            Ok(0)
        }
        SOCKETS_VIEW => fs.list_inet(token, addr, len, key as u32),
        NET_USED => Ok(inet::net_used(key as u32) as i64),
        VERDICT => {
            let Some(slot) = wait.iter_mut().find(|s| {
                s.question.is_some() && s.pending.is_some_and(|p| p.call.token.0 == r.key)
            }) else {
                return Ok(0);
            }; // revoked or closed while the dispatcher ran
            let question = slot.question.unwrap();
            let mut p = slot.take();
            *count -= 1;
            if !provider::live(r.key) {
                return Ok(0);
            }
            let i = p.key % SOCKETS;
            if fs.files[i].route.1 != p.key {
                finish(fs, &p.call, p.key, Err(EBADF), seq);
                return Ok(0);
            }
            let mut answer = [0; FLOW_BYTES];
            if len != FLOW_BYTES || !token.read(addr, &mut answer) {
                finish(fs, &p.call, p.key, Err(EACCES), seq);
                return Err(EFAULT);
            }
            fs.inet_answer(i, &question, &answer);
            let result = call(fs, &mut p.call, p.key);
            fs.forget_answer(i);
            *slot = retain(fs, p, result, seq);
            *count += slot.pending.is_some() as usize;
            Ok(0)
        }
        _ => Err(EINVAL),
    }
}

pub(super) fn run() -> ! {
    let fs = unsafe { &mut *(&raw mut STATE).cast::<Vfs>() };
    assert!(provider::export(&STATUS));
    let wait = unsafe { &mut *(&raw mut WAIT) };
    let (mut count, mut seq, mut direct, mut slow) = (0usize, 0usize, 0usize, 0usize);
    let mut incoming = None;
    loop {
        let r = incoming.take().unwrap_or_else(provider::receive);
        let mut armed = None;
        if r.ticket == 0 {
            if r.number == 2 {
                panic!("service notices lost")
            }
            let [key, kind, flags, ..] = r.args;
            if key == 0 && kind == 2 {
                // Recheck once even if a transition raced the subscription.
                unsafe { WATCHED = provider::changed() }
            }
            if key == 0 && kind == MANAGER_EXIT {
                // No one can answer these tickets now. Leave rule checking
                // enabled so loss of the manager cannot silently open access.
                for slot in wait.iter_mut().filter(|s| s.question.is_some()) {
                    let p = slot.take();
                    count -= 1;
                    finish(fs, &p.call, p.key, Err(EACCES), &mut seq);
                }
            }
            let i = key % SOCKETS;
            if key != 0 && fs.files[i].route.1 == key {
                if kind == 0 {
                    release(fs, i)
                } else {
                    fs.files[i].flags = 2 | flags
                }
            }
        } else if r.event != 0 {
            if let Some(slot) = wait
                .iter_mut()
                .find(|s| s.pending.is_some_and(|p| p.call.token.0 == r.ticket))
            {
                let p = slot.take();
                count -= 1;
                let c = p.call;
                let result = if c.done > 0 {
                    Ok(c.done as i64)
                } else if r.event & CHECK != 0 {
                    Err(-4)
                } else {
                    Err(Vfs::inet_timed_out(c.number))
                };
                finish(fs, &c, p.key, result, &mut seq);
            }
        } else if r.number == 3900 {
            provider::reply(
                r.ticket,
                match r.args[0] {
                    0 => direct,
                    1 => slow,
                    _ => seq,
                },
            );
        } else if r.number == 25 && r.args[1] == CONTROL_FCNTL {
            let result = control(fs, r, wait, &mut count, &mut seq);
            publish(fs);
            provider::reply(r.ticket, result.unwrap_or_else(|e| e) as usize);
        } else {
            let n = r.number;
            let mut c = ipc::Call {
                token: Token(r.ticket),
                t: 0,
                tid: r.thread,
                number: n,
                args: r.args,
                deadline: usize::MAX,
                wake: usize::MAX,
                done: 0,
            };
            let result = if n == 198 && matches!(r.args[2], 1 | 58) {
                Err(EOPNOTSUPP)
            } else if n == 198 {
                fs.inet_socket(r.args)
            } else {
                if n == 200 {
                    fs.tables[0].creds.fs.0 = r.tag as u32;
                    fs.tables[0].creds.caps = ((r.tag >> 32) & 1024) as u64;
                }
                if INPUT.contains(&n) || OUTPUT.contains(&n) {
                    if r.tag == MEMBER_TAG {
                        direct += 1
                    } else {
                        slow += 1
                    }
                }
                call(fs, &mut c, r.key)
            };
            if count == 0
                && !matches!(n, 198 | 202 | 242)
                && let Ok(value) = result
            {
                publish(fs);
                incoming = Some(provider::reply_receive(r.ticket, value as usize));
                continue;
            }
            if !matches!(result, Err(ipc::BLOCK | ipc::ASK)) {
                finish(fs, &c, r.key, result, &mut seq);
            } else if let Some(slot) = wait.iter_mut().find(|s| s.pending.is_none()) {
                let p = Pending {
                    call: c,
                    key: r.key,
                };
                *slot = retain(fs, p, result, &mut seq);
                if slot.pending.is_some() {
                    count += 1;
                    armed = Some(r.ticket);
                }
            } else {
                finish(fs, &c, r.key, Err(EAGAIN), &mut seq);
            }
        }

        // Retry outstanding work until a full pass makes no progress.
        // An event queued for a completed ticket is removed by the reply.
        let mut again = count > usize::from(armed.is_some());
        while again {
            again = false;
            let mut left = count;
            for slot in wait.iter_mut() {
                if left == 0 {
                    break;
                }
                let Some(p) = &mut slot.pending else { continue };
                left -= 1;
                if armed == Some(p.call.token.0) {
                    continue;
                }
                if provider::live(p.call.token.0) {
                    if slot.question.is_some() && fs.files[p.key % SOCKETS].route.1 == p.key {
                        continue;
                    }
                    let prev = p.call.done;
                    let result = call(fs, &mut p.call, p.key);
                    if result == Err(ipc::BLOCK) {
                        again |= prev != p.call.done;
                        continue;
                    }
                    *slot = retain(fs, *p, result, &mut seq);
                    if slot.pending.is_some() {
                        continue;
                    }
                    again = true;
                }
                *slot = Slot::EMPTY;
                count -= 1;
            }
            armed = None;
        }
        publish(fs);
    }
}
