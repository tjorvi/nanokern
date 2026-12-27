// The adapter runs with only the public guest service operations.
// Keys, flags and last-published readiness are private to this worker.
use super::*;
use crate::abi::provider;
use crate::limits::{ipc::WAITING_CALLS, net::SOCKETS};
use crate::routes::*;
use core::sync::atomic::{AtomicUsize, Ordering::Release};

static STATUS: [AtomicUsize; SOCKETS] = [const { AtomicUsize::new(0) }; SOCKETS];
static mut WATCHED: bool = false;

static mut DIRTY: inet::Marks = inet::Marks::NONE;
static mut WAIT: [Option<(ipc::Call, usize)>; WAITING_CALLS] = [None; WAITING_CALLS];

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
fn finish(fs: &mut Vfs, c: &ipc::Call, result: Reply, seq: &mut usize) {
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
        if !provider::descriptor(ticket, key, flags, i) {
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
            // VFS messages are [key, last-close/flags, flags]. A revoked
            // client's slot is discarded by the live check below.
            if r.number == 2 {
                panic!("service notices lost")
            }
            let [key, kind, flags, ..] = r.args;
            if key == 0 && kind == 2 {
                // Recheck once even if a transition raced the subscription.
                unsafe { WATCHED = provider::changed() }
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
                .find(|p| p.is_some_and(|(c, _)| c.token.0 == r.ticket))
            {
                let (c, _) = slot.take().unwrap();
                count -= 1;
                let result = if c.done > 0 {
                    Ok(c.done as i64)
                } else if r.event & CHECK != 0 {
                    Err(-4)
                } else {
                    Err(Vfs::inet_timed_out(c.number))
                };
                finish(fs, &c, result, &mut seq);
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
                match fs.inet_socket(0, r.args, NetworkContext(r.tag as u32)) {
                    Ok(Some(Step::Reply(i))) => Ok(i),
                    Err(e) => Err(e),
                    _ => Err(-97),
                }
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
            if result != Err(ipc::BLOCK) {
                finish(fs, &c, result, &mut seq);
            } else if let Some(slot) = wait.iter_mut().find(|p| p.is_none()) {
                c.deadline = ipc::deadline(fs.inet_timeout(r.key % SOCKETS, n));
                if provider::arm(r.ticket, c.deadline) {
                    *slot = Some((c, r.key));
                    count += 1;
                    armed = Some(r.ticket);
                }
            } else {
                finish(fs, &c, Err(EAGAIN), &mut seq);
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
                let Some((c, key)) = slot else { continue };
                left -= 1;
                if armed == Some(c.token.0) {
                    continue;
                }
                if provider::live(c.token.0) {
                    let prev = c.done;
                    let result = call(fs, c, *key);
                    if result == Err(ipc::BLOCK) {
                        again |= prev != c.done;
                        continue;
                    }
                    finish(fs, c, result, &mut seq);
                    again = true;
                }
                *slot = None;
                count -= 1;
            }
            armed = None;
        }
        publish(fs);
    }
}
