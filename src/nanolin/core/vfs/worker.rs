use super::bridge::shared;
use super::*;
use crate::limits::{ipc::WAITING_CALLS, net::SOCKETS};
use crate::routes::*;
use core::sync::atomic::Ordering::*;
static mut DIRTY: inet::Marks = inet::Marks::NONE;
pub(super) fn dirty(i: usize) {
    unsafe { (&mut *(&raw mut DIRTY)).add(i) }
}
fn publish(fs: &Vfs, endpoint:usize) {
    let s = shared();
    let mut changed = false;
    while let Some(i) = unsafe { (&mut *(&raw mut DIRTY)).take() } {
        if s.sockets[i].key.load(Relaxed) != 0 {
            let bits = (fs.inet_generation(i) as usize) << 32 | fs.inet_ready(i) as usize;
            changed |= s.sockets[i].ready.swap(bits, SeqCst) != bits;
        }
    }
    if changed && s.watch.load(SeqCst) != 0 && s.pulse.swap(1, AcqRel) == 0 {
        abi::post_to(1, [0, usize::MAX, endpoint, 0]);
    }
}
fn call(fs: &mut Vfs, c: &mut ipc::Call, key: usize) -> Reply {
    let i = key % SOCKETS;
    let m = &shared().sockets[i];
    if m.key.load(Acquire) != key {
        return Err(EBADF);
    }
    fs.files[i].flags = m.flags.load(Acquire);
    fs.ipc.progress = c.done;
    dirty(i);
    let result = fs.inet_fd(c, i, i);
    c.done = fs.ipc.progress;
    result
}
fn finish(n: usize, result: Reply, seq: &mut usize) -> Result<usize, (usize, usize)> {
    if let Ok(i) = result
        && matches!(n, 198 | 202 | 242)
    {
        let i = i as usize;
        // Keep the low bits for the slot and the rest for the incarnation.
        *seq = (*seq % (usize::MAX / SOCKETS)) + 1;
        shared().sequence.store(*seq,Release);
        let key = *seq * SOCKETS + i;
        shared().sockets[i].key.store(key, Release);
        dirty(i);
        shared().open.fetch_add(1, Relaxed);
        return Err((INSTALL, key));
    }
    Ok(result.unwrap_or_else(|e| e) as usize)
}
static mut WAIT: [Option<(ipc::Call, usize)>; WAITING_CALLS] = [None; WAITING_CALLS];
pub(super) fn run(endpoint:usize) -> ! {
    let fs = unsafe { &mut *(&raw mut STATE).cast::<Vfs>() };
    let wait = unsafe { &mut *(&raw mut WAIT) };
    let mut count = 0;
    // A delayed close can outlive the worker. Keep the sequence across
    // reuse of this mailbox, and discard the retired worker's metadata.
    let s=shared();
    let mut seq = s.sequence.load(Acquire);
    for m in &s.sockets {
        m.key.store(0,Release);
        m.ready.store(0,Release);
        m.flags.store(0,Release);
    }
    for word in [&s.watch,&s.pulse,&s.direct,&s.slow,&s.open] {word.store(0,Release);}

    let mut msg = abi::receive();
    loop {
        let mut response = None;
        let mut ops: &[[usize; 4]] = &[];
        let mut block = None;
        match msg {
            Message::Request(r) if r.event != 0 => {
                if let Some(slot) = wait
                    .iter_mut()
                    .find(|p| p.is_some_and(|(c, _)| c.token == r.token))
                {
                    let (c, _) = slot.take().unwrap();
                    count -= 1;
                    let value = if r.event & CHECK != 0 {
                        if c.done == 0 {
                            Err((ipc::INTERRUPTED_SYS, 0))
                        } else {
                            ops = &[[ipc::CHECK_IN, 0, 0, 0]];
                            Ok(c.done)
                        }
                    } else {
                        Ok(if c.done > 0 {
                            c.done
                        } else {
                            Vfs::inet_timed_out(c.number) as usize
                        })
                    };
                    response = Some((r.token, value));
                }
            }
            Message::Request(r) => {
                let direct = r.handoff == MEMBER_TAG;
                let n = r.number;
                let result = if n == 198 && matches!(r.args[2],1|58) {
                    Err(-95)
                } else if n == 198 {
                    match fs.inet_socket(0, &r, NetworkContext(r.handoff as u32)) {
                        Ok(Some(Step::Reply(i))) => Ok(i),
                        Err(e) => Err(e),
                        _ => Err(-97),
                    }
                } else {
                    let key = r.payload;
                    if key == 0 {
                        msg = r.token.reply_and_receive(EBADF as usize, &[]);
                        continue;
                    }
                    if n == 200 {
                        fs.tables[0].creds.fs.0 = r.handoff as u32;
                        fs.tables[0].creds.caps = ((r.handoff >> 32) & 1024) as u64;
                    }
                    if INPUT.contains(&n) || OUTPUT.contains(&n) {
                        (if direct {
                            &shared().direct
                        } else {
                            &shared().slow
                        })
                        .fetch_add(1, Relaxed);
                    }
                    let mut c = ipc::Call {
                        token: r.token,
                        t: 0,
                        tid: r.tid,
                        number: n,
                        args: r.args,
                        deadline: usize::MAX,
                        wake: usize::MAX,
                        done: 0,
                    };
                    let mut res = call(fs, &mut c, key);
                    if res == Err(ipc::BLOCK) {
                        if let Some(slot) = wait.iter_mut().find(|p| p.is_none()) {
                            c.deadline = ipc::deadline(fs.inet_timeout(key % SOCKETS, n));
                            block = Some((r.token, c.deadline));
                            *slot = Some((c, key));
                            count += 1;
                        } else {
                            res = Err(EAGAIN)
                        }
                    }
                    res
                };
                if let Err(e) = result {
                    ops = ipc::sigpipe(n, &r.args, r.tid, e)
                }
                if block.is_none() {
                    response = Some((r.token, finish(n, result, &mut seq)))
                }
            }
            Message::Notice([key, _, _, _]) => {
                let i = key % SOCKETS;
                if key != 0
                    && shared().sockets[i]
                        .key
                        .compare_exchange(key, 0, AcqRel, Acquire)
                        .is_ok()
                {
                    fs.inet_release(i)
                }
            }
            Message::Lost => panic!("network notice lost"),
            _ => {}
        }
        let mut again = count > usize::from(block.is_some());
        let mut first = true;
        while again {
            again = false;
            let mut left = count;
            for slot in wait.iter_mut() {
                if left == 0 {
                    break;
                }
                let Some((c, key)) = slot else { continue };
                left -= 1;
                let current = block.is_some_and(|(token, _)| c.token == token);
                if current && first {
                    continue;
                }
                if current || c.token.live() {
                    let prev = c.done;
                    let res = call(fs, c, *key);
                    if res == Err(ipc::BLOCK) {
                        again |= prev != c.done;
                        continue;
                    }
                    let value = finish(c.number, res, &mut seq);
                    if current {
                        if let Err(e) = res {
                            ops = ipc::sigpipe(c.number, &c.args, c.tid, e)
                        }
                        block = None;
                        response = Some((c.token, value));
                    } else {
                        match value {
                            Ok(v) => {
                                c.token
                                    .reply(v, ipc::sigpipe(c.number, &c.args, c.tid, v as i64));
                            }
                            Err((tag, key)) => c.token.forward_async(tag, key),
                        }
                    }
                    again = true;
                }
                *slot = None;
                count -= 1;
            }
            first = false;
        }
        publish(fs,endpoint);
        msg = if let Some((token, d)) = block {
            token.wait_and_receive(ipc::mask(d), d)
        } else if let Some((token, res)) = response {
            match res {
                Ok(v) => token.reply_and_receive(v, ops),
                Err((tag, key)) => token.forward_value(tag, key),
            }
        } else {
            abi::receive()
        };
    }
}
