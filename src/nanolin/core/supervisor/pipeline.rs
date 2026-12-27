// EL0 policy for the network endpoint. Callers propose their own selectors.
// Keep credential-sensitive bind and private continuations under server control.
use crate::{
    abi::{self, Message, Request},
    limits::native::SELECTOR_WORDS,
    network_routes::*,
    plan::Spec,
};
pub const CONTROL_CALL: usize = 3902;
const DOMAINS: usize = (1 << 2) | (1 << 10);

fn allowed() -> [usize; SELECTOR_WORDS] {
    let mut bits = [0; SELECTOR_WORDS];
    for &n in INPUT.iter().chain(OUTPUT).chain(CONTROL) {
        bits[n / 64] |= 1 << (n % 64);
    }
    bits
}

fn install(req: &Request, calls: [usize; SELECTOR_WORDS], values: usize, context: usize) -> usize {
    let plan = Spec {
        calls,
        key_arg: 0,
        key_mask: u32::MAX as usize,
        hit: MEMBER_TAG,
        open: 198,
        values,
        tag_mask: TAG_MASK,
        relay: TO_NET,
        install: INSTALL,
        context,
        failure: (-12isize) as usize,
    };
    abi::configure(req.token, abi::ATTACH, (&raw const plan) as usize)
}

// VM-wide mode uses the existing VFS namespace at socket creation.
pub fn automatic(req: &Request) -> bool {
    install(req, allowed(), 0, usize::MAX) == abi::ATTACHED
}

pub fn configure(req: Request) -> Message {
    let [op, a, b, c, d, domains] = req.args;
    let result = match op {
        abi::ATTACH => {
            let calls = [a, b, c, d];
            if domains == 0
                || domains & !DOMAINS != 0
                || calls
                    .iter()
                    .zip(allowed())
                    .any(|(&asked, max)| asked & !max != 0)
            {
                return req.token.reply_and_receive((-22isize) as usize, &[]);
            }
            install(&req, calls, domains, 0)
        }
        _ => return req.token.reply_and_receive((-22isize) as usize, &[]),
    };
    let status = match result {
        abi::ATTACHED => 0,
        abi::POOL_FULL => -11, // EAGAIN
        _ => -1,
    };
    req.token.reply_and_receive(status as usize, &[])
}
