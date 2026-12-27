// Linux descriptor services. A guest chooses its own listener or requests
// a new instance of a named service. An image name never joins a live tree.
use crate::{
    abi::{self, Message, Request},
    limits::native::SELECTOR_WORDS,
    network_routes::*,
    plan::{Spec, Window},
};
pub const CONTROL_CALL: usize = 3912;
const SMOLTCP: usize = usize::from_le_bytes(*b"smoltcp\0");
const EINVAL: usize = (-22isize) as usize;

fn allowed() -> [usize; SELECTOR_WORDS] {
    let mut bits = [0; SELECTOR_WORDS];
    for &n in INPUT.iter().chain(OUTPUT).chain(CONTROL) {
        bits[n / 64] |= 1 << (n % 64);
    }
    bits
}

fn install(req: &Request, plan: Spec) -> usize {
    // Plain data buffers use the same bounds as the broker. The cold
    // path still handles address arguments, options and vectors.
    let spec = Spec {
        // recvfrom with a source address must freeze the indirect socklen
        // before even the first write, since it may alias the data buffer.
        windows: [(63, 2, 0), (64, 1, 0), (206, 1, 0), (207, 2, 5)].map(
            |(number, direction, absent)| Window {
                number,
                address: 1,
                length: 2,
                direction,
                absent,
            },
        ),
        key_arg: 0,
        key_mask: u32::MAX as usize,
        hit: MEMBER_TAG,
        tag_mask: TAG_MASK,
        relay: TO_PROVIDER,
        failure: (-32isize) as usize,
        ..plan
    };
    abi::configure(req.token, abi::ATTACH, (&raw const spec) as usize)
}

// VM-wide mode uses the VFS network namespace at socket creation.
pub fn automatic(req: &Request) -> bool {
    install(
        req,
        Spec {
            calls: allowed(),
            image: SMOLTCP,
            open: 198,
            context: network_owner(req.group, true),
            ..Spec::default()
        },
    ) == abi::ATTACHED
}

pub fn configure(req: Request) -> Message {
    let [listener, image, address, open, values, _] = req.args;
    let mut bytes = [[0u8; 8]; SELECTOR_WORDS];
    let status = if (listener == 0) == (image == 0)
        || open > u32::MAX as usize
        || (3903..=3920).contains(&open)
        || values == 0
    {
        EINVAL
    } else if !req.token.read(address, bytes.as_flattened_mut()) {
        (-14isize) as usize
    } else {
        let calls = bytes.map(usize::from_le_bytes);
        // The supplied adapter needs credentials from VFS for bind.
        // Other providers can implement their own creation operation.
        if image == SMOLTCP
            && (open != 198
                || values & !((1 << 2) | (1 << 10)) != 0
                || calls
                    .iter()
                    .zip(allowed())
                    .any(|(&asked, max)| asked & !max != 0))
        {
            EINVAL
        } else {
            let context = if image == SMOLTCP { network_owner(req.group, false) } else { GENERIC };
            match install(
                &req,
                Spec {
                    listener,
                    image,
                    open,
                    values,
                    calls,
                    context,
                    ..Spec::default()
                },
            ) {
                abi::ATTACHED => 0,
                abi::POOL_FULL => (-11isize) as usize,
                _ => (-1isize) as usize,
            }
        }
    };
    req.token.reply_and_receive(status, &[])
}
