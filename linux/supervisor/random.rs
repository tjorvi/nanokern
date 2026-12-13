// Random bytes without the service: ChaCha20 (RFC 8439) keyed with 32 bytes
// the runner reads from the host's random source and leaves in the EL0
// window's first page. Each block uses a fresh counter, and every 64 KiB the
// generator rekeys from its own output, so bytes already handed out cannot
// be recomputed from a later key.

static mut KEY: [u32; 8] = [0; 8];
static mut COUNTER: u64 = 0;
static mut SEEDED: bool = false;

const REKEY: u64 = 1024; // blocks: 64 KiB

fn block(key: &[u32; 8], counter: u64) -> [u32; 16] {
    let mut s = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574,
                 key[0], key[1], key[2], key[3], key[4], key[5], key[6], key[7],
                 counter as u32, (counter >> 32) as u32, 0, 0];
    let start = s;
    fn quarter(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
        s[a] = s[a].wrapping_add(s[b]); s[d] = (s[d] ^ s[a]).rotate_left(16);
        s[c] = s[c].wrapping_add(s[d]); s[b] = (s[b] ^ s[c]).rotate_left(12);
        s[a] = s[a].wrapping_add(s[b]); s[d] = (s[d] ^ s[a]).rotate_left(8);
        s[c] = s[c].wrapping_add(s[d]); s[b] = (s[b] ^ s[c]).rotate_left(7);
    }
    for _ in 0..10 {
        quarter(&mut s, 0, 4, 8, 12); quarter(&mut s, 1, 5, 9, 13);
        quarter(&mut s, 2, 6, 10, 14); quarter(&mut s, 3, 7, 11, 15);
        quarter(&mut s, 0, 5, 10, 15); quarter(&mut s, 1, 6, 11, 12);
        quarter(&mut s, 2, 7, 8, 13); quarter(&mut s, 3, 4, 9, 14);
    }
    for i in 0..16 { s[i] = s[i].wrapping_add(start[i]); }
    s
}

// Takes the runner's seed once, then wipes it from the shared page.
// Returns whether it had already been taken.
pub fn seed(address: usize) -> bool {
    unsafe {
        if SEEDED { return true }
        let seed = address as *mut [u32; 8];
        KEY = seed.read_volatile();
        seed.write_volatile([0; 8]);
        SEEDED = true;
    }
    false
}

// Calls `out` with successive blocks of 64 bytes until it returns false.
pub fn fill(mut out: impl FnMut(&[u8; 64]) -> bool) {
    let (key, counter) = unsafe { (&mut *(&raw mut KEY), &mut *(&raw mut COUNTER)) };
    loop {
        if *counter == REKEY {
            let next = block(key, u64::MAX);
            key.copy_from_slice(&next[..8]);
            *counter = 0;
        }
        let words = block(key, *counter);
        *counter += 1;
        let bytes: [u8; 64] = unsafe { core::mem::transmute(words) };
        if !out(&bytes) { return }
    }
}

pub fn words() -> [usize; 2] {
    let mut r = [0; 2];
    fill(|b| { r = [usize::from_le_bytes(b[..8].try_into().unwrap()), usize::from_le_bytes(b[8..16].try_into().unwrap())]; false });
    r
}
