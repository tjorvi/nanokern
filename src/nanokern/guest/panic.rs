// Where a panic was, for the kernel and the EL0 servers: "nano: vfs panic at
// file.rs:12". No formatting machinery, which would not fit.
pub fn report(who: &[u8], info: &core::panic::PanicInfo<'_>, write: fn(&[u8])) {
    let mut text = [0u8; 160];
    let mut n = 0;
    let mut put = |bytes: &[u8]| for &b in bytes { if n < text.len() { text[n] = b; n += 1; } };
    put(b"nano: ");
    put(who);
    put(b" panic at ");
    if let Some(at) = info.location() {
        let (mut line, mut digits, mut i) = (at.line(), [0u8; 10], 10);
        while i == 10 || line != 0 { i -= 1; digits[i] = b'0' + (line % 10) as u8; line /= 10; }
        let file = at.file().as_bytes();
        put(&file[file.len().saturating_sub(100)..]);
        put(b":");
        put(&digits[i..]);
    }
    put(b"\n");
    write(&text[..n]);
}
