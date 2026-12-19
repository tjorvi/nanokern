// Invoked by tests/provider.rs only with --cfg bench_http and a local stand-in.
fn check(http: &Http) {
    fn ticks() -> u64 {
        let t;
        unsafe { core::arch::asm!("isb", "mrs {}, cntvct_el0", out(reg) t, options(nostack)) };
        t
    }
    let hz: u64;
    unsafe { core::arch::asm!("mrs {}, cntfrq_el0", out(reg) hz, options(nostack)) };
    let mut pattern = [0u8; 251];
    for (i, b) in pattern.iter_mut().enumerate() { *b = i as u8; }
    let fetch = |size: u64| {
        run(http, 1, |_| text(format_args!("https://registry.npmjs.org/file/-/{size}.tgz")),
            |_, at, mut bytes| {
                let mut offset = (at % 251) as usize;
                while !bytes.is_empty() {
                    let n = bytes.len().min(pattern.len() - offset);
                    assert!(bytes[..n] == pattern[offset..offset + n]);
                    bytes = &bytes[n..];
                    offset = 0;
                }
            },
            |_, end| assert!(end == Outcome { status: 200, size, whole: true }));
    };
    fetch(1024);
    let start = ticks();
    fetch(256 << 20);
    let mid = ticks();
    for _ in 0..1000 { fetch(1024); }
    let end = ticks();
    say!("times {} {} {}\n", hz, mid - start, end - mid);
}
