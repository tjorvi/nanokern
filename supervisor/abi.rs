// Private SVC ABI of the EL0 server. Each invocation owns the second
// 16 KiB page of the native window for its completion (host/main.swift).
use core::arch::asm;

pub fn next() -> ! {
    unsafe { asm!("svc #0", options(noreturn)) }
}

pub fn reply(result: usize, ops: &[[usize; 4]]) -> ! {
    let mut page = core::ptr::null_mut::<usize>();
    if !ops.is_empty() {
        assert!(ops.len() <= (16384 - 24) / 32);
        page = 0x4000_c000 as *mut usize;
        unsafe {
            page.add(2).write(ops.len());
            page.add(3).cast::<[usize; 4]>().copy_from_nonoverlapping(ops.as_ptr(), ops.len());
        }
    }
    unsafe { asm!("svc #1", in("x0") result, in("x1") page, options(noreturn)) }
}

pub fn read(address: usize, out: &mut [u8]) -> bool {
    let status: usize;
    unsafe {
        asm!("svc #2", inlateout("x0") address => status, in("x1") out.as_mut_ptr(),
             in("x2") out.len(), options(nostack));
    }
    status == 0
}

pub fn write(address: usize, data: &[u8]) -> bool {
    let status: usize;
    unsafe {
        asm!("svc #3", inlateout("x0") address => status, in("x1") data.as_ptr(),
             in("x2") data.len(), options(nostack));
    }
    status == 0
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    unsafe { asm!("brk #0", options(noreturn)) }
}
