//! Native AArch64 service calls. A request is consumed on reply or forward.
use core::arch::asm;

fn call<const OP: usize>(mut value: usize, arg: usize) -> Result<usize, isize> {
    unsafe {
        asm!("svc {op}",op=const OP,inout("x0") value,in("x1") arg,options(nostack));
    }
    if (value as isize) < 0 {
        Err(value as isize)
    } else {
        Ok(value)
    }
}
pub fn listen() -> Result<usize, isize> {
    call::<3903>(0, 0)
}
pub fn install(handle: usize, number: usize) -> Result<(), isize> {
    call::<3904>(handle, number).map(|_| ())
}
pub struct Request {
    token: usize,
    pub number: usize,
    pub thread: usize,
    pub group: usize,
    pub args: [usize; 6],
}
pub fn receive(nonblocking: bool) -> Result<Request, isize> {
    let mut token = nonblocking as usize;
    let (number, thread, group, a, b, c, d, e, f);
    unsafe {
        asm!("svc #3905",inout("x0") token,out("x1") number,out("x2") thread,out("x3") group,
            out("x4") a,out("x5") b,out("x6") c,out("x7") d,out("x8") e,out("x9") f,
            out("x10") _,out("x11") _,out("x12") _,options(nostack));
    }
    if (token as isize) < 0 {
        return Err(token as isize);
    }
    Ok(Request {
        token,
        number,
        thread,
        group,
        args: [a, b, c, d, e, f],
    })
}
impl Request {
    pub fn reply(self, value: usize) -> Result<(), isize> {
        call::<3906>(self.token, value).map(|_| ())
    }
    pub fn next(self) -> Result<(), isize> {
        call::<3907>(self.token, 0).map(|_| ())
    }
}
