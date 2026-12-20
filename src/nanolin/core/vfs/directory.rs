// One VFS worker owns this part of the device window. Directory.swift
// receives storage operations from ops.rs. No client addresses cross.
use super::*;

const BELL:usize=0x3000_0008;
const WINDOW:usize=0x3004_0000;
const HEADER:usize=64;
const _:()=assert!(HEADER+BUF_MAX<=crate::limits::files::HOST_PAGES*PAGE_SIZE);

pub(super) fn request(id:u16,op:i64,key:i64,a:i64,b:i64,c:i64,buf:&mut [u8])->Reply {
    let input=match op {
        LOOKUP|REMOVE|LIST=>a,
        ADD=>a+if b==0 {0} else {c},
        RENAME=>b+c.abs(),
        WRITE=>b,
        _=>0,
    } as usize;
    if input>BUF_MAX {return Err(EINVAL)}
    let words=[id as i64,op,key,a,b,c,input as i64,0];
    unsafe {
        let header=WINDOW as *mut i64;
        let data=(WINDOW+HEADER) as *mut u8;
        for (i,v) in words.into_iter().enumerate() {header.add(i).write_volatile(v)}
        core::ptr::copy_nonoverlapping(buf.as_ptr(),data,input);
        barrier();
        (BELL as *mut u32).write_volatile(1);
        barrier();
        let result=header.read_volatile();
        if result<0 {return Err(result)}
        let output=match op {
            LOOKUP=>16,
            INFO if result<=PATH as i64=>88+result,
            INFO=>return Err(EIO),
            READ|LIST=>result,
            _=>0,
        } as usize;
        if output>BUF_MAX {return Err(EIO)}
        core::ptr::copy_nonoverlapping(data,buf.as_mut_ptr(),output);
        Ok(result)
    }
}
