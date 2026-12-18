// The log behind /dev/kmsg and syslog(2): numbered records in a ring of
// bytes, the oldest of which make room for new ones. Readers of /dev/kmsg
// keep the number of their next record in their description.
use super::*;

use crate::limits::files::{LOG_BYTES as BYTES, LOG_RECORDS as RECORDS};
const LINE:usize=992; // Linux's limit on a record's text
const KMSG_INFO:(u8,&[u8])=(5,b"Linux version 6.1.0-nano (nano@nano) #1 Nano");

#[derive(Clone,Copy)]
struct Record { time:u64, at:u32, len:u16, priority:u16 }

pub(super) struct Log {
    pub next:u64,      // The number the next record gets
    first:u64,         // The oldest record still here
    cleared:u64,       // Where SYSLOG_ACTION_CLEAR left off
    read:u64,          // Where SYSLOG_ACTION_READ left off
    level:u32,
    used:usize,
    records:[Record;RECORDS],
    data:[u8;BYTES],
}

impl Log {
    fn push(&mut self,time:u64,priority:u16,text:&[u8]) {
        while self.next>self.first && (self.used+text.len()>BYTES || self.next-self.first==RECORDS as u64) {
            self.used-=self.records[self.first as usize%RECORDS].len as usize;
            self.first+=1;
        }
        let at=if self.next==0 {0} else {
            let last=self.records[(self.next-1) as usize%RECORDS];
            (last.at as usize+last.len as usize)%BYTES
        };
        for (k,&b) in text.iter().enumerate() { self.data[(at+k)%BYTES]=b; }
        self.records[self.next as usize%RECORDS]=Record{time,at:at as u32,len:text.len() as u16,priority};
        self.used+=text.len();
        self.next+=1;
    }

    fn text(&self,seq:u64)->(Record,impl Iterator<Item=u8>+'_) {
        let r=self.records[seq as usize%RECORDS];
        (r,(0..r.len as usize).map(move |k|self.data[(r.at as usize+k)%BYTES]))
    }
}

// Text of a bounded size.
struct Line { bytes:[u8;4*LINE+80], n:usize }
impl Line {
    fn new()->Line { Line{bytes:[0;4*LINE+80],n:0} }
    fn add(&mut self,bytes:&[u8]) { self.bytes[self.n..self.n+bytes.len()].copy_from_slice(bytes); self.n+=bytes.len(); }
    fn number(&mut self,mut v:u64,width:usize,pad:u8) {
        let mut digits=[0u8;20];
        let mut k=20;
        loop { k-=1; digits[k]=b'0'+(v%10) as u8; v/=10; if v==0 {break} }
        for _ in 20-k..width { self.add(&[pad]); }
        self.add(&digits[k..]);
    }
    fn get(&self)->&[u8] { &self.bytes[..self.n] }
}

impl Vfs {
    pub(super) fn log(&mut self,priority:u16,text:&[u8]) {
        let time=(self.now()-self.boot) as u64;
        self.ipc.log.push(time,priority,text);
        self.ipc.changed=true;
    }

    pub(super) fn log_boot(&mut self) {
        self.ipc.log.level=4;
        self.log(KMSG_INFO.0 as u16,KMSG_INFO.1);
        for kind in 0..2 {
            let root=self.roots[kind];
            if root.is_empty() {continue}
            let mut line=Line::new();
            line.add(if kind==0 {b"diskfs: mounted on "} else {b"tmpfs: mounted on "});
            line.add(&root[..root.len().min(256)]);
            self.log(6,line.get());
        }
    }

    // Where a reader is: past any records it was too slow for.
    fn kmsg_behind(&self,i:usize)->bool { (self.files[i].cursor as u64)<self.ipc.log.first }

    pub(super) fn kmsg_ready(&self,i:usize)->u32 {
        let waiting=(self.files[i].cursor as u64)<self.ipc.log.next;
        (if waiting {ipc::IN|ipc::RDNORM} else {0}) | if self.kmsg_behind(i) {ipc::ERR|2} else {0}
    }

    pub(super) fn kmsg_fd(&mut self,c:&ipc::Call,i:usize)->Reply {
        let [_,a,b,..]=c.args;
        let f=self.files[i];
        match c.number {
            63|65=>{
                if f.flags&3==1 { return Err(EBADF) }
                let iovs=ipc::Iovs::of(c)?;
                if self.kmsg_behind(i) {
                    self.files[i].cursor=self.ipc.log.first as usize;
                    return Err(-32)
                }
                let seq=f.cursor as u64;
                if seq>=self.ipc.log.next { return Err(if f.flags&0o4000!=0 {EAGAIN} else {ipc::BLOCK}) }
                let mut line=Line::new();
                let (r,text)=self.ipc.log.text(seq);
                line.number(r.priority as u64,0,b' ');
                line.add(b",");
                line.number(seq,0,b' ');
                line.add(b",");
                line.number(r.time/1000,0,b' ');
                line.add(b",-;");
                for b in text {
                    if b<b' ' || b>=127 || b==b'\\' {
                        line.add(&[b'\\',b'x',b"0123456789abcdef"[b as usize>>4],b"0123456789abcdef"[b as usize&15]]);
                    } else { line.add(&[b]); }
                }
                line.add(b"\n");
                if iovs.total<line.n { return Err(EINVAL) }
                iovs.scatter(c.token,0,line.get())?;
                self.files[i].cursor+=1;
                Ok(line.n as i64)
            }
            64|66=>{
                if f.flags&3==0 { return Err(EBADF) }
                let iovs=ipc::Iovs::of(c)?;
                if iovs.total>LINE { return Err(EINVAL) }
                let mut raw=[0u8;LINE];
                iovs.gather(c.token,0,&mut raw[..iovs.total])?;
                let (mut priority,mut text)=(12u16,&raw[..iovs.total]);
                if text.first()==Some(&b'<') && let Some(end)=text.iter().position(|&b|b==b'>')
                    && end>1 && end<6 && text[1..end].iter().all(u8::is_ascii_digit) {
                    let v=text[1..end].iter().fold(0u32,|n,&b|n*10+(b-b'0') as u32);
                    // Only the kernel's own messages have its facility, zero.
                    priority=(if v>>3==0 {v|8} else {v}) as u16;
                    text=&text[end+1..];
                }
                if let [rest@..,b'\n']=text { text=rest; }
                if !text.is_empty() { self.log(priority,text); }
                Ok(iovs.total as i64)
            }
            62=>{
                if a!=0 { return Err(-29) }
                self.files[i].cursor=match b {
                    0=>self.ipc.log.first,
                    2=>self.ipc.log.next,
                    3=>self.ipc.log.cleared.max(self.ipc.log.first),
                    _=>return Err(EINVAL),
                } as usize;
                self.ipc.changed=true;
                Ok(0)
            }
            67..=70=>Err(-29),
            44=>self.device_statfs(c.token,a,0x1021994),
            29=>Err(ENOTTY),
            _=>Err(EINVAL),
        }
    }

    // syslog(2), which dmesg falls back to.
    pub(super) fn syslog(&mut self,c:&ipc::Call)->Reply {
        let [action,address,len,..]=c.args;
        let (action,len)=(action as u32,len as u32 as i32);
        if !matches!(action,3|10) && self.tables[c.t].creds.fs.0!=0 { return Err(EPERM) }
        let (first,next)=(self.ipc.log.first,self.ipc.log.next);
        match action {
            0|1=>Ok(0),
            2|3|4=>{
                if address==0 || len<0 { return Err(EINVAL) }
                if len==0 { return Ok(0) }
                let room=len as usize;
                let mut from=if action==2 {self.ipc.log.read} else {self.ipc.log.cleared}.max(first);
                if action==2 && from==next { return Err(ipc::BLOCK) }
                if action!=2 {
                    // The newest records that fit.
                    let mut total=0;
                    let mut k=next;
                    while k>from && total+self.syslog_line(k-1).n<=room { k-=1; total+=self.syslog_line(k).n; }
                    from=k;
                }
                let mut done=0;
                while from<next {
                    let line=self.syslog_line(from);
                    if done+line.n>room { break }
                    put(c.token,address+done,line.get())?;
                    done+=line.n;
                    from+=1;
                }
                if action==2 { self.ipc.log.read=from; }
                if action==4 { self.ipc.log.cleared=next; }
                Ok(done as i64)
            }
            5=>{ self.ipc.log.cleared=next; Ok(0) }
            6|7=>Ok(0), // Nothing here prints to the console.
            8=>{
                if !(1..=8).contains(&len) { return Err(EINVAL) }
                self.ipc.log.level=len as u32;
                Ok(0)
            }
            9=>{
                let from=self.ipc.log.read.max(first);
                Ok((from..next).map(|k|self.syslog_line(k).n as i64).sum())
            }
            10=>Ok(BYTES as i64),
            _=>Err(EINVAL),
        }
    }

    fn syslog_line(&self,seq:u64)->Line {
        let mut line=Line::new();
        let (r,text)=self.ipc.log.text(seq);
        line.add(b"<");
        line.number(r.priority as u64,0,b' ');
        line.add(b">[");
        line.number(r.time/1_000_000_000,5,b' ');
        line.add(b".");
        line.number(r.time%1_000_000_000/1000,6,b'0');
        line.add(b"] ");
        for b in text { line.add(&[b]); }
        line.add(b"\n");
        line
    }
}
