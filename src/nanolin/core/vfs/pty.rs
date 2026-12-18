// Unix98 pseudoterminals without the host service. A pty is two rings with
// Linux's N_TTY line discipline between them: the master's writes are
// edited, echoed and turned into signals as they arrive in the input ring,
// and the slave's writes are processed into the output ring. The session
// and foreground group here are the controlling terminal's. Signals go to
// the supervisor as notices.
use super::*;
use super::ipc::{Call,Iovs,BLOCK,BACKGROUND_IO,PTM,PTS,ALIAS};
use crate::handoff;

pub(super) use crate::limits::files::TERMINALS as PTYS;
use crate::limits::files::{TERMINAL_INPUT as IN, TERMINAL_OUTPUT as OUT};

// Input flags.
const ISTRIP:u32=0o40; const INLCR:u32=0o100; const IGNCR:u32=0o200; const ICRNL:u32=0o400;
const IXON:u32=0o2000; const IXANY:u32=0o4000; const IUTF8:u32=0o40000;
// Output flags.
const OPOST:u32=1; const ONLCR:u32=4; const OCRNL:u32=0o10; const ONOCR:u32=0o20; const ONLRET:u32=0o40;
const TABS:u32=0o14000;
// Local flags.
const ISIG:u32=1; const ICANON:u32=2; const ECHO:u32=0o10; const ECHOE:u32=0o20; const ECHOK:u32=0o40;
const ECHONL:u32=0o100; const NOFLSH:u32=0o200; const TOSTOP:u32=0o400; const ECHOCTL:u32=0o1000;
const ECHOKE:u32=0o4000; const IEXTEN:u32=0o100000;
// Control characters.
const VINTR:usize=0; const VQUIT:usize=1; const VERASE:usize=2; const VKILL:usize=3; const VEOF:usize=4;
const VTIME:usize=5; const VMIN:usize=6; const VSTART:usize=8; const VSTOP:usize=9; const VSUSP:usize=10;
const VEOL:usize=11; const VREPRINT:usize=12; const VWERASE:usize=14; const VLNEXT:usize=15; const VEOL2:usize=16;
// Packet mode's status byte.
const FLUSHREAD:u8=1; const FLUSHWRITE:u8=2; const STOP:u8=4; const START:u8=8; const NOSTOP:u8=16; const DOSTOP:u8=32;

const SIGHUP:usize=1; const SIGINT:usize=2; const SIGQUIT:usize=3; const SIGCONT:usize=18;
const SIGTSTP:usize=20; const SIGWINCH:usize=28;
const O_NOCTTY:usize=0o400;
const DEVPTS:u64=0x1cd1;

pub(super) struct Pty {
    used:bool, opened:bool, locked:bool, exclusive:bool, packet:bool, stopped:bool, literal:bool,
    status:u8,
    masters:u16, slaves:u16,
    pub generation:u32,
    uid:u32, gid:u32, mode:u32,
    iflag:u32, oflag:u32, cflag:u32, lflag:u32,
    cc:[u8;19],
    size:[u8;8],
    job:usize,     // The session it controls in the high half, its foreground group in the low
    column:usize, base:usize, // The cursor's, and where the line being edited starts
    // Input from `start`: complete lines, then `edit` bytes still being
    // edited. A mark ends a line; a marked zero is an end of file.
    start:usize, len:usize, edit:usize,
    marks:[u64;IN/64],
    ostart:usize, olen:usize,
    input:[u8;IN],
    output:[u8;OUT],
}

enum Erase { Char, Word, Line }

impl Pty {
    fn local(&self,flag:u32)->bool { self.lflag&flag!=0 }
    fn canonical(&self)->bool { self.local(ICANON) }
    fn is(&self,c:u8,which:usize)->bool { c!=0 && self.cc[which]==c }
    fn byte(&self,k:usize)->u8 { self.input[(self.start+k)%IN] }
    fn marked(&self,k:usize)->bool { let p=(self.start+k)%IN; self.marks[p/64]>>(p%64)&1!=0 }
    fn mark(&mut self,k:usize,on:bool) {
        let p=(self.start+k)%IN;
        if on { self.marks[p/64]|=1<<(p%64) } else { self.marks[p/64]&=!(1<<(p%64)) }
    }
    fn hung(&self)->bool { self.masters==0 }

    // Whether a read finds something.
    fn readable(&self)->bool {
        if self.canonical() { return self.len>self.edit }
        let min=if self.cc[VTIME]==0 { self.cc[VMIN].max(1) as usize } else { 1 };
        self.len>=min
    }

    // Once a line waits, or without lines, a full buffer holds the master
    // back. Without one it drops what does not fit, or no line could end.
    fn accepts(&self)->bool { IN-self.len>1 || self.canonical() && self.len==self.edit }

    fn put(&mut self,c:u8,end:bool) {
        if self.len==IN || self.len+1==IN && !end { return }
        let k=self.len;
        self.input[(self.start+k)%IN]=c;
        self.mark(k,end);
        self.len+=1;
        if self.canonical() { self.edit=if end {0} else {self.edit+1}; }
    }

    fn consume(&mut self,n:usize) {
        self.start=(self.start+n)%IN;
        self.len-=n;
    }

    fn emit(&mut self,c:u8) {
        self.output[(self.ostart+self.olen)%OUT]=c;
        self.olen+=1;
    }

    // A byte of output, processed. False if it does not fit.
    fn process(&mut self,c:u8)->bool {
        if OUT-self.olen<8 { return false }
        let o=|f:u32|self.oflag&f!=0;
        if !o(OPOST) { self.emit(c); return true }
        match c {
            b'\n'=>{
                if o(ONLRET) { self.column=0; }
                if o(ONLCR) { self.column=0; self.emit(b'\r'); }
                self.emit(c);
            }
            b'\r'=>{
                if o(ONOCR) && self.column==0 { return true }
                if o(OCRNL) {
                    if o(ONLRET) { self.column=0; }
                    self.emit(b'\n');
                } else { self.column=0; self.emit(c); }
            }
            b'\t'=>{
                let n=8-self.column%8;
                self.column+=n;
                if self.oflag&TABS==TABS { for _ in 0..n { self.emit(b' '); } } else { self.emit(c); }
            }
            8=>{ self.column=self.column.saturating_sub(1); self.emit(c); }
            _=>{
                if !c.is_ascii_control() && !(self.iflag&IUTF8!=0 && c&0xc0==0x80) { self.column+=1; }
                self.emit(c);
            }
        }
        true
    }

    fn echo(&mut self,c:u8) {
        if self.local(ECHOCTL) && c.is_ascii_control() && c!=b'\t' { self.process(b'^'); self.process(c^0x40); }
        else { self.process(c); }
    }

    fn rub(&mut self) { for c in [8,b' ',8] { self.process(c); } }

    fn erase(&mut self,kind:Erase) {
        if self.edit==0 { return }
        if matches!(kind,Erase::Line) && !(self.local(ECHO) && self.local(ECHOK) && self.local(ECHOKE) && self.local(ECHOE)) {
            self.len-=self.edit;
            self.edit=0;
            if self.local(ECHO) {
                self.echo(self.cc[VKILL]);
                if self.local(ECHOK) { self.process(b'\n'); }
            }
            return
        }
        let mut seen=false;
        while self.edit>0 {
            // A UTF-8 character goes as a whole.
            let mut n=1;
            if self.iflag&IUTF8!=0 {
                while n<self.edit && self.byte(self.len-n)&0xc0==0x80 { n+=1; }
            }
            let c=self.byte(self.len-n);
            if matches!(kind,Erase::Word) {
                if c.is_ascii_alphanumeric() || c==b'_' || c>=128 { seen=true; } else if seen { break }
            }
            self.len-=n;
            self.edit-=n;
            if self.local(ECHO) {
                if matches!(kind,Erase::Char) && !self.local(ECHOE) { self.echo(self.cc[VERASE]); }
                else if c==b'\t' {
                    // Back to the column the line had reached before it.
                    let mut column=self.base;
                    for k in self.len-self.edit..self.len {
                        column+=match self.byte(k) {
                            b'\t'=>8-column%8,
                            x if x.is_ascii_control()=>if self.local(ECHOCTL) {2} else {0},
                            x if self.iflag&IUTF8!=0 && x&0xc0==0x80=>0,
                            _=>1,
                        };
                    }
                    for _ in 0..8-column%8 { self.process(8); }
                } else {
                    if c.is_ascii_control() { if self.local(ECHOCTL) { self.rub(); self.rub(); } }
                    else { self.rub(); }
                }
            }
            if matches!(kind,Erase::Char) { break }
        }
    }

    fn flush_input(&mut self) { self.len=0; self.edit=0; self.marks=[0;IN/64]; self.status|=FLUSHREAD; }
    fn flush_output(&mut self) { self.olen=0; self.status|=FLUSHWRITE; }
    fn pause(&mut self,on:bool) {
        if self.stopped==on { return }
        self.stopped=on;
        self.status=self.status&!(STOP|START)|if on {STOP} else {START};
    }

    // A byte from the master. The result is a signal for the foreground.
    fn receive(&mut self,mut c:u8)->Option<usize> {
        if self.iflag&ISTRIP!=0 { c&=0x7f; }
        if self.edit==0 { self.base=self.column; }
        if self.literal {
            self.literal=false;
            if self.local(ECHO) { if c==b'\n' {self.process(c);} else {self.echo(c);} }
            self.put(c,false);
            return None
        }
        if self.iflag&IXON!=0 {
            if self.is(c,VSTART) { self.pause(false); return None }
            if self.is(c,VSTOP) { self.pause(true); return None }
        }
        if self.local(ISIG) {
            let sig=if self.is(c,VINTR) {SIGINT} else if self.is(c,VQUIT) {SIGQUIT} else if self.is(c,VSUSP) {SIGTSTP} else {0};
            if sig!=0 {
                if !self.local(NOFLSH) { self.flush_input(); self.flush_output(); }
                if self.iflag&IXON!=0 { self.pause(false); }
                if self.local(ECHO) { self.echo(c); }
                return Some(sig)
            }
        }
        if self.iflag&IXON!=0 && self.iflag&IXANY!=0 { self.pause(false); }
        if c==b'\r' {
            if self.iflag&IGNCR!=0 { return None }
            if self.iflag&ICRNL!=0 { c=b'\n'; }
        } else if c==b'\n' && self.iflag&INLCR!=0 { c=b'\r'; }
        if self.canonical() {
            let extended=self.local(IEXTEN);
            if self.is(c,VERASE) { self.erase(Erase::Char); return None }
            if self.is(c,VKILL) { self.erase(Erase::Line); return None }
            if extended && self.is(c,VWERASE) { self.erase(Erase::Word); return None }
            if extended && self.is(c,VLNEXT) {
                self.literal=true;
                if self.local(ECHO) && self.local(ECHOCTL) { self.process(b'^'); self.process(8); }
                return None
            }
            if extended && self.local(ECHO) && self.is(c,VREPRINT) {
                self.echo(c);
                self.process(b'\n');
                for k in self.len-self.edit..self.len { let c=self.byte(k); self.echo(c); }
                return None
            }
            if c==b'\n' {
                if self.local(ECHO) || self.local(ECHONL) { self.process(c); }
                self.put(c,true);
                return None
            }
            if self.is(c,VEOF) { self.put(0,true); return None }
            if self.is(c,VEOL) || extended && self.is(c,VEOL2) {
                if self.local(ECHO) { self.echo(c); }
                self.put(c,true);
                return None
            }
        }
        if self.local(ECHO) { if c==b'\n' {self.process(c);} else {self.echo(c);} }
        self.put(c,false);
        None
    }

    // Up to `room` bytes of input: how many, and how many to consume.
    fn take(&self,out:&mut [u8],room:usize)->(usize,usize) {
        let room=room.min(out.len());
        let mut n=0;
        if !self.canonical() {
            while n<self.len.min(room) { out[n]=self.byte(n); n+=1; }
            return (n,n)
        }
        let lines=self.len-self.edit;
        while n<lines {
            let (c,end)=(self.byte(n),self.marked(n));
            // An end of file right after the last byte goes with it.
            if c==0 && end { return (n,n+1) }
            if n==room { break }
            out[n]=c;
            n+=1;
            if end { break }
        }
        (n,n)
    }

    // New terminal attributes from a termios.
    fn set(&mut self,raw:&[u8;36]) {
        let get=|i:usize|u32::from_le_bytes(raw[4*i..4*i+4].try_into().unwrap());
        let (old,software)=(self.lflag,self.flow());
        (self.iflag,self.oflag,self.cflag,self.lflag)=(get(0),get(1),get(2),get(3));
        self.cc.copy_from_slice(&raw[17..36]);
        if (old^self.lflag)&ICANON!=0 {
            // What was typed so far is read as it is.
            self.edit=0;
            self.marks=[0;IN/64];
            if self.canonical() && self.len>0 { self.mark(self.len-1,true); }
        }
        if self.iflag&IXON==0 { self.pause(false); }
        if software!=self.flow() { self.status=self.status&!(NOSTOP|DOSTOP)|if self.flow() {DOSTOP} else {NOSTOP}; }
    }

    fn flow(&self)->bool { self.iflag&IXON!=0 && self.cc[VSTOP]==19 && self.cc[VSTART]==17 }

    fn get(&self)->[u8;44] {
        let mut raw=[0u8;44];
        for (i,v) in [self.iflag,self.oflag,self.cflag,self.lflag].into_iter().enumerate() {
            raw[4*i..4*i+4].copy_from_slice(&v.to_le_bytes());
        }
        raw[17..36].copy_from_slice(&self.cc);
        for at in [36,40] { raw[at..at+4].copy_from_slice(&38400u32.to_le_bytes()); }
        raw
    }
}

// A process's controlling terminal.
#[derive(Clone,Copy,PartialEq)]
pub(super) enum Terminal { Console, Pty(usize) }

impl Vfs {
    fn pty(&mut self,n:usize)->&mut Pty { &mut self.ipc.ptys[n] }

    fn changed_pty(&mut self,n:usize) {
        let p=self.pty(n);
        p.generation=p.generation.wrapping_add(1);
        self.ipc.changed=true;
    }

    // Signals reach the supervisor before this call's reply does, and the
    // caller checks in there before it runs on (Vfs::dispatch).
    fn raise(&mut self,note:usize,target:usize,sig:usize) {
        if target==0 { return }
        crate::abi::post([0,note,target,sig]);
        self.ipc.posted=true;
    }

    fn raise_foreground(&mut self,n:usize,sig:usize) {
        let group=self.ipc.ptys[n].job as u32 as usize;
        self.raise(handoff::NOTE_SIGNAL_GROUP,group,sig);
    }

    pub(super) fn terminal_of(&self,t:usize)->Option<Terminal> {
        let table=&self.tables[t];
        let session=table.job>>32;
        if session==0 || table.detached { return None }
        if let Some(n)=self.ipc.ptys.iter().position(|p|p.used && p.job>>32==session) { return Some(Terminal::Pty(n)) }
        self.has_tty(t).then_some(Terminal::Console)
    }

    fn leads(&self,t:usize)->bool { self.tables[t].group==self.tables[t].job>>32 }

    // The session's leader exited, and its terminal hangs up.
    pub(super) fn session_exited(&mut self,group:usize) {
        for n in 0..PTYS {
            if !self.ipc.ptys[n].used || self.ipc.ptys[n].job>>32!=group { continue }
            self.raise_foreground(n,SIGHUP);
            self.pty(n).job=0;
            self.changed_pty(n);
        }
    }

    pub(super) fn open_master(&mut self,t:usize,flags:usize)->Reply {
        let n=self.ipc.ptys.iter().position(|p|!p.used).ok_or(-28)?;
        let (uid,gid)=self.tables[t].creds.fs;
        let p=self.pty(n);
        (p.used,p.locked,p.opened,p.exclusive,p.packet,p.stopped,p.literal)=(true,true,false,false,false,false,false);
        (p.status,p.masters,p.slaves,p.job,p.column,p.base)=(0,0,0,0,0,0);
        (p.start,p.len,p.edit,p.ostart,p.olen)=(0,0,0,0,0);
        (p.uid,p.gid,p.mode,p.size)=(uid,gid,0o620,[0;8]);
        (p.iflag,p.oflag,p.cflag,p.lflag)=(0x500,5,0xbf,0x8a3b);
        p.cc=*b"\x03\x1c\x7f\x15\x04\0\x01\0\x11\x13\x1a\0\x12\x0f\x17\x16\0\0\0";
        p.marks=[0;IN/64];
        let opened=self.install(t,ipc::encode(PTM,Some(n),None),flags&!0o2000000,flags&0o2000000!=0,b"/dev/ptmx");
        if opened.is_err() { self.pty(n).used=false; }
        opened
    }

    pub(super) fn open_slave(&mut self,t:usize,n:usize,flags:usize,alias:bool)->Reply {
        let root=self.tables[t].creds.fs.0==0;
        let Some(p)=self.ipc.ptys.get(n).filter(|p|p.used && !p.hung()) else { return Err(EIO) };
        if p.locked { return Err(EIO) }
        if p.exclusive && !root { return Err(EBUSY) }
        let free=p.job==0;
        let mut name=*b"/dev/pts/00";
        let len=if n<10 { name[9]=b'0'+n as u8; 10 } else { name[9]=b'0'+(n/10) as u8; name[10]=b'0'+(n%10) as u8; 11 };
        let ino=ipc::encode(PTS,Some(n),None)|if alias {ALIAS} else {0};
        let fd=self.install(t,ino,flags&!0o2000000,flags&0o2000000!=0,if alias {b"/dev/tty"} else {&name[..len]})?;
        if flags&O_NOCTTY==0 && free && flags&3!=1 && self.leads(t) && self.terminal_of(t).is_none() { self.acquire(t,n); }
        self.changed_pty(n);
        Ok(fd)
    }

    fn acquire(&mut self,t:usize,n:usize) {
        self.tables[t].detached=false;
        self.pty(n).job=self.tables[t].job;
    }

    pub(super) fn retain_pty(&mut self,kind:i64,n:usize) {
        let p=self.pty(n);
        if kind==PTM { p.masters+=1; } else { p.slaves+=1; p.opened=true; }
    }

    pub(super) fn release_pty(&mut self,kind:i64,n:usize) {
        let p=self.pty(n);
        if kind==PTM { p.masters-=1; } else { p.slaves-=1; }
        if kind==PTM && p.masters==0 {
            let leader=p.job>>32;
            p.job=0;
            p.len=0;
            p.edit=0;
            self.raise(handoff::NOTE_SIGNAL,leader,SIGHUP);
            self.raise(handoff::NOTE_SIGNAL,leader,SIGCONT);
        }
        self.changed_pty(n);
        let p=self.pty(n);
        if p.masters==0 && p.slaves==0 { p.used=false; }
    }

    pub(super) fn pty_ready(&self,kind:i64,n:usize)->u32 {
        use ipc::{IN as READ,OUT as WRITE,HUP,ERR,RDNORM,WRNORM};
        let p=&self.ipc.ptys[n];
        if kind==PTM {
            let data=p.olen>0 || p.packet && p.status!=0;
            return (if data {READ|RDNORM} else {0}) | (if p.packet && p.status!=0 {2} else {0})
                | (if p.accepts() {WRITE|WRNORM} else {0}) | if p.opened && p.slaves==0 {HUP} else {0}
        }
        if p.hung() { return READ|WRITE|RDNORM|WRNORM|HUP|ERR }
        (if p.readable() {READ|RDNORM} else {0}) | if !p.stopped && OUT-p.olen>=256 {WRITE|WRNORM} else {0}
    }

    // How long a read may wait: VTIME without VMIN bounds it.
    pub(super) fn pty_timeout(&self,i:usize)->i128 {
        let (kind,n,_)=ipc::decode(self.files[i].ino);
        let Some(n)=n.filter(|_|kind==PTS) else { return -1 };
        let p=&self.ipc.ptys[n];
        if !p.canonical() && p.cc[VMIN]==0 && p.cc[VTIME]>0 { p.cc[VTIME] as i128*100_000_000 } else { -1 }
    }

    pub(super) fn pty_info(&self,ino:i64)->handoff::Metadata {
        let (kind,n,_)=ipc::decode(ino);
        let now=self.now() as u64;
        if kind==PTM { return [0,0x502,4096,0x502,(CHR|0o666) as u64,0,0,1,0,now,now,now,0] }
        if ino&ALIAS!=0 { return [0,0x500,4096,0x500,(CHR|0o666) as u64,0,0,1,0,now,now,now,0] }
        let n=n.unwrap();
        let p=&self.ipc.ptys[n];
        [14,(136<<8|n) as u64,1024,n as u64+3,CHR as u64|p.mode as u64,p.uid as u64,p.gid as u64,1,0,now,now,now,0]
    }

    // The ptys that /dev/pts lists, for the dispatcher: number, owner,
    // group, mode, session and foreground group.
    pub(super) fn list_ptys(&self,token:Token,address:usize,room:usize)->Reply {
        let mut used=0;
        for (n,p) in self.ipc.ptys.iter().enumerate().filter(|(_,p)|p.used && !p.hung()) {
            if used+24>room { return Err(ERANGE) }
            let words=[n as u32,p.uid,p.gid,p.mode,(p.job>>32) as u32,p.job as u32];
            put(token,address+used,words.map(u32::to_le_bytes).as_flattened())?;
            used+=24;
        }
        Ok(used as i64)
    }

    // chown and chmod of /dev/pts/N, which the dispatcher has checked.
    pub(super) fn own_pty(&mut self,n:usize,[uid,gid,mode]:[u32;3])->Reply {
        let p=self.ipc.ptys.get_mut(n).filter(|p|p.used && !p.hung()).ok_or(ENOENT)?;
        if uid!=u32::MAX { p.uid=uid; }
        if gid!=u32::MAX { p.gid=gid; }
        if mode!=u32::MAX { p.mode=mode&0o7777; }
        Ok(0)
    }

    // Whether job control stops the caller: its session's terminal has
    // another group in the foreground, and the supervisor, which keeps the
    // signals, has not let this call through already.
    fn pty_background(&mut self,c:&Call,n:usize)->bool {
        let (job,terminal)=(self.tables[c.t].job,self.ipc.ptys[n].job);
        if terminal==0 || terminal>>32!=job>>32 || terminal==job || self.tables[c.t].detached { return false }
        if let Some(slot)=self.ipc.passes.iter_mut().find(|p|**p==c.tid) { *slot=0; return false }
        true
    }

    pub(super) fn pty_pass(&mut self,tid:usize) {
        let k=self.ipc.passes.iter().position(|&p|p==0 || p==tid).unwrap_or(tid%self.ipc.passes.len());
        self.ipc.passes[k]=tid;
    }

    pub(super) fn pty_fd(&mut self,c:&Call,i:usize,kind:i64,n:usize)->Reply {
        let f=self.files[i];
        let nonblock=f.flags&0o4000!=0;
        let token=c.token;
        match c.number {
            63|65|64|66=>{
                let write=c.number%2==0;
                if f.flags&3==if write {0} else {1} { return Err(EBADF) }
                let iovs=Iovs::of(c)?;
                if iovs.total==0 { return Ok(0) }
                let result=match (kind==PTM,write) {
                    (true,false)=>self.master_read(c,n,&iovs),
                    (true,true)=>self.master_write(c,n,&iovs),
                    (false,false)=>self.slave_read(c,n,&iovs),
                    (false,true)=>self.slave_write(c,n,&iovs),
                };
                match result {
                    // A write that cannot wait says how far it got.
                    Err(BLOCK) if nonblock=>if self.ipc.progress>0 { Ok(self.ipc.progress as i64) } else { Err(EAGAIN) },
                    Err(e) if e!=BLOCK && e!=BACKGROUND_IO && self.ipc.progress>0=>Ok(self.ipc.progress as i64),
                    other=>other,
                }
            }
            62|67..=70|223=>Err(-29),
            44=>self.device_statfs(token,c.args[1],if kind==PTS && f.ino&ALIAS==0 {DEVPTS} else {0x1021994}),
            29=>self.pty_ioctl(c,i,kind,n),
            52|55 if kind==PTS && f.ino&ALIAS==0=>{
                let uid=self.tables[c.t].creds.fs.0;
                if uid!=0 && uid!=self.ipc.ptys[n].uid { return Err(EPERM) }
                let [_,a,b,..]=c.args;
                if c.number==55 && uid!=0 && a as u32!=u32::MAX && a as u32!=uid { return Err(EPERM) }
                self.own_pty(n,if c.number==52 {[u32::MAX,u32::MAX,a as u32]} else {[a as u32,b as u32,u32::MAX]})
            }
            50|61=>Err(ENOTDIR),
            _=>Err(EINVAL),
        }
    }

    fn master_read(&mut self,c:&Call,n:usize,iovs:&Iovs)->Reply {
        let p=self.pty(n);
        if p.packet && p.status!=0 {
            iovs.scatter(c.token,0,&[p.status])?;
            self.pty(n).status=0;
            return Ok(1)
        }
        if p.olen==0 { return Err(if p.opened && p.slaves==0 {EIO} else {BLOCK}) }
        let skip=p.packet as usize;
        let mut out=[0u8;4096];
        let len=p.olen.min(iovs.total-skip.min(iovs.total)).min(out.len()-skip);
        for k in 0..len { out[skip+k]=p.output[(p.ostart+k)%OUT]; }
        iovs.scatter(c.token,0,&out[..skip+len])?;
        let p=self.pty(n);
        p.ostart=(p.ostart+len)%OUT;
        p.olen-=len;
        self.changed_pty(n);
        Ok((skip+len) as i64)
    }

    fn master_write(&mut self,c:&Call,n:usize,iovs:&Iovs)->Reply {
        loop {
            let done=self.ipc.progress;
            if done==iovs.total { return Ok(done as i64) }
            let mut bytes=[0u8;512];
            let len=iovs.gather(c.token,done,&mut bytes)?;
            if len==0 { return Ok(done as i64) }
            let mut k=0;
            while k<len && self.ipc.ptys[n].accepts() {
                if let Some(sig)=self.pty(n).receive(bytes[k]) { self.raise_foreground(n,sig); }
                k+=1;
            }
            self.ipc.progress+=k;
            if k>0 { self.changed_pty(n); }
            if k<len { return Err(BLOCK) }
        }
    }

    fn slave_read(&mut self,c:&Call,n:usize,iovs:&Iovs)->Reply {
        if self.ipc.ptys[n].hung() { return Ok(0) }
        if self.pty_background(c,n) { return Err(BACKGROUND_IO) }
        let p=self.pty(n);
        let raw=!p.canonical();
        if !p.readable() && !(raw && p.len>=iovs.total) {
            if raw && p.cc[VMIN]==0 && (p.cc[VTIME]==0 || c.deadline==0) { return Ok(0) }
            return Err(BLOCK)
        }
        let mut out=[0u8;IN];
        let (len,used)=p.take(&mut out,iovs.total);
        iovs.scatter(c.token,0,&out[..len])?;
        self.pty(n).consume(used);
        self.changed_pty(n);
        Ok(len as i64)
    }

    fn slave_write(&mut self,c:&Call,n:usize,iovs:&Iovs)->Reply {
        if self.ipc.ptys[n].lflag&TOSTOP!=0 && self.ipc.progress==0 && self.pty_background(c,n) { return Err(BACKGROUND_IO) }
        loop {
            let done=self.ipc.progress;
            let p=self.pty(n);
            if p.hung() { return Err(EIO) }
            if done==iovs.total { return Ok(done as i64) }
            let mut bytes=[0u8;512];
            let len=iovs.gather(c.token,done,&mut bytes)?;
            if len==0 { return Ok(done as i64) }
            let mut k=0;
            while k<len && !p.stopped && p.process(bytes[k]) { k+=1; }
            self.ipc.progress+=k;
            if k>0 { self.changed_pty(n); }
            if k<len { return Err(BLOCK) }
        }
    }

    fn pty_ioctl(&mut self,c:&Call,i:usize,kind:i64,n:usize)->Reply {
        let [_,request,arg,..]=c.args;
        let request=request as u32;
        let token=c.token;
        let master=kind==PTM;
        let mine=self.terminal_of(c.t)==Some(Terminal::Pty(n));
        let int=|v:u32|put(token,arg,&v.to_le_bytes());
        let word=||{ let mut v=[0u8;4]; if token.read(arg,&mut v) { Ok(u32::from_le_bytes(v)) } else { Err(EFAULT) } };
        if request==0x5421 { // FIONBIO
            let on=word()?!=0;
            let flags=&mut self.files[i].flags;
            *flags=*flags&!0o4000|if on {0o4000} else {0};
            return Ok(0)
        }
        // A hung up terminal lets go of its session and does nothing else.
        if self.ipc.ptys[n].hung() { return match request { 0x5422=>Ok(0), 0x5410=>Err(ENOTTY), _=>Err(EIO) } }
        if !master && matches!(request,0x5402..=0x5404|0x402c542b..=0x402c542d|0x5409..=0x540b|0x5410|0x5425)
            && self.pty_background(c,n) { return Err(BACKGROUND_IO) }
        let job=self.tables[c.t].job;
        match request {
            0x5401=>put(token,arg,&self.pty(n).get()[..36]),           // TCGETS
            0x802c542a=>put(token,arg,&self.pty(n).get()),             // TCGETS2
            0x5402..=0x5404|0x402c542b..=0x402c542d=>{                 // TCSETS, W and F, and with speeds
                let mut raw=[0u8;36];
                if !token.read(arg,&mut raw) { return Err(EFAULT) }
                let p=self.pty(n);
                if matches!(request,0x5404|0x402c542d) { p.flush_input(); }
                p.set(&raw);
                self.changed_pty(n);
                Ok(0)
            }
            0x5409|0x5425=>Ok(0),                                      // TCSBRK, TCSBRKP
            0x540a=>{                                                  // TCXONC
                let p=self.pty(n);
                match arg {
                    0|1=>p.pause(arg==0),
                    2|3=>{ let x=p.cc[if arg==2 {VSTOP} else {VSTART}]; if x!=0 && p.olen<OUT { p.emit(x); } }
                    _=>return Err(EINVAL),
                }
                self.changed_pty(n);
                Ok(0)
            }
            0x540b=>{                                                  // TCFLSH
                if arg>2 { return Err(EINVAL) }
                // The master's input is the slave's output.
                let (input,output)=(arg!=1,arg!=0);
                let p=self.pty(n);
                if if master {output} else {input} { p.flush_input(); }
                if if master {input} else {output} { p.flush_output(); }
                self.changed_pty(n);
                Ok(0)
            }
            0x540c|0x540d=>{ self.pty(n).exclusive=request==0x540c; Ok(0) } // TIOCEXCL, TIOCNXCL
            0x540e=>{                                                  // TIOCSCTTY
                if master { return Err(ENOTTY) }
                let owner=self.ipc.ptys[n].job>>32;
                if self.leads(c.t) && owner==job>>32 { return Ok(0) }
                if !self.leads(c.t) || self.terminal_of(c.t).is_some() { return Err(EPERM) }
                if owner!=0 && !(arg==1 && self.tables[c.t].creds.fs.0==0) { return Err(EPERM) }
                self.acquire(c.t,n);
                self.changed_pty(n);
                Ok(0)
            }
            0x540f if master || mine=>int(self.pid_for(c.t,self.ipc.ptys[n].job as u32)), // TIOCGPGRP
            0x5410 if mine=>{                                          // TIOCSPGRP
                let group=word()?;
                if group as i32<=0 { return Err(EINVAL) }
                let group=self.pid_from(c.t,group);
                if group==0 { return Err(-3) }
                let next=job>>32<<32|group as usize;
                if !self.tables.iter().any(|t|t.group!=0 && t.job as u32==group) { return Err(-3) }
                if !self.tables.iter().any(|t|t.group!=0 && t.job==next) { return Err(EPERM) }
                self.pty(n).job=next;
                self.changed_pty(n);
                Ok(0)
            }
            0x5411=>int(0),                                            // TIOCOUTQ: nothing waits to be sent.
            0x5412=>Err(EIO),                                          // TIOCSTI, as with Linux's legacy_tiocsti off
            0x5413=>put(token,arg,&self.ipc.ptys[n].size),             // TIOCGWINSZ
            0x5414=>{                                                  // TIOCSWINSZ
                let mut size=[0u8;8];
                if !token.read(arg,&mut size) { return Err(EFAULT) }
                if core::mem::replace(&mut self.pty(n).size,size)!=size { self.raise_foreground(n,SIGWINCH); }
                Ok(0)
            }
            0x541b=>{                                                  // FIONREAD
                let p=&self.ipc.ptys[n];
                let ends=(0..p.len-p.edit).filter(|&k|p.canonical() && p.marked(k) && p.byte(k)==0).count();
                int(if master {p.olen} else {p.len-p.edit-ends} as u32)
            }
            0x5422 if mine=>{                                          // TIOCNOTTY
                if !self.leads(c.t) { self.tables[c.t].detached=true; return Ok(0) }
                self.raise_foreground(n,SIGHUP);
                self.raise_foreground(n,SIGCONT);
                self.pty(n).job=0;
                self.changed_pty(n);
                Ok(0)
            }
            0x5423=>if word()?==0 {Ok(0)} else {Err(EINVAL)},          // TIOCSETD: only N_TTY
            0x5424=>int(0),                                            // TIOCGETD
            0x5429 if (master || mine) && self.ipc.ptys[n].job!=0=>int(self.pid_for(c.t,(self.ipc.ptys[n].job>>32) as u32)), // TIOCGSID
            0x80045430 if master=>int(n as u32),                       // TIOCGPTN
            0x40045431 if master=>{ let on=word()?!=0; self.pty(n).locked=on; Ok(0) } // TIOCSPTLCK
            0x80045439 if master=>int(self.ipc.ptys[n].locked as u32), // TIOCGPTLCK
            0x5420 if master=>{ let on=word()?!=0; let p=self.pty(n); if on && !p.packet { p.status=0; } p.packet=on; Ok(0) } // TIOCPKT
            0x80045438 if master=>int(self.ipc.ptys[n].packet as u32), // TIOCGPKT
            0x5441 if master=>self.open_slave(c.t,n,arg,false),        // TIOCGPTPEER
            0x40045436 if master=>{                                    // TIOCSIG
                if !(1..=64).contains(&arg) { return Err(EINVAL) }
                self.raise_foreground(n,arg);
                Ok(0)
            }
            _=>Err(ENOTTY),
        }
    }

    // statfs of a device's filesystem: devtmpfs or devpts.
    pub(super) fn device_statfs(&self,token:Token,address:usize,magic:u64)->Reply {
        let words=[magic,4096,0,0,0,0,0,0,255,4096,0x2a,0,0,0,0];
        put(token,address,words.map(u64::to_le_bytes).as_flattened())
    }
}
