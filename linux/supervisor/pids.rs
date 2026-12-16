// PID namespaces. The kernel numbers every task once; those numbers are the
// first namespace's, and all this server's tables use them. A task in a
// deeper namespace also has a number in each one on the way there. Only
// numbers that programs see pass through here. The VFS reads the records to
// number terminals' groups and socket peers, and the dispatcher hears of a
// task's numbers with the notice of its start.
use crate::handoff::{MAX_PIDS, PIDS, Pid};
use crate::standalone::WINDOW;

use crate::limits::processes::PID_NAMESPACES as SPACES;
// How many namespaces deep a process may be, below the first.
pub use crate::limits::processes::PID_NAMESPACE_DEPTH as LEVELS;

// `init` is the first process: zero until there is one. Once it has exited
// the namespace takes no more.
#[derive(Clone, Copy)]
struct Space { id: u32, parent: u32, next: u32, init: usize, dead: bool }
const NO_SPACE: Space = Space { id: 0, parent: 0, next: 0, init: 0, dead: false };
static mut SPACE_TABLE: [Space; SPACES] = [NO_SPACE; SPACES];
static mut LAST: u32 = 0;

fn spaces() -> &'static mut [Space; SPACES] { unsafe { &mut *(&raw mut SPACE_TABLE) } }
fn top() -> &'static mut u32 { unsafe { &mut *((WINDOW + PIDS) as *mut u32) } }
// Entries past the highest ever used are not worth a look.
fn used() -> &'static mut [Pid] {
    unsafe { core::slice::from_raw_parts_mut((WINDOW + PIDS + 16) as *mut Pid, *top() as usize) }
}
fn space(id: u32) -> Option<&'static mut Space> { spaces().iter_mut().find(|s| s.id == id && id != 0) }

// A new namespace inside another. Zero if there is no room, or it would be
// too deep. Namespaces that `held` does not know and no task is in are gone.
pub fn create(parent: u32, held: impl Fn(u32) -> bool) -> u32 {
    let (mut depth, mut at) = (1, parent);
    while let Some(s) = space(at) { depth += 1; at = s.parent; }
    if depth > LEVELS { return 0 }
    for i in 0..SPACES {
        let id = spaces()[i].id;
        if id != 0 && !held(id) && !used().iter().any(|p| p[0] != 0 && p[1] == id)
            && !spaces().iter().any(|s| s.id != 0 && s.parent == id) { spaces()[i] = NO_SPACE; }
    }
    let Some(s) = spaces().iter_mut().find(|s| s.id == 0) else { return 0 };
    let id = unsafe { LAST += 1; LAST };
    *s = Space { id, parent, next: 1, init: 0, dead: false };
    id
}

// Whether `id` is `outer` or inside it.
pub fn within(mut id: u32, outer: u32) -> bool {
    loop {
        if id == outer { return true }
        let Some(s) = space(id) else { return false };
        id = s.parent;
    }
}

pub fn exists(id: u32) -> bool { id == 0 || space(id).is_some_and(|s| !s.dead) }

// Numbers a new task in its namespace and those around it, innermost first.
// None if one is dead or the records are full.
pub fn assign(tid: usize, id: u32) -> Option<[u32; LEVELS]> {
    let mut numbers = [0; LEVELS];
    let mut at = id;
    let mut free = used().iter().filter(|p| p[0] == 0).count() + MAX_PIDS - *top() as usize;
    while at != 0 {
        let s = space(at)?;
        if s.dead || free == 0 { return None }
        free -= 1;
        at = s.parent;
    }
    at = id;
    for n in numbers.iter_mut() {
        let Some(s) = space(at) else { break };
        if s.next > 1 << 22 { s.next = 2; }
        while used().iter().any(|p| p[0] != 0 && p[1] == at && p[2] == s.next) { s.next += 1; }
        *n = s.next;
        s.next += 1;
        if s.init == 0 { s.init = tid; }
        let i = used().iter().position(|p| p[0] == 0).unwrap_or_else(|| { *top() += 1; *top() as usize - 1 });
        used()[i] = [tid as u32, at, *n, (at == id) as u32];
        at = s.parent;
    }
    Some(numbers)
}

pub fn forget(tid: usize) { for p in used().iter_mut().filter(|p| p[0] == tid as u32) { *p = [0; 4]; } }

// The namespace a task is in.
pub fn of(tid: usize) -> u32 { used().iter().find(|p| p[0] == tid as u32 && p[3] != 0).map_or(0, |p| p[1]) }

// A task's number in a namespace, zero if it is not in there.
pub fn local(id: u32, tid: usize) -> usize {
    if id == 0 { return tid }
    used().iter().find(|p| p[0] == tid as u32 && p[1] == id).map_or(0, |p| p[2] as usize)
}

// The task a number in a namespace stands for, zero if none.
pub fn global(id: u32, number: usize) -> usize {
    if id == 0 || number == 0 { return number }
    used().iter().find(|p| p[0] != 0 && p[1] == id && p[2] as usize == number).map_or(0, |p| p[0] as usize)
}

// Whether a process is the first of its namespace, which signals without a
// handler do not touch.
pub fn is_init(pid: usize) -> bool { pid == 1 || spaces().iter().any(|s| s.id != 0 && s.init == pid) }

// The process that adopts a namespace's orphans, zero once it is gone.
pub fn init(id: u32) -> usize {
    if id == 0 { return 1 }
    space(id).map_or(0, |s| if s.dead { 0 } else { s.init })
}

// A process exited. If it was a namespace's first, the namespace ends.
pub fn ended(pid: usize) -> Option<u32> {
    let s = spaces().iter_mut().find(|s| s.id != 0 && s.init == pid && !s.dead)?;
    s.dead = true;
    Some(s.id)
}
