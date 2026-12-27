// The native personality: nano's own apps, which name their call in the
// SVC immediate. Faults and unknown calls end the process.
use super::*;
use calls::{Call, Handler, Personality, Verdict};

pub static NATIVE: Personality = Personality {
    decode: |syndrome, frame| Some((syndrome & 0xffff, [frame.regs[0], frame.regs[1]])),
    handlers: &[&services::Services(3903), &Native],
    supervised: None,
};

struct Native;
impl Handler for Native {
    fn enter(&self, scheduler: &mut Scheduler, frame: &mut Frame, call: &mut Call) -> Verdict {
        let base = call.caller;
        match call.number {
            0 => {
                frame.regs[0] = match memory::user_chunks(frame.regs[0], frame.regs[1], false) {
                    Some(chunks) => { chunks.for_each(|chunk| log(chunk)); 0 }
                    None => 1,
                };
            }
            1 => scheduler.finish(frame, frame.regs[0] as u8 as usize),
            call @ (2 | 3 | 5 | 8) => {
                let [address, length, ..] = frame.regs;
                let image = memory::user_chunks(address, length, false)
                    .and_then(|_| find_image(|kind, name| kind != limits::native::INSTANCE_PERSONALITY && !name.is_empty() && user_equals(address, length, name)));
                let waiter = if call == 2 { base } else { 0 };
                let owner = if matches!(call, 5 | 8) { base } else { 0 };
                let writer = frame.regs[2];
                let pipe_index = if call == 8 {
                    let Some(index) = scheduler.pipes.lookup(writer, pipes::End::Write, base) else {
                        frame.regs[0] = LAUNCH_ERROR;
                        return Verdict::Done;
                    };
                    Some(index)
                } else { None };
                let Some(child) = image.and_then(|image| scheduler.create(image, owner, waiter)) else {
                    frame.regs[0] = LAUNCH_ERROR;
                    return Verdict::Done;
                };
                unsafe { (*process(child)).services=(*process(base)).services.clone(); }
                if let Some(index) = pipe_index {
                    scheduler.pipes.slots[index].writer = child;
                    unsafe { (*saved(child)).frame.regs[0] = writer; }
                }
                if call == 2 {
                    unsafe { (*saved(base)).frame = *frame; }
                    scheduler.resume_next(frame);
                } else {
                    frame.regs[0] = if owner != 0 { unsafe { (*process(child)).id } } else { 0 };
                }
            }
            4 => scheduler.sleep(frame),
            6 => scheduler.wait_child(frame),
            7 => frame.regs[0] = scheduler.pipes.create(base).unwrap_or(LAUNCH_ERROR),
            9 => scheduler.pipe_io(frame, pipes::End::Read),
            10 => scheduler.pipe_io(frame, pipes::End::Write),
            11 => {
                let handle = frame.regs[0];
                let end = pipes::End::from_handle(handle);
                frame.regs[0] = LAUNCH_ERROR;
                if let Some(index) = scheduler.pipes.lookup(handle, end, base) {
                    let wake = scheduler.pipes.slots[index].close(end);
                    if wake != 0 { scheduler.enqueue(wake); }
                    frame.regs[0] = 0;
                }
            }
            12 => frame.regs[0] = scheduler.send_message(frame),
            13 => scheduler.receive_message(frame, None),
            14 => frame.regs[0] = unsafe { (*process(base)).id },
            15 => scheduler.receive_message(frame, Some(frame.regs[1])),
            16 => scheduler.wait_device(frame),
            // Faults and unknown calls end the process.
            _ => scheduler.finish(frame, FAULT),
        }
        Verdict::Done
    }
}
