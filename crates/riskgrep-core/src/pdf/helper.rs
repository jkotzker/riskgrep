//! The helper program's side: limit this process, read one document from
//! standard input, and answer on standard output.
//!
//! A helper is a program of two items:
//!
//! ```no_run
//! #[global_allocator]
//! static HEAP: riskgrep_core::pdf::helper::Heap = riskgrep_core::pdf::helper::Heap;
//!
//! fn main() {
//!     riskgrep_core::pdf::helper::main()
//! }
//! ```
//!
//! macOS accepts no limit on a process's memory, so the limit is in the
//! allocator. The rest are the system's: a timer, processor time, no file
//! opened or written. A fatal signal becomes a plain exit, because a crash
//! report (macOS) or a core dump would put parts of the document on disk.

use super::{exit, frame, text, Refusal, Request, GREETING, SERVE};
use std::alloc::{GlobalAlloc, Layout, System};
use std::fs::File;
#[cfg(target_os = "macos")]
use std::io::ErrorKind;
use std::io::{Read, Write};
use std::mem::ManuallyDrop;
use std::os::fd::FromRawFd;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

/// Stack of the thread that reads the document. Overflowing it ends the
/// helper, as intended.
const STACK: usize = 16 << 20;

/// Descriptors this process has: its three standard streams. On macOS there is
/// one more, opened before the limit, that opens nothing ([`Parent`]).
const DESCRIPTORS: u64 = 3;

/// Descriptors above those that a program may have passed on.
const INHERITED_MAX: libc::c_int = 256;

/// The system's allocator with a limit on the bytes in use, which ends the
/// process when it is passed.
pub struct Heap;

/// Bytes in use, and the limit on them once [`Heap::limit`] has set one.
static USED: AtomicUsize = AtomicUsize::new(0);
static LIMIT: AtomicUsize = AtomicUsize::new(usize::MAX);

impl Heap {
    fn limit(bytes: u64) {
        LIMIT.store(usize::try_from(bytes).unwrap_or(usize::MAX), Relaxed);
    }

    fn take(n: usize) {
        if USED.fetch_add(n, Relaxed).saturating_add(n) > LIMIT.load(Relaxed) {
            leave(exit::MEMORY);
        }
    }

    fn give(n: usize) {
        USED.fetch_sub(n, Relaxed);
    }
}

// SAFETY: every call goes to `System` unchanged; counting allocates nothing.
unsafe impl GlobalAlloc for Heap {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        Heap::take(layout.size());
        System.alloc(layout)
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        Heap::take(layout.size());
        System.alloc_zeroed(layout)
    }

    unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
        Heap::give(layout.size());
        System.dealloc(p, layout);
    }

    unsafe fn realloc(&self, p: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        // Both blocks may exist while the content moves.
        Heap::take(size);
        Heap::give(layout.size());
        System.realloc(p, layout, size)
    }
}

/// End this process at once: no destructors, no buffers, no crash report.
fn leave(status: i32) -> ! {
    // SAFETY: `_exit` may be called at any time, from a signal handler too.
    unsafe { libc::_exit(status) }
}

extern "C" fn on_signal(signal: libc::c_int) {
    leave(match signal {
        libc::SIGALRM | libc::SIGXCPU => exit::TIME,
        _ => exit::CRASHED,
    })
}

/// The end of the program that started this one. Linux ends the helper with it
/// ([`confine`]); macOS only tells, through a descriptor that has to be there
/// before the limits are.
#[cfg(target_os = "macos")]
struct Parent {
    queue: libc::c_int,
}

#[cfg(target_os = "macos")]
impl Parent {
    /// `None` when the system does not say. Its own timer ends the helper then.
    fn watched() -> Option<Parent> {
        // SAFETY: a plain system call.
        let parent = || unsafe { libc::getppid() };
        let first = parent();
        let watched = Parent::of(first);
        if Parent::ended(first, watched.as_ref().err(), parent()) {
            leave(exit::USAGE);
        }
        watched.ok()
    }

    /// Ask to be told of the end of the process `parent`.
    fn of(parent: libc::pid_t) -> std::io::Result<Parent> {
        // SAFETY: plain system calls; `ends` lives through the call.
        unsafe {
            let queue = libc::kqueue();
            if queue < 0 {
                return Err(std::io::Error::last_os_error());
            }
            let ends = libc::kevent {
                ident: parent as libc::uintptr_t,
                filter: libc::EVFILT_PROC,
                flags: libc::EV_ADD,
                fflags: libc::NOTE_EXIT,
                data: 0,
                udata: std::ptr::null_mut(),
            };
            let none = std::ptr::null_mut();
            match libc::kevent(queue, &ends, 1, none, 0, std::ptr::null()) {
                0 => Ok(Parent { queue }),
                _ => Err(std::io::Error::last_os_error()),
            }
        }
    }

    /// Whether the program had ended by the time it was watched: the parent
    /// was `first`, watching it failed with `error`, and it is `now` after.
    fn ended(first: libc::pid_t, error: Option<&std::io::Error>, now: libc::pid_t) -> bool {
        // One that ended leaves the helper to `launchd`, which starts none, but
        // only a moment after there is no such process to watch any more.
        let gone = error.is_some_and(|e| e.raw_os_error() == Some(libc::ESRCH));
        gone || first == 1 || now != first
    }

    /// End this process when the program ends.
    fn follow(self) {
        // SAFETY: `event` lives through the calls, and there is room for one.
        unsafe {
            let mut event: libc::kevent = std::mem::zeroed();
            loop {
                let none = std::ptr::null();
                match libc::kevent(self.queue, none, 0, &mut event, 1, none.cast()) {
                    1 if event.flags & libc::EV_ERROR == 0 => leave(exit::USAGE),
                    -1 if std::io::Error::last_os_error().kind() == ErrorKind::Interrupted => {}
                    _ => return,
                }
            }
        }
    }
}

/// Set the limits that do not depend on the request.
fn confine() {
    // SAFETY: plain system calls on values that live through them; the
    // handler only calls `_exit`.
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = on_signal as extern "C" fn(libc::c_int) as usize;
        // A stack overflow leaves no room for a handler on the same stack.
        action.sa_flags = libc::SA_ONSTACK;
        for signal in [
            libc::SIGABRT,
            libc::SIGALRM,
            libc::SIGBUS,
            libc::SIGFPE,
            libc::SIGILL,
            libc::SIGSEGV,
            libc::SIGSYS,
            libc::SIGTRAP,
            libc::SIGXCPU,
        ] {
            libc::sigaction(signal, &action, std::ptr::null_mut());
        }
        // The mask is inherited, and a blocked signal would wait for ever.
        let mut none: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut none);
        libc::sigprocmask(libc::SIG_SETMASK, &none, std::ptr::null_mut());
        for fd in DESCRIPTORS as libc::c_int..INHERITED_MAX {
            libc::close(fd);
        }
        #[cfg(target_os = "macos")]
        if let Some(parent) = Parent::watched() {
            // Without the thread the timer ends the helper.
            let _ = std::thread::Builder::new().spawn(|| parent.follow());
        }
        #[cfg(target_os = "linux")]
        {
            libc::prctl(libc::PR_SET_DUMPABLE, 0);
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
        }
    }
    lower(libc::RLIMIT_NOFILE, DESCRIPTORS);
    lower(libc::RLIMIT_FSIZE, 0);
    lower(libc::RLIMIT_CORE, 0);
}

#[cfg(target_os = "linux")]
type Resource = libc::__rlimit_resource_t;
#[cfg(not(target_os = "linux"))]
type Resource = libc::c_int;

/// Lower a limit for good. One that is lower already stays.
fn lower(resource: Resource, value: u64) {
    // SAFETY: `limit` lives through both calls.
    unsafe {
        let mut limit: libc::rlimit = std::mem::zeroed();
        if libc::getrlimit(resource, &mut limit) != 0 {
            return;
        }
        limit.rlim_cur = limit.rlim_cur.min(value as libc::rlim_t);
        limit.rlim_max = limit.rlim_cur;
        libc::setrlimit(resource, &limit);
    }
}

/// End this process after `ms` milliseconds, or when it has used the next
/// whole second of processor time, whichever comes first.
fn limit_time(ms: u64) {
    let ms = ms.clamp(1, 86_400_000);
    // SAFETY: `timer` lives through the call; a zeroed interval is no repeat.
    unsafe {
        let mut timer: libc::itimerval = std::mem::zeroed();
        timer.it_value.tv_sec = (ms / 1000) as libc::time_t;
        timer.it_value.tv_usec = ((ms % 1000) * 1000) as libc::suseconds_t;
        libc::setitimer(libc::ITIMER_REAL, &timer, std::ptr::null_mut());
    }
    lower(libc::RLIMIT_CPU, ms / 1000 + 1);
}

/// One page as read from a document.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct PageText {
    pub text: String,
    /// See [`super::flag`].
    pub flags: u8,
}

impl From<String> for PageText {
    /// A page read whole.
    fn from(text: String) -> PageText {
        PageText { text, flags: 0 }
    }
}

/// What a document holds besides the pages found.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Document {
    /// Pages it says it has that were not found.
    pub missing: u32,
    /// Files attached to it. They are not read.
    pub attached: u32,
    /// The values of form fields that are on no page.
    pub text: String,
}

/// Where a reader sends what it finds. Each call is answered at once, so what
/// was read before a crash is not lost.
pub struct Answer {
    out: ManuallyDrop<File>,
    /// Bytes of text still wanted.
    left: usize,
}

impl Answer {
    /// An answer written to `out`, for `left` bytes of text.
    #[cfg(test)]
    pub(super) fn new(out: File, left: usize) -> Answer {
        let out = ManuallyDrop::new(out);
        Answer { out, left }
    }

    fn send(&mut self, parts: &[&[u8]]) {
        // One write for each frame. Without a reader there is nothing to do.
        if self.out.write_all(&parts.concat()).is_err() {
            leave(exit::USAGE);
        }
    }

    /// The document cannot be read.
    pub fn refused(&mut self, why: Refusal) {
        self.send(&[&[frame::REFUSED, why as u8]]);
    }

    /// `text` to just past what is still wanted: the program sees that there is
    /// more, and an answer that is too long is not taken at all.
    fn wanted<'t>(&self, text: &'t str) -> &'t str {
        &text[..text.ceil_char_boundary(self.left.saturating_add(1))]
    }

    /// The document has `n` pages, and this besides. Comes before the first
    /// page.
    pub fn pages(&mut self, n: u32, besides: &Document) {
        let text = self.wanted(&besides.text);
        let numbers = [n, besides.missing, besides.attached, text.len() as u32];
        let numbers = numbers.map(u32::to_le_bytes).concat();
        self.send(&[&[frame::PAGES], &numbers, text.as_bytes()]);
        self.left = self.left.saturating_sub(text.len());
    }

    /// The next page, or `None` when it could not be read. Returns whether
    /// further pages are wanted.
    pub fn page(&mut self, page: Option<&PageText>) -> bool {
        match page {
            None => self.send(&[&[frame::FAILED]]),
            Some(p) if p.flags == 0 && p.text.trim().is_empty() => self.send(&[&[frame::EMPTY]]),
            Some(p) => {
                let text = self.wanted(&p.text);
                let len = (text.len() as u32).to_le_bytes();
                self.send(&[&[frame::TEXT, p.flags], &len, text.as_bytes()]);
                self.left = self.left.saturating_sub(text.len());
            }
        }
        self.left > 0
    }

    /// Bytes of text still wanted.
    pub fn left(&self) -> usize {
        self.left
    }

    /// No page follows.
    pub fn done(&mut self) {
        self.send(&[&[frame::DONE]]);
    }
}

/// The whole of a helper program.
pub fn main() -> ! {
    let mut args = std::env::args_os().skip(1);
    if args.next().is_none_or(|a| a != SERVE) || args.next().is_some() {
        eprintln!("This program reads the text of PDF files for riskgrep, which starts it when needed. It is not meant to be run by hand.");
        std::process::exit(exit::USAGE);
    }
    serve(text::read)
}

/// Serve one request with `read`, then end the process.
pub fn serve(read: fn(Vec<u8>, &mut Answer)) -> ! {
    confine();
    // SAFETY: descriptor 1 is open for the life of this process, and never
    // closed through this value.
    let out = ManuallyDrop::new(unsafe { File::from_raw_fd(1) });
    let mut answer = Answer { out, left: 0 };
    answer.send(&[GREETING]);
    let mut input = std::io::stdin().lock();
    let mut head = [0; Request::LEN];
    if input.read_exact(&mut head).is_err() {
        leave(exit::USAGE);
    }
    let request = Request::from_bytes(&head);
    limit_time(request.wall_ms);
    Heap::limit(request.heap);
    // A panic message can quote the document.
    std::panic::set_hook(Box::new(|_| {}));
    answer.left = usize::try_from(request.text).unwrap_or(usize::MAX);
    let mut data = Vec::with_capacity(usize::try_from(request.size).unwrap_or(usize::MAX));
    let got = input.take(request.size).read_to_end(&mut data);
    if got.is_err() || data.len() as u64 != request.size {
        leave(exit::USAGE);
    }
    let reader = std::thread::Builder::new()
        .stack_size(STACK)
        .spawn(move || read(data, &mut answer));
    let finished = reader.is_ok_and(|thread| thread.join().is_ok());
    leave(if finished { 0 } else { exit::CRASHED })
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;
    use std::io::Error;

    /// A program that is killed is gone for the system a moment before its
    /// helper gets another parent.
    #[test]
    fn a_parent_that_can_no_longer_be_watched_has_ended() {
        let mut child = std::process::Command::new("/usr/bin/true").spawn().unwrap();
        let pid = child.id() as libc::pid_t;
        // Ended, and still there until it is waited for.
        // SAFETY: `info` lives through the call.
        let done = unsafe {
            let mut info: libc::siginfo_t = std::mem::zeroed();
            let how = libc::WEXITED | libc::WNOWAIT;
            libc::waitid(libc::P_PID, pid as libc::id_t, &mut info, how)
        };
        assert_eq!(done, 0);
        let error = Parent::of(pid).err();
        child.wait().unwrap();
        assert_eq!(error.as_ref().unwrap().raw_os_error(), Some(libc::ESRCH));
        assert!(Parent::ended(pid, error.as_ref(), pid));
    }

    #[test]
    fn a_parent_is_there_unless_the_system_says_that_it_ended() {
        assert!(!Parent::ended(7, None, 7));
        for other in [libc::EACCES, libc::EMFILE, libc::ENOMEM, libc::EPERM] {
            assert!(!Parent::ended(7, Some(&Error::from_raw_os_error(other)), 7));
        }
        assert!(Parent::ended(7, None, 1));
        assert!(Parent::ended(1, None, 1));
    }
}
