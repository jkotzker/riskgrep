//! The scanning program's side: start the helper, send it a document, and
//! collect its answer before a deadline.

use super::{exit, frame, Refusal, Request, GREETING, SERVE};
use crate::classify::Source;
use std::io::{ErrorKind, Read, Write};
use std::ops::Range;
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

/// Bytes of the document read and sent at a time.
const CHUNK: u64 = 1 << 20;

/// Bytes an answer may hold besides text: the frames of pages without any.
const FRAMES_MAX: u64 = 1 << 20;

/// How much later than the program's deadline the helper ends itself. Only a
/// helper whose program has died gets that far.
const GRACE: Duration = Duration::from_millis(50);

/// What a read may use.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Bytes of heap.
    pub heap: u64,
    /// Bytes of text after which no further page is read.
    pub text: u64,
    /// When the helper is stopped.
    pub deadline: Instant,
}

/// Why the helper did not finish.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    /// The running program named no helper (see [`super::use_helper`]).
    NotSet,
    /// There is no program at the helper's path.
    NotFound,
    /// It could not be started.
    NotStarted,
    /// It belongs to another version.
    Version,
    /// The document could not be read while sending it.
    Input,
    Crashed,
    Killed,
    Memory,
    Time,
    /// It ended without finishing its answer, or the answer made no sense.
    Answer,
}

impl Fault {
    const ALL: [Fault; 10] = [
        Fault::NotSet,
        Fault::NotFound,
        Fault::NotStarted,
        Fault::Version,
        Fault::Input,
        Fault::Crashed,
        Fault::Killed,
        Fault::Memory,
        Fault::Time,
        Fault::Answer,
    ];

    /// The fault that gave this reason.
    pub(crate) fn of_reason(why: &str) -> Option<Fault> {
        Fault::ALL.into_iter().find(|f| f.reason() == why)
    }

    /// How the fault reads in a reason.
    pub fn reason(self) -> &'static str {
        match self {
            Fault::NotSet => "pdf not scanned: this program has no pdf reader",
            Fault::NotFound => "pdf reader not found beside the program",
            Fault::NotStarted => "pdf reader did not start",
            Fault::Version => "pdf reader is of another version",
            Fault::Input => "pdf not readable",
            Fault::Crashed => "pdf reader crashed",
            Fault::Killed => "pdf reader was killed",
            Fault::Memory => "pdf reader ran out of memory",
            Fault::Time => "pdf reader ran out of time",
            Fault::Answer => "pdf reader gave no answer",
        }
    }
}

/// One page, in document order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Page {
    /// Where its text is in [`Answer::bytes`], and its [`super::flag`]s.
    Text(Range<usize>, u8),
    Empty,
    Failed,
}

/// What a document holds, known before its first page is read.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Besides {
    /// Pages found.
    pub pages: u32,
    /// Pages the document says it has that were not found.
    pub missing: u32,
    /// Files attached to it.
    pub attached: u32,
    /// Where the text that is on no page is in [`Answer::bytes`].
    pub text: Range<usize>,
}

/// How a read ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    /// Every page was read, or the text limit was reached.
    Done,
    Refused(Refusal),
    Failed(Fault),
}

/// What the helper said.
#[derive(Debug)]
pub struct Answer {
    bytes: Vec<u8>,
    /// What the document holds, once known.
    pub besides: Besides,
    /// The pages read, from the first on.
    pub pages: Vec<Page>,
    pub end: End,
}

impl Answer {
    fn failed(fault: Fault) -> Answer {
        Answer {
            bytes: Vec::new(),
            besides: Besides::default(),
            pages: Vec::new(),
            end: End::Failed(fault),
        }
    }

    /// A page's text.
    pub fn text(&self, at: &Range<usize>) -> &[u8] {
        &self.bytes[at.clone()]
    }
}

/// Read the document in `src` (`size` bytes) with the helper named for this
/// process.
pub fn read(src: &dyn Source, size: u64, limits: Limits) -> Answer {
    match super::helper_path() {
        Ok(helper) => read_with(&helper, src, size, limits),
        Err(fault) => Answer::failed(fault),
    }
}

/// [`read`] with the helper at `helper`, an absolute path.
pub fn read_with(helper: &Path, src: &dyn Source, size: u64, limits: Limits) -> Answer {
    let spawned = Command::new(helper)
        .arg(SERVE)
        .env_clear()
        .current_dir("/")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn();
    let mut child = match spawned {
        Ok(c) => c,
        Err(e) if e.kind() == ErrorKind::NotFound => return Answer::failed(Fault::NotFound),
        Err(_) => return Answer::failed(Fault::NotStarted),
    };
    let mut bytes = Vec::new();
    let stopped = converse(&mut child, src, size, limits, &mut bytes);
    let (besides, pages, end) = parse(&bytes);
    // A complete answer stands however the helper goes on to end. Otherwise
    // its exit status says what happened, and it may still be ending.
    let status = match stopped {
        None if end.is_none() => wait_until(&mut child, limits.deadline),
        _ => None,
    };
    if status.is_none() {
        let _ = child.kill();
        let _ = child.wait();
    }
    let greeted = bytes.len().min(GREETING.len());
    let end = end.unwrap_or_else(|| {
        End::Failed(match (stopped, status) {
            _ if bytes[..greeted] != GREETING[..greeted] => Fault::Version,
            (Some(fault), _) => fault,
            (None, Some(status)) => fault_of(status),
            (None, None) => Fault::Time,
        })
    });
    Answer {
        bytes,
        besides,
        pages,
        end,
    }
}

fn fault_of(status: ExitStatus) -> Fault {
    match (status.code(), status.signal()) {
        (Some(exit::MEMORY), _) => Fault::Memory,
        (Some(exit::TIME), _) => Fault::Time,
        (_, Some(libc::SIGXCPU)) => Fault::Time,
        // By the system when memory is short, or by someone's hand.
        (_, Some(libc::SIGKILL)) => Fault::Killed,
        (Some(0 | exit::USAGE), _) => Fault::Answer,
        _ => Fault::Crashed,
    }
}

/// The exit status, or `None` when the process is still running at `deadline`.
fn wait_until(child: &mut Child, deadline: Instant) -> Option<ExitStatus> {
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Some(status),
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_micros(200));
            }
            _ => return None,
        }
    }
}

/// Send the request and the document while collecting the answer in `out`,
/// until the helper closes its output. Returns why that did not happen.
///
/// Both pipes are non-blocking and served from one loop: a helper that stops
/// reading, or a process it might leave behind holding a pipe, cannot hold
/// this one up past the deadline.
fn converse(
    child: &mut Child,
    src: &dyn Source,
    size: u64,
    limits: Limits,
    out: &mut Vec<u8>,
) -> Option<Fault> {
    let (mut stdin, mut stdout) = (child.stdin.take(), child.stdout.take()?);
    let nonblocking = |fd: RawFd| {
        // SAFETY: `fd` is a pipe end owned by this function.
        unsafe {
            let flags = libc::fcntl(fd, libc::F_GETFL);
            flags >= 0 && libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) == 0
        }
    };
    if !nonblocking(stdin.as_ref()?.as_raw_fd()) || !nonblocking(stdout.as_raw_fd()) {
        return Some(Fault::NotStarted);
    }
    let left = || limits.deadline.saturating_duration_since(Instant::now());
    let request = Request {
        wall_ms: (left() + GRACE).as_millis() as u64,
        heap: limits.heap,
        text: limits.text,
        size,
    };
    let out_max = limits.text.saturating_add(FRAMES_MAX);
    let mut chunk = request.to_bytes().to_vec();
    let (mut sent, mut next) = (0, 0u64);
    let mut buf = vec![0u8; 64 << 10];
    loop {
        let left = left();
        if left.is_zero() {
            return Some(Fault::Time);
        }
        let mut fds = [
            libc::pollfd {
                fd: stdout.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                // A negative descriptor is ignored.
                fd: stdin.as_ref().map_or(-1, |s| s.as_raw_fd()),
                events: libc::POLLOUT,
                revents: 0,
            },
        ];
        let ms = left.as_millis().clamp(1, 60_000) as libc::c_int;
        // SAFETY: `fds` holds the number of entries passed.
        let ready = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, ms) };
        if ready < 0 && std::io::Error::last_os_error().kind() != ErrorKind::Interrupted {
            return Some(Fault::Answer);
        }
        if ready <= 0 {
            continue;
        }
        if fds[0].revents != 0 {
            match stdout.read(&mut buf) {
                Ok(0) => return None,
                Ok(n) => out.extend_from_slice(&buf[..n]),
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {}
                Err(_) => return None,
            }
            if out.len() as u64 > out_max {
                return Some(Fault::Answer);
            }
        }
        if fds[1].revents == 0 {
            continue;
        }
        if sent == chunk.len() {
            let want = (size - next).min(CHUNK);
            if want == 0 {
                stdin = None;
                continue;
            }
            match src.range(next, want) {
                Ok(b) if b.len() as u64 == want => chunk = b,
                _ => return Some(Fault::Input),
            }
            (sent, next) = (0, next + want);
        }
        match stdin.as_mut()?.write(&chunk[sent..]) {
            Ok(n) => sent += n,
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {}
            // The helper takes no more; its output says why.
            Err(_) => stdin = None,
        }
    }
}

/// The number of pages, the pages, and the end of an answer, as far as it
/// goes. The end is missing when the answer stops or makes no sense.
fn parse(bytes: &[u8]) -> (Besides, Vec<Page>, Option<End>) {
    let mut pages = Vec::new();
    let mut besides = Besides::default();
    let end = parse_into(bytes, &mut besides, &mut pages);
    (besides, pages, end)
}

fn parse_into(bytes: &[u8], besides: &mut Besides, pages: &mut Vec<Page>) -> Option<End> {
    let number = |at: usize| {
        let b = bytes.get(at..at.checked_add(4)?)?;
        Some(u32::from_le_bytes(b.try_into().ok()?))
    };
    if !bytes.starts_with(GREETING) {
        return None;
    }
    let mut at = GREETING.len();
    match *bytes.get(at)? {
        frame::REFUSED => return Refusal::from_byte(*bytes.get(at + 1)?).map(End::Refused),
        frame::PAGES => {
            let text = at + 17..(at + 17).checked_add(number(at + 13)? as usize)?;
            bytes.get(text.clone())?;
            *besides = Besides {
                pages: number(at + 1)?,
                missing: number(at + 5)?,
                attached: number(at + 9)?,
                text,
            };
        }
        _ => return None,
    }
    at = besides.text.end;
    loop {
        let tag = *bytes.get(at)?;
        if tag == frame::DONE {
            return Some(End::Done);
        }
        if pages.len() as u64 >= u64::from(besides.pages) {
            return None;
        }
        at += 1;
        pages.push(match tag {
            frame::EMPTY => Page::Empty,
            frame::FAILED => Page::Failed,
            frame::TEXT => {
                let flags = *bytes.get(at)?;
                let len = number(at + 1)? as usize;
                let text = at + 5..(at + 5).checked_add(len)?;
                bytes.get(text.clone())?;
                at = text.end;
                Page::Text(text, flags)
            }
            _ => return None,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// The answer of a helper that is the shell script `body`.
    fn answer(body: &str, size: usize, ms: u64) -> Answer {
        answer_for(body, &vec![7u8; size], size as u64, ms)
    }

    fn answer_for(body: &str, data: &[u8], size: u64, ms: u64) -> Answer {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("helper");
        std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        loop {
            let limits = Limits {
                heap: 1 << 20,
                text: 1 << 20,
                deadline: Instant::now() + Duration::from_millis(ms),
            };
            let a = read_with(&p, &data, size, limits);
            // Linux refuses to run a file that is open for writing, which the
            // script is for a moment in any process another test is starting.
            if a.end != End::Failed(Fault::NotStarted) {
                return a;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// Says hello as the real helper does.
    const HELLO: &str = concat!(
        "printf 'riskgrep pdf reader ",
        env!("CARGO_PKG_VERSION"),
        "\\n'"
    );
    /// Pages missing, files attached, and text on no page: none.
    const NONE: &str = r"\000\000\000\000\000\000\000\000\000\000\000\000";

    #[test]
    fn the_request_round_trips_its_fields() {
        let r = Request {
            wall_ms: 1,
            heap: 2,
            text: 3,
            size: u64::MAX,
        };
        let b = r.to_bytes();
        assert_eq!(b[0], 1);
        assert_eq!(b[8], 2);
        assert_eq!(b[16], 3);
        assert_eq!(b[24..], [255; 8]);
        #[cfg(feature = "pdf-reader")]
        assert_eq!(Request::from_bytes(&b), r);
    }

    #[test]
    fn a_whole_answer_is_read_and_its_end_believed() {
        let a = answer(
            &format!(
                r"{HELLO}; printf 'N\003\000\000\000{NONE}T\001\002\000\000\000hiEXD'; cat >/dev/null; exit 70"
            ),
            3 << 20,
            20_000,
        );
        assert_eq!((a.besides.pages, a.end), (3, End::Done));
        let Page::Text(at, 1) = &a.pages[0] else {
            panic!("{:?}", a.pages)
        };
        assert_eq!(a.text(at), b"hi");
        assert_eq!(a.pages[1..], [Page::Empty, Page::Failed]);
    }

    #[test]
    fn each_way_a_helper_can_fail_is_told_apart() {
        let pages = format!(r"printf 'N\002\000\000\000{NONE}T\000\002\000\000\000hi'");
        for (body, want, read) in [
            ("exit 0".to_string(), Fault::Answer, 0),
            ("exit 2".to_string(), Fault::Answer, 0),
            (format!("{HELLO}; exit 70"), Fault::Crashed, 0),
            (format!("{HELLO}; exit 71"), Fault::Memory, 0),
            (format!("{HELLO}; exit 72"), Fault::Time, 0),
            (format!("{HELLO}; kill -SEGV $$"), Fault::Crashed, 0),
            (format!("{HELLO}; kill -KILL $$"), Fault::Killed, 0),
            (
                format!("{HELLO}; {pages}; kill -ABRT $$"),
                Fault::Crashed,
                1,
            ),
            // More pages than it announced, and a frame of no known kind.
            (format!("{HELLO}; {pages}; printf EED"), Fault::Answer, 2),
            (format!("{HELLO}; {pages}; printf '?D'"), Fault::Answer, 1),
            // From another release, however much it has in common.
            (
                HELLO.replace(env!("CARGO_PKG_VERSION"), "1.4.0-other") + r"; printf 'R\001'",
                Fault::Version,
                0,
            ),
            ("echo usage".into(), Fault::Version, 0),
        ] {
            let a = answer(&body, 10, 20_000);
            assert_eq!(a.end, End::Failed(want), "{body}");
            assert_eq!(a.pages.len(), read, "{body}");
        }
    }

    /// Runs `body` with a function `page` that sends its argument as a page.
    fn telling(body: &str, ms: u64) -> (Vec<String>, End) {
        let page = r#"page() { printf "T\\000\\$(printf %03o ${#1})\\000\\000\\000%s" "$1"; }"#;
        let a = answer(
            &format!(r"{page}; {HELLO}; printf 'N\011\000\000\000{NONE}'; {body}"),
            1 << 20,
            ms,
        );
        let text = |p: &Page| match p {
            Page::Text(at, _) => String::from_utf8(a.text(at).to_vec()).unwrap(),
            other => panic!("{other:?}"),
        };
        (a.pages.iter().map(text).collect(), a.end)
    }

    #[test]
    fn a_helper_gets_nothing_of_the_program_s_surroundings() {
        // Cargo sets this variable for every test.
        assert!(std::env::var_os("CARGO_MANIFEST_DIR").is_some());
        let (told, _) = telling(
            r#"page "$(pwd)"; page "${CARGO_MANIFEST_DIR-unset}"; page "${HOME-unset}"; printf D"#,
            20_000,
        );
        assert_eq!(told, ["/", "unset", "unset"]);
    }

    #[test]
    fn no_helper_is_left_behind() {
        // One that ends late, and one that goes on after its answer.
        for (rest, ms, end) in [
            ("", 2000, End::Failed(Fault::Time)),
            ("printf D; ", 20_000, End::Done),
        ] {
            let (told, got) = telling(&format!(r#"page "$$"; {rest}exec sleep 60 >/dev/null"#), ms);
            assert_eq!(got, end);
            let pid: i32 = told[0].parse().unwrap();
            // SAFETY: signal 0 only asks whether the process exists, as it
            // would while it runs and until its end has been collected.
            assert_eq!(unsafe { libc::kill(pid, 0) }, -1, "{end:?}");
        }
    }

    #[test]
    fn a_refusal_needs_no_pages() {
        let a = answer(&format!(r"{HELLO}; printf 'R\001'"), 10, 20_000);
        assert_eq!(a.end, End::Refused(Refusal::Encrypted));
        let a = answer(&format!(r"{HELLO}; printf 'R\011'"), 10, 20_000);
        assert_eq!(a.end, End::Failed(Fault::Answer));
    }

    #[test]
    fn a_helper_that_never_ends_is_stopped_at_the_deadline() {
        for (body, read) in [
            ("sleep 30".to_string(), 0),
            // `sleep` outlives the shell and holds both pipes open.
            (format!("{HELLO}; sleep 30; true"), 0),
            (
                format!(r"{HELLO}; printf 'N\002\000\000\000{NONE}E'; exec 1>&-; sleep 30"),
                1,
            ),
        ] {
            let start = Instant::now();
            let a = answer(&body, 4 << 20, 2000);
            assert_eq!(a.end, End::Failed(Fault::Time), "{body}");
            assert_eq!(a.pages.len(), read, "{body}");
            assert!(start.elapsed() < Duration::from_secs(10), "{body}");
        }
    }

    #[test]
    fn an_answer_without_end_is_cut_off() {
        let a = answer(&format!("{HELLO}; exec cat /dev/zero"), 10, 60_000);
        assert_eq!(a.end, End::Failed(Fault::Answer));
    }

    #[test]
    fn a_helper_that_is_not_there_or_not_a_program_is_reported() {
        let d = tempfile::tempdir().unwrap();
        let limits = Limits {
            heap: 1,
            text: 1,
            deadline: Instant::now() + Duration::from_secs(20),
        };
        let a = read_with(&d.path().join("none"), &&b"x"[..], 1, limits);
        assert_eq!(a.end, End::Failed(Fault::NotFound));
        let plain = d.path().join("plain");
        std::fs::write(&plain, "x").unwrap();
        let a = read_with(&plain, &&b"x"[..], 1, limits);
        assert_eq!(a.end, End::Failed(Fault::NotStarted));
    }

    #[test]
    fn a_document_that_shrinks_while_it_is_sent_is_not_readable() {
        let a = answer_for("cat >/dev/null", b"short", 100, 20_000);
        assert_eq!(a.end, End::Failed(Fault::Input));
    }
}
