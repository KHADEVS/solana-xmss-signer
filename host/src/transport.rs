//! How commands reach the app: the emulator's port, or a device on USB.

use std::{
    io::{self, Read, Write},
    net::{TcpStream, ToSocketAddrs},
    time::{Duration, Instant},
};

/// A link that carries one command to the app and brings its answer back.
pub trait Transport {
    /// Sends `command` and waits up to `patience` for the answer: its data,
    /// then the two bytes of the status word. An answer that does not come
    /// in time is an error of kind [`io::ErrorKind::TimedOut`].
    fn exchange(&mut self, command: &[u8], patience: Duration) -> io::Result<Vec<u8>>;
}

impl<T: Transport + ?Sized> Transport for &mut T {
    fn exchange(&mut self, command: &[u8], patience: Duration) -> io::Result<Vec<u8>> {
        (**self).exchange(command, patience)
    }
}

impl<T: Transport + ?Sized> Transport for Box<T> {
    fn exchange(&mut self, command: &[u8], patience: Duration) -> io::Result<Vec<u8>> {
        (**self).exchange(command, patience)
    }
}

fn timed_out() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "no answer from the device in time")
}

/// When a wait of `patience`, begun now, is over. None is longer than what
/// poll(2) takes, 24 days, so that a patience without end (`Duration::MAX`)
/// is a wait like another.
fn over_at(patience: Duration) -> Instant {
    Instant::now() + patience.min(Duration::from_millis(i32::MAX as u64))
}

/// The most data an answer carries: what the two bytes of a length hold.
const MAX_ANSWER: usize = 0xFFFF;

/// The app in Speculos, Ledger's emulator, on its APDU port
/// (`--apdu-port`, 9999 unless told otherwise).
pub struct Speculos {
    stream: TcpStream,
}

impl Speculos {
    /// Connects to the emulator's APDU port.
    pub fn connect(address: impl ToSocketAddrs) -> io::Result<Self> {
        let stream = TcpStream::connect(address)?;
        stream.set_nodelay(true)?;
        Ok(Self { stream })
    }

    /// Drops what an earlier command's late answer may have left.
    fn drain(&mut self) -> io::Result<()> {
        self.stream.set_nonblocking(true)?;
        let mut stale = [0u8; 512];
        let drained = loop {
            match self.stream.read(&mut stale) {
                Ok(0) => break Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break Ok(()),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => break Err(e),
            }
        };
        self.stream.set_nonblocking(false)?;
        drained
    }

    fn read_all(&mut self, out: &mut [u8], deadline: Instant) -> io::Result<()> {
        let mut filled = 0;
        while filled < out.len() {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(timed_out());
            }
            self.stream.set_read_timeout(Some(left))?;
            match self.stream.read(&mut out[filled..]) {
                Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(n) => filled += n,
                // A read that ran out of time: one kind on Unix, another on Windows.
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    return Err(timed_out())
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
}

impl Transport for Speculos {
    fn exchange(&mut self, command: &[u8], patience: Duration) -> io::Result<Vec<u8>> {
        self.drain()?;
        // One write: the length, then the command.
        let mut frame = (command.len() as u32).to_be_bytes().to_vec();
        frame.extend_from_slice(command);
        self.stream.write_all(&frame)?;
        let deadline = over_at(patience);
        let mut length = [0u8; 4];
        self.read_all(&mut length, deadline)?;
        // The length counts the data; the status word follows it.
        let length = u32::from_be_bytes(length) as usize;
        if length > MAX_ANSWER {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "an answer longer than a command's answer can be",
            ));
        }
        let mut answer = vec![0u8; length + 2];
        self.read_all(&mut answer, deadline)?;
        Ok(answer)
    }
}

// ---- a Ledger device on USB: commands in HID reports of 64 bytes ------------

/// Length of a report: what a Ledger device takes, and gives, at a time.
pub const REPORT_LEN: usize = 64;
const CHANNEL: [u8; 2] = [0x01, 0x01];
const TAG_APDU: u8 = 0x05;

/// `command` as the reports a Ledger device takes: the channel, the tag, the
/// report's number, in the first one the command's length, then the bytes.
/// Where the system wants the number of the HID report in front of each, it
/// is 0: the device has only one.
///
/// # Panics
///
/// If `command` is longer than 65,535 bytes, more than the two bytes of its
/// length can say. A command of the app is 260 bytes at most.
pub fn reports(command: &[u8]) -> Vec<[u8; REPORT_LEN]> {
    let length = u16::try_from(command.len()).expect("a command of 65,535 bytes at most");
    let mut payload = length.to_be_bytes().to_vec();
    payload.extend_from_slice(command);
    payload
        .chunks(REPORT_LEN - 5)
        .enumerate()
        .map(|(sequence, chunk)| {
            let mut report = [0u8; REPORT_LEN];
            report[..2].copy_from_slice(&CHANNEL);
            report[2] = TAG_APDU;
            report[3..5].copy_from_slice(&(sequence as u16).to_be_bytes());
            report[5..5 + chunk.len()].copy_from_slice(chunk);
            report
        })
        .collect()
}

/// An answer, put back together from the reports it comes in.
#[derive(Debug, Default)]
pub struct Answer {
    length: Option<usize>,
    bytes: Vec<u8>,
    sequence: u16,
}

impl Answer {
    /// Takes the next report. Returns the answer once it is whole: its
    /// data, then the two bytes of the status word. A report that is not the
    /// next of an answer is an error of kind [`io::ErrorKind::InvalidData`].
    pub fn take(&mut self, report: &[u8]) -> io::Result<Option<Vec<u8>>> {
        let bad = |what: &str| io::Error::new(io::ErrorKind::InvalidData, what.to_string());
        if report.len() < 7 || report[..2] != CHANNEL || report[2] != TAG_APDU {
            return Err(bad("a report that is not part of an answer"));
        }
        if u16::from_be_bytes([report[3], report[4]]) != self.sequence {
            return Err(bad("a report out of its order"));
        }
        self.sequence += 1;
        let mut data = &report[5..];
        if self.length.is_none() {
            let length = usize::from(u16::from_be_bytes([data[0], data[1]]));
            if length < 2 {
                return Err(bad("an answer too short to hold a status word"));
            }
            self.length = Some(length);
            data = &data[2..];
        }
        let length = self.length.unwrap_or_default();
        let missing = length - self.bytes.len();
        self.bytes
            .extend_from_slice(&data[..missing.min(data.len())]);
        Ok((self.bytes.len() == length).then(|| std::mem::take(&mut self.bytes)))
    }
}

/// A Ledger device on USB, through the Linux kernel's `hidraw` driver
/// (`/dev/hidrawN`). The node has to be readable and writable by the user:
/// Ledger's udev rules see to that.
#[cfg(target_os = "linux")]
pub struct Hidraw {
    file: std::fs::File,
}

#[cfg(target_os = "linux")]
impl Hidraw {
    /// Ledger's USB vendor number.
    const VENDOR: &'static str = "2C97";

    /// Opens the node at `path`.
    pub fn open(path: impl AsRef<std::path::Path>) -> io::Result<Self> {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)?;
        Ok(Self { file })
    }

    /// The node of the first Ledger device's command interface: its USB
    /// interface 0. A Nano has a second HID interface, which does not take
    /// commands.
    pub fn find() -> io::Result<std::path::PathBuf> {
        let mut nodes: Vec<_> = std::fs::read_dir("/sys/class/hidraw")?
            .filter_map(|entry| entry.ok().map(|entry| entry.file_name()))
            .collect();
        nodes.sort();
        for node in nodes {
            let device = std::path::Path::new("/sys/class/hidraw")
                .join(&node)
                .join("device");
            let Ok(uevent) = std::fs::read_to_string(device.join("uevent")) else {
                continue;
            };
            // HID_ID=0003:00002C97:00005000: the bus, the vendor, the product.
            let ledger = uevent.lines().any(|line| {
                line.strip_prefix("HID_ID=")
                    .and_then(|id| id.split(':').nth(1))
                    .is_some_and(|vendor| {
                        vendor
                            .trim_start_matches('0')
                            .eq_ignore_ascii_case(Self::VENDOR)
                    })
            });
            // .../usb1/1-1/1-1:1.0/0003:2C97:5000.0001: the interface is the parent.
            let interface_0 = std::fs::canonicalize(&device).ok().is_some_and(|path| {
                path.parent()
                    .and_then(|parent| parent.file_name())
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.ends_with(".0"))
            });
            if ledger && interface_0 {
                return Ok(std::path::Path::new("/dev").join(node));
            }
        }
        Err(io::Error::new(
            io::ErrorKind::NotFound,
            "no Ledger device among the hidraw nodes",
        ))
    }

    /// Opens the first Ledger device found.
    pub fn open_first() -> io::Result<Self> {
        Self::open(Self::find()?)
    }

    /// Whether a report can be read within `patience`.
    fn readable(&self, patience: Duration) -> io::Result<bool> {
        use std::os::fd::AsRawFd;

        let mut fd = libc::pollfd {
            fd: self.file.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let milliseconds = patience.as_millis().min(i32::MAX as u128) as i32;
        loop {
            // SAFETY: one descriptor, which `self.file` keeps open.
            let ready = unsafe { libc::poll(&mut fd, 1, milliseconds) };
            if ready >= 0 {
                return Ok(ready > 0);
            }
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
    }
}

#[cfg(target_os = "linux")]
impl Transport for Hidraw {
    fn exchange(&mut self, command: &[u8], patience: Duration) -> io::Result<Vec<u8>> {
        let mut report = [0u8; REPORT_LEN];
        // Drops what an earlier command's late answer may have left.
        while self.readable(Duration::ZERO)? {
            if self.file.read(&mut report)? == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
        }
        for out in reports(command) {
            // The report's number goes first: 0, the device has only one.
            let mut numbered = [0u8; REPORT_LEN + 1];
            numbered[1..].copy_from_slice(&out);
            self.file.write_all(&numbered)?;
        }
        let deadline = over_at(patience);
        let mut answer = Answer::default();
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if !self.readable(left)? {
                return Err(timed_out());
            }
            let read = self.file.read(&mut report)?;
            if let Some(whole) = answer.take(&report[..read])? {
                return Ok(whole);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What ledgerblue 0.1.58 sends for KEY (E0 10 00 00 00), and for a
    /// command longer than a report.
    #[test]
    fn a_command_in_reports() {
        let short = reports(&[0xE0, 0x10, 0x00, 0x00, 0x00]);
        assert_eq!(short.len(), 1);
        let mut want = [0u8; REPORT_LEN];
        want[..12].copy_from_slice(&[1, 1, 5, 0, 0, 0, 5, 0xE0, 0x10, 0, 0, 0]);
        assert_eq!(short[0], want);

        // A Squads vote: 5 bytes of header and 114 of vote.
        let command: Vec<u8> = (0..119u8).collect();
        let long = reports(&command);
        assert_eq!(long.len(), 3);
        assert_eq!(long[0][..7], [1, 1, 5, 0, 0, 0, 119]);
        assert_eq!(long[0][7..], command[..57]);
        assert_eq!(long[1][..5], [1, 1, 5, 0, 1]);
        assert_eq!(long[1][5..], command[57..116]);
        assert_eq!(long[2][..5], [1, 1, 5, 0, 2]);
        assert_eq!(long[2][5..8], command[116..]);
        assert!(long[2][8..].iter().all(|&byte| byte == 0));

        // The longest command its length can say: every byte of it is sent.
        let longest = reports(&vec![9u8; 65_535]);
        assert_eq!(longest[0][5..7], [0xFF, 0xFF]);
        assert_eq!(longest.len(), (2 + 65_535usize).div_ceil(REPORT_LEN - 5));
    }

    /// A command longer than its length can say is not sent under another
    /// length.
    #[test]
    #[should_panic(expected = "65,535 bytes at most")]
    fn a_command_longer_than_its_length_can_say() {
        reports(&vec![9u8; 65_536]);
    }

    /// An answer comes back the way a command goes.
    #[test]
    fn an_answer_from_reports() {
        for length in [2usize, 57, 58, 59, 116, 117, 252, 1039] {
            let sent: Vec<u8> = (0..length).map(|i| (i * 7 + 3) as u8).collect();
            let mut answer = Answer::default();
            let mut whole = None;
            let all = reports(&sent);
            for (i, report) in all.iter().enumerate() {
                assert!(whole.is_none(), "whole before its last report");
                whole = answer.take(report).unwrap();
                assert_eq!(whole.is_some(), i + 1 == all.len(), "length {length}");
            }
            assert_eq!(whole.unwrap(), sent);
        }
    }

    #[test]
    fn a_report_that_is_not_the_next_is_refused() {
        let all = reports(&[0u8; 200]);
        let mut answer = Answer::default();
        assert!(answer.take(&all[0]).unwrap().is_none());
        assert!(answer.take(&all[2]).is_err(), "a report skipped");
        let mut other = all[0];
        other[2] = 0x02;
        assert!(Answer::default().take(&other).is_err(), "another tag");
        other = all[0];
        other[0] = 0x00;
        assert!(Answer::default().take(&other).is_err(), "another channel");
        assert!(
            Answer::default().take(&all[0][..6]).is_err(),
            "a short report"
        );
        let mut empty = [0u8; REPORT_LEN];
        empty[..7].copy_from_slice(&[1, 1, 5, 0, 0, 0, 1]);
        assert!(
            Answer::default().take(&empty).is_err(),
            "no room for a status word"
        );
    }

    /// An emulator that takes the command and never answers: the wait ends.
    #[test]
    fn no_answer_is_a_timeout() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let silent = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut taken = [0u8; 9];
            stream.read_exact(&mut taken).unwrap();
            // Held open until the other side has given up.
            let _ = stream.read(&mut taken);
        });
        let mut speculos = Speculos::connect(address).unwrap();
        let started = Instant::now();
        let error = speculos
            .exchange(&[0xE0, 0x10, 0, 0, 0], Duration::from_millis(300))
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() < Duration::from_secs(5));
        drop(speculos);
        silent.join().unwrap();
    }

    /// A patience without end is a wait, and the answer ends it.
    #[test]
    fn a_patience_without_end() {
        assert!(over_at(Duration::MAX) > Instant::now() + Duration::from_secs(86_400));
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let emulator = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut command = [0u8; 9];
            stream.read_exact(&mut command).unwrap();
            stream.write_all(&[0, 0, 0, 1, 0xAA, 0x90, 0x00]).unwrap();
        });
        let mut speculos = Speculos::connect(address).unwrap();
        let answer = speculos.exchange(&[0xE0, 0x10, 0, 0, 0], Duration::MAX);
        assert_eq!(answer.unwrap(), [0xAA, 0x90, 0x00]);
        emulator.join().unwrap();
    }

    /// A peer that announces more than an answer holds is not believed, and
    /// nothing of that size is set aside for it.
    #[test]
    fn an_answer_too_long_is_refused() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let peer = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut command = [0u8; 9];
            stream.read_exact(&mut command).unwrap();
            // 65,536 bytes of data announced, and none sent.
            stream.write_all(&[0, 1, 0, 0]).unwrap();
        });
        let mut speculos = Speculos::connect(address).unwrap();
        let error = speculos
            .exchange(&[0xE0, 0x10, 0, 0, 0], Duration::from_secs(5))
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        peer.join().unwrap();
    }

    /// A late answer to a command given up on is not taken for the next
    /// command's.
    #[test]
    fn a_late_answer_is_dropped() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let emulator = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut command = [0u8; 9];
            stream.read_exact(&mut command).unwrap();
            std::thread::sleep(Duration::from_millis(600));
            // The first command's answer, late: 1 byte of data and 0x9000.
            stream.write_all(&[0, 0, 0, 1, 0xAA, 0x90, 0x00]).unwrap();
            stream.read_exact(&mut command).unwrap();
            stream.write_all(&[0, 0, 0, 1, 0xBB, 0x90, 0x00]).unwrap();
        });
        let mut speculos = Speculos::connect(address).unwrap();
        let first = speculos.exchange(&[0xE0, 0x10, 0, 0, 0], Duration::from_millis(200));
        assert_eq!(first.unwrap_err().kind(), io::ErrorKind::TimedOut);
        std::thread::sleep(Duration::from_millis(800));
        let second = speculos.exchange(&[0xE0, 0x01, 0, 0, 0], Duration::from_secs(5));
        assert_eq!(second.unwrap(), [0xBB, 0x90, 0x00]);
        emulator.join().unwrap();
    }
}
