//! The channel between a client and this service, which only that person may
//! open (`interface.md`). It carries messages, and marks where
//! each ends, so nothing in a message gives its length: on Unix a socket of
//! type `SOCK_SEQPACKET` and mode 0600, on Windows a named pipe in message
//! mode. Everything above this sends and receives whole messages and does not
//! care which.

use std::path::Path;

/// The largest message either side sends (`interface.md`).
pub use cardinal_interface::MAX_MESSAGE;

/// What arrived on a connection.
#[derive(Debug, PartialEq, Eq)]
pub enum Received {
    /// A whole message.
    Message(Vec<u8>),
    /// A message larger than [`MAX_MESSAGE`], dropped unread.
    TooLarge,
}

/// Who is at the other end of a connection, as far as the platform says:
/// on Linux and Android its process and its user (`SO_PEERCRED`), on
/// Windows its process (`GetNamedPipeClientProcessId`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Peer {
    pub pid: Option<u32>,
    pub uid: Option<u32>,
}

fn too_large() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::InvalidInput,
        format!("a message is at most {MAX_MESSAGE} bytes"),
    )
}

#[cfg(unix)]
mod imp {
    use super::{too_large, Path, Peer, Received, MAX_MESSAGE};
    use socket2::{Domain, SockAddr, Socket, Type};
    use std::io;
    use std::os::fd::OwnedFd;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::Arc;
    use tokio::io::unix::AsyncFd;

    /// Room in the send buffer for the largest message. Linux refuses a
    /// datagram larger than the buffer (`EMSGSIZE`), and its default buffer
    /// holds about 208 KiB; the kernel caps what is asked for at twice
    /// `net.core.wmem_max`, which is 416 KiB unless lowered.
    const SEND_BUFFER: usize = 2 * MAX_MESSAGE;

    fn socket() -> io::Result<Socket> {
        let s = Socket::new(Domain::UNIX, Type::SEQPACKET, None)?;
        ready(&s)?;
        Ok(s)
    }

    fn register(s: Socket) -> io::Result<AsyncFd<Socket>> {
        // SAFETY: the socket owns its descriptor, which stays open and the
        // same for as long as the registration: it closes only when the
        // `AsyncFd` drops, or after `into_inner` gives the socket back.
        Ok(unsafe { AsyncFd::register(s) }?)
    }

    fn ready(s: &Socket) -> io::Result<()> {
        s.set_nonblocking(true)?;
        // Best effort: where it cannot be raised, a large message fails to
        // send and says so.
        let _ = s.set_send_buffer_size(SEND_BUFFER);
        Ok(())
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    const NO_SIGNAL: libc::c_int = libc::MSG_NOSIGNAL;
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    const NO_SIGNAL: libc::c_int = 0;

    /// The next message, from a socket that has one waiting.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn next(s: &Socket) -> io::Result<Option<Received>> {
        // Linux tells a packet's whole length without taking it, so nothing
        // larger than what arrived is allocated.
        let len = s.recv_with_flags(&mut [], libc::MSG_PEEK | libc::MSG_TRUNC)?;
        if len > MAX_MESSAGE {
            // Taking it with a short buffer drops the rest.
            s.recv(&mut [std::mem::MaybeUninit::uninit(); 1])?;
            return Ok(Some(Received::TooLarge));
        }
        let mut buf = Vec::with_capacity(len.max(1));
        let got = s.recv(buf.spare_capacity_mut())?;
        if got == 0 {
            // The end, or an empty message, which no record is.
            return Ok(None);
        }
        // SAFETY: `recv` initialised the first `got` bytes.
        unsafe { buf.set_len(got) };
        Ok(Some(Received::Message(buf)))
    }

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    fn next(s: &Socket) -> io::Result<Option<Received>> {
        let mut buf = Vec::with_capacity(MAX_MESSAGE + 1);
        let got = s.recv(buf.spare_capacity_mut())?;
        if got == 0 {
            return Ok(None);
        }
        if got > MAX_MESSAGE {
            return Ok(Some(Received::TooLarge));
        }
        // SAFETY: `recv` initialised the first `got` bytes.
        unsafe { buf.set_len(got) };
        buf.shrink_to_fit();
        Ok(Some(Received::Message(buf)))
    }

    /// The receiving half of a connection.
    pub struct Reader(Arc<AsyncFd<Socket>>);
    /// The sending half of a connection.
    pub struct Writer(Arc<AsyncFd<Socket>>);

    impl Reader {
        /// The next message, or `None` once the other side has gone.
        pub async fn recv(&mut self) -> io::Result<Option<Received>> {
            loop {
                let mut guard = self.0.readable().await?;
                if let Ok(r) = guard.try_io(|s| next(s.get_ref())) {
                    return r;
                }
            }
        }

        /// The next message of at most `room` bytes, with the descriptors
        /// it carried (`SCM_RIGHTS`), or `None` once the other side has
        /// gone. One larger, or with more than a few descriptors, is an
        /// error.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        pub async fn recv_with_fds(
            &mut self,
            room: usize,
        ) -> io::Result<Option<(Vec<u8>, Vec<OwnedFd>)>> {
            loop {
                let mut guard = self.0.readable().await?;
                if let Ok(r) = guard.try_io(|s| next_with_fds(s.get_ref(), room)) {
                    return r;
                }
            }
        }
    }

    impl Writer {
        /// Sends one whole message.
        pub async fn send(&mut self, msg: &[u8]) -> io::Result<()> {
            if msg.len() > MAX_MESSAGE {
                return Err(too_large());
            }
            loop {
                let mut guard = self.0.writable().await?;
                match guard.try_io(|s| s.get_ref().send_with_flags(msg, NO_SIGNAL)) {
                    Ok(Ok(_)) => return Ok(()),
                    Ok(Err(e)) => return Err(e),
                    Err(_) => continue,
                }
            }
        }
    }

    fn halves(s: Socket) -> io::Result<(Reader, Writer)> {
        let fd = Arc::new(register(s)?);
        Ok((Reader(fd.clone()), Writer(fd)))
    }

    pub async fn connect(path: &Path) -> io::Result<(Reader, Writer)> {
        let s = socket()?;
        let addr = SockAddr::unix(path)?;
        match s.connect(&addr) {
            Ok(()) => {}
            Err(e) if e.raw_os_error() == Some(libc::EINPROGRESS) => {
                let fd = register(s)?;
                fd.writable().await?.retain_ready();
                if let Some(e) = fd.get_ref().take_error()? {
                    return Err(e);
                }
                let s = fd.into_inner();
                return halves(s);
            }
            Err(e) => return Err(e),
        }
        halves(s)
    }

    /// Whether a service answers on `path`.
    pub fn answers(path: &Path) -> bool {
        let Ok(s) = Socket::new(Domain::UNIX, Type::SEQPACKET, None) else {
            return false;
        };
        SockAddr::unix(path).is_ok_and(|a| s.connect(&a).is_ok())
    }

    /// The process and the user of a connected socket's peer.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn peer_of(s: &Socket) -> Peer {
        use std::os::fd::AsRawFd;
        let mut cred = libc::ucred {
            pid: 0,
            uid: 0,
            gid: 0,
        };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        // SAFETY: `cred` and `len` are valid for the call, which writes at
        // most `len` bytes into `cred`.
        let r = unsafe {
            libc::getsockopt(
                s.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut cred as *mut libc::ucred).cast(),
                &mut len,
            )
        };
        if r != 0 {
            return Peer::default();
        }
        Peer {
            pid: (cred.pid > 0).then_some(cred.pid as u32),
            uid: Some(cred.uid),
        }
    }

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    fn peer_of(_: &Socket) -> Peer {
        Peer::default()
    }

    /// A connection whose descriptor came from elsewhere, such as one
    /// passed over a socket (`SCM_RIGHTS`): it must be a connected socket
    /// of the same kind as one accepted here, a Unix `SOCK_SEQPACKET`.
    pub fn adopt(fd: OwnedFd) -> io::Result<(Reader, Writer)> {
        let s = Socket::from(fd);
        let unix = s.local_addr().is_ok_and(|a| a.is_unix());
        if !unix || s.r#type()? != Type::SEQPACKET || s.peer_addr().is_err() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "not a connected Unix socket of type SOCK_SEQPACKET",
            ));
        }
        ready(&s)?;
        halves(s)
    }

    /// The most descriptors a message may carry here; more are closed and
    /// the message refused.
    const MOST_FDS: usize = 16;

    /// Takes the next message and the descriptors that came with it from a
    /// socket that has one waiting: `None` at the end. A message larger
    /// than `room`, or with more than [`MOST_FDS`] descriptors, is an error,
    /// and the descriptors it carried are closed.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn next_with_fds(s: &Socket, room: usize) -> io::Result<Option<(Vec<u8>, Vec<OwnedFd>)>> {
        use std::os::fd::{AsRawFd, FromRawFd};
        let mut buf = vec![0u8; room + 1];
        // SAFETY: CMSG_SPACE only computes a size.
        let space =
            unsafe { libc::CMSG_SPACE((MOST_FDS * std::mem::size_of::<libc::c_int>()) as u32) };
        let mut control = vec![0u8; space as usize];
        let mut iov = libc::iovec {
            iov_base: buf.as_mut_ptr().cast(),
            iov_len: buf.len(),
        };
        // SAFETY: all zeros is a valid msghdr, filled in below.
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = control.len() as _;
        // SAFETY: `msg` points at `iov` and `control`, which outlive the
        // call; the kernel writes at most their lengths.
        let n = unsafe { libc::recvmsg(s.as_raw_fd(), &mut msg, libc::MSG_CMSG_CLOEXEC) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut fds = Vec::new();
        // SAFETY: the kernel filled `msg_control` with `msg_controllen`
        // bytes of control messages, which these macros walk; each
        // SCM_RIGHTS one holds descriptors now ours, taken once each.
        unsafe {
            let mut c = libc::CMSG_FIRSTHDR(&msg);
            while !c.is_null() {
                if (*c).cmsg_level == libc::SOL_SOCKET && (*c).cmsg_type == libc::SCM_RIGHTS {
                    let data = libc::CMSG_DATA(c).cast::<libc::c_int>();
                    let len = (*c).cmsg_len as usize - libc::CMSG_LEN(0) as usize;
                    for i in 0..len / std::mem::size_of::<libc::c_int>() {
                        let fd = std::ptr::read_unaligned(data.add(i));
                        fds.push(OwnedFd::from_raw_fd(fd));
                    }
                }
                c = libc::CMSG_NXTHDR(&msg, c);
            }
        }
        let cut = msg.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0;
        if cut || n as usize > room || fds.len() > MOST_FDS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "a message too large, or with too many descriptors",
            ));
        }
        if n == 0 && fds.is_empty() {
            return Ok(None);
        }
        buf.truncate(n as usize);
        Ok(Some((buf, fds)))
    }

    pub struct Listener(AsyncFd<Socket>);

    impl Listener {
        pub fn bind(path: &Path) -> anyhow::Result<Listener> {
            if let Some(dir) = path.parent() {
                std::fs::create_dir_all(dir)?;
            }
            if path.exists() {
                if answers(path) {
                    anyhow::bail!(
                        "a {} daemon is already running (socket {})",
                        cardinal_update::LINE,
                        path.display()
                    );
                }
                std::fs::remove_file(path)?;
            }
            let s = socket()?;
            s.bind(&SockAddr::unix(path)?)?;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
            s.listen(16)?;
            Ok(Listener(register(s)?))
        }

        pub async fn accept(&mut self) -> io::Result<(Reader, Writer)> {
            let (r, w, _) = self.accept_peer().await?;
            Ok((r, w))
        }

        /// [`accept`](Self::accept), and who the peer is, where the
        /// platform tells it (`SO_PEERCRED`).
        pub async fn accept_peer(&mut self) -> io::Result<(Reader, Writer, Peer)> {
            loop {
                let mut guard = self.0.readable().await?;
                if let Ok(r) = guard.try_io(|s| s.get_ref().accept()) {
                    let (s, _) = r?;
                    ready(&s)?;
                    let peer = peer_of(&s);
                    let (r, w) = halves(s)?;
                    return Ok((r, w, peer));
                }
            }
        }
    }
}

#[cfg(windows)]
mod imp {
    //! A named pipe in message mode. Tokio's pipes read through a buffer of
    //! their own that loses where a message ends, so the pipe is driven here
    //! with overlapped I/O: each connection has a thread that reads whole
    //! messages and a thread that writes them, so that both directions run
    //! at once, as a watch or a call's media needs.

    use super::{too_large, Path, Peer, Received, MAX_MESSAGE};
    use std::ffi::OsStr;
    use std::io;
    use std::os::windows::ffi::OsStrExt;
    use std::sync::Arc;
    use tokio::sync::{mpsc, oneshot};
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_BROKEN_PIPE, ERROR_IO_PENDING, ERROR_MORE_DATA,
        ERROR_OPERATION_ABORTED, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, ERROR_PIPE_NOT_CONNECTED,
        GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenUser, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY,
        TOKEN_USER,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, ReadFile, WriteFile, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED,
        OPEN_EXISTING, PIPE_ACCESS_DUPLEX,
    };
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeClientProcessId, SetNamedPipeHandleState,
        PIPE_READMODE_MESSAGE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_MESSAGE,
        PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
    };
    use windows_sys::Win32::System::Threading::{
        CreateEventW, GetCurrentProcess, OpenProcessToken,
    };
    use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};

    /// What the pipe holds for a reader that is slower than its writer.
    const BUFFER: u32 = 64 * 1024;

    /// A pipe handle, closed when the last of its users goes. A server's is
    /// closed, not disconnected: disconnecting drops what the client has not
    /// read yet, such as the reply to `stop`.
    struct Pipe(HANDLE);

    // SAFETY: a handle may be used from any thread, and overlapped I/O on
    // one handle from two threads at once is what it is for.
    unsafe impl Send for Pipe {}
    unsafe impl Sync for Pipe {}

    impl Drop for Pipe {
        fn drop(&mut self) {
            // SAFETY: the handle is ours, and nothing uses it after this.
            unsafe { CloseHandle(self.0) };
        }
    }

    /// An event for one overlapped operation at a time.
    struct Event(HANDLE);

    // SAFETY: as for `Pipe`; each event is used by one thread.
    unsafe impl Send for Event {}

    impl Event {
        fn new() -> io::Result<Event> {
            // SAFETY: plain call; a manual-reset event, not signalled.
            let h = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
            if h.is_null() {
                return Err(io::Error::last_os_error());
            }
            Ok(Event(h))
        }

        fn overlapped(&self) -> OVERLAPPED {
            // SAFETY: all zeros is a valid OVERLAPPED.
            let mut o: OVERLAPPED = unsafe { std::mem::zeroed() };
            o.hEvent = self.0;
            o
        }
    }

    impl Drop for Event {
        fn drop(&mut self) {
            // SAFETY: the event is ours.
            unsafe { CloseHandle(self.0) };
        }
    }

    /// Waits for the overlapped operation on `o` that returned `started`:
    /// the bytes it moved and whether its message goes on, or the error with
    /// which it ended.
    fn finish(pipe: &Pipe, o: &mut OVERLAPPED, started: i32) -> Result<(u32, bool), u32> {
        if started == 0 {
            // SAFETY: plain call.
            let e = unsafe { GetLastError() };
            if e != ERROR_IO_PENDING && e != ERROR_MORE_DATA {
                return Err(e);
            }
        }
        let mut n = 0u32;
        // SAFETY: `o` is the operation's, and outlives the wait.
        if unsafe { GetOverlappedResult(pipe.0, o, &mut n, 1) } != 0 {
            return Ok((n, false));
        }
        // SAFETY: plain call.
        match unsafe { GetLastError() } {
            ERROR_MORE_DATA => Ok((n, true)),
            e => Err(e),
        }
    }

    /// Reads one whole message: `None` once the other side has gone, or the
    /// reader with it.
    fn read_message(pipe: &Pipe, event: &Event) -> io::Result<Option<Received>> {
        let mut chunk = vec![0u8; BUFFER as usize];
        let mut message = Vec::new();
        let mut too_big = false;
        loop {
            let mut o = event.overlapped();
            // SAFETY: the buffer and `o` outlive the operation, which
            // `finish` waits for.
            let started = unsafe {
                ReadFile(
                    pipe.0,
                    chunk.as_mut_ptr(),
                    chunk.len() as u32,
                    std::ptr::null_mut(),
                    &mut o,
                )
            };
            match finish(pipe, &mut o, started) {
                Ok((n, more)) => {
                    let n = n as usize;
                    if message.len() + n > MAX_MESSAGE {
                        too_big = true;
                        message = Vec::new();
                    } else if !too_big {
                        message.extend_from_slice(&chunk[..n]);
                    }
                    if !more {
                        return Ok(Some(if too_big {
                            Received::TooLarge
                        } else {
                            Received::Message(message)
                        }));
                    }
                }
                Err(ERROR_BROKEN_PIPE | ERROR_PIPE_NOT_CONNECTED | ERROR_OPERATION_ABORTED) => {
                    return Ok(None)
                }
                Err(e) => return Err(io::Error::from_raw_os_error(e as i32)),
            }
        }
    }

    fn write_message(pipe: &Pipe, event: &Event, msg: &[u8]) -> io::Result<()> {
        let mut o = event.overlapped();
        // SAFETY: the message and `o` outlive the operation.
        let started = unsafe {
            WriteFile(
                pipe.0,
                msg.as_ptr(),
                msg.len() as u32,
                std::ptr::null_mut(),
                &mut o,
            )
        };
        match finish(pipe, &mut o, started) {
            Ok((n, _)) if n as usize == msg.len() => Ok(()),
            Ok(_) => Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "part of a message",
            )),
            Err(e) => Err(io::Error::from_raw_os_error(e as i32)),
        }
    }

    /// The receiving half of a connection.
    pub struct Reader {
        rx: mpsc::Receiver<io::Result<Option<Received>>>,
        pipe: Arc<Pipe>,
    }

    /// The sending half of a connection.
    pub struct Writer {
        tx: std::sync::mpsc::Sender<(Vec<u8>, oneshot::Sender<io::Result<()>>)>,
    }

    impl Reader {
        /// The next message, or `None` once the other side has gone.
        pub async fn recv(&mut self) -> io::Result<Option<Received>> {
            match self.rx.recv().await {
                Some(r) => r,
                None => Ok(None),
            }
        }
    }

    impl Drop for Reader {
        fn drop(&mut self) {
            // Wake the reading thread, so that it lets the pipe go.
            // SAFETY: the handle is open while `self.pipe` holds it.
            unsafe { CancelIoEx(self.pipe.0, std::ptr::null()) };
        }
    }

    impl Writer {
        /// Sends one whole message.
        pub async fn send(&mut self, msg: &[u8]) -> io::Result<()> {
            if msg.len() > MAX_MESSAGE {
                return Err(too_large());
            }
            let (done, wait) = oneshot::channel();
            let gone = || io::Error::new(io::ErrorKind::BrokenPipe, "the pipe closed");
            self.tx.send((msg.to_vec(), done)).map_err(|_| gone())?;
            wait.await.map_err(|_| gone())?
        }
    }

    fn halves(pipe: Pipe) -> io::Result<(Reader, Writer)> {
        let pipe = Arc::new(pipe);
        let (read_event, write_event) = (Event::new()?, Event::new()?);
        let (rtx, rx) = mpsc::channel(4);
        let p = pipe.clone();
        std::thread::spawn(move || loop {
            let r = read_message(&p, &read_event);
            let end = !matches!(r, Ok(Some(_)));
            if rtx.blocking_send(r).is_err() || end {
                return;
            }
        });
        let (tx, wrx) = std::sync::mpsc::channel::<(Vec<u8>, oneshot::Sender<io::Result<()>>)>();
        let p = pipe.clone();
        std::thread::spawn(move || {
            while let Ok((msg, done)) = wrx.recv() {
                let r = write_message(&p, &write_event, &msg);
                let failed = r.is_err();
                let _ = done.send(r);
                if failed {
                    return;
                }
            }
        });
        Ok((Reader { rx, pipe }, Writer { tx }))
    }

    fn wide(path: &Path) -> Vec<u16> {
        OsStr::new(path).encode_wide().chain(Some(0)).collect()
    }

    fn open(path: &Path) -> io::Result<Pipe> {
        let name = wide(path);
        // SAFETY: `name` is a NUL-terminated wide string.
        let h = unsafe {
            CreateFileW(
                name.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED,
                std::ptr::null_mut(),
            )
        };
        if h == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        let pipe = Pipe(h);
        let mode = PIPE_READMODE_MESSAGE;
        // SAFETY: `h` is a pipe handle; `mode` outlives the call.
        if unsafe { SetNamedPipeHandleState(h, &mode, std::ptr::null(), std::ptr::null()) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(pipe)
    }

    pub async fn connect(path: &Path) -> io::Result<(Reader, Writer)> {
        let mut tries = 0;
        loop {
            match open(path) {
                Ok(pipe) => return halves(pipe),
                // The next instance is a moment away.
                Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) && tries < 20 => {
                    tries += 1;
                    tokio::time::sleep(std::time::Duration::from_millis(25)).await;
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// Whether a service answers on `path`.
    pub fn answers(path: &Path) -> bool {
        match open(path) {
            Ok(_) => true,
            Err(e) => e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32),
        }
    }

    /// A security descriptor that lets this process's user, and nobody
    /// else, open the pipe: an access list with that user's SID alone,
    /// protected from what the folder would add. Freed when dropped.
    struct OwnOnly(PSECURITY_DESCRIPTOR);

    // SAFETY: the descriptor is only read, by CreateNamedPipeW, once made.
    unsafe impl Send for OwnOnly {}
    unsafe impl Sync for OwnOnly {}

    impl Drop for OwnOnly {
        fn drop(&mut self) {
            // SAFETY: made by ConvertStringSecurityDescriptor..., which
            // says to free it so; nothing uses it after this.
            unsafe { LocalFree(self.0) };
        }
    }

    /// This process's user, as a string SID ("S-1-5-21-...").
    fn own_sid() -> io::Result<String> {
        let mut token: HANDLE = std::ptr::null_mut();
        // SAFETY: the pseudo-handle of this process; `token` is written.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let token = Pipe(token); // closed when done
        let mut len = 0u32;
        // SAFETY: asks the size only.
        unsafe { GetTokenInformation(token.0, TokenUser, std::ptr::null_mut(), 0, &mut len) };
        // u64s, so that the TOKEN_USER at its start is aligned
        let mut buf = vec![0u64; (len as usize).div_ceil(8).max(1)];
        // SAFETY: `buf` holds `len` bytes at least.
        if unsafe {
            GetTokenInformation(token.0, TokenUser, buf.as_mut_ptr().cast(), len, &mut len)
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the call filled a TOKEN_USER at the start of `buf`, whose
        // SID points within `buf`.
        let sid = unsafe { (*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid };
        let mut text: *mut u16 = std::ptr::null_mut();
        // SAFETY: `sid` is valid while `buf` is; `text` is written, and
        // freed below with LocalFree, as the call says.
        if unsafe { ConvertSidToStringSidW(sid, &mut text) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: a NUL-terminated wide string from the call.
        let out = unsafe {
            let n = (0..).take_while(|&i| *text.add(i) != 0).count();
            String::from_utf16_lossy(std::slice::from_raw_parts(text, n))
        };
        // SAFETY: allocated by ConvertSidToStringSidW.
        unsafe { LocalFree(text.cast()) };
        Ok(out)
    }

    fn own_only() -> io::Result<OwnOnly> {
        // D: the access list, P: protected from inheritance; GA, generic
        // all, to this user alone.
        let sddl: Vec<u16> = format!("D:P(A;;GA;;;{})", own_sid()?)
            .encode_utf16()
            .chain(Some(0))
            .collect();
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: `sddl` is NUL-terminated; `sd` is written.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(OwnOnly(sd))
    }

    fn instance(path: &Path, first: bool, own: &OwnOnly) -> io::Result<Pipe> {
        let name = wide(path);
        let mut open_mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED;
        if first {
            open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
        }
        // Only this user may open it (`interface.md`: "a named pipe in
        // message mode that only the person's account can open"). It does
        // not stop another account from taking the name while no daemon
        // runs (DEVIATIONS.md, Clients).
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: own.0,
            bInheritHandle: 0,
        };
        // SAFETY: `name` is a NUL-terminated wide string, and `sa` and the
        // descriptor it points at outlive the call.
        let h = unsafe {
            CreateNamedPipeW(
                name.as_ptr(),
                open_mode,
                PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_UNLIMITED_INSTANCES,
                BUFFER,
                BUFFER,
                0,
                &sa,
            )
        };
        if h == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        Ok(Pipe(h))
    }

    /// Waits on a thread of its own for a client to open `pipe`.
    fn wait_for_client(pipe: Pipe) -> io::Result<Pipe> {
        let event = Event::new()?;
        let mut o = event.overlapped();
        // SAFETY: `o` outlives the operation, which `finish` waits for.
        let started = unsafe { ConnectNamedPipe(pipe.0, &mut o) };
        if started == 0 && unsafe { GetLastError() } == ERROR_PIPE_CONNECTED {
            return Ok(pipe);
        }
        match finish(&pipe, &mut o, started) {
            Ok(_) => Ok(pipe),
            Err(e) => Err(io::Error::from_raw_os_error(e as i32)),
        }
    }

    /// A pipe has an instance per client, so one waits for the next.
    pub struct Listener {
        path: std::path::PathBuf,
        next: Option<Pipe>,
        own: OwnOnly,
    }

    impl Listener {
        pub fn bind(path: &Path) -> anyhow::Result<Listener> {
            let own =
                own_only().map_err(|e| anyhow::anyhow!("cannot say who may open the pipe: {e}"))?;
            let next = instance(path, true, &own).map_err(|e| {
                anyhow::anyhow!(
                    "a {} daemon may already be running: {e}",
                    cardinal_update::LINE
                )
            })?;
            Ok(Listener {
                path: path.to_owned(),
                next: Some(next),
                own,
            })
        }

        pub async fn accept(&mut self) -> io::Result<(Reader, Writer)> {
            let (r, w, _) = self.accept_peer().await?;
            Ok((r, w))
        }

        /// [`accept`](Self::accept), and the process of the client.
        pub async fn accept_peer(&mut self) -> io::Result<(Reader, Writer, Peer)> {
            let pipe = match self.next.take() {
                Some(p) => p,
                None => instance(&self.path, false, &self.own)?,
            };
            let (tx, rx) = oneshot::channel();
            // Not a blocking task of the runtime's: one that waits for a
            // client would keep the service from stopping.
            std::thread::spawn(move || {
                let _ = tx.send(wait_for_client(pipe));
            });
            let pipe = rx
                .await
                .map_err(|_| io::Error::other("the pipe's waiting thread ended"))??;
            self.next = Some(instance(&self.path, false, &self.own)?);
            let mut pid = 0u32;
            // SAFETY: a connected server end; `pid` is written.
            let known = unsafe { GetNamedPipeClientProcessId(pipe.0, &mut pid) } != 0;
            let peer = Peer {
                pid: (known && pid != 0).then_some(pid),
                uid: None,
            };
            let (r, w) = halves(pipe)?;
            Ok((r, w, peer))
        }
    }
}

/// How long after a connection could not be taken the next is asked for.
const ACCEPT_AGAIN: std::time::Duration = std::time::Duration::from_millis(100);

/// What a program of another login is told, `cardinal2` run with sudo
/// among them.
#[cfg(target_os = "linux")]
const ANOTHER_LOGIN: &str = "This Cardinal belongs to another login on this computer. Run this \
                             from that login, without sudo.";

/// How long a connection that is turned away has to ask something, so that
/// it is told why.
#[cfg(target_os = "linux")]
const TURNED_AWAY_WITHIN: std::time::Duration = std::time::Duration::from_secs(5);

/// Whether `peer` is of the login `user`. Root is another login, and one
/// the system does not name is not known to be this one.
///
/// This is a second lock behind the socket's mode, for a socket someone
/// opened wider, and it catches a slip with sudo before it does anything.
/// It does **not** keep an administrator of the computer out: root can
/// become this user, and can read what this user can.
#[cfg(target_os = "linux")]
fn is_of(peer: Peer, user: u32) -> bool {
    peer.uid == Some(user)
}

/// Answers the first thing a program of another login asks with why it is
/// not served, and ends the connection. The application interface's errors
/// have the same form and number as the control socket's.
#[cfg(target_os = "linux")]
async fn turn_away(mut r: Reader, mut w: Writer) {
    let asked = tokio::time::timeout(TURNED_AWAY_WITHIN, r.recv()).await;
    if let Ok(Ok(Some(_))) = asked {
        let why = crate::api::error_reply(crate::api::status::FAILED, ANOTHER_LOGIN);
        let _ = w.send(&why).await;
    }
}

/// Says in the log that a login was turned away: once for each, as a
/// program that is may try again and again.
#[cfg(target_os = "linux")]
fn log_turned_away(peer: Peer) {
    static SAID: std::sync::Mutex<std::collections::BTreeSet<Option<u32>>> =
        std::sync::Mutex::new(std::collections::BTreeSet::new());
    let first = SAID
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(peer.uid);
    if !first {
        return;
    }
    match peer.uid {
        Some(uid) => tracing::warn!("refused a local connection of another login, user id {uid}"),
        None => tracing::warn!("refused a local connection: the system does not say whose it is"),
    }
}

/// The next connection to `listener`, and who made it; on Linux, of this
/// service's own user, any other being turned away ([`is_of`]). One that
/// cannot be taken, as when this process may open no more files, waits:
/// the system says so again at once for as long as it lasts, so it is
/// asked only now and then.
pub async fn next_client(listener: &mut Listener) -> (Reader, Writer, Peer) {
    // SAFETY: geteuid cannot fail.
    #[cfg(target_os = "linux")]
    let me = unsafe { libc::geteuid() };
    loop {
        match listener.accept_peer().await {
            #[cfg(target_os = "linux")]
            Ok((r, w, peer)) if !is_of(peer, me) => {
                log_turned_away(peer);
                tokio::spawn(turn_away(r, w));
            }
            Ok(client) => return client,
            Err(e) => {
                tracing::debug!("cannot take a local connection: {e}");
                tokio::time::sleep(ACCEPT_AGAIN).await;
            }
        }
    }
}

#[cfg(unix)]
pub use imp::adopt;
pub use imp::{answers, connect, Listener, Reader, Writer};

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};

    /// `interface.md#the-local-interface`: on Unix the channel is a socket
    /// of mode 0600, whatever the umask would have given it, and a socket
    /// left behind by a service no longer running is replaced by one of
    /// that mode too.
    #[tokio::test]
    async fn the_socket_is_of_mode_0600() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("deeper").join("cardinal.sock");
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o7777;
        let listener = Listener::bind(&path).unwrap();
        let meta = std::fs::metadata(&path).unwrap();
        assert!(meta.file_type().is_socket());
        assert_eq!(mode(&path), 0o600);
        drop(listener);
        // what a service that stopped leaves, opened wide
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(!answers(&path));
        let _again = Listener::bind(&path).unwrap();
        assert_eq!(mode(&path), 0o600);
    }

    /// Only the login that runs the service is served. A test has one user
    /// to be: that one gets through, and of the others the decision itself
    /// is asked.
    #[tokio::test]
    #[cfg(target_os = "linux")]
    async fn only_the_services_own_user_is_served() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cardinal.sock");
        let mut listener = Listener::bind(&path).unwrap();
        let _mine = connect(&path).await.unwrap();
        let wait = std::time::Duration::from_secs(10);
        let (_, _, peer) = tokio::time::timeout(wait, next_client(&mut listener))
            .await
            .expect("this user's own is served");
        // SAFETY: geteuid cannot fail.
        let me = unsafe { libc::geteuid() };
        assert_eq!(peer.uid, Some(me));

        let of = |uid| Peer { pid: Some(1), uid };
        assert!(is_of(of(Some(1000)), 1000));
        assert!(!is_of(of(Some(1001)), 1000));
        assert!(!is_of(of(Some(0)), 1000), "root is another login");
        assert!(!is_of(of(None), 1000), "nobody knows whose it is");
        assert!(is_of(of(Some(0)), 0), "a service root runs serves root");
    }

    /// One turned away is told why, in words, and then the connection ends.
    #[tokio::test]
    #[cfg(target_os = "linux")]
    async fn one_of_another_login_is_told_so() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cardinal.sock");
        let mut listener = Listener::bind(&path).unwrap();
        let (mut r, mut w) = connect(&path).await.unwrap();
        let (sr, sw) = listener.accept().await.unwrap();
        let away = tokio::spawn(turn_away(sr, sw));
        w.send(b"anything at all").await.unwrap();
        let Ok(Some(Received::Message(m))) = r.recv().await else {
            panic!("no answer");
        };
        let said = cardinal_encoding::Record::decode(&m).unwrap();
        assert_eq!(said.uint(0).unwrap(), crate::api::status::FAILED);
        let why = said.get(1).and_then(cardinal_encoding::Value::as_text);
        assert_eq!(why, Some(ANOTHER_LOGIN));
        away.await.unwrap();
        assert!(!matches!(r.recv().await, Ok(Some(_))), "it ended");
    }
}
