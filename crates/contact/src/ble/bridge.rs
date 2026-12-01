//! A radio another program drives, over a Unix socket: on Android the app,
//! whose Kotlin has the Bluetooth APIs, while this service is a program of
//! its own that cannot reach them.
//!
//! The service listens on the socket, which only its own user may open
//! (mode 0600, and each connection's peer is checked to be of the same
//! user). The messages are records, declared with the local interface's
//! (`cardinal-interface`, `BRIDGE_SAYS` and `BRIDGE_ASKS`) and exported with
//! them; the socket is a stream, so each goes with its length before it,
//! four bytes, most significant first, at most
//! [`MAX_BRIDGE_MESSAGE`].
//!
//! The app opens one **control** connection, whose first message is
//! `control` with the version it speaks, [`BRIDGE_VERSION`]. The service
//! answers `accepted`, and then each says what it has to, or `refused`, with
//! its own version and why, and ends the connection: the two are of one
//! build, and neither works with another's. The app then says the radio's
//! `state`, first and at each change, and answers what it is asked. One
//! connection more is made for each **channel**, whose first message,
//! `channel` (one `connect` asked for) or `incoming` (one another device
//! opened), says which, after which the bytes are the channel's.
//!
//! What is not one of these messages is never passed over: a connection
//! that does not begin with one within five seconds ends, with `refused` in
//! answer; a control connection that says something else later ends too.
//! Why is said where Bluetooth's state is asked for ([`Radio::available`]),
//! until an app is accepted.

use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use cardinal_interface::{
    new, BridgeAccepted, BridgeAdvertise, BridgeAsks, BridgeConnect, BridgeListen, BridgeRefused,
    BridgeSays, BridgeScan, BridgeState, BridgeUnadvertise, BridgeUnlisten, BridgeUnscan,
    BRIDGE_VERSION, MAX_BRIDGE_MESSAGE,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{mpsc, oneshot};

use super::{BleAddr, BoxChannel, Keys, Listening, NotAvailable, Radio, RadioFuture, Sighting};

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

#[derive(Default)]
struct Shared {
    /// What is asked of the app, while it is connected.
    to_app: Option<mpsc::UnboundedSender<BridgeAsks>>,
    /// What the app last said of the radio.
    state: Option<Result<(), NotAvailable>>,
    /// Why no app is accepted, where one tried and was refused.
    refused: Option<String>,
    listening: Option<mpsc::Sender<(BleAddr, BoxChannel)>>,
    psm: Option<oneshot::Sender<io::Result<u16>>>,
    scanning: Option<mpsc::Sender<Sighting>>,
    connecting: HashMap<u64, oneshot::Sender<io::Result<BoxChannel>>>,
    /// Which control connection is the app's now: a later one replaces it.
    control: u64,
    /// What the app last said went wrong.
    failure: Option<String>,
}

/// A radio the app drives (see the module's documentation).
#[derive(Clone)]
pub struct BridgeRadio {
    shared: Arc<Mutex<Shared>>,
    /// Channels asked for, by number.
    next: Arc<AtomicU64>,
    path: PathBuf,
}

/// How long a connection may take to say what it is.
const FIRST_WITHIN: std::time::Duration = std::time::Duration::from_secs(5);

/// Whether the other end of `s` runs as `uid`.
fn same_user(s: &UnixStream, uid: u32) -> bool {
    s.peer_cred().is_ok_and(|c| c.uid() == uid)
}

/// A message with its length before it.
fn framed(message: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + message.len());
    out.extend_from_slice(&(message.len() as u32).to_be_bytes());
    out.extend_from_slice(message);
    out
}

/// Why a connection ended: the connection itself, or what it said.
enum Ended {
    Gone,
    Said(String),
}

impl From<io::Error> for Ended {
    fn from(_: io::Error) -> Ended {
        Ended::Gone
    }
}

/// The next message, and nothing after it: what follows may be a channel's
/// bytes. One that is not the app's to say is [`Ended::Said`], in words.
async fn next_message<R: AsyncRead + Unpin>(r: &mut R) -> Result<BridgeSays, Ended> {
    let n = r.read_u32().await? as usize;
    if n > MAX_BRIDGE_MESSAGE {
        return Err(Ended::Said(format!(
            "a message of {n} bytes, more than {MAX_BRIDGE_MESSAGE}"
        )));
    }
    let mut message = vec![0; n];
    r.read_exact(&mut message).await?;
    match BridgeSays::read(&message) {
        Ok(Some(m)) => Ok(m),
        Ok(None) => Err(Ended::Said("a message that is not the app's".into())),
        Err(e) => Err(Ended::Said(e.0)),
    }
}

/// Why an app is not worked with, in words for a person: what it said, for
/// whoever reads the log.
fn another_version(said: &str) -> String {
    format!(
        "the app that drives Bluetooth is of another version of Cardinal than its service ({said}): \
         update Cardinal, or restart it"
    )
}

impl BridgeRadio {
    /// Listens at `path` for the app. Must be called within a runtime.
    pub fn bind(path: impl AsRef<Path>) -> io::Result<BridgeRadio> {
        let path = path.as_ref().to_path_buf();
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path)?;
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        // The socket is this process's user's: only they may use it.
        let uid = std::fs::metadata(&path)?.uid();
        let r = BridgeRadio {
            shared: Arc::default(),
            next: Arc::new(AtomicU64::new(1)),
            path,
        };
        let shared = r.shared.clone();
        tokio::spawn(async move {
            while let Ok((s, _)) = listener.accept().await {
                if !same_user(&s, uid) {
                    continue;
                }
                let shared = shared.clone();
                tokio::spawn(async move {
                    let _ = serve(shared, s).await;
                });
            }
        });
        Ok(r)
    }

    fn tell(&self, ask: BridgeAsks) -> io::Result<()> {
        let held = lock(&self.shared);
        let tx = held
            .to_app
            .as_ref()
            .ok_or_else(|| io::Error::other("the app's Bluetooth is not connected"))?;
        tx.send(ask)
            .map_err(|_| io::Error::other("the app's Bluetooth went away"))
    }

    fn told_on_drop(&self, ask: BridgeAsks) -> Box<dyn Send> {
        struct Tell(BridgeRadio, BridgeAsks);
        impl Drop for Tell {
            fn drop(&mut self) {
                let _ = self.0.tell(self.1.clone());
            }
        }
        Box::new(Tell(self.clone(), ask))
    }
}

/// Refuses the app at the other end of `s`, and says why wherever
/// Bluetooth's state is asked for while none is accepted.
async fn refuse(shared: &Mutex<Shared>, mut s: UnixStream, said: String) {
    let why = another_version(&said);
    {
        let mut held = lock(shared);
        if held.to_app.is_none() {
            held.refused = Some(why.clone());
        }
    }
    let version = BRIDGE_VERSION;
    let no = BridgeAsks::Refused(new!(BridgeRefused { version, why }));
    // Said to an app that may read none of it.
    let _ = s.write_all(&framed(&no.message())).await;
    let _ = s.shutdown().await;
}

async fn serve(shared: Arc<Mutex<Shared>>, mut s: UnixStream) -> io::Result<()> {
    let first = match tokio::time::timeout(FIRST_WITHIN, next_message(&mut s)).await {
        Ok(Ok(m)) => m,
        Ok(Err(Ended::Gone)) => return Ok(()),
        Ok(Err(Ended::Said(said))) => {
            refuse(&shared, s, said).await;
            return Ok(());
        }
        Err(_) => {
            refuse(&shared, s, "it did not say what it is".into()).await;
            return Ok(());
        }
    };
    match first {
        BridgeSays::Control(c) if c.version == BRIDGE_VERSION => {}
        BridgeSays::Control(c) => {
            let said = format!("its bridge is version {}, not {BRIDGE_VERSION}", c.version);
            refuse(&shared, s, said).await;
            return Ok(());
        }
        BridgeSays::Channel(c) => {
            let tx = lock(&shared).connecting.remove(&c.id);
            if let Some(tx) = tx {
                let _ = tx.send(Ok(Box::new(s)));
            }
            return Ok(());
        }
        BridgeSays::Incoming(i) => {
            let from = BleAddr {
                bytes: i.addr,
                random: i.random,
            };
            let tx = lock(&shared).listening.clone();
            if let Some(tx) = tx {
                let _ = tx.send((from, Box::new(s))).await;
            }
            return Ok(());
        }
        other => {
            let said = format!("a connection beginning with {}", other.kind().name);
            refuse(&shared, s, said).await;
            return Ok(());
        }
    }
    let (tx, mut rx) = mpsc::unbounded_channel::<BridgeAsks>();
    let version = BRIDGE_VERSION;
    let _ = tx.send(BridgeAsks::Accepted(new!(BridgeAccepted { version })));
    let me = {
        let mut held = lock(&shared);
        held.control += 1;
        held.to_app = Some(tx);
        held.refused = None;
        held.state = None;
        held.control
    };
    let (r, mut w) = s.into_split();
    let writer = tokio::spawn(async move {
        while let Some(ask) = rx.recv().await {
            if w.write_all(&framed(&ask.message())).await.is_err() {
                break;
            }
        }
    });
    let mut r = BufReader::new(r);
    let ended = loop {
        match next_message(&mut r).await {
            Ok(said) => {
                if let Err(e) = on_said(&shared, me, said) {
                    break Ended::Said(e);
                }
            }
            Err(e) => break e,
        }
    };
    writer.abort();
    let mut held = lock(&shared);
    if held.control != me {
        // Another took its place.
        return Ok(());
    }
    held.to_app = None;
    held.state = Some(Err(NotAvailable::Why(
        "the app's Bluetooth went away".into(),
    )));
    if let Ended::Said(said) = ended {
        held.refused = Some(another_version(&said));
    }
    // What was under way ends with it.
    held.listening = None;
    held.scanning = None;
    held.psm = None;
    held.connecting.clear();
    Ok(())
}

/// What the app said on its control connection `me`, acted on; or why it is
/// not a thing to say there.
fn on_said(shared: &Mutex<Shared>, me: u64, said: BridgeSays) -> Result<(), String> {
    let mut held = lock(shared);
    if held.control != me {
        // Another took its place: what this one says no longer counts.
        return Ok(());
    }
    match said {
        BridgeSays::Control(_) | BridgeSays::Channel(_) | BridgeSays::Incoming(_) => {
            return Err(format!("{} once it was under way", said.kind().name));
        }
        BridgeSays::State(BridgeState { extended, why_not }) => {
            held.state = Some(match why_not {
                None if extended => Ok(()),
                None => Err(NotAvailable::TooOld),
                Some(why) => Err(NotAvailable::Why(why)),
            });
        }
        BridgeSays::Listening(l) => {
            let psm = u16::try_from(l.psm).ok().filter(|p| *p > 0);
            let psm = psm.ok_or_else(|| format!("{} is no PSM", l.psm))?;
            if let Some(tx) = held.psm.take() {
                let _ = tx.send(Ok(psm));
            }
        }
        BridgeSays::ListenFailed(f) => {
            if let Some(tx) = held.psm.take() {
                let _ = tx.send(Err(io::Error::other(f.why)));
            }
        }
        BridgeSays::Seen(seen) => {
            let addr = BleAddr {
                bytes: seen.addr,
                random: seen.random,
            };
            if let Some(tx) = &held.scanning {
                let data = seen.data.to_vec();
                let _ = tx.try_send(Sighting { addr, data });
            }
        }
        BridgeSays::ScanFailed(f) => {
            held.failure = Some(format!("scanning failed: {}", f.why));
            // The scan ends; the service starts again and says why.
            held.scanning = None;
        }
        BridgeSays::AdvertiseFailed(f) => {
            held.failure = Some(format!("advertising failed: {}", f.why));
        }
        BridgeSays::ConnectFailed(f) => {
            if let Some(tx) = held.connecting.remove(&f.id) {
                let _ = tx.send(Err(io::Error::other(f.why)));
            }
        }
    }
    Ok(())
}

impl Radio for BridgeRadio {
    fn describe(&self) -> String {
        format!("the app's Bluetooth, through {}", self.path.display())
    }

    fn failure(&self) -> Option<String> {
        lock(&self.shared).failure.clone()
    }

    fn available(&self) -> RadioFuture<'_, Result<(), NotAvailable>> {
        Box::pin(async move {
            let held = lock(&self.shared);
            Ok(match (&held.to_app, &held.refused, &held.state) {
                (None, Some(why), _) => Err(why.clone().into()),
                (None, None, _) => Err("the app's Bluetooth is not connected".to_owned().into()),
                (_, _, Some(s)) => s.clone(),
                (_, _, None) => Err("the app has not said whether Bluetooth is on"
                    .to_owned()
                    .into()),
            })
        })
    }

    fn listen(&self) -> RadioFuture<'_, Listening> {
        Box::pin(async move {
            let (tx, rx) = oneshot::channel();
            let (in_tx, in_rx) = mpsc::channel(16);
            {
                let mut held = lock(&self.shared);
                held.psm = Some(tx);
                held.listening = Some(in_tx);
            }
            self.tell(BridgeAsks::Listen(BridgeListen {}))?;
            let psm = tokio::time::timeout(std::time::Duration::from_secs(10), rx)
                .await
                .map_err(|_| io::Error::other("the app did not say which PSM"))?
                .map_err(|_| io::Error::other("the app's Bluetooth went away"))??;
            Ok(Listening {
                psm,
                incoming: in_rx,
                guard: self.told_on_drop(BridgeAsks::Unlisten(BridgeUnlisten {})),
            })
        })
    }

    fn advertise(&self, keys: &Keys, psm: u16) -> RadioFuture<'_, Box<dyn Send>> {
        let data = keys.advert(psm).encode();
        Box::pin(async move {
            self.tell(BridgeAsks::Advertise(new!(BridgeAdvertise {
                data: data.into()
            })))?;
            Ok(self.told_on_drop(BridgeAsks::Unadvertise(BridgeUnadvertise {})))
        })
    }

    fn scan(&self) -> RadioFuture<'_, mpsc::Receiver<Sighting>> {
        Box::pin(async move {
            let (tx, rx) = mpsc::channel(64);
            // Only the shared state holds the sender, so that the scan ends
            // when the app says it failed.
            let weak = tx.downgrade();
            lock(&self.shared).scanning = Some(tx);
            self.tell(BridgeAsks::Scan(BridgeScan {}))?;
            let me = self.clone();
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                    match weak.upgrade() {
                        None => break,
                        Some(t) if t.is_closed() => {
                            let _ = me.tell(BridgeAsks::Unscan(BridgeUnscan {}));
                            break;
                        }
                        Some(_) => {}
                    }
                }
            });
            Ok(rx)
        })
    }

    fn connect(&self, to: BleAddr, psm: u16) -> RadioFuture<'_, BoxChannel> {
        Box::pin(async move {
            let id = self.next.fetch_add(1, Ordering::Relaxed);
            let (tx, rx) = oneshot::channel();
            lock(&self.shared).connecting.insert(id, tx);
            // However this ends, given up on included, nothing waits for it.
            struct Forget(Arc<Mutex<Shared>>, u64);
            impl Drop for Forget {
                fn drop(&mut self) {
                    lock(&self.0).connecting.remove(&self.1);
                }
            }
            let _forget = Forget(self.shared.clone(), id);
            self.tell(BridgeAsks::Connect(new!(BridgeConnect {
                addr: to.bytes,
                id,
                psm: psm.into(),
                random: to.random,
            })))?;
            rx.await
                .map_err(|_| io::Error::other("the app's Bluetooth went away"))?
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ble::{Advert, TagType};
    use cardinal_interface::{
        BridgeChannel, BridgeConnectFailed, BridgeControl, BridgeIncoming, BridgeListening,
        BridgeScanFailed, BridgeSeen,
    };
    use std::time::Duration;

    fn control(version: u64) -> Vec<u8> {
        framed(&BridgeSays::Control(new!(BridgeControl { version })).message())
    }

    fn state(extended: bool, why_not: Option<&str>) -> Vec<u8> {
        let why_not = why_not.map(str::to_owned);
        framed(&BridgeSays::State(BridgeState { extended, why_not }).message())
    }

    /// What the service says next, as the app reads it.
    async fn asked<R: AsyncRead + Unpin>(r: &mut R) -> Option<BridgeAsks> {
        let n = r.read_u32().await.ok()? as usize;
        let mut b = vec![0; n];
        r.read_exact(&mut b).await.ok()?;
        Some(BridgeAsks::read(&b).unwrap().expect("the service's own"))
    }

    /// Runs `work` on a bridge of its own, with the path it listens at.
    async fn on_a_bridge<F: std::future::Future<Output = ()>>(
        work: impl FnOnce(BridgeRadio, PathBuf) -> F,
    ) {
        let dir = std::env::temp_dir().join(format!(
            "cardinal-bridge-{:x}",
            u64::from_be_bytes(cardinal_crypto::random_bytes())
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("b");
        work(BridgeRadio::bind(&path).unwrap(), path).await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// What the bridge says of itself once it says `want`, or at last.
    async fn until(
        b: &BridgeRadio,
        want: impl Fn(&Result<(), NotAvailable>) -> bool,
    ) -> Result<(), NotAvailable> {
        for _ in 0..100 {
            let a = b.available().await.unwrap();
            if want(&a) {
                return a;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        b.available().await.unwrap()
    }

    fn why(a: &Result<(), NotAvailable>) -> String {
        match a {
            Err(NotAvailable::Why(w)) => w.clone(),
            other => format!("{other:?}"),
        }
    }

    /// The app, as a test plays it: a radio in memory behind the bridge.
    async fn app(path: PathBuf, radio: crate::ble::MemoryRadio) {
        let s = UnixStream::connect(&path).await.unwrap();
        let (mut r, mut w) = s.into_split();
        w.write_all(&control(BRIDGE_VERSION)).await.unwrap();
        let first = asked(&mut r).await;
        assert!(matches!(first, Some(BridgeAsks::Accepted(a)) if a.version == BRIDGE_VERSION));
        w.write_all(&state(true, None)).await.unwrap();
        let (out, mut out_rx) = mpsc::unbounded_channel::<BridgeSays>();
        tokio::spawn(async move {
            while let Some(m) = out_rx.recv().await {
                w.write_all(&framed(&m.message())).await.unwrap();
            }
        });
        let mut held: Vec<Box<dyn Send>> = Vec::new();
        while let Some(ask) = asked(&mut r).await {
            match ask {
                BridgeAsks::Listen(_) => {
                    let mut l = radio.listen().await.unwrap();
                    let psm = l.psm.into();
                    out.send(BridgeSays::Listening(new!(BridgeListening { psm })))
                        .unwrap();
                    // The task takes only the channels: the guard stays here.
                    held.push(std::mem::replace(&mut l.guard, Box::new(())));
                    let path = path.clone();
                    tokio::spawn(async move {
                        while let Some((from, mut ch)) = l.incoming.recv().await {
                            let mut s = UnixStream::connect(&path).await.unwrap();
                            let head = BridgeSays::Incoming(new!(BridgeIncoming {
                                addr: from.bytes,
                                random: from.random,
                            }));
                            s.write_all(&framed(&head.message())).await.unwrap();
                            tokio::spawn(async move {
                                let _ = tokio::io::copy_bidirectional(&mut s, &mut ch).await;
                            });
                        }
                    });
                }
                BridgeAsks::Advertise(a) => {
                    assert!(Advert::decode(&a.data).is_some());
                    held.push(radio.advertise_data(a.data.to_vec()));
                }
                BridgeAsks::Connect(c) => {
                    let to = BleAddr {
                        bytes: c.addr,
                        random: c.random,
                    };
                    let id = c.id;
                    match radio.connect(to, c.psm as u16).await {
                        Ok(mut ch) => {
                            let mut s = UnixStream::connect(&path).await.unwrap();
                            let head = BridgeSays::Channel(new!(BridgeChannel { id }));
                            s.write_all(&framed(&head.message())).await.unwrap();
                            tokio::spawn(async move {
                                let _ = tokio::io::copy_bidirectional(&mut s, &mut ch).await;
                            });
                        }
                        Err(e) => {
                            let why = e.to_string();
                            out.send(BridgeSays::ConnectFailed(new!(BridgeConnectFailed {
                                id,
                                why
                            })))
                            .unwrap()
                        }
                    }
                }
                BridgeAsks::Scan(_) => {
                    let mut seen = radio.scan().await.unwrap();
                    let out = out.clone();
                    tokio::spawn(async move {
                        while let Some(s) = seen.recv().await {
                            let m = BridgeSays::Seen(new!(BridgeSeen {
                                addr: s.addr.bytes,
                                data: s.data.into(),
                                random: s.addr.random,
                            }));
                            if out.send(m).is_err() {
                                break;
                            }
                        }
                    });
                }
                _ => {}
            }
        }
    }

    /// The bytes themselves, which the app's own tests hold its side to
    /// (`BluetoothTest.kt` in the Android client).
    #[test]
    fn the_messages_are_these_bytes() {
        let hex = |b: Vec<u8>| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        let addr = [0xC0, 1, 2, 3, 4, 5];
        assert_eq!(hex(control(1)), "000000051500080108");
        assert_eq!(hex(state(true, None)), "000000051500200108");
        assert_eq!(
            hex(state(false, Some("off"))),
            "0000000a1d00200100021b6f6666"
        );
        let seen = new!(BridgeSeen {
            addr,
            data: vec![9, 8].into(),
            random: true
        });
        assert_eq!(
            hex(BridgeSays::Seen(seen).message()),
            "2500380132c00102030405021209080308"
        );
        let connect = new!(BridgeConnect {
            addr,
            id: 7,
            psm: 128,
            random: true
        });
        assert_eq!(
            hex(BridgeAsks::Connect(connect).message()),
            "2d00c8020132c0010203040502380380080408"
        );
    }

    #[tokio::test]
    async fn only_an_explicit_control_connection_drives_the_radio() {
        on_a_bridge(|bridge, path| async move {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "only this user may connect");
            // A state with no control first is not the app.
            let mut s = UnixStream::connect(&path).await.unwrap();
            s.write_all(&state(true, None)).await.unwrap();
            assert!(matches!(
                asked(&mut s).await,
                Some(BridgeAsks::Refused(r)) if r.why.contains("beginning with state")
            ));
            assert!(bridge.available().await.unwrap().is_err());
            // A connection that says nothing is let go, told why.
            let mut quiet = UnixStream::connect(&path).await.unwrap();
            let ended =
                tokio::time::timeout(FIRST_WITHIN + Duration::from_secs(2), asked(&mut quiet))
                    .await;
            assert!(
                matches!(ended, Ok(Some(BridgeAsks::Refused(_)))),
                "{ended:?}"
            );
        })
        .await;
    }

    #[tokio::test]
    async fn an_app_of_another_version_is_refused_plainly() {
        on_a_bridge(|bridge, path| async move {
            let unlike: [(Vec<u8>, &str); 5] = [
                (
                    control(BRIDGE_VERSION + 1),
                    "its bridge is version 2, not 1",
                ),
                // The app of a release before the bridge was records.
                (b"{\"control\":true}\n".to_vec(), "a message of"),
                // Larger than any message, not one record, and not the app's.
                (vec![0xff; 64], "a message of"),
                (framed(b"{}"), "not one record"),
                (
                    framed(&BridgeAsks::Scan(BridgeScan {}).message()),
                    "not the app's",
                ),
            ];
            for (first, words) in unlike {
                let mut s = UnixStream::connect(&path).await.unwrap();
                s.write_all(&first).await.unwrap();
                let t = std::time::Instant::now();
                let no = asked(&mut s).await;
                assert!(
                    matches!(&no, Some(BridgeAsks::Refused(r))
                        if r.version == BRIDGE_VERSION && r.why.contains(words)),
                    "{words}: {no:?}"
                );
                // At once, and the connection ends.
                assert!(t.elapsed() < Duration::from_secs(2));
                assert!(asked(&mut s).await.is_none());
                // Said wherever Bluetooth's state is asked for.
                let a = until(&bridge, |a| why(a).contains(words)).await;
                assert!(why(&a).contains("another version"), "{a:?}");
                assert!(bridge.listen().await.is_err(), "nothing half works");
            }
            // One of this version is worked with after them, and nothing is said of them.
            let mut s = UnixStream::connect(&path).await.unwrap();
            s.write_all(&control(BRIDGE_VERSION)).await.unwrap();
            assert!(matches!(asked(&mut s).await, Some(BridgeAsks::Accepted(_))));
            s.write_all(&state(true, None)).await.unwrap();
            assert_eq!(until(&bridge, |a| a.is_ok()).await, Ok(()));
        })
        .await;
    }

    #[tokio::test]
    async fn what_is_not_a_message_ends_the_connection() {
        on_a_bridge(|bridge, path| async move {
            let cases: [(Vec<u8>, &str); 5] = [
                (framed(b"{\"op\":\"scan-failed\"}"), "not one record"),
                // A state with no `extended`, which is always sent.
                (framed(&[0x0d, 0, 0x20]), "extended"),
                (framed(&[0x0d, 0, 0xf8, 0x07]), "not the app's"),
                (control(BRIDGE_VERSION), "control once it was under way"),
                (
                    framed(&BridgeSays::Listening(new!(BridgeListening { psm: 70_000 })).message()),
                    "70000 is no PSM",
                ),
            ];
            for (bad, words) in cases {
                let mut s = UnixStream::connect(&path).await.unwrap();
                s.write_all(&control(BRIDGE_VERSION)).await.unwrap();
                assert!(matches!(asked(&mut s).await, Some(BridgeAsks::Accepted(_))));
                s.write_all(&state(true, None)).await.unwrap();
                assert_eq!(until(&bridge, |a| a.is_ok()).await, Ok(()));
                s.write_all(&bad).await.unwrap();
                assert!(
                    asked(&mut s).await.is_none(),
                    "{words}: the connection ends"
                );
                let a = until(&bridge, |a| a.is_err()).await;
                assert!(why(&a).contains(words), "{words}: {a:?}");
            }
        })
        .await;
    }

    #[tokio::test]
    async fn an_app_whose_bluetooth_is_too_old_says_so() {
        on_a_bridge(|bridge, path| async move {
            let mut app = UnixStream::connect(&path).await.unwrap();
            app.write_all(&control(BRIDGE_VERSION)).await.unwrap();
            app.write_all(&state(false, None)).await.unwrap();
            let a = until(&bridge, |a| *a == Err(NotAvailable::TooOld)).await;
            assert_eq!(a, Err(NotAvailable::TooOld));
            app.write_all(&state(false, Some("Bluetooth is off on this phone")))
                .await
                .unwrap();
            let a = until(&bridge, |a| *a != Err(NotAvailable::TooOld)).await;
            assert_eq!(why(&a), "Bluetooth is off on this phone");
            app.write_all(&state(true, None)).await.unwrap();
            assert_eq!(until(&bridge, |a| a.is_ok()).await, Ok(()));
        })
        .await;
    }

    #[tokio::test]
    async fn a_connect_given_up_on_is_forgotten() {
        on_a_bridge(|bridge, path| async move {
            // An app that takes the control connection and never answers.
            let mut app = UnixStream::connect(&path).await.unwrap();
            app.write_all(&control(BRIDGE_VERSION)).await.unwrap();
            app.write_all(&state(true, None)).await.unwrap();
            assert_eq!(until(&bridge, |a| a.is_ok()).await, Ok(()));
            let to = BleAddr::parse("C0:00:00:00:00:01", true).unwrap();
            let tried =
                tokio::time::timeout(Duration::from_millis(200), bridge.connect(to, 0x80)).await;
            assert!(tried.is_err(), "nobody answered");
            assert!(lock(&bridge.shared).connecting.is_empty());
            // A scan the app says failed ends, and says why.
            let mut seen = bridge.scan().await.unwrap();
            let why = "status 2".to_owned();
            let failed = BridgeSays::ScanFailed(new!(BridgeScanFailed { why }));
            app.write_all(&framed(&failed.message())).await.unwrap();
            assert!(seen.recv().await.is_none());
            assert_eq!(
                bridge.failure().as_deref(),
                Some("scanning failed: status 2")
            );
        })
        .await;
    }

    #[tokio::test]
    async fn a_bridged_radio_finds_listens_and_connects() {
        let dir = std::env::temp_dir().join(format!(
            "cardinal-bridge-{:x}",
            u64::from_be_bytes(cardinal_crypto::random_bytes())
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let ether = crate::ble::MemoryEther::new();
        let (near, far) = (ether.radio(), ether.radio());
        let path = dir.join("bluetooth.sock");
        let bridge = BridgeRadio::bind(&path).unwrap();
        assert!(bridge.available().await.unwrap().is_err(), "no app yet");
        tokio::spawn(app(path.clone(), near.clone()));
        assert_eq!(until(&bridge, |a| a.is_ok()).await, Ok(()));

        // Listening through the app: the far radio connects to it.
        let mut l = bridge.listen().await.unwrap();
        let keys = Keys {
            keys: vec![(TagType::Own, cardinal_crypto::Zeroizing::new([1; 32]))],
        };
        let _ad = bridge.advertise(&keys, l.psm).await.unwrap();
        let mut ch = far.connect(near.addr(), l.psm).await.unwrap();
        let (from, mut got) = l.incoming.recv().await.unwrap();
        assert_eq!(from, far.addr());
        ch.write_all(b"ping").await.unwrap();
        let mut b = [0u8; 4];
        got.read_exact(&mut b).await.unwrap();
        assert_eq!(&b, b"ping");

        // Scanning through the app sees the far radio, and connects to it.
        let mut fl = far.listen().await.unwrap();
        let fkeys = Keys {
            keys: vec![(TagType::Contacts, cardinal_crypto::Zeroizing::new([2; 32]))],
        };
        let _fad = far.advertise(&fkeys, fl.psm).await.unwrap();
        let mut seen = bridge.scan().await.unwrap();
        let s = loop {
            let s = seen.recv().await.unwrap();
            if s.addr == far.addr() {
                break s;
            }
        };
        let ad = Advert::decode(&s.data).unwrap();
        assert!(ad.has(&[2; 32]));
        let mut out = bridge.connect(s.addr, ad.psm).await.unwrap();
        let (_, mut back) = fl.incoming.recv().await.unwrap();
        back.write_all(b"pong").await.unwrap();
        out.read_exact(&mut b).await.unwrap();
        assert_eq!(&b, b"pong");
        // A PSM nobody listens on fails, as the app says.
        assert!(bridge.connect(far.addr(), 1).await.is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
