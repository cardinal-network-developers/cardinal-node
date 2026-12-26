//! The device's key in the Secret Service of the desktop session
//! (freedesktop.org Secret Service API, over D-Bus through zbus): GNOME
//! Keyring, KWallet, KeePassXC and the like. One item in the default
//! collection, found by its attributes (`application` = `cardinal`,
//! `cardinal-secrets` = the note in the `secrets` file), its secret the
//! key's 32 bytes. The session is `plain`: the key crosses the session bus,
//! which only this user's processes reach, as it does for most programs
//! that use the keyring.
//!
//! Nothing here prompts. A keyring that is locked, or a session bus or
//! Secret Service that is not there, is a store that does not answer
//! ([`Unreached`]): a new store keeps its secrets as files and says so, and
//! one already kept under a key waits for the keyring to be unlocked.

use std::collections::HashMap;
use std::path::Path;
use std::time::Duration;

use cardinal_crypto::Zeroizing;
use zbus::zvariant::{OwnedObjectPath, OwnedValue, Value};
use zbus::{Connection, Proxy};

use crate::secrets::{Answer, Key, Platform, Unreached};

const DEST: &str = "org.freedesktop.secrets";
const PATH: &str = "/org/freedesktop/secrets";
const SERVICE: &str = "org.freedesktop.Secret.Service";
const COLLECTION: &str = "org.freedesktop.Secret.Collection";
const ITEM: &str = "org.freedesktop.Secret.Item";
const SESSION: &str = "org.freedesktop.Secret.Session";

/// The longest any one exchange with the Secret Service may take.
const PATIENCE: Duration = Duration::from_secs(10);

/// A secret as the API carries it: session, parameters, value, type.
type Secret = (OwnedObjectPath, Vec<u8>, Vec<u8>, String);

/// The Secret Service on the session bus, or on another (tests).
pub struct SecretService {
    address: Option<String>,
}

fn unreached(e: zbus::Error) -> Unreached {
    match e {
        zbus::Error::MethodError(name, _, _)
            if name.as_str() == "org.freedesktop.DBus.Error.ServiceUnknown" =>
        {
            Unreached("there is no Secret Service (desktop keyring) in this session".into())
        }
        e => Unreached(format!("the Secret Service: {e}")),
    }
}

fn root() -> OwnedObjectPath {
    OwnedObjectPath::try_from("/").expect("a path")
}

impl SecretService {
    /// The session's.
    pub fn session() -> SecretService {
        SecretService { address: None }
    }

    /// The one on the bus at `address`.
    pub fn at(address: &str) -> SecretService {
        SecretService {
            address: Some(address.to_owned()),
        }
    }

    async fn bus(&self) -> Result<Connection, Unreached> {
        let c = match &self.address {
            Some(a) => match zbus::connection::Builder::address(a.as_str()) {
                Ok(b) => b.build().await,
                Err(e) => Err(e),
            },
            None => Connection::session().await,
        };
        c.map_err(|e| Unreached(format!("there is no desktop session bus here ({e})")))
    }

    async fn proxy<'a>(
        bus: &Connection,
        path: &'a str,
        iface: &'a str,
    ) -> Result<Proxy<'a>, Unreached> {
        zbus::proxy::Builder::<Proxy>::new(bus)
            .destination(DEST)
            .and_then(|b| b.path(path))
            .and_then(|b| b.interface(iface))
            .map_err(unreached)?
            .cache_properties(zbus::proxy::CacheProperties::No)
            .build()
            .await
            .map_err(unreached)
    }

    /// A `plain` session.
    async fn open_session(svc: &Proxy<'_>) -> Result<OwnedObjectPath, Unreached> {
        let (_, session): (OwnedValue, OwnedObjectPath) = svc
            .call("OpenSession", &("plain", Value::from("")))
            .await
            .map_err(unreached)?;
        Ok(session)
    }

    async fn close_session(bus: &Connection, session: &OwnedObjectPath) {
        if let Ok(p) = Self::proxy(bus, session.as_str(), SESSION).await {
            let _: Result<(), _> = p.call("Close", &()).await;
        }
    }

    /// Unlocks `path` where that needs no prompt.
    async fn unlock(svc: &Proxy<'_>, path: &OwnedObjectPath) -> Result<(), Unreached> {
        let (done, prompt): (Vec<OwnedObjectPath>, OwnedObjectPath) = svc
            .call("Unlock", &(vec![path.clone()],))
            .await
            .map_err(unreached)?;
        if prompt != root() || !done.contains(path) {
            return Err(Unreached(
                "the desktop keyring is locked: sign in, or unlock it".into(),
            ));
        }
        Ok(())
    }

    async fn finding(&self, note: &str) -> Result<Option<Key>, Unreached> {
        let bus = self.bus().await?;
        let svc = Self::proxy(&bus, PATH, SERVICE).await?;
        let attributes = attributes(note);
        let (unlocked, locked): (Vec<OwnedObjectPath>, Vec<OwnedObjectPath>) = svc
            .call("SearchItems", &(attributes,))
            .await
            .map_err(unreached)?;
        let item = match (unlocked.first(), locked.first()) {
            (Some(i), _) => i.clone(),
            (None, Some(i)) => {
                Self::unlock(&svc, i).await?;
                i.clone()
            }
            (None, None) => return Ok(None),
        };
        let session = Self::open_session(&svc).await?;
        let item = Self::proxy(&bus, item.as_str(), ITEM).await?;
        let got: Result<Secret, _> = item.call("GetSecret", &(session.clone(),)).await;
        Self::close_session(&bus, &session).await;
        let value = Zeroizing::new(got.map_err(unreached)?.2);
        Ok(<[u8; 32]>::try_from(&value[..]).ok().map(Zeroizing::new))
    }

    /// The key of every item of Cardinal's in an unlocked keyring.
    async fn all(&self) -> Result<Vec<Key>, Unreached> {
        let bus = self.bus().await?;
        let svc = Self::proxy(&bus, PATH, SERVICE).await?;
        let ours = HashMap::from([("application", "cardinal")]);
        let (unlocked, _): (Vec<OwnedObjectPath>, Vec<OwnedObjectPath>) =
            svc.call("SearchItems", &(ours,)).await.map_err(unreached)?;
        let session = Self::open_session(&svc).await?;
        let mut keys = Vec::new();
        for item in unlocked {
            let item = Self::proxy(&bus, item.as_str(), ITEM).await?;
            let got: Result<Secret, _> = item.call("GetSecret", &(session.clone(),)).await;
            let Ok(secret) = got else { continue };
            let value = Zeroizing::new(secret.2);
            keys.extend(<[u8; 32]>::try_from(&value[..]).ok().map(Zeroizing::new));
        }
        Self::close_session(&bus, &session).await;
        Ok(keys)
    }

    async fn making(&self, home: &Path) -> Result<(Key, String), Unreached> {
        let bus = self.bus().await?;
        let svc = Self::proxy(&bus, PATH, SERVICE).await?;
        let collection: OwnedObjectPath = svc
            .call("ReadAlias", &("default",))
            .await
            .map_err(unreached)?;
        if collection == root() {
            return Err(Unreached(
                "the desktop keyring has no default collection".into(),
            ));
        }
        let c = Self::proxy(&bus, collection.as_str(), COLLECTION).await?;
        let locked: bool = c.get_property("Locked").await.map_err(unreached)?;
        if locked {
            Self::unlock(&svc, &collection).await?;
        }
        let key = crate::secrets::new_key();
        let note = hex::encode(cardinal_crypto::random_bytes::<16>());
        let label = format!(
            "Cardinal: the key of this device's secrets in {}",
            home.display()
        );
        let mut props: HashMap<&str, Value> = HashMap::new();
        props.insert("org.freedesktop.Secret.Item.Label", Value::from(label));
        props.insert(
            "org.freedesktop.Secret.Item.Attributes",
            Value::from(attributes(&note)),
        );
        let session = Self::open_session(&svc).await?;
        let value = Zeroizing::new(key.to_vec());
        let secret = (
            session.clone(),
            Vec::<u8>::new(),
            &value[..],
            "application/octet-stream",
        );
        let made: Result<(OwnedObjectPath, OwnedObjectPath), _> =
            c.call("CreateItem", &(props, secret, true)).await;
        Self::close_session(&bus, &session).await;
        let (item, prompt) = made.map_err(unreached)?;
        if item == root() || prompt != root() {
            return Err(Unreached(
                "the desktop keyring asks to be unlocked before it keeps a key".into(),
            ));
        }
        // kept, as far as it can be told: it gives it back
        match self.finding(&note).await? {
            Some(k) if *k == *key => Ok((key, note)),
            _ => Err(Unreached(
                "the Secret Service did not give back the key it was given".into(),
            )),
        }
    }
}

/// The attributes the item is found by.
fn attributes(note: &str) -> HashMap<&str, &str> {
    HashMap::from([("application", "cardinal"), ("cardinal-secrets", note)])
}

async fn in_time<T>(
    f: impl std::future::Future<Output = Result<T, Unreached>>,
) -> Result<T, Unreached> {
    match tokio::time::timeout(PATIENCE, f).await {
        Ok(r) => r,
        Err(_) => Err(Unreached("the Secret Service did not answer".into())),
    }
}

impl Platform for SecretService {
    fn tag(&self) -> &'static str {
        "secret-service"
    }
    fn name(&self) -> &'static str {
        "the Secret Service (the desktop keyring)"
    }
    fn new_key<'a>(&'a self, home: &'a Path) -> Answer<'a, (Key, String)> {
        Box::pin(in_time(self.making(home)))
    }
    fn find<'a>(&'a self, note: &'a str) -> Answer<'a, Option<Key>> {
        Box::pin(in_time(self.finding(note)))
    }
    fn every_key(&self) -> Answer<'_, Vec<Key>> {
        Box::pin(in_time(self.all()))
    }
}

/// Against a Secret Service of the test's own, on a bus of its own
/// (`dbus-daemon` with nothing to start and no other service): never the
/// desktop keyring of the machine the tests run on.
#[cfg(test)]
mod tests {
    use std::io::BufRead;
    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::secrets::{Choice, Secrets};

    /// A bus with nothing on it, its daemon stopped when dropped.
    struct Bus {
        child: std::process::Child,
        address: String,
        _dir: tempfile::TempDir,
    }

    impl Drop for Bus {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    fn private_bus() -> Option<Bus> {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("bus.conf");
        std::fs::write(
            &config,
            // the socket in /tmp: a path in the test's directory may be
            // longer than a socket's name can be
            "<!DOCTYPE busconfig PUBLIC \"-//freedesktop//DTD D-Bus Bus Configuration \
             1.0//EN\" \"http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd\">\n\
             <busconfig><type>session</type><listen>unix:dir=/tmp</listen>\
             <auth>EXTERNAL</auth><policy context=\"default\"><allow send_destination=\"*\"/>\
             <allow receive_sender=\"*\"/><allow own=\"*\"/></policy></busconfig>\n",
        )
        .unwrap();
        let mut child = match std::process::Command::new("dbus-daemon")
            .arg(format!("--config-file={}", config.display()))
            .args(["--nofork", "--print-address"])
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
        {
            Ok(c) => c,
            Err(e) => {
                assert!(
                    std::env::var("CARDINAL2_TEST_STRICT").as_deref() != Ok("1"),
                    "no dbus-daemon: {e}"
                );
                eprintln!("skipped: no dbus-daemon here ({e})");
                return None;
            }
        };
        let mut line = String::new();
        std::io::BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        if line.trim().is_empty() {
            let mut said = String::new();
            let _ = std::io::Read::read_to_string(&mut child.stderr.take().unwrap(), &mut said);
            let _ = child.wait();
            panic!("dbus-daemon gave no address: {said}");
        }
        Some(Bus {
            child,
            address: line.trim().to_owned(),
            _dir: dir,
        })
    }

    /// What the test's Secret Service holds.
    #[derive(Default)]
    struct Held {
        items: Vec<(HashMap<String, String>, String, Vec<u8>)>,
        locked: bool,
        sessions: u32,
        closed: u32,
    }

    type Shared = Arc<Mutex<Held>>;

    fn op(s: &str) -> OwnedObjectPath {
        OwnedObjectPath::try_from(s.to_owned()).unwrap()
    }

    const COLL: &str = "/org/freedesktop/secrets/collection/login";
    /// The one session, served from the start: an object served from inside
    /// a call would wait on the server that is answering it.
    const SESSION_AT: &str = "/org/freedesktop/secrets/session/1";
    /// The most items, each served from the start for the same reason.
    const ITEMS: usize = 4;

    struct FakeService(Shared);

    #[zbus::interface(name = "org.freedesktop.Secret.Service")]
    impl FakeService {
        async fn open_session(
            &self,
            algorithm: &str,
            _input: OwnedValue,
        ) -> zbus::fdo::Result<(OwnedValue, OwnedObjectPath)> {
            if algorithm != "plain" {
                return Err(zbus::fdo::Error::NotSupported(algorithm.into()));
            }
            self.0.lock().unwrap().sessions += 1;
            Ok((OwnedValue::from(0u32), op(SESSION_AT)))
        }

        async fn search_items(
            &self,
            attributes: HashMap<String, String>,
        ) -> (Vec<OwnedObjectPath>, Vec<OwnedObjectPath>) {
            let h = self.0.lock().unwrap();
            let found: Vec<OwnedObjectPath> = h
                .items
                .iter()
                .enumerate()
                .filter(|(_, (a, _, _))| attributes.iter().all(|(k, v)| a.get(k) == Some(v)))
                .map(|(i, _)| op(&format!("{COLL}/{i}")))
                .collect();
            match h.locked {
                true => (Vec::new(), found),
                false => (found, Vec::new()),
            }
        }

        async fn unlock(
            &self,
            objects: Vec<OwnedObjectPath>,
        ) -> (Vec<OwnedObjectPath>, OwnedObjectPath) {
            // as a keyring that asks its person: a prompt, never shown here
            match self.0.lock().unwrap().locked {
                true => (Vec::new(), op("/org/freedesktop/secrets/prompt/1")),
                false => (objects, op("/")),
            }
        }

        async fn read_alias(&self, name: &str) -> OwnedObjectPath {
            match name {
                "default" => op(COLL),
                _ => op("/"),
            }
        }
    }

    struct FakeSession(Shared);

    #[zbus::interface(name = "org.freedesktop.Secret.Session")]
    impl FakeSession {
        async fn close(&self) {
            self.0.lock().unwrap().closed += 1;
        }
    }

    struct FakeCollection(Shared);

    #[zbus::interface(name = "org.freedesktop.Secret.Collection")]
    impl FakeCollection {
        async fn create_item(
            &self,
            properties: HashMap<String, OwnedValue>,
            secret: Secret,
            _replace: bool,
        ) -> zbus::fdo::Result<(OwnedObjectPath, OwnedObjectPath)> {
            if self.0.lock().unwrap().locked {
                return Ok((op("/"), op("/org/freedesktop/secrets/prompt/2")));
            }
            let label: String = properties
                .get("org.freedesktop.Secret.Item.Label")
                .and_then(|v| String::try_from(v.try_clone().ok()?).ok())
                .unwrap_or_default();
            let attributes: HashMap<String, String> = properties
                .get("org.freedesktop.Secret.Item.Attributes")
                .and_then(|v| HashMap::try_from(v.try_clone().ok()?).ok())
                .unwrap_or_default();
            let i = {
                let mut h = self.0.lock().unwrap();
                if h.items.len() == ITEMS {
                    return Err(zbus::fdo::Error::LimitsExceeded("full".into()));
                }
                h.items.push((attributes, label, secret.2));
                h.items.len() - 1
            };
            Ok((op(&format!("{COLL}/{i}")), op("/")))
        }

        #[zbus(property)]
        async fn locked(&self) -> bool {
            self.0.lock().unwrap().locked
        }
    }

    struct FakeItem(Shared, usize);

    #[zbus::interface(name = "org.freedesktop.Secret.Item")]
    impl FakeItem {
        async fn get_secret(&self, session: OwnedObjectPath) -> zbus::fdo::Result<Secret> {
            let h = self.0.lock().unwrap();
            let Some(item) = h.items.get(self.1) else {
                return Err(zbus::fdo::Error::UnknownObject("no such item".into()));
            };
            Ok((
                session,
                Vec::new(),
                item.2.clone(),
                "application/octet-stream".into(),
            ))
        }
    }

    /// The test's Secret Service on `bus`, until the connection goes.
    async fn serve(bus: &Bus, held: Shared) -> Connection {
        let mut b = zbus::connection::Builder::address(bus.address.as_str())
            .unwrap()
            .name(DEST)
            .unwrap()
            .serve_at(PATH, FakeService(held.clone()))
            .unwrap()
            .serve_at(COLL, FakeCollection(held.clone()))
            .unwrap()
            .serve_at(SESSION_AT, FakeSession(held.clone()))
            .unwrap();
        for i in 0..ITEMS {
            b = b
                .serve_at(format!("{COLL}/{i}"), FakeItem(held.clone(), i))
                .unwrap();
        }
        tokio::time::timeout(Duration::from_secs(20), b.build())
            .await
            .expect("the test's Secret Service is served in time")
            .unwrap()
    }

    /// D147: a key kept in the Secret Service is found again by its note,
    /// under the attributes and label said, and nothing else is found by
    /// another note; the sessions opened are closed.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_key_is_kept_and_found_again() {
        let Some(bus) = private_bus() else { return };
        let held = Shared::default();
        let _served = serve(&bus, held.clone()).await;
        let ss = SecretService::at(&bus.address);
        let home = Path::new("/somewhere/cardinal");
        let (key, note) = ss.new_key(home).await.unwrap();
        assert_eq!(note.len(), 32);
        assert_eq!(ss.find(&note).await.unwrap().as_deref(), Some(&*key));
        assert_eq!(ss.find("00ff").await.unwrap(), None);
        let h = held.lock().unwrap();
        assert_eq!(h.items.len(), 1);
        let (attributes, label, value) = &h.items[0];
        assert_eq!(attributes["application"], "cardinal");
        assert_eq!(attributes["cardinal-secrets"], note);
        assert!(label.contains("/somewhere/cardinal"), "{label}");
        assert_eq!(&value[..], &key[..]);
        assert_eq!(h.sessions, h.closed, "every session closed");
    }

    /// D147: a locked keyring is not asked to show a prompt: it is a store
    /// that does not answer yet, for a new key and for one kept; and a bus
    /// with no Secret Service on it is one too.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_locked_keyring_or_none_is_a_store_that_does_not_answer() {
        let Some(bus) = private_bus() else { return };
        let ss = SecretService::at(&bus.address);
        let Err(Unreached(why)) = ss.new_key(Path::new("/x")).await else {
            panic!("a key kept with no Secret Service");
        };
        assert!(why.contains("there is no Secret Service"), "{why}");
        let held = Shared::default();
        let _served = serve(&bus, held.clone()).await;
        let (_, note) = ss.new_key(Path::new("/x")).await.unwrap();
        held.lock().unwrap().locked = true;
        let Err(Unreached(why)) = ss.find(&note).await else {
            panic!("found in a locked keyring");
        };
        assert!(why.contains("locked"), "{why}");
        let Err(Unreached(why)) = ss.new_key(Path::new("/x")).await else {
            panic!("kept in a locked keyring");
        };
        assert!(why.contains("locked"), "{why}");
        assert_eq!(held.lock().unwrap().items.len(), 1);
        let ss = SecretService::at("unix:path=/nonexistent/cardinal-test/bus");
        let Err(Unreached(why)) = ss.find(&note).await else {
            panic!("a bus that is not there");
        };
        assert!(why.contains("no desktop session bus"), "{why}");
    }

    /// D147: a store's secrets moved under a key in the Secret Service open
    /// again from it, and a locked keyring is waited for.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn secrets_kept_in_the_secret_service_open_again() {
        let Some(bus) = private_bus() else { return };
        let held = Shared::default();
        let _served = serve(&bus, held.clone()).await;
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        std::fs::write(home.join("device.key"), b"{\"signing\":\"aa\"}").unwrap();
        let ss = || Secrets::with_platform(Arc::new(SecretService::at(&bus.address)));
        let s = ss().open(home, Choice::Platform).await.unwrap();
        assert!(s.under_a_key());
        let marker = std::fs::read_to_string(home.join("secrets")).unwrap();
        assert!(marker.starts_with("secret-service "), "{marker}");
        assert!(crate::secrets::is_wrapped(
            &std::fs::read(home.join("device.key")).unwrap()
        ));
        let again = ss().open(home, Choice::Platform).await.unwrap();
        assert_eq!(
            &again.read(&home.join("device.key")).unwrap()[..],
            b"{\"signing\":\"aa\"}"
        );
        held.lock().unwrap().locked = true;
        assert!(matches!(
            ss().open(home, Choice::Platform).await,
            Err(crate::secrets::Refused::Waiting(_))
        ));
    }
}
