//! Local settings: the `[daemon]` table of `config.toml`, which is shared
//! with `cardinal-update` (it owns `[update]`; other tables are kept as
//! they are when saving). Everything a person's other devices need to know
//! lives in the account space instead; this holds only what is about this
//! one device.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::paths::write_private;

/// Default TCP port of the link endpoint.
pub const DEFAULT_PORT: u16 = 7172;

/// Default budget for on-demand retention: 2 GiB.
pub const DEFAULT_ON_DEMAND_BUDGET: u64 = 2 << 30;

/// Settings from the command line for this run only. They are never saved,
/// and last when the file is read again.
#[derive(Clone, Debug, Default)]
pub struct ThisRun {
    /// `--no-mount`.
    pub no_mount: bool,
    /// `--no-discovery`.
    pub no_discovery: bool,
    /// `--mdns-port`.
    pub mdns_port: Option<u16>,
    /// `--no-udp`.
    pub no_udp: bool,
    /// `--listen`: this run must have that port, or not run.
    pub listen_given: bool,
    /// The port this device had, when it was taken at start and the device
    /// moved to another.
    pub moved_from: Option<u16>,
    /// Addresses given for this device that still name the port it left,
    /// and cannot be made to follow it: a router's forward.
    pub left_behind: Vec<String>,
    /// This is a recovery helper's service, run inside a new device's for
    /// as long as a recovery through guardians is under way
    /// (`helper.rs`): no control socket, no mount, no discovery, no port
    /// mapping, no looking for releases.
    pub helper: bool,
    /// This is the service of a guardian's persona, run inside the
    /// guardian's device's for as long as the persona is not burned
    /// (`helper.rs`), with the same things left out.
    pub guardian_persona: bool,
}

impl ThisRun {
    /// Whether this is a persona's service run inside another's.
    pub fn inside(&self) -> bool {
        self.helper || self.guardian_persona
    }
}

/// Device settings.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    /// What this run was told on the command line.
    #[serde(skip)]
    pub this_run: ThisRun,
    /// This device's name, shown on the person's other devices.
    pub name: String,
    /// Where the link endpoint listens (TCP).
    pub listen: String,
    /// Do not listen on UDP. This replaced a `udp` setting that was false
    /// by default and written out by every save, so that setting is ignored.
    pub tcp_only: bool,
    /// Where the files space is mounted; `None` (written as `""`) to not
    /// mount.
    #[serde(with = "opt_path")]
    pub mount: Option<PathBuf>,
    /// `full` or `on-demand`.
    pub retention: String,
    /// The most bytes on-demand retention keeps of files not pinned.
    pub on_demand_budget: u64,
    /// How long deleted files and old versions are kept after they stop
    /// being current: a number of days, or `forever` (`cleanup.rs`).
    pub keep_old: String,
    /// For a space in particular (by its id in hex), how long its deleted
    /// nodes and old versions are kept, in place of `keep_old`: what
    /// `keep-old` with a `space` sets.
    pub keep_old_spaces: BTreeMap<String, String>,
    /// Addresses (`host:port`) of devices reached over the internet.
    pub peers: Vec<String>,
    /// Paths (inside the mount) kept local under on-demand retention.
    pub pins: Vec<String>,
    /// LAN discovery by multicast DNS.
    pub discovery: bool,
    /// Ask the router for a port, by PCP or NAT-PMP (`portmap.rs`).
    pub port_mapping: bool,
    /// The multicast DNS port (5353; tests use another).
    pub mdns_port: u16,
    /// This device is a host for its own identity (`host.rs`).
    pub host: bool,
    /// As a host of its own person, how many megabytes a day this device
    /// passes on for each contact who may reach them directly, both ways
    /// together: a video call takes about 450 an hour. Groups, and contacts
    /// reached through hosts only, have [`crate::hosting::RELAY_BYTES`].
    /// Read when the first of the day is passed on; a restart begins the
    /// day afresh.
    pub relay_mb_a_day: u64,
    /// What its person gave `cardinal2 host`, as they gave it: where a host
    /// name is among it, the host's endpoints are written again from it
    /// when what the name resolves to changes (`hosts.md#grants`, D142).
    pub host_given: Vec<String>,
    /// Bluetooth Low Energy (`bluetooth.rs`): `off`, `open` (while a window
    /// is) or `always`.
    pub bluetooth: String,
    /// How the secret files are kept (`secrets.rs`, D147): `platform`,
    /// under a key the platform keeps where it can, or `files`, as
    /// owner-only files. `CARDINAL2_SECRETS` overrides it.
    pub secrets: String,
    /// This device is set to start before anyone signs in: `cardinal
    /// install` sets it when the service it installs starts at boot, and
    /// the person sets or clears it with `cardinal2 starts-at-boot`. Such a
    /// device keeps its secrets as owner-only files, not under `platform`'s
    /// key (`secrets.rs`; D147, amended again 2026-12-09). A value that is
    /// not `true` or `false` is refused, as every setting here is.
    pub starts_at_boot: bool,
    /// Setting that turned lingering on for this login (`stays.rs`, D376),
    /// so clearing it turns it off again. Where it was on before, or
    /// somebody turned it on themselves, it is not this service's.
    pub turned_lingering_on: bool,
    /// Its person cleared `starts_at_boot` while their login goes on
    /// lingering, for something else: `cardinal2 install`, which an update
    /// may run, then leaves it cleared (D376).
    pub off_though_lingering: bool,
    /// The journal is started again on its own (`profiles.md#journal`,
    /// "Starting it again": when is the software's choice) once its log
    /// holds more than this many times the entries a fresh copy would
    /// write ...
    pub journal_replace_factor: u64,
    /// ... and at least this many entries ...
    pub journal_replace_min_entries: u64,
    /// ... at most once in this many days, by when the journal it replaces
    /// was started, and only while this device is plugged in
    /// (`conditions.rs`).
    pub journal_replace_every_days: u64,
}

impl Default for Config {
    fn default() -> Config {
        Config {
            name: default_name(),
            listen: format!("0.0.0.0:{DEFAULT_PORT}"),
            tcp_only: false,
            this_run: ThisRun::default(),
            mount: Some(crate::paths::default_mount()),
            retention: "full".into(),
            on_demand_budget: DEFAULT_ON_DEMAND_BUDGET,
            keep_old: "30 days".into(),
            keep_old_spaces: BTreeMap::new(),
            peers: Vec::new(),
            pins: Vec::new(),
            discovery: true,
            port_mapping: true,
            mdns_port: 5353,
            host: false,
            relay_mb_a_day: 5000,
            host_given: Vec::new(),
            bluetooth: "off".into(),
            secrets: "platform".into(),
            starts_at_boot: false,
            turned_lingering_on: false,
            off_though_lingering: false,
            journal_replace_factor: 4,
            journal_replace_min_entries: 1000,
            journal_replace_every_days: 30,
        }
    }
}

/// The machine's name, as a default device name: Linux keeps it in
/// /etc/hostname, Windows in COMPUTERNAME. The person can rename the device.
pub fn default_name() -> String {
    pick_name(
        std::fs::read_to_string("/etc/hostname").ok(),
        std::env::var("COMPUTERNAME").ok(),
    )
}

fn pick_name(hostname: Option<String>, computer_name: Option<String>) -> String {
    [hostname, computer_name]
        .into_iter()
        .flatten()
        .map(|s| s.trim().to_owned())
        .find(|s| !s.is_empty())
        .unwrap_or_else(|| "this device".into())
}

/// A name for the person, where they were not asked for one: the full name
/// their login has on this machine, or else the login itself, or else the
/// machine's name. Only a default: the person changes it with `me`.
pub fn default_person() -> String {
    let login = ["USER", "USERNAME", "LOGNAME"]
        .iter()
        .filter_map(|v| std::env::var(v).ok())
        .map(|s| s.trim().to_owned())
        .find(|s| !s.is_empty());
    let passwd = std::fs::read_to_string("/etc/passwd").ok();
    pick_person(login, passwd.as_deref()).unwrap_or_else(default_name)
}

fn pick_person(login: Option<String>, passwd: Option<&str>) -> Option<String> {
    let login = login?;
    // name:x:uid:gid:Full Name,room,phone:home:shell
    let full = passwd.and_then(|p| {
        p.lines()
            .map(|l| l.split(':').collect::<Vec<_>>())
            .find(|f| f.len() > 4 && f[0] == login)
            .map(|f| f[4].split(',').next().unwrap_or("").trim().to_owned())
    });
    Some(full.filter(|f| !f.is_empty()).unwrap_or(login))
}

mod opt_path {
    use serde::{Deserialize, Deserializer, Serializer};
    use std::path::PathBuf;

    pub fn serialize<S: Serializer>(p: &Option<PathBuf>, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(
            &p.as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_default(),
        )
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<PathBuf>, D::Error> {
        let s = String::deserialize(d)?;
        Ok(if s.is_empty() {
            None
        } else {
            Some(PathBuf::from(s))
        })
    }
}

fn read_table(path: &Path) -> anyhow::Result<toml::Table> {
    match std::fs::read_to_string(path) {
        Ok(t) => t
            .parse::<toml::Table>()
            .map_err(|e| anyhow::anyhow!("{} is not valid TOML: {e}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(toml::Table::new()),
        Err(e) => Err(e.into()),
    }
}

impl Config {
    /// Loads the settings, or the defaults if there are none.
    pub fn load(path: &Path) -> anyhow::Result<Config> {
        let t = read_table(path)?;
        let c: Config = match t.get("daemon") {
            Some(v) => v
                .clone()
                .try_into()
                .map_err(|e| anyhow::anyhow!("[daemon] in {} is not valid: {e}", path.display()))?,
            None => Config::default(),
        };
        // the device name travels (pairing, device nodes): one too long is
        // refused here rather than sent, and never cut (D181)
        let max = cardinal_encoding::MAX_NAME_BYTES;
        anyhow::ensure!(
            c.name.len() <= max,
            "the device name in [daemon] of {} is {} bytes; a name that travels is at most {max} \
             bytes of UTF-8. Shorten it there.",
            path.display(),
            c.name.len()
        );
        Ok(c)
    }

    /// Saves the settings into `[daemon]`, keeping the other tables and
    /// their comments.
    pub fn save(&self, path: &Path) -> anyhow::Result<()> {
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(e) => return Err(e.into()),
        };
        let mut doc: toml_edit::DocumentMut = text
            .parse()
            .map_err(|e| anyhow::anyhow!("{} is not valid TOML: {e}", path.display()))?;
        let mine: toml_edit::DocumentMut = toml::to_string(self)?.parse()?;
        let mut table = mine.as_table().clone();
        table.set_implicit(false);
        doc["daemon"] = toml_edit::Item::Table(table);
        if let Some(d) = path.parent() {
            std::fs::create_dir_all(d)?;
        }
        write_private(path, doc.to_string().as_bytes(), 0o600)?;
        Ok(())
    }

    /// Where to mount on this run, if at all.
    pub fn mount_here(&self) -> Option<&PathBuf> {
        self.mount.as_ref().filter(|_| !self.this_run.no_mount)
    }

    /// Whether to listen on UDP on this run.
    pub fn uses_udp(&self) -> bool {
        !self.tcp_only && !self.this_run.no_udp
    }

    /// Whether to look for devices on the local network on this run.
    pub fn discovers(&self) -> bool {
        self.discovery && !self.this_run.no_discovery
    }

    /// The multicast DNS port on this run.
    pub fn mdns(&self) -> u16 {
        self.this_run.mdns_port.unwrap_or(self.mdns_port)
    }

    /// How long old versions in `space` are kept: what was set for it, or
    /// else for the device (30 days where neither says anything this build
    /// reads).
    pub fn keep_for(&self, space: &[u8; 32]) -> crate::cleanup::Keep {
        use crate::cleanup::Keep;
        self.keep_old_spaces
            .get(&hex::encode(space))
            .and_then(|k| Keep::parse(k).ok())
            .or_else(|| Keep::parse(&self.keep_old).ok())
            .unwrap_or(Keep::Days(30))
    }

    /// Whether retention is on demand.
    pub fn on_demand(&self) -> bool {
        self.retention == "on-demand"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Linux names the machine in /etc/hostname, Windows in COMPUTERNAME;
    /// "this device" is the last resort, since it means nothing on the
    /// person's other devices.
    #[test]
    fn a_device_is_named_after_its_machine() {
        let s = |t: &str| Some(t.to_owned());
        assert_eq!(pick_name(s("laptop\n"), s("DESK")), "laptop");
        assert_eq!(pick_name(None, s("DESK")), "DESK");
        assert_eq!(pick_name(s(" \n"), s(" DESK ")), "DESK");
        assert_eq!(pick_name(None, s("")), "this device");
        assert_eq!(pick_name(None, None), "this device");
    }

    /// A person not asked for their name is given their login's full
    /// name, or the login, never the machine's name while there is one.
    #[test]
    fn a_person_is_named_after_their_login() {
        let passwd = "root:x:0:0:root:/root:/bin/sh\nana:x:1000:1000:Ana Lima,,,:/home/ana:/bin/sh\nbo:x:1001:1001::/home/bo:/bin/sh\n";
        let s = |t: &str| Some(t.to_owned());
        assert_eq!(pick_person(s("ana"), Some(passwd)), s("Ana Lima"));
        assert_eq!(pick_person(s("bo"), Some(passwd)), s("bo"));
        assert_eq!(pick_person(s("cy"), None), s("cy"));
        assert_eq!(pick_person(None, Some(passwd)), None);
    }

    /// Every install before UDP worked has this line, from a save.
    #[test]
    fn an_old_config_does_not_turn_udp_off() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, "[daemon]\nname = \"old\"\nudp = false\n").unwrap();
        let c = Config::load(&path).unwrap();
        assert_eq!(c.name, "old");
        assert!(c.uses_udp());
        c.save(&path).unwrap();
        let saved = std::fs::read_to_string(&path).unwrap();
        assert!(!saved.contains("udp = false"), "{saved}");
        assert!(Config::load(&path).unwrap().uses_udp());
    }

    /// D181: a device name travels, so one of more than 256 bytes in the
    /// settings is refused when they are read, with what to do, rather
    /// than sent for the other side to refuse.
    #[test]
    fn a_device_name_too_long_to_travel_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let long = "é".repeat(129);
        std::fs::write(&path, format!("[daemon]\nname = \"{long}\"\n")).unwrap();
        let e = Config::load(&path).unwrap_err().to_string();
        assert!(e.contains("258 bytes") && e.contains("256"), "{e}");
        std::fs::write(&path, format!("[daemon]\nname = \"{}\"\n", "é".repeat(128))).unwrap();
        assert!(Config::load(&path).is_ok());
    }
}
