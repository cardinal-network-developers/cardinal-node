//! Whether this device can help others now (`profiles.md#calls`): it helps
//! when it is plugged in and its network is not metered. Nothing else about
//! a device decides it: not what kind it is, nor whether it is always on.
//!
//! A client that knows better says so (`conditions` on the local
//! interface). Otherwise Linux reads its power supplies, and takes no
//! network to be metered. Android says nothing until its app does, since a
//! phone is usually on battery. Elsewhere a device helps until told not to.

use std::sync::Mutex;

/// What a client said.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Told {
    pub plugged_in: bool,
    pub metered: bool,
}

/// One field's word: its value, and the control connection a window said
/// it on, whose close lapses it; none for what the service told itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Word {
    value: bool,
    by: Option<u64>,
}

/// What was said, each field alone (D291): one never said keeps the
/// service's own reading, and each stands until the connection it was
/// said on closes, whatever another connection says of the other field.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Said {
    plugged_in: Option<Word>,
    metered: Option<Word>,
}

#[derive(Default)]
pub struct Conditions {
    told: Mutex<Said>,
    /// What the system said lately, and when: reading a battery can take a
    /// while, and the answer is asked for often.
    read: Mutex<Option<(std::time::Instant, Option<bool>)>>,
}

/// How long what the system said is good for.
const READ_FOR: std::time::Duration = std::time::Duration::from_secs(10);

impl Conditions {
    pub fn tell(&self, t: Told) {
        *self.told.lock().unwrap_or_else(|e| e.into_inner()) = Said {
            plugged_in: Some(Word {
                value: t.plugged_in,
                by: None,
            }),
            metered: Some(Word {
                value: t.metered,
                by: None,
            }),
        };
    }

    /// What a window said on its control connection `by`, either field
    /// alone (D291): the one left out keeps what was said of it, on this
    /// connection or another, or else the service's own reading. With
    /// neither, nothing changes.
    pub fn told_by(&self, plugged_in: Option<bool>, metered: Option<bool>, by: Option<u64>) {
        let mut told = self.told.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(value) = plugged_in {
            told.plugged_in = Some(Word { value, by });
        }
        if let Some(value) = metered {
            told.metered = Some(Word { value, by });
        }
    }

    /// The control connection `by` closed: what a window said on it lapses
    /// (D291), each field whose word was its; another connection's word
    /// stands. Returns whether anything did.
    pub fn lapse(&self, by: u64) -> bool {
        let mut guard = self.told.lock().unwrap_or_else(|e| e.into_inner());
        let told = &mut *guard;
        let mut lapsed = false;
        for w in [&mut told.plugged_in, &mut told.metered] {
            if w.is_some_and(|w| w.by == Some(by)) {
                *w = None;
                lapsed = true;
            }
        }
        lapsed
    }

    /// Whether it is plugged in, if known, and whether metered.
    pub fn now(&self) -> (Option<bool>, bool) {
        let said = *self.told.lock().unwrap_or_else(|e| e.into_inner());
        // the service's own reading of what was not said
        let metered = said.metered.is_some_and(|w| w.value);
        if let Some(p) = said.plugged_in {
            return (Some(p.value), metered);
        }
        let mut read = self.read.lock().unwrap_or_else(|e| e.into_inner());
        match *read {
            Some((at, plugged_in)) if at.elapsed() < READ_FOR => (plugged_in, metered),
            _ => {
                let plugged_in = plugged_in_here();
                *read = Some((std::time::Instant::now(), plugged_in));
                (plugged_in, metered)
            }
        }
    }

    /// Whether this device helps others: carries their calls.
    pub fn helps(&self) -> bool {
        let (plugged_in, metered) = self.now();
        plugged_in == Some(true) && !metered
    }

    /// What `conditions` answers.
    pub fn reply(&self) -> crate::api::ConditionsReply {
        let (plugged_in, metered) = self.now();
        crate::api::ConditionsReply {
            plugged_in,
            metered,
            helps: self.helps(),
        }
    }

    /// What `status` says of them.
    pub fn shown(&self) -> crate::api::ConditionsShown {
        let (plugged_in, metered) = self.now();
        crate::api::ConditionsShown {
            plugged_in,
            metered,
            helps: self.helps(),
        }
    }

    /// [`Conditions::shown`] as main had it, by name.
    #[cfg(any(test, debug_assertions, feature = "by-name"))]
    pub fn json(&self) -> serde_json::Value {
        let (plugged_in, metered) = self.now();
        serde_json::json!({
            "plugged_in": plugged_in,
            "metered": metered,
            "helps": self.helps(),
        })
    }
}

/// Where Linux lists what powers it. A test on a laptop must not depend on
/// whether it is plugged in, and says somewhere else.
#[cfg(target_os = "linux")]
fn plugged_in_here() -> Option<bool> {
    let dir = std::env::var_os("CARDINAL2_TEST_POWER_SUPPLIES").map_or_else(
        || "/sys/class/power_supply".into(),
        std::path::PathBuf::from,
    );
    plugged_in_from(&dir)
}

#[cfg(target_os = "android")]
fn plugged_in_here() -> Option<bool> {
    None
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn plugged_in_here() -> Option<bool> {
    Some(true)
}

/// From the kernel's power supplies: plugged in when any supply that is not
/// a battery is online, or a battery says it is charging or full. A machine
/// with no battery at all runs on mains.
#[cfg(any(target_os = "linux", test))]
fn plugged_in_from(dir: &std::path::Path) -> Option<bool> {
    let read = |p: std::path::PathBuf| {
        std::fs::read_to_string(p)
            .map(|s| s.trim().to_owned())
            .unwrap_or_default()
    };
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Some(true);
    };
    let mut battery = false;
    for e in entries.flatten() {
        let p = e.path();
        match read(p.join("type")).as_str() {
            "Battery" => {
                battery = true;
                if matches!(
                    read(p.join("status")).as_str(),
                    "Charging" | "Full" | "Not charging"
                ) {
                    return Some(true);
                }
            }
            _ => {
                if read(p.join("online")) == "1" {
                    return Some(true);
                }
            }
        }
    }
    Some(!battery)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn supply(dir: &std::path::Path, name: &str, files: &[(&str, &str)]) {
        let d = dir.join(name);
        std::fs::create_dir_all(&d).unwrap();
        for (f, v) in files {
            std::fs::write(d.join(f), format!("{v}\n")).unwrap();
        }
    }

    #[test]
    fn power_supplies_say_whether_plugged_in() {
        let none = tempfile::tempdir().unwrap();
        assert_eq!(plugged_in_from(none.path()), Some(true), "no battery");
        let nowhere = std::path::Path::new("/nothing/here");
        assert_eq!(plugged_in_from(nowhere), Some(true));
        let laptop = tempfile::tempdir().unwrap();
        supply(laptop.path(), "AC", &[("type", "Mains"), ("online", "0")]);
        supply(
            laptop.path(),
            "BAT0",
            &[("type", "Battery"), ("status", "Discharging")],
        );
        assert_eq!(plugged_in_from(laptop.path()), Some(false));
        supply(laptop.path(), "AC", &[("type", "Mains"), ("online", "1")]);
        assert_eq!(plugged_in_from(laptop.path()), Some(true));
        supply(laptop.path(), "AC", &[("type", "Mains"), ("online", "0")]);
        supply(laptop.path(), "usb-c", &[("type", "USB"), ("online", "1")]);
        assert_eq!(
            plugged_in_from(laptop.path()),
            Some(true),
            "charging over USB"
        );
        supply(laptop.path(), "usb-c", &[("type", "USB"), ("online", "0")]);
        supply(
            laptop.path(),
            "BAT0",
            &[("type", "Battery"), ("status", "Full")],
        );
        assert_eq!(plugged_in_from(laptop.path()), Some(true));
    }

    #[test]
    fn a_client_saying_so_decides() {
        let c = Conditions::default();
        c.tell(Told {
            plugged_in: true,
            metered: true,
        });
        assert!(!c.helps(), "metered");
        c.tell(Told {
            plugged_in: true,
            metered: false,
        });
        assert!(c.helps());
    }

    /// D291: a window may say either alone, the other kept as said
    /// before, or else as the service reads it, and what it said lapses as
    /// its connection closes.
    #[test]
    fn either_alone_and_lapsing_with_the_window() {
        let c = Conditions::default();
        let own = c.now();
        c.told_by(None, Some(true), Some(7));
        assert_eq!(c.now(), (own.0, true), "metered alone: power as read");
        assert!(!c.helps());
        c.told_by(Some(false), None, Some(7));
        assert_eq!(
            c.now(),
            (Some(false), true),
            "plugged in alone: metered kept"
        );
        c.told_by(None, Some(false), Some(7));
        assert_eq!(c.now(), (Some(false), false));
        c.told_by(None, None, Some(7));
        assert_eq!(c.now(), (Some(false), false), "neither changes nothing");
        assert!(!c.lapse(8), "another connection's close");
        assert_eq!(c.now(), (Some(false), false));
        assert!(c.lapse(7));
        assert_eq!(c.now(), own, "lapsed with its connection");
        // what the service told itself does not lapse
        c.tell(Told {
            plugged_in: true,
            metered: false,
        });
        assert!(!c.lapse(7));
        assert!(c.helps());
    }

    /// One connection's word on one field leaves what another said on the
    /// other: a window saying `metered` alone keeps a `plugged_in` a tray
    /// program said, and each word lapses with its own connection.
    #[test]
    fn each_connections_word_stands_alone() {
        let c = Conditions::default();
        let own = c.now();
        c.told_by(Some(true), None, Some(1));
        c.told_by(None, Some(false), Some(2));
        assert_eq!(c.now(), (Some(true), false), "both words kept");
        assert!(c.helps());
        c.told_by(None, Some(true), Some(2));
        assert_eq!(c.now(), (Some(true), true), "said again, same field");
        assert!(c.lapse(2));
        assert_eq!(c.now(), (Some(true), false), "metered lapsed alone");
        assert!(!c.lapse(2), "nothing more of that connection's");
        assert!(c.lapse(1));
        assert_eq!(c.now(), own, "plugged in lapsed with its own");
        // a word said again on another connection is that connection's
        c.told_by(None, Some(true), Some(3));
        c.told_by(None, Some(false), Some(4));
        assert!(!c.lapse(3), "its word was replaced");
        assert_eq!(c.now(), (own.0, false));
    }
}
