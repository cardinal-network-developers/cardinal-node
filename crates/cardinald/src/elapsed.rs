//! The time things kept for a while are counted by: old versions, letters
//! nobody has collected, what was stored for someone it ended with.
//!
//! The system's clock can jump: a small computer without a battery for its
//! clock starts years behind and is set right once it is on a network, and
//! a clock may be set ahead by mistake. Counted by it, everything kept
//! would be past its time at once, and deleted. So this counts what this
//! device has really seen pass: from one look to the next, what the
//! system's clock says went by, and never more than a week, however far it
//! moved; nothing, where it went back. A device that was off for a month
//! counts a week of it, so things are kept longer there, and one opened
//! once a week counts all of it.
//!
//! A clock wrong for a moment, as before the network has set it, ends
//! nothing. After a step of more than a day, or back by a minute or more,
//! nothing ends ([`Elapsed::settled`]) until the clock has gone on without
//! another for half an hour; one before then counts again from before the
//! first, so a clock that was set right leaves nothing behind.
//!
//! A clock kept right by the network is set back a little now and then, by
//! milliseconds or a second. That is no step: the count stands still until
//! the clock has passed where it was, and goes on. It counts from there and
//! not from where the clock was set back to, or a clock set back again and
//! again would count the same moments each time.
//!
//! It starts from the system's clock, so that what was noted by that before
//! there was this count goes on from where it was. Its times are for
//! comparing with each other, never for showing or sending.

use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::paths::write_private;

const DAY: u64 = 24 * 60 * 60 * 1000;
/// The most that counts between two looks, in milliseconds.
const MOST: u64 = 7 * DAY;
/// More than this between two looks is a step, which may be a mistake.
const STEP: u64 = DAY;
/// Less than this back is no step: the clock was only set right.
const BACK: u64 = 60 * 1000;
/// How long the clock goes on after a step before anything ends.
const STEADY: u64 = 30 * 60 * 1000;
/// How often the count is written down while it runs on, in milliseconds.
const WRITE_EVERY: u64 = 10 * 60 * 1000;

/// The count, and the system's clock when it was last looked at.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Count {
    /// What was counted, in milliseconds.
    counted: u64,
    /// What the system's clock said then, in milliseconds since 1970: the
    /// latest it said, where it was set back a little since.
    clock: u64,
    /// The last step, until the clock has gone on for a while.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    step: Option<Step>,
}

/// The count and the clock before the clock made a step, and what the clock
/// said after it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Step {
    counted: u64,
    clock: u64,
    to: u64,
}

impl Count {
    /// The count at a look when the system's clock says `clock`.
    fn at(self, clock: u64) -> Count {
        if clock >= self.clock && clock - self.clock <= STEP {
            return Count {
                counted: self.counted.saturating_add(clock - self.clock),
                clock,
                step: self.step.filter(|s| clock - s.to < STEADY),
            };
        }
        if clock < self.clock && self.clock - clock < BACK {
            return self;
        }
        let (counted, before) = self
            .step
            .map_or((self.counted, self.clock), |s| (s.counted, s.clock));
        let passed = clock.saturating_sub(before).min(MOST);
        Count {
            counted: counted.saturating_add(passed),
            clock,
            step: Some(Step {
                counted,
                clock: before,
                to: clock,
            }),
        }
    }
}

/// The time this device has seen pass.
pub struct Elapsed {
    path: PathBuf,
    /// The count now, and as it was last written.
    count: Mutex<(Count, Option<Count>)>,
}

impl Elapsed {
    /// Goes on from what is written at `path`, or starts now.
    pub fn load(path: PathBuf) -> Elapsed {
        let written: Option<Count> = std::fs::read(&path)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok());
        let clock = clock();
        let start = written.unwrap_or(Count {
            counted: clock,
            clock,
            step: None,
        });
        Elapsed {
            path,
            count: Mutex::new((start, written)),
        }
    }

    /// The count now, in milliseconds.
    pub fn now_ms(&self) -> u64 {
        self.look(clock())
    }

    /// As if `ms` more had passed.
    #[cfg(test)]
    pub(crate) fn pass(&self, ms: u64) {
        let mut count = self.count.lock().unwrap_or_else(|e| e.into_inner());
        count.0.counted += ms;
        count.1 = None;
    }

    /// The count now, in seconds.
    pub fn now_secs(&self) -> u64 {
        self.now_ms() / 1000
    }

    /// Whether what is kept for a while may end now: not soon after the
    /// clock made a step.
    pub fn settled(&self) -> bool {
        self.look(clock());
        let count = self.count.lock().unwrap_or_else(|e| e.into_inner());
        count.0.step.is_none()
    }

    /// As if the clock had just made a step.
    #[cfg(test)]
    pub(crate) fn stepped(&self) {
        let mut count = self.count.lock().unwrap_or_else(|e| e.into_inner());
        let Count { counted, clock, .. } = count.0;
        let to = clock;
        count.0.step = Some(Step { counted, clock, to });
    }

    /// As if it had then gone on for a while.
    #[cfg(test)]
    pub(crate) fn went_on(&self) {
        self.count.lock().unwrap_or_else(|e| e.into_inner()).0.step = None;
    }

    fn look(&self, clock: u64) -> u64 {
        let mut count = self.count.lock().unwrap_or_else(|e| e.into_inner());
        let (now, written) = &mut *count;
        *now = now.at(clock);
        // Far back is written at once too: from here on it is counted from
        // where it is. A little back changes nothing, and writes nothing.
        let due = written.is_none_or(|w| now.clock.abs_diff(w.clock) >= WRITE_EVERY);
        if due {
            let bytes = serde_json::to_vec(now).unwrap_or_default();
            match write_private(&self.path, &bytes, 0o600) {
                Ok(()) => *written = Some(*now),
                Err(e) => tracing::debug!("cannot save {}: {e}", self.path.display()),
            }
        }
        now.counted
    }
}

/// The system's clock, in milliseconds since 1970.
fn clock() -> u64 {
    let since = SystemTime::now().duration_since(UNIX_EPOCH);
    since.map_or(0, |t| t.as_millis() as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOUR: u64 = 60 * 60 * 1000;
    const YEAR: u64 = 365 * DAY;

    fn started(dir: &std::path::Path, counted: u64, clock: u64) -> Elapsed {
        let path = dir.join("elapsed.json");
        // as a version before steps wrote it
        std::fs::write(
            &path,
            format!("{{\"counted\":{counted},\"clock\":{clock}}}"),
        )
        .unwrap();
        Elapsed::load(path)
    }

    fn steady(e: &Elapsed) -> bool {
        e.count.lock().unwrap().0.step.is_none()
    }

    /// Hour by hour it is the system's clock; a jump of years counts a
    /// week, one back counts nothing, and after either it goes on as
    /// before, over a restart too.
    #[test]
    fn a_clock_that_jumps_counts_a_week_at_most() {
        let dir = tempfile::tempdir().unwrap();
        let start = 1_000 * HOUR;
        let e = started(dir.path(), start, start);
        assert_eq!(e.look(start + HOUR), start + HOUR);
        assert_eq!(e.look(start + 2 * HOUR), start + 2 * HOUR);
        assert!(steady(&e));
        // set to years later
        let right = start + 20 * YEAR;
        let week = start + 2 * HOUR + MOST;
        assert_eq!(e.look(right), week);
        assert!(!steady(&e));
        assert_eq!(e.look(right + HOUR), week + HOUR);
        assert!(steady(&e));
        // and back again
        assert_eq!(e.look(start), week + HOUR);
        assert!(!steady(&e));
        drop(e);
        // which is remembered
        let e = Elapsed::load(dir.path().join("elapsed.json"));
        assert!(!steady(&e));
        assert_eq!(e.look(start + HOUR), week + 2 * HOUR);
        assert!(steady(&e));
        drop(e);
        // off for a month, and then a week at a time
        let e = Elapsed::load(dir.path().join("elapsed.json"));
        let month = start + 30 * DAY;
        let two = week + 2 * HOUR + MOST;
        assert_eq!(e.look(month), two);
        e.look(month + STEADY);
        assert_eq!(e.look(month + 7 * DAY), two + 7 * DAY);
    }

    /// A clock that is wrong when the device starts, behind or ahead, and is
    /// set right soon, counts what really passed.
    #[test]
    fn a_clock_set_right_soon_leaves_nothing_behind() {
        let start = 1_000 * DAY;
        for wrong in [5 * DAY, start + 20 * YEAR] {
            let dir = tempfile::tempdir().unwrap();
            let e = started(dir.path(), start, start);
            e.look(wrong);
            e.look(wrong + STEADY / 2);
            let right = start + 3 * HOUR;
            assert_eq!(e.look(right), right, "{wrong}");
            assert!(!steady(&e));
            e.look(right + STEADY - 1);
            assert!(!steady(&e));
            assert_eq!(e.look(right + STEADY), right + STEADY);
            assert!(steady(&e));
        }
    }

    /// A clock set back a little is not one that jumped: it stays settled,
    /// nothing is written, and the count goes on once the clock has passed
    /// where it was.
    #[test]
    fn a_clock_set_back_a_little_stays_settled() {
        let dir = tempfile::tempdir().unwrap();
        let start = 1_000 * HOUR;
        let e = started(dir.path(), start, start);
        assert_eq!(e.look(start + HOUR), start + HOUR);
        let path = dir.path().join("elapsed.json");
        let written = std::fs::read(&path).unwrap();
        for back in [10, 1000, BACK - 1] {
            assert_eq!(e.look(start + HOUR - back), start + HOUR, "{back}");
            assert!(steady(&e), "{back}");
        }
        assert_eq!(std::fs::read(&path).unwrap(), written);
        assert_eq!(e.look(start + HOUR + 5), start + HOUR + 5);
        // and it is written again when it is due, counted from there
        let later = start + HOUR + WRITE_EVERY;
        assert_eq!(e.look(later), later);
        drop(e);
        // a device started again while its clock is a little behind
        let e = Elapsed::load(path);
        assert_eq!(e.look(later - 10), later);
        assert!(steady(&e));
    }

    /// Set back again and again, it never counts more than really passed,
    /// but for how far ahead the clock is just then. Each time round, the
    /// clock goes on by a second, and is then set back: a clock that runs a
    /// little fast or very fast, one that stands still, and one set back by
    /// mistake.
    #[test]
    fn a_clock_set_back_often_counts_no_more_than_passed() {
        let start = 1_000 * HOUR;
        for (passes, back) in [(990, 10), (100, 900), (0, 1000), (1000, 1500)] {
            let dir = tempfile::tempdir().unwrap();
            let e = started(dir.path(), start, start);
            let (mut clock, mut passed) = (start, 0);
            for _ in 0..5_000 {
                clock += 1000;
                passed += passes;
                let ahead = 1000 - passes;
                assert!(e.look(clock) <= start + passed + ahead, "{back}");
                clock -= back;
                assert!(e.look(clock) <= start + passed + ahead, "{back}");
            }
            if back < 1000 {
                // and no less
                assert!(steady(&e), "{back}");
                assert!(e.look(clock) >= start + passed, "{back}");
            }
        }
    }

    /// A minute back or more is a step, as before.
    #[test]
    fn a_clock_a_minute_back_has_jumped() {
        let dir = tempfile::tempdir().unwrap();
        let start = 1_000 * HOUR;
        let e = started(dir.path(), start, start);
        assert_eq!(e.look(start - BACK), start);
        assert!(!steady(&e));
        let on = start - BACK + STEADY;
        assert_eq!(e.look(on - 1), start + STEADY - 1);
        assert!(!steady(&e));
        assert_eq!(e.look(on), start + STEADY);
        assert!(steady(&e));
    }

    /// While nothing ends after a step, a clock set back a little neither
    /// ends that wait nor begins it again.
    #[test]
    fn a_little_back_leaves_the_wait_after_a_step() {
        let dir = tempfile::tempdir().unwrap();
        let start = 1_000 * HOUR;
        let e = started(dir.path(), start, start);
        let to = start + 20 * YEAR;
        e.look(to);
        e.look(to + STEADY - 5);
        for back in [6, 1000, BACK - 1] {
            e.look(to + STEADY - 5 - back);
            assert!(!steady(&e), "{back}");
        }
        e.look(to + STEADY - 1);
        assert!(!steady(&e));
        e.look(to + STEADY);
        assert!(steady(&e));
    }

    /// With nothing written it starts from the system's clock, by which
    /// what is there already was noted.
    #[test]
    fn it_starts_from_the_systems_clock() {
        let dir = tempfile::tempdir().unwrap();
        let before = clock();
        let e = Elapsed::load(dir.path().join("elapsed.json"));
        assert!(e.now_ms() >= before);
        assert!(dir.path().join("elapsed.json").exists());
    }
}
