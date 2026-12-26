//! Days and hours where the reader is. A day is a number of days since 1970,
//! the same everywhere; a moment is milliseconds since then, and which day and
//! hour it is depends on the place, and on whether its clocks were changed.

use serde::{Deserialize, Serialize};

const MINUTE: i64 = 60_000;
const DAY: i64 = 86_400_000;
/// Between two looks at the clock for a change of it: no two are nearer.
const STEP: i64 = 7 * DAY;

/// How far a place is from UTC, in minutes, and from when on: its first is
/// from the beginning. None is UTC.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Zone(Vec<(i64, i32)>);

impl Zone {
    /// A place whose clocks are never changed.
    pub fn fixed(minutes: i32) -> Zone {
        Zone(vec![(i64::MIN, minutes)])
    }

    /// The place a device is in, by what it says of any moment: how many
    /// minutes from UTC it is there then. Asked from 1970 to ten years after
    /// `now`.
    pub fn of(now: i64, at: impl Fn(i64) -> i32) -> Zone {
        let end = now + 3653 * DAY;
        let (mut out, mut from) = (vec![(i64::MIN, at(0))], 0);
        while from < end {
            let to = from + STEP;
            let (was, is) = (at(from), at(to));
            if was != is {
                let (mut a, mut b) = (from, to);
                while b - a > MINUTE {
                    let mid = a + (b - a) / 2;
                    match at(mid) == was {
                        true => a = mid,
                        false => b = mid,
                    }
                }
                // it is changed on a full minute
                out.push((b.div_euclid(MINUTE) * MINUTE, is));
            }
            from = to;
        }
        Zone(out)
    }

    /// Minutes from UTC at a moment.
    pub fn at(&self, ms: i64) -> i32 {
        let after = self.0.partition_point(|(from, _)| *from <= ms);
        after.checked_sub(1).map_or(0, |i| self.0[i].1)
    }

    /// The day a moment is on there, and how many minutes of it are over.
    pub fn day(&self, ms: i64) -> (i64, i64) {
        let there = ms.saturating_add(self.at(ms) as i64 * MINUTE);
        (there.div_euclid(DAY), there.rem_euclid(DAY) / MINUTE)
    }

    /// The moment it is `minutes` past the beginning of a day there. Of an
    /// hour that comes twice, the first; of one that is left out, as far after
    /// the change as it would have been.
    pub fn moment(&self, day: i64, minutes: i64) -> i64 {
        let there = day.saturating_mul(DAY).saturating_add(minutes * MINUTE);
        let by = |m: i32| there.saturating_sub(m as i64 * MINUTE);
        let all = self.0.iter().map(|(_, m)| by(*m));
        let found = all.filter(|ms| self.day(*ms) == (day, minutes)).min();
        // before the change, clocks were behind what they are after it
        found.unwrap_or_else(|| by(self.at(there.saturating_sub(DAY))))
    }

    /// The beginning of the next day there: from then on, today is another.
    pub fn midnight(&self, now: i64) -> i64 {
        self.moment(self.day(now).0 + 1, 0)
    }
}

const MONTHS: [&str; 12] = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
];

/// Year, month from 1 and day from 1.
pub fn civil(day: i64) -> (i64, u32, u32) {
    let days = day.clamp(-700_000, 2_900_000) + 719_468;
    // days counted from 1 March of year 0, so that the leap day is a year's last
    let era = days.div_euclid(146_097);
    let day = days.rem_euclid(146_097);
    let year = (day - day / 1_460 + day / 36_524 - day / 146_096) / 365;
    let day = day - (365 * year + year / 4 - year / 100);
    let month = (5 * day + 2) / 153;
    let year = year + era * 400 + (month >= 10) as i64;
    let first = day - (153 * month + 2) / 5 + 1;
    (year, ((month + 2) % 12 + 1) as u32, first as u32)
}

/// The day of a year, a month from 1 and a day from 1, as [`civil`] gives them.
pub fn day(year: i64, month: u32, day: u32) -> i64 {
    let year = year - (month <= 2) as i64;
    let era = year.div_euclid(400);
    let year = year.rem_euclid(400);
    let of = (153 * ((month as i64 + 9) % 12) + 2) / 5 + day as i64 - 1;
    era * 146_097 + year * 365 + year / 4 - year / 100 + of - 719_468
}

/// `26 December 2026`.
pub fn date(day: i64) -> String {
    let (year, month, day) = civil(day);
    format!("{day} {} {year}", MONTHS[month as usize - 1])
}

/// `15:05`, or where hours are written twice up to twelve, `3:05 pm`.
pub fn clock(minutes: i64, twelve: bool) -> String {
    let (h, m) = (minutes / 60, minutes % 60);
    match twelve {
        false => format!("{h}:{m:02}"),
        true => format!(
            "{}:{m:02} {}",
            (h + 11) % 12 + 1,
            if h < 12 { "am" } else { "pm" }
        ),
    }
}

/// `YYYY-MM-DD`, which is how a day is written where it is written at all; and
/// so many days from 1970. None for what is no day.
pub fn read(text: &str) -> Option<i64> {
    let mut all = text.trim().splitn(3, '-');
    let mut next = |len| {
        let n = all.next().filter(|n| n.len() == len)?;
        let digits = n.bytes().all(|b| b.is_ascii_digit());
        n.parse::<u32>().ok().filter(|_| digits)
    };
    let is = (next(4)? as i64, next(2)?, next(2)?);
    let on = (1..=12).contains(&is.1).then(|| day(is.0, is.1, is.2))?;
    (civil(on) == is).then_some(on)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// New York's, as they are now, without its history.
    fn new_york() -> Zone {
        let sunday = |y, m, nth: i64| {
            let first = day(y, m, 1);
            // 1970 began on a Thursday
            first + (3 - first).rem_euclid(7) + 7 * nth
        };
        let at = |ms: i64| {
            let (y, ..) = civil(ms.div_euclid(DAY));
            let from = sunday(y, 3, 1) * DAY + 7 * 60 * MINUTE;
            let to = sunday(y, 11, 0) * DAY + 6 * 60 * MINUTE;
            match (from..to).contains(&ms) {
                true => -240,
                false => -300,
            }
        };
        Zone::of(day(2026, 12, 24) * DAY, at)
    }

    /// A moment is said by the clock there was then, and not by the one there
    /// is when it is read.
    #[test]
    fn a_time_in_july_read_in_december() {
        let z = new_york();
        let utc = |y, m, d, h: i64, min: i64| day(y, m, d) * DAY + (h * 60 + min) * MINUTE;
        let said = |ms| {
            let (d, m) = z.day(ms);
            format!("{}, {}", date(d), clock(m, false))
        };
        assert_eq!(said(utc(2026, 7, 4, 14, 0)), "4 July 2026, 10:00");
        assert_eq!(said(utc(2026, 12, 24, 15, 0)), "24 December 2026, 10:00");
        // half past eleven at night in July would be the day before by December's
        assert_eq!(said(utc(2026, 7, 5, 4, 30)), "5 July 2026, 0:30");
        assert_eq!(said(utc(2026, 7, 5, 3, 59)), "4 July 2026, 23:59");
        // and what is chosen on a sheet is the moment that says so again
        for (d, m) in [(day(2026, 7, 4), 600), (day(2026, 12, 24), 1439)] {
            assert_eq!(z.day(z.moment(d, m)), (d, m));
        }
    }

    #[test]
    fn the_clock_is_changed_when_it_is() {
        let z = new_york();
        let spring = day(2026, 3, 8);
        // two o'clock is three: half past two is not there
        let two = z.moment(spring, 120);
        assert_eq!(z.day(two - MINUTE), (spring, 119));
        assert_eq!(z.day(two), (spring, 180));
        assert_eq!(z.day(z.moment(spring, 150)), (spring, 210));
        // half past one is there twice
        let autumn = day(2026, 11, 1);
        let first = z.moment(autumn, 90);
        assert_eq!(z.day(first), (autumn, 90));
        assert_eq!(z.day(first + 60 * MINUTE), (autumn, 90));
        // and that day has 25 hours
        let begins = z.moment(autumn, 0);
        assert_eq!(z.midnight(begins) - begins, 25 * 60 * MINUTE);
        assert_eq!(z.midnight(z.midnight(begins) - 1), z.midnight(begins));
    }

    #[test]
    fn days_are_counted_from_1970_either_way() {
        assert_eq!(day(1970, 1, 1), 0);
        assert_eq!(date(-1), "31 December 1969");
        for d in (-400_000..400_000).step_by(37) {
            let (y, m, on) = civil(d);
            assert_eq!(day(y, m, on), d);
        }
        assert_eq!(read("2026-12-24"), Some(20_811));
        assert_eq!(read("2024-02-29"), Some(day(2024, 2, 29)));
        for wrong in [
            "2025-02-29",
            "2026-13-01",
            "24 Dec",
            "2026-1-1",
            "2026-12-24-1",
            "",
        ] {
            assert_eq!(read(wrong), None, "{wrong}");
        }
    }

    #[test]
    fn hours_are_written_as_the_device_writes_them() {
        assert_eq!(clock(605, false), "10:05");
        assert_eq!(clock(5, false), "0:05");
        assert_eq!(clock(5, true), "12:05 am");
        assert_eq!(clock(725, true), "12:05 pm");
        assert_eq!(clock(190, true), "3:10 am");
    }
}
