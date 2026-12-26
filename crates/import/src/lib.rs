//! Things for an application's space, from pages and with the help of any
//! language model (`basics/import.md`, D373). Cardinal asks no model
//! anything. It makes a text to copy ([`Form::question`]) out of the
//! application's document alone; the person gives that text and their pages to
//! whichever model they like, and brings the answer back; and it is read here
//! ([`Form::read`]), checked, and shown before any of it is kept.
//!
//! The answer is plain lines of text, not JSON: nothing in it has to be
//! quoted, so an inch mark breaks nothing; a person can read it; and one that
//! was cut off can go on where it stopped.
//!
//! What repeats, the model says once, with how often. The repeats are laid out
//! here ([`Answer::things`]), and so are counted by a machine and not by a
//! model. What comes back is a stranger's text, as a pattern somebody sends
//! is: there are limits to all of it, and no text at all makes this panic.
//!
//! Nothing here reads a file, a clock or a network.

mod across;
mod check;
mod form;
pub mod held;
mod lay;
pub mod package;
mod read;
pub mod steps;
mod stitches;
pub mod typed;

pub use form::Form;
pub use lay::{Laid, Pages};
pub use read::{Answer, Wrong};

/// Which application an answer says it is for.
pub fn application(answer: &str) -> Option<&str> {
    let of = |l: &'static str| move |line: &'_ str| line.find(l).map(|at| at + l.len());
    let line = answer.lines().find(|l| of("[cardinal:")(l).is_some())?;
    let rest = &line[of("[cardinal:")(line)?..];
    let name = rest[..rest.find([']', '\\'])?].trim();
    (!name.is_empty()).then_some(name)
}

/// The longest answer that is read, in bytes.
pub const MOST_BYTES: usize = 1024 * 1024;
/// The most things one import makes, its repeats laid out.
pub const MOST_THINGS: u64 = 5_000;
/// The most text it makes, in bytes, its repeats laid out.
pub const MOST_TEXT: u64 = 8 * 1024 * 1024;
/// The most times one thing is repeated.
pub const MOST_TIMES: u32 = 1_000;
/// The most repeats that stand in each other.
pub const MOST_DEEP: usize = 8;
/// The longest a field may be, in characters.
pub const MOST_FIELD: usize = 4_000;
/// The most pages one import has.
pub const MOST_PAGES: usize = 60;
