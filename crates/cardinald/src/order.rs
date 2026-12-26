//! The order of the service's large locks. A thread that holds one may take
//! only one that comes after it here:
//!
//! 1. the one that lets one commit run at a time (`fs/commit.rs`);
//! 2. the parts of the folder (`fs/onefs.rs`);
//! 3. the core, over the identity and every space;
//! 4. the tree of one space in the folder (`fs/tree.rs`).
//!
//! Two threads that take two of them in different orders can each wait for
//! the other for ever. And while a thread holds one of them it may
//! wait for nothing that other devices do, such as a download: everything
//! that needs the lock would wait with it. A build for tests checks both,
//! wherever one of them is taken and wherever content is fetched, and
//! panics at the place that breaks them.

use std::cell::Cell;
use std::ops::{Deref, DerefMut};
use std::sync::{Condvar, Mutex, MutexGuard};
use std::time::Duration;

/// Which of the large locks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Rank {
    /// The one that lets one commit run at a time.
    Commits = 0,
    /// The parts of the folder.
    Parts = 1,
    /// The core.
    Core = 2,
    /// The tree of one space in the folder.
    Tree = 3,
}

const ALL: [Rank; 4] = [Rank::Commits, Rank::Parts, Rank::Core, Rank::Tree];

thread_local! {
    /// How many of each this thread holds.
    static HELD: Cell<[u32; 4]> = const { Cell::new([0; 4]) };
}

/// The one furthest down the list that this thread holds.
fn last_held() -> Option<Rank> {
    let held = HELD.get();
    ALL.into_iter().rev().find(|r| held[*r as usize] > 0)
}

/// One of the large locks, held.
pub struct Held<'a, T> {
    /// There, but for the time in [`wait`](Held::wait).
    guard: Option<MutexGuard<'a, T>>,
    rank: Rank,
}

/// Takes one of the large locks.
#[track_caller]
pub fn take<T>(m: &Mutex<T>, rank: Rank) -> Held<'_, T> {
    if cfg!(debug_assertions) {
        if let Some(last) = last_held() {
            // (a test may run two services in one process, and look at the
            // core of one while it holds the other's)
            let two = cfg!(test) && (last, rank) == (Rank::Core, Rank::Core);
            assert!(
                last < rank || two,
                "the lock on {rank:?} is taken under the one on {last:?}"
            );
        }
    }
    let guard = m.lock().unwrap_or_else(|e| e.into_inner());
    if cfg!(debug_assertions) {
        mark(rank, 1);
    }
    Held {
        guard: Some(guard),
        rank,
    }
}

impl<T> Held<'_, T> {
    /// Lets the lock go until `told` is notified, or for `longest`, and
    /// takes it again.
    pub fn wait(&mut self, told: &Condvar, longest: Option<Duration>) {
        let guard = self.guard.take().expect("held");
        self.guard = Some(match longest {
            None => told.wait(guard).unwrap_or_else(|e| e.into_inner()),
            Some(d) => {
                let r = told.wait_timeout(guard, d);
                r.unwrap_or_else(|e| e.into_inner()).0
            }
        });
    }
}

/// Says that this thread is about to wait for another device.
#[track_caller]
pub fn may_wait() {
    if cfg!(debug_assertions) {
        if let Some(last) = last_held() {
            panic!("waiting for another device under the lock on {last:?}");
        }
    }
}

fn mark(rank: Rank, more: i32) {
    let mut all = HELD.get();
    all[rank as usize] = all[rank as usize].saturating_add_signed(more);
    HELD.set(all);
}

impl<T> Drop for Held<'_, T> {
    fn drop(&mut self) {
        if cfg!(debug_assertions) {
            mark(self.rank, -1);
        }
    }
}

impl<T> Deref for Held<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        self.guard.as_ref().expect("held")
    }
}

impl<T> DerefMut for Held<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        self.guard.as_mut().expect("held")
    }
}

#[cfg(all(test, debug_assertions))]
mod tests {
    use super::*;

    /// Whether `f` breaks the order.
    fn refused(f: impl FnOnce() + Send + 'static) -> bool {
        std::thread::spawn(f).join().is_err()
    }

    #[test]
    fn the_large_locks_are_taken_in_one_order_and_nothing_waits_under_them() {
        static A: Mutex<()> = Mutex::new(());
        static B: Mutex<()> = Mutex::new(());
        assert!(!refused(|| {
            let _core = take(&A, Rank::Core);
            drop(take(&B, Rank::Tree));
            drop(take(&B, Rank::Tree));
        }));
        assert!(refused(|| {
            let _tree = take(&A, Rank::Tree);
            let _core = take(&B, Rank::Core);
        }));
        assert!(refused(|| {
            let _core = take(&A, Rank::Core);
            let _parts = take(&B, Rank::Parts);
        }));
        assert!(refused(|| {
            let _tree = take(&A, Rank::Tree);
            may_wait();
        }));
        assert!(!refused(may_wait));
    }
}
