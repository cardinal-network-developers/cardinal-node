//! The fields that hold a name that travels
//! (`profiles.md#shared-rules-normative`): 256 bytes at most, or the entry
//! is not accepted for state. The list is the whole of it.

mod log;

use cardinal_encoding::Record;
use cardinal_space::entry::derived_id;
use cardinal_space::group::GROUP;
use cardinal_space::{Profile, SpaceOp, ROOT};
use log::{create, Log};

#[test]
fn a_name_that_travels_is_at_most_256_bytes_and_no_other_is_bound() {
    let (account, pair) = (Profile::ACCOUNT, Profile::RELATIONSHIP);
    let bound = [
        (account, 13u64, 1u64),
        (account, 4, 2),
        (account, 1, 12),
        (account, 1, 14),
        (pair, 8, 3),
        (pair, 8, 8),
        (GROUP, 8, 3),
        (GROUP, 8, 8),
        (GROUP, 11, 2),
    ];
    let free = [
        // a petname, an offer's name, a title, an introduction's note
        (account, 1, 2),
        (pair, 10, 2),
        (GROUP, 1, 1),
        (GROUP, 8, 4),
        (pair, 2, 1),
    ];
    for (tried, limited) in [(&bound[..], true), (&free[..], false)] {
        for &(profile, kind, field) in tried {
            let mut l = Log::new(profile, 1);
            let start = [l.space];
            let name = |n: usize| "a".repeat(n);
            let with = |n: usize| create(kind, ROOT, "", Record::new().with(field, name(n)));
            let made = [256, 257].map(|n| l.write(&start, vec![with(n)]));
            let node = derived_id(&made[0], 0);
            let set = |n| SpaceOp::set(node, field, Some(name(n).into()));
            let changed = [256, 257].map(|n| l.write(&[made[0]], vec![set(n)]));
            let st = l.state();
            let what = format!("{profile:?} kind {kind} field {field}");
            assert!(st.is_accepted(&made[0]) && st.is_accepted(&changed[0]));
            assert_eq!(st.is_accepted(&made[1]), !limited, "{what}: made");
            assert_eq!(st.is_accepted(&changed[1]), !limited, "{what}: set");
        }
    }
}
