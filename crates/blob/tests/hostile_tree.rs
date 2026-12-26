//! Index trees a hostile writer could make: the same index or chunk named
//! many times, and entries that cover nothing.

use std::collections::HashSet;
use std::time::Instant;

use cardinal_blob::{
    encrypt, BlobError, BlobReader, BlobRef, ConvergenceSecret, Encrypted, Index, IndexEntry,
    MemStore, NoFetch, ObjectStore,
};

fn entry(e: &Encrypted, len: u64) -> IndexEntry {
    IndexEntry {
        id: e.id,
        key: e.key,
        len,
    }
}

fn index(
    store: &MemStore,
    secret: &ConvergenceSecret,
    level: u64,
    entries: Vec<IndexEntry>,
) -> Encrypted {
    let e = encrypt(secret, &Index { level, entries }.encode());
    store.put(&e.id, &e.ciphertext).unwrap();
    e
}

/// Three objects, each index naming the one below 3,000 times: a walk of
/// what is held (`contacts::shared_blobs`) should visit three, not nine
/// million. With one more level it is 2.7e10, with five 2.4e17.
#[test]
fn a_walk_visits_each_object_once() {
    let secret = ConvergenceSecret::from_bytes([7; 32]);
    let store = MemStore::new();
    let c = encrypt(&secret, b"x");
    store.put(&c.id, &c.ciphertext).unwrap();
    let z0 = index(&store, &secret, 0, vec![entry(&c, 1); 3000]);
    let z1 = index(&store, &secret, 1, vec![entry(&z0, 3000); 3000]);
    let blob = BlobRef {
        id: z1.id,
        key: z1.key,
        size: 9_000_000,
        levels: 2,
    };
    let mut visits = 0u64;
    let mut distinct = HashSet::new();
    let start = Instant::now();
    BlobReader::new(&store, &NoFetch, blob)
        .for_each_object(|id| {
            visits += 1;
            distinct.insert(*id);
        })
        .unwrap();
    eprintln!(
        "{visits} visits of {} objects in {:?}",
        distinct.len(),
        start.elapsed()
    );
    assert_eq!(visits, distinct.len() as u64, "the walk repeats itself");
}

/// A 20-byte blob whose top index also names, between its two real halves,
/// an index covering nothing that names another 1,000 times, each naming an
/// empty chunk 1,000 times. Reading the 20 bytes should take a few objects'
/// work; it takes a million entries (and with 3,000 and one level more,
/// 2.7e10 entries: some terabytes).
#[test]
fn a_small_blob_reads_with_small_work() {
    let secret = ConvergenceSecret::from_bytes([7; 32]);
    let store = MemStore::new();
    let chunk = |b: &[u8]| {
        let e = encrypt(&secret, b);
        store.put(&e.id, &e.ciphertext).unwrap();
        e
    };
    let (a, b, empty) = (chunk(b"0123456789"), chunk(b"abcdefghij"), chunk(b""));
    let p0 = index(&store, &secret, 0, vec![entry(&a, 10)]);
    let p1 = index(&store, &secret, 1, vec![entry(&p0, 10)]);
    let q0 = index(&store, &secret, 0, vec![entry(&b, 10)]);
    let q1 = index(&store, &secret, 1, vec![entry(&q0, 10)]);
    let z0 = index(&store, &secret, 0, vec![entry(&empty, 0); 1000]);
    let z1 = index(&store, &secret, 1, vec![entry(&z0, 0); 1000]);
    let top = index(
        &store,
        &secret,
        2,
        vec![entry(&p1, 10), entry(&z1, 0), entry(&q1, 10)],
    );
    let blob = BlobRef {
        id: top.id,
        key: top.key,
        size: 20,
        levels: 3,
    };
    let start = Instant::now();
    let got = BlobReader::new(&store, &NoFetch, blob)
        .read_range(0, 1 << 20)
        .unwrap();
    let took = start.elapsed();
    eprintln!("read {} bytes in {took:?}", got.len());
    assert_eq!(got, b"0123456789abcdefghij");
    assert!(
        took.as_millis() < 50,
        "20 bytes took {took:?}: the frontier grew a thousandfold per level"
    );
}

/// `blobs.md#index`: a reader rejects a tree whose levels do not fall by
/// one from an index to the indexes it names, whatever its lengths. The
/// same chunks under levels that do fall are read.
#[test]
fn a_tree_whose_levels_do_not_fall_by_one_is_refused() {
    let secret = ConvergenceSecret::from_bytes([7; 32]);
    let store = MemStore::new();
    let c = encrypt(&secret, b"0123456789");
    store.put(&c.id, &c.ciphertext).unwrap();
    let read = |top: &Encrypted, levels: u64| {
        let blob = BlobRef {
            id: top.id,
            key: top.key,
            size: 10,
            levels,
        };
        BlobReader::new(&store, &NoFetch, blob).read_range(0, 100)
    };
    let level = |r: Result<Vec<u8>, BlobError>| {
        matches!(
            r,
            Err(BlobError::Corrupt(
                "index level does not match its position"
            ))
        )
    };
    // as written: level 2 names level 1 names level 0 names the chunk
    let l0 = index(&store, &secret, 0, vec![entry(&c, 10)]);
    let l1 = index(&store, &secret, 1, vec![entry(&l0, 10)]);
    let l2 = index(&store, &secret, 2, vec![entry(&l1, 10)]);
    assert_eq!(read(&l2, 3).unwrap(), b"0123456789");
    assert_eq!(read(&l1, 2).unwrap(), b"0123456789");
    // a level skipped: 2 names 0
    let skip = index(&store, &secret, 2, vec![entry(&l0, 10)]);
    assert!(level(read(&skip, 3)), "a level skipped");
    // a level that does not fall: 1 names 1
    let flat = index(&store, &secret, 1, vec![entry(&l1, 10)]);
    assert!(level(read(&flat, 2)), "a level that does not fall");
    // a level that rises: 0 names 1
    let rise = index(&store, &secret, 0, vec![entry(&l1, 10)]);
    assert!(read(&rise, 1).is_err(), "a level that rises");
    // the top is not the level the reference says
    assert!(level(read(&l1, 3)), "a top below the reference's levels");
    assert!(level(read(&l2, 2)), "a top above the reference's levels");
}

/// `blobs.md#references` and `#index`: a reference with more than 8
/// levels is malformed, and an index holds 1 to 3,000 entries, read on its
/// own or reached through a reference.
#[test]
fn the_bounds_of_a_reference_and_an_index() {
    use cardinal_encoding::{Record, Value};
    let reference = |levels: u64| {
        Record::new()
            .with(1, [1u8; 32])
            .with(2, [2u8; 32])
            .with(3, 5u64)
            .with(4, levels)
            .encode()
    };
    for levels in 0..=8 {
        assert_eq!(BlobRef::decode(&reference(levels)).unwrap().levels, levels);
    }
    for levels in [9, 10, 1 << 40] {
        assert!(BlobRef::decode(&reference(levels)).is_err(), "{levels}");
    }

    let secret = ConvergenceSecret::from_bytes([7; 32]);
    let store = MemStore::new();
    let c = encrypt(&secret, b"x");
    store.put(&c.id, &c.ciphertext).unwrap();
    // decoded on its own
    let raw = |n: usize| {
        let e = Record::new().with(1, c.id).with(2, c.key).with(3, 1u64);
        Record::new()
            .with(0, 5u32)
            .with(1, 0u64)
            .with(2, Value::list(vec![Value::from(e); n]))
            .encode()
    };
    for n in [1, 2, 3000] {
        assert_eq!(Index::decode(&raw(n)).unwrap().entries.len(), n);
    }
    for n in [0, 3001] {
        assert!(Index::decode(&raw(n)).is_err(), "{n} entries");
    }
    // reached through a reference
    let read = |n: usize| {
        let top = encrypt(&secret, &raw(n));
        store.put(&top.id, &top.ciphertext).unwrap();
        let blob = BlobRef {
            id: top.id,
            key: top.key,
            size: n as u64,
            levels: 1,
        };
        BlobReader::new(&store, &NoFetch, blob).read_range(0, 4000)
    };
    assert_eq!(read(3000).unwrap(), vec![b'x'; 3000]);
    assert!(read(3001).is_err());
}
