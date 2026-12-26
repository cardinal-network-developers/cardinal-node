//! Signed objects (`encoding.md#signed-objects`): structure only.
//!
//! Producing and checking the signatures is the job of `cardinal-crypto`:
//! the identity suite signs an object's id under its context
//! (`crypto.md#context-strings`), and space suite 1 signs
//! [`SignedObject::signing_message`], `"cardinal sig 1" || id`.
//! A signature record's key is 32 bytes in every suite this software
//! knows, a fingerprint or a space suite 1 key; its signature is of the
//! length its suite gives, checked once the suite is known.
//!
//! An id says what was signed, and by whom: it covers the body and the keys
//! of the signatures, in order. So the same body signed by another key is
//! another object, and a key is added to an object only by everyone signing
//! again.

use crate::codec::{bytes_header, list_header, record_header};
use crate::kind::SIGNED_OBJECT;
use crate::{write_varint, Error, Kind, Record, SchemaError, Value};

/// The domain prefix of a space suite 1 signature (`suites/space-1.md`).
pub const SIGNATURE_DOMAIN: &[u8; 14] = b"cardinal sig 1";

/// The length of the message each signature covers: the domain and the id.
pub const SIGNING_MESSAGE_LEN: usize = 46;

/// One signature record `{1: key, 2: signature}`. It holds nothing else.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectSignature {
    /// The key, as its suite names it: a fingerprint in the identity
    /// suite, the Ed25519 space key in space suite 1.
    pub key: [u8; 32],
    /// The signature, of the length its suite gives.
    pub signature: Vec<u8>,
}

impl ObjectSignature {
    /// A signature record.
    pub fn new(key: [u8; 32], signature: impl Into<Vec<u8>>) -> ObjectSignature {
        ObjectSignature {
            key,
            signature: signature.into(),
        }
    }

    /// The signature record.
    pub fn to_record(&self) -> Record {
        Record::new()
            .with(1, self.key)
            .with(2, self.signature.clone())
    }

    /// Reads a signature record. Nothing binds a key other than 1 and 2,
    /// so one that holds any other is rejected.
    pub fn from_record(r: &Record) -> Result<ObjectSignature, SchemaError> {
        if r.keys().any(|k| k != 1 && k != 2) {
            return Err(SchemaError::Invalid(
                "a signature record holds only a key and a signature",
            ));
        }
        Ok(ObjectSignature {
            key: r.bytes_n(1)?,
            signature: r.bytes(2)?.to_vec(),
        })
    }
}

/// A signature record whose key is not 32 bytes, read only as bytes: a record of another suite, which a genesis
/// of a base this software does not know may hold (D118). Nothing here
/// verifies one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OtherSignature {
    /// The key, as its bytes.
    pub key: Vec<u8>,
    /// The signature, as its bytes.
    pub signature: Vec<u8>,
}

impl OtherSignature {
    fn to_record(&self) -> Record {
        Record::new()
            .with(1, self.key.clone())
            .with(2, self.signature.clone())
    }
}

/// A signed object `{0: 1, 1: body, 2: signatures}`. It holds nothing else.
///
/// The body is kept as its original bytes. The id is `BLAKE3` of the
/// encoding of `{1: body, 2: keys}`, the keys being those of the
/// signatures, in order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedObject {
    body: Vec<u8>,
    inner: Record,
    signatures: Vec<ObjectSignature>,
    /// The signature records, where they are not suite 1's: read by
    /// [`SignedObject::decode_any_suite`] alone, and then `signatures` is
    /// empty.
    other_suite: Option<Vec<OtherSignature>>,
}

impl SignedObject {
    /// An unsigned object wrapping `inner`.
    pub fn new(inner: Record) -> SignedObject {
        SignedObject {
            body: inner.encode(),
            inner,
            signatures: Vec::new(),
            other_suite: None,
        }
    }

    /// An unsigned object from the canonical bytes of an inner record.
    pub fn from_body(body: Vec<u8>) -> Result<SignedObject, Error> {
        let inner = Record::decode(&body)?;
        Ok(SignedObject {
            body,
            inner,
            signatures: Vec::new(),
            other_suite: None,
        })
    }

    /// The canonical bytes of the inner record.
    pub fn body(&self) -> &[u8] {
        &self.body
    }

    /// The inner record.
    pub fn inner(&self) -> &Record {
        &self.inner
    }

    /// The object id: it covers the body and the keys of the signatures
    /// the object bears now. An object with no signature yet has the id of
    /// the body signed by nobody.
    pub fn id(&self) -> [u8; 32] {
        if let Some(other) = &self.other_suite {
            return object_id_of(&self.body, other.iter().map(|s| s.key.as_slice()));
        }
        let keys: Vec<[u8; 32]> = self.signatures.iter().map(|s| s.key).collect();
        object_id(&self.body, &keys)
    }

    /// Whether its signature records are not suite 1's: it was read by
    /// [`decode_any_suite`](Self::decode_any_suite), and
    /// [`signatures`](Self::signatures) is empty. Such an object is held,
    /// never judged (D118).
    pub fn is_other_suite(&self) -> bool {
        self.other_suite.is_some()
    }

    /// The 46 bytes a space suite 1 signature covers: `"cardinal sig 1" ||
    /// id`.
    pub fn signing_message(&self) -> [u8; SIGNING_MESSAGE_LEN] {
        signing_message(&self.id())
    }

    /// The signatures, sorted by key.
    pub fn signatures(&self) -> &[ObjectSignature] {
        &self.signatures
    }

    /// Signs the object by `keys`, replacing whatever signatures it bore:
    /// `sign` is given each key and the id it signs, which names them all,
    /// and signs it as its suite says. The id covers the signing keys, so a signer cannot be added to
    /// an object afterwards without the others signing again.
    pub fn sign_with(
        &mut self,
        keys: &[[u8; 32]],
        mut sign: impl FnMut(&[u8; 32], &[u8; 32]) -> Vec<u8>,
    ) {
        let mut keys = keys.to_vec();
        keys.sort_unstable();
        keys.dedup();
        self.other_suite = None;
        let id = object_id(&self.body, &keys);
        self.signatures = keys
            .iter()
            .map(|k| ObjectSignature::new(*k, sign(k, &id)))
            .collect();
    }

    /// Puts a signature record in its place, replacing any by the same
    /// key, and keeps the list sorted. Does not check the signature. A key
    /// that was not there changes the id, and with it what every signature
    /// has to cover: this is for reading and for tests, and
    /// [`sign_with`](Self::sign_with) is for signing.
    pub fn add_signature(&mut self, sig: ObjectSignature) {
        self.other_suite = None;
        match self.signatures.binary_search_by(|s| s.key.cmp(&sig.key)) {
            Ok(i) => self.signatures[i] = sig,
            Err(i) => self.signatures.insert(i, sig),
        }
    }

    /// The outer record.
    pub fn to_record(&self) -> Record {
        let signatures: Vec<Value> = match &self.other_suite {
            Some(other) => other.iter().map(|s| s.to_record().into()).collect(),
            None => self
                .signatures
                .iter()
                .map(|s| s.to_record().into())
                .collect(),
        };
        Record::new()
            .with(0, SIGNED_OBJECT as u32)
            .with(1, self.body.clone())
            .with(2, Value::List(signatures))
    }

    /// The canonical encoding of the outer record.
    pub fn encode(&self) -> Vec<u8> {
        self.to_record().encode()
    }

    /// Reads a signed object, checking its structure: kind 1, a body that
    /// is one canonical record, signatures with unique keys in order, and
    /// no key but these three. Neither the id nor a signature covers
    /// anything else in the record, so anyone could add to it.
    pub fn from_record(r: &Record) -> Result<SignedObject, Error> {
        let (body, inner) = Self::wrapper(r)?;
        let mut signatures = Vec::new();
        for s in r.record_list(2)? {
            let sig = ObjectSignature::from_record(s)?;
            if let Some(prev) = signatures.last() {
                let prev: &ObjectSignature = prev;
                if sig.key <= prev.key {
                    return Err(
                        SchemaError::Invalid("signature keys must be sorted and unique").into(),
                    );
                }
            }
            signatures.push(sig);
        }
        Ok(SignedObject {
            body,
            inner,
            signatures,
            other_suite: None,
        })
    }

    /// Reads a signed object as [`from_record`](Self::from_record) does,
    /// but takes signature records whose key and signature are bytes of any
    /// length: so that the body of a genesis can be read before its
    /// signatures are judged (`encoding.md#signed-objects`, D118). Where
    /// every record is suite 1's, the object is what `from_record` reads;
    /// where one is not, it is [`is_other_suite`](Self::is_other_suite),
    /// with no signature to check. Keys are still sorted and unique, and
    /// the records hold only their two keys.
    pub fn from_record_any_suite(r: &Record) -> Result<SignedObject, Error> {
        let (body, inner) = Self::wrapper(r)?;
        let mut other: Vec<OtherSignature> = Vec::new();
        for s in r.record_list(2)? {
            if s.keys().any(|k| k != 1 && k != 2) {
                return Err(SchemaError::Invalid(
                    "a signature record holds only a key and a signature",
                )
                .into());
            }
            let sig = OtherSignature {
                key: s.bytes(1)?.to_vec(),
                signature: s.bytes(2)?.to_vec(),
            };
            if other.last().is_some_and(|prev| sig.key <= prev.key) {
                return Err(
                    SchemaError::Invalid("signature keys must be sorted and unique").into(),
                );
            }
            other.push(sig);
        }
        let (signatures, other_suite) = match other.iter().all(|s| s.key.len() == 32) {
            true => {
                let named = |s: OtherSignature| ObjectSignature {
                    key: s.key.try_into().expect("32 bytes"),
                    signature: s.signature,
                };
                (other.into_iter().map(named).collect(), None)
            }
            false => (Vec::new(), Some(other)),
        };
        Ok(SignedObject {
            body,
            inner,
            signatures,
            other_suite,
        })
    }

    /// Decodes a signed object from its bytes, by
    /// [`from_record_any_suite`](Self::from_record_any_suite).
    pub fn decode_any_suite(bytes: &[u8]) -> Result<SignedObject, Error> {
        SignedObject::from_record_any_suite(&Record::decode(bytes)?)
    }

    /// The wrapper's checks: kind 1, no key but 0 to 2, a body that is one
    /// canonical record, and at least one signature (D176). Returns the
    /// body and the record it holds.
    fn wrapper(r: &Record) -> Result<(Vec<u8>, Record), Error> {
        let kind = r.kind()?;
        if kind != Kind::Core(SIGNED_OBJECT) {
            return Err(SchemaError::WrongKind {
                expected: Kind::Core(SIGNED_OBJECT),
                found: kind,
            }
            .into());
        }
        if r.keys().any(|k| k > 2) {
            return Err(
                SchemaError::Invalid("a signed object holds only its body and signatures").into(),
            );
        }
        if r.list(2)?.is_empty() {
            return Err(SchemaError::Invalid("a signed object has at least one signature").into());
        }
        let body = r.bytes(1)?.to_vec();
        let inner = Record::decode(&body)?;
        Ok((body, inner))
    }

    /// Decodes and checks a signed object from its bytes.
    pub fn decode(bytes: &[u8]) -> Result<SignedObject, Error> {
        SignedObject::from_record(&Record::decode(bytes)?)
    }
}

/// The id of an object whose canonical body is `body`, signed by `keys`,
/// in the order its signatures are in: `BLAKE3` of the encoding of
/// `{1: body, 2: keys}`.
pub fn object_id(body: &[u8], keys: &[[u8; 32]]) -> [u8; 32] {
    object_id_of(body, keys.iter().map(|k| k.as_slice()))
}

/// [`object_id`] over keys given as bytes of any length, as a signed
/// object of another suite has them (D118).
pub fn object_id_of<'a>(body: &[u8], keys: impl Iterator<Item = &'a [u8]>) -> [u8; 32] {
    // the encoding goes to the hash as it is made: the body is not copied
    let keys: Vec<&[u8]> = keys.collect();
    let mut h = blake3::Hasher::new();
    let mut b = Vec::with_capacity(16 + 34 * keys.len());
    record_header(2, &mut b);
    write_varint(1, &mut b);
    bytes_header(body.len(), &mut b);
    h.update(&b);
    h.update(body);
    b.clear();
    write_varint(2, &mut b);
    list_header(keys.len(), &mut b);
    for k in keys {
        bytes_header(k.len(), &mut b);
        b.extend_from_slice(k);
    }
    h.update(&b);
    *h.finalize().as_bytes()
}

/// The message signed for object id `id`: `"cardinal sig 1" || id`.
pub fn signing_message(id: &[u8; 32]) -> [u8; SIGNING_MESSAGE_LEN] {
    let mut m = [0u8; SIGNING_MESSAGE_LEN];
    m[..14].copy_from_slice(SIGNATURE_DOMAIN);
    m[14..].copy_from_slice(id);
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_sorting() {
        let inner = Record::new().with(0, 2u32).with(1, "hello");
        let mut obj = SignedObject::new(inner.clone());
        obj.add_signature(ObjectSignature::new([9; 32], [1; 64]));
        obj.add_signature(ObjectSignature::new([3; 32], [2; 64]));
        obj.add_signature(ObjectSignature::new([9; 32], [3; 64]));
        let keys: Vec<u8> = obj.signatures().iter().map(|s| s.key[0]).collect();
        assert_eq!(keys, [3, 9]);
        assert_eq!(obj.signatures()[1].signature, [3; 64]);

        let bytes = obj.encode();
        let back = SignedObject::decode(&bytes).unwrap();
        assert_eq!(back, obj);
        assert_eq!(back.inner(), &inner);
        // the id covers the body and the two keys, in order
        let covered = Record::new()
            .with(1, inner.encode())
            .with(2, vec![Value::from([3u8; 32]), Value::from([9u8; 32])]);
        assert_eq!(back.id(), *blake3::hash(&covered.encode()).as_bytes());
        assert_eq!(back.id(), object_id(&inner.encode(), &[[3; 32], [9; 32]]));
        let m = back.signing_message();
        assert_eq!(&m[..14], b"cardinal sig 1");
        assert_eq!(m[14..], back.id());
    }

    #[test]
    fn an_id_says_what_was_signed_and_by_whom() {
        let mut obj = SignedObject::new(Record::new().with(0, 2u32));
        let unsigned = obj.id();
        obj.add_signature(ObjectSignature::new([1; 32], [1; 64]));
        let by_one = obj.id();
        assert_ne!(by_one, unsigned);
        // the signature's bytes are not in the id: only its key is
        obj.add_signature(ObjectSignature::new([1; 32], [7; 64]));
        assert_eq!(obj.id(), by_one);
        // the same body under another key is another object
        let mut other = SignedObject::new(Record::new().with(0, 2u32));
        other.add_signature(ObjectSignature::new([2; 32], [1; 64]));
        assert_ne!(other.id(), by_one);
        // and so is the same body under both
        obj.add_signature(ObjectSignature::new([2; 32], [1; 64]));
        assert_ne!(obj.id(), by_one);
        assert_ne!(obj.id(), other.id());
    }

    #[test]
    fn signers_sign_the_id_that_names_them_all() {
        let mut obj = SignedObject::new(Record::new().with(0, 2u32).with(1, "x"));
        let mut seen = Vec::new();
        obj.sign_with(&[[9; 32], [3; 32], [9; 32]], |key, id| {
            seen.push((*key, *id));
            vec![key[0]; 64]
        });
        let keys: Vec<u8> = obj.signatures().iter().map(|s| s.key[0]).collect();
        assert_eq!(keys, [3, 9]);
        // each was given the id of the object as it now is
        assert_eq!(seen.len(), 2);
        assert!(seen.iter().all(|(_, m)| *m == obj.id()));
        // signing again by one of them alone replaces both
        obj.sign_with(&[[3; 32]], |_, _| vec![0; 64]);
        assert_eq!(obj.signatures().len(), 1);
        assert_ne!(obj.id(), seen[0].1);
    }

    #[test]
    fn rejects_bad_structure() {
        let sig = |k: u8| Value::from(ObjectSignature::new([k; 32], [0; 64]).to_record());
        let body = Record::new().with(0, 2u32).encode();
        let base = Record::new().with(0, 1u32).with(1, body.clone());

        let unsorted = base.clone().with(2, vec![sig(2), sig(1)]);
        assert!(SignedObject::from_record(&unsorted).is_err());
        let dup = base.clone().with(2, vec![sig(1), sig(1)]);
        assert!(SignedObject::from_record(&dup).is_err());
        let wrong_kind = base.clone().with(0, 3u32).with(2, Vec::<Value>::new());
        assert!(SignedObject::from_record(&wrong_kind).is_err());
        let bad_body = Record::new()
            .with(0, 1u32)
            .with(1, vec![0x06u8])
            .with(2, Vec::<Value>::new());
        assert!(SignedObject::from_record(&bad_body).is_err());
        let short_key = base.clone().with(
            2,
            vec![Value::from(
                Record::new().with(1, [0u8; 31]).with(2, [0u8; 64]),
            )],
        );
        assert!(SignedObject::from_record(&short_key).is_err());
        // a signed object has at least one signature (D176)
        let none = base.clone().with(2, Vec::<Value>::new());
        assert!(SignedObject::from_record(&none).is_err());
        assert!(SignedObject::from_record_any_suite(&none).is_err());
        assert!(SignedObject::from_record(&base.clone().with(2, vec![sig(1)])).is_ok());
    }

    /// D159 (`encoding.md#signed-objects`): keys are compared by their
    /// bytes as unsigned values from the first, and a key that is a prefix
    /// of another comes first; any other order is refused.
    #[test]
    fn a_key_that_is_a_prefix_of_another_comes_first() {
        let body = Record::new().with(0, 2u32).with(5, "x").encode();
        let sig = |k: Vec<u8>| Value::from(Record::new().with(1, k).with(2, vec![9u8; 2420]));
        let with = |keys: &[Vec<u8>]| {
            Record::new()
                .with(0, 1u32)
                .with(1, body.clone())
                .with(2, keys.iter().cloned().map(sig).collect::<Vec<_>>())
        };
        let (short, long) = (vec![0x80u8; 1312], [vec![0x80u8; 1312], vec![0]].concat());
        assert!(SignedObject::from_record_any_suite(&with(&[short.clone(), long.clone()])).is_ok());
        assert!(SignedObject::from_record_any_suite(&with(&[long, short.clone()])).is_err());
        // unsigned: 0x80 after 0x7f
        let low = vec![0x7fu8; 1312];
        assert!(SignedObject::from_record_any_suite(&with(&[low.clone(), short.clone()])).is_ok());
        assert!(SignedObject::from_record_any_suite(&with(&[short, low])).is_err());
    }

    /// D118: a signature record of another suite's lengths makes a signed
    /// object malformed to the strict reading, and is read as bytes by the
    /// reading that comes before judging a genesis: kept as it came, its id
    /// computed over the keys' bytes, with no signature to check.
    #[test]
    fn signatures_of_another_suite_are_read_as_bytes() {
        let body = Record::new().with(0, 2u32).with(5, "x").encode();
        let other =
            |k: u8| Value::from(Record::new().with(1, vec![k; 1312]).with(2, vec![k; 2420]));
        let r = Record::new()
            .with(0, 1u32)
            .with(1, body.clone())
            .with(2, vec![other(1), other(2)]);
        assert!(SignedObject::from_record(&r).is_err());
        let o = SignedObject::from_record_any_suite(&r).unwrap();
        assert!(o.is_other_suite());
        assert!(o.signatures().is_empty());
        assert_eq!(o.encode(), r.encode());
        let keys = [vec![1u8; 1312], vec![2u8; 1312]];
        assert_eq!(
            o.id(),
            object_id_of(&body, keys.iter().map(|k| k.as_slice()))
        );
        let covered = Record::new().with(1, body.clone()).with(
            2,
            vec![Value::from(keys[0].clone()), Value::from(keys[1].clone())],
        );
        assert_eq!(o.id(), *blake3::hash(&covered.encode()).as_bytes());
        // one record of suite 1 beside one of another is another suite
        let suite1 = Value::from(ObjectSignature::new([0; 32], [0; 64]).to_record());
        let mixed = r.clone().with(2, vec![suite1.clone(), other(1)]);
        assert!(SignedObject::from_record_any_suite(&mixed)
            .unwrap()
            .is_other_suite());
        // all of suite 1: what the strict reading reads
        let plain = r.clone().with(2, vec![suite1]);
        let o = SignedObject::from_record_any_suite(&plain).unwrap();
        assert!(!o.is_other_suite());
        assert_eq!(o, SignedObject::from_record(&plain).unwrap());
        // the rest is checked as ever: order, uniqueness, closed records
        let unsorted = r.clone().with(2, vec![other(2), other(1)]);
        assert!(SignedObject::from_record_any_suite(&unsorted).is_err());
        let open = r.clone().with(
            2,
            vec![Value::from(
                Record::new()
                    .with(1, vec![1u8; 3])
                    .with(2, vec![1u8; 3])
                    .with(3, 0u32),
            )],
        );
        assert!(SignedObject::from_record_any_suite(&open).is_err());
        assert!(SignedObject::from_record_any_suite(&r.clone().with(3, 0u32)).is_err());
        let not_bytes = r.with(
            2,
            vec![Value::from(Record::new().with(1, 5u32).with(2, 5u32))],
        );
        assert!(SignedObject::from_record_any_suite(&not_bytes).is_err());
    }

    #[test]
    fn rejects_keys_that_nothing_binds() {
        // Neither the id nor a signature covers anything in the wrapper or a
        // signature record but their own fields, so anyone could add to
        // them: a decoder refuses.
        let body = Record::new()
            .with(0, 2u32)
            .with(40, "an unknown field")
            .encode();
        let sig = ObjectSignature::new([1; 32], [2; 64]).to_record();
        let good = Record::new()
            .with(0, 1u32)
            .with(1, body)
            .with(2, vec![Value::from(sig.clone())]);
        let obj = SignedObject::from_record(&good).unwrap();
        assert_eq!(obj.to_record(), good);
        // what an extension adds goes in the body, and is kept there
        assert_eq!(obj.inner().text(40).unwrap(), "an unknown field");
        let more = good.clone().with(5, "future");
        assert!(SignedObject::from_record(&more).is_err());
        let more = good.clone().with(2, vec![Value::from(sig.with(9, "x"))]);
        assert!(SignedObject::from_record(&more).is_err());
    }
}
