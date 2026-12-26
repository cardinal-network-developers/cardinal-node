//! The device's private keys, in a file readable only by its owner.
//!
//! `device.key` holds the seed `ξ` of the ML-DSA-44 device key, the
//! Ed25519 seed of its space key of space suite 1, and the hybrid link
//! key's secret bytes as JSON hex, with permissions 0600, under the device's key
//! where its secrets are kept under one (`secrets.rs`, D147).

use std::path::Path;
use std::sync::Arc;

use cardinal_crypto::{DeviceKey, HybridKeyPair, SigningKey};
use cardinal_identity::DeviceKeys;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::paths::Paths;
use crate::secrets::Secrets;

#[derive(Serialize, Deserialize)]
struct KeyFile {
    signing: String,
    space: String,
    link: String,
}

/// This device's keys, shareable.
pub struct Keys {
    /// The device keys as the identity layer uses them.
    pub device: DeviceKeys,
    /// The same device key, shared.
    pub signing: Arc<DeviceKey>,
    /// The same space key of space suite 1, shared: it signs this
    /// device's entries in every space of that suite, and its group call
    /// frames (D187).
    pub space: Arc<SigningKey>,
    /// The same link key pair, shared.
    pub link: Arc<HybridKeyPair>,
}

impl Keys {
    fn from_parts(seed: &[u8; 32], space: &[u8; 32], link: &[u8; 96]) -> Keys {
        Keys {
            device: DeviceKeys {
                signing: DeviceKey::from_seed(seed),
                space: SigningKey::from_seed(space),
                link: HybridKeyPair::from_secret_bytes(link),
            },
            signing: Arc::new(DeviceKey::from_seed(seed)),
            space: Arc::new(SigningKey::from_seed(space)),
            link: Arc::new(HybridKeyPair::from_secret_bytes(link)),
        }
    }

    /// The device key's fingerprint, which names this device.
    pub fn key(&self) -> [u8; 32] {
        self.device.key()
    }

    /// The space key of space suite 1, which signs in spaces.
    pub fn space_key(&self) -> [u8; 32] {
        self.device.space_key()
    }

    /// Loads the keys of a store, creating them on first use: under the
    /// device's key where its secrets are kept under one.
    pub fn open(paths: &Paths) -> anyhow::Result<Keys> {
        Self::load_or_create_with(&paths.device_key(), &paths.secrets)
    }

    /// Loads the keys from a file in the clear, creating it on first use:
    /// a store that keeps its secrets as files (tests, and tools that read
    /// another device's keys). A file kept under a key is refused.
    pub fn load_or_create(path: &Path) -> anyhow::Result<Keys> {
        Self::load_or_create_with(path, &Secrets::default())
    }

    fn load_or_create_with(path: &Path, secrets: &Secrets) -> anyhow::Result<Keys> {
        match secrets.read(path) {
            Ok(b) => {
                let kf: KeyFile = serde_json::from_slice(&b)
                    .map_err(|e| anyhow::anyhow!("{} is damaged: {e}", path.display()))?;
                let seed = Zeroizing::new(hex::decode(&kf.signing)?);
                let space = Zeroizing::new(hex::decode(&kf.space)?);
                let link = Zeroizing::new(hex::decode(&kf.link)?);
                let seed: &[u8; 32] = seed[..]
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("{}: bad signing key", path.display()))?;
                let space: &[u8; 32] = space[..]
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("{}: bad space key", path.display()))?;
                let link: &[u8; 96] = link[..]
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("{}: bad link key", path.display()))?;
                Ok(Keys::from_parts(seed, space, link))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let d = DeviceKeys::generate();
                let seed = d.signing.seed();
                let space = d.space.seed();
                let link = d.link.secret_bytes();
                let kf = KeyFile {
                    signing: hex::encode(&seed[..]),
                    space: hex::encode(&space[..]),
                    link: hex::encode(&link[..]),
                };
                let json = Zeroizing::new(serde_json::to_vec(&kf)?);
                if let Some(dir) = path.parent() {
                    std::fs::create_dir_all(dir)?;
                }
                secrets.write(path, &json)?;
                Ok(Keys::from_parts(&seed, &space, &link))
            }
            Err(e) => Err(anyhow::anyhow!("{e}")),
        }
    }
}
