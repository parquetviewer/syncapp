//! Who a device is.
//!
//! An ed25519 keypair, with the peer id being the BLAKE3 hash of the public
//! key. The same model Syncthing and Tailscale use, and it is the right one:
//! the id is **self-authenticating**, so a peer cannot claim to be someone else
//! without holding the corresponding private key. There is no registry to
//! consult and nothing to revoke centrally.
//!
//! # Pairing
//!
//! Two devices trust each other by exchanging ids out of band — a short code, a
//! QR, or copy and paste. Nothing here decides policy; this module only
//! establishes what an id *is* and proves possession of the key behind it.

use std::path::Path;

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};

use crate::net::PeerId;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("identity: {0}")]
    Io(#[from] std::io::Error),
    #[error("identity: key file is malformed")]
    Malformed,
    #[error("identity: signature does not verify")]
    BadSignature,
}

/// A device's own key. The private half never leaves this process.
pub struct Identity {
    signing: SigningKey,
    id: PeerId,
}

impl Identity {
    /// Creates a fresh identity from the system random source.
    pub fn generate() -> Self {
        let mut rng = rand::rngs::OsRng;
        Self::from_signing(SigningKey::generate(&mut rng))
    }

    /// Rebuilds an identity from a stored private key.
    pub fn from_bytes(secret: &[u8; 32]) -> Self {
        Self::from_signing(SigningKey::from_bytes(secret))
    }

    fn from_signing(signing: SigningKey) -> Self {
        let id = peer_id_of(&signing.verifying_key());
        Self { signing, id }
    }

    /// Loads the identity at `path`, creating one if there is none.
    ///
    /// The file holds the raw 32-byte private key, and this key *is* the
    /// device: anyone who reads it can be this device on the mesh. On Unix the
    /// file is created 0600. An earlier version left it at the default umask on
    /// the reasoning that guessing a permissions policy was worse than deferring
    /// — which was wrong, because the safe choice here is obvious and the
    /// deferral shipped a world-readable private key.
    pub fn load_or_create(path: &Path) -> Result<Self> {
        match std::fs::read(path) {
            Ok(bytes) => {
                let secret: [u8; 32] = bytes.as_slice().try_into().map_err(|_| Error::Malformed)?;
                Ok(Self::from_bytes(&secret))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let me = Self::generate();
                if let Some(parent) = path.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                write_private(path, &me.signing.to_bytes())?;
                Ok(me)
            }
            Err(e) => Err(Error::Io(e)),
        }
    }

    pub fn id(&self) -> PeerId {
        self.id
    }

    pub fn public_key(&self) -> VerifyingKey {
        self.signing.verifying_key()
    }

    /// The private key, for persisting. Nothing else should ask.
    pub fn secret_bytes(&self) -> [u8; 32] {
        self.signing.to_bytes()
    }

    /// PKCS#8 encoding of the private key, for handing to a TLS stack.
    pub fn to_pkcs8(&self) -> Result<Vec<u8>> {
        use ed25519_dalek::pkcs8::EncodePrivateKey;
        Ok(self
            .signing
            .to_pkcs8_der()
            .map_err(|_| Error::Malformed)?
            .as_bytes()
            .to_vec())
    }

    /// Signs a challenge, proving possession of the key behind our id.
    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.signing.sign(message).to_bytes()
    }
}

/// Writes a secret so that only its owner can read it.
///
/// Created with the mode already set rather than written and then chmod-ed:
/// between those two calls the key would be readable, which is a small window
/// and an avoidable one.
#[cfg(unix)]
fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(bytes)
}

/// On Windows the file inherits the directory's ACL, which for a per-user
/// application data directory already excludes other users. There is no umask
/// equivalent to get wrong.
#[cfg(windows)]
fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    std::fs::write(path, bytes)
}

/// A peer's id is the hash of its public key, not the key itself.
///
/// Hashing keeps ids a fixed 32 bytes whatever the key type, and means a future
/// change of algorithm does not change what an id looks like.
pub fn peer_id_of(key: &VerifyingKey) -> PeerId {
    PeerId(*blake3::hash(key.as_bytes()).as_bytes())
}

/// Checks that a signature was made by the key behind `expected`.
///
/// Both halves matter: the signature has to verify **and** the key has to hash
/// to the id we were expecting. Checking only the signature would let any valid
/// key impersonate any peer.
pub fn verify(
    expected: &PeerId,
    key: &VerifyingKey,
    message: &[u8],
    signature: &[u8; 64],
) -> Result<()> {
    if peer_id_of(key) != *expected {
        return Err(Error::BadSignature);
    }
    key.verify(message, &Signature::from_bytes(signature))
        .map_err(|_| Error::BadSignature)
}
