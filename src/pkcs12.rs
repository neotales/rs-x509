//! Password-protected PKCS#12 (PFX) bundles for one private key and its certificates.
//!
//! This profile uses PBES2 with PBKDF2-HMAC-SHA256 and AES-256-CBC, and a
//! SHA-256 MAC with the RFC 7292 Appendix B KDF (not PBKDF2). It does not
//! support PBMAC1, legacy RC2, 3DES or SHA-1 protection, or bundles without a
//! MAC. Import checks the password MAC and leaf key match, not certificate
//! signatures, roles, or trust. A MAC under a shared or empty passphrase
//! does not establish the sender's identity.
//!
//! This crate wipes its zeroizing buffers on drop. The underlying pure-Rust
//! `hmac` and `digest` backends may leave transient scratch copies, and
//! `rsa` may retain CRT copies outside that wiping. This is not a guarantee
//! that all secret material is erased.

use std::{error::Error, fmt};

use zeroize::Zeroizing;

use crate::{BuilderError, Certificate, PrivateKey};

mod crypto;
mod wire;

pub(crate) use wire::{decode_encrypted_pkcs8, encode_encrypted_pkcs8};

/// Default iteration count for each export KDF.
pub const DEFAULT_ITERATIONS: u32 = 100_000;
/// Minimum iteration count for export and strict import.
pub const MIN_ITERATIONS: u32 = 2_048;
/// Maximum iteration count per KDF for export and import.
pub const MAX_ITERATIONS: u32 = 1_000_000;
/// Maximum size of a DER PFX, in bytes.
pub const MAX_PFX_BYTES: usize = 4 * 1024 * 1024;
/// Maximum number of bags, including the key and leaf certificate.
pub const MAX_BAGS: usize = 64;

const MAX_PASSWORD_BYTES: usize = 4096;
const MAX_NAME_BYTES: usize = 4096; // BMPString content length, not UTF-8 length.

/// Work and passphrase requirements for [`Pkcs12::from_der_with_policy`].
///
/// Use [`Self::strict`] (also the default) unless you need to read a known
/// compatibility format. Relaxing the policy does not enable legacy algorithms
/// or noncanonical DER.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Pkcs12ImportPolicy {
    min_iterations: u32,
    max_iterations: u32,
    min_salt_len: usize,
    allow_empty_password: bool,
    allow_default_mac_iterations_one: bool,
}

impl Pkcs12ImportPolicy {
    /// Requires 2,048–1,000,000 iterations and at least eight salt bytes for
    /// both MAC and PBES2 KDFs. Rejects empty passphrases and omitted MAC counts.
    #[must_use]
    pub const fn strict() -> Self {
        Self {
            min_iterations: MIN_ITERATIONS,
            max_iterations: MAX_ITERATIONS,
            min_salt_len: 8,
            allow_empty_password: false,
            allow_default_mac_iterations_one: false,
        }
    }

    /// Sets the minimum count for both KDFs. Counts must still be positive.
    /// A minimum of 1 or less allows an omitted MAC count (effective count 1),
    /// but never an explicitly encoded MAC count of 1.
    #[must_use]
    pub const fn min_iterations(mut self, iterations: u32) -> Self {
        self.min_iterations = iterations;
        self.allow_default_mac_iterations_one = iterations <= 1;
        self
    }

    /// Sets the upper bound for either KDF, capped at [`MAX_ITERATIONS`].
    /// The total PBES2 work budget is twice the effective upper bound.
    #[must_use]
    pub const fn max_iterations(mut self, iterations: u32) -> Self {
        self.max_iterations = if iterations > MAX_ITERATIONS {
            MAX_ITERATIONS
        } else {
            iterations
        };
        self
    }

    /// Sets the minimum salt length in bytes for both KDFs. Empty salts
    /// remain invalid.
    #[must_use]
    pub const fn min_salt_len(mut self, bytes: usize) -> Self {
        self.min_salt_len = bytes;
        self
    }

    /// Allows an empty import passphrase for compatibility, not protection.
    /// This does not change the iteration or salt requirements.
    #[must_use]
    pub const fn allow_empty_password(mut self, allow: bool) -> Self {
        self.allow_empty_password = allow;
        self
    }
}

impl Default for Pkcs12ImportPolicy {
    fn default() -> Self {
        Self::strict()
    }
}

/// A PKCS#12 operation failed. Errors do not contain input data.
#[derive(Debug)]
#[non_exhaustive]
pub enum Pkcs12Error {
    /// The PFX or an embedded value is not well-formed DER for its schema.
    InvalidDer,
    /// The PFX uses an unsupported format, bag type, or protection algorithm.
    UnsupportedFormat,
    /// Export or the import policy requires a nonempty passphrase.
    EmptyPassword,
    /// The passphrase is too long or contains NUL or a non-BMP character.
    InvalidPassword,
    /// The friendly name is too long or contains control or non-BMP characters.
    InvalidFriendlyName,
    /// The PFX exceeds the byte, bag, or safe count limit.
    LimitExceeded,
    /// A KDF count is outside policy or the total PBES2 work budget is exhausted.
    IterationLimit,
    /// A MAC or PBES2 salt is shorter than the import policy permits.
    SaltTooShort,
    /// The password is incorrect or the authenticated content has changed.
    InvalidMac,
    /// No certificate matches the private key and bag identifiers.
    KeyMismatch,
    /// No private key is present.
    MissingKey,
    /// More than one private key is present, or certificates tie at the best
    /// match rank. Matching `localKeyId` and public key outrank a public-key
    /// match alone; certificates with conflicting IDs are excluded.
    AmbiguousIdentity,
    /// The operating system could not supply randomness.
    Entropy,
    /// An embedded certificate or key operation failed.
    Pki(BuilderError),
}

impl fmt::Display for Pkcs12Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidDer => "invalid PKCS#12 encoding",
            Self::UnsupportedFormat => "unsupported PKCS#12 format or algorithm",
            Self::EmptyPassword => "PKCS#12 requires a nonempty passphrase",
            Self::InvalidPassword => "PKCS#12 passphrase exceeds 4096 UTF-8 bytes or is not NUL-free BMP text",
            Self::InvalidFriendlyName => "PKCS#12 friendly name exceeds 4096 BMPString bytes or contains unsupported characters",
            Self::LimitExceeded => "PKCS#12 size or object count limit exceeded",
            Self::IterationLimit => "PKCS#12 KDF iteration limit exceeded or count out of range",
            Self::SaltTooShort => "PKCS#12 KDF salt is shorter than the import policy permits",
            Self::InvalidMac => "PKCS#12 MAC verification failed",
            Self::KeyMismatch => "PKCS#12 certificate does not match the private key",
            Self::MissingKey => "PKCS#12 contains no private key",
            Self::AmbiguousIdentity => "PKCS#12 contains multiple keys or a tie for the matching certificate",
            Self::Entropy => "operating-system entropy unavailable",
            Self::Pki(error) => return write!(f, "PKCS#12: {error}"),
        })
    }
}

impl Error for Pkcs12Error {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Pki(error) => Some(error),
            _ => None,
        }
    }
}

impl From<BuilderError> for Pkcs12Error {
    fn from(error: BuilderError) -> Self {
        Self::Pki(error)
    }
}

/// Exports a matched certificate and private key with optional extra certificates.
///
/// The extra certificates are stored in the supplied order without validation.
pub struct Pkcs12Builder<'a> {
    certificate: &'a Certificate,
    private_key: &'a PrivateKey,
    local_key_id: [u8; 20],
    chain: Vec<&'a Certificate>,
    friendly_name: Option<String>,
    iterations: u32,
}

impl fmt::Debug for Pkcs12Builder<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pkcs12Builder")
            .field("extra_certificates", &self.chain.len())
            .field("iterations", &self.iterations)
            .finish_non_exhaustive()
    }
}

impl<'a> Pkcs12Builder<'a> {
    /// Borrows the certificate and key, and checks that their public keys match.
    /// Defaults to [`DEFAULT_ITERATIONS`] with no friendly name or extra
    /// certificates.
    ///
    /// # Errors
    /// Rejects an invalid or unsupported public key, or a certificate and key mismatch.
    pub fn new(
        certificate: &'a Certificate,
        private_key: &'a PrivateKey,
    ) -> Result<Self, Pkcs12Error> {
        let public = certificate.public_key()?;
        if !public.same_key(&private_key.public_key()) {
            return Err(Pkcs12Error::KeyMismatch);
        }
        Ok(Self {
            certificate,
            private_key,
            local_key_id: public.key_identifier(),
            chain: Vec::new(),
            friendly_name: None,
            iterations: DEFAULT_ITERATIONS,
        })
    }

    /// Replaces the extra certificates. [`Self::build`] rejects more than 62.
    #[must_use]
    pub fn chain(mut self, certs: impl IntoIterator<Item = &'a Certificate>) -> Self {
        self.chain = certs.into_iter().take(MAX_BAGS - 1).collect();
        self
    }

    /// Sets the name on the leaf and key bags. [`Self::build`] checks that it
    /// fits in 4096 bytes of `BMPString` and contains no control or non-BMP
    /// characters.
    #[must_use]
    pub fn friendly_name(mut self, name: impl Into<String>) -> Self {
        self.friendly_name = Some(name.into());
        self
    }

    /// Sets all three KDF counts. [`Self::build`] checks the export range
    /// [`MIN_ITERATIONS`] through [`MAX_ITERATIONS`], inclusive.
    #[must_use]
    pub const fn iterations(mut self, iterations: u32) -> Self {
        self.iterations = iterations;
        self
    }

    /// Exports a DER PFX with fresh salts and IVs in a zeroizing buffer.
    ///
    /// Each KDF uses [`DEFAULT_ITERATIONS`] unless overridden. No friendly
    /// name or extra certificates are included unless supplied.
    /// Use a strong, unique passphrase. The caller still owns the passphrase
    /// and must protect it and any copies of the exported bundle.
    ///
    /// # Errors
    /// Rejects invalid options, empty passphrases, passphrases over 4096 UTF-8
    /// bytes or containing NUL or non-BMP characters, and bundles over the
    /// size or bag limit. Returns an error if key encoding or entropy fails.
    pub fn build(&self, passphrase: &str) -> Result<Zeroizing<Vec<u8>>, Pkcs12Error> {
        if passphrase.is_empty() {
            return Err(Pkcs12Error::EmptyPassword);
        }
        if !(MIN_ITERATIONS..=MAX_ITERATIONS).contains(&self.iterations) {
            return Err(Pkcs12Error::IterationLimit);
        }
        if self.chain.len() > MAX_BAGS - 2 {
            return Err(Pkcs12Error::LimitExceeded);
        }
        wire::encode(self, passphrase)
    }
}

/// An authenticated PFX with one decrypted private key and its matching certificate.
pub struct Pkcs12 {
    certificate: Certificate,
    private_key: PrivateKey,
    additional_certificates: Vec<Certificate>,
    friendly_name: Option<String>,
}

impl fmt::Debug for Pkcs12 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pkcs12")
            .field("private_key", &"[REDACTED]")
            .field("extra_certificates", &self.additional_certificates.len())
            .finish_non_exhaustive()
    }
}

impl Pkcs12 {
    /// Authenticates and imports an exact DER PFX using [`Pkcs12ImportPolicy::strict`].
    ///
    /// Supports PBES2 (PBKDF2-HMAC-SHA256 and AES-256-CBC) with a SHA-256 MAC
    /// using the RFC 7292 Appendix B KDF, not PBMAC1 or legacy protection.
    /// The only certificate guarantee is that the selected leaf's public key
    /// matches the private key. Additional certificates are unvalidated, in
    /// wire order: they are not verified CAs, a validated chain, or trust anchors.
    ///
    /// # Errors
    /// Returns the same errors as [`Self::from_der_with_policy`].
    pub fn from_der(der: &[u8], passphrase: &str) -> Result<Self, Pkcs12Error> {
        Self::from_der_with_policy(der, passphrase, &Pkcs12ImportPolicy::strict())
    }

    /// Imports the same DER profile as [`Self::from_der`] with a custom policy.
    ///
    /// Checks MAC policy before deriving its key, verifies the MAC before
    /// decrypting, and checks each PBES2 KDF against policy before deriving
    /// its key. The leaf selection requires a public-key match and prefers
    /// matching `localKeyId` values; conflicting IDs are excluded and ties
    /// at the best rank fail. No certificate signatures, roles, or trust are
    /// verified. Additional certificates are unvalidated, in wire order:
    /// they are not verified CAs, a validated chain, or trust anchors.
    ///
    /// # Errors
    /// Rejects unsupported or invalid DER, policy violations (including
    /// empty passphrases unless allowed), passphrases over 4096 UTF-8 bytes
    /// or containing NUL or non-BMP characters, failed MAC checks, size
    /// limit violations, and missing, mismatched, or ambiguous identities.
    pub fn from_der_with_policy(
        der: &[u8],
        passphrase: &str,
        policy: &Pkcs12ImportPolicy,
    ) -> Result<Self, Pkcs12Error> {
        if passphrase.is_empty() && !policy.allow_empty_password {
            return Err(Pkcs12Error::EmptyPassword);
        }
        if der.len() > MAX_PFX_BYTES {
            return Err(Pkcs12Error::LimitExceeded);
        }
        wire::decode(der, passphrase, policy)
    }

    /// Borrows the certificate whose public key matches the private key.
    #[must_use]
    pub const fn certificate(&self) -> &Certificate {
        &self.certificate
    }

    /// Borrows the recovered private key.
    #[must_use]
    pub const fn private_key(&self) -> &PrivateKey {
        &self.private_key
    }

    /// Borrows the remaining, unvalidated certificates in wire order.
    /// They are not verified CAs, a validated chain, or trust anchors.
    #[must_use]
    pub fn additional_certificates(&self) -> &[Certificate] {
        &self.additional_certificates
    }

    /// Returns the key bag's friendly name, or the leaf bag's if the key has none.
    #[must_use]
    pub fn friendly_name(&self) -> Option<&str> {
        self.friendly_name.as_deref()
    }

    /// Consumes the bundle, returning its leaf, key, and remaining certificates.
    /// Discards the friendly name; read it first if needed.
    #[must_use]
    pub fn into_parts(self) -> (Certificate, PrivateKey, Vec<Certificate>) {
        (
            self.certificate,
            self.private_key,
            self.additional_certificates,
        )
    }
}
