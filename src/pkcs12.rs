//! Password-protected PKCS#12 (PFX) bundles for one private key and its certificates.
//!
//! This profile uses PBES2 with PBKDF2-HMAC-SHA256 and AES-256-CBC, and a
//! SHA-256 MAC with the RFC 7292 PKCS#12 KDF. It does not read legacy ciphers,
//! SHA-1 MACs, or bundles without a MAC. Import checks the password MAC and the
//! leaf key match, not certificate signatures, roles, or trust.

use std::{error::Error, fmt};

use zeroize::Zeroizing;

use crate::{BuilderError, Certificate, PrivateKey};

mod crypto;
mod wire;

/// Default iteration count for each export KDF.
pub const DEFAULT_ITERATIONS: u32 = 100_000;
/// Minimum iteration count for export. Import accepts positive counts below this.
pub const MIN_ITERATIONS: u32 = 2_048;
/// Maximum iteration count per KDF for export and import.
pub const MAX_ITERATIONS: u32 = 1_000_000;
/// Maximum size of a DER PFX, in bytes.
pub const MAX_PFX_BYTES: usize = 4 * 1024 * 1024;
/// Maximum number of bags, including the key and leaf certificate.
pub const MAX_BAGS: usize = 64;

const MAX_PASSWORD_BYTES: usize = 4096;
const MAX_NAME_BYTES: usize = 4096; // BMPString content length, not UTF-8 length.

/// A PKCS#12 operation failed. Errors do not contain input data.
#[derive(Debug)]
#[non_exhaustive]
pub enum Pkcs12Error {
    /// The PFX or an embedded value is not well-formed DER for its schema.
    InvalidDer,
    /// The PFX uses an unsupported format, bag type, or protection algorithm.
    UnsupportedFormat,
    /// Export requires a nonempty passphrase.
    EmptyPassword,
    /// The passphrase is too long or contains NUL or a non-BMP character.
    InvalidPassword,
    /// The friendly name is too long or contains control or non-BMP characters.
    InvalidFriendlyName,
    /// The PFX exceeds the byte, bag, or safe count limit.
    LimitExceeded,
    /// A KDF count is outside policy or the total PBES2 work budget is exhausted.
    IterationLimit,
    /// The password is incorrect or the authenticated content has changed.
    InvalidMac,
    /// No certificate matches the private key and bag identifiers.
    KeyMismatch,
    /// No private key is present.
    MissingKey,
    /// More than one private key or matching certificate is present.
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
            Self::EmptyPassword => "PKCS#12 export requires a nonempty passphrase",
            Self::InvalidPassword => "PKCS#12 passphrase exceeds 4096 UTF-8 bytes or is not NUL-free BMP text",
            Self::InvalidFriendlyName => "PKCS#12 friendly name exceeds 4096 BMPString bytes or contains unsupported characters",
            Self::LimitExceeded => "PKCS#12 size or object count limit exceeded",
            Self::IterationLimit => "PKCS#12 KDF iteration limit exceeded or count out of range",
            Self::InvalidMac => "PKCS#12 MAC verification failed",
            Self::KeyMismatch => "PKCS#12 certificate does not match the private key",
            Self::MissingKey => "PKCS#12 contains no private key",
            Self::AmbiguousIdentity => "PKCS#12 contains more than one key or matching certificate",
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
    /// fits in 4096 bytes of `BMPString` and contains no control characters.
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
    ca_certificates: Vec<Certificate>,
    friendly_name: Option<String>,
}

impl fmt::Debug for Pkcs12 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pkcs12")
            .field("private_key", &"[REDACTED]")
            .field("extra_certificates", &self.ca_certificates.len())
            .finish_non_exhaustive()
    }
}

impl Pkcs12 {
    /// Authenticates and imports an exact DER PFX using [`MAX_ITERATIONS`].
    ///
    /// # Errors
    /// Returns the same errors as [`Self::from_der_with_max_iterations`].
    pub fn from_der(der: &[u8], passphrase: &str) -> Result<Self, Pkcs12Error> {
        Self::from_der_with_max_iterations(der, passphrase, MAX_ITERATIONS)
    }

    /// Authenticates before decrypting. Limits each KDF to `max_iterations`
    /// (capped at [`MAX_ITERATIONS`]) and total PBES2 iterations to twice that
    /// count. Accepts empty passphrases for import only.
    ///
    /// # Errors
    /// Rejects unsupported or invalid DER, passphrases over 4096 UTF-8 bytes
    /// or containing NUL or non-BMP characters, failed MAC checks, size and
    /// work limit violations, and missing, mismatched, or ambiguous identities.
    pub fn from_der_with_max_iterations(
        der: &[u8],
        passphrase: &str,
        max_iterations: u32,
    ) -> Result<Self, Pkcs12Error> {
        if der.len() > MAX_PFX_BYTES {
            return Err(Pkcs12Error::LimitExceeded);
        }
        wire::decode(der, passphrase, max_iterations.min(MAX_ITERATIONS))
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

    /// Borrows the remaining certificates in wire order, without role or trust checks.
    #[must_use]
    pub fn ca_certificates(&self) -> &[Certificate] {
        &self.ca_certificates
    }

    /// Returns the key bag's friendly name, or the leaf bag's if the key has none.
    #[must_use]
    pub fn friendly_name(&self) -> Option<&str> {
        self.friendly_name.as_deref()
    }

    /// Consumes the bundle, returning its leaf, key, and remaining certificates.
    #[must_use]
    pub fn into_parts(self) -> (Certificate, PrivateKey, Vec<Certificate>) {
        (self.certificate, self.private_key, self.ca_certificates)
    }
}
