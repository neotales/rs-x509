//! OpenSSH certificate parsing and verification.
//!
//! This module implements the OpenSSH certificate formats for Ed25519, RSA,
//! and the NIST P-256, P-384, and P-521 ECDSA curves. Enable `ssh-mldsa`
//! for Go-vendor ML-DSA and composite certificates. Certificate subjects
//! and signature keys are represented as normal public-key blobs; a signature
//! key must not itself be a certificate. The verification boundary accepts a
//! raw 32-byte Ed25519 point or an `ssh-ed25519` blob for an Ed25519 CA. Other
//! CAs are supplied as their normal public-key blobs. Signature checks use
//! pure-Rust cryptographic primitives (`ed25519-dalek`, `p256`/`p384`/`p521`, `rsa`, `ml-dsa`).
//!
//! The module does not issue certificates or sign anything. The signed bytes
//! are the raw certificate prefix through the end of the signature-key string;
//! they are not wrapped in another SSH string before verification.

use std::{fmt, net::IpAddr};

use ed25519_dalek;
use p256;
use p256::ecdsa::signature::hazmat::PrehashVerifier as P256PrehashVerifier;
use p384;
use p384::ecdsa::signature::hazmat::PrehashVerifier as P384PrehashVerifier;
use p521;
use p521::ecdsa::signature::hazmat::PrehashVerifier as P521PrehashVerifier;
use rsa;
use rsa::traits::PublicKeyParts as _;
use sha2::{self, Digest};

use crate::rsa_components::uint_to_be as rsa_uint_to_be;
pub use crate::ssh_wire::WireError;
use crate::ssh_wire::{Reader, Writer};

const ECDSA_UNCOMPRESSED_POINT_TAG: u8 = 0x04;
const P256_POINT_LENGTH: usize = 65;
const P384_POINT_LENGTH: usize = 97;
const P521_POINT_LENGTH: usize = 133;
const P256_SCALAR_LENGTH: usize = 32;
const P384_SCALAR_LENGTH: usize = 48;
const P521_SCALAR_LENGTH: usize = 66;
const RSA_SHA2_256: &str = "rsa-sha2-256";
const RSA_SHA2_512: &str = "rsa-sha2-512";

/// Maximum complete OpenSSH certificate wire size.
pub const MAX_CERTIFICATE_BYTES: usize = 1024 * 1024;
/// Maximum principals per certificate.
pub const MAX_PRINCIPALS: usize = 256;
/// Maximum critical options per certificate.
pub const MAX_OPTIONS: usize = 256;
/// Maximum extensions per certificate.
pub const MAX_EXTENSIONS: usize = 256;

/// The plain Ed25519 public-key and signature algorithm.
pub const SSH_ED25519: &str = "ssh-ed25519";

/// The plain RSA public-key algorithm.
pub const SSH_RSA: &str = "ssh-rsa";

/// The plain NIST P-256 ECDSA public-key and signature algorithm.
pub const SSH_ECDSA_SHA2_NISTP256: &str = "ecdsa-sha2-nistp256";

/// The plain NIST P-384 ECDSA public-key and signature algorithm.
pub const SSH_ECDSA_SHA2_NISTP384: &str = "ecdsa-sha2-nistp384";

/// The plain NIST P-521 ECDSA public-key and signature algorithm.
pub const SSH_ECDSA_SHA2_NISTP521: &str = "ecdsa-sha2-nistp521";

/// The OpenSSH Ed25519 certificate algorithm.
pub const SSH_ED25519_CERT_V01: &str = "ssh-ed25519-cert-v01@openssh.com";

/// OpenSSH 10.6+ / `draft-ietf-sshm-composite-sigs-01` composite ML-DSA-44 + Ed25519 public key algorithm.
pub const SSH_MLDSA44_ED25519: &str = "ssh-mldsa44-ed25519";
/// OpenSSH 10.6+ / `draft-ietf-sshm-composite-sigs-01` composite ML-DSA-44 + Ed25519 certificate algorithm.
pub const SSH_MLDSA44_ED25519_CERT: &str = "ssh-mldsa44-ed25519-cert";
/// OpenSSH 10.6+ / `draft-ietf-sshm-composite-sigs-01` composite ML-DSA-87 + ECDSA P-384 public key algorithm.
pub const SSH_MLDSA87_P384: &str = "ssh-mldsa87-p384";
/// OpenSSH 10.6+ / `draft-ietf-sshm-composite-sigs-01` composite ML-DSA-87 + ECDSA P-384 certificate algorithm.
pub const SSH_MLDSA87_P384_CERT: &str = "ssh-mldsa87-p384-cert";

/// Go x/crypto v0.59.0 vendor certificate name (not defined by draft-08).
/// See <https://cs.opensource.google/go/x/crypto/+/refs/tags/v0.59.0:ssh/certs.go>.
pub const SSH_MLDSA44_CERT_V01: &str = "ssh-mldsa-44-cert-v01@golang.org";
/// Go x/crypto v0.59.0 vendor certificate name (not defined by draft-08).
pub const SSH_MLDSA65_CERT_V01: &str = "ssh-mldsa-65-cert-v01@golang.org";
/// Go x/crypto v0.59.0 vendor certificate name (not defined by draft-08).
pub const SSH_MLDSA87_CERT_V01: &str = "ssh-mldsa-87-cert-v01@golang.org";

/// The OpenSSH RSA certificate algorithm.
pub const SSH_RSA_CERT_V01: &str = "ssh-rsa-cert-v01@openssh.com";

/// The OpenSSH NIST P-256 ECDSA certificate algorithm.
pub const SSH_ECDSA_SHA2_NISTP256_CERT_V01: &str = "ecdsa-sha2-nistp256-cert-v01@openssh.com";

/// The OpenSSH NIST P-384 ECDSA certificate algorithm.
pub const SSH_ECDSA_SHA2_NISTP384_CERT_V01: &str = "ecdsa-sha2-nistp384-cert-v01@openssh.com";

/// The OpenSSH NIST P-521 ECDSA certificate algorithm.
pub const SSH_ECDSA_SHA2_NISTP521_CERT_V01: &str = "ecdsa-sha2-nistp521-cert-v01@openssh.com";

/// The certificate algorithms accepted by this module.
pub const SUPPORTED_CERTIFICATE_ALGORITHMS: &[&str] = &[
    SSH_ED25519_CERT_V01,
    SSH_RSA_CERT_V01,
    SSH_ECDSA_SHA2_NISTP256_CERT_V01,
    SSH_ECDSA_SHA2_NISTP384_CERT_V01,
    SSH_ECDSA_SHA2_NISTP521_CERT_V01,
    #[cfg(feature = "ssh-mldsa")]
    SSH_MLDSA44_ED25519_CERT,
    #[cfg(feature = "ssh-mldsa")]
    SSH_MLDSA87_P384_CERT,
    #[cfg(feature = "ssh-mldsa")]
    SSH_MLDSA44_CERT_V01,
    #[cfg(feature = "ssh-mldsa")]
    SSH_MLDSA65_CERT_V01,
    #[cfg(feature = "ssh-mldsa")]
    SSH_MLDSA87_CERT_V01,
];

/// The certificate type value for a user certificate.
pub const CERTIFICATE_TYPE_USER: u32 = 1;

/// The certificate type value for a host certificate.
pub const CERTIFICATE_TYPE_HOST: u32 = 2;

/// The length of an Ed25519 compressed public point.
pub const ED25519_PUBLIC_KEY_LENGTH: usize = 32;

/// The length of an Ed25519 signature.
pub const ED25519_SIGNATURE_LENGTH: usize = 64;

/// The name of the `source-address` critical option.
pub const CRITICAL_OPTION_SOURCE_ADDRESS: &str = "source-address";

/// The name of the `force-command` critical option.
pub const CRITICAL_OPTION_FORCE_COMMAND: &str = "force-command";

/// The role asserted by a parsed certificate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CertificateType {
    /// A certificate intended for user authentication.
    User,
    /// A certificate intended for host authentication.
    Host,
}

impl CertificateType {
    /// Converts a certificate type to its OpenSSH wire value.
    #[must_use]
    pub const fn as_u32(self) -> u32 {
        match self {
            Self::User => CERTIFICATE_TYPE_USER,
            Self::Host => CERTIFICATE_TYPE_HOST,
        }
    }

    /// Converts an OpenSSH wire value to a certificate type.
    #[must_use]
    pub const fn from_u32(value: u32) -> Option<Self> {
        match value {
            CERTIFICATE_TYPE_USER => Some(Self::User),
            CERTIFICATE_TYPE_HOST => Some(Self::Host),
            _ => None,
        }
    }
}

/// A safe error produced while parsing or verifying an OpenSSH certificate.
///
/// Error values never contain certificate bytes, option data, public-key
/// points, or signature bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum CertificateError {
    /// An RFC 4251 primitive was malformed, truncated, or oversized.
    Wire(WireError),
    /// The certificate or embedded key algorithm is not supported.
    UnsupportedAlgorithm,
    /// A fixed-size public-key or signature field has the wrong length.
    InvalidFieldLength,
    /// An embedded public point or key is malformed or weak.
    InvalidPublicKey,
    /// The certificate role is neither user nor host.
    InvalidCertificateType,
    /// The certificate identifier is not valid UTF-8.
    InvalidIdentifier,
    /// A principal is not valid UTF-8.
    InvalidPrincipal,
    /// The validity interval is empty or otherwise malformed.
    InvalidValidityWindow,
    /// A critical option is malformed.
    InvalidCriticalOption,
    /// A critical option contains invalid SSH framing.
    CriticalOptionWire(WireError),
    /// An extension contains invalid SSH framing.
    ExtensionWire(WireError),
    /// The certificate or one of its nested lists exceeds its size limit.
    LimitExceeded,
    /// An RSA subject or CA modulus is smaller than allowed by policy.
    RsaKeyTooSmall,
    /// The client address is outside the signed `source-address` ranges.
    SourceAddressMismatch,
    /// A `source-address` restriction requires a trusted client IP.
    MissingClientIp,
    /// An option or extension name is not valid UTF-8.
    InvalidOptionName,
    /// An option or extension name occurs more than once.
    DuplicateOption,
    /// Options or extensions are not in strict lexical name order.
    UnsortedOptions,
    /// The reserved certificate field is not empty.
    NonEmptyReserved,
    /// The signature-key field is a certificate or has another invalid shape.
    CertificateSignatureKey,
    /// The certificate's signature key differs from the trusted CA key.
    SignatureKeyMismatch,
    /// The supplied CA public key is malformed.
    InvalidCaPublicKey,
    /// A critical option is unknown or has no explicit enforcement policy.
    CriticalOptionNotAllowed,
    /// The certificate role does not match the expected role.
    TypeMismatch,
    /// The expected principal is not listed by the certificate.
    PrincipalMismatch,
    /// The certificate is not valid yet at the supplied timestamp.
    NotYetValid,
    /// The certificate is expired at the supplied timestamp.
    Expired,
    /// The detached certificate signature is invalid.
    InvalidSignature,
    /// Bytes remain after a defined certificate or embedded blob.
    TrailingData,
}

impl fmt::Display for CertificateError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Wire(error) => write!(formatter, "SSH certificate wire error: {error}"),
            Self::UnsupportedAlgorithm => {
                formatter.write_str("SSH certificate algorithm is unsupported")
            }
            Self::InvalidFieldLength => {
                formatter.write_str("SSH certificate field has an invalid length")
            }
            Self::InvalidPublicKey => formatter.write_str("SSH certificate public key is invalid"),
            Self::InvalidCertificateType => formatter.write_str("SSH certificate type is invalid"),
            Self::InvalidIdentifier => formatter.write_str("SSH certificate identifier is invalid"),
            Self::InvalidPrincipal => formatter.write_str("SSH certificate principal is invalid"),
            Self::InvalidValidityWindow => {
                formatter.write_str("SSH certificate validity window is invalid")
            }
            Self::InvalidCriticalOption => {
                formatter.write_str("SSH certificate critical option is invalid")
            }
            Self::CriticalOptionWire(error) => {
                write!(
                    formatter,
                    "SSH certificate critical option wire error: {error}"
                )
            }
            Self::ExtensionWire(error) => {
                write!(formatter, "SSH certificate extension wire error: {error}")
            }
            Self::LimitExceeded => formatter.write_str("SSH certificate exceeds a size limit"),
            Self::RsaKeyTooSmall => {
                formatter.write_str("SSH certificate RSA key is below the policy minimum")
            }
            Self::SourceAddressMismatch => {
                formatter.write_str("client IP does not match the SSH certificate source-address")
            }
            Self::MissingClientIp => {
                formatter.write_str("SSH certificate source-address requires a trusted client IP")
            }
            Self::InvalidOptionName => {
                formatter.write_str("SSH certificate option name is invalid")
            }
            Self::DuplicateOption => {
                formatter.write_str("SSH certificate option name is duplicated")
            }
            Self::UnsortedOptions => {
                formatter.write_str("SSH certificate options are not strictly sorted")
            }
            Self::NonEmptyReserved => {
                formatter.write_str("SSH certificate reserved field is not empty")
            }
            Self::CertificateSignatureKey => {
                formatter.write_str("SSH certificate signature key is invalid")
            }
            Self::SignatureKeyMismatch => {
                formatter.write_str("SSH certificate signature key does not match the CA key")
            }
            Self::InvalidCaPublicKey => {
                formatter.write_str("SSH certificate CA public key is invalid")
            }
            Self::CriticalOptionNotAllowed => formatter
                .write_str("SSH certificate contains a critical option that is not allowed"),
            Self::TypeMismatch => {
                formatter.write_str("SSH certificate type does not match the expected type")
            }
            Self::PrincipalMismatch => {
                formatter.write_str("SSH certificate does not contain the expected principal")
            }
            Self::NotYetValid => formatter.write_str("SSH certificate is not valid yet"),
            Self::Expired => formatter.write_str("SSH certificate is expired"),
            Self::InvalidSignature => formatter.write_str("SSH certificate signature is invalid"),
            Self::TrailingData => formatter.write_str("SSH certificate contains trailing data"),
        }
    }
}

impl std::error::Error for CertificateError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Wire(error) | Self::CriticalOptionWire(error) | Self::ExtensionWire(error) => {
                Some(error)
            }
            _ => None,
        }
    }
}

impl From<WireError> for CertificateError {
    fn from(error: WireError) -> Self {
        Self::Wire(error)
    }
}

/// One name/data pair from a certificate option or extension list.
///
/// The name is UTF-8 as required by the OpenSSH certificate format. Data is
/// intentionally exposed as raw bytes because option-specific encodings are
/// interpreted by the caller or by the explicitly parsed critical-option
/// accessors on [`Certificate`].
#[derive(Clone, Eq, PartialEq)]
pub struct CertificateOption {
    name: String,
    data: Vec<u8>,
}

impl CertificateOption {
    /// Returns the option or extension name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the option or extension data bytes.
    #[must_use]
    pub fn data(&self) -> &[u8] {
        &self.data
    }

    /// Returns the number of data bytes in this option.
    #[must_use]
    pub fn data_len(&self) -> usize {
        self.data.len()
    }
}

impl fmt::Debug for CertificateOption {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CertificateOption")
            .field("name", &self.name)
            .field("data_len", &self.data.len())
            .finish()
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum CertificateAlgorithm {
    #[cfg(feature = "ssh-mldsa")]
    Mldsa44Ed25519,
    #[cfg(feature = "ssh-mldsa")]
    Mldsa87P384,
    #[cfg(feature = "ssh-mldsa")]
    Mldsa44,
    #[cfg(feature = "ssh-mldsa")]
    Mldsa65,
    #[cfg(feature = "ssh-mldsa")]
    Mldsa87,
    Ed25519,
    Rsa,
    EcdsaP256,
    EcdsaP384,
    EcdsaP521,
}

impl CertificateAlgorithm {
    fn from_name(name: &[u8]) -> Option<Self> {
        match name {
            #[cfg(feature = "ssh-mldsa")]
            value if value == SSH_MLDSA44_ED25519_CERT.as_bytes() => Some(Self::Mldsa44Ed25519),
            #[cfg(feature = "ssh-mldsa")]
            value if value == SSH_MLDSA87_P384_CERT.as_bytes() => Some(Self::Mldsa87P384),
            #[cfg(feature = "ssh-mldsa")]
            value if value == SSH_MLDSA44_CERT_V01.as_bytes() => Some(Self::Mldsa44),
            #[cfg(feature = "ssh-mldsa")]
            value if value == SSH_MLDSA65_CERT_V01.as_bytes() => Some(Self::Mldsa65),
            #[cfg(feature = "ssh-mldsa")]
            value if value == SSH_MLDSA87_CERT_V01.as_bytes() => Some(Self::Mldsa87),
            value if value == SSH_ED25519_CERT_V01.as_bytes() => Some(Self::Ed25519),
            value if value == SSH_RSA_CERT_V01.as_bytes() => Some(Self::Rsa),
            value if value == SSH_ECDSA_SHA2_NISTP256_CERT_V01.as_bytes() => Some(Self::EcdsaP256),
            value if value == SSH_ECDSA_SHA2_NISTP384_CERT_V01.as_bytes() => Some(Self::EcdsaP384),
            value if value == SSH_ECDSA_SHA2_NISTP521_CERT_V01.as_bytes() => Some(Self::EcdsaP521),
            _ => None,
        }
    }

    const fn name(self) -> &'static str {
        match self {
            #[cfg(feature = "ssh-mldsa")]
            Self::Mldsa44Ed25519 => SSH_MLDSA44_ED25519_CERT,
            #[cfg(feature = "ssh-mldsa")]
            Self::Mldsa87P384 => SSH_MLDSA87_P384_CERT,
            #[cfg(feature = "ssh-mldsa")]
            Self::Mldsa44 => SSH_MLDSA44_CERT_V01,
            #[cfg(feature = "ssh-mldsa")]
            Self::Mldsa65 => SSH_MLDSA65_CERT_V01,
            #[cfg(feature = "ssh-mldsa")]
            Self::Mldsa87 => SSH_MLDSA87_CERT_V01,
            Self::Ed25519 => SSH_ED25519_CERT_V01,
            Self::Rsa => SSH_RSA_CERT_V01,
            Self::EcdsaP256 => SSH_ECDSA_SHA2_NISTP256_CERT_V01,
            Self::EcdsaP384 => SSH_ECDSA_SHA2_NISTP384_CERT_V01,
            Self::EcdsaP521 => SSH_ECDSA_SHA2_NISTP521_CERT_V01,
        }
    }

    const fn public_key_algorithm(self) -> &'static str {
        match self {
            #[cfg(feature = "ssh-mldsa")]
            Self::Mldsa44Ed25519 => SSH_MLDSA44_ED25519,
            #[cfg(feature = "ssh-mldsa")]
            Self::Mldsa87P384 => SSH_MLDSA87_P384,
            #[cfg(feature = "ssh-mldsa")]
            Self::Mldsa44 => "ssh-mldsa-44",
            #[cfg(feature = "ssh-mldsa")]
            Self::Mldsa65 => "ssh-mldsa-65",
            #[cfg(feature = "ssh-mldsa")]
            Self::Mldsa87 => "ssh-mldsa-87",
            Self::Ed25519 => SSH_ED25519,
            Self::Rsa => SSH_RSA,
            Self::EcdsaP256 => SSH_ECDSA_SHA2_NISTP256,
            Self::EcdsaP384 => SSH_ECDSA_SHA2_NISTP384,
            Self::EcdsaP521 => SSH_ECDSA_SHA2_NISTP521,
        }
    }

    const fn curve_name(self) -> Option<&'static str> {
        match self {
            Self::EcdsaP256 => Some("nistp256"),
            Self::EcdsaP384 => Some("nistp384"),
            Self::EcdsaP521 => Some("nistp521"),
            _ => None,
        }
    }
}

#[derive(Clone, Eq, PartialEq)]
struct SubjectPublicKey {
    blob: Vec<u8>,
    ed25519_point: Option<[u8; ED25519_PUBLIC_KEY_LENGTH]>,
    rsa_bits: Option<u32>,
}

/// A structurally parsed OpenSSH certificate.
///
/// [`parse_certificate`] validates the wire shape, fixed fields, nested
/// option encodings, and embedded key encodings, but cannot establish trust
/// without a CA key. Use [`verify_certificate`] to obtain a
/// [`VerifiedCertificate`] after signature and policy verification.
#[derive(Clone, Eq, PartialEq)]
pub struct Certificate {
    algorithm: CertificateAlgorithm,
    nonce: Vec<u8>,
    subject_public_key: SubjectPublicKey,
    serial: u64,
    role: CertificateType,
    key_id: String,
    principals: Vec<String>,
    valid_after: u64,
    valid_before: u64,
    critical_options: Vec<CertificateOption>,
    extensions: Vec<CertificateOption>,
    source_address: Option<Vec<u8>>,
    force_command: Option<Vec<u8>>,
    signature_key: Vec<u8>,
    signed_body: Vec<u8>,
    signature_blob: Vec<u8>,
}

impl Certificate {
    /// Returns this certificate's OpenSSH certificate algorithm.
    #[must_use]
    pub const fn algorithm(&self) -> &'static str {
        self.algorithm.name()
    }

    /// Returns the certificate nonce bytes.
    #[must_use]
    pub fn nonce(&self) -> &[u8] {
        &self.nonce
    }

    /// Returns the Ed25519 subject point when this is an Ed25519 certificate.
    ///
    /// Use [`Self::subject_public_key_blob`] for an algorithm-independent
    /// representation.
    #[must_use]
    pub fn subject_public_key(&self) -> Option<&[u8; ED25519_PUBLIC_KEY_LENGTH]> {
        self.subject_public_key.ed25519_point.as_ref()
    }

    /// Returns the subject's normal SSH public-key blob.
    ///
    /// The blob uses `ssh-ed25519`, `ssh-rsa`, or the matching plain ECDSA/ML-DSA
    /// algorithm rather than the certificate algorithm.
    #[must_use]
    pub fn subject_public_key_blob(&self) -> &[u8] {
        &self.subject_public_key.blob
    }

    /// Returns the certificate serial number.
    #[must_use]
    pub const fn serial(&self) -> u64 {
        self.serial
    }

    /// Returns the certificate role.
    #[must_use]
    pub const fn certificate_type(&self) -> CertificateType {
        self.role
    }

    /// Returns the human-readable certificate identifier.
    #[must_use]
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// Returns the principals listed by the certificate.
    #[must_use]
    pub fn principals(&self) -> &[String] {
        &self.principals
    }

    /// Returns the inclusive start of the validity interval.
    #[must_use]
    pub const fn valid_after(&self) -> u64 {
        self.valid_after
    }

    /// Returns the exclusive end of the validity interval.
    #[must_use]
    pub const fn valid_before(&self) -> u64 {
        self.valid_before
    }

    /// Returns all critical options in their wire order.
    #[must_use]
    pub fn critical_options(&self) -> &[CertificateOption] {
        &self.critical_options
    }

    /// Returns all extensions in their wire order.
    ///
    /// Unknown extensions are retained rather than rejected.
    #[must_use]
    pub fn extensions(&self) -> &[CertificateOption] {
        &self.extensions
    }

    /// Returns the parsed `source-address` value, if that allowed option was
    /// present.
    ///
    /// The bytes are returned without address-list enforcement.
    #[must_use]
    pub fn source_address(&self) -> Option<&[u8]> {
        self.source_address.as_deref()
    }

    /// Returns the parsed `force-command` value, if that allowed option was
    /// present.
    ///
    /// The bytes are returned without command enforcement.
    #[must_use]
    pub fn force_command(&self) -> Option<&[u8]> {
        self.force_command.as_deref()
    }

    /// Returns the normal SSH public-key blob recorded as the signature key.
    #[must_use]
    pub fn signature_key_blob(&self) -> &[u8] {
        &self.signature_key
    }
}

impl fmt::Debug for Certificate {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let critical_names: Vec<&str> = self
            .critical_options
            .iter()
            .map(CertificateOption::name)
            .collect();
        let extension_names: Vec<&str> = self
            .extensions
            .iter()
            .map(CertificateOption::name)
            .collect();
        formatter
            .debug_struct("Certificate")
            .field("algorithm", &self.algorithm())
            .field("nonce_len", &self.nonce.len())
            .field("subject_public_key", &"[redacted]")
            .field("serial", &self.serial)
            .field("certificate_type", &self.role)
            .field("key_id", &self.key_id)
            .field("principals", &self.principals)
            .field("valid_after", &self.valid_after)
            .field("valid_before", &self.valid_before)
            .field("critical_options", &critical_names)
            .field("extensions", &extension_names)
            .field("source_address_present", &self.source_address.is_some())
            .field("force_command_present", &self.force_command.is_some())
            .field("signature_key", &"[redacted]")
            .finish_non_exhaustive()
    }
}

impl fmt::Display for Certificate {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{} certificate {} for {:?}",
            self.algorithm(),
            self.serial,
            self.role
        )
    }
}

/// A certificate that passed signature, type, principal, time, and
/// critical-option policy verification.
///
/// Does not prove possession of the subject key, check revocation, or enforce
/// application-specific critical options. See [`VerificationPolicy`].
#[derive(Clone, Eq, PartialEq)]
pub struct VerifiedCertificate {
    certificate: Certificate,
}

impl VerifiedCertificate {
    /// Borrows the structurally parsed certificate fields.
    #[must_use]
    pub const fn certificate(&self) -> &Certificate {
        &self.certificate
    }

    /// Consumes the verified wrapper and returns its certificate fields.
    #[must_use]
    pub fn into_certificate(self) -> Certificate {
        self.certificate
    }
}

impl std::ops::Deref for VerifiedCertificate {
    type Target = Certificate;

    fn deref(&self) -> &Self::Target {
        &self.certificate
    }
}

impl AsRef<Certificate> for VerifiedCertificate {
    fn as_ref(&self) -> &Certificate {
        &self.certificate
    }
}

impl fmt::Debug for VerifiedCertificate {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VerifiedCertificate")
            .field("certificate", &self.certificate)
            .finish()
    }
}

impl fmt::Display for VerifiedCertificate {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.certificate.fmt(formatter)
    }
}

/// Parses an OpenSSH certificate without verifying its CA signature.
///
/// The returned value is not trusted. In particular, critical-option
/// authorization is not applied by this function; use [`verify_certificate`]
/// for that fail-closed check. The final signature string is required, and
/// the Ed25519 signature shape is checked during parsing. Cryptographic
/// verification of all supported algorithms is performed by
/// [`verify_certificate`].
///
/// # Errors
///
/// Returns [`CertificateError`] for a malformed wire value, unsupported
/// algorithm, invalid field, invalid nested option encoding, invalid
/// certificate type, or trailing data.
pub fn parse_certificate(certificate: &[u8]) -> Result<Certificate, CertificateError> {
    Ok(parse_certificate_internal(certificate)?.certificate)
}

#[cfg(feature = "inspect")]
pub(crate) fn verify_embedded_key(wire: &[u8]) -> Result<Certificate, CertificateError> {
    let parsed = parse_certificate_internal(wire)?;
    verify_public_key_signature(
        &parsed.signature_key,
        parsed.signature_blob,
        &wire[..parsed.signed_len],
    )?;
    Ok(parsed.certificate)
}

/// Parses and verifies an OpenSSH certificate.
///
/// `ca_public_key` may be either a raw 32-byte Ed25519 point or a complete
/// `ssh-ed25519` public-key blob for an Ed25519 CA. RSA, ECDSA and ML-DSA CAs are
/// supplied as their normal public-key blobs. The certificate's signature
/// must verify strictly with the embedded signature key, which must identify
/// the same key as `ca_public_key`. `allowed_critical_options` can only opt
/// into caller enforcement of `force-command`. Unknown critical options
/// always fail, and `source-address` cannot pass without a client IP. Use
/// [`verify_certificate_with_policy`] for `source-address`. Unknown extensions
/// are retained and ignored for authorization. `now` is a Unix timestamp
/// in seconds and must satisfy `valid_after <= now < valid_before`.
///
/// The expected principal is compared byte-for-byte with one of the nested
/// principal strings. An empty principal list therefore does not match a
/// concrete principal.
///
/// # Errors
///
/// Returns [`CertificateError`] for malformed data, an unsupported
/// algorithm, an invalid CA key, an invalid signature, a mismatched expected
/// type or principal, an invalid timestamp, or a critical option that is not
/// explicitly allowed.
pub fn verify_certificate(
    certificate: &[u8],
    expected_type: CertificateType,
    expected_principal: &str,
    now: u64,
    allowed_critical_options: &[&str],
    ca_public_key: &[u8],
) -> Result<VerifiedCertificate, CertificateError> {
    verify_certificate_with_policy(
        certificate,
        &VerificationPolicy::new(ca_public_key, expected_type, expected_principal, now)
            .allowed_critical_options(allowed_critical_options),
    )
}

/// CA pin and application policy for verifying an OpenSSH certificate.
///
/// Critical options are rejected by default. `force-command` and `source-address`
/// apply only to user certificates. Unknown critical options always fail.
#[derive(Clone, Copy, Debug)]
pub struct VerificationPolicy<'a> {
    expected_ca_key_blob: &'a [u8],
    expected_type: CertificateType,
    expected_principal: &'a str,
    now: u64,
    allow_force_command: bool,
    client_ip: Option<IpAddr>,
    allow_legacy_1024_rsa: bool,
}

impl<'a> VerificationPolicy<'a> {
    /// Pins a trusted CA blob (or raw 32-byte Ed25519 key), role, principal,
    /// and Unix timestamp in seconds. Rejects all critical options and RSA
    /// keys below 2048 bits by default.
    #[must_use]
    pub const fn new(
        expected_ca_key_blob: &'a [u8],
        expected_type: CertificateType,
        expected_principal: &'a str,
        now: u64,
    ) -> Self {
        Self {
            expected_ca_key_blob,
            expected_type,
            expected_principal,
            now,
            allow_force_command: false,
            client_ip: None,
            allow_legacy_1024_rsa: false,
        }
    }

    /// Compatibility setter: only `force-command` in `names` has an effect.
    ///
    /// Use [`Self::allow_force_command_for_caller_enforcement`] instead.
    /// Unknown critical options are always rejected, `source-address` always
    /// requires [`Self::client_ip`], and `force-command` / `source-address` on
    /// [`CertificateType::Host`] certificates are rejected with
    /// [`CertificateError::InvalidCriticalOption`] regardless of
    /// `allowed_critical_options`.
    #[must_use]
    pub fn allowed_critical_options(self, names: &[&str]) -> Self {
        self.allow_force_command_for_caller_enforcement(
            names.contains(&CRITICAL_OPTION_FORCE_COMMAND),
        )
    }

    /// Returns the pinned CA public-key blob (or raw 32-byte Ed25519 key).
    #[must_use]
    pub const fn ca_key_blob(&self) -> &'a [u8] {
        self.expected_ca_key_blob
    }

    /// Returns the expected certificate role (user or host).
    #[must_use]
    pub const fn certificate_type(&self) -> CertificateType {
        self.expected_type
    }

    /// Returns the expected principal name.
    #[must_use]
    pub const fn principal(&self) -> &'a str {
        self.expected_principal
    }

    /// Returns the Unix timestamp in seconds used for validity checks.
    #[must_use]
    pub const fn now(&self) -> u64 {
        self.now
    }

    /// Returns the trusted peer IP configured for `source-address` checks, if any.
    #[must_use]
    pub const fn client_ip_addr(&self) -> Option<IpAddr> {
        self.client_ip
    }

    /// Returns whether `force-command` is allowed for caller enforcement.
    #[must_use]
    pub const fn allows_force_command(&self) -> bool {
        self.allow_force_command
    }

    /// Returns whether legacy 1024-bit RSA keys are permitted.
    #[must_use]
    pub const fn allows_legacy_1024_rsa(&self) -> bool {
        self.allow_legacy_1024_rsa
    }

    /// Allows `force-command` on user certificates for enforcement by the caller.
    ///
    /// The verifier checks its encoding but does not run or enforce the command.
    /// Enable this only if the caller enforces the returned command before
    /// granting access.
    #[must_use]
    pub const fn allow_force_command_for_caller_enforcement(mut self, allow: bool) -> Self {
        self.allow_force_command = allow;
        self
    }

    /// Allows and enforces `source-address` against this trusted peer IP.
    ///
    /// Supply the observed client address, not a claim from the client.
    /// IPv4 and IPv6 (including mapped addresses) are distinct families.
    #[must_use]
    pub const fn client_ip(mut self, ip: IpAddr) -> Self {
        self.client_ip = Some(ip);
        self
    }

    /// Lowers the minimum RSA modulus size to 1024 bits for both subject and CA.
    /// Only enable this for deliberate legacy interoperability.
    #[must_use]
    pub const fn allow_legacy_1024_rsa(mut self, allow: bool) -> Self {
        self.allow_legacy_1024_rsa = allow;
        self
    }
}

/// Verifies a previously parsed [`Certificate`] without re-parsing the wire blob.
///
/// Equivalent to [`verify_certificate`], but avoids parsing the certificate twice
/// when callers inspect [`Certificate::subject_public_key_blob`] or
/// [`Certificate::signature_key_blob`] against `known_hosts` or a principal map
/// before verification.
///
/// # Errors
/// Returns [`CertificateError`] for an invalid CA key, an invalid signature,
/// weak RSA keys, or a policy mismatch.
pub fn verify_parsed_certificate(
    certificate: &Certificate,
    expected_type: CertificateType,
    expected_principal: &str,
    now: u64,
    allowed_critical_options: &[&str],
    ca_public_key: &[u8],
) -> Result<VerifiedCertificate, CertificateError> {
    verify_parsed_certificate_with_policy(
        certificate,
        &VerificationPolicy::new(ca_public_key, expected_type, expected_principal, now)
            .allowed_critical_options(allowed_critical_options),
    )
}

/// Verifies a previously parsed [`Certificate`] against `policy` without
/// re-parsing the wire blob.
///
/// # Errors
/// Rejects invalid or weak keys, mismatched CAs, invalid signatures, and
/// certificates that do not satisfy `policy`.
pub fn verify_parsed_certificate_with_policy(
    certificate: &Certificate,
    policy: &VerificationPolicy<'_>,
) -> Result<VerifiedCertificate, CertificateError> {
    let signature_key = decode_plain_public_key_blob(&certificate.signature_key)?;
    verify_parsed_inner(
        certificate,
        &signature_key,
        &certificate.signature_blob,
        &certificate.signed_body,
        policy,
    )?;
    Ok(VerifiedCertificate {
        certificate: certificate.clone(),
    })
}

/// Verifies the CA signature and applies the supplied OpenSSH certificate policy.
///
/// Checks the pinned CA, exact principal, certificate role, and half-open
/// validity interval. See [`VerificationPolicy`] for critical-option handling.
///
/// # Errors
/// Rejects malformed certificates, unsupported or weak keys, invalid signatures,
/// and certificates that do not satisfy the supplied policy.
pub fn verify_certificate_with_policy(
    wire: &[u8],
    policy: &VerificationPolicy<'_>,
) -> Result<VerifiedCertificate, CertificateError> {
    let parsed = parse_certificate_internal(wire)?;
    verify_parsed_inner(
        &parsed.certificate,
        &parsed.signature_key,
        parsed.signature_blob,
        &wire[..parsed.signed_len],
        policy,
    )?;
    Ok(VerifiedCertificate {
        certificate: parsed.certificate,
    })
}

fn verify_parsed_inner(
    certificate: &Certificate,
    signature_key: &PublicKeyKind,
    signature_blob: &[u8],
    signed_body: &[u8],
    policy: &VerificationPolicy<'_>,
) -> Result<(), CertificateError> {
    let expected = policy.expected_ca_key_blob;
    if expected.is_empty() || expected.len() > MAX_CERTIFICATE_BYTES {
        return Err(CertificateError::InvalidCaPublicKey);
    }
    let pinned = match signature_key {
        PublicKeyKind::Ed25519(key) if expected.len() == ED25519_PUBLIC_KEY_LENGTH => {
            key.as_bytes() == expected
        }
        _ => certificate.signature_key_blob() == expected,
    };
    if !pinned {
        return Err(CertificateError::SignatureKeyMismatch);
    }

    if !policy.allow_legacy_1024_rsa
        && (matches!(signature_key, PublicKeyKind::Rsa(key) if key.n().bit_width_vartime() < 2048)
            || certificate
                .subject_public_key
                .rsa_bits
                .is_some_and(|bits| bits < 2048))
    {
        return Err(CertificateError::RsaKeyTooSmall);
    }

    verify_policy(certificate, policy)?;
    verify_public_key_signature(signature_key, signature_blob, signed_body)
}

struct ParsedCertificate<'a> {
    certificate: Certificate,
    signed_len: usize,
    signature_blob: &'a [u8],
    signature_key: PublicKeyKind,
}

struct ParsedCriticalOptions {
    options: Vec<CertificateOption>,
    source_address: Option<Vec<u8>>,
    force_command: Option<Vec<u8>>,
}

enum PublicKeyKind {
    #[cfg(feature = "ssh-mldsa")]
    Mldsa44Ed25519 {
        mldsa: Box<ml_dsa::VerifyingKey<ml_dsa::MlDsa44>>,
        ed25519: ed25519_dalek::VerifyingKey,
    },
    #[cfg(feature = "ssh-mldsa")]
    Mldsa87P384 {
        mldsa: Box<ml_dsa::VerifyingKey<ml_dsa::MlDsa87>>,
        p384: p384::ecdsa::VerifyingKey,
    },
    #[cfg(feature = "ssh-mldsa")]
    Mldsa(&'static str, Vec<u8>),
    Ed25519(ed25519_dalek::VerifyingKey),
    Rsa(rsa::PublicKey),
    EcdsaP256(p256::ecdsa::VerifyingKey),
    EcdsaP384(p384::ecdsa::VerifyingKey),
    EcdsaP521(p521::ecdsa::VerifyingKey),
}

fn parse_certificate_internal(input: &[u8]) -> Result<ParsedCertificate<'_>, CertificateError> {
    if input.len() > MAX_CERTIFICATE_BYTES {
        return Err(CertificateError::LimitExceeded);
    }
    let mut reader = Reader::new(input);
    let algorithm = CertificateAlgorithm::from_name(reader.read_string()?)
        .ok_or(CertificateError::UnsupportedAlgorithm)?;
    let nonce = reader.read_string_bytes()?;
    let subject_public_key = parse_subject_public_key(&mut reader, algorithm)?;

    let serial = reader.read_uint64()?;
    let certificate_type = CertificateType::from_u32(reader.read_uint32()?)
        .ok_or(CertificateError::InvalidCertificateType)?;
    let key_id = String::from_utf8(reader.read_string_bytes()?)
        .map_err(|_| CertificateError::InvalidIdentifier)?;
    let principals = parse_principals(reader.read_string()?)?;
    let valid_after = reader.read_uint64()?;
    let valid_before = reader.read_uint64()?;
    if valid_before <= valid_after {
        return Err(CertificateError::InvalidValidityWindow);
    }

    let critical = parse_critical_options(reader.read_string()?)?;
    let extensions =
        parse_options::<MAX_EXTENSIONS>(reader.read_string()?, CertificateError::ExtensionWire)?;
    let reserved = reader.read_string()?;
    if !reserved.is_empty() {
        return Err(CertificateError::NonEmptyReserved);
    }

    let signature_key_blob = reader.read_string()?;
    let signed_len = reader.position();
    let signature_blob = reader.read_string()?;
    if !reader.is_empty() {
        return Err(CertificateError::TrailingData);
    }
    let decoded_signature_key = decode_plain_public_key_blob(signature_key_blob)?;
    if matches!(&decoded_signature_key, PublicKeyKind::Ed25519(_)) {
        validate_ed25519_signature_blob(signature_blob)?;
    }

    Ok(ParsedCertificate {
        certificate: Certificate {
            algorithm,
            nonce,
            subject_public_key,
            serial,
            role: certificate_type,
            key_id,
            principals,
            valid_after,
            valid_before,
            critical_options: critical.options,
            extensions,
            source_address: critical.source_address,
            force_command: critical.force_command,
            signature_key: signature_key_blob.to_vec(),
            signed_body: input[..signed_len].to_vec(),
            signature_blob: signature_blob.to_vec(),
        },
        signed_len,
        signature_blob,
        signature_key: decoded_signature_key,
    })
}

fn parse_subject_public_key(
    reader: &mut Reader<'_>,
    algorithm: CertificateAlgorithm,
) -> Result<SubjectPublicKey, CertificateError> {
    match algorithm {
        #[cfg(feature = "ssh-mldsa")]
        CertificateAlgorithm::Mldsa44Ed25519 => {
            let pk = reader.read_string()?;
            let _ = parse_mldsa44_ed25519_pk(pk)?;
            let mut writer = Writer::new();
            writer.write_string(SSH_MLDSA44_ED25519)?;
            writer.write_string(pk)?;
            Ok(SubjectPublicKey {
                blob: writer.into_bytes(),
                ed25519_point: None,
                rsa_bits: None,
            })
        }
        #[cfg(feature = "ssh-mldsa")]
        CertificateAlgorithm::Mldsa87P384 => {
            let pkbuf = reader.read_string()?;
            let _ = parse_mldsa87_p384_pk(pkbuf)?;
            let mut writer = Writer::new();
            writer.write_string(SSH_MLDSA87_P384)?;
            writer.write_string(pkbuf)?;
            Ok(SubjectPublicKey {
                blob: writer.into_bytes(),
                ed25519_point: None,
                rsa_bits: None,
            })
        }
        #[cfg(feature = "ssh-mldsa")]
        CertificateAlgorithm::Mldsa44
        | CertificateAlgorithm::Mldsa65
        | CertificateAlgorithm::Mldsa87 => {
            let raw = reader.read_string()?;
            let name = algorithm.public_key_algorithm();
            let (key_len, _) = mldsa_lengths(name).ok_or(CertificateError::UnsupportedAlgorithm)?;
            if raw.len() != key_len {
                return Err(CertificateError::InvalidFieldLength);
            }
            let mut writer = Writer::new();
            writer.write_string(name)?;
            writer.write_string(raw)?;
            Ok(SubjectPublicKey {
                blob: writer.into_bytes(),
                ed25519_point: None,
                rsa_bits: None,
            })
        }
        CertificateAlgorithm::Ed25519 => {
            let point = reader.read_string()?;
            if point.len() != ED25519_PUBLIC_KEY_LENGTH {
                return Err(CertificateError::InvalidFieldLength);
            }
            let point: [u8; ED25519_PUBLIC_KEY_LENGTH] = point
                .try_into()
                .map_err(|_| CertificateError::InvalidFieldLength)?;
            ed25519_verifying_key(&point)?;
            let blob = encode_ed25519_blob(&point)?;
            Ok(SubjectPublicKey {
                blob,
                ed25519_point: Some(point),
                rsa_bits: None,
            })
        }
        CertificateAlgorithm::Rsa => {
            let exponent = read_rsa_component(reader)?;
            let modulus = read_rsa_component(reader)?;
            let key = decode_rsa_components(exponent, modulus)?;
            Ok(SubjectPublicKey {
                blob: encode_rsa_blob(&key)?,
                ed25519_point: None,
                rsa_bits: Some(key.n().bit_width_vartime()),
            })
        }
        CertificateAlgorithm::EcdsaP256
        | CertificateAlgorithm::EcdsaP384
        | CertificateAlgorithm::EcdsaP521 => {
            let curve_name = reader.read_string()?;
            let expected_curve = algorithm
                .curve_name()
                .ok_or(CertificateError::UnsupportedAlgorithm)?;
            if curve_name != expected_curve.as_bytes() {
                return Err(CertificateError::InvalidPublicKey);
            }
            let point = reader.read_string()?;
            validate_ecdsa_point(algorithm, point)?;
            let mut writer = Writer::new();
            writer.write_string(algorithm.public_key_algorithm())?;
            writer.write_string(curve_name)?;
            writer.write_string(point)?;
            Ok(SubjectPublicKey {
                blob: writer.into_bytes(),
                ed25519_point: None,
                rsa_bits: None,
            })
        }
    }
}

fn parse_principals(encoded: &[u8]) -> Result<Vec<String>, CertificateError> {
    let mut reader = Reader::new(encoded);
    let mut principals = [""; MAX_PRINCIPALS];
    let mut count = 0;
    while !reader.is_empty() {
        let principal = principals
            .get_mut(count)
            .ok_or(CertificateError::LimitExceeded)?;
        *principal = std::str::from_utf8(reader.read_string()?)
            .map_err(|_| CertificateError::InvalidPrincipal)?;
        count += 1;
    }
    Ok(principals[..count]
        .iter()
        .map(|name| (*name).to_owned())
        .collect())
}

fn parse_critical_options(encoded: &[u8]) -> Result<ParsedCriticalOptions, CertificateError> {
    let options = parse_options::<MAX_OPTIONS>(encoded, CertificateError::CriticalOptionWire)?;
    let mut source_address = None;
    let mut force_command = None;

    for option in &options {
        if option.name == CRITICAL_OPTION_SOURCE_ADDRESS {
            source_address = Some(parse_nested_option_value(&option.data)?.to_vec());
        } else if option.name == CRITICAL_OPTION_FORCE_COMMAND {
            force_command = Some(parse_nested_option_value(&option.data)?.to_vec());
        }
    }

    Ok(ParsedCriticalOptions {
        options,
        source_address,
        force_command,
    })
}

fn parse_options<const LIMIT: usize>(
    encoded: &[u8],
    wire_error: fn(WireError) -> CertificateError,
) -> Result<Vec<CertificateOption>, CertificateError> {
    let mut reader = Reader::new(encoded);
    let mut options = [("", &[][..]); LIMIT];
    let mut count = 0;
    let mut previous_name: Option<&str> = None;

    while !reader.is_empty() {
        let entry = options
            .get_mut(count)
            .ok_or(CertificateError::LimitExceeded)?;
        let name = std::str::from_utf8(reader.read_string().map_err(wire_error)?)
            .map_err(|_| CertificateError::InvalidOptionName)?;
        if name.is_empty() || name.contains('\0') {
            return Err(CertificateError::InvalidOptionName);
        }
        if let Some(previous) = previous_name {
            if name == previous {
                return Err(CertificateError::DuplicateOption);
            }
            if name < previous {
                return Err(CertificateError::UnsortedOptions);
            }
        }

        let data = reader.read_string().map_err(wire_error)?;
        previous_name = Some(name);
        *entry = (name, data);
        count += 1;
    }

    Ok(options[..count]
        .iter()
        .map(|&(name, data)| CertificateOption {
            name: name.to_owned(),
            data: data.to_vec(),
        })
        .collect())
}

pub(crate) fn parse_nested_option_value(data: &[u8]) -> Result<&[u8], CertificateError> {
    let mut reader = Reader::new(data);
    let value = reader
        .read_string()
        .map_err(CertificateError::CriticalOptionWire)?;
    if !reader.is_empty() {
        return Err(CertificateError::InvalidCriticalOption);
    }
    Ok(value)
}

fn decode_plain_public_key_blob(blob: &[u8]) -> Result<PublicKeyKind, CertificateError> {
    let mut reader = Reader::new(blob);
    let algorithm = reader.read_string()?;
    if is_certificate_algorithm(algorithm) {
        return Err(CertificateError::CertificateSignatureKey);
    }

    let kind = match algorithm {
        #[cfg(feature = "ssh-mldsa")]
        value if value == SSH_MLDSA44_ED25519.as_bytes() => {
            let pk = reader.read_string()?;
            let (mldsa, ed25519) = parse_mldsa44_ed25519_pk(pk)?;
            PublicKeyKind::Mldsa44Ed25519 { mldsa, ed25519 }
        }
        #[cfg(feature = "ssh-mldsa")]
        value if value == SSH_MLDSA87_P384.as_bytes() => {
            let pkbuf = reader.read_string()?;
            let (mldsa, p384) = parse_mldsa87_p384_pk(pkbuf)?;
            PublicKeyKind::Mldsa87P384 { mldsa, p384 }
        }
        #[cfg(feature = "ssh-mldsa")]
        b"ssh-mldsa-44" | b"ssh-mldsa-65" | b"ssh-mldsa-87" => {
            let name = match algorithm {
                b"ssh-mldsa-44" => "ssh-mldsa-44",
                b"ssh-mldsa-65" => "ssh-mldsa-65",
                _ => "ssh-mldsa-87",
            };
            let (key_len, _) = mldsa_lengths(name).ok_or(CertificateError::UnsupportedAlgorithm)?;
            let raw = reader.read_string()?;
            if raw.len() != key_len {
                return Err(CertificateError::InvalidFieldLength);
            }
            PublicKeyKind::Mldsa(name, raw.to_vec())
        }
        value if value == SSH_ED25519.as_bytes() => {
            let point = reader
                .read_string()?
                .try_into()
                .map_err(|_| CertificateError::InvalidFieldLength)?;
            PublicKeyKind::Ed25519(ed25519_verifying_key(point)?)
        }
        value if value == SSH_RSA.as_bytes() => {
            let exponent = read_rsa_component(&mut reader)?;
            let modulus = read_rsa_component(&mut reader)?;
            PublicKeyKind::Rsa(decode_rsa_components(exponent, modulus)?)
        }
        value if value == SSH_ECDSA_SHA2_NISTP256.as_bytes() => {
            decode_ecdsa_public_key(&mut reader, CertificateAlgorithm::EcdsaP256)?
        }
        value if value == SSH_ECDSA_SHA2_NISTP384.as_bytes() => {
            decode_ecdsa_public_key(&mut reader, CertificateAlgorithm::EcdsaP384)?
        }
        value if value == SSH_ECDSA_SHA2_NISTP521.as_bytes() => {
            decode_ecdsa_public_key(&mut reader, CertificateAlgorithm::EcdsaP521)?
        }
        _ => return Err(CertificateError::UnsupportedAlgorithm),
    };

    if !reader.is_empty() {
        return Err(CertificateError::TrailingData);
    }
    Ok(kind)
}

fn verify_public_key_signature(
    public_key: &PublicKeyKind,
    signature_blob: &[u8],
    signed_bytes: &[u8],
) -> Result<(), CertificateError> {
    match public_key {
        #[cfg(feature = "ssh-mldsa")]
        PublicKeyKind::Mldsa44Ed25519 { mldsa, ed25519 } => {
            verify_mldsa44_ed25519(mldsa, ed25519, signature_blob, signed_bytes)
        }
        #[cfg(feature = "ssh-mldsa")]
        PublicKeyKind::Mldsa87P384 { mldsa, p384 } => {
            verify_mldsa87_p384(mldsa, p384, signature_blob, signed_bytes)
        }
        #[cfg(feature = "ssh-mldsa")]
        PublicKeyKind::Mldsa(name, raw) => verify_mldsa(name, raw, signature_blob, signed_bytes),
        PublicKeyKind::Ed25519(key) => verify_ed25519(key, signature_blob, signed_bytes),
        PublicKeyKind::Rsa(key) => verify_rsa(key, signature_blob, signed_bytes),
        PublicKeyKind::EcdsaP256(key) => verify_ecdsa_p256(key, signature_blob, signed_bytes),
        PublicKeyKind::EcdsaP384(key) => verify_ecdsa_p384(key, signature_blob, signed_bytes),
        PublicKeyKind::EcdsaP521(key) => verify_ecdsa_p521(key, signature_blob, signed_bytes),
    }
}

fn validate_ed25519_signature_blob(blob: &[u8]) -> Result<(), CertificateError> {
    let mut reader = Reader::new(blob);
    let algorithm = reader.read_string()?;
    if algorithm != SSH_ED25519.as_bytes() {
        return Err(CertificateError::UnsupportedAlgorithm);
    }
    let signature = reader.read_string()?;
    if signature.len() != ED25519_SIGNATURE_LENGTH {
        return Err(CertificateError::InvalidFieldLength);
    }
    if !reader.is_empty() {
        return Err(CertificateError::TrailingData);
    }
    Ok(())
}

// Public/signature sizes: draft-sfluhrer-ssh-mldsa-08 §§3, 4.
#[cfg(feature = "ssh-mldsa")]
fn mldsa_lengths(name: &str) -> Option<(usize, usize)> {
    match name {
        "ssh-mldsa-44" => Some((1312, 2420)),
        "ssh-mldsa-65" => Some((1952, 3309)),
        "ssh-mldsa-87" => Some((2592, 4627)),
        _ => None,
    }
}

// Pure ML-DSA, empty context, over the unwrapped certificate prefix.
#[cfg(feature = "ssh-mldsa")]
fn verify_mldsa(
    name: &str,
    key: &[u8],
    blob: &[u8],
    message: &[u8],
) -> Result<(), CertificateError> {
    let mut reader = Reader::new(blob);
    if reader.read_string()? != name.as_bytes() {
        return Err(CertificateError::UnsupportedAlgorithm);
    }
    let signature = reader.read_string()?;
    let (_, length) = mldsa_lengths(name).ok_or(CertificateError::UnsupportedAlgorithm)?;
    if signature.len() != length {
        return Err(CertificateError::InvalidFieldLength);
    }
    if !reader.is_empty() {
        return Err(CertificateError::TrailingData);
    }
    match name {
        "ssh-mldsa-44" => verify_mldsa_raw::<ml_dsa::MlDsa44>(key, signature, message),
        "ssh-mldsa-65" => verify_mldsa_raw::<ml_dsa::MlDsa65>(key, signature, message),
        "ssh-mldsa-87" => verify_mldsa_raw::<ml_dsa::MlDsa87>(key, signature, message),
        _ => Err(CertificateError::UnsupportedAlgorithm),
    }
}

#[cfg(feature = "ssh-mldsa")]
fn verify_mldsa_raw<P: ml_dsa::MlDsaParams>(
    key: &[u8],
    signature: &[u8],
    message: &[u8],
) -> Result<(), CertificateError> {
    use ml_dsa::Verifier;
    let encoded = ml_dsa::EncodedVerifyingKey::<P>::try_from(key)
        .map_err(|_| CertificateError::InvalidPublicKey)?;
    let key = ml_dsa::VerifyingKey::<P>::decode(&encoded);
    let signature = ml_dsa::Signature::<P>::try_from(signature)
        .map_err(|_| CertificateError::InvalidSignature)?;
    key.verify(message, &signature)
        .map_err(|_| CertificateError::InvalidSignature)
}

#[cfg(feature = "ssh-mldsa")]
const COMPOSITE_PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";
#[cfg(feature = "ssh-mldsa")]
const COMPOSITE_LABEL_MLDSA44_ED25519: &[u8] = b"COMPSIG-MLDSA44-Ed25519-SHA512";
#[cfg(feature = "ssh-mldsa")]
const COMPOSITE_LABEL_MLDSA87_P384: &[u8] = b"COMPSIG-MLDSA87-ECDSA-P384-SHA512";
#[cfg(feature = "ssh-mldsa")]
const MLDSA44_PK_LEN: usize = 1312;
#[cfg(feature = "ssh-mldsa")]
const MLDSA44_SIG_LEN: usize = 2420;
#[cfg(feature = "ssh-mldsa")]
const MLDSA87_PK_LEN: usize = 2592;
#[cfg(feature = "ssh-mldsa")]
const MLDSA87_SIG_LEN: usize = 4627;

#[cfg(feature = "ssh-mldsa")]
fn composite_message_representative(label: &[u8], message: &[u8]) -> Vec<u8> {
    let hash = sha2::Sha512::digest(message);
    let mut out = Vec::with_capacity(COMPOSITE_PREFIX.len() + label.len() + 1 + hash.len());
    out.extend_from_slice(COMPOSITE_PREFIX);
    out.extend_from_slice(label);
    out.push(0);
    out.extend_from_slice(&hash);
    out
}

#[cfg(feature = "ssh-mldsa")]
fn parse_mldsa44_ed25519_pk(
    pk: &[u8],
) -> Result<
    (
        Box<ml_dsa::VerifyingKey<ml_dsa::MlDsa44>>,
        ed25519_dalek::VerifyingKey,
    ),
    CertificateError,
> {
    if pk.len() != MLDSA44_PK_LEN + ED25519_PUBLIC_KEY_LENGTH {
        return Err(CertificateError::InvalidFieldLength);
    }
    let encoded = ml_dsa::EncodedVerifyingKey::<ml_dsa::MlDsa44>::try_from(&pk[..MLDSA44_PK_LEN])
        .map_err(|_| CertificateError::InvalidPublicKey)?;
    let mldsa = Box::new(ml_dsa::VerifyingKey::<ml_dsa::MlDsa44>::decode(&encoded));
    let ed_point: [u8; ED25519_PUBLIC_KEY_LENGTH] = pk[MLDSA44_PK_LEN..]
        .try_into()
        .map_err(|_| CertificateError::InvalidFieldLength)?;
    let ed25519 = ed25519_verifying_key(&ed_point)?;
    Ok((mldsa, ed25519))
}

#[cfg(feature = "ssh-mldsa")]
fn parse_mldsa87_p384_pk(
    pkbuf: &[u8],
) -> Result<
    (
        Box<ml_dsa::VerifyingKey<ml_dsa::MlDsa87>>,
        p384::ecdsa::VerifyingKey,
    ),
    CertificateError,
> {
    if pkbuf.len() < MLDSA87_PK_LEN {
        return Err(CertificateError::InvalidFieldLength);
    }
    let encoded =
        ml_dsa::EncodedVerifyingKey::<ml_dsa::MlDsa87>::try_from(&pkbuf[..MLDSA87_PK_LEN])
            .map_err(|_| CertificateError::InvalidPublicKey)?;
    let mldsa = Box::new(ml_dsa::VerifyingKey::<ml_dsa::MlDsa87>::decode(&encoded));
    let mut reader = Reader::new(&pkbuf[MLDSA87_PK_LEN..]);
    let point = reader.read_string()?;
    if !reader.is_empty() {
        return Err(CertificateError::TrailingData);
    }
    validate_ecdsa_point_encoding(CertificateAlgorithm::EcdsaP384, point)?;
    let p384 = p384::ecdsa::VerifyingKey::from_sec1_bytes(point)
        .map_err(|_| CertificateError::InvalidPublicKey)?;
    Ok((mldsa, p384))
}

#[cfg(feature = "ssh-mldsa")]
fn verify_mldsa44_ed25519(
    mldsa_vk: &ml_dsa::VerifyingKey<ml_dsa::MlDsa44>,
    ed25519_key: &ed25519_dalek::VerifyingKey,
    signature_blob: &[u8],
    signed_bytes: &[u8],
) -> Result<(), CertificateError> {
    let mut reader = Reader::new(signature_blob);
    if reader.read_string()? != SSH_MLDSA44_ED25519.as_bytes() {
        return Err(CertificateError::UnsupportedAlgorithm);
    }
    let composite_sig = reader.read_string()?;
    if !reader.is_empty() {
        return Err(CertificateError::TrailingData);
    }
    if composite_sig.len() != MLDSA44_SIG_LEN + ED25519_SIGNATURE_LENGTH {
        return Err(CertificateError::InvalidFieldLength);
    }

    let m_prime = composite_message_representative(COMPOSITE_LABEL_MLDSA44_ED25519, signed_bytes);
    let mldsa_sig =
        ml_dsa::Signature::<ml_dsa::MlDsa44>::try_from(&composite_sig[..MLDSA44_SIG_LEN])
            .map_err(|_| CertificateError::InvalidSignature)?;
    if !mldsa_vk.verify_with_context(&m_prime, COMPOSITE_LABEL_MLDSA44_ED25519, &mldsa_sig) {
        return Err(CertificateError::InvalidSignature);
    }

    let ed_sig = ed25519_dalek::Signature::from_bytes(
        (&composite_sig[MLDSA44_SIG_LEN..])
            .try_into()
            .map_err(|_| CertificateError::InvalidFieldLength)?,
    );
    ed25519_key
        .verify_strict(&m_prime, &ed_sig)
        .map_err(|_| CertificateError::InvalidSignature)
}

#[cfg(feature = "ssh-mldsa")]
fn verify_mldsa87_p384(
    mldsa_vk: &ml_dsa::VerifyingKey<ml_dsa::MlDsa87>,
    p384_key: &p384::ecdsa::VerifyingKey,
    signature_blob: &[u8],
    signed_bytes: &[u8],
) -> Result<(), CertificateError> {
    let mut reader = Reader::new(signature_blob);
    if reader.read_string()? != SSH_MLDSA87_P384.as_bytes() {
        return Err(CertificateError::UnsupportedAlgorithm);
    }
    let composite_sig = reader.read_string()?;
    if !reader.is_empty() {
        return Err(CertificateError::TrailingData);
    }
    if composite_sig.len() < MLDSA87_SIG_LEN {
        return Err(CertificateError::InvalidFieldLength);
    }
    let mut ec_reader = Reader::new(&composite_sig[MLDSA87_SIG_LEN..]);
    let r = read_positive_scalar::<P384_SCALAR_LENGTH>(&mut ec_reader)?;
    let s = read_positive_scalar::<P384_SCALAR_LENGTH>(&mut ec_reader)?;
    if !ec_reader.is_empty() {
        return Err(CertificateError::TrailingData);
    }

    let m_prime = composite_message_representative(COMPOSITE_LABEL_MLDSA87_P384, signed_bytes);
    let mldsa_sig =
        ml_dsa::Signature::<ml_dsa::MlDsa87>::try_from(&composite_sig[..MLDSA87_SIG_LEN])
            .map_err(|_| CertificateError::InvalidSignature)?;
    if !mldsa_vk.verify_with_context(&m_prime, COMPOSITE_LABEL_MLDSA87_P384, &mldsa_sig) {
        return Err(CertificateError::InvalidSignature);
    }

    let ecdsa_sig = p384::ecdsa::Signature::from_scalars(r, s)
        .map_err(|_| CertificateError::InvalidSignature)?;
    let digest = sha2::Sha384::digest(&m_prime);
    P384PrehashVerifier::verify_prehash(p384_key, digest.as_slice(), &ecdsa_sig)
        .map_err(|_| CertificateError::InvalidSignature)
}

fn is_certificate_algorithm(algorithm: &[u8]) -> bool {
    if CertificateAlgorithm::from_name(algorithm).is_some() {
        return true;
    }
    algorithm.ends_with(b"-cert-v01@openssh.com")
        || algorithm.ends_with(b"-cert")
        || algorithm.ends_with(b"-cert-v01")
}

fn ed25519_verifying_key(
    point: &[u8; ED25519_PUBLIC_KEY_LENGTH],
) -> Result<ed25519_dalek::VerifyingKey, CertificateError> {
    let key = ed25519_dalek::VerifyingKey::from_bytes(point)
        .map_err(|_| CertificateError::InvalidPublicKey)?;
    if key.is_weak() || key.to_edwards().compress().to_bytes() != *point {
        return Err(CertificateError::InvalidPublicKey);
    }
    Ok(key)
}

fn encode_ed25519_blob(
    point: &[u8; ED25519_PUBLIC_KEY_LENGTH],
) -> Result<Vec<u8>, CertificateError> {
    let mut writer = Writer::new();
    writer.write_string(SSH_ED25519)?;
    writer.write_string(point)?;
    Ok(writer.into_bytes())
}

fn decode_rsa_components(
    exponent: &[u8],
    modulus: &[u8],
) -> Result<rsa::PublicKey, CertificateError> {
    if exponent.len() > 5 {
        return Err(CertificateError::InvalidPublicKey);
    }
    rsa::PublicKey::new_with_size_limits(
        rsa_uint_from_be(modulus)?,
        rsa_uint_from_be(exponent)?,
        1024..=16_384,
    )
    .map_err(|_| CertificateError::InvalidPublicKey)
}

fn read_rsa_component<'a>(reader: &mut Reader<'a>) -> Result<&'a [u8], CertificateError> {
    reader
        .read_positive_mpint_magnitude()
        .map_err(|error| match error {
            WireError::NonPositiveMpint => CertificateError::InvalidPublicKey,
            other => other.into(),
        })
}

fn rsa_uint_from_be(bytes: &[u8]) -> Result<rsa::BoxedUint, CertificateError> {
    crate::rsa_components::uint_from_be(bytes).ok_or(CertificateError::InvalidPublicKey)
}

fn encode_rsa_blob(key: &rsa::PublicKey) -> Result<Vec<u8>, CertificateError> {
    let mut writer = Writer::new();
    writer.write_string(SSH_RSA)?;
    writer.write_positive_mpint(&rsa_uint_to_be(key.e()))?;
    writer.write_positive_mpint(&rsa_uint_to_be(key.n().as_ref()))?;
    Ok(writer.into_bytes())
}

fn validate_ecdsa_point_encoding(
    algorithm: CertificateAlgorithm,
    point: &[u8],
) -> Result<(), CertificateError> {
    let expected_length = match algorithm {
        CertificateAlgorithm::EcdsaP256 => P256_POINT_LENGTH,
        CertificateAlgorithm::EcdsaP384 => P384_POINT_LENGTH,
        CertificateAlgorithm::EcdsaP521 => P521_POINT_LENGTH,
        _ => {
            return Err(CertificateError::UnsupportedAlgorithm);
        }
    };
    if point.len() != expected_length {
        return Err(CertificateError::InvalidFieldLength);
    }
    if point.first() != Some(&ECDSA_UNCOMPRESSED_POINT_TAG) {
        return Err(CertificateError::InvalidPublicKey);
    }
    Ok(())
}

fn validate_ecdsa_point(
    algorithm: CertificateAlgorithm,
    point: &[u8],
) -> Result<(), CertificateError> {
    validate_ecdsa_point_encoding(algorithm, point)?;
    let valid = match algorithm {
        CertificateAlgorithm::EcdsaP256 => {
            p256::ecdsa::VerifyingKey::from_sec1_bytes(point).is_ok()
        }
        CertificateAlgorithm::EcdsaP384 => {
            p384::ecdsa::VerifyingKey::from_sec1_bytes(point).is_ok()
        }
        CertificateAlgorithm::EcdsaP521 => {
            p521::ecdsa::VerifyingKey::from_sec1_bytes(point).is_ok()
        }
        _ => false,
    };
    if valid {
        Ok(())
    } else {
        Err(CertificateError::InvalidPublicKey)
    }
}

fn decode_ecdsa_public_key(
    reader: &mut Reader<'_>,
    algorithm: CertificateAlgorithm,
) -> Result<PublicKeyKind, CertificateError> {
    let curve_name = reader.read_string()?;
    let expected_curve = algorithm
        .curve_name()
        .ok_or(CertificateError::UnsupportedAlgorithm)?;
    if curve_name != expected_curve.as_bytes() {
        return Err(CertificateError::UnsupportedAlgorithm);
    }
    let point = reader.read_string()?;
    validate_ecdsa_point_encoding(algorithm, point)?;
    Ok(match algorithm {
        CertificateAlgorithm::EcdsaP256 => PublicKeyKind::EcdsaP256(
            p256::ecdsa::VerifyingKey::from_sec1_bytes(point)
                .map_err(|_| CertificateError::InvalidPublicKey)?,
        ),
        CertificateAlgorithm::EcdsaP384 => PublicKeyKind::EcdsaP384(
            p384::ecdsa::VerifyingKey::from_sec1_bytes(point)
                .map_err(|_| CertificateError::InvalidPublicKey)?,
        ),
        CertificateAlgorithm::EcdsaP521 => PublicKeyKind::EcdsaP521(
            p521::ecdsa::VerifyingKey::from_sec1_bytes(point)
                .map_err(|_| CertificateError::InvalidPublicKey)?,
        ),
        _ => {
            return Err(CertificateError::UnsupportedAlgorithm);
        }
    })
}

fn verify_ed25519(
    key: &ed25519_dalek::VerifyingKey,
    signature_blob: &[u8],
    signed_bytes: &[u8],
) -> Result<(), CertificateError> {
    validate_ed25519_signature_blob(signature_blob)?;
    let mut reader = Reader::new(signature_blob);
    let _algorithm = reader.read_string()?;
    let signature = reader.read_string()?;
    let signature = ed25519_dalek::Signature::from_bytes(
        signature
            .try_into()
            .map_err(|_| CertificateError::InvalidFieldLength)?,
    );
    key.verify_strict(signed_bytes, &signature)
        .map_err(|_| CertificateError::InvalidSignature)
}

fn verify_rsa(
    key: &rsa::PublicKey,
    signature_blob: &[u8],
    signed_bytes: &[u8],
) -> Result<(), CertificateError> {
    let mut reader = Reader::new(signature_blob);
    let algorithm = std::str::from_utf8(reader.read_string()?)
        .map_err(|_| CertificateError::UnsupportedAlgorithm)?;
    let signature = reader.read_string()?;
    if !reader.is_empty() {
        return Err(CertificateError::TrailingData);
    }
    if signature.is_empty() || signature.len() != key.size() {
        return Err(CertificateError::InvalidFieldLength);
    }
    match algorithm {
        RSA_SHA2_256 => {
            let digest = sha2::Sha256::digest(signed_bytes);
            key.verify(
                rsa::Pkcs1v15Sign::new::<sha2::Sha256>(),
                digest.as_slice(),
                signature,
            )
        }
        RSA_SHA2_512 => {
            let digest = sha2::Sha512::digest(signed_bytes);
            key.verify(
                rsa::Pkcs1v15Sign::new::<sha2::Sha512>(),
                digest.as_slice(),
                signature,
            )
        }
        _ => return Err(CertificateError::UnsupportedAlgorithm),
    }
    .map_err(|_| CertificateError::InvalidSignature)
}

fn verify_ecdsa_p256(
    key: &p256::ecdsa::VerifyingKey,
    signature_blob: &[u8],
    signed_bytes: &[u8],
) -> Result<(), CertificateError> {
    let (r, s) =
        decode_ecdsa_scalars::<P256_SCALAR_LENGTH>(signature_blob, SSH_ECDSA_SHA2_NISTP256)?;
    let signature = p256::ecdsa::Signature::from_scalars(r, s)
        .map_err(|_| CertificateError::InvalidSignature)?;
    let digest = sha2::Sha256::digest(signed_bytes);
    P256PrehashVerifier::verify_prehash(key, digest.as_slice(), &signature)
        .map_err(|_| CertificateError::InvalidSignature)
}

fn verify_ecdsa_p384(
    key: &p384::ecdsa::VerifyingKey,
    signature_blob: &[u8],
    signed_bytes: &[u8],
) -> Result<(), CertificateError> {
    let (r, s) =
        decode_ecdsa_scalars::<P384_SCALAR_LENGTH>(signature_blob, SSH_ECDSA_SHA2_NISTP384)?;
    let signature = p384::ecdsa::Signature::from_scalars(r, s)
        .map_err(|_| CertificateError::InvalidSignature)?;
    let digest = sha2::Sha384::digest(signed_bytes);
    P384PrehashVerifier::verify_prehash(key, digest.as_slice(), &signature)
        .map_err(|_| CertificateError::InvalidSignature)
}

fn verify_ecdsa_p521(
    key: &p521::ecdsa::VerifyingKey,
    signature_blob: &[u8],
    signed_bytes: &[u8],
) -> Result<(), CertificateError> {
    let (r, s) =
        decode_ecdsa_scalars::<P521_SCALAR_LENGTH>(signature_blob, SSH_ECDSA_SHA2_NISTP521)?;
    let signature = p521::ecdsa::Signature::from_scalars(r, s)
        .map_err(|_| CertificateError::InvalidSignature)?;
    let digest = sha2::Sha512::digest(signed_bytes);
    P521PrehashVerifier::verify_prehash(key, digest.as_slice(), &signature)
        .map_err(|_| CertificateError::InvalidSignature)
}

fn decode_ecdsa_scalars<const N: usize>(
    blob: &[u8],
    expected_algorithm: &str,
) -> Result<([u8; N], [u8; N]), CertificateError> {
    let mut reader = Reader::new(blob);
    let algorithm = reader.read_string()?;
    if algorithm != expected_algorithm.as_bytes() {
        return Err(CertificateError::UnsupportedAlgorithm);
    }
    let signature_body = reader.read_string()?;
    if !reader.is_empty() {
        return Err(CertificateError::TrailingData);
    }
    let mut signature_reader = Reader::new(signature_body);
    let r = read_positive_scalar::<N>(&mut signature_reader)?;
    let s = read_positive_scalar::<N>(&mut signature_reader)?;
    if !signature_reader.is_empty() {
        return Err(CertificateError::TrailingData);
    }
    Ok((r, s))
}

fn read_positive_scalar<const N: usize>(
    reader: &mut Reader<'_>,
) -> Result<[u8; N], CertificateError> {
    let magnitude = reader
        .read_positive_mpint_magnitude()
        .map_err(|error| match error {
            WireError::NonPositiveMpint => CertificateError::InvalidSignature,
            other => other.into(),
        })?;
    if magnitude.len() > N {
        return Err(CertificateError::InvalidSignature);
    }
    let mut scalar = [0_u8; N];
    let offset = N
        .checked_sub(magnitude.len())
        .ok_or(CertificateError::InvalidSignature)?;
    let destination = scalar
        .get_mut(offset..)
        .ok_or(CertificateError::InvalidSignature)?;
    destination.copy_from_slice(magnitude);
    Ok(scalar)
}

fn verify_policy(
    certificate: &Certificate,
    policy: &VerificationPolicy<'_>,
) -> Result<(), CertificateError> {
    if certificate.role != policy.expected_type {
        return Err(CertificateError::TypeMismatch);
    }
    let source = certificate.source_address();
    let command = certificate.force_command();
    validate_user_option_role(certificate.role, source, command)?;
    for option in &certificate.critical_options {
        match option.name() {
            CRITICAL_OPTION_SOURCE_ADDRESS => {}
            CRITICAL_OPTION_FORCE_COMMAND if policy.allow_force_command => {}
            _ => return Err(CertificateError::CriticalOptionNotAllowed),
        }
    }
    if let Some(source) = source {
        let ip = policy.client_ip.ok_or(CertificateError::MissingClientIp)?;
        if !source_address_matches(source, Some(ip))? {
            return Err(CertificateError::SourceAddressMismatch);
        }
    }
    validate_force_command(command)?;
    if policy.now < certificate.valid_after {
        return Err(CertificateError::NotYetValid);
    }
    if policy.now >= certificate.valid_before {
        return Err(CertificateError::Expired);
    }
    if !certificate
        .principals
        .iter()
        .any(|principal| principal == policy.expected_principal)
    {
        return Err(CertificateError::PrincipalMismatch);
    }
    Ok(())
}

pub(crate) fn validate_user_option_role(
    role: CertificateType,
    source_address: Option<&[u8]>,
    force_command: Option<&[u8]>,
) -> Result<(), CertificateError> {
    if role != CertificateType::User && (source_address.is_some() || force_command.is_some()) {
        return Err(CertificateError::InvalidCriticalOption);
    }
    Ok(())
}

// Without a client IP (issuance only), validate the entire list and return no match.
pub(crate) fn source_address_matches(
    value: &[u8],
    client_ip: Option<IpAddr>,
) -> Result<bool, CertificateError> {
    let invalid = CertificateError::InvalidCriticalOption;
    let ranges = std::str::from_utf8(value).map_err(|_| invalid)?;
    let mut matched = false;
    for range in ranges.split(',') {
        let (network, prefix) = range
            .split_once('/')
            .map_or((range, None), |(addr, prefix)| (addr, Some(prefix)));
        let network: IpAddr = network.parse().map_err(|_| invalid)?;
        let (bits, width, peer) = match network {
            IpAddr::V4(network) => (
                u128::from(u32::from(network)),
                32,
                match client_ip {
                    Some(IpAddr::V4(ip)) => Some(u128::from(u32::from(ip))),
                    _ => None,
                },
            ),
            IpAddr::V6(network) => (
                u128::from(network),
                128,
                match client_ip {
                    Some(IpAddr::V6(ip)) => Some(u128::from(ip)),
                    _ => None,
                },
            ),
        };
        let prefix = if let Some(prefix) = prefix {
            if prefix.is_empty() || !prefix.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(invalid);
            }
            prefix.parse::<u32>().map_err(|_| invalid)?
        } else {
            width // OpenSSH also accepts a bare address as an exact host.
        };
        let host_bits = width.checked_sub(prefix).ok_or(invalid)?;
        let network_mask = u128::MAX.checked_shl(host_bits).unwrap_or(0);
        if bits & !network_mask != 0 {
            return Err(invalid);
        }
        matched |= peer.is_some_and(|ip| ip & network_mask == bits);
    }
    Ok(matched)
}

pub(crate) fn validate_force_command(force_command: Option<&[u8]>) -> Result<(), CertificateError> {
    if let Some(value) = force_command
        && (value.is_empty() || value.contains(&0) || std::str::from_utf8(value).is_err())
    {
        return Err(CertificateError::InvalidCriticalOption);
    }
    Ok(())
}

#[cfg(test)]
mod policy_tests {
    use super::{
        CertificateError, MAX_EXTENSIONS, MAX_OPTIONS, MAX_PRINCIPALS, SSH_ECDSA_SHA2_NISTP256,
        SSH_MLDSA44_CERT_V01, SSH_MLDSA44_ED25519_CERT, SUPPORTED_CERTIFICATE_ALGORITHMS,
        WireError, Writer, decode_ecdsa_scalars, parse_critical_options, parse_options,
        parse_principals, source_address_matches, validate_force_command,
    };
    use std::error::Error as _;

    #[test]
    fn short_canonical_ecdsa_mpints_can_have_the_same_total_length_as_raw_scalars() {
        let mut inner = Writer::new();
        inner.write_positive_mpint(&[1; 14]).unwrap();
        inner.write_positive_mpint(&[2; 15]).unwrap();
        let mut outer = Writer::new();
        outer.write_string(SSH_ECDSA_SHA2_NISTP256).unwrap();
        outer.write_string(inner.into_bytes()).unwrap();
        let wrapped = outer.into_bytes();
        assert_eq!(wrapped.len(), 64);
        let (r, s) = decode_ecdsa_scalars::<32>(&wrapped, SSH_ECDSA_SHA2_NISTP256).unwrap();
        assert_eq!(&r[18..], &[1; 14]);
        assert_eq!(&s[17..], &[2; 15]);
        assert!(p256::ecdsa::Signature::from_scalars(r, s).is_ok());
    }

    #[test]
    fn advertised_pq_algorithms_follow_the_feature() {
        for algorithm in [SSH_MLDSA44_CERT_V01, SSH_MLDSA44_ED25519_CERT] {
            assert_eq!(
                SUPPORTED_CERTIFICATE_ALGORITHMS.contains(&algorithm),
                cfg!(feature = "ssh-mldsa")
            );
        }
    }

    #[test]
    fn semantic_checks_reject_bad_values_even_when_a_cidr_already_matches() {
        let ip = Some("192.0.2.1".parse().unwrap());
        for ranges in [
            &b""[..],
            b"192.0.2.0/33",
            b"2001:db8::/129",
            b"192.0.2.1/24",
            b"1.2.3.4/0",
            b"2001:db8::1/32",
            b"::1/0",
            b"192.0.2.0/24,",
            b"192.0.2.0/24,2001:db8::/+32",
        ] {
            assert_eq!(
                source_address_matches(ranges, ip),
                Err(CertificateError::InvalidCriticalOption)
            );
        }
        for command in [&b""[..], b"echo\0bad", b"\xfe"] {
            assert_eq!(
                validate_force_command(Some(command)),
                Err(CertificateError::InvalidCriticalOption)
            );
        }
        assert_eq!(source_address_matches(b"0.0.0.0/0,::/0", ip), Ok(true));
        assert!(validate_force_command(Some(b"/usr/bin/true")).is_ok());
    }

    #[test]
    fn cidr_masks_respect_endpoints_and_address_families() {
        for (range, peer, expected) in [
            ("192.0.2.0/24", "192.0.2.255", true),
            ("192.0.2.1/32", "192.0.2.1", true),
            ("192.0.2.1/32", "192.0.2.2", false),
            ("192.0.2.1", "192.0.2.1", true),
            ("2001:db8::1/128", "2001:db8::1", true),
            ("2001:db8::1/128", "2001:db8::2", false),
            ("::/0", "2001:db8::1", true),
            ("::/0", "192.0.2.1", false),
            ("0.0.0.0/0", "::ffff:192.0.2.1", false),
        ] {
            assert_eq!(
                source_address_matches(range.as_bytes(), Some(peer.parse().unwrap())),
                Ok(expected)
            );
        }
    }

    #[test]
    fn list_count_and_nested_wire_errors_remain_distinct() {
        let principals = [0, 0, 0, 1, b'a'].repeat(MAX_PRINCIPALS + 1);
        assert_eq!(
            parse_principals(&principals),
            Err(CertificateError::LimitExceeded)
        );
        let mut writer = Writer::new();
        for index in 0..=MAX_OPTIONS.max(MAX_EXTENSIONS) {
            writer.write_string(format!("option-{index:04}")).unwrap();
            writer.write_string([]).unwrap();
        }
        let entries = writer.into_bytes();
        assert_eq!(
            parse_critical_options(&entries).err(),
            Some(CertificateError::LimitExceeded)
        );
        assert_eq!(
            parse_options::<MAX_EXTENSIONS>(&entries, CertificateError::ExtensionWire),
            Err(CertificateError::LimitExceeded)
        );

        let mut writer = Writer::new();
        writer.write_string("source-address").unwrap();
        writer.write_string([0, 0, 0, 1]).unwrap();
        let critical = parse_critical_options(&writer.into_bytes()).err().unwrap();
        assert_eq!(
            critical,
            CertificateError::CriticalOptionWire(WireError::Truncated)
        );
        assert!(critical.source().unwrap().is::<WireError>());
        let extension =
            parse_options::<MAX_EXTENSIONS>(&[0, 0, 0, 1], CertificateError::ExtensionWire)
                .unwrap_err();
        assert_eq!(
            extension,
            CertificateError::ExtensionWire(WireError::Truncated)
        );
        assert!(extension.source().unwrap().is::<WireError>());
    }
}

#[cfg(all(test, feature = "ssh-mldsa"))]
mod composite_pqc_tests {
    use super::*;
    use ed25519_dalek::{Signer as _, SigningKey};
    use p384::ecdsa::signature::hazmat::PrehashSigner as _;

    fn build_composite_cert(
        cert_algo: &str,
        subject_pk_field: &[u8],
        ca_pk_blob: &[u8],
        sign_fn: impl FnOnce(&[u8]) -> Vec<u8>,
    ) -> Vec<u8> {
        let mut writer = Writer::new();
        writer.write_string(cert_algo).unwrap();
        writer.write_string(b"nonce-1234567890").unwrap();
        writer.write_string(subject_pk_field).unwrap();
        let mut prefix = writer.into_bytes();
        prefix.extend_from_slice(&42_u64.to_be_bytes());
        prefix.extend_from_slice(&CERTIFICATE_TYPE_HOST.to_be_bytes());
        let mut rest = Writer::new();
        rest.write_string("host-id").unwrap();
        let mut principals = Writer::new();
        principals.write_string("example.internal").unwrap();
        rest.write_string(principals.into_bytes()).unwrap();
        prefix.extend_from_slice(&rest.into_bytes());
        prefix.extend_from_slice(&100_u64.to_be_bytes());
        prefix.extend_from_slice(&200_u64.to_be_bytes());
        let mut tail = Writer::new();
        tail.write_string(b"").unwrap(); // critical options
        tail.write_string(b"").unwrap(); // extensions
        tail.write_string(b"").unwrap(); // reserved
        tail.write_string(ca_pk_blob).unwrap();
        prefix.extend_from_slice(&tail.into_bytes());

        let sig = sign_fn(&prefix);
        let mut final_writer = Writer::new();
        final_writer.write_string(sig).unwrap();
        prefix.extend_from_slice(&final_writer.into_bytes());
        prefix
    }

    #[test]
    fn composite_mldsa44_ed25519_cert_verifies_and_rejects_half_tampering() {
        let mldsa_seed = ml_dsa::Seed::from([0x11_u8; 32]);
        let mldsa_sk = ml_dsa::ExpandedSigningKey::<ml_dsa::MlDsa44>::from_seed(&mldsa_seed);
        let ed_sk = SigningKey::from_bytes(&[0x22_u8; 32]);

        let mut pk_bytes = mldsa_sk.verifying_key().encode().to_vec();
        pk_bytes.extend_from_slice(ed_sk.verifying_key().as_bytes());
        let mut ca_writer = Writer::new();
        ca_writer.write_string(SSH_MLDSA44_ED25519).unwrap();
        ca_writer.write_string(&pk_bytes).unwrap();
        let ca_blob = ca_writer.into_bytes();

        let sign = |msg: &[u8]| {
            let m_prime = composite_message_representative(COMPOSITE_LABEL_MLDSA44_ED25519, msg);
            let s1 = mldsa_sk
                .sign_deterministic(&m_prime, COMPOSITE_LABEL_MLDSA44_ED25519)
                .unwrap();
            let s2 = ed_sk.sign(&m_prime);
            let mut raw = s1.encode().to_vec();
            raw.extend_from_slice(&s2.to_bytes());
            let mut w = Writer::new();
            w.write_string(SSH_MLDSA44_ED25519).unwrap();
            w.write_string(&raw).unwrap();
            w.into_bytes()
        };

        let cert = build_composite_cert(SSH_MLDSA44_ED25519_CERT, &pk_bytes, &ca_blob, sign);
        let verified = verify_certificate(
            &cert,
            CertificateType::Host,
            "example.internal",
            150,
            &[],
            &ca_blob,
        )
        .unwrap();
        assert_eq!(verified.certificate().algorithm(), SSH_MLDSA44_ED25519_CERT);
        assert_eq!(verified.certificate().subject_public_key_blob(), ca_blob);

        // Tampering ML-DSA half or Ed25519 half inside the signature must fail.
        let mut bad_mldsa = cert.clone();
        let sig_start = bad_mldsa.len() - (MLDSA44_SIG_LEN + ED25519_SIGNATURE_LENGTH);
        bad_mldsa[sig_start] ^= 0xff;
        assert_eq!(
            verify_certificate(
                &bad_mldsa,
                CertificateType::Host,
                "example.internal",
                150,
                &[],
                &ca_blob
            )
            .unwrap_err(),
            CertificateError::InvalidSignature
        );

        let mut bad_ed = cert;
        let last = bad_ed.len() - 1;
        bad_ed[last] ^= 0xff;
        assert_eq!(
            verify_certificate(
                &bad_ed,
                CertificateType::Host,
                "example.internal",
                150,
                &[],
                &ca_blob
            )
            .unwrap_err(),
            CertificateError::InvalidSignature
        );
    }

    #[test]
    fn composite_mldsa87_p384_cert_verifies_and_rejects_half_tampering() {
        let mldsa_seed = ml_dsa::Seed::from([0x33_u8; 32]);
        let mldsa_sk = ml_dsa::ExpandedSigningKey::<ml_dsa::MlDsa87>::from_seed(&mldsa_seed);
        let p384_sk = p384::ecdsa::SigningKey::from_bytes(&[0x44_u8; 48].into()).unwrap();
        let p384_point = p384_sk.verifying_key().to_sec1_point(false);

        let mut pkbuf_w = Writer::new();
        pkbuf_w.write_string(p384_point.as_bytes()).unwrap();
        let mut pkbuf = mldsa_sk.verifying_key().encode().to_vec();
        pkbuf.extend_from_slice(&pkbuf_w.into_bytes());

        let mut ca_writer = Writer::new();
        ca_writer.write_string(SSH_MLDSA87_P384).unwrap();
        ca_writer.write_string(&pkbuf).unwrap();
        let ca_blob = ca_writer.into_bytes();

        let sign = |msg: &[u8]| {
            let m_prime = composite_message_representative(COMPOSITE_LABEL_MLDSA87_P384, msg);
            let s1 = mldsa_sk
                .sign_deterministic(&m_prime, COMPOSITE_LABEL_MLDSA87_P384)
                .unwrap();
            let digest = sha2::Sha384::digest(&m_prime);
            let s2: p384::ecdsa::Signature = p384_sk.sign_prehash(digest.as_slice()).unwrap();
            let (r, s) = s2.split_bytes();
            let mut csig = s1.encode().to_vec();
            let mut ec_w = Writer::new();
            ec_w.write_positive_mpint(&r).unwrap();
            ec_w.write_positive_mpint(&s).unwrap();
            csig.extend_from_slice(&ec_w.into_bytes());
            let mut w = Writer::new();
            w.write_string(SSH_MLDSA87_P384).unwrap();
            w.write_string(&csig).unwrap();
            w.into_bytes()
        };

        let cert = build_composite_cert(SSH_MLDSA87_P384_CERT, &pkbuf, &ca_blob, sign);
        let verified = verify_certificate(
            &cert,
            CertificateType::Host,
            "example.internal",
            150,
            &[],
            &ca_blob,
        )
        .unwrap();
        assert_eq!(verified.certificate().algorithm(), SSH_MLDSA87_P384_CERT);
        assert_eq!(verified.certificate().subject_public_key_blob(), ca_blob);

        let mut bad_mldsa = cert.clone();
        let parsed = parse_certificate_internal(&cert).unwrap();
        let csig_offset = parsed.signed_len + 4 + 4 + SSH_MLDSA87_P384.len() + 4;
        bad_mldsa[csig_offset + 10] ^= 0xff;
        assert_eq!(
            verify_certificate(
                &bad_mldsa,
                CertificateType::Host,
                "example.internal",
                150,
                &[],
                &ca_blob
            )
            .unwrap_err(),
            CertificateError::InvalidSignature
        );

        let mut bad_p384 = cert;
        let last = bad_p384.len() - 1;
        bad_p384[last] ^= 0xff;
        assert_eq!(
            verify_certificate(
                &bad_p384,
                CertificateType::Host,
                "example.internal",
                150,
                &[],
                &ca_blob
            )
            .unwrap_err(),
            CertificateError::InvalidSignature
        );
    }
}
