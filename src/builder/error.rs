use std::{error::Error, fmt};

#[cfg(feature = "pem")]
use crate::pem::PemError;

/// A PKI input, policy, encoding, or cryptographic operation failed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum BuilderError {
    /// An empty name is not allowed for this subject.
    MissingSubject,
    /// The validity end does not follow its start at whole-second precision.
    EndNotAfterStart,
    /// A timestamp or duration is outside the supported X.509 range.
    InvalidValidity,
    /// The serial is zero, negative, or too long for X.509.
    InvalidSerial,
    /// A non-CA specified a path length.
    PathLenWithoutCa,
    /// A CA profile does not have critical Basic Constraints.
    InvalidBasicConstraints,
    /// Key Usage contradicts the subject algorithm or certificate role.
    InvalidKeyUsage,
    /// The issuer lacks critical CA Basic Constraints.
    IssuerNotCa,
    /// The issuer lacks Key Usage granting certificate signing.
    IssuerLacksKeyCertSign,
    /// The issuer lacks Key Usage granting CRL signing.
    IssuerLacksCrlSign,
    /// The issuance clock is outside the issuer's validity interval.
    IssuerExpired,
    /// The child validity interval is not contained in the issuer's.
    ValidityExceedsIssuer,
    /// A subordinate CA would exceed or fail to preserve the remaining path budget.
    PathLenExceeded,
    /// The issuer certificate and private key refer to different public keys.
    KeyMismatch,
    /// The issuer carries a critical extension this issuance API does not enforce.
    UnsupportedIssuerConstraint,
    /// The selected RSA key size is outside policy.
    RsaKeySizeRefused,
    /// The key is malformed or its components are inconsistent.
    InvalidKey,
    /// The key or signature algorithm, parameters, or pairing is not supported.
    UnsupportedAlgorithm,
    /// The backend could not produce a signature.
    SigningFailed,
    /// The signature is malformed or does not verify.
    InvalidSignature,
    /// The certificate is malformed or has ambiguous fields.
    InvalidCertificate,
    /// The certificate request is malformed or has ambiguous fields.
    InvalidRequest,
    /// The request contains a PKCS#9 `challengePassword`, which is not accepted.
    UnsupportedAttribute,
    /// A certificate or request exceeds an object count or byte budget.
    LimitExceeded,
    /// The time-stamping EKU was combined with another purpose.
    InvalidExtendedKeyUsage,
    /// An object identifier is not canonical dotted decimal.
    InvalidOid,
    /// An extra extension targets a builder-managed OID.
    ReservedExtensionOid,
    /// An extra extension's value is not exactly one structural DER value.
    InvalidExtension,
    /// The distinguished name contains invalid or unsupported attributes.
    InvalidDistinguishedName,
    /// A subject alternative name is missing or malformed.
    InvalidSan,
    /// An Authority Information Access URI is malformed.
    InvalidAuthorityInfoAccess,
    /// A CRL Distribution Point URI is malformed.
    InvalidCrlDistributionPoint,
    /// A CRL is malformed or its schedule/entries are invalid.
    InvalidCrl,
    /// Name Constraints are empty, malformed, or attached to a non-CA.
    InvalidNameConstraints,
    /// The certificate chain is empty.
    EmptyChain,
    /// The operating system could not supply randomness.
    Entropy,
    /// A cryptographic backend could not encode an artifact.
    Encoding,
    #[cfg(feature = "pem")]
    /// PEM framing, structural DER, or size checks failed.
    Pem(PemError),
}

impl fmt::Display for BuilderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::MissingSubject => {
                "an empty subject is allowed only with a nonempty SAN on a leaf or request"
            }
            Self::EndNotAfterStart => "validity end must follow start at whole-second precision",
            Self::InvalidValidity => "validity is outside the supported UTC year range 0..=9999",
            Self::InvalidSerial => {
                "serial must be positive and fit in 20 DER INTEGER content octets"
            }
            Self::PathLenWithoutCa => "path length requires CA Basic Constraints",
            Self::InvalidBasicConstraints => "a CA requires critical Basic Constraints",
            Self::InvalidKeyUsage => {
                "key usage conflicts with the subject key or certificate profile"
            }
            Self::IssuerNotCa => {
                "issuer requires critical CA Basic Constraints and a nonempty subject"
            }
            Self::IssuerLacksKeyCertSign => "issuer Key Usage must grant keyCertSign",
            Self::IssuerLacksCrlSign => "issuer Key Usage must grant cRLSign",
            Self::IssuerExpired => "issuance time is outside the issuer validity interval",
            Self::ValidityExceedsIssuer => {
                "child validity must fit in the issuer validity interval"
            }
            Self::PathLenExceeded => "child CA must stay within the issuer's remaining path length",
            Self::KeyMismatch => "issuer certificate does not match the private key",
            Self::UnsupportedIssuerConstraint => {
                "issuer has a critical extension this API does not enforce"
            }
            Self::RsaKeySizeRefused => {
                "RSA modulus must be in 2048..=16384 bits (generation requires 1024-bit increments)"
            }
            Self::InvalidKey => "malformed or inconsistent key",
            Self::UnsupportedAlgorithm => {
                "unsupported key algorithm, signature scheme, or parameters"
            }
            Self::SigningFailed => "signature generation failed",
            Self::InvalidSignature => "signature verification failed",
            Self::InvalidCertificate => "invalid X.509 certificate",
            Self::InvalidRequest => "invalid PKCS#10 certificate request",
            Self::UnsupportedAttribute => "PKCS#10 challengePassword is not supported",
            Self::LimitExceeded => "X.509 object count or document size limit exceeded",
            Self::InvalidExtendedKeyUsage => "timeStamping must be the sole Extended Key Usage",
            Self::InvalidOid => "invalid or noncanonical object identifier",
            Self::ReservedExtensionOid => "extension OID is managed by the builder",
            Self::InvalidExtension => "extension value must contain one structural DER value",
            Self::InvalidDistinguishedName => "invalid or unsupported distinguished name",
            Self::InvalidSan => "missing or malformed subject alternative name",
            Self::InvalidAuthorityInfoAccess => "invalid authority information access URI",
            Self::InvalidCrlDistributionPoint => "invalid CRL distribution point URI",
            Self::InvalidCrl => "invalid X.509 v2 CRL or CRL parameters",
            Self::InvalidNameConstraints => {
                "name constraints require a CA profile and valid non-empty subtrees"
            }
            Self::EmptyChain => "certificate chain must contain at least one certificate",
            Self::Entropy => "operating-system entropy unavailable",
            Self::Encoding => "artifact encoding failed",
            #[cfg(feature = "pem")]
            Self::Pem(error) => return write!(f, "PEM: {error}"),
        })
    }
}

impl Error for BuilderError {
    #[cfg(feature = "pem")]
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Pem(error) => Some(error),
            _ => None,
        }
    }
}

#[cfg(feature = "pem")]
impl From<PemError> for BuilderError {
    fn from(error: PemError) -> Self {
        Self::Pem(error)
    }
}
