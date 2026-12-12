//! Builder for X.509 v3 certificates (root CAs, intermediate CAs, and leaf
//! certificates) and PKCS#10 certification signing requests (CSRs).

use std::collections::BTreeMap;
use std::fmt;
use std::net::IpAddr;
use std::ops::{BitAnd, BitOr, BitOrAssign};

use time::{Duration, OffsetDateTime};
use x509_parser::extensions::{ParsedExtension, X509Extension};
use zeroize::Zeroizing;

use crate::der::{
    AIA_OID, AKI_OID, BASIC_CONSTRAINTS_OID, CERTIFICATE_POLICIES_OID, EKU_OID,
    EXTENSION_REQUEST_OID, KEY_USAGE_OID, Oid, SAN_OID, SKI_OID, checked_utc, write_bit_string,
    write_constructed, write_integer_unsigned, write_oid, write_sequence, write_tlv,
};
use crate::pem;

mod der;
mod keys;

use keys::SubjectKey;

const OID_CN: &str = "2.5.4.3";
const OID_COUNTRY: &str = "2.5.4.6";
const OID_LOCALITY: &str = "2.5.4.7";
const OID_STATE: &str = "2.5.4.8";
const OID_ORG: &str = "2.5.4.10";
const OID_OU: &str = "2.5.4.11";
const OID_SERIAL_NUMBER: &str = "2.5.4.5";
const OID_DC: &str = "0.9.2342.19200300.100.1.25";

const OID_EKU_SERVER_AUTH: &str = "1.3.6.1.5.5.7.3.1";
const OID_EKU_CLIENT_AUTH: &str = "1.3.6.1.5.5.7.3.2";
const OID_EKU_CODE_SIGNING: &str = "1.3.6.1.5.5.7.3.3";
const OID_EKU_EMAIL_PROTECTION: &str = "1.3.6.1.5.5.7.3.4";
const OID_EKU_TIME_STAMPING: &str = "1.3.6.1.5.5.7.3.8";

/// Typed error returned when building a certificate, CSR, issuer, or DN.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BuilderError {
    /// Subject distinguished name was not configured.
    MissingSubject,
    /// Subject key pair was not generated or provided.
    MissingKey,
    /// Certificate `not_after` timestamp is not strictly after `not_before`.
    EndNotAfterStart,
    /// A basic constraints path length was set on a non-CA certificate.
    PathLenWithoutCa,
    /// The supplied issuer certificate is not marked as a CA.
    IssuerNotCa,
    /// The supplied issuer certificate's key usage forbids certificate signing.
    IssuerCannotSignCertificates,
    /// The issuer's path length constraint does not permit another CA below it.
    IssuerPathLengthExceeded,
    /// The requested subject validity lies outside the issuer's validity window.
    ValidityOutsideIssuer,
    /// The RSA modulus size was below 2048 bits, above 16384 bits, or not a multiple of 1024.
    RsaKeySizeRefused,
    /// The elliptic curve is not one of NIST P-256, P-384, or P-521.
    CurveRefused,
    /// The serial number was zero or not a valid positive 1-to-20-byte DER integer with clear high bit.
    InvalidSerial,
    /// The requested signing hash is unsupported for the selected key type.
    UnsupportedHash,
    /// An extra extension targeted one of the builder-owned extension OIDs.
    ReservedExtensionOid,
    /// An object identifier string was empty or malformed.
    InvalidOid,
    /// A distinguished name string or attribute value was empty or malformed.
    InvalidDistinguishedName,
    /// A private key could not be parsed or decoded.
    InvalidKey,
    /// The supplied issuer certificate could not be parsed.
    InvalidIssuerCertificate,
    /// The issuer private key does not match the issuer certificate's public key.
    KeyMismatch,
    /// A subject alternative name or AIA URL was empty or invalid.
    InvalidSan,
    /// Operating-system entropy generation failed.
    Entropy,
    /// DER or PEM encoding failed.
    Encoding,
}

impl fmt::Display for BuilderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::MissingSubject => "certificate subject distinguished name is required",
            Self::MissingKey => "subject key pair is required",
            Self::EndNotAfterStart => "validity end time must be after start time",
            Self::PathLenWithoutCa => "path length constraint requires a CA basic constraint",
            Self::IssuerNotCa => "issuer certificate is not a CA",
            Self::IssuerCannotSignCertificates => {
                "issuer certificate key usage does not permit keyCertSign"
            }
            Self::IssuerPathLengthExceeded => {
                "issuer path length constraint does not permit another CA"
            }
            Self::ValidityOutsideIssuer => "subject validity must lie within issuer validity",
            Self::RsaKeySizeRefused => "RSA key size must be >= 2048 bits and a multiple of 1024",
            Self::CurveRefused => "elliptic curve is not P-256, P-384, or P-521",
            Self::InvalidSerial => {
                "serial number must be a non-zero positive 1-to-20-byte DER integer"
            }
            Self::UnsupportedHash => "signing hash is unsupported for this key algorithm",
            Self::ReservedExtensionOid => "extension OID is managed directly by CertificateBuilder",
            Self::InvalidOid => "invalid object identifier",
            Self::InvalidDistinguishedName => "invalid distinguished name",
            Self::InvalidKey => "invalid private key",
            Self::InvalidIssuerCertificate => "invalid issuer certificate",
            Self::KeyMismatch => "issuer private key does not match issuer certificate public key",
            Self::InvalidSan => "invalid subject alternative name or AIA URL",
            Self::Entropy => "system entropy unavailable",
            Self::Encoding => "DER/PEM encoding failed",
        })
    }
}

impl std::error::Error for BuilderError {}

#[derive(Clone, Debug, PartialEq, Eq)]
enum DnEncoding {
    Utf8,
    Printable,
    Ia5,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct DnAttr {
    oid: String,
    value: String,
    encoding: DnEncoding,
}

/// X.500 distinguished name composed of ordered single-attribute RDNs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DistinguishedName {
    attrs: Vec<DnAttr>,
}

impl DistinguishedName {
    /// Creates an empty distinguished name.
    #[must_use]
    pub const fn new() -> Self {
        Self { attrs: Vec::new() }
    }

    /// Parses a comma-separated distinguished name string (e.g. `"CN=Example, O=Org"`).
    ///
    /// Supports `CN`, `O`, `OU`, `C`, `ST`, `L`, `DC`, `SERIALNUMBER`, or dotted OIDs.
    /// Escaped commas (`\,`) and backslashes (`\\`) are preserved inside values.
    ///
    /// # Errors
    /// Returns [`BuilderError::InvalidDistinguishedName`] or [`BuilderError::InvalidOid`] if empty
    /// or malformed.
    pub fn parse(input: &str) -> Result<Self, BuilderError> {
        let mut dn = Self::new();
        for raw_part in split_dn_parts(input)? {
            let trimmed = raw_part.trim();
            if trimmed.is_empty() {
                return Err(BuilderError::InvalidDistinguishedName);
            }
            let (raw_key, raw_val) = trimmed
                .split_once('=')
                .ok_or(BuilderError::InvalidDistinguishedName)?;
            let key = raw_key.trim();
            let val = unescape_dn_value(raw_val.trim())?;
            if val.is_empty() {
                return Err(BuilderError::InvalidDistinguishedName);
            }
            match key.to_ascii_uppercase().as_str() {
                "CN" => dn = dn.common_name(val),
                "O" => dn = dn.organization(val),
                "OU" => dn = dn.organizational_unit(val),
                "C" => dn = dn.country(val),
                "ST" | "S" => dn = dn.state_or_province(val),
                "L" => dn = dn.locality(val),
                "SERIALNUMBER" => dn = dn.serial_number(val),
                "DC" => dn = dn.domain_component(val),
                _ => {
                    Oid::parse(key).map_err(|_| BuilderError::InvalidOid)?;
                    dn = dn.attribute(key, val);
                }
            }
        }
        if dn.is_empty() {
            return Err(BuilderError::InvalidDistinguishedName);
        }
        Ok(dn)
    }

    /// Returns `true` when no attributes are set.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.attrs.is_empty()
    }

    /// Appends a Common Name (`2.5.4.3`, `UTF8String`).
    #[must_use]
    pub fn common_name(mut self, value: impl Into<String>) -> Self {
        self.attrs.push(DnAttr {
            oid: OID_CN.to_owned(),
            value: value.into(),
            encoding: DnEncoding::Utf8,
        });
        self
    }

    /// Appends an Organization (`2.5.4.10`, `UTF8String`).
    #[must_use]
    pub fn organization(mut self, value: impl Into<String>) -> Self {
        self.attrs.push(DnAttr {
            oid: OID_ORG.to_owned(),
            value: value.into(),
            encoding: DnEncoding::Utf8,
        });
        self
    }

    /// Appends an Organizational Unit (`2.5.4.11`, `UTF8String`).
    #[must_use]
    pub fn organizational_unit(mut self, value: impl Into<String>) -> Self {
        self.attrs.push(DnAttr {
            oid: OID_OU.to_owned(),
            value: value.into(),
            encoding: DnEncoding::Utf8,
        });
        self
    }

    /// Appends a Country (`2.5.4.6`, `PrintableString`).
    #[must_use]
    pub fn country(mut self, value: impl Into<String>) -> Self {
        self.attrs.push(DnAttr {
            oid: OID_COUNTRY.to_owned(),
            value: value.into(),
            encoding: DnEncoding::Printable,
        });
        self
    }

    /// Appends a State or Province (`2.5.4.8`, `UTF8String`).
    #[must_use]
    pub fn state_or_province(mut self, value: impl Into<String>) -> Self {
        self.attrs.push(DnAttr {
            oid: OID_STATE.to_owned(),
            value: value.into(),
            encoding: DnEncoding::Utf8,
        });
        self
    }

    /// Appends a Locality (`2.5.4.7`, `UTF8String`).
    #[must_use]
    pub fn locality(mut self, value: impl Into<String>) -> Self {
        self.attrs.push(DnAttr {
            oid: OID_LOCALITY.to_owned(),
            value: value.into(),
            encoding: DnEncoding::Utf8,
        });
        self
    }

    /// Appends a Serial Number attribute (`2.5.4.5`, `PrintableString`).
    #[must_use]
    pub fn serial_number(mut self, value: impl Into<String>) -> Self {
        self.attrs.push(DnAttr {
            oid: OID_SERIAL_NUMBER.to_owned(),
            value: value.into(),
            encoding: DnEncoding::Printable,
        });
        self
    }

    /// Appends a Domain Component (`0.9.2342.19200300.100.1.25`, `IA5String`).
    #[must_use]
    pub fn domain_component(mut self, value: impl Into<String>) -> Self {
        self.attrs.push(DnAttr {
            oid: OID_DC.to_owned(),
            value: value.into(),
            encoding: DnEncoding::Ia5,
        });
        self
    }

    /// Appends a custom attribute OID and `UTF8String` value.
    #[must_use]
    pub fn attribute(mut self, oid: impl Into<String>, value: impl Into<String>) -> Self {
        self.attrs.push(DnAttr {
            oid: oid.into(),
            value: value.into(),
            encoding: DnEncoding::Utf8,
        });
        self
    }

    fn encode_der(&self) -> Result<Vec<u8>, BuilderError> {
        if self.attrs.is_empty() {
            return Err(BuilderError::MissingSubject);
        }
        let mut rdns = Vec::new();
        for attr in &self.attrs {
            if attr.value.is_empty() {
                return Err(BuilderError::InvalidDistinguishedName);
            }
            let val_der = match attr.encoding {
                DnEncoding::Utf8 => der::utf8_string(&attr.value),
                DnEncoding::Printable => der::printable_string(&attr.value)?,
                DnEncoding::Ia5 => der::ia5_string(&attr.value)
                    .map_err(|_| BuilderError::InvalidDistinguishedName)?,
            };
            let mut atv_inner = der::oid(&attr.oid)?;
            atv_inner.extend_from_slice(&val_der);
            rdns.extend_from_slice(&der::set(&der::sequence(&atv_inner)));
        }
        Ok(der::sequence(&rdns))
    }
}

fn split_dn_parts(input: &str) -> Result<Vec<String>, BuilderError> {
    let mut parts = Vec::new();
    let mut current = String::new();
    let mut escaped = false;
    for ch in input.chars() {
        if escaped {
            current.push('\\');
            current.push(ch);
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if ch == ',' {
            parts.push(std::mem::take(&mut current));
        } else {
            current.push(ch);
        }
    }
    if escaped {
        return Err(BuilderError::InvalidDistinguishedName);
    }
    parts.push(current);
    Ok(parts)
}

fn unescape_dn_value(input: &str) -> Result<String, BuilderError> {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            let next = chars.next().ok_or(BuilderError::InvalidDistinguishedName)?;
            out.push(next);
        } else {
            out.push(ch);
        }
    }
    Ok(out)
}

/// RFC 5280 Key Usage flags (`2.5.29.15`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KeyUsage(u16);

impl KeyUsage {
    /// `digitalSignature` (bit 0).
    pub const DIGITAL_SIGNATURE: Self = Self(1 << 7);
    /// `nonRepudiation` / `contentCommitment` (bit 1).
    pub const CONTENT_COMMITMENT: Self = Self(1 << 6);
    /// `keyEncipherment` (bit 2).
    pub const KEY_ENCIPHERMENT: Self = Self(1 << 5);
    /// `dataEncipherment` (bit 3).
    pub const DATA_ENCIPHERMENT: Self = Self(1 << 4);
    /// `keyAgreement` (bit 4).
    pub const KEY_AGREEMENT: Self = Self(1 << 3);
    /// `keyCertSign` (bit 5).
    pub const KEY_CERT_SIGN: Self = Self(1 << 2);
    /// `cRLSign` (bit 6).
    pub const CRL_SIGN: Self = Self(1 << 1);
    /// `encipherOnly` (bit 7).
    pub const ENCIPHER_ONLY: Self = Self(1 << 0);
    /// `decipherOnly` (bit 8).
    pub const DECIPHER_ONLY: Self = Self(1 << 15);

    /// Returns an empty `KeyUsage` flag set.
    #[must_use]
    pub const fn empty() -> Self {
        Self(0)
    }

    /// Returns `true` when no bits are set.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Returns `true` when all bits in `other` are present in `self`.
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }
}

impl BitOr for KeyUsage {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self::Output {
        Self(self.0 | rhs.0)
    }
}

impl BitOrAssign for KeyUsage {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl BitAnd for KeyUsage {
    type Output = Self;

    fn bitand(self, rhs: Self) -> Self::Output {
        Self(self.0 & rhs.0)
    }
}

/// Extended Key Usage purpose (`2.5.29.37`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExtendedKeyUsage {
    /// TLS WWW server authentication (`1.3.6.1.5.5.7.3.1`).
    ServerAuth,
    /// TLS WWW client authentication (`1.3.6.1.5.5.7.3.2`).
    ClientAuth,
    /// Code signing (`1.3.6.1.5.5.7.3.3`).
    CodeSigning,
    /// S/MIME email protection (`1.3.6.1.5.5.7.3.4`).
    EmailProtection,
    /// Trusted time stamping (`1.3.6.1.5.5.7.3.8`).
    TimeStamping,
    /// Arbitrary dotted-decimal object identifier.
    Oid(String),
}

impl ExtendedKeyUsage {
    fn as_oid(&self) -> &str {
        match self {
            Self::ServerAuth => OID_EKU_SERVER_AUTH,
            Self::ClientAuth => OID_EKU_CLIENT_AUTH,
            Self::CodeSigning => OID_EKU_CODE_SIGNING,
            Self::EmailProtection => OID_EKU_EMAIL_PROTECTION,
            Self::TimeStamping => OID_EKU_TIME_STAMPING,
            Self::Oid(oid) => oid.as_str(),
        }
    }
}

/// Subject Alternative Name (`2.5.29.17`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SubjectAltName {
    /// DNS hostname (`dNSName`).
    Dns(String),
    /// Email address (`rfc822Name`).
    Email(String),
    /// IPv4 or IPv6 address (`iPAddress`).
    Ip(IpAddr),
    /// Uniform Resource Identifier (`uniformResourceIdentifier`).
    Uri(String),
    /// Microsoft User Principal Name (`otherName` with OID `1.3.6.1.4.1.311.20.2.3`).
    UserPrincipalName(String),
}

/// Hash digest used with RSA or ECDSA signatures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SigningHash {
    /// SHA-256.
    Sha256,
    /// SHA-384.
    Sha384,
    /// SHA-512.
    Sha512,
}

/// Signature padding mode for RSA keys.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RsaPadding {
    /// RSASSA-PKCS1-v1_5 (default).
    #[default]
    Pkcs1v15,
    /// RSASSA-PSS with MGF1 and salt length equal to digest length.
    Pss,
}

/// X.509 certificate serial number input.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SerialNumber {
    bytes: Vec<u8>,
    from_raw_bytes: bool,
}

impl From<u32> for SerialNumber {
    fn from(value: u32) -> Self {
        Self {
            bytes: value.to_be_bytes().to_vec(),
            from_raw_bytes: false,
        }
    }
}

impl From<u64> for SerialNumber {
    fn from(value: u64) -> Self {
        Self {
            bytes: value.to_be_bytes().to_vec(),
            from_raw_bytes: false,
        }
    }
}

impl From<Vec<u8>> for SerialNumber {
    fn from(bytes: Vec<u8>) -> Self {
        Self {
            bytes,
            from_raw_bytes: true,
        }
    }
}

impl From<&[u8]> for SerialNumber {
    fn from(bytes: &[u8]) -> Self {
        Self {
            bytes: bytes.to_vec(),
            from_raw_bytes: true,
        }
    }
}

impl SerialNumber {
    fn into_der_octets(self) -> Result<Vec<u8>, BuilderError> {
        if self.bytes.is_empty() || self.bytes.len() > 20 || self.bytes.iter().all(|b| *b == 0) {
            return Err(BuilderError::InvalidSerial);
        }
        if self.from_raw_bytes && (self.bytes[0] & 0x80 != 0) {
            return Err(BuilderError::InvalidSerial);
        }
        let encoded = der::positive_integer(&self.bytes);
        // Extract INTEGER value octets length check (must be <= 20).
        if encoded.len() > 2 + 20 {
            return Err(BuilderError::InvalidSerial);
        }
        Ok(encoded)
    }
}

/// Issued X.509 certificate in DER and PEM encodings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Certificate {
    /// DER-encoded X.509 certificate.
    pub der: Vec<u8>,
    /// PEM-encoded X.509 certificate (`CERTIFICATE`).
    pub pem: String,
}

/// Subject private key in zeroizing PKCS#8 DER and PEM encodings.
#[derive(Clone, PartialEq, Eq)]
pub struct PrivateKey {
    /// Zeroizing PKCS#8 DER-encoded private key.
    pub der: Zeroizing<Vec<u8>>,
    /// Zeroizing PKCS#8 PEM-encoded private key (`PRIVATE KEY`).
    pub pem: Zeroizing<String>,
}

impl fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrivateKey")
            .field("der_len", &self.der.len())
            .field("pem", &"[REDACTED]")
            .field("der", &"[REDACTED]")
            .finish()
    }
}

/// Issued certificate and its corresponding subject private key.
#[derive(Clone, PartialEq, Eq)]
pub struct BuiltCertificate {
    /// Public X.509 certificate (`der` and `pem`).
    pub certificate: Certificate,
    /// Subject private key (`Zeroizing` DER and PEM, wiped on drop).
    pub private_key: PrivateKey,
}

impl fmt::Debug for BuiltCertificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BuiltCertificate")
            .field("certificate", &self.certificate)
            .field("private_key", &self.private_key)
            .finish()
    }
}

/// Issued PKCS#10 certificate signing request in DER and PEM forms (no private key).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertificateRequest {
    /// DER-encoded PKCS#10 `CertificationRequest`.
    pub der: Vec<u8>,
    /// PEM-encoded PKCS#10 `CERTIFICATE REQUEST`.
    pub pem: String,
}

/// External issuer certificate and matching PKCS#8 private key.
pub struct IssuerMaterial {
    cert_der: Vec<u8>,
    key_der: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for IssuerMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuerMaterial")
            .field("cert_der_len", &self.cert_der.len())
            .field("key_der", &"[REDACTED]")
            .finish()
    }
}

impl IssuerMaterial {
    /// Constructs issuer credentials from a DER certificate and PKCS#8 DER private key.
    #[must_use]
    pub fn from_der(cert_der: impl Into<Vec<u8>>, key_pkcs8_der: impl Into<Vec<u8>>) -> Self {
        Self {
            cert_der: cert_der.into(),
            key_der: Zeroizing::new(key_pkcs8_der.into()),
        }
    }

    /// Constructs issuer credentials from PEM strings (`CERTIFICATE` and `PRIVATE KEY`).
    ///
    /// # Errors
    /// Returns [`BuilderError::InvalidIssuerCertificate`] or [`BuilderError::InvalidKey`] if PEM
    /// decoding fails.
    pub fn from_pem(cert_pem: &str, key_pkcs8_pem: &str) -> Result<Self, BuilderError> {
        let cert_der = pem::decode_der(cert_pem, "CERTIFICATE")
            .map_err(|_| BuilderError::InvalidIssuerCertificate)?;
        let key_der = Zeroizing::new(
            pem::decode(key_pkcs8_pem, "PRIVATE KEY").map_err(|_| BuilderError::InvalidKey)?,
        );
        Ok(Self { cert_der, key_der })
    }
}

/// Types that can act as an issuing CA for [`CertificateBuilder::issuer`].
pub trait AsIssuer {
    /// Returns the issuer certificate DER bytes.
    fn issuer_certificate_der(&self) -> &[u8];
    /// Returns the issuer private key PKCS#8 DER bytes.
    fn issuer_private_key_der(&self) -> &[u8];
}

impl AsIssuer for BuiltCertificate {
    fn issuer_certificate_der(&self) -> &[u8] {
        &self.certificate.der
    }

    fn issuer_private_key_der(&self) -> &[u8] {
        &self.private_key.der
    }
}

impl AsIssuer for IssuerMaterial {
    fn issuer_certificate_der(&self) -> &[u8] {
        &self.cert_der
    }

    fn issuer_private_key_der(&self) -> &[u8] {
        &self.key_der
    }
}

impl<T: AsIssuer + ?Sized> AsIssuer for &T {
    fn issuer_certificate_der(&self) -> &[u8] {
        (*self).issuer_certificate_der()
    }

    fn issuer_private_key_der(&self) -> &[u8] {
        (*self).issuer_private_key_der()
    }
}

#[derive(Debug)]
struct PendingIssuer {
    cert_der: Vec<u8>,
    key_der: Zeroizing<Vec<u8>>,
}

#[derive(Debug)]
enum KeyConfig {
    Ready(Box<SubjectKey>),
    DeferredError(BuilderError),
}

#[derive(Clone, Debug)]
struct BasicConstraintsConfig {
    is_ca: bool,
    path_len: Option<u32>,
    critical: bool,
}

#[derive(Clone, Debug)]
struct ExtraExtension {
    critical: bool,
    value: Vec<u8>,
}

/// Order-independent, mutable builder for X.509 v3 certificates and PKCS#10 CSRs.
#[derive(Debug, Default)]
pub struct CertificateBuilder {
    subject: Option<DistinguishedName>,
    not_before: Option<OffsetDateTime>,
    not_after: Option<OffsetDateTime>,
    serial: Option<SerialNumber>,
    basic_constraints: Option<BasicConstraintsConfig>,
    pending_path_len: Option<u32>,
    has_pending_path_len: bool,
    key_usage: Option<(KeyUsage, bool)>,
    extended_key_usage: Option<(Vec<ExtendedKeyUsage>, bool)>,
    san: Vec<SubjectAltName>,
    ocsp_urls: Vec<String>,
    ca_issuer_urls: Vec<String>,
    certificate_policies: Vec<String>,
    extra_extensions: BTreeMap<Oid, ExtraExtension>,
    invalid_extra_oid: bool,
    signing_hash: Option<SigningHash>,
    rsa_padding: RsaPadding,
    key: Option<KeyConfig>,
    issuer: Option<PendingIssuer>,
}

impl CertificateBuilder {
    /// Creates an empty certificate builder.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the certificate or CSR subject distinguished name (replaces any previous subject).
    #[must_use]
    pub fn subject(mut self, subject: DistinguishedName) -> Self {
        self.subject = Some(subject);
        self
    }

    /// Sets both inclusive `not_before` and exclusive `not_after` timestamps (UTC).
    #[must_use]
    pub fn validity(mut self, not_before: OffsetDateTime, not_after: OffsetDateTime) -> Self {
        self.not_before = Some(not_before);
        self.not_after = Some(not_after);
        self
    }

    /// Sets the inclusive `not_before` timestamp.
    #[must_use]
    pub fn not_before(mut self, not_before: OffsetDateTime) -> Self {
        self.not_before = Some(not_before);
        self
    }

    /// Sets the exclusive `not_after` timestamp.
    #[must_use]
    pub fn not_after(mut self, not_after: OffsetDateTime) -> Self {
        self.not_after = Some(not_after);
        self
    }

    /// Sets an explicit positive serial number (1 to 20 DER bytes, high bit clear, non-zero).
    #[must_use]
    pub fn serial(mut self, serial: impl Into<SerialNumber>) -> Self {
        self.serial = Some(serial.into());
        self
    }

    /// Marks the certificate as a CA with optional subordinate CA path-length constraint
    /// and critical Basic Constraints extension.
    #[must_use]
    pub fn ca(mut self, path_len: Option<u32>) -> Self {
        self.basic_constraints = Some(BasicConstraintsConfig {
            is_ca: true,
            path_len,
            critical: true,
        });
        self.has_pending_path_len = false;
        self.pending_path_len = None;
        self
    }

    /// Sets an explicit Basic Constraints extension with custom `is_ca`, `path_len`, and
    /// criticality.
    #[must_use]
    pub fn basic_constraints(mut self, is_ca: bool, path_len: Option<u32>, critical: bool) -> Self {
        self.basic_constraints = Some(BasicConstraintsConfig {
            is_ca,
            path_len,
            critical,
        });
        self.has_pending_path_len = false;
        self.pending_path_len = None;
        self
    }

    /// Sets a path-length constraint independently of `.ca(...)` (checked at build time).
    #[must_use]
    pub fn path_len(mut self, path_len: Option<u32>) -> Self {
        if let Some(bc) = self.basic_constraints.as_mut() {
            bc.path_len = path_len;
        } else {
            self.pending_path_len = path_len;
            self.has_pending_path_len = path_len.is_some();
        }
        self
    }

    /// Clears CA Basic Constraints and marks Basic Constraints non-CA.
    #[must_use]
    pub fn not_ca(mut self) -> Self {
        self.basic_constraints = Some(BasicConstraintsConfig {
            is_ca: false,
            path_len: None,
            critical: true,
        });
        self.has_pending_path_len = false;
        self.pending_path_len = None;
        self
    }

    /// Sets the Key Usage extension (replaces previous; empty clears the extension).
    #[must_use]
    pub fn key_usage(mut self, usage: KeyUsage, critical: bool) -> Self {
        if usage.is_empty() {
            self.key_usage = None;
        } else {
            self.key_usage = Some((usage, critical));
        }
        self
    }

    /// Sets Extended Key Usage purposes (replaces previous; empty slice clears the extension).
    #[must_use]
    pub fn extended_key_usage(mut self, usages: &[ExtendedKeyUsage], critical: bool) -> Self {
        if usages.is_empty() {
            self.extended_key_usage = None;
        } else {
            self.extended_key_usage = Some((usages.to_vec(), critical));
        }
        self
    }

    /// Sets Subject Alternative Names (replaces previous; empty slice clears the extension).
    #[must_use]
    pub fn san(mut self, names: &[SubjectAltName]) -> Self {
        self.san = names.to_vec();
        self
    }

    /// Sets Authority Information Access URLs (replaces previous; empty lists omit extension).
    #[must_use]
    pub fn authority_info_access(mut self, ocsp_urls: &[&str], ca_issuer_urls: &[&str]) -> Self {
        self.ocsp_urls = ocsp_urls.iter().map(|s| (*s).to_owned()).collect();
        self.ca_issuer_urls = ca_issuer_urls.iter().map(|s| (*s).to_owned()).collect();
        self
    }

    /// Sets Certificate Policy OIDs (replaces previous; empty slice omits the extension).
    #[must_use]
    pub fn certificate_policies(mut self, oids: &[&str]) -> Self {
        self.certificate_policies = oids.iter().map(|s| (*s).to_owned()).collect();
        self
    }

    /// Adds or replaces an extra X.509 extension by OID with explicit critical flag and DER value.
    ///
    /// Build rejects reserved extension OIDs, noncanonical dotted-decimal OIDs, and values
    /// that are not exactly one structural DER value.
    #[must_use]
    pub fn extra_extension(
        mut self,
        oid: impl Into<String>,
        critical: bool,
        value: impl Into<Vec<u8>>,
    ) -> Self {
        if let Ok(oid) = Oid::parse(&oid.into()) {
            self.extra_extensions.insert(
                oid,
                ExtraExtension {
                    critical,
                    value: value.into(),
                },
            );
        } else {
            self.invalid_extra_oid = true;
        }
        self
    }

    /// Sets the signature hash algorithm (defaults to SHA-256 for RSA/ECDSA; rejected for Ed25519).
    #[must_use]
    pub fn signing_hash(mut self, hash: SigningHash) -> Self {
        self.signing_hash = Some(hash);
        self
    }

    /// Sets the RSA signature padding mode (defaults to PKCS#1 v1.5).
    #[must_use]
    pub fn rsa_padding(mut self, padding: RsaPadding) -> Self {
        self.rsa_padding = padding;
        self
    }

    /// Generates a fresh Ed25519 subject key pair (replaces and wipes any previous key).
    ///
    /// # Errors
    /// Returns [`BuilderError::Entropy`] if OS randomness fails.
    pub fn generate_ed25519(mut self) -> Result<Self, BuilderError> {
        self.key = Some(match SubjectKey::generate_ed25519() {
            Ok(key) => KeyConfig::Ready(Box::new(key)),
            Err(err) => KeyConfig::DeferredError(err),
        });
        Ok(self)
    }

    /// Generates a fresh NIST P-256 subject key pair (replaces and wipes any previous key).
    ///
    /// # Errors
    /// Returns [`BuilderError::Entropy`] if OS randomness fails.
    pub fn generate_ecdsa_p256(mut self) -> Result<Self, BuilderError> {
        self.key = Some(match SubjectKey::generate_p256() {
            Ok(key) => KeyConfig::Ready(Box::new(key)),
            Err(err) => KeyConfig::DeferredError(err),
        });
        Ok(self)
    }

    /// Generates a fresh NIST P-384 subject key pair (replaces and wipes any previous key).
    ///
    /// # Errors
    /// Returns [`BuilderError::Entropy`] if OS randomness fails.
    pub fn generate_ecdsa_p384(mut self) -> Result<Self, BuilderError> {
        self.key = Some(match SubjectKey::generate_p384() {
            Ok(key) => KeyConfig::Ready(Box::new(key)),
            Err(err) => KeyConfig::DeferredError(err),
        });
        Ok(self)
    }

    /// Generates a fresh NIST P-521 subject key pair (replaces and wipes any previous key).
    ///
    /// # Errors
    /// Returns [`BuilderError::Entropy`] if OS randomness fails.
    pub fn generate_ecdsa_p521(mut self) -> Result<Self, BuilderError> {
        self.key = Some(match SubjectKey::generate_p521() {
            Ok(key) => KeyConfig::Ready(Box::new(key)),
            Err(err) => KeyConfig::DeferredError(err),
        });
        Ok(self)
    }

    /// Generates a fresh RSA subject key pair of `bits` modulus size (validated at build time).
    ///
    /// # Errors
    /// Generation or key-size errors are deferred until `build` or `build_request`.
    pub fn generate_rsa(mut self, bits: usize) -> Result<Self, BuilderError> {
        self.key = Some(match SubjectKey::generate_rsa(bits) {
            Ok(key) => KeyConfig::Ready(Box::new(key)),
            Err(err) => KeyConfig::DeferredError(err),
        });
        Ok(self)
    }

    /// Sets an existing PKCS#8 DER subject private key (replaces and wipes any previous key).
    ///
    /// # Errors
    /// Decoding or policy errors are deferred until `build` or `build_request`.
    pub fn private_key_pkcs8_der(mut self, der: &[u8]) -> Result<Self, BuilderError> {
        self.key = Some(match SubjectKey::from_pkcs8_der(der) {
            Ok(key) => KeyConfig::Ready(Box::new(key)),
            Err(err) => KeyConfig::DeferredError(err),
        });
        Ok(self)
    }

    /// Sets an existing PKCS#8 PEM subject private key (`PRIVATE KEY`).
    ///
    /// # Errors
    /// Decoding or policy errors are deferred until `build` or `build_request`.
    pub fn private_key_pem(mut self, pem_text: &str) -> Result<Self, BuilderError> {
        self.key = Some(match SubjectKey::from_pkcs8_pem(pem_text) {
            Ok(key) => KeyConfig::Ready(Box::new(key)),
            Err(err) => KeyConfig::DeferredError(err),
        });
        Ok(self)
    }

    /// Sets the issuing CA certificate and private key (checked at `build` time).
    ///
    /// # Errors
    /// Parsing and issuer constraint errors are deferred until `build`.
    pub fn issuer(mut self, issuer: impl AsIssuer) -> Result<Self, BuilderError> {
        self.issuer = Some(PendingIssuer {
            cert_der: issuer.issuer_certificate_der().to_vec(),
            key_der: Zeroizing::new(issuer.issuer_private_key_der().to_vec()),
        });
        Ok(self)
    }

    /// Builds and signs the X.509 v3 certificate.
    ///
    /// # Errors
    /// Returns the appropriate [`BuilderError`] variant if required fields are missing or any
    /// validity, key, extension, or issuer constraint fails.
    pub fn build(self) -> Result<BuiltCertificate, BuilderError> {
        let subject_dn = self.subject.as_ref().ok_or(BuilderError::MissingSubject)?;
        let subject_dn_der = subject_dn.encode_der()?;
        let subject_key = extract_key(self.key)?;

        let (is_ca, sub_path_len) = check_basic_constraints(
            self.basic_constraints.as_ref(),
            self.has_pending_path_len,
            self.pending_path_len,
        )?;

        let serial_der = match self.serial {
            Some(serial) => serial.into_der_octets()?,
            None => generate_random_serial_der()?,
        };

        let parsed_issuer = self
            .issuer
            .as_ref()
            .map(|pending| parse_and_validate_issuer(pending, is_ca, sub_path_len))
            .transpose()?;

        let (not_before, not_after) =
            resolve_validity(self.not_before, self.not_after, parsed_issuer.as_ref())?;

        let (signer_key, issuer_dn_der, issuer_ski) = match parsed_issuer {
            Some(ref info) => (&info.key, info.subject_der.as_slice(), Some(info.ski)),
            None => (&subject_key, subject_dn_der.as_slice(), None),
        };

        let sig_alg_der =
            signer_key.signature_algorithm_der(self.signing_hash, self.rsa_padding)?;
        let ski = subject_key.subject_key_identifier()?;

        let ext_cfg = ExtensionInput {
            basic_constraints: self.basic_constraints,
            key_usage: self.key_usage,
            extended_key_usage: self.extended_key_usage,
            san: self.san,
            ocsp_urls: self.ocsp_urls,
            ca_issuer_urls: self.ca_issuer_urls,
            certificate_policies: self.certificate_policies,
            extra_extensions: self.extra_extensions,
            invalid_extra_oid: self.invalid_extra_oid,
        };
        let extensions_der = encode_all_extensions(&ext_cfg, Some(ski), issuer_ski)?;

        let mut validity_inner = Vec::with_capacity(34);
        der::encode_time(&mut validity_inner, not_before)?;
        der::encode_time(&mut validity_inner, not_after)?;
        let mut tbs_der = Vec::new();
        write_sequence(&mut tbs_der, |out| {
            // version [0] EXPLICIT INTEGER v3 (2)
            write_constructed(out, 0xa0, |out| write_integer_unsigned(out, &[2]));
            out.extend_from_slice(&serial_der);
            out.extend_from_slice(&sig_alg_der);
            out.extend_from_slice(issuer_dn_der);
            write_tlv(out, 0x30, &validity_inner);
            out.extend_from_slice(&subject_dn_der);
            out.extend_from_slice(subject_key.spki_der());
            write_constructed(out, 0xa3, |out| write_tlv(out, 0x30, &extensions_der));
        });

        let signature = signer_key.sign(&tbs_der, self.signing_hash, self.rsa_padding)?;
        let cert_der = encode_signed_sequence(&tbs_der, &sig_alg_der, &signature);
        let cert_pem = pem::encode("CERTIFICATE", &cert_der).map_err(|_| BuilderError::Encoding)?;

        let pkcs8_der = subject_key.pkcs8_der();
        let pkcs8_pem = subject_key.pkcs8_pem()?;

        Ok(BuiltCertificate {
            certificate: Certificate {
                der: cert_der,
                pem: cert_pem,
            },
            private_key: PrivateKey {
                der: pkcs8_der,
                pem: pkcs8_pem,
            },
        })
    }

    /// Builds and self-signs a PKCS#10 Certification Signing Request (no private key included).
    ///
    /// # Errors
    /// Returns the appropriate [`BuilderError`] variant if required fields are missing or invalid.
    pub fn build_request(self) -> Result<CertificateRequest, BuilderError> {
        let subject_dn = self.subject.as_ref().ok_or(BuilderError::MissingSubject)?;
        let subject_dn_der = subject_dn.encode_der()?;
        let subject_key = extract_key(self.key)?;

        let _ = check_basic_constraints(
            self.basic_constraints.as_ref(),
            self.has_pending_path_len,
            self.pending_path_len,
        )?;

        let ext_cfg = ExtensionInput {
            basic_constraints: self.basic_constraints,
            key_usage: self.key_usage,
            extended_key_usage: self.extended_key_usage,
            san: self.san,
            ocsp_urls: self.ocsp_urls,
            ca_issuer_urls: self.ca_issuer_urls,
            certificate_policies: self.certificate_policies,
            extra_extensions: self.extra_extensions,
            invalid_extra_oid: self.invalid_extra_oid,
        };
        let extensions_der = encode_all_extensions(&ext_cfg, None, None)?;

        let mut cri_der = Vec::new();
        write_sequence(&mut cri_der, |out| {
            write_integer_unsigned(out, &[0]);
            out.extend_from_slice(&subject_dn_der);
            out.extend_from_slice(subject_key.spki_der());
            write_constructed(out, 0xa0, |out| {
                if !extensions_der.is_empty() {
                    write_sequence(out, |out| {
                        write_oid(out, EXTENSION_REQUEST_OID);
                        write_constructed(out, 0x31, |out| write_tlv(out, 0x30, &extensions_der));
                    });
                }
            });
        });

        let sig_alg_der =
            subject_key.signature_algorithm_der(self.signing_hash, self.rsa_padding)?;
        let signature = subject_key.sign(&cri_der, self.signing_hash, self.rsa_padding)?;

        let csr_der = encode_signed_sequence(&cri_der, &sig_alg_der, &signature);
        let csr_pem =
            pem::encode("CERTIFICATE REQUEST", &csr_der).map_err(|_| BuilderError::Encoding)?;

        Ok(CertificateRequest {
            der: csr_der,
            pem: csr_pem,
        })
    }
}

fn encode_signed_sequence(message: &[u8], algorithm: &[u8], signature: &[u8]) -> Vec<u8> {
    // Largest combined tag and length overhead for the sequence and signature.
    let overhead = 2 * (2 + size_of::<usize>()) + 1;
    let mut out = Vec::with_capacity(message.len() + algorithm.len() + signature.len() + overhead);
    write_sequence(&mut out, |out| {
        out.extend_from_slice(message);
        out.extend_from_slice(algorithm);
        write_bit_string(out, signature);
    });
    out
}

fn extract_key(key: Option<KeyConfig>) -> Result<SubjectKey, BuilderError> {
    match key {
        Some(KeyConfig::Ready(sk)) => Ok(*sk),
        Some(KeyConfig::DeferredError(err)) => Err(err),
        None => Err(BuilderError::MissingKey),
    }
}

fn check_basic_constraints(
    bc: Option<&BasicConstraintsConfig>,
    has_pending_path_len: bool,
    pending_path_len: Option<u32>,
) -> Result<(bool, Option<u32>), BuilderError> {
    if has_pending_path_len && pending_path_len.is_some() {
        return Err(BuilderError::PathLenWithoutCa);
    }
    match bc {
        Some(cfg) if !cfg.is_ca && cfg.path_len.is_some() => Err(BuilderError::PathLenWithoutCa),
        Some(cfg) => Ok((cfg.is_ca, cfg.path_len)),
        None => Ok((false, None)),
    }
}

fn generate_random_serial_der() -> Result<Vec<u8>, BuilderError> {
    let mut buf = [0_u8; 16];
    for _ in 0..16 {
        getrandom::fill(&mut buf).map_err(|_| BuilderError::Entropy)?;
        buf[0] &= 0x7f;
        if buf.iter().any(|b| *b != 0) {
            return Ok(der::positive_integer(&buf));
        }
    }
    buf[15] = 1;
    Ok(der::positive_integer(&buf))
}

struct ParsedIssuerInfo {
    key: SubjectKey,
    subject_der: Vec<u8>,
    not_before: OffsetDateTime,
    not_after: OffsetDateTime,
    ski: [u8; 20],
}

fn parse_and_validate_issuer(
    pending: &PendingIssuer,
    subject_is_ca: bool,
    subject_path_len: Option<u32>,
) -> Result<ParsedIssuerInfo, BuilderError> {
    pem::validate_der(&pending.cert_der).map_err(|_| BuilderError::InvalidIssuerCertificate)?;
    let (_, cert) = x509_parser::parse_x509_certificate(&pending.cert_der)
        .map_err(|_| BuilderError::InvalidIssuerCertificate)?;
    let issuer_key = SubjectKey::from_pkcs8_der(&pending.key_der)?;

    if cert.public_key().raw != issuer_key.spki_der() {
        return Err(BuilderError::KeyMismatch);
    }

    let bc = cert
        .basic_constraints()
        .map_err(|_| BuilderError::InvalidIssuerCertificate)?
        .ok_or(BuilderError::IssuerNotCa)?;
    if !bc.value.ca {
        return Err(BuilderError::IssuerNotCa);
    }

    if let Some(ku) = cert
        .key_usage()
        .map_err(|_| BuilderError::InvalidIssuerCertificate)?
        && !ku.value.key_cert_sign()
    {
        return Err(BuilderError::IssuerCannotSignCertificates);
    }

    if subject_is_ca && let Some(max_sub) = bc.value.path_len_constraint {
        if max_sub == 0 {
            return Err(BuilderError::IssuerPathLengthExceeded);
        }
        if let Some(sub_len) = subject_path_len
            && sub_len >= max_sub
        {
            return Err(BuilderError::IssuerPathLengthExceeded);
        }
    }

    let not_before = OffsetDateTime::from_unix_timestamp(cert.validity().not_before.timestamp())
        .map_err(|_| BuilderError::InvalidIssuerCertificate)?;
    let not_after = OffsetDateTime::from_unix_timestamp(cert.validity().not_after.timestamp())
        .map_err(|_| BuilderError::InvalidIssuerCertificate)?;

    let ski = extract_issuer_ski(cert.extensions(), issuer_key.spki_der())?;

    Ok(ParsedIssuerInfo {
        key: issuer_key,
        subject_der: cert.subject().as_raw().to_vec(),
        not_before,
        not_after,
        ski,
    })
}

fn extract_issuer_ski(
    extensions: &[X509Extension<'_>],
    spki_der: &[u8],
) -> Result<[u8; 20], BuilderError> {
    for ext in extensions {
        if let ParsedExtension::SubjectKeyIdentifier(id) = ext.parsed_extension()
            && id.0.len() == 20
        {
            let mut out = [0_u8; 20];
            out.copy_from_slice(id.0);
            return Ok(out);
        }
    }
    keys::subject_key_identifier_for_spki(spki_der)
}

fn resolve_validity(
    explicit_start: Option<OffsetDateTime>,
    explicit_end: Option<OffsetDateTime>,
    issuer: Option<&ParsedIssuerInfo>,
) -> Result<(OffsetDateTime, OffsetDateTime), BuilderError> {
    let start = checked_utc(explicit_start.unwrap_or_else(OffsetDateTime::now_utc))
        .map_err(|_| BuilderError::Encoding)?;
    let end = match explicit_end {
        Some(t) => t,
        None => match issuer {
            Some(info) => info.not_after,
            None => start
                .checked_add(Duration::days(365 * 5))
                .ok_or(BuilderError::Encoding)?,
        },
    };
    let end = checked_utc(end).map_err(|_| BuilderError::Encoding)?;
    if let Some(info) = issuer
        && (start < info.not_before || end > info.not_after)
    {
        return Err(BuilderError::ValidityOutsideIssuer);
    }
    if end <= start {
        return Err(BuilderError::EndNotAfterStart);
    }
    Ok((start, end))
}

struct ExtensionInput {
    basic_constraints: Option<BasicConstraintsConfig>,
    key_usage: Option<(KeyUsage, bool)>,
    extended_key_usage: Option<(Vec<ExtendedKeyUsage>, bool)>,
    san: Vec<SubjectAltName>,
    ocsp_urls: Vec<String>,
    ca_issuer_urls: Vec<String>,
    certificate_policies: Vec<String>,
    extra_extensions: BTreeMap<Oid, ExtraExtension>,
    invalid_extra_oid: bool,
}

fn is_reserved_extension_oid(oid: &Oid) -> bool {
    [
        BASIC_CONSTRAINTS_OID,
        KEY_USAGE_OID,
        EKU_OID,
        SAN_OID,
        AIA_OID,
        CERTIFICATE_POLICIES_OID,
        SKI_OID,
        AKI_OID,
    ]
    .contains(&oid.as_bytes())
}

fn encode_all_extensions(
    input: &ExtensionInput,
    ski: Option<[u8; 20]>,
    aki: Option<[u8; 20]>,
) -> Result<Vec<u8>, BuilderError> {
    if input.invalid_extra_oid {
        return Err(BuilderError::InvalidOid);
    }
    let mut out = Vec::new();

    if let Some(ref bc) = input.basic_constraints {
        let val = der::encode_basic_constraints(bc.is_ca, bc.path_len);
        der::write_extension(&mut out, BASIC_CONSTRAINTS_OID, bc.critical, &val);
    }
    if let Some((ku, critical)) = input.key_usage {
        let val = der::encode_key_usage(ku.0);
        der::write_extension(&mut out, KEY_USAGE_OID, critical, &val);
    }
    if let Some((ref usages, critical)) = input.extended_key_usage {
        let oid_refs: Vec<&str> = usages.iter().map(ExtendedKeyUsage::as_oid).collect();
        let val = der::encode_eku(&oid_refs)?;
        der::write_extension(&mut out, EKU_OID, critical, &val);
    }
    if !input.san.is_empty() {
        let wire: Vec<der::SanWire<'_>> = input
            .san
            .iter()
            .map(|name| match name {
                SubjectAltName::Dns(s) => der::SanWire::Dns(s.as_str()),
                SubjectAltName::Email(s) => der::SanWire::Email(s.as_str()),
                SubjectAltName::Ip(ip) => der::SanWire::Ip(*ip),
                SubjectAltName::Uri(s) => der::SanWire::Uri(s.as_str()),
                SubjectAltName::UserPrincipalName(s) => der::SanWire::Upn(s.as_str()),
            })
            .collect();
        let val = der::encode_san(&wire)?;
        let critical = input.subject_empty_hint();
        der::write_extension(&mut out, SAN_OID, critical, &val);
    }
    if !input.ocsp_urls.is_empty() || !input.ca_issuer_urls.is_empty() {
        let ocsp: Vec<&str> = input.ocsp_urls.iter().map(String::as_str).collect();
        let issuers: Vec<&str> = input.ca_issuer_urls.iter().map(String::as_str).collect();
        let val = der::encode_aia(&ocsp, &issuers)?;
        der::write_extension(&mut out, AIA_OID, false, &val);
    }
    if !input.certificate_policies.is_empty() {
        let pols: Vec<&str> = input
            .certificate_policies
            .iter()
            .map(String::as_str)
            .collect();
        let val = der::encode_policies(&pols)?;
        der::write_extension(&mut out, CERTIFICATE_POLICIES_OID, false, &val);
    }
    if let Some(ski_bytes) = ski {
        let val = der::octet_string(&ski_bytes);
        der::write_extension(&mut out, SKI_OID, false, &val);
    }
    if let Some(aki_bytes) = aki {
        let val = der::encode_aki(&aki_bytes);
        der::write_extension(&mut out, AKI_OID, false, &val);
    }

    for (oid, ext) in &input.extra_extensions {
        if is_reserved_extension_oid(oid) {
            return Err(BuilderError::ReservedExtensionOid);
        }
        pem::validate_der(&ext.value).map_err(|_| BuilderError::Encoding)?;
        der::write_extension(&mut out, oid.as_bytes(), ext.critical, &ext.value);
    }
    Ok(out)
}

impl ExtensionInput {
    const fn subject_empty_hint(&self) -> bool {
        let _ = self;
        false
    }
}
