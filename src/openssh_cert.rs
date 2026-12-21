//! Conversion between X.509 certificates and OpenSSH v01 certificates.
//!
//! The OpenSSH certificate format is distinct from the RFC 6187 public-key
//! wire format. This module converts Ed25519, RSA, and P-256 certified keys.
//! Issuance uses an Ed25519 CA. For trusted identity extraction, start with
//! a CA-verified certificate, not an embedded-key integrity check.

use core::convert::TryFrom;
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};

use crate::ED25519_ALGORITHM_IDENTIFIER;

use crate::der::{
    DerTlv as Tlv, EC_OID, ED25519_OID, P256_CURVE_OID, RSA_OID, has_tag, next_tlv,
    parse_algorithm_identifier, validated_tlv, write_bit_string, write_integer_unsigned, write_oid,
    write_sequence, write_tlv,
};
use crate::rsa_components::uint_from_be;
pub use crate::ssh_cert::CertificateType as OpenSshCertificateKind;
use crate::ssh_cert::{
    self, Certificate, CertificateError, CertificateOption, MAX_CERTIFICATE_BYTES, MAX_EXTENSIONS,
    MAX_OPTIONS, MAX_PRINCIPALS, VerifiedCertificate,
};
use crate::ssh_wire::{Reader, WireError, write_positive_mpint, write_string};

const ED25519_CERT_TYPE: &str = "ssh-ed25519-cert-v01@openssh.com";
const RSA_CERT_TYPE: &str = "ssh-rsa-cert-v01@openssh.com";
const P256_CERT_TYPE: &str = "ecdsa-sha2-nistp256-cert-v01@openssh.com";
const ED25519_KEY_TYPE: &str = "ssh-ed25519";
const P256_KEY_TYPE: &str = "nistp256";

const CLASS_UNIVERSAL: u8 = 0;
const CLASS_CONTEXT: u8 = 2;

const TAG_INTEGER: u32 = 2;
const TAG_BIT_STRING: u32 = 3;
const TAG_NULL: u32 = 5;
const TAG_OID: u32 = 6;
const TAG_UTC_TIME: u32 = 23;
const TAG_GENERALIZED_TIME: u32 = 24;
const TAG_SEQUENCE: u32 = 16;

const ED25519_PUBLIC_KEY_LENGTH: usize = 32;
const ED25519_SIGNATURE_LENGTH: usize = 64;
const P256_POINT_LENGTH: usize = 65;
const NONCE_MAX_LENGTH: usize = 1024;

/// A public key carried by a supported OpenSSH v01 certificate.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum CertifiedPublicKey {
    /// An Ed25519 public key.
    Ed25519([u8; ED25519_PUBLIC_KEY_LENGTH]),
    /// An RSA public key represented by unsigned, minimal big-endian integers.
    ///
    /// The OpenSSH wire order is exponent followed by modulus.
    Rsa {
        /// The RSA public exponent.
        exponent: Vec<u8>,
        /// The positive RSA modulus.
        modulus: Vec<u8>,
    },
    /// An uncompressed NIST P-256 point (`0x04 || X || Y`).
    EcdsaP256([u8; P256_POINT_LENGTH]),
}

/// An OpenSSH v01 certificate checked against its own embedded key, not a trusted CA.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OpenSshCertificate {
    certified_key: CertifiedPublicKey,
    fields: Certificate,
    wire: Vec<u8>,
}

impl OpenSshCertificate {
    /// Borrows the certified subject key.
    #[must_use]
    pub const fn certified_key(&self) -> &CertifiedPublicKey {
        &self.certified_key
    }

    /// Borrows the immutable parsed metadata. It is not authenticated.
    #[must_use]
    pub const fn certificate(&self) -> &Certificate {
        &self.fields
    }

    /// Borrows the original signed wire bytes.
    #[must_use]
    pub fn as_wire(&self) -> &[u8] {
        &self.wire
    }
}

/// Authorized metadata supplied when signing an OpenSSH certificate.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OpenSshCertRequest {
    /// Whether to issue a user or host certificate.
    pub kind: OpenSshCertificateKind,
    /// The OpenSSH certificate serial number.
    pub serial: u64,
    /// The human-readable key identifier.
    pub key_id: String,
    /// The principals certified by the authority.
    pub principals: Vec<String>,
    /// An explicit 16–1024 byte nonce, or `None` for a random 32-byte nonce.
    pub nonce: Option<Vec<u8>>,
    /// Critical option name/value tuples, in strict lexical name order with no duplicates.
    ///
    /// Each value is the payload of the outer SSH string written by the signer.
    /// For `source-address` and `force-command` supply one inner SSH string:
    /// a four-byte big-endian length followed by the UTF-8 value. `source-address`
    /// is a comma-separated list of addresses or canonical CIDRs. Both options
    /// are user-only. Other names require an application-specific wire contract.
    pub critical_options: Vec<(String, Vec<u8>)>,
    /// Non-critical extensions, in strict lexical name order with no duplicates.
    ///
    /// Supply the raw payload of each extension's data string (empty for flags
    /// such as `permit-pty`), without its outer length prefix.
    pub extensions: Vec<(String, Vec<u8>)>,
}

impl OpenSshCertRequest {
    /// Creates a user certificate request with no critical options or extensions.
    #[must_use]
    pub fn user(
        serial: u64,
        key_id: impl Into<String>,
        principals: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        Self::new(OpenSshCertificateKind::User, serial, key_id, principals)
    }

    /// Creates a host certificate request with no critical options or extensions.
    #[must_use]
    pub fn host(
        serial: u64,
        key_id: impl Into<String>,
        principals: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        Self::new(OpenSshCertificateKind::Host, serial, key_id, principals)
    }

    fn new(
        kind: OpenSshCertificateKind,
        serial: u64,
        key_id: impl Into<String>,
        principals: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        Self {
            kind,
            serial,
            key_id: key_id.into(),
            principals: principals.into_iter().map(Into::into).collect(),
            nonce: None,
            critical_options: Vec::new(),
            extensions: Vec::new(),
        }
    }

    /// Sets an explicit 16–1024 byte nonce instead of sampling a random 32-byte nonce.
    #[must_use]
    pub fn with_nonce(mut self, nonce: impl Into<Vec<u8>>) -> Self {
        self.nonce = Some(nonce.into());
        self
    }

    /// Sets or replaces the user-only `force-command` critical option, encoding
    /// `command` as the required inner SSH string and keeping options lexically sorted.
    #[must_use]
    pub fn force_command(mut self, command: &str) -> Self {
        let mut encoded = Vec::with_capacity(4 + command.len());
        let _ = write_string(&mut encoded, command.as_bytes());
        upsert_sorted(
            &mut self.critical_options,
            ssh_cert::CRITICAL_OPTION_FORCE_COMMAND.to_owned(),
            encoded,
        );
        self
    }

    /// Sets or replaces the user-only `source-address` critical option
    /// (comma-separated addresses or canonical CIDRs), encoding it as the
    /// required inner SSH string and keeping options lexically sorted.
    #[must_use]
    pub fn source_address(mut self, addresses: &str) -> Self {
        let mut encoded = Vec::with_capacity(4 + addresses.len());
        let _ = write_string(&mut encoded, addresses.as_bytes());
        upsert_sorted(
            &mut self.critical_options,
            ssh_cert::CRITICAL_OPTION_SOURCE_ADDRESS.to_owned(),
            encoded,
        );
        self
    }

    /// Sets or replaces a non-critical extension while keeping extensions lexically sorted.
    #[must_use]
    pub fn add_extension(mut self, name: impl Into<String>, value: Vec<u8>) -> Self {
        upsert_sorted(&mut self.extensions, name.into(), value);
        self
    }

    /// Adds the standard `permit-pty` user certificate extension.
    #[must_use]
    pub fn permit_pty(self) -> Self {
        self.add_extension("permit-pty", Vec::new())
    }

    /// Adds the standard `permit-X11-forwarding` user certificate extension.
    #[must_use]
    pub fn permit_x11_forwarding(self) -> Self {
        self.add_extension("permit-X11-forwarding", Vec::new())
    }

    /// Adds the standard `permit-agent-forwarding` user certificate extension.
    #[must_use]
    pub fn permit_agent_forwarding(self) -> Self {
        self.add_extension("permit-agent-forwarding", Vec::new())
    }

    /// Adds the standard `permit-port-forwarding` user certificate extension.
    #[must_use]
    pub fn permit_port_forwarding(self) -> Self {
        self.add_extension("permit-port-forwarding", Vec::new())
    }

    /// Adds the standard `permit-user-rc` user certificate extension.
    #[must_use]
    pub fn permit_user_rc(self) -> Self {
        self.add_extension("permit-user-rc", Vec::new())
    }
}

fn upsert_sorted(list: &mut Vec<(String, Vec<u8>)>, name: String, value: Vec<u8>) {
    match list.binary_search_by(|(existing, _)| existing.as_str().cmp(name.as_str())) {
        Ok(index) => list[index].1 = value,
        Err(index) => list.insert(index, (name, value)),
    }
}

/// Public identity and restrictions recovered from an OpenSSH certificate.
///
/// This is not an X.509 certificate or a proof of trust. At authentication
/// boundaries, obtain it only from the CA-verified conversion path.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct X509Identity {
    /// A DER `SubjectPublicKeyInfo` for the certified key.
    pub subject_public_key_info: Vec<u8>,
    /// Whether the certificate is for a user or host.
    pub certificate_type: OpenSshCertificateKind,
    /// The certificate serial number.
    pub serial: u64,
    /// The human-readable key identifier.
    pub key_id: String,
    /// The principals certified by the authority.
    pub principals: Vec<String>,
    /// The inclusive start of the validity interval, in Unix seconds.
    pub valid_after: u64,
    /// The exclusive end of the validity interval, in Unix seconds.
    pub valid_before: u64,
    /// The signing key as a plain SSH public-key blob.
    pub signature_key_blob: Vec<u8>,
    /// Original signed critical options. Honor all applicable restrictions.
    pub critical_options: Vec<CertificateOption>,
    /// Original signed non-critical extensions.
    pub extensions: Vec<CertificateOption>,
}

/// An error converting an X.509 or OpenSSH v01 certificate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum OpenSshCertError {
    /// The certificate is malformed or structurally invalid.
    InvalidCertificate,
    /// A certificate or public-key algorithm is not supported.
    UnsupportedAlgorithm,
    /// SSH framing or encoded field content is invalid.
    InvalidSsh,
    /// An X.509 time cannot be represented as a Unix timestamp.
    ///
    /// One variant covers every way a validity field can fail: a field that is
    /// missing or is not a `UTCTime` or a `GeneralizedTime`, a field whose
    /// encoding is wrong, digits that do not name an instant, and an instant
    /// outside the `u64` seconds an OpenSSH validity field carries. Which one it
    /// was is recorded internally and is not yet published, so a caller is told
    /// that a time is the problem and not which of the two fields was.
    InvalidTime,
    /// The OpenSSH validity interval is empty or inverted.
    InvalidValidityWindow,
    /// The OpenSSH certificate signature is invalid.
    BadSignature,
    /// A certificate, request or list exceeds a size limit.
    LimitExceeded,
    /// The operating system could not supply a nonce.
    Entropy,
}

impl std::fmt::Display for OpenSshCertError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidCertificate => formatter.write_str("invalid X.509 or OpenSSH certificate"),
            Self::UnsupportedAlgorithm => {
                formatter.write_str("unsupported OpenSSH certificate algorithm")
            }
            Self::InvalidSsh => formatter.write_str("invalid OpenSSH certificate wire format"),
            Self::InvalidTime => formatter.write_str("invalid X.509 certificate time"),
            Self::InvalidValidityWindow => formatter.write_str("invalid OpenSSH validity interval"),
            Self::BadSignature => formatter.write_str("invalid OpenSSH certificate signature"),
            Self::LimitExceeded => {
                formatter.write_str("OpenSSH certificate or request exceeds a size limit")
            }
            Self::Entropy => {
                formatter.write_str("operating-system entropy unavailable for OpenSSH nonce")
            }
        }
    }
}

impl std::error::Error for OpenSshCertError {}

/// Low-level signer for a new OpenSSH v01 certificate using an Ed25519 CA seed.
///
/// The X.509 certificate supplies the certified public key and validity
/// window. The caller **must** authorize the source X.509 certificate, the
/// principal and role mapping in `request`, and the resulting lifetime before
/// calling. This function does not validate an X.509 signature, path, usage,
/// revocation status, or proof of subject-key possession.
///
/// # The validity window
///
/// Both ASN.1 time types a validity field can hold are read: a `UTCTime`,
/// whose two-digit year is expanded through the 1950 pivot, and a
/// `GeneralizedTime`, whose four-digit year RFC 5280 §4.1.2.5 requires for a
/// date on or after 2050 and which is the only one of the two that can name a
/// date before 1950. Only Zulu time with seconds is accepted. Pre-epoch
/// dates and inverted intervals are rejected. X.509 `notAfter` is inclusive;
/// a checked one-second addition maps it to OpenSSH's exclusive `valid_before`.
///
/// # Errors
///
/// Returns an error for malformed X.509 DER or times, unsupported public-key
/// algorithms, invalid request values, or an internal signing error.
pub fn sign_openssh_certificate_from_unvalidated_x509(
    certificate_der: &[u8],
    request: &OpenSshCertRequest,
    ca_seed: &[u8; 32],
) -> Result<Vec<u8>, OpenSshCertError> {
    let parsed = parse_x509_certificate(certificate_der)?;
    sign_openssh_certificate(
        ca_seed,
        &parsed.certified_key,
        parsed.valid_after,
        parsed.valid_before,
        request,
    )
}

/// Signs an OpenSSH v01 certificate for a caller-authorized public key.
///
/// The caller must establish key possession and authorize the key, role,
/// principals, options and validity. The interval is in Unix seconds with an
/// inclusive start and exclusive end; it must be nonempty.
///
/// # Errors
///
/// Rejects invalid or unsupported keys, request values, or validity, and
/// returns errors for nonce generation or signing failure.
pub fn sign_openssh_certificate(
    ca_signing_seed: &[u8; 32],
    subject_key: &CertifiedPublicKey,
    valid_after: u64,
    valid_before: u64,
    request: &OpenSshCertRequest,
) -> Result<Vec<u8>, OpenSshCertError> {
    if valid_after >= valid_before {
        return Err(OpenSshCertError::InvalidValidityWindow);
    }
    validate_request(request)?;
    validate_signing_subject(subject_key)?;
    let mut fresh_nonce = [0; 32];
    let nonce = if let Some(nonce) = &request.nonce {
        nonce
    } else {
        getrandom::fill(&mut fresh_nonce).map_err(|_| OpenSshCertError::Entropy)?;
        &fresh_nonce[..]
    };

    let signing_key = SigningKey::from_bytes(ca_signing_seed);
    let mut wire = encode_signed_data(
        subject_key,
        valid_after,
        valid_before,
        request,
        nonce,
        signing_key.verifying_key().as_bytes(),
    )?;
    let signature = signing_key
        .try_sign(&wire)
        .map_err(|_| OpenSshCertError::InvalidCertificate)?;
    write_ssh_string(&mut wire, &build_signature_blob(&signature.to_bytes())?)?;
    Ok(wire)
}

/// Checks an OpenSSH v01 certificate against the blob's **own embedded key**.
///
/// This checks integrity only. The signer is not trusted and the result must
/// not be used as an authentication decision. Use
/// [`ssh_cert::verify_certificate_with_policy`] to authenticate the CA.
///
/// # Errors
///
/// Returns an error for malformed SSH framing or certificate fields, an
/// unsupported certificate or signature algorithm, a non-empty reserved
/// field, trailing data, an invalid public key, or a bad certificate
/// signature.
pub fn parse_untrusted_embedded_key(wire: &[u8]) -> Result<OpenSshCertificate, OpenSshCertError> {
    let fields = ssh_cert::verify_embedded_key(wire).map_err(map_certificate_error)?;
    if fields.nonce().is_empty() || fields.nonce().len() > NONCE_MAX_LENGTH {
        return Err(OpenSshCertError::InvalidCertificate);
    }
    let certified_key = certified_key_from_ssh(fields.subject_public_key_blob())?;
    Ok(OpenSshCertificate {
        certified_key,
        fields,
        wire: wire.to_vec(),
    })
}

/// Copies the original signed OpenSSH wire bytes without re-encoding.
#[must_use]
pub fn to_wire(certificate: &OpenSshCertificate) -> Vec<u8> {
    certificate.wire.clone()
}

/// Recovers an **untrusted** public identity and metadata from an OpenSSH certificate.
///
/// This function emits a DER `SubjectPublicKeyInfo`, not a signed X.509
/// certificate. It checks the signature using only the key from the blob.
/// Do not use its result for authentication.
///
/// # Errors
///
/// Returns an error for malformed or unsupported OpenSSH certificates, a bad
/// signature, or a certified key that cannot be represented as a DER
/// `SubjectPublicKeyInfo`.
pub fn untrusted_openssh_certificate_to_x509_identity(
    wire: &[u8],
) -> Result<X509Identity, OpenSshCertError> {
    let certificate = parse_untrusted_embedded_key(wire)?;
    Ok(identity(
        certificate.certificate(),
        certificate.certified_key(),
    ))
}

/// Recovers the identity, CA key and restrictions from a CA-verified certificate.
///
/// The result is metadata and a DER SPKI, not a signed X.509 certificate.
/// Continue to honor the verification policy's application-side restrictions.
///
/// # Errors
/// Rejects subject key algorithms this adapter cannot encode.
pub fn verified_openssh_certificate_to_x509_identity(
    verified: &VerifiedCertificate,
) -> Result<X509Identity, OpenSshCertError> {
    let certificate = verified.certificate();
    let key = certified_key_from_ssh(certificate.subject_public_key_blob())?;
    Ok(identity(certificate, &key))
}

fn identity(certificate: &Certificate, key: &CertifiedPublicKey) -> X509Identity {
    X509Identity {
        subject_public_key_info: build_subject_public_key_info(key),
        certificate_type: certificate.certificate_type(),
        serial: certificate.serial(),
        key_id: certificate.key_id().to_owned(),
        principals: certificate.principals().to_vec(),
        valid_after: certificate.valid_after(),
        valid_before: certificate.valid_before(),
        signature_key_blob: certificate.signature_key_blob().to_vec(),
        critical_options: certificate.critical_options().to_vec(),
        extensions: certificate.extensions().to_vec(),
    }
}

fn map_certificate_error(error: CertificateError) -> OpenSshCertError {
    match error {
        CertificateError::UnsupportedAlgorithm => OpenSshCertError::UnsupportedAlgorithm,
        CertificateError::InvalidSignature => OpenSshCertError::BadSignature,
        CertificateError::LimitExceeded | CertificateError::Wire(WireError::LimitExceeded) => {
            OpenSshCertError::LimitExceeded
        }
        _ => OpenSshCertError::InvalidSsh,
    }
}

struct X509KeyAndValidity {
    certified_key: CertifiedPublicKey,
    valid_after: u64,
    valid_before: u64,
}

fn parse_x509_certificate(der: &[u8]) -> Result<X509KeyAndValidity, OpenSshCertError> {
    if der.len() > MAX_CERTIFICATE_BYTES {
        return Err(OpenSshCertError::LimitExceeded);
    }
    let certificate = validated_tlv(der).map_err(|_| OpenSshCertError::InvalidCertificate)?;
    if !has_tag(certificate, CLASS_UNIVERSAL, TAG_SEQUENCE, true) {
        return Err(OpenSshCertError::InvalidCertificate);
    }

    let mut certificate_fields = certificate.content;
    let tbs_certificate =
        next_tlv(&mut certificate_fields).map_err(|()| OpenSshCertError::InvalidCertificate)?;
    if !has_tag(tbs_certificate, CLASS_UNIVERSAL, TAG_SEQUENCE, true) {
        return Err(OpenSshCertError::InvalidCertificate);
    }

    let signature_algorithm =
        next_tlv(&mut certificate_fields).map_err(|()| OpenSshCertError::InvalidCertificate)?;
    parse_algorithm_identifier(signature_algorithm)
        .map_err(|()| OpenSshCertError::InvalidCertificate)?;

    let signature_value =
        next_tlv(&mut certificate_fields).map_err(|()| OpenSshCertError::InvalidCertificate)?;
    if !has_tag(signature_value, CLASS_UNIVERSAL, TAG_BIT_STRING, false) {
        return Err(OpenSshCertError::InvalidCertificate);
    }
    if !certificate_fields.is_empty() {
        return Err(OpenSshCertError::InvalidCertificate);
    }

    parse_tbs_certificate(tbs_certificate)
}

fn parse_tbs_certificate(tbs_certificate: Tlv<'_>) -> Result<X509KeyAndValidity, OpenSshCertError> {
    let mut fields = tbs_certificate.content;
    let first = next_tlv(&mut fields).map_err(|()| OpenSshCertError::InvalidCertificate)?;
    let serial = if has_tag(first, CLASS_CONTEXT, 0, true) {
        parse_version(first)?;
        next_tlv(&mut fields).map_err(|()| OpenSshCertError::InvalidCertificate)?
    } else {
        first
    };
    if !has_tag(serial, CLASS_UNIVERSAL, TAG_INTEGER, false) {
        return Err(OpenSshCertError::InvalidCertificate);
    }

    let tbs_signature_algorithm =
        next_tlv(&mut fields).map_err(|()| OpenSshCertError::InvalidCertificate)?;
    parse_algorithm_identifier(tbs_signature_algorithm)
        .map_err(|()| OpenSshCertError::InvalidCertificate)?;

    let issuer = next_tlv(&mut fields).map_err(|()| OpenSshCertError::InvalidCertificate)?;
    if !has_tag(issuer, CLASS_UNIVERSAL, TAG_SEQUENCE, true) {
        return Err(OpenSshCertError::InvalidCertificate);
    }

    let validity = next_tlv(&mut fields).map_err(|()| OpenSshCertError::InvalidCertificate)?;
    if !has_tag(validity, CLASS_UNIVERSAL, TAG_SEQUENCE, true) {
        return Err(OpenSshCertError::InvalidCertificate);
    }
    let (valid_after, not_after) = parse_validity(validity)?;
    let valid_before = not_after
        .checked_add(1)
        .ok_or(OpenSshCertError::InvalidTime)?;
    if valid_after >= valid_before {
        return Err(OpenSshCertError::InvalidTime);
    }

    let subject = next_tlv(&mut fields).map_err(|()| OpenSshCertError::InvalidCertificate)?;
    if !has_tag(subject, CLASS_UNIVERSAL, TAG_SEQUENCE, true) {
        return Err(OpenSshCertError::InvalidCertificate);
    }

    let subject_public_key_info =
        next_tlv(&mut fields).map_err(|()| OpenSshCertError::InvalidCertificate)?;
    let certified_key = parse_subject_public_key_info(subject_public_key_info)?;

    let mut previous_optional_tag = 0;
    while !fields.is_empty() {
        let optional = next_tlv(&mut fields).map_err(|()| OpenSshCertError::InvalidCertificate)?;
        if optional.class != CLASS_CONTEXT
            || optional.number == 0
            || optional.number > 3
            || optional.number <= previous_optional_tag
        {
            return Err(OpenSshCertError::InvalidCertificate);
        }
        match optional.number {
            1 | 2 if optional.constructed => return Err(OpenSshCertError::InvalidCertificate),
            3 if !optional.constructed => return Err(OpenSshCertError::InvalidCertificate),
            _ => {}
        }
        previous_optional_tag = optional.number;
    }

    Ok(X509KeyAndValidity {
        certified_key,
        valid_after,
        valid_before,
    })
}

fn parse_version(version: Tlv<'_>) -> Result<(), OpenSshCertError> {
    if !has_tag(version, CLASS_CONTEXT, 0, true) {
        return Err(OpenSshCertError::InvalidCertificate);
    }
    let mut fields = version.content;
    let value = next_tlv(&mut fields).map_err(|()| OpenSshCertError::InvalidCertificate)?;
    if !has_tag(value, CLASS_UNIVERSAL, TAG_INTEGER, false) || !fields.is_empty() {
        return Err(OpenSshCertError::InvalidCertificate);
    }
    if value.content != [0] && value.content != [1] && value.content != [2] {
        return Err(OpenSshCertError::InvalidCertificate);
    }
    Ok(())
}

fn parse_validity(validity: Tlv<'_>) -> Result<(u64, u64), TimeError> {
    let mut fields = validity.content;
    let not_before = next_tlv(&mut fields)
        .map_err(|()| TimeError::new(ValidityField::NotBefore, TimeFault::Missing))?;
    if !is_a_time(not_before) {
        return Err(TimeError::new(
            ValidityField::NotBefore,
            TimeFault::NotATime,
        ));
    }
    let valid_after = parse_x509_time(not_before, ValidityField::NotBefore)?;

    let not_after = next_tlv(&mut fields)
        .map_err(|()| TimeError::new(ValidityField::NotAfter, TimeFault::Missing))?;
    if !is_a_time(not_after) {
        return Err(TimeError::new(ValidityField::NotAfter, TimeFault::NotATime));
    }
    let valid_before = parse_x509_time(not_after, ValidityField::NotAfter)?;
    if !fields.is_empty() {
        return Err(TimeError::new(
            ValidityField::NotAfter,
            TimeFault::TrailingData,
        ));
    }
    Ok((valid_after, valid_before))
}

/// Reports whether a TLV is one of the two ASN.1 time types RFC 5280 allows in
/// a validity field.
fn is_a_time(tlv: Tlv<'_>) -> bool {
    has_tag(tlv, CLASS_UNIVERSAL, TAG_UTC_TIME, false)
        || has_tag(tlv, CLASS_UNIVERSAL, TAG_GENERALIZED_TIME, false)
}

fn parse_subject_public_key_info(
    subject_public_key_info: Tlv<'_>,
) -> Result<CertifiedPublicKey, OpenSshCertError> {
    if !has_tag(subject_public_key_info, CLASS_UNIVERSAL, TAG_SEQUENCE, true) {
        return Err(OpenSshCertError::InvalidCertificate);
    }

    let mut fields = subject_public_key_info.content;
    let algorithm = next_tlv(&mut fields).map_err(|()| OpenSshCertError::InvalidCertificate)?;
    let identifier =
        parse_algorithm_identifier(algorithm).map_err(|()| OpenSshCertError::InvalidCertificate)?;
    let subject_public_key =
        next_tlv(&mut fields).map_err(|()| OpenSshCertError::InvalidCertificate)?;
    if !has_tag(subject_public_key, CLASS_UNIVERSAL, TAG_BIT_STRING, false) || !fields.is_empty() {
        return Err(OpenSshCertError::InvalidCertificate);
    }

    parse_spki_key(identifier, subject_public_key)
}

fn parse_spki_key(
    algorithm: (&[u8], Option<Tlv<'_>>),
    subject_public_key: Tlv<'_>,
) -> Result<CertifiedPublicKey, OpenSshCertError> {
    let (oid, parameters) = algorithm;
    if oid == ED25519_OID {
        if parameters.is_some() {
            return Err(OpenSshCertError::InvalidCertificate);
        }
        let key = bit_string_with_unused_bits(subject_public_key, 0)?;
        let bytes = copy_array::<ED25519_PUBLIC_KEY_LENGTH>(key)
            .map_err(|()| OpenSshCertError::InvalidCertificate)?;
        return Ok(CertifiedPublicKey::Ed25519(bytes));
    }

    if oid == RSA_OID {
        match parameters {
            None => {}
            Some(parameters)
                if has_tag(parameters, CLASS_UNIVERSAL, TAG_NULL, false)
                    && parameters.content.is_empty() => {}
            Some(_) => return Err(OpenSshCertError::InvalidCertificate),
        }
        let rsa_public_key = bit_string_with_unused_bits(subject_public_key, 0)?;
        let (exponent, modulus) = parse_rsa_public_key(rsa_public_key)?;
        return Ok(CertifiedPublicKey::Rsa { exponent, modulus });
    }

    if oid == EC_OID {
        let Some(parameters) = parameters else {
            return Err(OpenSshCertError::InvalidCertificate);
        };
        if !has_tag(parameters, CLASS_UNIVERSAL, TAG_OID, false) {
            return Err(OpenSshCertError::InvalidCertificate);
        }
        if parameters.content != P256_CURVE_OID {
            return Err(OpenSshCertError::UnsupportedAlgorithm);
        }
        let point = bit_string_with_unused_bits(subject_public_key, 0)?;
        if point.len() != P256_POINT_LENGTH || point.first() != Some(&0x04) {
            return Err(OpenSshCertError::InvalidCertificate);
        }
        return copy_array::<P256_POINT_LENGTH>(point)
            .map(CertifiedPublicKey::EcdsaP256)
            .map_err(|()| OpenSshCertError::InvalidCertificate);
    }

    Err(OpenSshCertError::UnsupportedAlgorithm)
}

fn bit_string_with_unused_bits(
    bit_string: Tlv<'_>,
    expected_unused_bits: u8,
) -> Result<&[u8], OpenSshCertError> {
    if !has_tag(bit_string, CLASS_UNIVERSAL, TAG_BIT_STRING, false)
        || bit_string.content.first() != Some(&expected_unused_bits)
    {
        return Err(OpenSshCertError::InvalidCertificate);
    }
    bit_string
        .content
        .get(1..)
        .ok_or(OpenSshCertError::InvalidCertificate)
}

fn parse_rsa_public_key(der: &[u8]) -> Result<(Vec<u8>, Vec<u8>), OpenSshCertError> {
    let sequence = validated_tlv(der).map_err(|_| OpenSshCertError::InvalidCertificate)?;
    if !has_tag(sequence, CLASS_UNIVERSAL, TAG_SEQUENCE, true) {
        return Err(OpenSshCertError::InvalidCertificate);
    }

    let mut fields = sequence.content;
    let modulus = next_tlv(&mut fields).map_err(|()| OpenSshCertError::InvalidCertificate)?;
    let exponent = next_tlv(&mut fields).map_err(|()| OpenSshCertError::InvalidCertificate)?;
    if !fields.is_empty() {
        return Err(OpenSshCertError::InvalidCertificate);
    }
    let modulus = positive_der_integer(modulus)?;
    let exponent = positive_der_integer(exponent)?;
    if modulus.len() > 2048 || exponent.len() > 5 {
        return Err(OpenSshCertError::InvalidCertificate);
    }
    Ok((exponent.to_vec(), modulus.to_vec()))
}

fn positive_der_integer(integer: Tlv<'_>) -> Result<&[u8], OpenSshCertError> {
    if !has_tag(integer, CLASS_UNIVERSAL, TAG_INTEGER, false) {
        return Err(OpenSshCertError::InvalidCertificate);
    }

    match integer.content.split_first() {
        Some((0, rest)) if rest.first().is_some_and(|byte| byte & 0x80 != 0) => Ok(rest),
        Some((first, _)) if *first != 0 && first & 0x80 == 0 => Ok(integer.content),
        _ => Err(OpenSshCertError::InvalidCertificate),
    }
}

// `blob` was already canonically decoded and validated by `ssh_cert`.
fn certified_key_from_ssh(blob: &[u8]) -> Result<CertifiedPublicKey, OpenSshCertError> {
    let mut reader = Reader::new(blob);
    match reader.read_string()? {
        b"ssh-ed25519" => copy_array(reader.read_string()?)
            .map(CertifiedPublicKey::Ed25519)
            .map_err(|()| OpenSshCertError::InvalidSsh),
        b"ssh-rsa" => Ok(CertifiedPublicKey::Rsa {
            exponent: reader.read_positive_mpint_magnitude()?.to_vec(),
            modulus: reader.read_positive_mpint_magnitude()?.to_vec(),
        }),
        b"ecdsa-sha2-nistp256" => {
            reader.read_string()?; // curve name
            copy_array(reader.read_string()?)
                .map(CertifiedPublicKey::EcdsaP256)
                .map_err(|()| OpenSshCertError::InvalidSsh)
        }
        _ => Err(OpenSshCertError::UnsupportedAlgorithm),
    }
}

fn validate_request(request: &OpenSshCertRequest) -> Result<(), OpenSshCertError> {
    if request
        .nonce
        .as_ref()
        .is_some_and(|nonce| !(16..=NONCE_MAX_LENGTH).contains(&nonce.len()))
    {
        return Err(OpenSshCertError::InvalidCertificate);
    }
    if request.principals.len() > MAX_PRINCIPALS
        || request.critical_options.len() > MAX_OPTIONS
        || request.extensions.len() > MAX_EXTENSIONS
    {
        return Err(OpenSshCertError::LimitExceeded);
    }
    for list in [&request.critical_options, &request.extensions] {
        if list.windows(2).any(|pair| pair[0].0 >= pair[1].0)
            || list
                .iter()
                .any(|(name, _)| name.is_empty() || name.contains('\0'))
        {
            return Err(OpenSshCertError::InvalidCertificate);
        }
    }
    let (mut source, mut command) = (None, None);
    for (name, data) in &request.critical_options {
        let slot = match name.as_str() {
            ssh_cert::CRITICAL_OPTION_SOURCE_ADDRESS => &mut source,
            ssh_cert::CRITICAL_OPTION_FORCE_COMMAND => &mut command,
            _ => continue,
        };
        *slot = Some(ssh_cert::parse_nested_option_value(data).map_err(map_certificate_error)?);
    }
    ssh_cert::validate_user_option_role(request.kind, source, command)
        .map_err(map_certificate_error)?;
    if let Some(source) = source {
        ssh_cert::source_address_matches(source, None).map_err(map_certificate_error)?;
    }
    ssh_cert::validate_force_command(command).map_err(map_certificate_error)
}

fn validate_signing_subject(key: &CertifiedPublicKey) -> Result<(), OpenSshCertError> {
    let invalid = OpenSshCertError::InvalidCertificate;
    match key {
        CertifiedPublicKey::Ed25519(bytes) => {
            let key = VerifyingKey::from_bytes(bytes).map_err(|_| invalid)?;
            if key.is_weak() || key.to_edwards().compress().to_bytes() != *bytes {
                return Err(invalid);
            }
        }
        CertifiedPublicKey::Rsa { exponent, modulus } => {
            if exponent.len() > 5
                || exponent.first().is_none_or(|&b| b == 0)
                || modulus.first().is_none_or(|&b| b == 0)
            {
                return Err(invalid);
            }
            rsa::PublicKey::new_with_size_limits(
                uint_from_be(modulus).ok_or(invalid)?,
                uint_from_be(exponent).ok_or(invalid)?,
                2048..=16_384,
            )
            .map_err(|_| invalid)?;
        }
        CertifiedPublicKey::EcdsaP256(point) => {
            p256::PublicKey::from_sec1_bytes(point).map_err(|_| invalid)?;
        }
    }
    Ok(())
}

fn encode_signed_data(
    subject_key: &CertifiedPublicKey,
    valid_after: u64,
    valid_before: u64,
    request: &OpenSshCertRequest,
    nonce: &[u8],
    ca_key: &[u8; ED25519_PUBLIC_KEY_LENGTH],
) -> Result<Vec<u8>, OpenSshCertError> {
    let certificate_type = certificate_type(subject_key);
    let payload_lengths = request
        .principals
        .iter()
        .map(|value| value.len().saturating_add(4))
        .chain(
            request
                .critical_options
                .iter()
                .chain(&request.extensions)
                .map(|(name, value)| name.len().saturating_add(value.len()).saturating_add(8)),
        );
    let subject_size = match subject_key {
        CertifiedPublicKey::Ed25519(key) => 4 + key.len(),
        CertifiedPublicKey::Rsa { exponent, modulus } => {
            let mpint_size = |bytes: &[u8]| 4 + bytes.len() + usize::from(bytes[0] & 0x80 != 0);
            mpint_size(exponent) + mpint_size(modulus)
        }
        CertifiedPublicKey::EcdsaP256(point) => 8 + P256_KEY_TYPE.len() + point.len(),
    };
    let ed25519_blob_size = |len| 12 + ED25519_KEY_TYPE.len() + len; // three SSH string headers
    let fixed = 8 + certificate_type.len() + nonce.len() + subject_size
        + 12 // serial and role
        + 20 // key ID, principals, options, extensions and reserved string headers
        + 16 // validity
        + ed25519_blob_size(ED25519_PUBLIC_KEY_LENGTH)
        + ed25519_blob_size(ED25519_SIGNATURE_LENGTH);
    let capacity = payload_lengths.fold(
        fixed.saturating_add(request.key_id.len()),
        usize::saturating_add,
    );
    if capacity > MAX_CERTIFICATE_BYTES {
        return Err(OpenSshCertError::LimitExceeded);
    }
    let mut output = Vec::with_capacity(capacity);
    write_ssh_string(&mut output, certificate_type.as_bytes())?;
    write_ssh_string(&mut output, nonce)?;

    match subject_key {
        CertifiedPublicKey::Ed25519(key) => write_ssh_string(&mut output, key)?,
        CertifiedPublicKey::Rsa { exponent, modulus } => {
            write_ssh_mpint(&mut output, exponent)?;
            write_ssh_mpint(&mut output, modulus)?;
        }
        CertifiedPublicKey::EcdsaP256(point) => {
            write_ssh_string(&mut output, P256_KEY_TYPE.as_bytes())?;
            write_ssh_string(&mut output, point)?;
        }
    }
    output.extend_from_slice(&request.serial.to_be_bytes());
    output.extend_from_slice(&request.kind.as_u32().to_be_bytes());
    write_ssh_string(&mut output, request.key_id.as_bytes())?;

    let mut principals = Vec::new();
    for principal in &request.principals {
        write_ssh_string(&mut principals, principal.as_bytes())?;
    }
    write_ssh_string(&mut output, &principals)?;
    output.extend_from_slice(&valid_after.to_be_bytes());
    output.extend_from_slice(&valid_before.to_be_bytes());

    let critical_options = encode_tuples(&request.critical_options)?;
    write_ssh_string(&mut output, &critical_options)?;
    let extensions = encode_tuples(&request.extensions)?;
    write_ssh_string(&mut output, &extensions)?;
    write_ssh_string(&mut output, &[])?;

    let signature_key = build_ed25519_key_blob(ca_key)?;
    write_ssh_string(&mut output, &signature_key)?;
    Ok(output)
}

fn encode_tuples(tuples: &[(String, Vec<u8>)]) -> Result<Vec<u8>, OpenSshCertError> {
    let mut encoded = Vec::new();
    for (name, value) in tuples {
        write_ssh_string(&mut encoded, name.as_bytes())?;
        write_ssh_string(&mut encoded, value)?;
    }
    Ok(encoded)
}

fn certificate_type(key: &CertifiedPublicKey) -> &'static str {
    match key {
        CertifiedPublicKey::Ed25519(_) => ED25519_CERT_TYPE,
        CertifiedPublicKey::Rsa { .. } => RSA_CERT_TYPE,
        CertifiedPublicKey::EcdsaP256(_) => P256_CERT_TYPE,
    }
}

fn build_ed25519_key_blob(
    key: &[u8; ED25519_PUBLIC_KEY_LENGTH],
) -> Result<Vec<u8>, OpenSshCertError> {
    let mut blob = Vec::new();
    write_ssh_string(&mut blob, ED25519_KEY_TYPE.as_bytes())?;
    write_ssh_string(&mut blob, key)?;
    Ok(blob)
}

fn build_signature_blob(
    signature: &[u8; ED25519_SIGNATURE_LENGTH],
) -> Result<Vec<u8>, OpenSshCertError> {
    let mut blob = Vec::new();
    write_ssh_string(&mut blob, ED25519_KEY_TYPE.as_bytes())?;
    write_ssh_string(&mut blob, signature)?;
    Ok(blob)
}

fn build_subject_public_key_info(key: &CertifiedPublicKey) -> Vec<u8> {
    let mut out = Vec::new();
    write_sequence(&mut out, |out| match key {
        CertifiedPublicKey::Ed25519(public_key) => {
            out.extend_from_slice(ED25519_ALGORITHM_IDENTIFIER);
            write_bit_string(out, public_key);
        }
        CertifiedPublicKey::Rsa { exponent, modulus } => {
            write_sequence(out, |out| {
                write_oid(out, RSA_OID);
                write_tlv(out, 0x05, &[]);
            });
            let mut rsa = Vec::new();
            write_sequence(&mut rsa, |out| {
                write_integer_unsigned(out, modulus);
                write_integer_unsigned(out, exponent);
            });
            write_bit_string(out, &rsa);
        }
        CertifiedPublicKey::EcdsaP256(point) => {
            write_sequence(out, |out| {
                write_oid(out, EC_OID);
                write_oid(out, P256_CURVE_OID);
            });
            write_bit_string(out, point);
        }
    });
    out
}

fn write_ssh_string(output: &mut Vec<u8>, value: &[u8]) -> Result<(), OpenSshCertError> {
    Ok(write_string(output, value)?)
}

fn write_ssh_mpint(output: &mut Vec<u8>, value: &[u8]) -> Result<(), OpenSshCertError> {
    write_positive_mpint(output, value).map_err(|_| OpenSshCertError::InvalidCertificate)
}

impl From<WireError> for OpenSshCertError {
    fn from(error: WireError) -> Self {
        match error {
            WireError::LimitExceeded => Self::LimitExceeded,
            _ => Self::InvalidSsh,
        }
    }
}

fn copy_array<const N: usize>(bytes: &[u8]) -> Result<[u8; N], ()> {
    bytes.try_into().map_err(|_| ())
}

/// The two fields of a validity sequence, in the order they are encoded.
///
/// Carried through the time parser so a rejected time says which of the two it
/// was rather than only that one of them was wrong.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ValidityField {
    /// `notBefore`, the inclusive start of the validity interval.
    NotBefore,
    /// `notAfter`, the inclusive end of the X.509 validity interval.
    NotAfter,
}

impl ValidityField {
    const fn as_str(self) -> &'static str {
        match self {
            Self::NotBefore => "notBefore",
            Self::NotAfter => "notAfter",
        }
    }
}

/// Why a validity field was rejected.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum TimeFault {
    /// The validity sequence does not hold the field at all.
    Missing,
    /// The field is neither a `UTCTime` nor a `GeneralizedTime`.
    NotATime,
    /// The validity sequence holds a field after `notAfter`.
    TrailingData,
    /// The content is not `YYMMDDHHMMSSZ` or `YYYYMMDDHHMMSSZ`.
    NotADigitalTime,
    /// The content is the right length and ends in `Z`, but a digit is not one.
    NotDecimal,
    /// The digits do not name an instant: month 13, 30 February, hour 24.
    NotAnInstant,
    /// The field carries more digits than any timestamp, which the width of the
    /// accumulator still catches. Nothing a `UTCTime` or a `GeneralizedTime`
    /// encodes can reach it, because both are bounded to four digits.
    TooManyDigits,
    /// The instant is outside the `u64` seconds an OpenSSH validity field
    /// carries. Any date before 1970 is such an instant, and so is any date
    /// beyond the year 584 billion, which only a `GeneralizedTime` year at the
    /// very top of its own range could name.
    OutsideUnixRange,
}

/// A validity field that could not be read as an OpenSSH timestamp.
///
/// The published error is the single [`OpenSshCertError::InvalidTime`] variant,
/// so this does not reach a caller today: it exists so the parser can say
/// *which* field was wrong and *why*, which is what makes the difference
/// between a certificate this crate cannot represent and a certificate that is
/// malformed. Publishing it is an API change and is tracked as its own
/// question rather than smuggled in with a bug fix.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct TimeError {
    field: ValidityField,
    fault: TimeFault,
}

impl TimeError {
    const fn new(field: ValidityField, fault: TimeFault) -> Self {
        Self { field, fault }
    }
}

impl From<TimeError> for OpenSshCertError {
    fn from(_: TimeError) -> Self {
        Self::InvalidTime
    }
}

impl std::fmt::Display for TimeError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let reason = match self.fault {
            TimeFault::Missing => "the validity sequence does not hold the field",
            TimeFault::NotATime => "it is neither a UTCTime nor a GeneralizedTime",
            TimeFault::TrailingData => "the validity sequence holds a field after it",
            TimeFault::NotADigitalTime => "it is not YYMMDDHHMMSSZ or YYYYMMDDHHMMSSZ",
            TimeFault::NotDecimal => "it holds a byte that is not a decimal digit",
            TimeFault::NotAnInstant => "its digits do not name an instant",
            TimeFault::TooManyDigits => "it carries more digits than a timestamp",
            TimeFault::OutsideUnixRange => {
                "the instant is outside the range an OpenSSH validity field carries"
            }
        };
        write!(formatter, "{}: {reason}", self.field.as_str())
    }
}

/// Parses a `UTCTime` or `GeneralizedTime` validity field into Unix seconds.
///
/// RFC 5280 §4.1.2.5 requires a certificate-issuing application to encode a
/// validity date on or after 2050 as a `GeneralizedTime`, and a two-digit year
/// cannot name a date before 1950 at all, so both encodings have to be read: a
/// two-digit year is expanded through the 1950 pivot, and a four-digit one is
/// taken as written.
fn parse_x509_time(time: Tlv<'_>, field: ValidityField) -> Result<u64, TimeError> {
    let (year, date_time) = if has_tag(time, CLASS_UNIVERSAL, TAG_UTC_TIME, false) {
        if time.content.len() != 13 || time.content.last() != Some(&b'Z') {
            return Err(TimeError::new(field, TimeFault::NotADigitalTime));
        }
        let short_year = parse_time_number(
            time.content
                .get(..2)
                .ok_or(TimeError::new(field, TimeFault::NotADigitalTime))?,
            field,
        )?;
        let year = if short_year <= 49 {
            2000 + short_year
        } else {
            1900 + short_year
        };
        (
            year,
            time.content
                .get(2..12)
                .ok_or(TimeError::new(field, TimeFault::NotADigitalTime))?,
        )
    } else if has_tag(time, CLASS_UNIVERSAL, TAG_GENERALIZED_TIME, false) {
        if time.content.len() != 15 || time.content.last() != Some(&b'Z') {
            return Err(TimeError::new(field, TimeFault::NotADigitalTime));
        }
        let year = parse_time_number(
            time.content
                .get(..4)
                .ok_or(TimeError::new(field, TimeFault::NotADigitalTime))?,
            field,
        )?;
        (
            year,
            time.content
                .get(4..14)
                .ok_or(TimeError::new(field, TimeFault::NotADigitalTime))?,
        )
    } else {
        return Err(TimeError::new(field, TimeFault::NotATime));
    };

    if date_time.len() != 10 {
        return Err(TimeError::new(field, TimeFault::NotADigitalTime));
    }
    if date_time.iter().any(|byte| !byte.is_ascii_digit()) {
        return Err(TimeError::new(field, TimeFault::NotDecimal));
    }
    // The shape checks above make each of these five slices two bytes long, and
    // the two-digit fields are therefore at most 99 whatever the accumulator's
    // width is.
    let two_digits = |range: std::ops::Range<usize>| {
        date_time
            .get(range)
            .ok_or(TimeError::new(field, TimeFault::NotADigitalTime))
    };
    let month = parse_time_number(two_digits(0..2)?, field)?;
    let day = parse_time_number(two_digits(2..4)?, field)?;
    let hour = parse_time_number(two_digits(4..6)?, field)?;
    let minute = parse_time_number(two_digits(6..8)?, field)?;
    let second = parse_time_number(two_digits(8..10)?, field)?;
    if !valid_calendar_time(year, month, day, hour, minute, second) {
        return Err(TimeError::new(field, TimeFault::NotAnInstant));
    }

    let days = days_from_civil(year, month, day);
    let seconds = days
        .checked_mul(86_400)
        .and_then(|value| value.checked_add(hour * 3_600))
        .and_then(|value| value.checked_add(minute * 60))
        .and_then(|value| value.checked_add(second))
        .ok_or(TimeError::new(field, TimeFault::OutsideUnixRange))?;
    u64::try_from(seconds).map_err(|_| TimeError::new(field, TimeFault::OutsideUnixRange))
}

/// Accumulates a run of ASCII decimal digits.
///
/// The accumulator is `i64` because the widest field a caller hands it is a
/// four-digit `GeneralizedTime` year, and the value is widened to `i64` a few
/// lines later anyway. An accumulator narrower than that — a `u8` held the
/// three-digit values but overflowed on the fourth digit, so no four-digit year
/// was readable at all and every certificate with a `GeneralizedTime` validity
/// was rejected.
fn parse_time_number(bytes: &[u8], field: ValidityField) -> Result<i64, TimeError> {
    let mut value = 0i64;
    for byte in bytes {
        if !byte.is_ascii_digit() {
            return Err(TimeError::new(field, TimeFault::NotDecimal));
        }
        value = value
            .checked_mul(10)
            .and_then(|value| value.checked_add(i64::from(byte - b'0')))
            .ok_or(TimeError::new(field, TimeFault::TooManyDigits))?;
    }
    Ok(value)
}

fn valid_calendar_time(
    year: i64,
    month: i64,
    day: i64,
    hour: i64,
    minute: i64,
    second: i64,
) -> bool {
    if !(1..=12).contains(&month) || hour > 23 || minute > 59 || second > 59 {
        return false;
    }
    let leap_year = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days_in_month = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap_year => 29,
        2 => 28,
        _ => return false,
    };
    day >= 1 && day <= days_in_month
}

fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let adjusted_year = if month <= 2 { year - 1 } else { year };
    let era = if adjusted_year >= 0 {
        adjusted_year / 400
    } else {
        (adjusted_year - 399) / 400
    };
    let year_of_era = adjusted_year - era * 400;
    let month_of_year = (month + 9) % 12;
    let day_of_year = (153 * month_of_year + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

#[cfg(test)]
mod tests {
    use super::{
        CLASS_UNIVERSAL, CertifiedPublicKey, ED25519_ALGORITHM_IDENTIFIER, OpenSshCertRequest,
        OpenSshCertificateKind, TAG_GENERALIZED_TIME, TAG_INTEGER, TAG_SEQUENCE, TAG_UTC_TIME,
        TimeError, TimeFault, Tlv, ValidityField, parse_time_number, parse_untrusted_embedded_key,
        parse_validity, parse_x509_time, sign_openssh_certificate_from_unvalidated_x509, to_wire,
        untrusted_openssh_certificate_to_x509_identity,
    };
    use ed25519_dalek::{Signer, SigningKey};

    fn ssh_string(value: &[u8]) -> Vec<u8> {
        let length = u32::try_from(value.len()).expect("test SSH value is short");
        let mut encoded = length.to_be_bytes().to_vec();
        encoded.extend_from_slice(value);
        encoded
    }

    fn der(tag: u8, content: &[u8]) -> Vec<u8> {
        let length = u8::try_from(content.len()).expect("test DER value is short-form");
        let mut encoded = vec![tag, length];
        encoded.extend_from_slice(content);
        encoded
    }

    fn seed_range(start: u8) -> [u8; 32] {
        std::array::from_fn(|index| start + u8::try_from(index).expect("test seed offset is small"))
    }

    fn build_host_certificate() -> Vec<u8> {
        let authority_seed = seed_range(0);
        let subject_seed = seed_range(32);
        let authority_signing_key = SigningKey::from_bytes(&authority_seed);
        let authority_key = authority_signing_key.verifying_key();
        let subject_key = SigningKey::from_bytes(&subject_seed)
            .verifying_key()
            .to_bytes();

        let mut authority_blob = Vec::new();
        authority_blob.extend_from_slice(&ssh_string(b"ssh-ed25519"));
        authority_blob.extend_from_slice(&ssh_string(authority_key.as_bytes()));

        let mut signed_data = Vec::new();
        signed_data.extend_from_slice(&ssh_string(b"ssh-ed25519-cert-v01@openssh.com"));
        signed_data.extend_from_slice(&ssh_string(&[1, 2, 3]));
        signed_data.extend_from_slice(&ssh_string(&subject_key));
        signed_data.extend_from_slice(&1u64.to_be_bytes());
        signed_data.extend_from_slice(&2u32.to_be_bytes());
        signed_data.extend_from_slice(&ssh_string(b"fixture"));
        let principals = ssh_string(b"server.example");
        signed_data.extend_from_slice(&ssh_string(&principals));
        signed_data.extend_from_slice(&0u64.to_be_bytes());
        signed_data.extend_from_slice(&u64::MAX.to_be_bytes());
        signed_data.extend_from_slice(&ssh_string(&[]));
        signed_data.extend_from_slice(&ssh_string(&[]));
        signed_data.extend_from_slice(&ssh_string(&[]));
        signed_data.extend_from_slice(&ssh_string(&authority_blob));

        let signature = authority_signing_key
            .try_sign(&signed_data)
            .expect("test signature");
        let mut signature_blob = Vec::new();
        signature_blob.extend_from_slice(&ssh_string(b"ssh-ed25519"));
        signature_blob.extend_from_slice(&ssh_string(&signature.to_bytes()));
        let mut certificate = signed_data;
        certificate.extend_from_slice(&ssh_string(&signature_blob));
        certificate
    }

    fn ed25519_certificate(public_key: &[u8; 32], not_before: &[u8], not_after: &[u8]) -> Vec<u8> {
        let algorithm = der(0x30, &der(0x06, &[0x2b, 0x65, 0x70]));
        let mut spki_content = algorithm.clone();
        spki_content.push(0x03);
        spki_content.push(33);
        spki_content.push(0);
        spki_content.extend_from_slice(public_key);
        let spki = der(0x30, &spki_content);

        let validity = der(
            0x30,
            &[der(0x17, not_before), der(0x17, not_after)].concat(),
        );

        let mut tbs_content = Vec::new();
        tbs_content.extend_from_slice(&der(0xa0, &der(0x02, &[2])));
        tbs_content.extend_from_slice(&der(0x02, &[1]));
        tbs_content.extend_from_slice(&algorithm);
        tbs_content.extend_from_slice(&der(0x30, &[]));
        tbs_content.extend_from_slice(&validity);
        tbs_content.extend_from_slice(&der(0x30, &[]));
        tbs_content.extend_from_slice(&spki);
        let tbs = der(0x30, &tbs_content);

        let mut certificate = tbs;
        certificate.extend_from_slice(&algorithm);
        certificate.extend_from_slice(&der(0x03, &[0]));
        der(0x30, &certificate)
    }

    #[test]
    fn parses_and_round_trips_csharp_host_certificate() {
        let blob = build_host_certificate();
        let certificate =
            parse_untrusted_embedded_key(&blob).expect("the host certificate should parse");
        let subject_seed = seed_range(32);
        let subject_key = SigningKey::from_bytes(&subject_seed)
            .verifying_key()
            .to_bytes();

        let fields = certificate.certificate();
        assert_eq!(fields.principals(), ["server.example".to_owned()]);
        assert_eq!(fields.serial(), 1);
        assert_eq!(fields.certificate_type(), OpenSshCertificateKind::Host);
        assert_eq!(fields.valid_after(), 0);
        assert_eq!(fields.valid_before(), u64::MAX);
        assert_eq!(
            certificate.certified_key,
            CertifiedPublicKey::Ed25519(subject_key)
        );
        assert_eq!(to_wire(&certificate), blob);
    }

    #[test]
    fn converts_x509_validity_and_identity() {
        let ca_seed = seed_range(0);
        let subject_seed = seed_range(32);
        let subject_key = SigningKey::from_bytes(&subject_seed)
            .verifying_key()
            .to_bytes();
        let der_certificate = ed25519_certificate(&subject_key, b"700101000000Z", b"700101000005Z");
        let request = OpenSshCertRequest {
            kind: OpenSshCertificateKind::Host,
            serial: 7,
            key_id: "host".to_owned(),
            principals: vec!["server.example".to_owned()],
            nonce: Some(vec![9; 16]),
            critical_options: Vec::new(),
            extensions: Vec::new(),
        };

        let blob =
            sign_openssh_certificate_from_unvalidated_x509(&der_certificate, &request, &ca_seed)
                .expect("X.509 conversion");
        let certificate =
            parse_untrusted_embedded_key(&blob).expect("converted certificate should parse");
        assert_eq!(
            certificate.certified_key,
            CertifiedPublicKey::Ed25519(subject_key)
        );
        let fields = certificate.certificate();
        assert_eq!(fields.serial(), 7);
        assert_eq!(fields.valid_after(), 0);
        assert_eq!(fields.valid_before(), 6);
        assert_eq!(fields.principals(), ["server.example".to_owned()]);

        let identity = untrusted_openssh_certificate_to_x509_identity(&blob)
            .expect("X.509 identity conversion");
        let mut expected_spki_content = ED25519_ALGORITHM_IDENTIFIER.to_vec();
        let mut bit_string_content = vec![0];
        bit_string_content.extend_from_slice(&subject_key);
        expected_spki_content.extend_from_slice(&der(0x03, &bit_string_content));
        let expected_spki = der(0x30, &expected_spki_content);
        assert_eq!(identity.subject_public_key_info, expected_spki);
        assert_eq!(identity.valid_after, 0);
        assert_eq!(identity.valid_before, 6);
    }

    #[test]
    fn rejects_a_flipped_signature_byte() {
        let mut blob = build_host_certificate();
        let last = blob.last_mut().expect("certificate has a signature byte");
        *last ^= 1;
        assert!(matches!(
            parse_untrusted_embedded_key(&blob),
            Err(super::OpenSshCertError::BadSignature)
        ));
    }

    /// A `UTCTime` or a `GeneralizedTime` content, as the time parser sees it.
    fn time(number: u32, content: &[u8]) -> Tlv<'_> {
        Tlv {
            class: CLASS_UNIVERSAL,
            constructed: false,
            number,
            content,
            encoded: &[],
        }
    }

    fn utc(content: &[u8]) -> Tlv<'_> {
        time(TAG_UTC_TIME, content)
    }

    fn generalized(content: &[u8]) -> Tlv<'_> {
        time(TAG_GENERALIZED_TIME, content)
    }

    /// Reads a content octet string, the way it appears inside a validity
    /// sequence.
    fn field(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut encoded = vec![
            tag,
            u8::try_from(content.len()).expect("test field is short-form"),
        ];
        encoded.extend_from_slice(content);
        encoded
    }

    /// Runs the validity parser over a sequence of already-encoded fields.
    fn validity(fields: &[&[u8]]) -> Result<(u64, u64), TimeError> {
        let content: Vec<u8> = fields.iter().flat_map(|field| field.to_vec()).collect();
        parse_validity(Tlv {
            class: CLASS_UNIVERSAL,
            constructed: true,
            number: TAG_SEQUENCE,
            content: &content,
            encoded: &[],
        })
    }

    /// Every four-digit year reads. The accumulator this parser used had a `u8`
    /// in it, which overflowed on the fourth digit of a `GeneralizedTime` year,
    /// so no four-digit year was readable and every certificate carrying one was
    /// rejected — which is every certificate whose validity date is from 2050 on,
    /// because that is the encoding RFC 5280 requires there.
    #[test]
    fn reads_a_four_digit_generalized_time_year() {
        for (content, seconds) in [
            (&b"19700101000000Z"[..], 0),
            (&b"20500228000000Z"[..], 2_529_619_200),
            (&b"20501127000000Z"[..], 2_553_120_000),
            (&b"21361127000000Z"[..], 5_267_030_400),
            (&b"99991231235959Z"[..], 253_402_300_799),
        ] {
            assert_eq!(
                parse_x509_time(generalized(content), ValidityField::NotAfter),
                Ok(seconds),
                "{content:?} should be {seconds}"
            );
        }
    }

    /// The two-digit branch, which is unchanged: a `UTCTime` year is still
    /// expanded through the 1950 pivot, so `49` is 2049 and `50` is 1950.
    #[test]
    fn reads_a_two_digit_utc_time_year_through_the_1950_pivot() {
        for (content, seconds) in [
            (&b"000101000000Z"[..], 946_684_800),
            (&b"990101000000Z"[..], 915_148_800),
            (&b"000229000000Z"[..], 951_782_400),
            (&b"480229000000Z"[..], 2_466_547_200),
            (&b"491231235959Z"[..], 2_524_607_999),
        ] {
            assert_eq!(
                parse_x509_time(utc(content), ValidityField::NotAfter),
                Ok(seconds),
                "{content:?} should be {seconds}"
            );
        }
    }

    /// A date before 1970 is refused because an OpenSSH validity field is `u64`
    /// seconds since the epoch and cannot hold it — not because its year was
    /// unreadable. Before this fix the two cases were indistinguishable, because
    /// every one of them was the same `InvalidTime`.
    #[test]
    fn a_date_before_the_epoch_is_outside_the_range_rather_than_a_bad_year() {
        for (number, content) in [
            (TAG_GENERALIZED_TIME, &b"19491231235959Z"[..]),
            (TAG_GENERALIZED_TIME, &b"00010101000000Z"[..]),
            (TAG_UTC_TIME, &b"500101000000Z"[..]),
            (TAG_UTC_TIME, &b"690101000000Z"[..]),
        ] {
            assert_eq!(
                parse_x509_time(time(number, content), ValidityField::NotBefore),
                Err(TimeError::new(
                    ValidityField::NotBefore,
                    TimeFault::OutsideUnixRange
                )),
                "{content:?} names a real instant before the epoch"
            );
        }
    }

    /// A rejected time says which of the two validity fields it came from, and
    /// which way it was wrong. Both halves used to collapse into one variant.
    #[test]
    fn a_rejected_time_names_its_field_and_its_fault() {
        for (content, fault) in [
            (&b"20x61127000000Z"[..], TimeFault::NotDecimal),
            (&b"2136112700000Z"[..], TimeFault::NotADigitalTime),
            (&b"21361127000000X"[..], TimeFault::NotADigitalTime),
            (&b"20501327000000Z"[..], TimeFault::NotAnInstant),
        ] {
            assert_eq!(
                parse_x509_time(generalized(content), ValidityField::NotBefore),
                Err(TimeError::new(ValidityField::NotBefore, fault)),
                "{content:?} is the same fault whichever field it was"
            );
            assert_eq!(
                parse_x509_time(generalized(content), ValidityField::NotAfter),
                Err(TimeError::new(ValidityField::NotAfter, fault))
            );
        }
        assert_eq!(
            TimeError::new(ValidityField::NotAfter, TimeFault::NotDecimal).to_string(),
            "notAfter: it holds a byte that is not a decimal digit"
        );
    }

    /// Every way a time's content can be wrong is a typed fault rather than a
    /// panic, an acceptance, or an undifferentiated error.
    #[test]
    fn a_malformed_time_is_rejected_with_a_typed_fault() {
        for (content, fault) in [
            (&b""[..], TimeFault::NotADigitalTime),
            (&b"2"[..], TimeFault::NotADigitalTime),
            (&b"2136112700000Z"[..], TimeFault::NotADigitalTime),
            (&b"213611270000000Z"[..], TimeFault::NotADigitalTime),
            (&b"21361127000000X"[..], TimeFault::NotADigitalTime),
            (&b"213611270000-0Z"[..], TimeFault::NotDecimal),
            (&b"20x50101000000Z"[..], TimeFault::NotDecimal),
            (&b"20x61127000000Z"[..], TimeFault::NotDecimal),
            (&b"99999999999999Z"[..], TimeFault::NotAnInstant),
            (&b"20500027000000Z"[..], TimeFault::NotAnInstant),
            (&b"20501327000000Z"[..], TimeFault::NotAnInstant),
            (&b"20500230000000Z"[..], TimeFault::NotAnInstant),
            (&b"20500229000000Z"[..], TimeFault::NotAnInstant),
            (&b"19000229000000Z"[..], TimeFault::NotAnInstant),
            (&b"20502400000000Z"[..], TimeFault::NotAnInstant),
            (&b"20501127006000Z"[..], TimeFault::NotAnInstant),
            (&b"20501127000060Z"[..], TimeFault::NotAnInstant),
        ] {
            assert_eq!(
                parse_x509_time(generalized(content), ValidityField::NotAfter),
                Err(TimeError::new(ValidityField::NotAfter, fault)),
                "{content:?} should be {fault:?}"
            );
        }
        // A field that is not a time at all, and the 30 February of a year that
        // is not a leap year, are the two ends of that list: the first is a
        // wrong ASN.1 type rather than a wrong time.
        assert_eq!(
            parse_x509_time(
                time(TAG_INTEGER, b"20501127000000Z"),
                ValidityField::NotAfter
            ),
            Err(TimeError::new(ValidityField::NotAfter, TimeFault::NotATime))
        );
    }

    /// The accumulator is wide enough for a four-digit year and still refuses a
    /// number too long for its own width. The shape checks bound every real
    /// field to four digits, so the second case is defensive rather than
    /// reachable from a certificate.
    #[test]
    fn the_digit_accumulator_is_wide_and_still_checked() {
        assert_eq!(
            parse_time_number(b"9999", ValidityField::NotAfter),
            Ok(9999)
        );
        assert_eq!(
            parse_time_number(b"99999", ValidityField::NotAfter),
            Ok(99_999)
        );
        assert_eq!(
            parse_time_number(b"99999999999999999999", ValidityField::NotAfter),
            Err(TimeError::new(
                ValidityField::NotAfter,
                TimeFault::TooManyDigits
            ))
        );
    }

    /// A validity sequence that is short, mistyped or over-long is a typed fault
    /// naming the field it belongs to, and a fault in `notBefore` is never
    /// attributed to `notAfter`.
    #[test]
    fn a_malformed_validity_sequence_names_its_field() {
        let before = field(0x18, b"20501127000000Z");
        let after = field(0x18, b"20521127000000Z");
        let before_utc = field(0x17, b"260928000000Z");
        let after_utc = field(0x17, b"451127000000Z");
        let not_a_time = field(0x02, b"\x05");
        let bad_digits = field(0x18, b"2050x127000000Z");

        assert_eq!(
            validity(&[&before, &after]),
            Ok((2_553_120_000, 2_616_278_400))
        );
        assert_eq!(
            validity(&[&before_utc, &after_utc]),
            Ok((1_790_553_600, 2_395_353_600))
        );
        let cases: [(&[&[u8]], TimeError); 7] = [
            (
                &[],
                TimeError::new(ValidityField::NotBefore, TimeFault::Missing),
            ),
            (
                &[&before],
                TimeError::new(ValidityField::NotAfter, TimeFault::Missing),
            ),
            (
                &[&after],
                TimeError::new(ValidityField::NotAfter, TimeFault::Missing),
            ),
            (
                &[&not_a_time, &after],
                TimeError::new(ValidityField::NotBefore, TimeFault::NotATime),
            ),
            (
                &[&before, &not_a_time],
                TimeError::new(ValidityField::NotAfter, TimeFault::NotATime),
            ),
            (
                &[&bad_digits, &after],
                TimeError::new(ValidityField::NotBefore, TimeFault::NotDecimal),
            ),
            (
                &[&before, &after, &after],
                TimeError::new(ValidityField::NotAfter, TimeFault::TrailingData),
            ),
        ];
        for (fields, expected) in cases {
            assert_eq!(validity(fields), Err(expected));
        }
    }
}
