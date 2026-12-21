use std::ops::Range;

use super::{
    AccessDescription, BasicConstraints, BuilderError, DistinguishedName, ExtendedKeyUsage,
    KeyUsage, ParsedExtension, PublicKey, SerialNumber, SignatureScheme, SubjectAltName, Validity,
    extensions::{self, ExtensionIndex},
    name, wire,
};
#[cfg(feature = "pki")]
use super::{
    NameConstraints, PrivateKey, VerifiedCertificateRequest, extensions::RequestedExtensions,
};
use crate::der::DerError;
#[cfg(feature = "pki")]
use crate::der::{
    encode_x509_time, write_constructed, write_integer_unsigned, write_sequence, write_tlv,
};
#[cfg(feature = "pem")]
use crate::pem;
#[cfg(feature = "pki")]
use time::OffsetDateTime;

#[cfg(test)]
mod tests;

#[cfg(feature = "pem")]
const LABEL: &str = "CERTIFICATE";

/// An immutable X.509 certificate. The original DER is authoritative.
#[derive(Clone, Debug)]
pub struct Certificate {
    der: Vec<u8>,
    index: CertificateIndex,
}

#[derive(Clone, Debug)]
struct CertificateIndex {
    version: u8,
    serial: SerialNumber,
    validity: Validity,
    tbs: Range<usize>,
    signature: Range<usize>,
    signature_oid: String,
    signature_scheme: Option<SignatureScheme>,
    issuer: Range<usize>,
    subject: Range<usize>,
    spki: Range<usize>,
    extensions: ExtensionIndex,
}

impl PartialEq for Certificate {
    fn eq(&self, other: &Self) -> bool {
        self.der == other.der
    }
}

impl Eq for Certificate {}

impl Certificate {
    /// Parses exactly one X.509 certificate, without checking trust or its signature.
    ///
    /// # Errors
    /// Rejects malformed DER, unsupported structure, inconsistent signature
    /// identifiers, duplicate extension OIDs, and input over the size or count limits.
    /// Rejects ML-DSA subject keys or Key Usage that violate RFC 9881.
    pub fn from_der(der: &[u8]) -> Result<Self, BuilderError> {
        let index = CertificateIndex::parse(der).map_err(|_| BuilderError::InvalidCertificate)?;
        Ok(Self {
            der: der.to_vec(),
            index,
        })
    }

    #[cfg(feature = "pem")]
    /// Parses a single `CERTIFICATE` PEM block.
    ///
    /// # Errors
    /// Rejects invalid framing or any certificate rejected by [`Self::from_der`].
    pub fn from_pem(pem: &str) -> Result<Self, BuilderError> {
        Self::from_owned_der(pem::decode_der(pem, LABEL)?)
    }

    #[cfg(any(feature = "pki", feature = "pem"))]
    fn from_owned_der(der: Vec<u8>) -> Result<Self, BuilderError> {
        let index = CertificateIndex::parse(&der).map_err(|_| BuilderError::InvalidCertificate)?;
        Ok(Self { der, index })
    }

    /// Borrows the original certificate DER.
    #[must_use]
    pub fn as_der(&self) -> &[u8] {
        &self.der
    }

    /// Consumes the certificate and returns its original DER.
    #[must_use]
    pub fn into_der(self) -> Vec<u8> {
        self.der
    }

    #[cfg(feature = "pem")]
    /// Encodes this certificate as `CERTIFICATE` PEM on demand.
    ///
    /// # Errors
    /// Returns an error if the PEM encoder rejects the payload.
    pub fn to_pem(&self) -> Result<String, BuilderError> {
        Ok(pem::encode(LABEL, &self.der)?)
    }

    /// Returns the human-readable X.509 version (1, 2, or 3).
    #[must_use]
    pub const fn version(&self) -> u8 {
        self.index.version
    }

    /// Returns the serial number.
    #[must_use]
    pub fn serial_number(&self) -> SerialNumber {
        self.index.serial.clone()
    }

    /// Returns the outer signature algorithm OID in dotted-decimal form.
    #[must_use]
    pub fn signature_algorithm_oid(&self) -> String {
        self.index.signature_oid.clone()
    }

    /// Returns the supported scheme, or `None` for unsupported identifiers or parameters.
    #[must_use]
    pub const fn signature_scheme(&self) -> Option<SignatureScheme> {
        self.index.signature_scheme
    }

    /// Borrows the issuer Name DER, preserving attribute encodings and RDN grouping.
    #[must_use]
    pub fn issuer_der(&self) -> &[u8] {
        &self.der[self.index.issuer.clone()]
    }

    /// Decodes the issuer Name.
    ///
    /// # Errors
    /// Returns an error for unsupported or malformed name attributes. The original
    /// name is still available through [`Self::issuer_der`].
    pub fn issuer(&self) -> Result<DistinguishedName, BuilderError> {
        DistinguishedName::decode(self.issuer_der())
    }

    /// Borrows the subject Name DER, preserving attribute encodings and RDN grouping.
    #[must_use]
    pub fn subject_der(&self) -> &[u8] {
        &self.der[self.index.subject.clone()]
    }

    /// Decodes the subject Name.
    ///
    /// # Errors
    /// Returns an error for unsupported or malformed name attributes.
    pub fn subject(&self) -> Result<DistinguishedName, BuilderError> {
        DistinguishedName::decode(self.subject_der())
    }

    /// Returns the inclusive certificate validity interval.
    #[must_use]
    pub const fn validity(&self) -> Validity {
        self.index.validity
    }

    /// Decodes and validates the subject public key.
    ///
    /// # Errors
    /// Returns an error if the key or its algorithm is invalid or unsupported.
    pub fn public_key(&self) -> Result<PublicKey, BuilderError> {
        PublicKey::from_spki_der(self.subject_public_key_info_der())
    }

    /// Borrows the exact `SubjectPublicKeyInfo` DER.
    #[must_use]
    pub fn subject_public_key_info_der(&self) -> &[u8] {
        &self.der[self.index.spki.clone()]
    }

    /// Borrows the exact `TBSCertificate` DER covered by the certificate signature.
    #[must_use]
    pub fn tbs_der(&self) -> &[u8] {
        &self.der[self.index.tbs.clone()]
    }

    /// Borrows the raw signature bytes from the outer `signatureValue` BIT STRING.
    #[must_use]
    pub fn signature_bytes(&self) -> &[u8] {
        &self.der[self.index.signature.clone()]
    }

    /// Returns Basic Constraints, if present.
    #[must_use]
    pub fn basic_constraints(&self) -> Option<BasicConstraints> {
        self.index.extensions.basic_constraints(&self.der)
    }

    /// Returns Key Usage flags, if present.
    #[must_use]
    pub fn key_usage(&self) -> Option<KeyUsage> {
        self.index.extensions.key_usage(&self.der)
    }

    /// Returns the Extended Key Usage purposes in certificate order.
    #[must_use]
    pub fn extended_key_usage(&self) -> Vec<ExtendedKeyUsage> {
        self.index.extensions.eku(&self.der)
    }

    /// Returns supported subject alternative names in certificate order.
    ///
    /// Use [`Self::extensions`] for the raw DER of other name forms.
    #[must_use]
    pub fn subject_alt_names(&self) -> Vec<SubjectAltName> {
        self.index.extensions.sans(&self.der)
    }

    /// Returns the exact Subject Key Identifier bytes if the extension is present.
    #[must_use]
    pub fn subject_key_identifier(&self) -> Option<Vec<u8>> {
        self.subject_key_identifier_bytes().map(<[u8]>::to_vec)
    }

    /// Borrows the exact Subject Key Identifier bytes without allocating, if present.
    #[must_use]
    pub fn subject_key_identifier_bytes(&self) -> Option<&[u8]> {
        self.index.extensions.ski(&self.der)
    }

    /// Returns the Authority Key Identifier's `keyIdentifier` bytes, if present.
    #[must_use]
    pub fn authority_key_identifier(&self) -> Option<Vec<u8>> {
        self.authority_key_identifier_bytes().map(<[u8]>::to_vec)
    }

    /// Borrows the Authority Key Identifier's `keyIdentifier` bytes without allocating, if present.
    #[must_use]
    pub fn authority_key_identifier_bytes(&self) -> Option<&[u8]> {
        self.index.extensions.aki(&self.der)
    }

    /// Returns the URI entries in Authority Information Access.
    #[must_use]
    pub fn authority_info_access(&self) -> Vec<AccessDescription> {
        self.index.extensions.aia(&self.der)
    }

    /// Returns URI full names in CRL Distribution Points, without fetching them.
    #[must_use]
    pub fn crl_distribution_points(&self) -> Vec<String> {
        self.index.extensions.crl_points(&self.der)
    }

    /// Returns all extensions including unknown ones, in certificate order.
    #[must_use]
    pub fn extensions(&self) -> Vec<ParsedExtension> {
        self.index.extensions.all(&self.der)
    }

    /// Checks **only** the cryptographic signature over the original `TBSCertificate`.
    ///
    /// This does **not** perform RFC 5280 path validation, trust-anchor checks,
    /// time checks, hostname matching, or revocation checks. It does not establish
    /// that `issuer_public_key` belongs to a trusted issuer.
    ///
    /// # Errors
    /// Returns an error if the scheme is unsupported or the signature does not verify.
    pub fn verify_signature_with(&self, issuer_public_key: &PublicKey) -> Result<(), BuilderError> {
        let scheme = self
            .signature_scheme()
            .ok_or(BuilderError::UnsupportedAlgorithm)?;
        issuer_public_key.verify_signature(
            scheme,
            &self.der[self.index.tbs.clone()],
            &self.der[self.index.signature.clone()],
        )
    }
}

impl CertificateIndex {
    fn parse(der: &[u8]) -> Result<Self, DerError> {
        let signed = wire::parse_signed(der)?;
        let mut tbs = signed.body.content;
        let version = if tbs.first() == Some(&0xa0) {
            let explicit = wire::take(&mut tbs, 2, 0, true)?.content;
            match wire::unwrapped(explicit, 2, false)? {
                [1] => 2,
                [2] => 3,
                _ => return Err(DerError), // v1 is DEFAULT and must be omitted.
            }
        } else {
            1
        };
        let serial = SerialNumber::from_be_bytes(wire::magnitude(wire::take_any(&mut tbs)?)?)
            .map_err(|_| DerError)?;
        if wire::seq(&mut tbs)?.encoded != signed.algorithm.encoded {
            return Err(DerError);
        }
        let issuer = wire::seq(&mut tbs)?;
        if issuer.content.is_empty() {
            return Err(DerError);
        }
        name::validate(issuer.content)?;
        let validity = Validity::parse(wire::seq(&mut tbs)?.content)?;
        let subject = wire::seq(&mut tbs)?;
        name::validate(subject.content)?;
        let spki = wire::seq(&mut tbs)?;
        let mldsa_subject = wire::parse_spki(spki.content)?.mldsa.is_some();
        let extensions = parse_optional_fields(der, tbs, version)?;
        if mldsa_subject
            && extensions
                .key_usage(der)
                .is_some_and(|usage| !usage.is_valid_for_mldsa())
        {
            return Err(DerError);
        }
        Ok(Self {
            version,
            serial,
            validity,
            extensions,
            tbs: wire::range(der, signed.body.encoded),
            signature: wire::range(der, signed.signature),
            signature_oid: wire::oid_text(signed.signature_oid)?,
            signature_scheme: signed.scheme,
            issuer: wire::range(der, issuer.encoded),
            subject: wire::range(der, subject.encoded),
            spki: wire::range(der, spki.encoded),
        })
    }
}

fn parse_optional_fields(
    der: &[u8],
    mut tbs: &[u8],
    version: u8,
) -> Result<ExtensionIndex, DerError> {
    if version >= 2 {
        for (tag, number) in [(0x81, 1), (0x82, 2)] {
            if tbs.first() == Some(&tag) {
                extensions::validate_implicit_bits(
                    wire::take(&mut tbs, 2, number, false)?.content,
                )?;
            }
        }
    }
    let extensions = if version == 3 && !tbs.is_empty() {
        let mut explicit = wire::take(&mut tbs, 2, 3, true)?.content;
        let extensions = ExtensionIndex::parse(der, wire::seq(&mut explicit)?)?;
        wire::finish(explicit)?;
        extensions
    } else {
        ExtensionIndex::default()
    };
    wire::finish(tbs)?;
    Ok(extensions)
}

/// Nonempty leaf-first certificate bundle for transport, not a validated path.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CertificateChain(Vec<Certificate>);

impl CertificateChain {
    /// Wraps certificates without sorting or checking linkage or trust.
    ///
    /// # Errors
    /// Rejects an empty vector.
    pub fn new(certificates: Vec<Certificate>) -> Result<Self, BuilderError> {
        if certificates.is_empty() {
            return Err(BuilderError::EmptyChain);
        }
        Ok(Self(certificates))
    }

    #[cfg(feature = "pem")]
    /// Parses a bounded PEM bundle of certificates in wire order.
    ///
    /// # Errors
    /// Rejects invalid framing, an invalid certificate, or a bundle outside PEM limits.
    pub fn from_pem(pem: &str) -> Result<Self, BuilderError> {
        let certificates = pem::decode_der_bundle(pem, LABEL)?
            .into_iter()
            .map(Certificate::from_owned_der)
            .collect::<Result<Vec<_>, _>>()?;
        Self::new(certificates)
    }

    /// Orders an arbitrary nonempty certificate bag leaf-first by matching each
    /// certificate's issuer Name (and Authority Key Identifier, when present) to
    /// another certificate's subject Name (and Subject Key Identifier).
    ///
    /// This is a structural ordering helper only — it does **not** verify
    /// signatures, validity windows, constraints, or trust anchors. Any remaining
    /// certificates not linked into the primary chain are appended in their
    /// original relative order.
    ///
    /// # Errors
    /// Rejects an empty bag or one exceeding chain size limits.
    pub fn from_unordered(certificates: Vec<Certificate>) -> Result<Self, BuilderError> {
        let chain = Self::new(certificates)?;
        if chain.0.len() <= 1 {
            return Ok(chain);
        }
        let certs = chain.0;
        let is_issuer_of = |parent: &Certificate, child: &Certificate| -> bool {
            if parent.subject_der() != child.issuer_der() {
                return false;
            }
            match (
                child.authority_key_identifier_bytes(),
                parent.subject_key_identifier_bytes(),
            ) {
                (Some(aki), Some(ski)) => aki == ski,
                _ => true,
            }
        };

        // Pick the leaf: a certificate that does not act as an issuer for any other
        // distinct certificate in the bag (preferring non-CA certificates first).
        let is_parent = |idx: usize| -> bool {
            certs
                .iter()
                .enumerate()
                .any(|(j, other)| j != idx && is_issuer_of(&certs[idx], other))
        };
        let leaf_idx = (0..certs.len())
            .find(|&i| !is_parent(i) && !certs[i].basic_constraints().is_some_and(|bc| bc.is_ca))
            .or_else(|| (0..certs.len()).find(|&i| !is_parent(i)))
            .unwrap_or(0);

        let mut used = vec![false; certs.len()];
        let mut order = Vec::with_capacity(certs.len());
        let mut current = leaf_idx;
        used[current] = true;
        order.push(current);

        while let Some(next) =
            (0..certs.len()).find(|&i| !used[i] && is_issuer_of(&certs[i], &certs[current]))
        {
            used[next] = true;
            order.push(next);
            current = next;
        }
        for (i, &taken) in used.iter().enumerate() {
            if !taken {
                order.push(i);
            }
        }

        let mut slots: Vec<Option<Certificate>> = certs.into_iter().map(Some).collect();
        let ordered = order.into_iter().filter_map(|i| slots[i].take()).collect();
        Self::new(ordered)
    }

    #[cfg(feature = "pem")]
    /// Encodes the ordered certificates as consecutively framed PEM blocks.
    ///
    /// # Errors
    /// Returns an error if the bundle exceeds PEM limits.
    pub fn to_pem(&self) -> Result<String, BuilderError> {
        Ok(pem::encode_bundle(
            LABEL,
            self.0.iter().map(Certificate::as_der),
        )?)
    }

    /// Returns the first certificate.
    #[must_use]
    pub fn leaf(&self) -> &Certificate {
        &self.0[0]
    }

    /// Returns all certificates following the leaf. No role checks are performed.
    #[must_use]
    pub fn after_leaf(&self) -> &[Certificate] {
        &self.0[1..]
    }

    /// Borrows all certificates in bundle order.
    #[must_use]
    pub fn as_slice(&self) -> &[Certificate] {
        &self.0
    }

    /// Returns the number of certificates.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Returns whether the bundle is empty (always false for a constructed chain).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Consumes the bundle and returns its certificates in order.
    #[must_use]
    pub fn into_vec(self) -> Vec<Certificate> {
        self.0
    }
}

#[cfg(feature = "pki")]
/// Reusable issuer whose immediate CA properties and key match were checked once.
///
/// The caller must authorize this issuer. Construction does not authenticate the
/// certificate or validate an ancestor chain, trust, or revocation.
#[derive(Debug)]
pub struct Issuer {
    certificate: Certificate,
    key: PrivateKey,
    path_len: Option<u8>,
    ski: Vec<u8>,
}

#[cfg(feature = "pki")]
impl Issuer {
    /// Loads a certificate-signing CA and its matching key.
    ///
    /// # Errors
    /// Rejects a key mismatch, missing/noncritical CA constraints, missing
    /// `keyCertSign`, invalid ML-DSA Key Usage, or critical extensions this API does not enforce.
    pub fn new(certificate: Certificate, private_key: PrivateKey) -> Result<Self, BuilderError> {
        let public = private_key.public_key();
        if !certificate.public_key()?.same_key(&public) {
            return Err(BuilderError::KeyMismatch);
        }
        let constraints = certificate
            .basic_constraints()
            .filter(|bc| bc.is_ca && bc.critical && certificate.subject_der() != [0x30, 0])
            .ok_or(BuilderError::IssuerNotCa)?;
        let usage = certificate.key_usage().unwrap_or_default();
        #[cfg(feature = "pqc")]
        if matches!(
            public.algorithm(),
            super::KeyAlgorithm::MlDsa44
                | super::KeyAlgorithm::MlDsa65
                | super::KeyAlgorithm::MlDsa87
        ) && !usage.is_valid_for_mldsa()
        {
            return Err(BuilderError::InvalidKeyUsage);
        }
        if !usage.contains(KeyUsage::KEY_CERT_SIGN) {
            return Err(BuilderError::IssuerLacksKeyCertSign);
        }
        if certificate
            .index
            .extensions
            .has_unsupported_issuer_critical(certificate.as_der())
        {
            return Err(BuilderError::UnsupportedIssuerConstraint);
        }
        let ski = certificate
            .subject_key_identifier()
            .unwrap_or_else(|| public.key_identifier().to_vec());
        Ok(Self {
            certificate,
            key: private_key,
            path_len: constraints.path_len,
            ski,
        })
    }

    #[cfg(feature = "pem")]
    /// Loads an issuer from a `CERTIFICATE` and an unencrypted `PRIVATE KEY` PEM block.
    ///
    /// # Errors
    /// Rejects invalid PEM, certificates or keys, and issuers rejected by [`Self::new`].
    pub fn from_pem(cert_pem: &str, key_pem: &str) -> Result<Self, BuilderError> {
        Self::new(
            Certificate::from_pem(cert_pem)?,
            PrivateKey::from_pkcs8_pem(key_pem)?,
        )
    }

    /// Borrows the issuer's certificate.
    #[must_use]
    pub const fn certificate(&self) -> &Certificate {
        &self.certificate
    }

    /// Returns the issuer's precomputed public key.
    #[must_use]
    pub fn public_key(&self) -> PublicKey {
        self.key.public_key()
    }

    /// Returns the path-length constraint in this issuer's own certificate.
    #[must_use]
    pub const fn path_len_constraint(&self) -> Option<u8> {
        self.path_len
    }

    pub(super) const fn key(&self) -> &PrivateKey {
        &self.key
    }

    pub(super) fn ski(&self) -> &[u8] {
        &self.ski
    }

    /// Issues an approved certificate for a public key using the current UTC clock.
    ///
    /// # Errors
    /// Returns an error if issuer constraints, profile validation, or signing fail.
    pub fn issue(
        &self,
        builder: &CertificateBuilder,
        subject_public_key: &PublicKey,
    ) -> Result<Certificate, BuilderError> {
        self.issue_at(builder, subject_public_key, OffsetDateTime::now_utc())
    }

    /// Issues an approved certificate with an explicit issuance clock.
    ///
    /// # Errors
    /// Rejects an out-of-window issuer, child validity exceeding issuer validity,
    /// an invalid subordinate CA budget, and invalid profiles or signing failures.
    pub fn issue_at(
        &self,
        builder: &CertificateBuilder,
        subject_public_key: &PublicKey,
        now: OffsetDateTime,
    ) -> Result<Certificate, BuilderError> {
        let issuer_validity = self.certificate.validity();
        if !issuer_validity.contains(now) {
            return Err(BuilderError::IssuerExpired);
        }
        if !issuer_validity.contains(builder.validity.not_before())
            || !issuer_validity.contains(builder.validity.not_after())
        {
            return Err(BuilderError::ValidityExceedsIssuer);
        }
        if builder.constraints.is_ca
            && let Some(parent) = self.path_len
        {
            let remaining = parent.checked_sub(1).ok_or(BuilderError::PathLenExceeded)?;
            if builder
                .constraints
                .path_len
                .is_none_or(|child| child > remaining)
            {
                return Err(BuilderError::PathLenExceeded);
            }
        }
        builder.build(
            subject_public_key,
            &self.key,
            Some((self.certificate.subject_der(), &self.ski)),
        )
    }

    /// Issues a self-issued CA rollover certificate (`subject == issuer`) using
    /// the current UTC clock, preserving `pathLenConstraint` per RFC 5280 §6.1.4.
    ///
    /// # Errors
    /// Rejects non-CA profiles, profiles whose subject Name differs from this
    /// issuer's subject Name, out-of-window issuers, or path-length budgets
    /// wider than this issuer's own `pathLenConstraint`.
    pub fn issue_rollover_ca(
        &self,
        builder: &CertificateBuilder,
        subject_public_key: &PublicKey,
    ) -> Result<Certificate, BuilderError> {
        self.issue_rollover_ca_at(builder, subject_public_key, OffsetDateTime::now_utc())
    }

    /// Issues a self-issued CA rollover certificate (`subject == issuer`) with
    /// an explicit issuance clock, preserving `pathLenConstraint` per RFC 5280 §6.1.4.
    ///
    /// # Errors
    /// Rejects non-CA profiles, profiles whose subject Name differs from this
    /// issuer's subject Name, out-of-window issuers, validity exceeding the
    /// issuer's interval, or path-length budgets wider than this issuer's own
    /// `pathLenConstraint`.
    pub fn issue_rollover_ca_at(
        &self,
        builder: &CertificateBuilder,
        subject_public_key: &PublicKey,
        now: OffsetDateTime,
    ) -> Result<Certificate, BuilderError> {
        if !builder.constraints.is_ca {
            return Err(BuilderError::InvalidBasicConstraints);
        }
        let child_subject = builder.subject.encode()?;
        if child_subject.as_slice() != self.certificate.subject_der() {
            return Err(BuilderError::InvalidDistinguishedName);
        }
        let issuer_validity = self.certificate.validity();
        if !issuer_validity.contains(now) {
            return Err(BuilderError::IssuerExpired);
        }
        if !issuer_validity.contains(builder.validity.not_before())
            || !issuer_validity.contains(builder.validity.not_after())
        {
            return Err(BuilderError::ValidityExceedsIssuer);
        }
        if let Some(parent) = self.path_len
            && builder
                .constraints
                .path_len
                .is_none_or(|child| child > parent)
        {
            return Err(BuilderError::PathLenExceeded);
        }
        builder.build(
            subject_public_key,
            &self.key,
            Some((self.certificate.subject_der(), &self.ski)),
        )
    }

    /// Issues for a verified request's public key using the current UTC clock.
    ///
    /// Only the caller-approved builder controls certificate fields. No requested
    /// subject, SAN, extension, or privilege is copied.
    ///
    /// # Errors
    /// Returns an error if issuer constraints, profile validation, or signing fail.
    pub fn issue_request(
        &self,
        verified: &VerifiedCertificateRequest,
        builder: &CertificateBuilder,
    ) -> Result<Certificate, BuilderError> {
        self.issue(builder, verified.public_key())
    }

    /// Issues for a verified request's public key with an explicit issuance clock.
    ///
    /// Only the caller-approved builder controls certificate fields.
    ///
    /// # Errors
    /// Returns the same errors as [`Self::issue_at`].
    pub fn issue_request_at(
        &self,
        verified: &VerifiedCertificateRequest,
        builder: &CertificateBuilder,
        now: OffsetDateTime,
    ) -> Result<Certificate, BuilderError> {
        self.issue_at(builder, verified.public_key(), now)
    }
}

#[cfg(feature = "pki")]
#[derive(Debug)]
enum RequiredSan {
    None,
    Service,
    Email,
}

#[cfg(feature = "pki")]
/// Approved X.509 v3 certificate profile. Signing is always explicit.
#[derive(Debug)]
pub struct CertificateBuilder {
    subject: DistinguishedName,
    validity: Validity,
    serial: Option<SerialNumber>,
    constraints: BasicConstraints,
    extensions: RequestedExtensions,
    aia: Vec<AccessDescription>,
    crl: Vec<String>,
    policies: Vec<String>,
    name_constraints: Option<NameConstraints>,
    scheme: Option<SignatureScheme>,
    required_san: RequiredSan,
}

#[cfg(feature = "pki")]
impl CertificateBuilder {
    /// Creates a custom leaf profile with no Key Usage, EKU, or SAN.
    #[must_use]
    pub fn new(subject: DistinguishedName, validity: Validity) -> Self {
        Self {
            subject,
            validity,
            serial: None,
            scheme: None,
            constraints: BasicConstraints {
                is_ca: false,
                path_len: None,
                critical: false,
            },
            extensions: RequestedExtensions::default(),
            aia: Vec::new(),
            crl: Vec::new(),
            policies: Vec::new(),
            name_constraints: None,
            required_san: RequiredSan::None,
        }
    }

    /// Creates a SAN-only leaf profile. Issuing it requires a nonempty, critical SAN.
    #[must_use]
    pub fn empty_subject(validity: Validity) -> Self {
        Self::new(DistinguishedName::new(), validity)
    }

    /// Creates a root CA profile with no path-length limit.
    #[must_use]
    pub fn root_ca(subject: DistinguishedName, validity: Validity) -> Self {
        Self::intermediate_ca(subject, validity, None)
    }

    /// Creates a CA profile with critical Basic Constraints and certificate/CRL signing usage.
    #[must_use]
    pub fn intermediate_ca(
        subject: DistinguishedName,
        validity: Validity,
        path_len: Option<u8>,
    ) -> Self {
        Self::new(subject, validity)
            .ca_with_path_len(path_len)
            .key_usage(KeyUsage::KEY_CERT_SIGN | KeyUsage::CRL_SIGN)
    }

    /// Creates a signing-only TLS server profile. It requires a DNS or IP SAN.
    #[must_use]
    pub fn tls_server(
        subject: DistinguishedName,
        sans: impl Into<Vec<SubjectAltName>>,
        validity: Validity,
    ) -> Self {
        let mut builder =
            Self::signing_leaf(subject, validity, ExtendedKeyUsage::ServerAuth).san(sans);
        builder.required_san = RequiredSan::Service;
        builder
    }

    /// Creates a signing-only TLS client profile.
    #[must_use]
    pub fn tls_client(subject: DistinguishedName, validity: Validity) -> Self {
        Self::signing_leaf(subject, validity, ExtendedKeyUsage::ClientAuth)
    }

    /// Creates a code-signing certificate profile.
    #[must_use]
    pub fn code_signing(subject: DistinguishedName, validity: Validity) -> Self {
        Self::signing_leaf(subject, validity, ExtendedKeyUsage::CodeSigning)
    }

    /// Creates a signing-only email profile. It requires an email SAN.
    #[must_use]
    pub fn email(subject: DistinguishedName, email: impl Into<String>, validity: Validity) -> Self {
        let mut builder = Self::signing_leaf(subject, validity, ExtendedKeyUsage::EmailProtection)
            .add_san(SubjectAltName::Email(email.into()));
        builder.required_san = RequiredSan::Email;
        builder
    }

    /// Creates a signing-only time-stamping profile with a sole, critical EKU.
    #[must_use]
    pub fn timestamping(subject: DistinguishedName, validity: Validity) -> Self {
        Self::signing_leaf(subject, validity, ExtendedKeyUsage::TimeStamping)
    }

    fn signing_leaf(
        subject: DistinguishedName,
        validity: Validity,
        purpose: ExtendedKeyUsage,
    ) -> Self {
        Self::new(subject, validity)
            .key_usage(KeyUsage::DIGITAL_SIGNATURE)
            .extended_key_usage([purpose])
    }

    /// Selects a caller-managed serial instead of sampling a random one at issuance.
    /// Reusing an explicit serial with the same issuer repeats it; ensure uniqueness.
    #[must_use]
    pub fn serial(mut self, serial: SerialNumber) -> Self {
        self.serial = Some(serial);
        self
    }

    /// Replaces Basic Constraints. Key Usage is set separately and checked when signing.
    #[must_use]
    pub fn basic_constraints(mut self, constraints: BasicConstraints) -> Self {
        self.constraints = constraints;
        self
    }

    /// Sets critical CA Basic Constraints and the complete path-length option.
    #[must_use]
    pub fn ca_with_path_len(self, path_len: Option<u8>) -> Self {
        self.basic_constraints(BasicConstraints {
            is_ca: true,
            path_len,
            critical: true,
        })
    }

    /// Replaces Basic Constraints with a non-CA constraint and no path limit.
    #[must_use]
    pub fn not_ca(self) -> Self {
        self.basic_constraints(BasicConstraints {
            is_ca: false,
            path_len: None,
            critical: false,
        })
    }

    /// Replaces critical Key Usage flags; an empty set omits the extension.
    #[must_use]
    pub fn key_usage(mut self, usage: KeyUsage) -> Self {
        self.extensions.usage = usage;
        self
    }

    /// Replaces Extended Key Usage; an empty list omits the extension.
    /// Time-stamping must be the sole purpose and is encoded as critical.
    #[must_use]
    pub fn extended_key_usage(mut self, purposes: impl Into<Vec<ExtendedKeyUsage>>) -> Self {
        self.extensions.eku = purposes.into();
        self
    }

    /// Replaces all subject alternative names.
    #[must_use]
    pub fn san(mut self, names: impl Into<Vec<SubjectAltName>>) -> Self {
        self.extensions.san = names.into();
        self
    }

    /// Appends a subject alternative name.
    #[must_use]
    pub fn add_san(mut self, name: SubjectAltName) -> Self {
        self.extensions.san.push(name);
        self
    }

    /// Replaces Authority Information Access entries.
    #[must_use]
    pub fn authority_info_access(mut self, entries: impl Into<Vec<AccessDescription>>) -> Self {
        self.aia = entries.into();
        self
    }

    /// Appends an OCSP URI.
    #[must_use]
    pub fn add_aia_ocsp(self, uri: impl Into<String>) -> Self {
        self.add_aia(extensions::OCSP, uri.into())
    }

    /// Appends a CA Issuers URI.
    #[must_use]
    pub fn add_aia_ca_issuers(self, uri: impl Into<String>) -> Self {
        self.add_aia(extensions::CA_ISSUERS, uri.into())
    }

    fn add_aia(mut self, oid: &str, location_uri: String) -> Self {
        self.aia.push(AccessDescription {
            method_oid: oid.to_owned(),
            location_uri,
        });
        self
    }

    /// Replaces CRL Distribution Point URIs.
    #[must_use]
    pub fn crl_distribution_points(
        mut self,
        uris: impl IntoIterator<Item = impl AsRef<str>>,
    ) -> Self {
        self.crl = uris
            .into_iter()
            .take(extensions::MAX_CRL_DP_ENTRIES + 1)
            .map(|uri| uri.as_ref().to_owned())
            .collect();
        self
    }

    /// Appends a CRL Distribution Point URI.
    #[must_use]
    pub fn add_crl_distribution_point(mut self, uri: impl Into<String>) -> Self {
        self.crl.push(uri.into());
        self
    }

    /// Replaces the certificate policy OIDs.
    #[must_use]
    pub fn certificate_policies(mut self, oids: impl IntoIterator<Item = impl AsRef<str>>) -> Self {
        self.policies = oids
            .into_iter()
            .take(extensions::MAX_POLICY_OIDS + 1)
            .map(|oid| oid.as_ref().to_owned())
            .collect();
        self
    }

    /// Adds or replaces an extra extension by canonical OID.
    ///
    /// # Errors
    /// Rejects reserved or noncanonical OIDs and values that are not one structural DER value.
    pub fn extra_extension(
        mut self,
        oid: impl AsRef<str>,
        critical: bool,
        der_value: impl Into<Vec<u8>>,
    ) -> Result<Self, BuilderError> {
        self.extensions
            .insert(oid.as_ref(), critical, der_value.into())?;
        Ok(self)
    }

    /// Attaches RFC 5280 §4.2.1.10 Name Constraints (CA-only, encoded critical).
    #[must_use]
    pub fn name_constraints(mut self, constraints: NameConstraints) -> Self {
        self.name_constraints = Some(constraints);
        self
    }

    /// Selects the issuer's signature scheme instead of its key's default.
    #[must_use]
    pub fn signature_scheme(mut self, scheme: SignatureScheme) -> Self {
        self.scheme = Some(scheme);
        self
    }

    /// Self-signs with the given key as both issuer and subject.
    ///
    /// # Errors
    /// Rejects invalid profiles, an empty issuer/subject name, and signing failures.
    pub fn self_sign(&self, key: &PrivateKey) -> Result<Certificate, BuilderError> {
        self.build(&key.public_key(), key, None)
    }

    fn build(
        &self,
        public_key: &PublicKey,
        signer: &PrivateKey,
        issuer: Option<(&[u8], &[u8])>,
    ) -> Result<Certificate, BuilderError> {
        self.validate_profile(public_key, issuer.is_some())?;
        self.check_inputs_budget(public_key, issuer)?;
        let subject = self.subject.encode()?;
        let (issuer_name, aki) =
            issuer.map_or((subject.as_slice(), None), |(name, ski)| (name, Some(ski)));
        let serial = self.serial.clone().map_or_else(SerialNumber::random, Ok)?;
        let scheme = self
            .scheme
            .unwrap_or_else(|| signer.default_signature_scheme());
        let algorithm = scheme.algorithm_der();
        let mut extensions = Vec::new();
        extensions::write_basic_constraints(&mut extensions, self.constraints);
        self.extensions
            .write_standard(&mut extensions, self.subject.is_empty())?;
        extensions::write_key_identifiers(&mut extensions, &public_key.key_identifier(), aki);
        extensions::write_aia(&mut extensions, &self.aia)?;
        extensions::write_policies(&mut extensions, &self.policies)?;
        extensions::write_crl_points(&mut extensions, &self.crl)?;
        if let Some(nc) = &self.name_constraints {
            extensions::write_name_constraints(&mut extensions, nc)?;
        }
        self.extensions.write_extra(&mut extensions);

        let mut validity = Vec::with_capacity(34);
        for time in [self.validity.not_before(), self.validity.not_after()] {
            encode_x509_time(&mut validity, time).map_err(|_| BuilderError::InvalidValidity)?;
        }
        let mut tbs = Vec::new();
        write_sequence(&mut tbs, |out| {
            write_constructed(out, 0xa0, |out| write_integer_unsigned(out, &[2]));
            write_integer_unsigned(out, serial.as_be_bytes());
            out.extend_from_slice(&algorithm);
            out.extend_from_slice(issuer_name);
            write_tlv(out, 0x30, &validity);
            out.extend_from_slice(&subject);
            out.extend_from_slice(public_key.as_spki_der());
            write_constructed(out, 0xa3, |out| write_tlv(out, 0x30, &extensions));
        });
        wire::check_signed_budget(&tbs, &algorithm, signer.max_signature_len())?;
        let signature = signer.sign(scheme, &tbs)?;
        Certificate::from_owned_der(wire::signed_sequence(&tbs, &algorithm, &signature))
    }

    fn check_inputs_budget(
        &self,
        public_key: &PublicKey,
        issuer: Option<(&[u8], &[u8])>,
    ) -> Result<(), BuilderError> {
        if self.aia.len() > extensions::MAX_AIA_ENTRIES
            || self.policies.len() > extensions::MAX_POLICY_OIDS
            || self.crl.len() > extensions::MAX_CRL_DP_ENTRIES
        {
            return Err(BuilderError::LimitExceeded);
        }
        let subject_size = self.subject.payload_len()?;
        let (issuer_size, aki_size) =
            issuer.map_or((subject_size, 0), |(name, ski)| (name.len(), ski.len()));
        let other_extensions = 2 // Basic Constraints and SKI
            + usize::from(issuer.is_some())
            + usize::from(!self.aia.is_empty())
            + usize::from(!self.policies.is_empty())
            + usize::from(!self.crl.is_empty());
        wire::check_output_budget(
            [
                subject_size,
                issuer_size,
                aki_size,
                public_key.as_spki_der().len(),
                self.extensions.payload_len(other_extensions)?,
            ]
            .into_iter()
            .chain(
                self.aia
                    .iter()
                    .flat_map(|entry| [entry.method_oid.len(), entry.location_uri.len()]),
            )
            .chain(self.policies.iter().chain(&self.crl).map(String::len)),
        )?;
        Ok(())
    }

    fn validate_profile(
        &self,
        public_key: &PublicKey,
        has_issuer: bool,
    ) -> Result<(), BuilderError> {
        let bc = self.constraints;
        let usage = self.extensions.usage;
        if self.name_constraints.is_some() && !bc.is_ca {
            return Err(BuilderError::InvalidNameConstraints);
        }
        if bc.is_ca && !bc.critical {
            return Err(BuilderError::InvalidBasicConstraints);
        }
        if !bc.is_ca && bc.path_len.is_some() {
            return Err(BuilderError::PathLenWithoutCa);
        }
        if bc.is_ca != usage.contains(KeyUsage::KEY_CERT_SIGN) {
            return Err(BuilderError::InvalidKeyUsage);
        }
        usage.validate_for(public_key.algorithm())?;
        if self.subject.is_empty() && (bc.is_ca || !has_issuer || self.extensions.san.is_empty()) {
            return Err(BuilderError::MissingSubject);
        }
        let required_san_present = match self.required_san {
            RequiredSan::None => true,
            RequiredSan::Service => self
                .extensions
                .san
                .iter()
                .any(|san| matches!(san, SubjectAltName::Dns(_) | SubjectAltName::Ip(_))),
            RequiredSan::Email => self
                .extensions
                .san
                .iter()
                .any(|san| matches!(san, SubjectAltName::Email(_))),
        };
        if !required_san_present {
            return Err(BuilderError::InvalidSan);
        }
        Ok(())
    }
}
