//! X.509 v2 Certificate Revocation List (CRL) generation and inspection (RFC 5280 §5).

use std::ops::Range;

use time::OffsetDateTime;

use super::{BuilderError, DistinguishedName, PublicKey, SerialNumber, SignatureScheme, wire};
#[cfg(feature = "pki")]
use super::{Issuer, KeyUsage};
use crate::der::DerError;
#[cfg(feature = "pki")]
use crate::der::{
    AKI_OID, CRL_NUMBER_OID, CRL_REASON_OID, encode_x509_time, write_constructed,
    write_integer_unsigned, write_octet_string_with, write_oid, write_sequence, write_tlv,
};
#[cfg(feature = "pem")]
use crate::pem;

#[cfg(feature = "pem")]
const LABEL: &str = "X509 CRL";
#[cfg(feature = "pki")]
const MAX_REVOKED_ENTRIES: usize = 65_536;

/// RFC 5280 §5.3.1 CRL entry reason code.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
#[repr(u8)]
pub enum CrlReason {
    /// `unspecified (0)`
    Unspecified = 0,
    /// `keyCompromise (1)`
    KeyCompromise = 1,
    /// `cACompromise (2)`
    CaCompromise = 2,
    /// `affiliationChanged (3)`
    AffiliationChanged = 3,
    /// `superseded (4)`
    Superseded = 4,
    /// `cessationOfOperation (5)`
    CessationOfOperation = 5,
    /// `certificateHold (6)`
    CertificateHold = 6,
    /// `removeFromCRL (8)`
    RemoveFromCrl = 8,
    /// `privilegeWithdrawn (9)`
    PrivilegeWithdrawn = 9,
    /// `aACompromise (10)`
    AaCompromise = 10,
}

/// One revoked certificate entry in an X.509 v2 CRL.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RevokedCertificate {
    /// Revoked certificate serial number.
    pub serial: SerialNumber,
    /// Time of revocation (encoded in UTC at whole-second precision).
    pub revocation_date: OffsetDateTime,
    /// Optional RFC 5280 §5.3.1 reason code extension.
    pub reason: Option<CrlReason>,
}

impl RevokedCertificate {
    /// Creates a revoked-certificate entry without a reason code.
    #[must_use]
    pub const fn new(serial: SerialNumber, revocation_date: OffsetDateTime) -> Self {
        Self {
            serial,
            revocation_date,
            reason: None,
        }
    }

    /// Attaches an RFC 5280 §5.3.1 revocation reason code.
    #[must_use]
    pub const fn with_reason(mut self, reason: CrlReason) -> Self {
        self.reason = Some(reason);
        self
    }
}

/// An immutable X.509 v2 Certificate Revocation List. The original DER is authoritative.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Crl {
    der: Vec<u8>,
    tbs: Range<usize>,
    signature: Range<usize>,
    issuer: Range<usize>,
    signature_oid: String,
    signature_scheme: Option<SignatureScheme>,
}

impl Crl {
    /// Parses one X.509 v2 CRL from DER without verifying its signature or trust.
    ///
    /// # Errors
    /// Rejects malformed DER, inconsistent signature identifiers, or oversize documents.
    pub fn from_der(der: &[u8]) -> Result<Self, BuilderError> {
        Self::from_owned_der(der.to_vec())
    }

    #[cfg(feature = "pem")]
    /// Parses a single `X509 CRL` PEM block.
    ///
    /// # Errors
    /// Rejects invalid PEM framing or any CRL rejected by [`Self::from_der`].
    pub fn from_pem(pem: &str) -> Result<Self, BuilderError> {
        Self::from_owned_der(pem::decode_der(pem, LABEL)?)
    }

    fn from_owned_der(der: Vec<u8>) -> Result<Self, BuilderError> {
        let parsed = parse_crl(&der).map_err(|_| BuilderError::InvalidCrl)?;
        Ok(Self {
            der,
            tbs: parsed.tbs,
            signature: parsed.signature,
            issuer: parsed.issuer,
            signature_oid: parsed.signature_oid,
            signature_scheme: parsed.signature_scheme,
        })
    }

    /// Borrows the original CRL DER.
    #[must_use]
    pub fn as_der(&self) -> &[u8] {
        &self.der
    }

    /// Consumes the CRL and returns its original DER.
    #[must_use]
    pub fn into_der(self) -> Vec<u8> {
        self.der
    }

    #[cfg(feature = "pem")]
    /// Encodes this CRL as `X509 CRL` PEM.
    ///
    /// # Errors
    /// Returns an error if the PEM encoder rejects the payload.
    pub fn to_pem(&self) -> Result<String, BuilderError> {
        Ok(pem::encode(LABEL, &self.der)?)
    }

    /// Borrows the exact `TBSCertList` DER covered by the signature.
    #[must_use]
    pub fn tbs_der(&self) -> &[u8] {
        &self.der[self.tbs.clone()]
    }

    /// Borrows the raw signature bytes.
    #[must_use]
    pub fn signature_bytes(&self) -> &[u8] {
        &self.der[self.signature.clone()]
    }

    /// Borrows the issuer Name DER.
    #[must_use]
    pub fn issuer_der(&self) -> &[u8] {
        &self.der[self.issuer.clone()]
    }

    /// Decodes the issuer Name.
    ///
    /// # Errors
    /// Returns an error for unsupported or malformed name attributes.
    pub fn issuer(&self) -> Result<DistinguishedName, BuilderError> {
        DistinguishedName::decode(self.issuer_der())
    }

    /// Returns the outer signature algorithm OID in dotted-decimal form.
    #[must_use]
    pub fn signature_algorithm_oid(&self) -> String {
        self.signature_oid.clone()
    }

    /// Returns the supported signature scheme, or `None` if unsupported.
    #[must_use]
    pub const fn signature_scheme(&self) -> Option<SignatureScheme> {
        self.signature_scheme
    }

    /// Checks **only** the cryptographic signature over `TBSCertList`.
    ///
    /// Does not validate trust, revocation freshness, or issuer authority.
    ///
    /// # Errors
    /// Returns an error if the scheme is unsupported or the signature fails verification.
    pub fn verify_signature_with(&self, issuer_public_key: &PublicKey) -> Result<(), BuilderError> {
        let scheme = self
            .signature_scheme
            .ok_or(BuilderError::UnsupportedAlgorithm)?;
        issuer_public_key.verify_signature(scheme, self.tbs_der(), self.signature_bytes())
    }
}

struct ParsedCrl {
    tbs: Range<usize>,
    signature: Range<usize>,
    issuer: Range<usize>,
    signature_oid: String,
    signature_scheme: Option<SignatureScheme>,
}

fn parse_crl(der: &[u8]) -> Result<ParsedCrl, DerError> {
    let signed = wire::parse_signed(der)?;
    let mut tbs = signed.body.content;
    // Optional version (INTEGER 1 for v2 CRL).
    if tbs.first() == Some(&0x02) {
        let version = wire::take(&mut tbs, 0, 2, false)?;
        if version.content != [1] {
            return Err(DerError);
        }
    }
    let inner_alg = wire::seq(&mut tbs)?;
    if inner_alg.encoded != signed.algorithm.encoded {
        return Err(DerError);
    }
    let issuer = wire::seq(&mut tbs)?;
    let _this_update = wire::take_any(&mut tbs)?;
    // Optional nextUpdate (UTCTime 23 or GeneralizedTime 24)
    if matches!(tbs.first(), Some(0x17 | 0x18)) {
        let _next_update = wire::take_any(&mut tbs)?;
    }
    // Optional revokedCertificates SEQUENCE
    if tbs.first() == Some(&0x30) {
        let _revoked = wire::seq(&mut tbs)?;
    }
    // Optional crlExtensions [0] EXPLICIT SEQUENCE
    if tbs.first() == Some(&0xa0) {
        let ext_wrap = wire::take(&mut tbs, 2, 0, true)?;
        let mut inner = ext_wrap.content;
        let _exts = wire::seq(&mut inner)?;
        wire::finish(inner)?;
    }
    wire::finish(tbs)?;
    Ok(ParsedCrl {
        tbs: wire::range(der, signed.body.encoded),
        signature: wire::range(der, signed.signature),
        issuer: wire::range(der, issuer.encoded),
        signature_oid: wire::oid_text(signed.signature_oid)?,
        signature_scheme: signed.scheme,
    })
}

#[cfg(feature = "pki")]
/// Builder for X.509 v2 Certificate Revocation Lists (CRLs).
#[derive(Clone, Debug)]
pub struct CrlBuilder {
    this_update: OffsetDateTime,
    next_update: Option<OffsetDateTime>,
    crl_number: Option<SerialNumber>,
    revoked: Vec<RevokedCertificate>,
    scheme: Option<SignatureScheme>,
}

#[cfg(feature = "pki")]
impl CrlBuilder {
    /// Creates a new v2 CRL builder with the given `thisUpdate` timestamp.
    #[must_use]
    pub const fn new(this_update: OffsetDateTime) -> Self {
        Self {
            this_update,
            next_update: None,
            crl_number: None,
            revoked: Vec::new(),
            scheme: None,
        }
    }

    /// Sets the optional `nextUpdate` timestamp (must follow `thisUpdate`).
    #[must_use]
    pub const fn next_update(mut self, next_update: OffsetDateTime) -> Self {
        self.next_update = Some(next_update);
        self
    }

    /// Sets the RFC 5280 §5.2.3 monotonic `cRLNumber` extension (`2.5.29.20`).
    #[must_use]
    pub fn crl_number(mut self, number: SerialNumber) -> Self {
        self.crl_number = Some(number);
        self
    }

    /// Appends one revoked certificate entry.
    #[must_use]
    pub fn add_revoked(mut self, entry: RevokedCertificate) -> Self {
        self.revoked.push(entry);
        self
    }

    /// Replaces all revoked certificate entries.
    #[must_use]
    pub fn revoked_certificates(
        mut self,
        entries: impl IntoIterator<Item = RevokedCertificate>,
    ) -> Self {
        self.revoked = entries.into_iter().collect();
        self
    }

    /// Selects the issuer's signature scheme instead of its key's default.
    #[must_use]
    pub const fn signature_scheme(mut self, scheme: SignatureScheme) -> Self {
        self.scheme = Some(scheme);
        self
    }
}

#[cfg(feature = "pki")]
impl Issuer {
    /// Issues a signed X.509 v2 CRL using this issuer's key and subject Name.
    ///
    /// Enforces `KeyUsage::CRL_SIGN` and verifies `thisUpdate` falls within the
    /// issuer's certificate validity interval. Includes Authority Key Identifier
    /// (`2.5.29.35`) and optional CRL Number (`2.5.29.20`).
    ///
    /// # Errors
    /// Rejects issuers without `cRLSign`, out-of-window `thisUpdate`,
    /// `nextUpdate <= thisUpdate`, oversize entry lists, or signing failures.
    pub fn issue_crl(&self, builder: &CrlBuilder) -> Result<Crl, BuilderError> {
        let usage = self.certificate().key_usage().unwrap_or_default();
        if !usage.contains(KeyUsage::CRL_SIGN) {
            return Err(BuilderError::IssuerLacksCrlSign);
        }
        if !self.certificate().validity().contains(builder.this_update) {
            return Err(BuilderError::IssuerExpired);
        }
        if let Some(next_update) = builder.next_update
            && next_update.unix_timestamp() <= builder.this_update.unix_timestamp()
        {
            return Err(BuilderError::EndNotAfterStart);
        }
        if builder.revoked.len() > MAX_REVOKED_ENTRIES {
            return Err(BuilderError::LimitExceeded);
        }

        let scheme = builder
            .scheme
            .unwrap_or_else(|| self.key().default_signature_scheme());
        let algorithm = scheme.algorithm_der();

        let mut this_update_der = Vec::with_capacity(17);
        encode_x509_time(&mut this_update_der, builder.this_update)
            .map_err(|_| BuilderError::InvalidValidity)?;
        let next_update_der = if let Some(next) = builder.next_update {
            let mut buf = Vec::with_capacity(17);
            encode_x509_time(&mut buf, next).map_err(|_| BuilderError::InvalidValidity)?;
            Some(buf)
        } else {
            None
        };

        let mut revoked_der = Vec::new();
        for entry in &builder.revoked {
            let mut date_der = Vec::with_capacity(17);
            encode_x509_time(&mut date_der, entry.revocation_date)
                .map_err(|_| BuilderError::InvalidValidity)?;
            write_sequence(&mut revoked_der, |out| {
                write_integer_unsigned(out, entry.serial.as_be_bytes());
                out.extend_from_slice(&date_der);
                if let Some(reason) = entry.reason {
                    write_sequence(out, |out| {
                        write_sequence(out, |out| {
                            write_oid(out, CRL_REASON_OID);
                            write_octet_string_with(out, |out| {
                                write_tlv(out, 0x0a, &[reason as u8]);
                            });
                        });
                    });
                }
            });
            if revoked_der.len() > wire::MAX_DOCUMENT_BYTES {
                return Err(BuilderError::LimitExceeded);
            }
        }

        let mut extensions = Vec::new();
        // Authority Key Identifier (2.5.29.35)
        write_sequence(&mut extensions, |out| {
            write_oid(out, AKI_OID);
            write_octet_string_with(out, |out| {
                write_sequence(out, |out| write_tlv(out, 0x80, self.ski()));
            });
        });
        // Optional CRL Number (2.5.29.20)
        if let Some(number) = &builder.crl_number {
            write_sequence(&mut extensions, |out| {
                write_oid(out, CRL_NUMBER_OID);
                write_octet_string_with(out, |out| {
                    write_integer_unsigned(out, number.as_be_bytes());
                });
            });
        }

        let mut tbs = Vec::new();
        write_sequence(&mut tbs, |out| {
            // version v2 (INTEGER 1)
            write_integer_unsigned(out, &[1]);
            out.extend_from_slice(&algorithm);
            out.extend_from_slice(self.certificate().subject_der());
            out.extend_from_slice(&this_update_der);
            if let Some(next_der) = &next_update_der {
                out.extend_from_slice(next_der);
            }
            if !revoked_der.is_empty() {
                write_tlv(out, 0x30, &revoked_der);
            }
            write_constructed(out, 0xa0, |out| write_tlv(out, 0x30, &extensions));
        });

        wire::check_signed_budget(&tbs, &algorithm, self.key().max_signature_len())?;
        let signature = self.key().sign(scheme, &tbs)?;
        Crl::from_owned_der(wire::signed_sequence(&tbs, &algorithm, &signature))
    }
}
