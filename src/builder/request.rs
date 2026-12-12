use std::{fmt, ops::Range};

use super::{
    BuilderError, DistinguishedName, ExtendedKeyUsage, KeyUsage, ParsedExtension, PublicKey,
    SignatureScheme, SubjectAltName, certificate::validate_spki_structure,
    extensions::ExtensionIndex, name, wire,
};
#[cfg(feature = "pki")]
use super::{KeyAlgorithm, PrivateKey, extensions::RequestedExtensions};
use crate::der::{DerError, EXTENSION_REQUEST_OID};
#[cfg(feature = "pki")]
use crate::der::{write_constructed, write_integer_unsigned, write_oid, write_sequence, write_tlv};
#[cfg(feature = "pem")]
use crate::pem;

#[cfg(feature = "pem")]
const LABEL: &str = "CERTIFICATE REQUEST";
const CHALLENGE_PASSWORD: &[u8] = b"\x2a\x86\x48\x86\xf7\x0d\x01\x09\x07";

#[cfg(feature = "pki")]
/// Profile for a PKCS#10 request, separate from any CA-approved certificate profile.
#[derive(Debug)]
pub struct RequestBuilder {
    subject: DistinguishedName,
    extensions: RequestedExtensions,
    scheme: Option<SignatureScheme>,
}

#[cfg(feature = "pki")]
impl RequestBuilder {
    /// Creates a request profile with the given subject and no extensions.
    #[must_use]
    pub fn new(subject: DistinguishedName) -> Self {
        Self {
            subject,
            extensions: RequestedExtensions::default(),
            scheme: None,
        }
    }

    /// Creates an empty-subject request profile that requires at least one SAN.
    #[must_use]
    pub fn empty_subject() -> Self {
        Self::new(DistinguishedName::new())
    }

    /// Replaces all requested subject alternative names.
    #[must_use]
    pub fn san(mut self, names: impl Into<Vec<SubjectAltName>>) -> Self {
        self.extensions.san = names.into();
        self
    }

    /// Appends a requested subject alternative name.
    #[must_use]
    pub fn add_san(mut self, name: SubjectAltName) -> Self {
        self.extensions.san.push(name);
        self
    }

    /// Replaces the requested Key Usage flags; an empty set omits the extension.
    #[must_use]
    pub fn key_usage(mut self, usage: KeyUsage) -> Self {
        self.extensions.usage = usage;
        self
    }

    /// Replaces the requested Extended Key Usage purposes; an empty list omits the extension.
    #[must_use]
    pub fn extended_key_usage(mut self, usages: impl Into<Vec<ExtendedKeyUsage>>) -> Self {
        self.extensions.eku = usages.into();
        self
    }

    /// Adds or replaces an extra requested extension by canonical OID.
    ///
    /// # Errors
    /// Rejects reserved and noncanonical OIDs and values that are not one structural DER value.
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

    /// Selects the request's signature scheme instead of the key's default.
    #[must_use]
    pub fn signature_scheme(mut self, scheme: SignatureScheme) -> Self {
        self.scheme = Some(scheme);
        self
    }

    /// Creates and signs a request, borrowing the caller's private key.
    ///
    /// # Errors
    /// Rejects invalid names, extensions, or signing parameters and backend signing failures.
    pub fn sign(&self, key: &PrivateKey) -> Result<CertificateRequest, BuilderError> {
        let empty_subject = self.subject.is_empty();
        if empty_subject && self.extensions.san.is_empty() {
            return Err(BuilderError::MissingSubject);
        }
        self.extensions.usage.validate_for(key.algorithm())?;
        let subject = self.subject.encode()?;
        let mut extensions = Vec::new();
        self.extensions
            .write_standard(&mut extensions, empty_subject)?;
        self.extensions.write_extra(&mut extensions);
        let public = key.public_key();
        let mut info = Vec::new();
        write_sequence(&mut info, |out| {
            write_integer_unsigned(out, &[0]);
            out.extend_from_slice(&subject);
            out.extend_from_slice(public.as_spki_der());
            write_constructed(out, 0xa0, |out| {
                if !extensions.is_empty() {
                    write_sequence(out, |out| {
                        write_oid(out, EXTENSION_REQUEST_OID);
                        write_constructed(out, 0x31, |out| write_tlv(out, 0x30, &extensions));
                    });
                }
            });
        });
        let scheme = self
            .scheme
            .unwrap_or_else(|| key.default_signature_scheme());
        let signature = key.sign(scheme, &info)?;
        CertificateRequest::from_owned_der(wire::signed_sequence(
            &info,
            &scheme.algorithm_der(),
            &signature,
        ))
    }

    /// Generates a new key and returns it alongside the signed request.
    ///
    /// # Errors
    /// Returns any key generation or signing error.
    pub fn generate_and_sign(
        &self,
        algorithm: KeyAlgorithm,
    ) -> Result<(CertificateRequest, PrivateKey), BuilderError> {
        let key = PrivateKey::generate(algorithm)?;
        Ok((self.sign(&key)?, key))
    }
}

/// An immutable PKCS#10 certification request with unverified proof of possession.
#[derive(Clone)]
pub struct CertificateRequest {
    der: Vec<u8>,
    index: RequestIndex,
}

#[derive(Clone)]
struct RequestIndex {
    info: Range<usize>,
    signature: Range<usize>,
    scheme: Option<SignatureScheme>,
    subject: Range<usize>,
    spki: Range<usize>,
    extensions: ExtensionIndex,
    challenge_password: bool,
}

impl fmt::Debug for CertificateRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never print raw CSR bytes or attribute values (notably challengePassword).
        f.debug_struct("CertificateRequest")
            .field("der_len", &self.der.len())
            .field("signature_scheme", &self.signature_scheme())
            .field("has_challenge_password", &self.has_challenge_password())
            .finish_non_exhaustive()
    }
}

impl PartialEq for CertificateRequest {
    fn eq(&self, other: &Self) -> bool {
        self.der == other.der
    }
}

impl Eq for CertificateRequest {}

impl CertificateRequest {
    /// Parses exactly one version-0 PKCS#10 request, without verifying proof of possession.
    ///
    /// # Errors
    /// Rejects malformed or ambiguous DER, duplicate `extensionRequest` attributes,
    /// and duplicate extension OIDs.
    pub fn from_der(der: &[u8]) -> Result<Self, BuilderError> {
        let index = RequestIndex::parse(der).map_err(|_| BuilderError::InvalidRequest)?;
        Ok(Self {
            der: der.to_vec(),
            index,
        })
    }

    #[cfg(any(feature = "pki", feature = "pem"))]
    fn from_owned_der(der: Vec<u8>) -> Result<Self, BuilderError> {
        let index = RequestIndex::parse(&der).map_err(|_| BuilderError::InvalidRequest)?;
        Ok(Self { der, index })
    }

    /// Parses exactly one `CERTIFICATE REQUEST` PEM block.
    ///
    /// # Errors
    /// Rejects invalid framing or any request rejected by [`Self::from_der`].
    #[cfg(feature = "pem")]
    pub fn from_pem(pem: &str) -> Result<Self, BuilderError> {
        Self::from_owned_der(pem::decode_der(pem, LABEL)?)
    }

    /// Borrows the original request DER.
    #[must_use]
    pub fn as_der(&self) -> &[u8] {
        &self.der
    }

    /// Consumes the request and returns its original DER.
    #[must_use]
    pub fn into_der(self) -> Vec<u8> {
        self.der
    }

    /// Encodes the original request as `CERTIFICATE REQUEST` PEM on demand.
    ///
    /// # Errors
    /// Returns an error if the PEM encoder rejects the payload.
    #[cfg(feature = "pem")]
    pub fn to_pem(&self) -> Result<String, BuilderError> {
        Ok(pem::encode(LABEL, &self.der)?)
    }

    /// Borrows the original subject Name DER.
    #[must_use]
    pub fn subject_der(&self) -> &[u8] {
        &self.der[self.index.subject.clone()]
    }

    /// Decodes the requested subject name.
    ///
    /// # Errors
    /// Returns an error for unsupported or malformed attributes.
    pub fn subject(&self) -> Result<DistinguishedName, BuilderError> {
        DistinguishedName::decode(self.subject_der())
    }

    /// Decodes and validates the embedded public key.
    ///
    /// # Errors
    /// Returns an error if the key or algorithm is invalid or unsupported.
    pub fn public_key(&self) -> Result<PublicKey, BuilderError> {
        PublicKey::from_spki_der(&self.der[self.index.spki.clone()])
    }

    /// Returns the supported signature scheme, if any.
    #[must_use]
    pub const fn signature_scheme(&self) -> Option<SignatureScheme> {
        self.index.scheme
    }

    /// Returns the supported requested SAN forms.
    #[must_use]
    pub fn requested_sans(&self) -> Vec<SubjectAltName> {
        self.index.extensions.sans(&self.der)
    }

    /// Returns the requested Key Usage flags, if present.
    #[must_use]
    pub fn requested_key_usage(&self) -> Option<KeyUsage> {
        self.index.extensions.key_usage(&self.der)
    }

    /// Returns requested Extended Key Usage purposes in wire order.
    #[must_use]
    pub fn requested_extended_key_usage(&self) -> Vec<ExtendedKeyUsage> {
        self.index.extensions.eku(&self.der)
    }

    /// Returns all requested extensions, including unknown ones.
    #[must_use]
    pub fn requested_extensions(&self) -> Vec<ParsedExtension> {
        self.index.extensions.all(&self.der)
    }

    /// Reports whether `challengePassword` is present without returning its value.
    #[must_use]
    pub const fn has_challenge_password(&self) -> bool {
        self.index.challenge_password
    }

    /// Verifies proof of possession against the exact original `CertificationRequestInfo`.
    ///
    /// This does not authorize the subject, names, extensions, or issuance.
    ///
    /// # Errors
    /// Returns an error for an unsupported signing scheme, an invalid key, or a failed signature.
    pub fn verify_signature(self) -> Result<VerifiedCertificateRequest, BuilderError> {
        let scheme = self
            .signature_scheme()
            .ok_or(BuilderError::UnsupportedAlgorithm)?;
        let key = self.public_key()?;
        key.verify_signature(
            scheme,
            &self.der[self.index.info.clone()],
            &self.der[self.index.signature.clone()],
        )?;
        Ok(VerifiedCertificateRequest {
            sans: self.requested_sans(),
            usage: self.requested_key_usage(),
            eku: self.requested_extended_key_usage(),
            extensions: self.requested_extensions(),
            key,
            request: self,
        })
    }
}

impl RequestIndex {
    fn parse(der: &[u8]) -> Result<Self, DerError> {
        let signed = wire::parse_signed(der)?;
        let mut info = signed.body.content;
        if wire::take(&mut info, 0, 2, false)?.content != [0] {
            return Err(DerError);
        }
        let subject = wire::seq(&mut info)?;
        name::validate(subject.content)?;
        let spki = wire::seq(&mut info)?;
        validate_spki_structure(spki.content)?;
        let attrs = wire::take(&mut info, 2, 0, true)?;
        wire::finish(info)?;
        let (extensions, challenge_password) = parse_attributes(der, attrs.content)?;
        Ok(Self {
            info: wire::range(der, signed.body.encoded),
            signature: wire::range(der, signed.signature),
            subject: wire::range(der, subject.encoded),
            spki: wire::range(der, spki.encoded),
            scheme: SignatureScheme::parse(signed.algorithm).ok(),
            extensions,
            challenge_password,
        })
    }
}

fn parse_attributes(der: &[u8], mut fields: &[u8]) -> Result<(ExtensionIndex, bool), DerError> {
    let mut previous: Option<&[u8]> = None;
    let mut extensions = None;
    let mut challenge = false;
    while !fields.is_empty() {
        let attr = wire::seq(&mut fields)?;
        if previous.is_some_and(|prev| prev > attr.encoded) {
            return Err(DerError); // The [0] attributes field is an IMPLICIT SET OF.
        }
        previous = Some(attr.encoded);
        let mut attr = attr.content;
        let oid = wire::take(&mut attr, 0, 6, false)?.content;
        let mut values = wire::take(&mut attr, 0, 17, true)?.content;
        wire::finish(attr)?;
        if values.is_empty() {
            return Err(DerError);
        }
        if oid == EXTENSION_REQUEST_OID {
            if extensions.is_some() {
                return Err(DerError);
            }
            extensions = Some(ExtensionIndex::parse(der, wire::seq(&mut values)?)?);
            wire::finish(values)?;
        } else if oid == CHALLENGE_PASSWORD {
            if challenge {
                return Err(DerError);
            }
            wire::take_any(&mut values)?;
            wire::finish(values)?;
            challenge = true;
        }
    }
    Ok((extensions.unwrap_or_default(), challenge))
}

/// A request whose signature proved possession of its embedded key.
///
/// This is not authorization to issue, nor proof that any requested identity
/// or extension is appropriate. It can only be created by verification.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedCertificateRequest {
    request: CertificateRequest,
    key: PublicKey,
    sans: Vec<SubjectAltName>,
    usage: Option<KeyUsage>,
    eku: Vec<ExtendedKeyUsage>,
    extensions: Vec<ParsedExtension>,
}

impl VerifiedCertificateRequest {
    /// Borrows the original request.
    #[must_use]
    pub const fn request(&self) -> &CertificateRequest {
        &self.request
    }

    /// Returns the original request, discarding the proof-of-possession wrapper.
    #[must_use]
    pub fn into_request(self) -> CertificateRequest {
        self.request
    }

    /// Borrows the public key that verified the request.
    #[must_use]
    pub const fn public_key(&self) -> &PublicKey {
        &self.key
    }

    /// Borrows the original requested subject Name DER.
    #[must_use]
    pub fn subject_der(&self) -> &[u8] {
        self.request.subject_der()
    }

    /// Decodes the requested subject name.
    ///
    /// # Errors
    /// Returns an error for unsupported or malformed attributes.
    pub fn subject(&self) -> Result<DistinguishedName, BuilderError> {
        self.request.subject()
    }

    /// Borrows the supported requested SAN forms.
    #[must_use]
    pub fn requested_sans(&self) -> &[SubjectAltName] {
        &self.sans
    }

    /// Returns the requested Key Usage flags, if present.
    #[must_use]
    pub const fn requested_key_usage(&self) -> Option<KeyUsage> {
        self.usage
    }

    /// Borrows the requested Extended Key Usage purposes in wire order.
    #[must_use]
    pub fn requested_extended_key_usage(&self) -> &[ExtendedKeyUsage] {
        &self.eku
    }

    /// Borrows all requested extensions, including unknown ones.
    #[must_use]
    pub fn requested_extensions(&self) -> &[ParsedExtension] {
        &self.extensions
    }
}
