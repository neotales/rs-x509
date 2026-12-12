//! Lossless X.509 and SSH wire transport, not PKIX or OCSP validation.
//!
//! Use the counted [`Rfc6187Chain`] codec for RFC 6187 §2.1. The `legacy`
//! functions use a separate, nonstandard two-string single-certificate format
//! with no certificate or OCSP counts. Neither format is an OpenSSH v01 certificate.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;

use crate::der::{
    DerTlv as Tlv, EC_OID, ED25519_OID, P256_CURVE_OID, P384_CURVE_OID, P521_CURVE_OID, RSA_OID,
    has_tag, next_tlv, parse_algorithm_identifier, validated_tlv,
};
use crate::ssh_wire::{Reader, WireError, Writer};

const RSA_SSH_KEY_TYPE: &str = "x509v3-ssh-rsa";
const RSA_SHA256_KEY_TYPE: &str = "x509v3-rsa2048-sha256";
const RSA_COMPAT_KEY_TYPE: &str = "x509v3-sign-rsa";
const P256_SSH_KEY_TYPE: &str = "x509v3-ecdsa-sha2-nistp256";
const P384_SSH_KEY_TYPE: &str = "x509v3-ecdsa-sha2-nistp384";
const P521_SSH_KEY_TYPE: &str = "x509v3-ecdsa-sha2-nistp521";
const ED25519_SSH_KEY_TYPE: &str = "x509v3-ssh-ed25519";
const MAX_WIRE: usize = 4 * 1024 * 1024;
const MAX_CHAIN_COUNT: usize = 64;
const MAX_LEGACY_CERTIFICATE: usize = 1024 * 1024;
const MAX_LEGACY_WIRE: usize = MAX_LEGACY_CERTIFICATE + 64;
const AUTHORIZED_KEY_TEXT_OVERHEAD: usize = 16 * 1024;

const CLASS_UNIVERSAL: u8 = 0;
const CLASS_CONTEXT: u8 = 2;

const TAG_INTEGER: u32 = 2;
const TAG_BIT_STRING: u32 = 3;
const TAG_NULL: u32 = 5;
const TAG_OID: u32 = 6;
const TAG_SEQUENCE: u32 = 16;

/// An error converting between an X.509 certificate and SSH wire format.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum SshX509Error {
    /// The DER certificate is malformed or structurally invalid.
    InvalidCertificate,
    /// The SSH algorithm or the certificate's subject key algorithm is unsupported.
    UnsupportedAlgorithm,
    /// The SSH algorithm and the leaf certificate's key do not agree.
    AlgorithmMismatch,
    /// DSS is recognized but not supported.
    UnsupportedDss,
    /// The SSH wire or authorized-key framing is invalid.
    InvalidWire,
    /// The authorized-key payload is not canonical standard base64.
    InvalidBase64,
    /// An OCSP response does not have a DER OCSP response envelope.
    InvalidOcspResponse,
    /// A count or byte limit was exceeded.
    LimitExceeded,
}

impl std::fmt::Display for SshX509Error {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidCertificate => formatter.write_str("invalid X.509 certificate DER"),
            Self::UnsupportedAlgorithm => {
                formatter.write_str("unsupported SSH X.509 key algorithm")
            }
            Self::AlgorithmMismatch => {
                formatter.write_str("SSH algorithm does not match the leaf certificate")
            }
            Self::UnsupportedDss => {
                formatter.write_str("DSS X.509 SSH key types are not supported")
            }
            Self::InvalidWire => formatter.write_str("invalid X.509 SSH wire format"),
            Self::InvalidBase64 => {
                formatter.write_str("invalid base64 in SSH X.509 authorized-key line")
            }
            Self::InvalidOcspResponse => formatter.write_str("invalid DER OCSP response"),
            Self::LimitExceeded => formatter.write_str("SSH X.509 count or byte limit exceeded"),
        }
    }
}

impl std::error::Error for SshX509Error {}

/// Encodes the nonstandard legacy pair of SSH strings: algorithm and certificate.
/// The certificate is limited to 1 MiB. No counts or OCSP responses are encoded.
///
/// # Errors
/// Rejects oversized or malformed certificates and non-legacy key types.
pub fn to_legacy_ssh_wire(certificate_der: &[u8]) -> Result<Vec<u8>, SshX509Error> {
    let algorithm = legacy_algorithm(certificate_der)?;
    encode_legacy(algorithm, certificate_der)
}

/// Extracts the original DER certificate from a nonstandard legacy two-string blob.
///
/// # Errors
/// Rejects invalid framing, mismatched algorithms, and invalid certificates.
pub fn from_legacy_ssh_wire(wire: &[u8]) -> Result<Vec<u8>, SshX509Error> {
    decode_legacy(wire, None).map(<[u8]>::to_vec)
}

/// Encodes the nonstandard legacy two-string blob as `algorithm base64`.
///
/// # Errors
/// Rejects invalid, oversized, or unsupported certificates.
pub fn to_legacy_authorized_key(certificate_der: &[u8]) -> Result<String, SshX509Error> {
    let algorithm = legacy_algorithm(certificate_der)?;
    let wire = encode_legacy(algorithm, certificate_der)?;
    Ok(format!("{algorithm} {}", STANDARD.encode(wire)))
}

/// Reads one nonstandard legacy authorized-key record, with an optional comment.
/// CR and LF are rejected; strip the record's line ending first.
///
/// # Errors
/// Rejects invalid text, base64, wire framing, or certificates.
pub fn from_legacy_authorized_key(line: &str) -> Result<Vec<u8>, SshX509Error> {
    let (algorithm, wire) = decode_line(line, MAX_LEGACY_WIRE)?;
    decode_legacy(&wire, Some(algorithm)).map(<[u8]>::to_vec)
}

fn encode_legacy(algorithm: &str, certificate: &[u8]) -> Result<Vec<u8>, SshX509Error> {
    let mut writer = Writer::with_capacity(8 + algorithm.len() + certificate.len());
    writer.write_string(algorithm)?;
    writer.write_string(certificate)?;
    Ok(writer.into_bytes())
}

fn decode_legacy<'a>(
    wire: &'a [u8],
    outer_algorithm: Option<&str>,
) -> Result<&'a [u8], SshX509Error> {
    check_size(wire.len(), MAX_LEGACY_WIRE)?;
    let mut reader = Reader::new(wire);
    let algorithm = reader.read_string()?;
    if algorithm.is_empty() {
        return Err(SshX509Error::InvalidWire);
    }
    let certificate = reader.read_string()?;
    if !reader.is_empty() {
        return Err(SshX509Error::InvalidWire);
    }
    if algorithm != legacy_algorithm(certificate)?.as_bytes()
        || outer_algorithm.is_some_and(|outer| outer.as_bytes() != algorithm)
    {
        return Err(SshX509Error::AlgorithmMismatch);
    }
    Ok(certificate)
}

fn legacy_algorithm(der: &[u8]) -> Result<&'static str, SshX509Error> {
    check_size(der.len(), MAX_LEGACY_CERTIFICATE)?;
    let (oid, parameters, _) = spki_parts(certificate_spki(der, false)?)?;
    match key_type_for_algorithm(oid, parameters)? {
        name @ (RSA_SSH_KEY_TYPE | P256_SSH_KEY_TYPE | ED25519_SSH_KEY_TYPE) => Ok(name),
        _ => Err(SshX509Error::UnsupportedAlgorithm),
    }
}

/// Leaf-first certificates and optional OCSP responses for RFC 6187 §2.1.
///
/// The bytes are preserved exactly. This type does not check trust, chain
/// links, certificate signatures, or revocation status.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Rfc6187Chain {
    algorithm: &'static str,
    certificates: Vec<Vec<u8>>,
    ocsp_responses: Vec<Vec<u8>>,
}

impl Rfc6187Chain {
    /// Builds a bounded chain with an explicit wire algorithm.
    ///
    /// `x509v3-sign-rsa` is accepted for compatibility but is not the RFC name
    /// (`x509v3-ssh-rsa`). The chosen name is preserved. DSS and Ed25519 are
    /// not supported in the counted codec.
    ///
    /// # Errors
    /// Rejects unsupported or mismatched algorithms, malformed DER, and
    /// counts or aggregate size outside the wire limits.
    pub fn new(
        algorithm: &str,
        certificates: Vec<Vec<u8>>,
        ocsp_responses: Vec<Vec<u8>>,
    ) -> Result<Self, SshX509Error> {
        let algorithm = counted_algorithm(algorithm)?;
        chain_size(algorithm, &certificates, &ocsp_responses)?;
        validate_chain(algorithm, &certificates, &ocsp_responses)?;
        Ok(Self {
            algorithm,
            certificates,
            ocsp_responses,
        })
    }

    /// Builds a chain without OCSP, choosing the RFC algorithm from the leaf.
    ///
    /// RSA defaults to `x509v3-rsa2048-sha256` and requires at least 2048 bits.
    /// Use [`Self::new`] to select a legacy SHA-1 RSA algorithm explicitly.
    ///
    /// # Errors
    /// Rejects unsupported leaf keys, malformed certificates, or exceeded limits.
    pub fn from_certificates(certificates: Vec<Vec<u8>>) -> Result<Self, SshX509Error> {
        let leaf = certificates.first().ok_or(SshX509Error::InvalidWire)?;
        check_size(leaf.len(), MAX_WIRE)?;
        let (key_type, rsa_bits) = validated_leaf_key(leaf)?;
        let algorithm = match rsa_bits {
            Some(2048..) => RSA_SHA256_KEY_TYPE,
            Some(_) => return Err(SshX509Error::AlgorithmMismatch),
            None => counted_algorithm(key_type)?,
        };
        chain_size::<_, &[u8]>(algorithm, &certificates, &[])?;
        validate_intermediates(&certificates[1..])?;
        Ok(Self {
            algorithm,
            certificates,
            ocsp_responses: Vec::new(),
        })
    }

    /// Returns the algorithm string used on the wire.
    #[must_use]
    pub const fn algorithm(&self) -> &str {
        self.algorithm
    }

    /// Borrows the original, leaf-first DER certificates.
    #[must_use]
    pub fn certificates(&self) -> &[Vec<u8>] {
        &self.certificates
    }

    /// Borrows the original DER OCSP responses in wire order.
    #[must_use]
    pub fn ocsp_responses(&self) -> &[Vec<u8>] {
        &self.ocsp_responses
    }
}

/// Writes algorithm, certificate count and strings, then OCSP count and strings.
///
/// # Errors
/// Returns an error if the chain cannot fit the codec's wire limits.
pub fn to_rfc6187_wire(chain: &Rfc6187Chain) -> Result<Vec<u8>, SshX509Error> {
    let mut writer = Writer::with_capacity(chain_size(
        chain.algorithm,
        &chain.certificates,
        &chain.ocsp_responses,
    )?);
    writer.write_string(chain.algorithm)?;
    for entries in [&chain.certificates, &chain.ocsp_responses] {
        writer.write_uint32(u32::try_from(entries.len()).map_err(|_| SshX509Error::LimitExceeded)?);
        for entry in entries {
            writer.write_string_bounded(entry, MAX_WIRE)?;
        }
    }
    Ok(writer.into_bytes())
}

/// Reads the counted RFC 6187 §2.1 representation.
///
/// # Errors
/// Rejects invalid wire framing, unsupported algorithms, malformed DER, or
/// excessive counts or size (4 MiB total, including framing).
pub fn from_rfc6187_wire(wire: &[u8]) -> Result<Rfc6187Chain, SshX509Error> {
    decode_counted(wire, None)
}

/// Writes the counted chain as `algorithm base64` without a line ending.
///
/// # Errors
/// Returns an error if the chain cannot be encoded on the wire.
pub fn to_rfc6187_authorized_key(chain: &Rfc6187Chain) -> Result<String, SshX509Error> {
    let wire = to_rfc6187_wire(chain)?;
    Ok(format!("{} {}", chain.algorithm, STANDARD.encode(wire)))
}

/// Reads a counted chain from a single authorized-key record with an optional
/// comment. CR and LF are rejected, including trailing line endings.
///
/// # Errors
/// Rejects invalid text, base64, counted wire framing, or chain contents.
pub fn from_rfc6187_authorized_key(line: &str) -> Result<Rfc6187Chain, SshX509Error> {
    let (algorithm, wire) = decode_line(line, MAX_WIRE)?;
    decode_counted(&wire, Some(algorithm))
}

fn decode_counted(
    wire: &[u8],
    outer_algorithm: Option<&str>,
) -> Result<Rfc6187Chain, SshX509Error> {
    check_size(wire.len(), MAX_WIRE)?;
    let mut reader = Reader::new(wire);
    let algorithm =
        std::str::from_utf8(reader.read_string()?).map_err(|_| SshX509Error::InvalidWire)?;
    let mut certificates = [&[][..]; MAX_CHAIN_COUNT];
    let cert_count = read_counted(&mut reader, &mut certificates)?;
    let mut ocsp = [&[][..]; MAX_CHAIN_COUNT];
    let ocsp_count = read_counted(&mut reader, &mut ocsp)?;
    if !reader.is_empty() {
        return Err(SshX509Error::InvalidWire);
    }
    check_counts(cert_count, ocsp_count)?;
    let algorithm = counted_algorithm(algorithm)?;
    if outer_algorithm.is_some_and(|outer| outer != algorithm) {
        return Err(SshX509Error::AlgorithmMismatch);
    }
    let certificates = &certificates[..cert_count];
    let ocsp = &ocsp[..ocsp_count];
    validate_chain(algorithm, certificates, ocsp)?;
    Ok(Rfc6187Chain {
        algorithm,
        certificates: certificates.iter().map(|der| der.to_vec()).collect(),
        ocsp_responses: ocsp.iter().map(|der| der.to_vec()).collect(),
    })
}

fn read_counted<'a>(
    reader: &mut Reader<'a>,
    values: &mut [&'a [u8]; MAX_CHAIN_COUNT],
) -> Result<usize, SshX509Error> {
    let count = usize::try_from(reader.read_uint32()?).map_err(|_| SshX509Error::LimitExceeded)?;
    let entries = values.get_mut(..count).ok_or(SshX509Error::LimitExceeded)?;
    for entry in entries {
        *entry = reader.read_string_bounded(MAX_WIRE)?;
    }
    Ok(count)
}

fn check_counts(certificates: usize, ocsp_responses: usize) -> Result<(), SshX509Error> {
    if certificates > MAX_CHAIN_COUNT || ocsp_responses > MAX_CHAIN_COUNT {
        return Err(SshX509Error::LimitExceeded);
    }
    if certificates == 0 || ocsp_responses > certificates {
        return Err(SshX509Error::InvalidWire);
    }
    Ok(())
}

fn chain_size<C: AsRef<[u8]>, O: AsRef<[u8]>>(
    algorithm: &str,
    certificates: &[C],
    ocsp: &[O],
) -> Result<usize, SshX509Error> {
    check_counts(certificates.len(), ocsp.len())?;
    let size = certificates
        .iter()
        .map(AsRef::as_ref)
        .chain(ocsp.iter().map(AsRef::as_ref))
        .fold(12 + algorithm.len(), |total, der| {
            total.saturating_add(4).saturating_add(der.len())
        });
    check_size(size, MAX_WIRE)?;
    Ok(size)
}

fn counted_algorithm(name: &str) -> Result<&'static str, SshX509Error> {
    match name {
        RSA_SSH_KEY_TYPE => Ok(RSA_SSH_KEY_TYPE),
        RSA_SHA256_KEY_TYPE => Ok(RSA_SHA256_KEY_TYPE),
        RSA_COMPAT_KEY_TYPE => Ok(RSA_COMPAT_KEY_TYPE),
        P256_SSH_KEY_TYPE => Ok(P256_SSH_KEY_TYPE),
        P384_SSH_KEY_TYPE => Ok(P384_SSH_KEY_TYPE),
        P521_SSH_KEY_TYPE => Ok(P521_SSH_KEY_TYPE),
        "x509v3-ssh-dss" | "x509v3-sign-dss" => Err(SshX509Error::UnsupportedDss),
        _ => Err(SshX509Error::UnsupportedAlgorithm),
    }
}

fn validate_chain(
    algorithm: &str,
    certificates: &[impl AsRef<[u8]>],
    ocsp: &[impl AsRef<[u8]>],
) -> Result<(), SshX509Error> {
    let (key_type, rsa_bits) = validated_leaf_key(certificates[0].as_ref())?;
    let compatible = match algorithm {
        RSA_SHA256_KEY_TYPE => matches!(rsa_bits, Some(2048..)),
        RSA_COMPAT_KEY_TYPE => key_type == RSA_SSH_KEY_TYPE,
        _ => algorithm == key_type,
    };
    if !compatible {
        return Err(SshX509Error::AlgorithmMismatch);
    }
    validate_intermediates(&certificates[1..])?;
    for response in ocsp {
        validate_ocsp_response(response.as_ref())?;
    }
    Ok(())
}

fn validate_intermediates(certificates: &[impl AsRef<[u8]>]) -> Result<(), SshX509Error> {
    for certificate in certificates {
        let spki = certificate_spki(certificate.as_ref(), true)?;
        spki_parts(spki)?;
    }
    Ok(())
}

fn rsa_modulus_bits(bits: &[u8]) -> Result<usize, SshX509Error> {
    let invalid = SshX509Error::InvalidCertificate;
    // Bound RSA integers before walking the inner DER. 16384-bit modulus
    // plus a sign octet, exponent and the DER headers.
    if bits.len() > 2080 {
        return Err(invalid);
    }
    let sequence = validated_tlv(bits).map_err(|_| invalid)?;
    if !has_tag(sequence, 0, TAG_SEQUENCE, true) {
        return Err(invalid);
    }
    let mut fields = sequence.content;
    let modulus = positive_integer(next_tlv(&mut fields).map_err(|()| invalid)?)?;
    let exponent = positive_integer(next_tlv(&mut fields).map_err(|()| invalid)?)?;
    if !fields.is_empty()
        || modulus.len() > 2048
        || exponent.len() > 5
        || modulus.last().is_none_or(|&byte| byte & 1 == 0)
        || exponent.last().is_none_or(|&byte| byte & 1 == 0)
        || exponent == [1]
        || (exponent.len(), exponent) >= (modulus.len(), modulus)
    {
        return Err(invalid);
    }
    Ok(modulus.len() * 8 - modulus[0].leading_zeros() as usize)
}

fn positive_integer(value: Tlv<'_>) -> Result<&[u8], SshX509Error> {
    if has_tag(value, 0, TAG_INTEGER, false) {
        match value.content {
            [0, first, ..] if first & 0x80 != 0 => return Ok(&value.content[1..]),
            [first, ..] if *first != 0 && first & 0x80 == 0 => return Ok(value.content),
            _ => {}
        }
    }
    Err(SshX509Error::InvalidCertificate)
}

fn validate_ocsp_response(der: &[u8]) -> Result<(), SshX509Error> {
    let invalid = SshX509Error::InvalidOcspResponse;
    let sequence = validated_tlv(der).map_err(|_| invalid)?;
    if !has_tag(sequence, 0, TAG_SEQUENCE, true) {
        return Err(invalid);
    }
    let mut fields = sequence.content;
    let status = next_tlv(&mut fields).map_err(|()| invalid)?;
    if !has_tag(status, 0, 10, false) || !matches!(status.content, [0 | 1 | 2 | 3 | 5 | 6]) {
        return Err(invalid);
    }
    if (status.content == [0]) == fields.is_empty() {
        return Err(invalid);
    }
    if !fields.is_empty() {
        let response = next_tlv(&mut fields).map_err(|()| invalid)?;
        if !fields.is_empty() || !has_tag(response, CLASS_CONTEXT, 0, true) {
            return Err(invalid);
        }
        let sequence = validated_tlv(response.content).map_err(|_| invalid)?;
        let mut fields = sequence.content;
        let oid = next_tlv(&mut fields).map_err(|()| invalid)?;
        let data = next_tlv(&mut fields).map_err(|()| invalid)?;
        if !has_tag(sequence, 0, TAG_SEQUENCE, true)
            || !has_tag(oid, 0, TAG_OID, false)
            || !has_tag(data, 0, 4, false)
            || !fields.is_empty()
        {
            return Err(invalid);
        }
    }
    Ok(())
}

fn decode_line(line: &str, max_wire: usize) -> Result<(&str, Vec<u8>), SshX509Error> {
    let max_encoded = max_wire.div_ceil(3) * 4;
    check_size(line.len(), max_encoded + AUTHORIZED_KEY_TEXT_OVERHEAD)?;
    if line.contains(['\r', '\n']) {
        return Err(SshX509Error::InvalidWire);
    }
    let mut fields = line.split_ascii_whitespace();
    let algorithm = fields.next().ok_or(SshX509Error::InvalidWire)?;
    let encoded = fields.next().ok_or(SshX509Error::InvalidWire)?;
    check_size(encoded.len(), max_encoded)?;
    if !encoded.len().is_multiple_of(4) {
        return Err(SshX509Error::InvalidBase64);
    }
    let padding = usize::from(encoded.ends_with('=')) + usize::from(encoded.ends_with("=="));
    let decoded_len = encoded.len() / 4 * 3 - padding;
    check_size(decoded_len, max_wire)?;
    let mut wire = vec![0; decoded_len];
    let written = STANDARD
        .decode_slice(encoded, &mut wire)
        .map_err(|_| SshX509Error::InvalidBase64)?;
    if written != decoded_len {
        return Err(SshX509Error::InvalidBase64);
    }
    Ok((algorithm, wire))
}

fn check_size(size: usize, limit: usize) -> Result<(), SshX509Error> {
    if size > limit {
        return Err(SshX509Error::LimitExceeded);
    }
    Ok(())
}

impl From<WireError> for SshX509Error {
    fn from(error: WireError) -> Self {
        match error {
            WireError::LimitExceeded => Self::LimitExceeded,
            _ => Self::InvalidWire,
        }
    }
}

fn validated_leaf_key(
    certificate_der: &[u8],
) -> Result<(&'static str, Option<usize>), SshX509Error> {
    let (oid, parameters, bits) = spki_parts(certificate_spki(certificate_der, true)?)?;
    let key_type = key_type_for_algorithm(oid, parameters)?;
    let invalid = SshX509Error::InvalidCertificate;
    match key_type {
        RSA_SSH_KEY_TYPE => return Ok((key_type, Some(rsa_modulus_bits(bits)?))),
        P256_SSH_KEY_TYPE => {
            p256::PublicKey::from_sec1_bytes(bits).map_err(|_| invalid)?;
        }
        P384_SSH_KEY_TYPE => {
            p384::PublicKey::from_sec1_bytes(bits).map_err(|_| invalid)?;
        }
        P521_SSH_KEY_TYPE => {
            p521::PublicKey::from_sec1_bytes(bits).map_err(|_| invalid)?;
        }
        ED25519_SSH_KEY_TYPE => {
            let bytes = bits.try_into().map_err(|_| invalid)?;
            let key = ed25519_dalek::VerifyingKey::from_bytes(bytes).map_err(|_| invalid)?;
            if key.is_weak() || key.to_edwards().compress().to_bytes() != *bytes {
                return Err(invalid);
            }
        }
        _ => return Err(SshX509Error::UnsupportedAlgorithm),
    }
    Ok((key_type, None))
}

fn certificate_spki(
    certificate_der: &[u8],
    strict_signature: bool,
) -> Result<Tlv<'_>, SshX509Error> {
    let certificate =
        validated_tlv(certificate_der).map_err(|_| SshX509Error::InvalidCertificate)?;
    if !has_tag(certificate, CLASS_UNIVERSAL, TAG_SEQUENCE, true) {
        return Err(SshX509Error::InvalidCertificate);
    }

    let mut certificate_fields = certificate.content;
    let tbs_certificate =
        next_tlv(&mut certificate_fields).map_err(|()| SshX509Error::InvalidCertificate)?;
    if !has_tag(tbs_certificate, CLASS_UNIVERSAL, TAG_SEQUENCE, true) {
        return Err(SshX509Error::InvalidCertificate);
    }

    let signature_algorithm =
        next_tlv(&mut certificate_fields).map_err(|()| SshX509Error::InvalidCertificate)?;
    if !has_tag(signature_algorithm, CLASS_UNIVERSAL, TAG_SEQUENCE, true) {
        return Err(SshX509Error::InvalidCertificate);
    }

    let signature_value =
        next_tlv(&mut certificate_fields).map_err(|()| SshX509Error::InvalidCertificate)?;
    if !has_tag(signature_value, CLASS_UNIVERSAL, TAG_BIT_STRING, false) {
        return Err(SshX509Error::InvalidCertificate);
    }
    if !certificate_fields.is_empty() {
        return Err(SshX509Error::InvalidCertificate);
    }

    if strict_signature {
        parse_algorithm_identifier(signature_algorithm)
            .map_err(|()| SshX509Error::InvalidCertificate)?;
        if !matches!(signature_value.content, [0, _, ..]) {
            return Err(SshX509Error::InvalidCertificate);
        }
    }
    let expected = strict_signature.then_some(signature_algorithm.encoded);
    parse_tbs_spki(tbs_certificate.content, expected)
}

fn parse_tbs_spki<'a>(
    mut fields: &'a [u8],
    expected_signature_algorithm: Option<&[u8]>,
) -> Result<Tlv<'a>, SshX509Error> {
    let first = next_tlv(&mut fields).map_err(|()| SshX509Error::InvalidCertificate)?;
    let serial = if has_tag(first, CLASS_CONTEXT, 0, true) {
        parse_version(first)?;
        next_tlv(&mut fields).map_err(|()| SshX509Error::InvalidCertificate)?
    } else {
        first
    };
    if !has_tag(serial, CLASS_UNIVERSAL, TAG_INTEGER, false) {
        return Err(SshX509Error::InvalidCertificate);
    }

    let tbs_signature_algorithm =
        next_tlv(&mut fields).map_err(|()| SshX509Error::InvalidCertificate)?;
    if !has_tag(tbs_signature_algorithm, CLASS_UNIVERSAL, TAG_SEQUENCE, true)
        || expected_signature_algorithm
            .is_some_and(|expected| expected != tbs_signature_algorithm.encoded)
    {
        return Err(SshX509Error::InvalidCertificate);
    }

    let issuer = next_tlv(&mut fields).map_err(|()| SshX509Error::InvalidCertificate)?;
    if !has_tag(issuer, CLASS_UNIVERSAL, TAG_SEQUENCE, true) {
        return Err(SshX509Error::InvalidCertificate);
    }

    let validity = next_tlv(&mut fields).map_err(|()| SshX509Error::InvalidCertificate)?;
    if !has_tag(validity, CLASS_UNIVERSAL, TAG_SEQUENCE, true) {
        return Err(SshX509Error::InvalidCertificate);
    }

    let subject = next_tlv(&mut fields).map_err(|()| SshX509Error::InvalidCertificate)?;
    if !has_tag(subject, CLASS_UNIVERSAL, TAG_SEQUENCE, true) {
        return Err(SshX509Error::InvalidCertificate);
    }

    let subject_public_key_info =
        next_tlv(&mut fields).map_err(|()| SshX509Error::InvalidCertificate)?;
    if !has_tag(subject_public_key_info, CLASS_UNIVERSAL, TAG_SEQUENCE, true) {
        return Err(SshX509Error::InvalidCertificate);
    }

    let mut previous_optional_tag = 0;
    while !fields.is_empty() {
        let optional = next_tlv(&mut fields).map_err(|()| SshX509Error::InvalidCertificate)?;
        if optional.class != CLASS_CONTEXT
            || optional.number == 0
            || optional.number > 3
            || optional.number <= previous_optional_tag
        {
            return Err(SshX509Error::InvalidCertificate);
        }
        match optional.number {
            1 | 2 if optional.constructed => return Err(SshX509Error::InvalidCertificate),
            3 if !optional.constructed => return Err(SshX509Error::InvalidCertificate),
            _ => {}
        }
        previous_optional_tag = optional.number;
    }

    Ok(subject_public_key_info)
}

fn parse_version(version: Tlv<'_>) -> Result<(), SshX509Error> {
    if !has_tag(version, CLASS_CONTEXT, 0, true) {
        return Err(SshX509Error::InvalidCertificate);
    }
    let mut fields = version.content;
    let value = next_tlv(&mut fields).map_err(|()| SshX509Error::InvalidCertificate)?;
    if !has_tag(value, CLASS_UNIVERSAL, TAG_INTEGER, false) || !fields.is_empty() {
        return Err(SshX509Error::InvalidCertificate);
    }
    if value.content != [0] && value.content != [1] && value.content != [2] {
        return Err(SshX509Error::InvalidCertificate);
    }
    Ok(())
}

type SpkiParts<'a> = (&'a [u8], Option<Tlv<'a>>, &'a [u8]);

fn spki_parts(subject_public_key_info: Tlv<'_>) -> Result<SpkiParts<'_>, SshX509Error> {
    if !has_tag(subject_public_key_info, CLASS_UNIVERSAL, TAG_SEQUENCE, true) {
        return Err(SshX509Error::InvalidCertificate);
    }

    let mut fields = subject_public_key_info.content;
    let algorithm = next_tlv(&mut fields).map_err(|()| SshX509Error::InvalidCertificate)?;
    let (oid, parameters) =
        parse_algorithm_identifier(algorithm).map_err(|()| SshX509Error::InvalidCertificate)?;

    let subject_public_key =
        next_tlv(&mut fields).map_err(|()| SshX509Error::InvalidCertificate)?;
    if !has_tag(subject_public_key, CLASS_UNIVERSAL, TAG_BIT_STRING, false) || !fields.is_empty() {
        return Err(SshX509Error::InvalidCertificate);
    }

    let [0, bits @ ..] = subject_public_key.content else {
        return Err(SshX509Error::InvalidCertificate);
    };
    Ok((oid, parameters, bits))
}

fn key_type_for_algorithm(
    oid: &[u8],
    parameters: Option<Tlv<'_>>,
) -> Result<&'static str, SshX509Error> {
    if oid == RSA_OID {
        return match parameters {
            None => Ok(RSA_SSH_KEY_TYPE),
            Some(parameters)
                if has_tag(parameters, CLASS_UNIVERSAL, TAG_NULL, false)
                    && parameters.content.is_empty() =>
            {
                Ok(RSA_SSH_KEY_TYPE)
            }
            Some(_) => Err(SshX509Error::InvalidCertificate),
        };
    }

    if oid == EC_OID {
        let Some(parameters) = parameters else {
            return Err(SshX509Error::InvalidCertificate);
        };
        if !has_tag(parameters, CLASS_UNIVERSAL, TAG_OID, false) {
            return Err(SshX509Error::InvalidCertificate);
        }
        return match parameters.content {
            P256_CURVE_OID => Ok(P256_SSH_KEY_TYPE),
            P384_CURVE_OID => Ok(P384_SSH_KEY_TYPE),
            P521_CURVE_OID => Ok(P521_SSH_KEY_TYPE),
            _ => Err(SshX509Error::UnsupportedAlgorithm),
        };
    }

    if oid == ED25519_OID {
        return if parameters.is_none() {
            Ok(ED25519_SSH_KEY_TYPE)
        } else {
            Err(SshX509Error::InvalidCertificate)
        };
    }

    Err(SshX509Error::UnsupportedAlgorithm)
}

#[cfg(test)]
mod tests {
    use super::{
        ED25519_SSH_KEY_TYPE, RSA_COMPAT_KEY_TYPE, RSA_SHA256_KEY_TYPE, Rfc6187Chain, SshX509Error,
        from_legacy_authorized_key, from_legacy_ssh_wire, to_legacy_authorized_key,
        to_legacy_ssh_wire,
    };
    use crate::der::{
        RSA_OID, write_bit_string, write_integer_unsigned, write_oid, write_sequence,
    };
    use crate::ssh_wire::Reader;

    fn der(tag: u8, content: &[u8]) -> Vec<u8> {
        let length = u8::try_from(content.len()).expect("test DER value is short-form");
        let mut value = vec![tag, length];
        value.extend_from_slice(content);
        value
    }

    fn minimal_ed25519_certificate() -> Vec<u8> {
        let algorithm = der(0x30, &der(0x06, &[0x2b, 0x65, 0x70]));
        let mut spki_content = algorithm;
        spki_content.extend_from_slice(&der(0x03, &[0x00]));
        let spki = der(0x30, &spki_content);

        let mut tbs_content = Vec::new();
        tbs_content.extend_from_slice(&der(0x02, &[0x01]));
        tbs_content.extend_from_slice(&der(0x30, &[]));
        tbs_content.extend_from_slice(&der(0x30, &[]));
        tbs_content.extend_from_slice(&der(0x30, &[]));
        tbs_content.extend_from_slice(&der(0x30, &[]));
        tbs_content.extend_from_slice(&spki);
        let tbs = der(0x30, &tbs_content);

        let mut certificate_content = tbs;
        certificate_content.extend_from_slice(&der(0x30, &[]));
        certificate_content.extend_from_slice(&der(0x03, &[0x00]));
        der(0x30, &certificate_content)
    }

    #[test]
    fn ed25519_round_trips_wire_and_authorized_key() {
        let certificate = minimal_ed25519_certificate();
        let wire = to_legacy_ssh_wire(&certificate).expect("wire conversion");
        let key_type = Reader::new(&wire).read_string().expect("key type");
        assert_eq!(key_type, ED25519_SSH_KEY_TYPE.as_bytes());
        assert_eq!(
            from_legacy_ssh_wire(&wire).expect("wire round trip"),
            certificate
        );

        let authorized = to_legacy_authorized_key(&certificate).expect("authorized-key conversion");
        assert!(authorized.starts_with("x509v3-ssh-ed25519 "));
        assert!(!authorized.ends_with(' '));
        assert_eq!(
            from_legacy_authorized_key(&format!("  {authorized} optional comment  "))
                .expect("authorized-key round trip"),
            certificate
        );
    }

    #[test]
    fn rejects_truncated_and_trailing_certificate_der() {
        let certificate = minimal_ed25519_certificate();
        let mut truncated = certificate.clone();
        truncated.pop();
        assert!(to_legacy_ssh_wire(&truncated).is_err());

        let mut trailing = certificate;
        trailing.push(0);
        assert!(to_legacy_ssh_wire(&trailing).is_err());
    }

    #[test]
    fn rejects_authorized_key_type_mismatch() {
        let certificate = minimal_ed25519_certificate();
        let authorized = to_legacy_authorized_key(&certificate).expect("authorized-key conversion");
        let wrong_type = authorized.replacen(ED25519_SSH_KEY_TYPE, "x509v3-ssh-rsa", 1);
        assert!(from_legacy_authorized_key(&wrong_type).is_err());
    }

    // The transport does not verify the certificate signature. Build only the
    // structure needed to exercise the counted codec's RSA leaf policy.
    #[test]
    fn rsa_auto_selection_never_falls_back_to_sha1() {
        let cert = |modulus_len, low_byte, exponent: &[u8]| {
            let mut modulus = vec![0x80; modulus_len];
            *modulus.last_mut().unwrap() = low_byte;
            let mut bits = Vec::new();
            write_sequence(&mut bits, |out| {
                write_integer_unsigned(out, &modulus);
                write_integer_unsigned(out, exponent);
            });
            let alg = crate::ED25519_ALGORITHM_IDENTIFIER;
            let mut cert = Vec::new();
            write_sequence(&mut cert, |out| {
                write_sequence(out, |out| {
                    write_integer_unsigned(out, &[1]);
                    out.extend_from_slice(alg);
                    out.extend_from_slice(b"\x30\x00\x30\x00\x30\x00");
                    write_sequence(out, |out| {
                        write_sequence(out, |out| write_oid(out, RSA_OID));
                        write_bit_string(out, &bits);
                    });
                });
                out.extend_from_slice(alg);
                write_bit_string(out, &[0]);
            });
            cert
        };
        let short = cert(128, 1, &[1, 0, 1]);
        assert_eq!(
            Rfc6187Chain::from_certificates(vec![short.clone()]),
            Err(SshX509Error::AlgorithmMismatch)
        );
        assert!(Rfc6187Chain::new(RSA_COMPAT_KEY_TYPE, vec![short], vec![]).is_ok());
        let modern = cert(256, 1, &[1, 0, 1]);
        assert_eq!(
            Rfc6187Chain::from_certificates(vec![modern])
                .unwrap()
                .algorithm(),
            RSA_SHA256_KEY_TYPE
        );
        for der in [cert(256, 1, &[1]), cert(256, 1, &[4]), cert(256, 2, &[3])] {
            assert_eq!(
                Rfc6187Chain::new(RSA_COMPAT_KEY_TYPE, vec![der], vec![]),
                Err(SshX509Error::InvalidCertificate)
            );
        }
    }
}
