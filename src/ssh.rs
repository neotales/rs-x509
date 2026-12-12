//! Lossless X.509 certificate conversion to SSH public-key wire format.
//!
//! The wire value is the RFC 6187 representation: an SSH `string` containing
//! the key type followed by an SSH `string` containing the complete DER
//! certificate. It is not an OpenSSH `*-cert-v01@openssh.com` certificate.
//! Certificate signatures are not validated.
//!
//! RFC 6187 does not define an X.509 Ed25519 key type. This crate uses
//! `x509v3-ssh-ed25519` with the same two-string framing as the other X.509
//! key types.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;

use crate::der::{
    DerTlv as Tlv, EC_OID, ED25519_OID, P256_CURVE_OID, RSA_OID, has_tag, next_tlv,
    parse_algorithm_identifier, validated_tlv,
};

const RSA_SSH_KEY_TYPE: &str = "x509v3-ssh-rsa";
const P256_SSH_KEY_TYPE: &str = "x509v3-ecdsa-sha2-nistp256";
const ED25519_SSH_KEY_TYPE: &str = "x509v3-ssh-ed25519";

const CLASS_UNIVERSAL: u8 = 0;
const CLASS_CONTEXT: u8 = 2;

const TAG_INTEGER: u32 = 2;
const TAG_BIT_STRING: u32 = 3;
const TAG_NULL: u32 = 5;
const TAG_OID: u32 = 6;
const TAG_SEQUENCE: u32 = 16;

/// An error converting between an X.509 certificate and SSH wire format.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SshX509Error {
    /// The DER certificate is malformed or structurally invalid.
    InvalidCertificate,
    /// The certificate's SubjectPublicKeyInfo algorithm is not supported.
    UnsupportedAlgorithm,
    /// The SSH wire or authorized-key framing is invalid.
    InvalidSsh,
}

impl std::fmt::Display for SshX509Error {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidCertificate => formatter.write_str("invalid X.509 certificate DER"),
            Self::UnsupportedAlgorithm => {
                formatter.write_str("unsupported X.509 SubjectPublicKeyInfo algorithm")
            }
            Self::InvalidSsh => formatter.write_str("invalid X.509 SSH wire format"),
        }
    }
}

impl std::error::Error for SshX509Error {}

/// Converts a DER X.509 certificate to an RFC 6187 SSH public-key blob.
///
/// The complete certificate is retained as the second SSH string. The key
/// type is selected from the SubjectPublicKeyInfo algorithm identifier.
///
/// # Errors
///
/// Returns [`SshX509Error::InvalidCertificate`] for malformed or structurally
/// invalid DER, and [`SshX509Error::UnsupportedAlgorithm`] when the
/// certificate's public-key algorithm is not one of RSA, P-256 ECDSA, or
/// Ed25519.
pub fn to_ssh_wire(certificate_der: &[u8]) -> Result<Vec<u8>, SshX509Error> {
    let key_type = certificate_key_type(certificate_der)?;
    let certificate_length =
        u32::try_from(certificate_der.len()).map_err(|_| SshX509Error::InvalidCertificate)?;
    let key_type_length =
        u32::try_from(key_type.len()).map_err(|_| SshX509Error::InvalidCertificate)?;

    let mut wire = Vec::new();
    wire.extend_from_slice(&key_type_length.to_be_bytes());
    wire.extend_from_slice(key_type.as_bytes());
    wire.extend_from_slice(&certificate_length.to_be_bytes());
    wire.extend_from_slice(certificate_der);
    Ok(wire)
}

/// Converts an RFC 6187 SSH public-key blob back to its original DER bytes.
///
/// The certificate is parsed to verify that the SSH key type agrees with its
/// SubjectPublicKeyInfo algorithm. The certificate itself is not rebuilt or
/// canonicalized.
///
/// # Errors
///
/// Returns [`SshX509Error::InvalidSsh`] for malformed framing, trailing data,
/// or a key type that does not match the certificate. Certificate and
/// algorithm errors are returned from [`to_ssh_wire`] parsing as
/// [`SshX509Error::InvalidCertificate`] or
/// [`SshX509Error::UnsupportedAlgorithm`].
pub fn from_ssh_wire(ssh_wire: &[u8]) -> Result<Vec<u8>, SshX509Error> {
    let mut remaining = ssh_wire;
    let key_type = read_ssh_string(&mut remaining)?;
    let certificate_der = read_ssh_string(&mut remaining)?;
    if !remaining.is_empty() {
        return Err(SshX509Error::InvalidSsh);
    }

    let expected_key_type = certificate_key_type(certificate_der)?;
    if key_type != expected_key_type.as_bytes() {
        return Err(SshX509Error::InvalidSsh);
    }
    Ok(certificate_der.to_vec())
}

/// Converts a DER X.509 certificate to an authorized-key line.
///
/// The line has the form `key-type base64`, uses standard base64, and has no
/// comment or trailing line ending.
///
/// # Errors
///
/// Returns [`SshX509Error::InvalidCertificate`] for malformed or structurally
/// invalid DER, and [`SshX509Error::UnsupportedAlgorithm`] when the
/// certificate's public-key algorithm is not one of RSA, P-256 ECDSA, or
/// Ed25519.
pub fn to_authorized_key(certificate_der: &[u8]) -> Result<String, SshX509Error> {
    let key_type = certificate_key_type(certificate_der)?;
    let wire = to_ssh_wire(certificate_der)?;
    Ok(format!("{key_type} {}", STANDARD.encode(wire)))
}

/// Parses an authorized-key line into its original DER certificate bytes.
///
/// Surrounding whitespace and one optional trailing comment are accepted. The
/// base64 payload uses the standard alphabet and is not URL-safe base64.
///
/// # Errors
///
/// Returns [`SshX509Error::InvalidSsh`] for invalid key framing, base64, SSH
/// wire data, or a key type that does not match the certificate. Certificate
/// and algorithm errors are returned as [`SshX509Error::InvalidCertificate`]
/// or [`SshX509Error::UnsupportedAlgorithm`].
pub fn from_authorized_key(line: &str) -> Result<Vec<u8>, SshX509Error> {
    let trimmed = line.trim();
    let mut fields = trimmed.split_whitespace();
    let key_type = fields.next().ok_or(SshX509Error::InvalidSsh)?;
    let encoded = fields.next().ok_or(SshX509Error::InvalidSsh)?;
    let wire = STANDARD
        .decode(encoded)
        .map_err(|_| SshX509Error::InvalidSsh)?;
    let certificate_der = from_ssh_wire(&wire)?;
    if key_type.as_bytes() != certificate_key_type(&certificate_der)?.as_bytes() {
        return Err(SshX509Error::InvalidSsh);
    }
    Ok(certificate_der)
}

fn certificate_key_type(certificate_der: &[u8]) -> Result<&'static str, SshX509Error> {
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

    parse_tbs_key_type(tbs_certificate.content)
}

fn parse_tbs_key_type(mut fields: &[u8]) -> Result<&'static str, SshX509Error> {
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
    if !has_tag(tbs_signature_algorithm, CLASS_UNIVERSAL, TAG_SEQUENCE, true) {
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
    let key_type = parse_spki(subject_public_key_info)?;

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

    Ok(key_type)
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

fn parse_spki(subject_public_key_info: Tlv<'_>) -> Result<&'static str, SshX509Error> {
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

    key_type_for_algorithm(oid, parameters)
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
        return if parameters.content == P256_CURVE_OID {
            Ok(P256_SSH_KEY_TYPE)
        } else {
            Err(SshX509Error::UnsupportedAlgorithm)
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

fn read_ssh_string<'a>(remaining: &mut &'a [u8]) -> Result<&'a [u8], SshX509Error> {
    let input = *remaining;
    let length_bytes = input.get(..4).ok_or(SshX509Error::InvalidSsh)?;
    let length = u32::from_be_bytes([
        length_bytes[0],
        length_bytes[1],
        length_bytes[2],
        length_bytes[3],
    ]);
    let length = usize::try_from(length).map_err(|_| SshX509Error::InvalidSsh)?;
    let end = 4usize.checked_add(length).ok_or(SshX509Error::InvalidSsh)?;
    if end > input.len() {
        return Err(SshX509Error::InvalidSsh);
    }
    let value = input.get(4..end).ok_or(SshX509Error::InvalidSsh)?;
    *remaining = input.get(end..).ok_or(SshX509Error::InvalidSsh)?;
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::{
        ED25519_SSH_KEY_TYPE, from_authorized_key, from_ssh_wire, read_ssh_string,
        to_authorized_key, to_ssh_wire,
    };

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
        let wire = to_ssh_wire(&certificate).expect("wire conversion");
        let mut remaining = wire.as_slice();
        let key_type = read_ssh_string(&mut remaining).expect("key type");
        assert_eq!(key_type, ED25519_SSH_KEY_TYPE.as_bytes());
        assert_eq!(from_ssh_wire(&wire).expect("wire round trip"), certificate);

        let authorized = to_authorized_key(&certificate).expect("authorized-key conversion");
        assert!(authorized.starts_with("x509v3-ssh-ed25519 "));
        assert!(!authorized.ends_with(' '));
        assert_eq!(
            from_authorized_key(&format!("  {authorized} optional comment  "))
                .expect("authorized-key round trip"),
            certificate
        );
    }

    #[test]
    fn rejects_truncated_and_trailing_certificate_der() {
        let certificate = minimal_ed25519_certificate();
        let mut truncated = certificate.clone();
        truncated.pop();
        assert!(to_ssh_wire(&truncated).is_err());

        let mut trailing = certificate;
        trailing.push(0);
        assert!(to_ssh_wire(&trailing).is_err());
    }

    #[test]
    fn rejects_authorized_key_type_mismatch() {
        let certificate = minimal_ed25519_certificate();
        let authorized = to_authorized_key(&certificate).expect("authorized-key conversion");
        let wrong_type = authorized.replacen(ED25519_SSH_KEY_TYPE, "x509v3-ssh-rsa", 1);
        assert!(from_authorized_key(&wrong_type).is_err());
    }
}
