//! Strict DER encoding helpers for X.509 v3 certificates and PKCS#10 CSRs.

use std::net::IpAddr;

use time::OffsetDateTime;

use super::BuilderError;
use crate::der::{
    DerError, Oid, encode_x509_time, has_tag, next_tlv, parse_algorithm_identifier, validated_tlv,
    write_bit_string_with_unused, write_constructed, write_ia5_string, write_integer_unsigned,
    write_octet_string, write_oid, write_printable_string, write_sequence, write_tlv,
    write_utf8_string,
};

const TAG_BOOLEAN: u8 = 0x01;
const TAG_NULL: u8 = 0x05;
const TAG_SET: u8 = 0x31;

pub(crate) fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 5 + value.len());
    write_tlv(&mut out, tag, value);
    out
}

pub(crate) fn sequence(inner: &[u8]) -> Vec<u8> {
    tlv(0x30, inner)
}

pub(crate) fn set(inner: &[u8]) -> Vec<u8> {
    tlv(TAG_SET, inner)
}

pub(crate) fn explicit_tag(tag_num: u8, inner: &[u8]) -> Vec<u8> {
    tlv(0xa0 | (tag_num & 0x1f), inner)
}

pub(crate) fn implicit_primitive(tag_num: u8, inner: &[u8]) -> Vec<u8> {
    tlv(0x80 | (tag_num & 0x1f), inner)
}

pub(crate) fn null() -> Vec<u8> {
    tlv(TAG_NULL, &[])
}

pub(crate) fn octet_string(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(6 + bytes.len());
    write_octet_string(&mut out, bytes);
    out
}

pub(crate) fn bit_string(bytes: &[u8], unused_bits: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(7 + bytes.len());
    write_bit_string_with_unused(&mut out, bytes, unused_bits);
    out
}

pub(crate) fn oid(oid_str: &str) -> Result<Vec<u8>, BuilderError> {
    let oid = Oid::parse(oid_str).map_err(|DerError| BuilderError::InvalidOid)?;
    Ok(oid_tlv(oid.as_bytes()))
}

pub(crate) fn oid_tlv(oid: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(oid.len() + 6);
    write_oid(&mut out, oid);
    out
}

pub(crate) fn positive_integer(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len() + 7);
    write_integer_unsigned(&mut out, bytes);
    out
}

pub(crate) fn utf8_string(value: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len() + 6);
    write_utf8_string(&mut out, value);
    out
}

pub(crate) fn printable_string(value: &str) -> Result<Vec<u8>, BuilderError> {
    if value.is_empty() {
        return Err(BuilderError::InvalidDistinguishedName);
    }
    let mut out = Vec::with_capacity(value.len() + 6);
    write_printable_string(&mut out, value)
        .map_err(|DerError| BuilderError::InvalidDistinguishedName)?;
    Ok(out)
}

pub(crate) fn ia5_string(value: &str) -> Result<Vec<u8>, BuilderError> {
    let mut out = Vec::with_capacity(value.len() + 6);
    write_ia5_string(&mut out, value).map_err(|DerError| BuilderError::InvalidSan)?;
    Ok(out)
}

pub(crate) fn encode_time(out: &mut Vec<u8>, dt: OffsetDateTime) -> Result<(), BuilderError> {
    encode_x509_time(out, dt).map_err(|_| BuilderError::Encoding)
}

/// Extracts the inner bytes (without the unused-bits byte) of the `BIT STRING`
/// inside a DER `SubjectPublicKeyInfo` structure (`SEQUENCE { alg, BIT STRING }`).
pub(crate) fn spki_bitstring_bytes(spki_der: &[u8]) -> Result<&[u8], BuilderError> {
    let outer = validated_tlv(spki_der).map_err(|DerError| BuilderError::InvalidKey)?;
    if !has_tag(outer, 0, 16, true) {
        return Err(BuilderError::InvalidKey);
    }
    let mut fields = outer.content;
    let algorithm = next_tlv(&mut fields).map_err(|()| BuilderError::InvalidKey)?;
    parse_algorithm_identifier(algorithm).map_err(|()| BuilderError::InvalidKey)?;
    let bits = next_tlv(&mut fields).map_err(|()| BuilderError::InvalidKey)?;
    if has_tag(bits, 0, 3, false)
        && fields.is_empty()
        && let [0, body @ ..] = bits.content
        && !body.is_empty()
    {
        return Ok(body);
    }
    Err(BuilderError::InvalidKey)
}

pub(crate) fn write_extension(out: &mut Vec<u8>, oid: &[u8], critical: bool, value_der: &[u8]) {
    write_sequence(out, |out| {
        write_oid(out, oid);
        if critical {
            write_tlv(out, TAG_BOOLEAN, &[0xff]);
        }
        write_octet_string(out, value_der);
    });
}

pub(crate) fn encode_basic_constraints(is_ca: bool, path_len: Option<u32>) -> Vec<u8> {
    let mut out = Vec::with_capacity(12);
    write_constructed(&mut out, 0x30, |out| {
        if is_ca {
            write_tlv(out, TAG_BOOLEAN, &[0xff]);
        }
        if let Some(n) = path_len {
            write_integer_unsigned(out, &n.to_be_bytes());
        }
    });
    out
}

pub(crate) fn encode_key_usage(bits: u16) -> Vec<u8> {
    let b0 = u8::try_from(bits & 0xff).unwrap_or(0);
    let b1 = u8::try_from((bits >> 8) & 0xff).unwrap_or(0);
    if b1 != 0 {
        let unused = u8::try_from(b1.trailing_zeros()).unwrap_or(0);
        bit_string(&[b0, b1], unused)
    } else if b0 != 0 {
        let unused = u8::try_from(b0.trailing_zeros()).unwrap_or(0);
        bit_string(&[b0], unused)
    } else {
        bit_string(&[0], 0)
    }
}

pub(crate) fn encode_eku(oids: &[&str]) -> Result<Vec<u8>, BuilderError> {
    let mut inner = Vec::new();
    for o in oids {
        inner.extend_from_slice(&oid(o)?);
    }
    Ok(sequence(&inner))
}

pub(crate) enum SanWire<'a> {
    Dns(&'a str),
    Email(&'a str),
    Ip(IpAddr),
    Uri(&'a str),
    Upn(&'a str),
}

const OID_MICROSOFT_UPN: &str = "1.3.6.1.4.1.311.20.2.3";

pub(crate) fn encode_san(names: &[SanWire<'_>]) -> Result<Vec<u8>, BuilderError> {
    let mut inner = Vec::new();
    for name in names {
        match name {
            SanWire::Dns(dns) => {
                if dns.is_empty() || !dns.is_ascii() {
                    return Err(BuilderError::InvalidSan);
                }
                inner.extend_from_slice(&implicit_primitive(2, dns.as_bytes()));
            }
            SanWire::Email(email) => {
                if email.is_empty() || !email.is_ascii() {
                    return Err(BuilderError::InvalidSan);
                }
                inner.extend_from_slice(&implicit_primitive(1, email.as_bytes()));
            }
            SanWire::Ip(ip) => match ip {
                IpAddr::V4(v4) => inner.extend_from_slice(&implicit_primitive(7, &v4.octets())),
                IpAddr::V6(v6) => inner.extend_from_slice(&implicit_primitive(7, &v6.octets())),
            },
            SanWire::Uri(uri) => {
                if uri.is_empty() || !uri.is_ascii() {
                    return Err(BuilderError::InvalidSan);
                }
                inner.extend_from_slice(&implicit_primitive(6, uri.as_bytes()));
            }
            SanWire::Upn(upn) => {
                if upn.is_empty() {
                    return Err(BuilderError::InvalidSan);
                }
                let mut other = Vec::new();
                other.extend_from_slice(&oid(OID_MICROSOFT_UPN)?);
                other.extend_from_slice(&explicit_tag(0, &utf8_string(upn)));
                inner.extend_from_slice(&explicit_tag(0, &other));
            }
        }
    }
    Ok(sequence(&inner))
}

const OID_AD_OCSP: &str = "1.3.6.1.5.5.7.48.1";
const OID_AD_CA_ISSUERS: &str = "1.3.6.1.5.5.7.48.2";

pub(crate) fn encode_aia(
    ocsp_urls: &[&str],
    ca_issuer_urls: &[&str],
) -> Result<Vec<u8>, BuilderError> {
    let mut inner = Vec::new();
    for url in ocsp_urls {
        if url.is_empty() || !url.is_ascii() {
            return Err(BuilderError::InvalidSan);
        }
        let mut desc = oid(OID_AD_OCSP)?;
        desc.extend_from_slice(&implicit_primitive(6, url.as_bytes()));
        inner.extend_from_slice(&sequence(&desc));
    }
    for url in ca_issuer_urls {
        if url.is_empty() || !url.is_ascii() {
            return Err(BuilderError::InvalidSan);
        }
        let mut desc = oid(OID_AD_CA_ISSUERS)?;
        desc.extend_from_slice(&implicit_primitive(6, url.as_bytes()));
        inner.extend_from_slice(&sequence(&desc));
    }
    Ok(sequence(&inner))
}

pub(crate) fn encode_policies(policy_oids: &[&str]) -> Result<Vec<u8>, BuilderError> {
    let mut inner = Vec::new();
    for policy in policy_oids {
        let policy_info = sequence(&oid(policy)?);
        inner.extend_from_slice(&policy_info);
    }
    Ok(sequence(&inner))
}

pub(crate) fn encode_aki(key_id: &[u8]) -> Vec<u8> {
    sequence(&implicit_primitive(0, key_id))
}
