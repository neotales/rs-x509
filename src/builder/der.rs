//! Strict DER encoding helpers for X.509 v3 certificates and PKCS#10 CSRs.

use std::net::IpAddr;

use time::{Month, OffsetDateTime};

use super::BuilderError;

const TAG_BOOLEAN: u8 = 0x01;
const TAG_INTEGER: u8 = 0x02;
const TAG_BIT_STRING: u8 = 0x03;
const TAG_OCTET_STRING: u8 = 0x04;
const TAG_NULL: u8 = 0x05;
const TAG_OID: u8 = 0x06;
const TAG_UTF8_STRING: u8 = 0x0c;
const TAG_PRINTABLE_STRING: u8 = 0x13;
const TAG_IA5_STRING: u8 = 0x16;
const TAG_UTC_TIME: u8 = 0x17;
const TAG_GENERALIZED_TIME: u8 = 0x18;
const TAG_SEQUENCE: u8 = 0x30;
const TAG_SET: u8 = 0x31;

/// Validates a dotted-decimal OID string and returns its DER value octets.
pub(crate) fn encode_oid_value(oid: &str) -> Result<Vec<u8>, BuilderError> {
    if oid.is_empty() {
        return Err(BuilderError::InvalidOid);
    }
    let mut arcs = Vec::new();
    for part in oid.split('.') {
        if part.is_empty() || (part.len() > 1 && part.starts_with('0')) {
            return Err(BuilderError::InvalidOid);
        }
        let value = part.parse::<u64>().map_err(|_| BuilderError::InvalidOid)?;
        arcs.push(value);
    }
    if arcs.len() < 2 {
        return Err(BuilderError::InvalidOid);
    }
    let first = arcs[0];
    let second = arcs[1];
    if first > 2 || (first < 2 && second >= 40) {
        return Err(BuilderError::InvalidOid);
    }
    let combined = first
        .checked_mul(40)
        .and_then(|v| v.checked_add(second))
        .ok_or(BuilderError::InvalidOid)?;
    let mut out = Vec::with_capacity(arcs.len() * 2);
    push_base128(&mut out, combined);
    for &arc in &arcs[2..] {
        push_base128(&mut out, arc);
    }
    Ok(out)
}

fn push_base128(out: &mut Vec<u8>, mut value: u64) {
    let mut buf = [0_u8; 10];
    let mut idx = buf.len();
    loop {
        idx -= 1;
        buf[idx] = u8::try_from(value & 0x7f).unwrap_or(0);
        value >>= 7;
        if value == 0 {
            break;
        }
    }
    for (pos, byte) in buf[idx..].iter().enumerate() {
        let is_last = idx + pos == buf.len() - 1;
        out.push(if is_last { *byte } else { *byte | 0x80 });
    }
}

pub(crate) fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 5 + value.len());
    out.push(tag);
    push_length(&mut out, value.len());
    out.extend_from_slice(value);
    out
}

fn push_length(out: &mut Vec<u8>, len: usize) {
    if len < 128 {
        out.push(u8::try_from(len).unwrap_or(0));
        return;
    }
    let bytes = len.to_be_bytes();
    let first_nonzero = bytes
        .iter()
        .position(|b| *b != 0)
        .unwrap_or(bytes.len() - 1);
    let octets = &bytes[first_nonzero..];
    out.push(0x80 | u8::try_from(octets.len()).unwrap_or(0));
    out.extend_from_slice(octets);
}

pub(crate) fn sequence(inner: &[u8]) -> Vec<u8> {
    tlv(TAG_SEQUENCE, inner)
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

pub(crate) fn boolean(value: bool) -> Vec<u8> {
    tlv(TAG_BOOLEAN, &[if value { 0xff } else { 0x00 }])
}

pub(crate) fn null() -> Vec<u8> {
    tlv(TAG_NULL, &[])
}

pub(crate) fn octet_string(bytes: &[u8]) -> Vec<u8> {
    tlv(TAG_OCTET_STRING, bytes)
}

pub(crate) fn bit_string(bytes: &[u8], unused_bits: u8) -> Vec<u8> {
    let mut payload = Vec::with_capacity(1 + bytes.len());
    payload.push(unused_bits);
    payload.extend_from_slice(bytes);
    tlv(TAG_BIT_STRING, &payload)
}

pub(crate) fn oid(oid_str: &str) -> Result<Vec<u8>, BuilderError> {
    let encoded = encode_oid_value(oid_str)?;
    Ok(tlv(TAG_OID, &encoded))
}

pub(crate) fn positive_integer(bytes: &[u8]) -> Vec<u8> {
    let trimmed = match bytes.iter().position(|b| *b != 0) {
        Some(idx) => &bytes[idx..],
        None => return tlv(TAG_INTEGER, &[0x00]),
    };
    if trimmed[0] & 0x80 != 0 {
        let mut padded = Vec::with_capacity(1 + trimmed.len());
        padded.push(0x00);
        padded.extend_from_slice(trimmed);
        tlv(TAG_INTEGER, &padded)
    } else {
        tlv(TAG_INTEGER, trimmed)
    }
}

pub(crate) fn utf8_string(value: &str) -> Vec<u8> {
    tlv(TAG_UTF8_STRING, value.as_bytes())
}

pub(crate) fn printable_string(value: &str) -> Result<Vec<u8>, BuilderError> {
    if value.is_empty()
        || !value.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b' ' | b'\''
                        | b'('
                        | b')'
                        | b'+'
                        | b','
                        | b'-'
                        | b'.'
                        | b'/'
                        | b':'
                        | b'='
                        | b'?'
                )
        })
    {
        return Err(BuilderError::InvalidDistinguishedName);
    }
    Ok(tlv(TAG_PRINTABLE_STRING, value.as_bytes()))
}

pub(crate) fn ia5_string(value: &str) -> Result<Vec<u8>, BuilderError> {
    if !value.is_ascii() {
        return Err(BuilderError::InvalidSan);
    }
    Ok(tlv(TAG_IA5_STRING, value.as_bytes()))
}

pub(crate) fn encode_time(dt: OffsetDateTime) -> Result<Vec<u8>, BuilderError> {
    let utc = dt.to_offset(time::UtcOffset::UTC);
    let year = utc.year();
    let month = month_number(utc.month());
    let day = utc.day();
    let hour = utc.hour();
    let minute = utc.minute();
    let second = utc.second();
    if (1950..=2049).contains(&year) {
        let yy = u8::try_from(year.rem_euclid(100)).map_err(|_| BuilderError::Encoding)?;
        let formatted = format!("{yy:02}{month:02}{day:02}{hour:02}{minute:02}{second:02}Z");
        Ok(tlv(TAG_UTC_TIME, formatted.as_bytes()))
    } else if (0..=9999).contains(&year) {
        let formatted = format!("{year:04}{month:02}{day:02}{hour:02}{minute:02}{second:02}Z");
        Ok(tlv(TAG_GENERALIZED_TIME, formatted.as_bytes()))
    } else {
        Err(BuilderError::Encoding)
    }
}

const fn month_number(month: Month) -> u8 {
    match month {
        Month::January => 1,
        Month::February => 2,
        Month::March => 3,
        Month::April => 4,
        Month::May => 5,
        Month::June => 6,
        Month::July => 7,
        Month::August => 8,
        Month::September => 9,
        Month::October => 10,
        Month::November => 11,
        Month::December => 12,
    }
}

/// Extracts the inner bytes (without the unused-bits byte) of the `BIT STRING`
/// inside a DER `SubjectPublicKeyInfo` structure (`SEQUENCE { alg, BIT STRING }`).
pub(crate) fn spki_bitstring_bytes(spki_der: &[u8]) -> Result<&[u8], BuilderError> {
    let outer = expect_tlv(spki_der, TAG_SEQUENCE)?;
    let rest = skip_tlv(outer)?;
    let bit_str = expect_tlv(rest, TAG_BIT_STRING)?;
    let (&unused, body) = bit_str.split_first().ok_or(BuilderError::InvalidKey)?;
    if unused != 0 || body.is_empty() {
        return Err(BuilderError::InvalidKey);
    }
    Ok(body)
}

fn read_tlv(input: &[u8]) -> Result<(u8, &[u8], &[u8]), BuilderError> {
    let (&tag, rest) = input.split_first().ok_or(BuilderError::Encoding)?;
    let (&first_len, rest) = rest.split_first().ok_or(BuilderError::Encoding)?;
    let (len, after_len) = if first_len & 0x80 == 0 {
        (usize::from(first_len), rest)
    } else {
        let count = usize::from(first_len & 0x7f);
        if count == 0 || count > std::mem::size_of::<usize>() || rest.len() < count {
            return Err(BuilderError::Encoding);
        }
        let mut len_val = 0_usize;
        for &b in &rest[..count] {
            len_val = (len_val << 8) | usize::from(b);
        }
        (len_val, &rest[count..])
    };
    if after_len.len() < len {
        return Err(BuilderError::Encoding);
    }
    let (value, trailing) = after_len.split_at(len);
    Ok((tag, value, trailing))
}

fn expect_tlv(input: &[u8], expected_tag: u8) -> Result<&[u8], BuilderError> {
    let (tag, value, trailing) = read_tlv(input)?;
    if tag != expected_tag || !trailing.is_empty() {
        return Err(BuilderError::Encoding);
    }
    Ok(value)
}

fn skip_tlv(input: &[u8]) -> Result<&[u8], BuilderError> {
    let (_, _, trailing) = read_tlv(input)?;
    Ok(trailing)
}

pub(crate) fn encode_extension(
    oid_str: &str,
    critical: bool,
    value_der: &[u8],
) -> Result<Vec<u8>, BuilderError> {
    let mut inner = Vec::new();
    inner.extend_from_slice(&oid(oid_str)?);
    if critical {
        inner.extend_from_slice(&boolean(true));
    }
    inner.extend_from_slice(&octet_string(value_der));
    Ok(sequence(&inner))
}

pub(crate) fn encode_basic_constraints(is_ca: bool, path_len: Option<u32>) -> Vec<u8> {
    let mut inner = Vec::new();
    if is_ca {
        inner.extend_from_slice(&boolean(true));
    }
    if let Some(n) = path_len {
        inner.extend_from_slice(&positive_integer(&n.to_be_bytes()));
    }
    sequence(&inner)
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
