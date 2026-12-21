//! Shared, schema-independent DER framing and primitive checks.

#[cfg(feature = "inspect")]
use time::{OffsetDateTime, UtcOffset};

pub(crate) const MAX_DEPTH: usize = 64;
#[cfg(any(feature = "inspect", feature = "ssh-x509"))]
mod key_oids {
    pub(crate) const ED25519_OID: &[u8] = b"\x2b\x65\x70";
    pub(crate) const RSA_OID: &[u8] = b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01";
    pub(crate) const EC_OID: &[u8] = b"\x2a\x86\x48\xce\x3d\x02\x01";
    pub(crate) const P256_CURVE_OID: &[u8] = b"\x2a\x86\x48\xce\x3d\x03\x01\x07";
    pub(crate) const P384_CURVE_OID: &[u8] = b"\x2b\x81\x04\x00\x22";
    pub(crate) const P521_CURVE_OID: &[u8] = b"\x2b\x81\x04\x00\x23";
}
#[cfg(any(feature = "inspect", feature = "ssh-x509"))]
pub(crate) use key_oids::*;

#[cfg(feature = "inspect")]
mod inspection_oids {
    pub(crate) const SHA256_OID: &[u8] = b"\x60\x86\x48\x01\x65\x03\x04\x02\x01";
    pub(crate) const SHA384_OID: &[u8] = b"\x60\x86\x48\x01\x65\x03\x04\x02\x02";
    pub(crate) const SHA512_OID: &[u8] = b"\x60\x86\x48\x01\x65\x03\x04\x02\x03";
    pub(crate) const BASIC_CONSTRAINTS_OID: &[u8] = b"\x55\x1d\x13";
    pub(crate) const KEY_USAGE_OID: &[u8] = b"\x55\x1d\x0f";
    pub(crate) const EKU_OID: &[u8] = b"\x55\x1d\x25";
    pub(crate) const SAN_OID: &[u8] = b"\x55\x1d\x11";
    pub(crate) const SKI_OID: &[u8] = b"\x55\x1d\x0e";
    pub(crate) const AKI_OID: &[u8] = b"\x55\x1d\x23";
    pub(crate) const AIA_OID: &[u8] = b"\x2b\x06\x01\x05\x05\x07\x01\x01";
    pub(crate) const CRL_DISTRIBUTION_POINTS_OID: &[u8] = b"\x55\x1d\x1f";
    pub(crate) const CERTIFICATE_POLICIES_OID: &[u8] = b"\x55\x1d\x20";
    #[cfg(feature = "pki")]
    pub(crate) const NAME_CONSTRAINTS_OID: &[u8] = b"\x55\x1d\x1e";
    #[cfg(feature = "pki")]
    pub(crate) const CRL_NUMBER_OID: &[u8] = b"\x55\x1d\x14";
    #[cfg(feature = "pki")]
    pub(crate) const CRL_REASON_OID: &[u8] = b"\x55\x1d\x15";
    pub(crate) const EXTENSION_REQUEST_OID: &[u8] = b"\x2a\x86\x48\x86\xf7\x0d\x01\x09\x0e";
}
#[cfg(feature = "inspect")]
pub(crate) use inspection_oids::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct DerError;

#[derive(Clone, Copy, Debug)]
pub(crate) struct DerTlv<'a> {
    pub(crate) class: u8,
    pub(crate) constructed: bool,
    pub(crate) number: u32,
    pub(crate) content: &'a [u8],
    pub(crate) encoded: &'a [u8],
}

pub(crate) const fn has_tag(tlv: DerTlv<'_>, class: u8, number: u32, constructed: bool) -> bool {
    tlv.class == class && tlv.number == number && tlv.constructed == constructed
}

#[derive(Debug)]
pub(crate) struct DerCursor<'a> {
    remaining: &'a [u8],
}

impl<'a> DerCursor<'a> {
    pub(crate) const fn new(input: &'a [u8]) -> Self {
        Self { remaining: input }
    }

    pub(crate) fn read_tlv(&mut self) -> Result<DerTlv<'a>, DerError> {
        let input = self.remaining;
        let (&first, rest) = input.split_first().ok_or(DerError)?;
        let (number, rest) = if first & 0x1f == 0x1f {
            read_high_tag(rest)?
        } else {
            (u32::from(first & 0x1f), rest)
        };
        let (length, body) = read_length(rest)?;
        let (content, trailing) = body.split_at_checked(length).ok_or(DerError)?;
        let tlv = DerTlv {
            class: first >> 6,
            constructed: first & 0x20 != 0,
            number,
            content,
            encoded: &input[..input.len() - trailing.len()],
        };
        if tlv.class == 0 {
            validate_universal(tlv)?;
        }
        self.remaining = trailing;
        Ok(tlv)
    }

    pub(crate) fn read_exact_tlv(&mut self) -> Result<DerTlv<'a>, DerError> {
        let tlv = self.read_tlv()?;
        if self.remaining.is_empty() {
            Ok(tlv)
        } else {
            Err(DerError)
        }
    }
}

// Adapter for schema parsers that already advance borrowed field slices.
#[cfg(any(feature = "inspect", feature = "ssh-x509"))]
pub(crate) fn next_tlv<'a>(input: &mut &'a [u8]) -> Result<DerTlv<'a>, ()> {
    let mut cursor = DerCursor::new(input);
    let tlv = cursor.read_tlv().map_err(|DerError| ())?;
    *input = cursor.remaining;
    Ok(tlv)
}

#[cfg(any(feature = "inspect", feature = "ssh-x509"))]
pub(crate) fn parse_algorithm_identifier(
    algorithm: DerTlv<'_>,
) -> Result<(&[u8], Option<DerTlv<'_>>), ()> {
    if !has_tag(algorithm, 0, 16, true) {
        return Err(());
    }
    let mut fields = algorithm.content;
    let oid = next_tlv(&mut fields)?;
    if !has_tag(oid, 0, 6, false) {
        return Err(());
    }
    let parameters = if fields.is_empty() {
        None
    } else {
        Some(
            DerCursor::new(fields)
                .read_exact_tlv()
                .map_err(|DerError| ())?,
        )
    };
    Ok((oid.content, parameters))
}

fn read_high_tag(input: &[u8]) -> Result<(u32, &[u8]), DerError> {
    if matches!(input.first(), None | Some(0 | 0x80)) {
        return Err(DerError);
    }
    let mut number = 0_u32;
    for (index, &byte) in input.iter().enumerate() {
        number = number.checked_mul(128).ok_or(DerError)? | u32::from(byte & 0x7f);
        if byte & 0x80 == 0 {
            return if number >= 31 {
                Ok((number, &input[index + 1..]))
            } else {
                Err(DerError)
            };
        }
    }
    Err(DerError)
}

fn read_length(input: &[u8]) -> Result<(usize, &[u8]), DerError> {
    let (&first, rest) = input.split_first().ok_or(DerError)?;
    if first < 128 {
        return Ok((usize::from(first), rest));
    }
    let count = usize::from(first & 0x7f);
    if count == 0 || count > size_of::<usize>() {
        return Err(DerError);
    }
    let (octets, body) = rest.split_at_checked(count).ok_or(DerError)?;
    let length = octets
        .iter()
        .fold(0, |acc, &byte| (acc << 8) | usize::from(byte));
    if octets[0] == 0 || length < 128 {
        return Err(DerError);
    }
    Ok((length, body))
}

fn validate_universal(tlv: DerTlv<'_>) -> Result<(), DerError> {
    let content = tlv.content;
    let valid = match tlv.number {
        0 | 15 | 37.. => false,
        8 | 11 | 16 | 17 | 29 => tlv.constructed,
        1..=7 | 9..=10 | 12..=14 | 18..=28 | 30..=36 if tlv.constructed => false,
        1 => matches!(content, [0 | 0xff]),
        2 | 10 => match content {
            [] => false,
            [0, next, ..] => next & 0x80 != 0,
            [0xff, next, ..] => next & 0x80 == 0,
            _ => true,
        },
        3 => match content {
            [0, ..] => true,
            [unused @ 1..=7, body @ ..] => body
                .last()
                .is_some_and(|last| last & ((1 << unused) - 1) == 0),
            _ => false,
        },
        5 => content.is_empty(),
        6 | 13 => {
            let mut arc_start = true;
            for &byte in content {
                if arc_start && byte == 0x80 {
                    return Err(DerError);
                }
                arc_start = byte & 0x80 == 0;
            }
            !content.is_empty() && arc_start
        }
        _ => true,
    };
    if valid { Ok(()) } else { Err(DerError) }
}

#[cfg(any(test, feature = "inspect", feature = "pem"))]
pub(crate) fn validate_der(input: &[u8]) -> Result<(), DerError> {
    validated_tlv(input).map(|_| ())
}

pub(crate) fn validated_tlv(input: &[u8]) -> Result<DerTlv<'_>, DerError> {
    let root = DerCursor::new(input).read_exact_tlv()?;
    validate_children(root, 0)?;
    Ok(root)
}

fn validate_children(tlv: DerTlv<'_>, depth: usize) -> Result<(), DerError> {
    if depth > MAX_DEPTH {
        return Err(DerError);
    }
    if tlv.constructed {
        let mut cursor = DerCursor::new(tlv.content);
        // Without a schema, apply the SET OF byte-ordering rule to tag 0x31.
        let ordered = has_tag(tlv, 0, 17, true);
        let mut previous: Option<&[u8]> = None;
        while !cursor.remaining.is_empty() {
            let child = cursor.read_tlv()?;
            if ordered {
                if previous.is_some_and(|last| last > child.encoded) {
                    return Err(DerError);
                }
                previous = Some(child.encoded);
            }
            validate_children(child, depth + 1)?;
        }
    }
    Ok(())
}

/// A canonical OID, compared and hashed by its DER content octets.
#[cfg(feature = "inspect")]
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub(crate) struct Oid(Vec<u8>);

#[cfg(feature = "inspect")]
impl Oid {
    pub(crate) fn parse(text: &str) -> Result<Self, DerError> {
        let mut arcs = text.split('.');
        let first = parse_arc(arcs.next().ok_or(DerError)?)?;
        let second = parse_arc(arcs.next().ok_or(DerError)?)?;
        if first > 2 || (first < 2 && second >= 40) {
            return Err(DerError);
        }
        let mut bytes = Vec::new();
        // The combined subidentifier can be up to u64::MAX + 80.
        write_arc(&mut bytes, u128::from(first) * 40 + u128::from(second));
        for arc in arcs {
            write_arc(&mut bytes, u128::from(parse_arc(arc)?));
        }
        Ok(Self(bytes))
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

#[cfg(feature = "inspect")]
fn parse_arc(arc: &str) -> Result<u64, DerError> {
    if arc.is_empty()
        || (arc.len() > 1 && arc.starts_with('0'))
        || !arc.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(DerError);
    }
    arc.parse().map_err(|_| DerError)
}

#[cfg(feature = "inspect")]
fn write_arc(out: &mut Vec<u8>, mut arc: u128) {
    // Every subidentifier is at most 65 bits.
    let mut octets = [0; 10];
    let mut start = octets.len() - 1;
    octets[start] = arc.to_le_bytes()[0] & 0x7f;
    arc >>= 7;
    while arc != 0 {
        start -= 1;
        octets[start] = arc.to_le_bytes()[0] | 0x80;
        arc >>= 7;
    }
    out.extend_from_slice(&octets[start..]);
}

#[cfg(any(test, feature = "inspect"))]
pub(crate) fn write_length(out: &mut Vec<u8>, len: usize) {
    let (bytes, start) = length_bytes(len);
    out.extend_from_slice(&bytes[start..]);
}

#[cfg(any(test, feature = "inspect"))]
fn length_bytes(len: usize) -> ([u8; 1 + size_of::<usize>()], usize) {
    let mut bytes = [0; 1 + size_of::<usize>()];
    let end = bytes.len() - 1;
    let octets = len.to_be_bytes();
    if len < 128 {
        bytes[end] = octets[end - 1];
        return (bytes, end);
    }
    bytes[1..].copy_from_slice(&octets);
    let start = len.leading_zeros() as usize / 8;
    bytes[start] = 0x80 | u8::try_from(end - start).expect("usize byte count fits");
    (bytes, start)
}

/// Returns the encoded size for a single-octet tag and a bounded payload.
#[cfg(feature = "pki")]
pub(crate) fn tlv_size(content_len: usize) -> usize {
    let (length, first) = length_bytes(content_len);
    1 + length.len() - first + content_len
}

#[cfg(any(test, feature = "inspect"))]
pub(crate) fn write_tlv(out: &mut Vec<u8>, tag: u8, content: &[u8]) {
    write_parts(out, tag, &[], content);
}

#[cfg(any(test, feature = "inspect"))]
fn write_parts(out: &mut Vec<u8>, tag: u8, prefix: &[u8], content: &[u8]) {
    out.push(tag);
    write_length(out, prefix.len() + content.len());
    out.extend_from_slice(prefix);
    out.extend_from_slice(content);
}

#[cfg(any(feature = "pki", all(feature = "inspect", feature = "openssh-cert")))]
pub(crate) fn write_integer_unsigned(out: &mut Vec<u8>, magnitude: &[u8]) {
    let Some(start) = magnitude.iter().position(|&byte| byte != 0) else {
        write_tlv(out, 0x02, &[0]);
        return;
    };
    let prefix: &[u8] = if magnitude[start] & 0x80 == 0 {
        &[]
    } else {
        &[0]
    };
    write_parts(out, 0x02, prefix, &magnitude[start..]);
}

#[cfg(any(feature = "pki", all(feature = "inspect", feature = "openssh-cert")))]
pub(crate) fn write_bit_string(out: &mut Vec<u8>, bytes: &[u8]) {
    write_bit_string_with_unused(out, bytes, 0);
}

#[cfg(any(feature = "pki", all(feature = "inspect", feature = "openssh-cert")))]
pub(crate) fn write_bit_string_with_unused(out: &mut Vec<u8>, bytes: &[u8], unused: u8) {
    write_parts(out, 0x03, &[unused], bytes);
}

#[cfg(feature = "inspect")]
pub(crate) fn write_oid(out: &mut Vec<u8>, oid: &[u8]) {
    write_tlv(out, 0x06, oid);
}

#[cfg(feature = "inspect")]
pub(crate) fn write_utf8_string(out: &mut Vec<u8>, value: &str) {
    write_tlv(out, 0x0c, value.as_bytes());
}

#[cfg(feature = "inspect")]
pub(crate) fn write_printable_string(out: &mut Vec<u8>, value: &str) -> Result<(), DerError> {
    if !value
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || b" '()+,-./:=?".contains(&byte))
    {
        return Err(DerError);
    }
    write_tlv(out, 0x13, value.as_bytes());
    Ok(())
}

#[cfg(feature = "inspect")]
pub(crate) fn write_ia5_string(out: &mut Vec<u8>, value: &str) -> Result<(), DerError> {
    if !value.is_ascii() {
        return Err(DerError);
    }
    write_tlv(out, 0x16, value.as_bytes());
    Ok(())
}

#[cfg(feature = "pki")]
pub(crate) fn write_octet_string(out: &mut Vec<u8>, bytes: &[u8]) {
    write_tlv(out, 0x04, bytes);
}

#[cfg(feature = "pki")]
pub(crate) fn write_octet_string_with(out: &mut Vec<u8>, content: impl FnOnce(&mut Vec<u8>)) {
    write_backpatched(out, 0x04, content);
}

#[cfg(any(test, feature = "inspect"))]
pub(crate) fn write_sequence(out: &mut Vec<u8>, fields: impl FnOnce(&mut Vec<u8>)) {
    write_backpatched(out, 0x30, fields);
}

#[cfg(feature = "pki")]
pub(crate) fn write_constructed(out: &mut Vec<u8>, tag: u8, fields: impl FnOnce(&mut Vec<u8>)) {
    write_backpatched(out, tag, fields);
}

#[cfg(any(test, feature = "inspect"))]
fn write_backpatched(out: &mut Vec<u8>, tag: u8, fields: impl FnOnce(&mut Vec<u8>)) {
    out.extend_from_slice(&[tag, 0]);
    let start = out.len();
    fields(out);
    let len = out.len() - start;
    let (bytes, first) = length_bytes(len);
    let length = &bytes[first..];
    let extra = length.len() - 1;
    if extra != 0 {
        out.resize(out.len() + extra, 0);
        out.copy_within(start..start + len, start + extra);
    }
    out[start - 1..start + extra].copy_from_slice(length);
}

#[cfg(feature = "inspect")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct TimeError;

#[cfg(feature = "inspect")]
pub(crate) fn checked_utc(dt: OffsetDateTime) -> Result<OffsetDateTime, TimeError> {
    let utc = dt.checked_to_offset(UtcOffset::UTC).ok_or(TimeError)?;
    if !(0..=9999).contains(&utc.year()) {
        return Err(TimeError);
    }
    utc.replace_nanosecond(0).map_err(|_| TimeError)
}

#[cfg(feature = "pki")]
pub(crate) fn encode_x509_time(out: &mut Vec<u8>, dt: OffsetDateTime) -> Result<(), TimeError> {
    let utc = checked_utc(dt)?;
    let year = u16::try_from(utc.year()).map_err(|_| TimeError)?;
    let mut digits = *b"00000000000000Z";
    for (pair, n) in digits[..14].as_chunks_mut::<2>().0.iter_mut().zip([
        year / 100,
        year % 100,
        u16::from(u8::from(utc.month())),
        u16::from(utc.day()),
        u16::from(utc.hour()),
        u16::from(utc.minute()),
        u16::from(utc.second()),
    ]) {
        pair[0] += (n / 10).to_le_bytes()[0];
        pair[1] += (n % 10).to_le_bytes()[0];
    }
    if (1950..=2049).contains(&year) {
        write_tlv(out, 0x17, &digits[2..]);
    } else {
        write_tlv(out, 0x18, &digits);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "pki")]
    use super::encode_x509_time;
    #[cfg(feature = "inspect")]
    use super::{BASIC_CONSTRAINTS_OID, Oid, write_oid};
    use super::{DerCursor, MAX_DEPTH, validate_der, write_sequence, write_tlv};
    #[cfg(feature = "pki")]
    use time::PlainDateTime;
    #[cfg(feature = "pki")]
    use time::macros::{datetime, offset};

    #[test]
    fn requires_minimal_headers_and_exact_consumption() {
        for invalid in [
            &[0x30, 0x80, 0, 0][..],
            &[0x04, 0x81, 0x01, 0],
            &[0x04, 0x82, 0, 0x80],
            &[0x9f, 0x1e, 0],
            &[0x9f, 0x80, 0x1f, 0],
            &[0x9f, 0x90, 0x80, 0x80, 0x80, 0x00, 0],
            &[0x9f, 0x81],
            &[0, 0],
            &[0x0f, 0],
            &[0x30, 2, 0, 0],
        ] {
            assert!(validate_der(invalid).is_err(), "{invalid:02x?}");
        }
        let input = [0x9f, 0x1f, 0, 0x05, 0];
        assert!(DerCursor::new(&input).read_exact_tlv().is_err());
        let mut cursor = DerCursor::new(&input);
        let first = cursor.read_tlv().unwrap();
        assert_eq!(first.number, 31);
        assert_eq!(first.encoded, &input[..3]);
        assert_eq!(cursor.read_exact_tlv().unwrap().number, 5);
    }

    #[test]
    fn checks_primitive_content() {
        for invalid in [
            &[1, 1, 1][..],
            &[1, 0],
            &[5, 1, 0],
            &[2, 0],
            &[2, 2, 0, 0x7f],
            &[2, 2, 0xff, 0x80],
            &[3, 0],
            &[3, 1, 1],
            &[3, 1, 8],
            &[3, 2, 1, 1],
            &[6, 0],
            &[6, 2, 0x80, 0],
            &[6, 3, 0x55, 0x80, 0],
            &[6, 1, 0x81],
        ] {
            assert!(validate_der(invalid).is_err(), "{invalid:02x?}");
        }
        for valid in [
            &[1, 1, 0xff][..],
            &[5, 0],
            &[2, 2, 0, 0x80],
            &[2, 2, 0xff, 0x7f],
            &[3, 1, 0],
            &[3, 2, 7, 0x80],
            &[6, 2, 0x81, 0],
        ] {
            assert_eq!(validate_der(valid), Ok(()));
        }
    }

    #[test]
    fn checks_set_order_and_depth() {
        let ordered = [0x31, 6, 2, 1, 1, 2, 1, 2];
        let reversed = [0x31, 6, 2, 1, 2, 2, 1, 1];
        assert_eq!(validate_der(&ordered), Ok(()));
        assert!(validate_der(&reversed).is_err());
        let mut value = vec![5, 0];
        for _ in 0..MAX_DEPTH {
            let mut outer = Vec::new();
            write_sequence(&mut outer, |out| out.extend_from_slice(&value));
            value = outer;
        }
        assert_eq!(validate_der(&value), Ok(()));
        let mut too_deep = Vec::new();
        write_tlv(&mut too_deep, 0x30, &value);
        assert!(validate_der(&too_deep).is_err());
    }

    #[test]
    fn backpatches_minimal_constructed_lengths() {
        for n in [0, 1, 125, 126, 127, 128, 253, 254, 256, 65_535, 65_536] {
            let payload = vec![0x42; n];
            let mut out = vec![0x05, 0];
            write_sequence(&mut out, |out| write_tlv(out, 0x04, &payload));
            let mut cursor = DerCursor::new(&out);
            assert_eq!(cursor.read_tlv().unwrap().encoded, [0x05, 0]);
            let sequence = cursor.read_exact_tlv().unwrap();
            assert_eq!(validate_der(sequence.encoded), Ok(()));
            let field = DerCursor::new(sequence.content).read_exact_tlv().unwrap();
            assert_eq!(field.content, payload);
        }
    }

    #[test]
    #[cfg(feature = "inspect")]
    fn canonical_text_oid_identity() {
        for invalid in [
            "2.5.29.019",
            "+1.2",
            "2.5.",
            "3.1",
            "1.40",
            "0.40",
            "1.01",
            "2.-1",
            ".1.2",
            "1..2",
            "1. 2",
            "1.٢",
            "1",
            "",
            "2.18446744073709551616",
            "1.2.18446744073709551616",
        ] {
            assert!(Oid::parse(invalid).is_err(), "{invalid}");
        }
        assert_eq!(
            Oid::parse("2.5.29.19").unwrap().as_bytes(),
            BASIC_CONSTRAINTS_OID
        );
        assert_eq!(Oid::parse("0.0").unwrap().as_bytes(), [0]);
        let largest = Oid::parse("2.18446744073709551615.18446744073709551615").unwrap();
        let mut encoded = Vec::new();
        write_oid(&mut encoded, largest.as_bytes());
        assert_eq!(validate_der(&encoded), Ok(()));
    }

    #[test]
    #[cfg(feature = "pki")]
    fn encodes_x509_time_in_utc_at_whole_second_precision() {
        for (dt, tag, expected) in [
            (datetime!(1949-12-31 23:59:59 UTC), 0x18, "19491231235959Z"),
            (
                datetime!(1950-01-01 01:00:00.987 +01:00),
                0x17,
                "500101000000Z",
            ),
            (datetime!(2049-12-31 23:59:59 UTC), 0x17, "491231235959Z"),
            (datetime!(2050-01-01 00:00:00 UTC), 0x18, "20500101000000Z"),
            (datetime!(0000-01-01 00:00:00 UTC), 0x18, "00000101000000Z"),
            (PlainDateTime::MAX.assume_utc(), 0x18, "99991231235959Z"),
        ] {
            let mut value = Vec::new();
            encode_x509_time(&mut value, dt).unwrap();
            let tlv = DerCursor::new(&value).read_exact_tlv().unwrap();
            assert_eq!(value[0], tag);
            assert_eq!(tlv.content, expected.as_bytes());
        }
        for dt in [
            PlainDateTime::MIN.assume_utc(),
            PlainDateTime::MIN.assume_offset(offset!(+1)),
            PlainDateTime::MAX.assume_offset(offset!(-1)),
        ] {
            let mut value = Vec::new();
            assert!(encode_x509_time(&mut value, dt).is_err());
            assert_eq!(value, [] as [u8; 0]);
        }
    }
}
