//! Shared schema helpers for the builder's DER readers and writers.

use std::{fmt::Write as _, ops::Range};

use super::{BuilderError, SignatureScheme, mldsa::Variant};
use crate::der::{
    DerCursor, DerError, DerTlv, has_tag, next_tlv, parse_algorithm_identifier, validated_tlv,
};
#[cfg(feature = "pki")]
use crate::der::{write_bit_string, write_sequence};

pub(super) const MAX_DOCUMENT_BYTES: usize = 1024 * 1024;

#[cfg(feature = "pki")]
pub(super) fn check_output_budget(
    sizes: impl IntoIterator<Item = usize>,
) -> Result<usize, BuilderError> {
    sizes.into_iter().try_fold(0_usize, |size, next| {
        size.checked_add(next)
            .filter(|&total| total <= MAX_DOCUMENT_BYTES)
            .ok_or(BuilderError::LimitExceeded)
    })
}

#[cfg(feature = "pki")]
pub(super) fn check_signed_budget(
    body: &[u8],
    algorithm: &[u8],
    max_signature_bytes: usize,
) -> Result<(), BuilderError> {
    let signature_size = crate::der::tlv_size(max_signature_bytes + 1); // unused-bits octet
    let content = check_output_budget([body.len(), algorithm.len(), signature_size])?;
    check_output_budget([crate::der::tlv_size(content)]).map(|_| ())
}

pub(super) fn charge_object(remaining: &mut usize) -> Result<(), DerError> {
    *remaining = remaining.checked_sub(1).ok_or(DerError)?;
    Ok(())
}

pub(super) fn document(input: &[u8]) -> Result<DerTlv<'_>, DerError> {
    if input.len() > MAX_DOCUMENT_BYTES {
        return Err(DerError);
    }
    let value = validated_tlv(input)?;
    require(value, 0, 16, true)?;
    Ok(value)
}

pub(super) fn require(
    value: DerTlv<'_>,
    class: u8,
    number: u32,
    constructed: bool,
) -> Result<(), DerError> {
    if !has_tag(value, class, number, constructed) {
        return Err(DerError);
    }
    Ok(())
}

pub(super) fn take_any<'a>(fields: &mut &'a [u8]) -> Result<DerTlv<'a>, DerError> {
    next_tlv(fields).map_err(|()| DerError)
}

pub(super) fn take<'a>(
    fields: &mut &'a [u8],
    class: u8,
    number: u32,
    constructed: bool,
) -> Result<DerTlv<'a>, DerError> {
    let value = take_any(fields)?;
    require(value, class, number, constructed)?;
    Ok(value)
}

pub(super) fn finish(fields: &[u8]) -> Result<(), DerError> {
    if fields.is_empty() {
        Ok(())
    } else {
        Err(DerError)
    }
}

pub(super) fn seq<'a>(fields: &mut &'a [u8]) -> Result<DerTlv<'a>, DerError> {
    take(fields, 0, 16, true)
}

pub(super) fn unwrapped(bytes: &[u8], number: u32, constructed: bool) -> Result<&[u8], DerError> {
    let tlv = DerCursor::new(bytes).read_exact_tlv()?;
    require(tlv, 0, number, constructed)?;
    Ok(tlv.content)
}

pub(super) fn magnitude(integer: DerTlv<'_>) -> Result<&[u8], DerError> {
    require(integer, 0, 2, false)?;
    match integer.content {
        [0, rest @ ..] => Ok(rest),
        [first, ..] if first & 0x80 == 0 => Ok(integer.content),
        _ => Err(DerError),
    }
}

pub(super) fn bit_bytes(bits: DerTlv<'_>) -> Result<&[u8], DerError> {
    require(bits, 0, 3, false)?;
    match bits.content {
        [0, bytes @ ..] if !bytes.is_empty() => Ok(bytes),
        _ => Err(DerError),
    }
}

pub(super) struct Spki<'a> {
    pub(super) oid: &'a [u8],
    pub(super) params: Option<DerTlv<'a>>,
    pub(super) bits: DerTlv<'a>,
    pub(super) mldsa: Option<Variant>,
}

pub(super) fn parse_spki(mut fields: &[u8]) -> Result<Spki<'_>, DerError> {
    let (oid, params) = parse_algorithm_identifier(seq(&mut fields)?).map_err(|()| DerError)?;
    let bits = take(&mut fields, 0, 3, false)?;
    finish(fields)?;
    let mldsa = Variant::from_oid(oid);
    if let Some(variant) = mldsa
        && (params.is_some() || bit_bytes(bits)?.len() != variant.public_key_len())
    {
        return Err(DerError);
    }
    Ok(Spki {
        oid,
        params,
        bits,
        mldsa,
    })
}

pub(super) fn oid(text: &str) -> Result<crate::der::Oid, BuilderError> {
    crate::der::Oid::parse(text).map_err(|_| BuilderError::InvalidOid)
}

// Match the arc range supported by `Oid::parse`. The first two arcs share a
// subidentifier, so it may exceed u64::MAX by up to 80.
pub(super) fn oid_text(bytes: &[u8]) -> Result<String, DerError> {
    let mut text = String::new();
    let mut value = 0_u128;
    let mut at_arc_start = true;
    for &byte in bytes {
        if at_arc_start && byte == 0x80 {
            return Err(DerError);
        }
        value = value.checked_mul(128).ok_or(DerError)? + u128::from(byte & 0x7f);
        if value > u128::from(u64::MAX) + 80 {
            return Err(DerError);
        }
        at_arc_start = byte & 0x80 == 0;
        if at_arc_start {
            if text.is_empty() {
                let first = (value / 40).min(2);
                let second = u64::try_from(value - first * 40).map_err(|_| DerError)?;
                write!(text, "{first}.{second}").map_err(|_| DerError)?;
            } else {
                let arc = u64::try_from(value).map_err(|_| DerError)?;
                write!(text, ".{arc}").map_err(|_| DerError)?;
            }
            value = 0;
        }
    }
    if bytes.is_empty() || !at_arc_start {
        return Err(DerError);
    }
    Ok(text)
}

// Each field is a subslice of the same validated document. Ranges keep the owning types
// movable and let them borrow the original signed bytes without a self-reference.
pub(super) fn range(der: &[u8], field: &[u8]) -> Range<usize> {
    let start = field.as_ptr().addr() - der.as_ptr().addr();
    start..start + field.len()
}

#[cfg(feature = "pki")]
pub(super) fn signed_sequence(body: &[u8], alg: &[u8], signature: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + alg.len() + signature.len() + 12);
    write_sequence(&mut out, |out| {
        out.extend_from_slice(body);
        out.extend_from_slice(alg);
        write_bit_string(out, signature);
    });
    out
}

pub(super) struct Signed<'a> {
    pub(super) body: DerTlv<'a>,
    pub(super) algorithm: DerTlv<'a>,
    pub(super) signature_oid: &'a [u8],
    pub(super) scheme: Option<SignatureScheme>,
    pub(super) signature: &'a [u8],
}

pub(super) fn parse_signed(der: &[u8]) -> Result<Signed<'_>, DerError> {
    let mut fields = document(der)?.content;
    let body = seq(&mut fields)?;
    let algorithm = seq(&mut fields)?;
    let (signature_oid, scheme) = SignatureScheme::inspect(algorithm)?;
    let signature = bit_bytes(take_any(&mut fields)?)?;
    finish(fields)?;
    Ok(Signed {
        body,
        algorithm,
        signature_oid,
        scheme,
        signature,
    })
}
