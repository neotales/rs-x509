//! Bounded PEM framing for single blocks and certificate bundles.
//!
//! Labels match exactly. LF and CRLF are accepted, and only ASCII whitespace
//! may surround blocks or separate base64 characters. Only the DER decode
//! variants check the binary payload's structure.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use zeroize::Zeroizing;

/// Largest decoded payload accepted per block.
pub const MAXIMUM_DECODED_LENGTH: usize = 1024 * 1024;
/// Largest number of blocks in a bundle.
pub const MAXIMUM_BUNDLE_BLOCKS: usize = 64;
/// Largest total decoded payload across a bundle.
pub const MAXIMUM_BUNDLE_DECODED_LENGTH: usize = 4 * 1024 * 1024;

const MAX_ENCODED_LENGTH: usize = MAXIMUM_DECODED_LENGTH.div_ceil(3) * 4;
const MAX_RAW_LENGTH: usize = 2 * MAX_ENCODED_LENGTH;
const MAX_RAW_BUNDLE_LENGTH: usize =
    2 * (MAXIMUM_BUNDLE_DECODED_LENGTH.div_ceil(3) * 4 + MAXIMUM_BUNDLE_BLOCKS * 4);
const BEGIN: &str = "-----BEGIN ";
const END: &str = "-----END ";
const BOUNDARY: &str = "-----";

/// PEM encode or decode failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum PemError {
    /// The requested label does not follow RFC 7468 label syntax.
    Label,
    /// A block's label does not match the requested label.
    LabelMismatch,
    /// A boundary is malformed or there is unexpected text or an extra block.
    Framing,
    /// The base64 payload is invalid.
    Base64,
    /// A block has no payload or exceeds a decoded or raw input limit.
    Length,
    /// The bundle is empty or exceeds its block count or size limit.
    BundleLimit,
    /// The bytes are not one structurally valid DER value.
    Der,
}

impl std::fmt::Display for PemError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Label => "requested PEM label does not follow RFC 7468 syntax",
            Self::LabelMismatch => "PEM boundary label does not match the requested label",
            Self::Framing => "invalid PEM boundaries or unexpected data outside a block",
            Self::Base64 => "PEM payload is not valid base64",
            Self::Length => "PEM payload must decode to 1 byte through 1 MiB and fit the raw size limit",
            Self::BundleLimit => "PEM bundle must contain 1 to 64 blocks and fit the 4 MiB decoded and raw size limits",
            Self::Der => "payload must contain exactly one structurally valid DER value",
        })
    }
}

impl std::error::Error for PemError {}

/// Encodes one binary payload with `label`. Does not validate DER.
///
/// Use [`encode_zeroizing`] for private material.
///
/// # Errors
/// Returns [`PemError`] for an invalid label, payload length, or raw size.
pub fn encode(label: &str, der: &[u8]) -> Result<String, PemError> {
    encode_zeroizing(label, der).map(|mut pem| std::mem::take(&mut *pem))
}

/// Encodes one binary payload into a string that is wiped on drop.
///
/// # Errors
/// Returns [`PemError`] for an invalid label, payload length, or raw size.
pub fn encode_zeroizing(label: &str, der: &[u8]) -> Result<Zeroizing<String>, PemError> {
    validate_label(label)?;
    let size = block_size(label, der.len())?;
    let mut out = Zeroizing::new(String::with_capacity(size));
    append_block(&mut out, label, der)?;
    Ok(out)
}

/// Encodes a nonempty bundle of payloads with the same label. Does not validate DER.
///
/// # Errors
/// Returns [`PemError`] for an invalid label or if a block or the bundle exceeds its limits.
pub fn encode_bundle<'a>(
    label: &str,
    ders: impl IntoIterator<Item = &'a [u8]>,
) -> Result<String, PemError> {
    validate_label(label)?;
    let mut blocks = [&[][..]; MAXIMUM_BUNDLE_BLOCKS];
    let (mut count, mut size, mut total) = (0, 0, 0);
    for der in ders {
        *blocks.get_mut(count).ok_or(PemError::BundleLimit)? = der;
        size += block_size(label, der.len())?;
        total += der.len();
        if size > MAX_RAW_BUNDLE_LENGTH || total > MAXIMUM_BUNDLE_DECODED_LENGTH {
            return Err(PemError::BundleLimit);
        }
        count += 1;
    }
    if count == 0 {
        return Err(PemError::BundleLimit);
    }
    let mut out = Zeroizing::new(String::with_capacity(size));
    for der in &blocks[..count] {
        append_block(&mut out, label, der)?;
    }
    Ok(std::mem::take(&mut *out))
}

fn block_size(label: &str, decoded: usize) -> Result<usize, PemError> {
    validate_length(decoded)?;
    let base64 = decoded.div_ceil(3) * 4;
    let overhead = BEGIN.len() + END.len() + 2 * (BOUNDARY.len() + 1);
    let size = label
        .len()
        .checked_mul(2)
        .and_then(|labels| labels.checked_add(overhead + base64 + base64.div_ceil(64)))
        .filter(|&size| size <= MAX_RAW_LENGTH)
        .ok_or(PemError::Length)?;
    Ok(size)
}

fn append_block(out: &mut String, label: &str, der: &[u8]) -> Result<(), PemError> {
    out.push_str(BEGIN);
    out.push_str(label);
    out.push_str(BOUNDARY);
    out.push('\n');
    let mut line = Zeroizing::new([0; 64]);
    for chunk in der.chunks(48) {
        let written = STANDARD
            .encode_slice(chunk, &mut line[..])
            .map_err(|_| PemError::Base64)?;
        out.push_str(str::from_utf8(&line[..written]).map_err(|_| PemError::Base64)?);
        out.push('\n');
    }
    out.push_str(END);
    out.push_str(label);
    out.push_str(BOUNDARY);
    out.push('\n');
    Ok(())
}

/// Decodes exactly one PEM block with `expected_label`. Does not validate DER.
///
/// # Errors
/// Returns [`PemError`] when the framing, label, base64, or size check fails.
pub fn decode(pem: &str, expected_label: &str) -> Result<Vec<u8>, PemError> {
    decode_zeroizing(pem, expected_label).map(|mut der| std::mem::take(&mut *der))
}

pub(crate) fn decode_zeroizing(pem: &str, label: &str) -> Result<Zeroizing<Vec<u8>>, PemError> {
    if pem.len() > MAX_RAW_LENGTH {
        return Err(PemError::Length);
    }
    validate_label(label)?;
    let (block, rest) = scan_block(trim_start(pem), label)?;
    if !trim_start(rest).is_empty() {
        return Err(PemError::Framing);
    }
    block.decode()
}

/// Decodes one PEM block and requires its payload to be one structural DER value.
///
/// # Errors
/// Returns [`PemError`] from [`decode`], or [`PemError::Der`] for malformed DER.
pub fn decode_der(pem: &str, expected_label: &str) -> Result<Vec<u8>, PemError> {
    decode_der_zeroizing(pem, expected_label).map(|mut der| std::mem::take(&mut *der))
}

pub(crate) fn decode_der_zeroizing(
    pem: &str,
    expected_label: &str,
) -> Result<Zeroizing<Vec<u8>>, PemError> {
    let der = decode_zeroizing(pem, expected_label)?;
    validate_der(&der)?;
    Ok(der)
}

/// Decodes a nonempty bundle of consecutively framed blocks with the same label.
///
/// # Errors
/// Returns [`PemError`] for invalid blocks or if the bundle exceeds its limits.
pub fn decode_bundle(pem: &str, expected_label: &str) -> Result<Vec<Vec<u8>>, PemError> {
    decode_blocks(pem, expected_label, |_| Ok(()))
}

/// Decodes a bundle and requires each payload to be one structural DER value.
///
/// # Errors
/// Returns [`PemError`] from [`decode_bundle`], or [`PemError::Der`] for malformed DER.
pub fn decode_der_bundle(pem: &str, expected_label: &str) -> Result<Vec<Vec<u8>>, PemError> {
    decode_blocks(pem, expected_label, validate_der)
}

fn decode_blocks(
    pem: &str,
    label: &str,
    validate: impl Fn(&[u8]) -> Result<(), PemError>,
) -> Result<Vec<Vec<u8>>, PemError> {
    if pem.len() > MAX_RAW_BUNDLE_LENGTH {
        return Err(PemError::BundleLimit);
    }
    validate_label(label)?;
    let mut blocks = [None; MAXIMUM_BUNDLE_BLOCKS];
    let (mut count, mut total) = (0, 0);
    let mut rest = trim_start(pem);
    while !rest.is_empty() {
        let slot = blocks.get_mut(count).ok_or(PemError::BundleLimit)?;
        let (block, trailing) = scan_block(rest, label)?;
        total += block.decoded_len;
        if total > MAXIMUM_BUNDLE_DECODED_LENGTH {
            return Err(PemError::BundleLimit);
        }
        *slot = Some(block);
        count += 1;
        rest = trim_start(trailing);
    }
    if count == 0 {
        return Err(PemError::BundleLimit);
    }
    let mut out = Zeroizing::new(Vec::with_capacity(count));
    for block in blocks.into_iter().flatten() {
        let mut der = block.decode()?;
        validate(&der)?;
        out.push(std::mem::take(&mut *der));
    }
    Ok(std::mem::take(&mut *out))
}

/// Checks that `der` is one bounded, structurally valid DER value.
///
/// This does not validate an ASN.1 schema, certificate signature, or trust.
///
/// # Errors
/// Returns [`PemError::Length`] or [`PemError::Der`].
pub fn validate_der(der: &[u8]) -> Result<(), PemError> {
    validate_length(der.len())?;
    crate::der::validate_der(der).map_err(|_| PemError::Der)
}

fn validate_label(label: &str) -> Result<(), PemError> {
    let mut needs_character = true;
    for byte in label.bytes() {
        match byte {
            b' ' | b'-' if !needs_character => needs_character = true,
            b'!'..=b'~' if byte != b'-' => needs_character = false,
            _ => return Err(PemError::Label),
        }
    }
    if needs_character {
        Err(PemError::Label)
    } else {
        Ok(())
    }
}

fn validate_length(len: usize) -> Result<(), PemError> {
    if (1..=MAXIMUM_DECODED_LENGTH).contains(&len) {
        Ok(())
    } else {
        Err(PemError::Length)
    }
}

fn whitespace(ch: char) -> bool {
    matches!(ch, '\t'..='\r' | ' ')
}

fn trim_start(input: &str) -> &str {
    input.trim_start_matches(whitespace)
}

fn trim_end(input: &str) -> &str {
    input.trim_end_matches(whitespace)
}

fn check_boundary(line: &str, prefix: &str, label: &str) -> Result<(), PemError> {
    let actual = line
        .strip_prefix(prefix)
        .and_then(|tail| tail.strip_suffix(BOUNDARY))
        .ok_or(PemError::Framing)?;
    if actual != label {
        validate_label(actual).map_err(|_| PemError::Framing)?;
        return Err(PemError::LabelMismatch);
    }
    Ok(())
}

#[derive(Clone, Copy, Debug)]
struct Block<'a> {
    body: &'a str,
    encoded_len: usize,
    decoded_len: usize,
}

fn scan_block<'a>(input: &'a str, label: &str) -> Result<(Block<'a>, &'a str), PemError> {
    let (header, body) = input.split_once('\n').ok_or(PemError::Framing)?;
    check_boundary(header.strip_suffix('\r').unwrap_or(header), BEGIN, label)?;
    let mut consumed = header.len() + 1;
    let mut encoded_len = 0_usize;
    let mut padding = 0;
    for line in body.split_inclusive('\n') {
        consumed += line.len();
        if consumed > MAX_RAW_LENGTH {
            return Err(PemError::Length);
        }
        if line.starts_with("-----") {
            check_boundary(trim_end(line), END, label)?;
            if !encoded_len.is_multiple_of(4) || padding > 2 {
                return Err(PemError::Base64);
            }
            let decoded_len = encoded_len / 4 * 3 - padding;
            validate_length(decoded_len)?;
            let raw = &body[..consumed - header.len() - 1 - line.len()];
            let block = Block {
                body: trim_end(trim_start(raw)),
                encoded_len,
                decoded_len,
            };
            return Ok((block, &input[consumed..]));
        }
        for byte in line.bytes().filter(|&byte| !whitespace(char::from(byte))) {
            match byte {
                b'=' => padding += 1,
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'+' | b'/' if padding == 0 => {}
                _ => return Err(PemError::Base64),
            }
            encoded_len += 1;
            if encoded_len > MAX_ENCODED_LENGTH {
                return Err(PemError::Length);
            }
        }
    }
    Err(PemError::Framing)
}

impl Block<'_> {
    fn decode(self) -> Result<Zeroizing<Vec<u8>>, PemError> {
        let mut decoded = Zeroizing::new(vec![0; self.decoded_len]);
        if self.body.len() == self.encoded_len {
            let written = STANDARD
                .decode_slice(self.body.as_bytes(), &mut decoded)
                .map_err(|_| PemError::Base64)?;
            debug_assert_eq!(written, self.decoded_len);
            return Ok(decoded);
        }

        // Stream directly into the final buffer with zero intermediate heap allocation.
        let mut out_pos = 0_usize;
        let mut chunk = Zeroizing::new([0_u8; 64]);
        let mut chunk_len = 0_usize;

        for line in self.body.split('\n') {
            let trimmed = line.strip_suffix('\r').unwrap_or(line);
            if chunk_len == 0
                && !trimmed.is_empty()
                && trimmed.len().is_multiple_of(4)
                && !trimmed.bytes().any(|b| whitespace(char::from(b)))
            {
                let written = STANDARD
                    .decode_slice(trimmed.as_bytes(), &mut decoded[out_pos..])
                    .map_err(|_| PemError::Base64)?;
                out_pos += written;
                continue;
            }
            for byte in trimmed.bytes() {
                if whitespace(char::from(byte)) {
                    continue;
                }
                chunk[chunk_len] = byte;
                chunk_len += 1;
                if chunk_len == chunk.len() {
                    let written = STANDARD
                        .decode_slice(&chunk[..], &mut decoded[out_pos..])
                        .map_err(|_| PemError::Base64)?;
                    out_pos += written;
                    chunk_len = 0;
                }
            }
        }
        if chunk_len > 0 {
            let written = STANDARD
                .decode_slice(&chunk[..chunk_len], &mut decoded[out_pos..])
                .map_err(|_| PemError::Base64)?;
            out_pos += written;
        }
        debug_assert_eq!(out_pos, self.decoded_len);
        Ok(decoded)
    }
}
