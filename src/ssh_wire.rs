//! The RFC 4251 primitives used by OpenSSH certificate parsing.
//!
//! This is the small reader and writer the certificate module needs. The SSH
//! crate keeps the full packet codec.

use std::fmt;

/// A wire-format failure that contains no certificate bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum WireError {
    /// The input ended before a complete value could be read.
    Truncated,
    /// A length exceeded the one-megabyte safety cap.
    LimitExceeded,
    /// An mpint did not use the minimal signed wire encoding.
    InvalidMpint,
    /// A positive mpint was required, but the value was zero or negative.
    NonPositiveMpint,
}

impl fmt::Display for WireError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Truncated => "SSH input is truncated",
            Self::LimitExceeded => "SSH value exceeds the configured limit",
            Self::InvalidMpint => "SSH mpint is invalid",
            Self::NonPositiveMpint => "SSH mpint must be positive",
        })
    }
}

impl std::error::Error for WireError {}

const STRING_LIMIT: usize = 1_048_576;

pub(crate) struct Reader<'a> {
    input: &'a [u8],
    position: usize,
}

impl<'a> Reader<'a> {
    pub(crate) const fn new(input: &'a [u8]) -> Self {
        Self { input, position: 0 }
    }

    pub(crate) const fn position(&self) -> usize {
        self.position
    }

    pub(crate) const fn is_empty(&self) -> bool {
        self.position >= self.input.len()
    }

    pub(crate) fn read_uint32(&mut self) -> Result<u32, WireError> {
        let bytes: [u8; 4] = self.take(4)?.try_into().map_err(|_| WireError::Truncated)?;
        Ok(u32::from_be_bytes(bytes))
    }

    pub(crate) fn read_uint64(&mut self) -> Result<u64, WireError> {
        let bytes: [u8; 8] = self.take(8)?.try_into().map_err(|_| WireError::Truncated)?;
        Ok(u64::from_be_bytes(bytes))
    }

    pub(crate) fn read_string(&mut self) -> Result<&'a [u8], WireError> {
        let length = self.read_uint32()?;
        let length = usize::try_from(length).map_err(|_| WireError::LimitExceeded)?;
        if length > STRING_LIMIT {
            return Err(WireError::LimitExceeded);
        }
        self.take(length)
    }

    pub(crate) fn read_string_bytes(&mut self) -> Result<Vec<u8>, WireError> {
        Ok(self.read_string()?.to_vec())
    }

    pub(crate) fn read_mpint(&mut self) -> Result<&'a [u8], WireError> {
        let value = self.read_string()?;
        validate_mpint(value)?;
        Ok(value)
    }

    pub(crate) fn read_positive_mpint_magnitude(&mut self) -> Result<&'a [u8], WireError> {
        positive_magnitude(self.read_mpint()?)
    }

    fn take(&mut self, length: usize) -> Result<&'a [u8], WireError> {
        let end = self
            .position
            .checked_add(length)
            .ok_or(WireError::Truncated)?;
        let bytes = self
            .input
            .get(self.position..end)
            .ok_or(WireError::Truncated)?;
        self.position = end;
        Ok(bytes)
    }
}

pub(crate) struct Writer {
    bytes: Vec<u8>,
}

impl Writer {
    pub(crate) const fn new() -> Self {
        Self { bytes: Vec::new() }
    }

    pub(crate) fn write_string(&mut self, value: impl AsRef<[u8]>) -> Result<(), WireError> {
        let bytes = value.as_ref();
        if bytes.len() > STRING_LIMIT {
            return Err(WireError::LimitExceeded);
        }
        let length = u32::try_from(bytes.len()).map_err(|_| WireError::LimitExceeded)?;
        self.bytes.extend_from_slice(&length.to_be_bytes());
        self.bytes.extend_from_slice(bytes);
        Ok(())
    }

    pub(crate) fn write_positive_mpint(&mut self, value: &[u8]) -> Result<(), WireError> {
        write_positive_mpint(&mut self.bytes, value)
    }

    pub(crate) fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }
}

pub(crate) fn write_positive_mpint(out: &mut Vec<u8>, magnitude: &[u8]) -> Result<(), WireError> {
    let first = magnitude
        .iter()
        .position(|&byte| byte != 0)
        .ok_or(WireError::NonPositiveMpint)?;
    let magnitude = &magnitude[first..];
    if magnitude[0] & 0x80 != 0 {
        write_mpint_parts(out, true, magnitude)
    } else {
        write_mpint(out, magnitude)
    }
}

fn write_mpint(out: &mut Vec<u8>, mut signed: &[u8]) -> Result<(), WireError> {
    while let [first, next, ..] = signed {
        if (*first == 0 && next & 0x80 == 0) || (*first == 0xff && next & 0x80 != 0) {
            signed = &signed[1..];
        } else {
            break;
        }
    }
    if signed == [0] {
        signed = &[];
    }
    write_mpint_parts(out, false, signed)
}

fn write_mpint_parts(out: &mut Vec<u8>, pad: bool, magnitude: &[u8]) -> Result<(), WireError> {
    let len = magnitude.len() + usize::from(pad);
    if len > STRING_LIMIT {
        return Err(WireError::LimitExceeded);
    }
    let len = u32::try_from(len).map_err(|_| WireError::LimitExceeded)?;
    out.extend_from_slice(&len.to_be_bytes());
    if pad {
        out.push(0);
    }
    out.extend_from_slice(magnitude);
    Ok(())
}

pub(crate) fn positive_mpint_magnitude(encoded: &[u8]) -> Result<&[u8], WireError> {
    validate_mpint(encoded)?;
    positive_magnitude(encoded)
}

// Only called with an already validated signed encoding.
fn positive_magnitude(encoded: &[u8]) -> Result<&[u8], WireError> {
    match encoded {
        [0, magnitude @ ..] => Ok(magnitude),
        [first, ..] if first & 0x80 == 0 => Ok(encoded),
        _ => Err(WireError::NonPositiveMpint),
    }
}

fn validate_mpint(value: &[u8]) -> Result<(), WireError> {
    match value {
        [0] => Err(WireError::InvalidMpint),
        [0, next, ..] if next & 0x80 == 0 => Err(WireError::InvalidMpint),
        [0xff, next, ..] if next & 0x80 != 0 => Err(WireError::InvalidMpint),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::{Reader, WireError, Writer, write_mpint, write_positive_mpint};

    #[test]
    fn enforces_canonical_signed_and_positive_mpints() {
        let mut writer = Writer::new();
        writer.write_string([]).unwrap();
        writer.write_string([0]).unwrap();
        writer.write_string([0x80]).unwrap();
        writer.write_string([0, 0x7f]).unwrap();
        writer.write_string([0, 0x80]).unwrap();
        writer.write_string([0x7f]).unwrap();
        let wire = writer.into_bytes();
        let mut reader = Reader::new(&wire);
        assert_eq!(reader.read_mpint(), Ok(&[][..]));
        assert_eq!(reader.read_mpint(), Err(WireError::InvalidMpint));
        assert_eq!(reader.read_mpint(), Ok(&[0x80][..]));
        assert_eq!(reader.read_mpint(), Err(WireError::InvalidMpint));

        let mut reader = Reader::new(&wire);
        for error in [
            WireError::NonPositiveMpint,
            WireError::InvalidMpint,
            WireError::NonPositiveMpint,
            WireError::InvalidMpint,
        ] {
            assert_eq!(reader.read_positive_mpint_magnitude(), Err(error));
        }
        assert_eq!(reader.read_positive_mpint_magnitude(), Ok(&[0x80][..]));
        assert_eq!(reader.read_positive_mpint_magnitude(), Ok(&[0x7f][..]));
        assert!(reader.is_empty());
    }

    #[test]
    fn writes_zero_as_empty_and_pads_only_high_bit_magnitudes() {
        for zero in [&[][..], &[0], &[0, 0]] {
            let mut wire = Vec::new();
            write_mpint(&mut wire, zero).unwrap();
            assert_eq!(wire, [0, 0, 0, 0]);
            assert_eq!(
                write_positive_mpint(&mut wire, zero),
                Err(WireError::NonPositiveMpint)
            );
            assert_eq!(wire, [0, 0, 0, 0]);
        }
        let mut wire = Vec::new();
        write_positive_mpint(&mut wire, &[0, 0, 0x80]).unwrap();
        write_positive_mpint(&mut wire, &[0, 0x7f]).unwrap();
        assert_eq!(wire, [0, 0, 0, 2, 0, 0x80, 0, 0, 0, 1, 0x7f]);
    }
}
