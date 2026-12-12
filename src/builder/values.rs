use time::{Date, Duration, Month, OffsetDateTime, Time, UtcOffset};

use super::{BuilderError, wire};
use crate::der::{DerError, DerTlv, checked_utc, has_tag};

/// Validity interval in UTC at whole-second precision.
///
/// Both endpoints are inclusive, as specified by RFC 5280 §4.1.2.5.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Validity {
    not_before: OffsetDateTime,
    not_after: OffsetDateTime,
}

impl Validity {
    /// Converts both instants to UTC and truncates fractional seconds.
    ///
    /// # Errors
    /// Rejects unrepresentable UTC instants, years outside `0..=9999`, and an end
    /// that does not follow the start after truncation.
    pub fn new(
        not_before: OffsetDateTime,
        not_after: OffsetDateTime,
    ) -> Result<Self, BuilderError> {
        let not_before = normalize(not_before)?;
        let not_after = normalize(not_after)?;
        if not_after <= not_before {
            return Err(BuilderError::EndNotAfterStart);
        }
        Ok(Self {
            not_before,
            not_after,
        })
    }

    /// Creates an interval ending `duration` after the given start.
    ///
    /// # Errors
    /// Rejects arithmetic overflow and intervals rejected by [`Self::new`].
    pub fn from_start_and_duration(
        not_before: OffsetDateTime,
        duration: Duration,
    ) -> Result<Self, BuilderError> {
        let start = not_before
            .checked_to_offset(UtcOffset::UTC)
            .ok_or(BuilderError::InvalidValidity)?;
        let end = start
            .checked_add(duration)
            .ok_or(BuilderError::InvalidValidity)?;
        Self::new(start, end)
    }

    /// Creates an interval starting at the current UTC time.
    ///
    /// # Errors
    /// Rejects overflow and any duration that does not produce a valid interval.
    pub fn from_now(duration: Duration) -> Result<Self, BuilderError> {
        Self::from_start_and_duration(OffsetDateTime::now_utc(), duration)
    }

    /// Returns the inclusive start.
    #[must_use]
    pub const fn not_before(&self) -> OffsetDateTime {
        self.not_before
    }

    /// Returns the inclusive end (`notAfter`).
    #[must_use]
    pub const fn not_after(&self) -> OffsetDateTime {
        self.not_after
    }

    /// Checks `notBefore <= at <= notAfter` without rounding `at`.
    #[must_use]
    pub fn contains(&self, at: OffsetDateTime) -> bool {
        self.not_before <= at && at <= self.not_after
    }

    pub(super) fn parse(mut fields: &[u8]) -> Result<Self, DerError> {
        let not_before = parse_time(wire::take_any(&mut fields)?)?;
        let not_after = parse_time(wire::take_any(&mut fields)?)?;
        wire::finish(fields)?;
        Self::new(not_before, not_after).map_err(|_| DerError)
    }
}

fn normalize(dt: OffsetDateTime) -> Result<OffsetDateTime, BuilderError> {
    checked_utc(dt).map_err(|_| BuilderError::InvalidValidity)
}

fn parse_time(value: DerTlv<'_>) -> Result<OffsetDateTime, DerError> {
    let octets = value.content;
    let (year, rest) = if has_tag(value, 0, 23, false) && octets.len() == 13 {
        let short = decimal(&octets[..2])?;
        (
            i32::from(short) + if short < 50 { 2000 } else { 1900 },
            &octets[2..],
        )
    } else if has_tag(value, 0, 24, false) && octets.len() == 15 {
        (
            i32::from(decimal(&octets[..2])?) * 100 + i32::from(decimal(&octets[2..4])?),
            &octets[4..],
        )
    } else {
        return Err(DerError);
    };
    if rest[10] != b'Z' {
        return Err(DerError);
    }
    let month = Month::try_from(decimal(&rest[..2])?).map_err(|_| DerError)?;
    let date =
        Date::from_calendar_date(year, month, decimal(&rest[2..4])?).map_err(|_| DerError)?;
    let time = Time::from_hms(
        decimal(&rest[4..6])?,
        decimal(&rest[6..8])?,
        decimal(&rest[8..10])?,
    )
    .map_err(|_| DerError)?;
    Ok(date.with_time(time).assume_utc())
}

fn decimal(pair: &[u8]) -> Result<u8, DerError> {
    match pair {
        [a @ b'0'..=b'9', b @ b'0'..=b'9'] => Ok((a - b'0') * 10 + (b - b'0')),
        _ => Err(DerError),
    }
}

/// Positive X.509 serial number whose DER INTEGER content fits in 20 octets.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SerialNumber(Vec<u8>);

impl SerialNumber {
    /// Samples a nonzero 127-bit serial from the operating system.
    ///
    /// The issuing application remains responsible for issuer-local uniqueness.
    ///
    /// # Errors
    /// Returns [`BuilderError::Entropy`] if randomness fails or sampling is exhausted.
    #[cfg(feature = "pki")]
    pub fn random() -> Result<Self, BuilderError> {
        for _ in 0..128 {
            let mut bytes = [0; 16];
            getrandom::fill(&mut bytes).map_err(|_| BuilderError::Entropy)?;
            bytes[0] &= 0x7f;
            if let Ok(serial) = Self::from_be_bytes(&bytes) {
                return Ok(serial);
            }
        }
        Err(BuilderError::Entropy)
    }

    /// Creates a serial from a positive integer.
    ///
    /// # Errors
    /// Rejects zero.
    pub fn from_u64(value: u64) -> Result<Self, BuilderError> {
        Self::from_be_bytes(&value.to_be_bytes())
    }

    /// Creates a serial from an unsigned big-endian magnitude, removing leading zeros.
    ///
    /// # Errors
    /// Rejects zero or a value requiring more than 20 DER content octets including sign padding.
    pub fn from_be_bytes(bytes: &[u8]) -> Result<Self, BuilderError> {
        let start = bytes
            .iter()
            .position(|&byte| byte != 0)
            .ok_or(BuilderError::InvalidSerial)?;
        let bytes = &bytes[start..];
        if bytes.len() + usize::from(bytes[0] & 0x80 != 0) > 20 {
            return Err(BuilderError::InvalidSerial);
        }
        Ok(Self(bytes.to_vec()))
    }

    /// Returns the normalized magnitude, without DER sign padding.
    #[must_use]
    pub fn as_be_bytes(&self) -> &[u8] {
        &self.0
    }
}
