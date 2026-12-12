use super::{BuilderError, wire};
#[cfg(feature = "pki")]
use crate::der::write_constructed;
use crate::der::{
    DerError, DerTlv, has_tag, write_ia5_string, write_oid, write_printable_string, write_sequence,
    write_utf8_string,
};

const CN: &str = "2.5.4.3";
const COUNTRY: &str = "2.5.4.6";
const LOCALITY: &str = "2.5.4.7";
const STATE: &str = "2.5.4.8";
const ORG: &str = "2.5.4.10";
const OU: &str = "2.5.4.11";
const SERIAL: &str = "2.5.4.5";
const DC: &str = "0.9.2342.19200300.100.1.25";
const MAX_DN_RDNS: usize = 64;
const MAX_DN_ATTRS: usize = 64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Encoding {
    Utf8,
    Printable,
    Ia5,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Attribute {
    oid: String,
    value: String,
    encoding: Encoding,
}

/// An X.500 distinguished name with ordered relative distinguished names (RDNs).
///
/// The convenience setters append single-attribute RDNs. Inspection retains
/// multi-attribute RDN grouping for supported textual attribute types.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DistinguishedName {
    rdns: Vec<Vec<Attribute>>,
}

impl DistinguishedName {
    /// Creates an empty name.
    #[must_use]
    pub const fn new() -> Self {
        Self { rdns: Vec::new() }
    }

    /// Parses comma-separated single-attribute RDNs in wire order, not full RFC 4514 syntax.
    ///
    /// Supports `CN`, `O`, `OU`, `C`, `ST`, `L`, `DC`, `SERIALNUMBER`, and decimal OIDs.
    /// Escape commas and backslashes with a backslash.
    ///
    /// # Errors
    /// Rejects empty or malformed fields, unsupported values, and noncanonical OIDs.
    pub fn parse(input: &str) -> Result<Self, BuilderError> {
        if input.len() > wire::MAX_DOCUMENT_BYTES {
            return Err(BuilderError::LimitExceeded);
        }
        let mut dn = Self::new();
        let mut part = String::new();
        let mut escaped = false;
        for ch in input.chars() {
            if escaped {
                part.push(ch);
                escaped = false;
            } else {
                match ch {
                    '\\' => escaped = true,
                    ',' => {
                        dn.push_part(&part)?;
                        part.clear();
                    }
                    _ => part.push(ch),
                }
            }
        }
        if escaped {
            return Err(BuilderError::InvalidDistinguishedName);
        }
        dn.push_part(&part)?;
        Ok(dn)
    }

    fn push_part(&mut self, part: &str) -> Result<(), BuilderError> {
        if self.rdns.len() == MAX_DN_RDNS {
            return Err(BuilderError::LimitExceeded);
        }
        let (key, value) = part
            .split_once('=')
            .ok_or(BuilderError::InvalidDistinguishedName)?;
        let key = key.trim();
        let (oid, encoding) = match key.to_ascii_uppercase().as_str() {
            "CN" => (CN, Encoding::Utf8),
            "O" => (ORG, Encoding::Utf8),
            "OU" => (OU, Encoding::Utf8),
            "C" => (COUNTRY, Encoding::Printable),
            "L" => (LOCALITY, Encoding::Utf8),
            "ST" | "S" => (STATE, Encoding::Utf8),
            "SERIALNUMBER" => (SERIAL, Encoding::Printable),
            "DC" => (DC, Encoding::Ia5),
            _ => (key, Encoding::Utf8),
        };
        let attr = Attribute {
            oid: oid.to_owned(),
            value: value.trim().to_owned(),
            encoding,
        };
        attr.encode(&mut Vec::new())?;
        self.rdns.push(vec![attr]);
        Ok(())
    }

    /// Returns whether the name has no RDNs.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.rdns.is_empty()
    }

    /// Iterates over RDNs in wire order, and over each RDN's `(oid, value)` pairs.
    pub fn rdns(&self) -> impl Iterator<Item = impl Iterator<Item = (&str, &str)>> {
        self.rdns
            .iter()
            .map(|rdn| rdn.iter().map(|a| (a.oid.as_str(), a.value.as_str())))
    }

    /// Appends a Common Name in `UTF8String`.
    #[must_use]
    pub fn common_name(self, value: impl Into<String>) -> Self {
        self.attribute(CN, value)
    }

    /// Appends an Organization in `UTF8String`.
    #[must_use]
    pub fn organization(self, value: impl Into<String>) -> Self {
        self.attribute(ORG, value)
    }

    /// Appends an Organizational Unit in `UTF8String`.
    #[must_use]
    pub fn organizational_unit(self, value: impl Into<String>) -> Self {
        self.attribute(OU, value)
    }

    /// Appends a two-letter Country in `PrintableString`.
    #[must_use]
    pub fn country(self, value: impl Into<String>) -> Self {
        self.append(COUNTRY, value, Encoding::Printable)
    }

    /// Appends a State or Province in `UTF8String`.
    #[must_use]
    pub fn state_or_province(self, value: impl Into<String>) -> Self {
        self.attribute(STATE, value)
    }

    /// Appends a Locality in `UTF8String`.
    #[must_use]
    pub fn locality(self, value: impl Into<String>) -> Self {
        self.attribute(LOCALITY, value)
    }

    /// Appends a serial-number name attribute in `PrintableString`.
    #[must_use]
    pub fn serial_number(self, value: impl Into<String>) -> Self {
        self.append(SERIAL, value, Encoding::Printable)
    }

    /// Appends a Domain Component in `IA5String`.
    #[must_use]
    pub fn domain_component(self, value: impl Into<String>) -> Self {
        self.append(DC, value, Encoding::Ia5)
    }

    /// Appends a custom attribute in `UTF8String`, validated when signing.
    #[must_use]
    pub fn attribute(self, oid: impl Into<String>, value: impl Into<String>) -> Self {
        self.append(oid, value, Encoding::Utf8)
    }

    fn append(
        mut self,
        oid: impl Into<String>,
        value: impl Into<String>,
        encoding: Encoding,
    ) -> Self {
        self.rdns.push(vec![Attribute {
            oid: oid.into(),
            value: value.into(),
            encoding,
        }]);
        self
    }

    #[cfg(feature = "pki")]
    pub(super) fn payload_len(&self) -> Result<usize, BuilderError> {
        if self.rdns.len() > MAX_DN_RDNS
            || self.rdns.iter().map(Vec::len).sum::<usize>() > MAX_DN_ATTRS
        {
            return Err(BuilderError::LimitExceeded);
        }
        wire::check_output_budget(
            self.rdns
                .iter()
                .flatten()
                .flat_map(|attr| [attr.value.len(), attr.oid.len()]),
        )
    }

    #[cfg(feature = "pki")]
    pub(super) fn encode(&self) -> Result<Vec<u8>, BuilderError> {
        let mut content = Vec::new();
        for rdn in &self.rdns {
            let mut attributes = Vec::with_capacity(rdn.len());
            for attr in rdn {
                let mut encoded = Vec::new();
                attr.encode(&mut encoded)?;
                attributes.push(encoded);
            }
            attributes.sort_unstable();
            write_constructed(&mut content, 0x31, |out| {
                for attr in attributes {
                    out.extend_from_slice(&attr);
                }
            });
        }
        let mut name = Vec::new();
        write_sequence(&mut name, |out| out.extend_from_slice(&content));
        Ok(name)
    }

    pub(super) fn decode(der: &[u8]) -> Result<Self, BuilderError> {
        decode(der).map_err(|_| BuilderError::InvalidDistinguishedName)
    }
}

impl Attribute {
    fn encode(&self, out: &mut Vec<u8>) -> Result<(), BuilderError> {
        let oid = wire::oid(&self.oid)?;
        let mut value = Vec::new();
        if self.value.is_empty() || self.value.chars().any(char::is_control) {
            return Err(BuilderError::InvalidDistinguishedName);
        }
        if self.oid == COUNTRY
            && (self.encoding != Encoding::Printable
                || self.value.len() != 2
                || !self.value.bytes().all(|b| b.is_ascii_alphabetic()))
        {
            return Err(BuilderError::InvalidDistinguishedName);
        }
        match self.encoding {
            Encoding::Utf8 => write_utf8_string(&mut value, &self.value),
            Encoding::Printable => write_printable_string(&mut value, &self.value)
                .map_err(|_| BuilderError::InvalidDistinguishedName)?,
            Encoding::Ia5 => write_ia5_string(&mut value, &self.value)
                .map_err(|_| BuilderError::InvalidDistinguishedName)?,
        }
        write_sequence(out, |out| {
            write_oid(out, oid.as_bytes());
            out.extend_from_slice(&value);
        });
        Ok(())
    }
}

fn decode(der: &[u8]) -> Result<DistinguishedName, DerError> {
    let mut name = wire::unwrapped(der, 16, true)?;
    validate(name)?;
    let mut dn = DistinguishedName::new();
    while !name.is_empty() {
        let mut rdn = wire::take(&mut name, 0, 17, true)?.content;
        let mut attributes = Vec::new();
        while !rdn.is_empty() {
            let (oid, value) = read_attribute(&mut rdn)?;
            let encoding = match value.number {
                12 if has_tag(value, 0, 12, false) => Encoding::Utf8,
                19 if has_tag(value, 0, 19, false) && value.content.is_ascii() => {
                    Encoding::Printable
                }
                22 if has_tag(value, 0, 22, false) && value.content.is_ascii() => Encoding::Ia5,
                _ => return Err(DerError),
            };
            attributes.push(Attribute {
                oid: wire::oid_text(oid)?,
                value: str::from_utf8(value.content)
                    .map_err(|_| DerError)?
                    .to_owned(),
                encoding,
            });
        }
        dn.rdns.push(attributes);
    }
    Ok(dn)
}

pub(super) fn validate(mut name: &[u8]) -> Result<(), DerError> {
    let mut rdns = MAX_DN_RDNS;
    let mut attrs = MAX_DN_ATTRS;
    while !name.is_empty() {
        wire::charge_object(&mut rdns)?;
        validate_rdn_with_budget(wire::take(&mut name, 0, 17, true)?.content, &mut attrs)?;
    }
    Ok(())
}

pub(super) fn validate_rdn(rdn: &[u8]) -> Result<(), DerError> {
    let mut attrs = MAX_DN_ATTRS;
    validate_rdn_with_budget(rdn, &mut attrs)
}

fn validate_rdn_with_budget(mut rdn: &[u8], attrs: &mut usize) -> Result<(), DerError> {
    if rdn.is_empty() {
        return Err(DerError);
    }
    let mut previous = None;
    while !rdn.is_empty() {
        wire::charge_object(attrs)?;
        let before = rdn;
        read_attribute(&mut rdn)?;
        let encoded = &before[..before.len() - rdn.len()];
        if previous.is_some_and(|last| last > encoded) {
            return Err(DerError);
        }
        previous = Some(encoded);
    }
    Ok(())
}

fn read_attribute<'a>(rdn: &mut &'a [u8]) -> Result<(&'a [u8], DerTlv<'a>), DerError> {
    let mut attr = wire::seq(rdn)?.content;
    let oid = wire::take(&mut attr, 0, 6, false)?.content;
    let value = wire::take_any(&mut attr)?;
    wire::finish(attr)?;
    Ok((oid, value))
}
