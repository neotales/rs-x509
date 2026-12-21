use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    ops::{BitAnd, BitOr, BitOrAssign, Range},
};

#[cfg(feature = "pki")]
use super::{BuilderError, KeyAlgorithm};
use super::{name, wire};
#[cfg(feature = "pki")]
use crate::der::NAME_CONSTRAINTS_OID;
use crate::der::{
    AIA_OID, AKI_OID, BASIC_CONSTRAINTS_OID, CERTIFICATE_POLICIES_OID, CRL_DISTRIBUTION_POINTS_OID,
    DerError, DerTlv, EKU_OID, KEY_USAGE_OID, SAN_OID, SKI_OID, has_tag, validate_der,
};
#[cfg(feature = "pki")]
use crate::der::{
    Oid, write_bit_string_with_unused, write_constructed, write_integer_unsigned,
    write_octet_string, write_octet_string_with, write_oid, write_sequence, write_tlv,
    write_utf8_string,
};
use crate::oids;
#[cfg(feature = "pki")]
use std::collections::BTreeMap;

#[cfg(feature = "pki")]
pub(super) const OCSP: &str = "1.3.6.1.5.5.7.48.1";
#[cfg(feature = "pki")]
pub(super) const CA_ISSUERS: &str = "1.3.6.1.5.5.7.48.2";
const UPN: &[u8] = b"\x2b\x06\x01\x04\x01\x82\x37\x14\x02\x03";
const MAX_EXTENSIONS: usize = 128;
const MAX_SANS: usize = 256;
const MAX_EKUS: usize = 64;
pub(super) const MAX_POLICY_OIDS: usize = 64;
pub(super) const MAX_AIA_ENTRIES: usize = 64;
pub(super) const MAX_CRL_DP_ENTRIES: usize = 64;
#[cfg(feature = "pki")]
pub(super) const MAX_NAME_CONSTRAINTS: usize = 64;

/// A single RFC 5280 §4.2.1.10 `GeneralSubtree` for Name Constraints.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum GeneralSubtree {
    /// DNS subtree (e.g. `"example.com"` or `".example.com"`).
    Dns(String),
    /// Email/RFC 822 subtree (mailbox or domain).
    Email(String),
    /// URI host subtree.
    Uri(String),
    /// IPv4 network and mask (`network || mask`, 8 octets in DER).
    IpV4 {
        /// Base IPv4 network address.
        network: Ipv4Addr,
        /// Subnet mask (e.g. `255.255.255.0`).
        mask: Ipv4Addr,
    },
    /// IPv6 network and mask (`network || mask`, 32 octets in DER).
    IpV6 {
        /// Base IPv6 network address.
        network: Ipv6Addr,
        /// Subnet mask.
        mask: Ipv6Addr,
    },
}

impl GeneralSubtree {
    /// Constructs an IPv4 CIDR subtree from a network address and prefix length (`0..=32`).
    ///
    /// # Errors
    /// Returns [`BuilderError::InvalidNameConstraints`] if `prefix_len > 32` or
    /// if host bits outside `prefix_len` are set.
    #[cfg(feature = "pki")]
    pub fn ipv4_cidr(network: Ipv4Addr, prefix_len: u8) -> Result<Self, BuilderError> {
        if prefix_len > 32 {
            return Err(BuilderError::InvalidNameConstraints);
        }
        let mask_u32 = if prefix_len == 0 {
            0
        } else {
            !0_u32 << (32 - prefix_len)
        };
        if u32::from(network) & !mask_u32 != 0 {
            return Err(BuilderError::InvalidNameConstraints);
        }
        Ok(Self::IpV4 {
            network,
            mask: Ipv4Addr::from(mask_u32),
        })
    }

    /// Constructs an IPv6 CIDR subtree from a network address and prefix length (`0..=128`).
    ///
    /// # Errors
    /// Returns [`BuilderError::InvalidNameConstraints`] if `prefix_len > 128` or
    /// if host bits outside `prefix_len` are set.
    #[cfg(feature = "pki")]
    pub fn ipv6_cidr(network: Ipv6Addr, prefix_len: u8) -> Result<Self, BuilderError> {
        if prefix_len > 128 {
            return Err(BuilderError::InvalidNameConstraints);
        }
        let mask_u128 = if prefix_len == 0 {
            0
        } else {
            !0_u128 << (128 - prefix_len)
        };
        if u128::from(network) & !mask_u128 != 0 {
            return Err(BuilderError::InvalidNameConstraints);
        }
        Ok(Self::IpV6 {
            network,
            mask: Ipv6Addr::from(mask_u128),
        })
    }
}

/// RFC 5280 §4.2.1.10 Name Constraints extension (CA-only, always encoded critical).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct NameConstraints {
    /// Permitted subtrees (`[0] IMPLICIT GeneralSubtrees`).
    pub permitted: Vec<GeneralSubtree>,
    /// Excluded subtrees (`[1] IMPLICIT GeneralSubtrees`).
    pub excluded: Vec<GeneralSubtree>,
}

impl NameConstraints {
    /// Creates an empty Name Constraints container.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            permitted: Vec::new(),
            excluded: Vec::new(),
        }
    }

    /// Appends a permitted subtree.
    #[must_use]
    pub fn permit(mut self, subtree: GeneralSubtree) -> Self {
        self.permitted.push(subtree);
        self
    }

    /// Appends an excluded subtree.
    #[must_use]
    pub fn exclude(mut self, subtree: GeneralSubtree) -> Self {
        self.excluded.push(subtree);
        self
    }

    /// Returns whether both `permitted` and `excluded` are empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.permitted.is_empty() && self.excluded.is_empty()
    }
}

/// RFC 5280 Basic Constraints and their extension criticality.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BasicConstraints {
    /// Whether the subject may act as a CA.
    pub is_ca: bool,
    /// Maximum number of subordinate non-self-issued intermediate CAs.
    pub path_len: Option<u8>,
    /// Whether the extension is marked critical.
    pub critical: bool,
}

/// RFC 5280 Key Usage flags.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct KeyUsage(u16);

impl KeyUsage {
    /// `digitalSignature` (bit 0).
    pub const DIGITAL_SIGNATURE: Self = Self(0x0080);
    /// `contentCommitment` / `nonRepudiation` (bit 1).
    pub const CONTENT_COMMITMENT: Self = Self(0x0040);
    /// `keyEncipherment` (bit 2).
    pub const KEY_ENCIPHERMENT: Self = Self(0x0020);
    /// `dataEncipherment` (bit 3).
    pub const DATA_ENCIPHERMENT: Self = Self(0x0010);
    /// `keyAgreement` (bit 4).
    pub const KEY_AGREEMENT: Self = Self(0x0008);
    /// `keyCertSign` (bit 5).
    pub const KEY_CERT_SIGN: Self = Self(0x0004);
    /// `cRLSign` (bit 6).
    pub const CRL_SIGN: Self = Self(0x0002);
    /// `encipherOnly` (bit 7).
    pub const ENCIPHER_ONLY: Self = Self(0x0001);
    /// `decipherOnly` (bit 8).
    pub const DECIPHER_ONLY: Self = Self(0x8000);

    /// Returns an empty set of flags.
    #[must_use]
    pub const fn empty() -> Self {
        Self(0)
    }

    /// Returns whether the set is empty.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Returns whether all flags in `other` are set.
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    pub(super) const fn is_valid_for_mldsa(self) -> bool {
        let allowed = Self::DIGITAL_SIGNATURE.0
            | Self::CONTENT_COMMITMENT.0
            | Self::KEY_CERT_SIGN.0
            | Self::CRL_SIGN.0;
        self.0 & !allowed == 0
    }

    #[cfg(feature = "pki")]
    pub(super) fn validate_for(self, algorithm: KeyAlgorithm) -> Result<(), BuilderError> {
        let encipher_decipher = Self::ENCIPHER_ONLY | Self::DECIPHER_ONLY;
        let agreement = encipher_decipher | Self::KEY_AGREEMENT;
        let encipherment = Self::KEY_ENCIPHERMENT | Self::DATA_ENCIPHERMENT;
        let forbidden = match algorithm {
            KeyAlgorithm::Ed25519 => agreement | encipherment,
            #[cfg(feature = "pqc")]
            KeyAlgorithm::MlDsa44 | KeyAlgorithm::MlDsa65 | KeyAlgorithm::MlDsa87 => {
                return self
                    .is_valid_for_mldsa()
                    .then_some(())
                    .ok_or(BuilderError::InvalidKeyUsage);
            }
            KeyAlgorithm::Rsa { .. } => agreement,
            KeyAlgorithm::EcdsaP256 | KeyAlgorithm::EcdsaP384 | KeyAlgorithm::EcdsaP521 => {
                encipherment
            }
        };
        if (!(self & encipher_decipher).is_empty() && !self.contains(Self::KEY_AGREEMENT))
            || !(self & forbidden).is_empty()
        {
            return Err(BuilderError::InvalidKeyUsage);
        }
        Ok(())
    }
}

impl BitOr for KeyUsage {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

impl BitOrAssign for KeyUsage {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl BitAnd for KeyUsage {
    type Output = Self;
    fn bitand(self, rhs: Self) -> Self {
        Self(self.0 & rhs.0)
    }
}

/// Extended Key Usage purpose.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ExtendedKeyUsage {
    /// TLS server authentication.
    ServerAuth,
    /// TLS client authentication.
    ClientAuth,
    /// Code signing.
    CodeSigning,
    /// Email protection.
    EmailProtection,
    /// Time stamping.
    TimeStamping,
    /// A custom dotted-decimal OID.
    Oid(String),
}

impl ExtendedKeyUsage {
    #[cfg(feature = "pki")]
    fn as_oid(&self) -> &str {
        match self {
            Self::ServerAuth => oids::SERVER_AUTHENTICATION,
            Self::ClientAuth => oids::CLIENT_AUTHENTICATION,
            Self::CodeSigning => oids::CODE_SIGNING,
            Self::EmailProtection => oids::SECURE_EMAIL,
            Self::TimeStamping => oids::TIME_STAMPING,
            Self::Oid(oid) => oid,
        }
    }

    fn from_oid(oid: String) -> Self {
        match oid.as_str() {
            oids::SERVER_AUTHENTICATION => Self::ServerAuth,
            oids::CLIENT_AUTHENTICATION => Self::ClientAuth,
            oids::CODE_SIGNING => Self::CodeSigning,
            oids::SECURE_EMAIL => Self::EmailProtection,
            oids::TIME_STAMPING => Self::TimeStamping,
            _ => Self::Oid(oid),
        }
    }
}

/// Supported Subject Alternative Name forms.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum SubjectAltName {
    /// DNS name, optionally with a single leftmost wildcard.
    Dns(String),
    /// ASCII mailbox with a dot-atom local part and DNS domain.
    Email(String),
    /// IPv4 or IPv6 address.
    Ip(IpAddr),
    /// Absolute ASCII URI. If it has an authority, the host must be DNS or IP.
    Uri(String),
    /// Microsoft User Principal Name (`otherName`): `local@dns-realm`, without whitespace.
    UserPrincipalName(String),
}

/// URI access location in Authority Information Access.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AccessDescription {
    /// Dotted-decimal access method OID.
    pub method_oid: String,
    /// URI identifying the access location. Builders require HTTP, HTTPS, or
    /// LDAP with a DNS or IP host; syntax checks do not authorize retrieval.
    pub location_uri: String,
}

/// The original inner value and metadata of a certificate or request extension.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParsedExtension {
    /// Dotted-decimal extension OID.
    pub oid: String,
    /// The extension's criticality flag.
    pub critical: bool,
    /// DER value carried inside `extnValue`, without the OCTET STRING wrapper.
    pub value_der: Vec<u8>,
}

#[cfg(feature = "pki")]
#[derive(Debug, Default)]
pub(super) struct RequestedExtensions {
    pub(super) san: Vec<SubjectAltName>,
    pub(super) usage: KeyUsage,
    pub(super) eku: Vec<ExtendedKeyUsage>,
    extra: BTreeMap<Oid, (bool, Vec<u8>)>,
}

#[cfg(feature = "pki")]
impl RequestedExtensions {
    pub(super) fn insert(
        &mut self,
        oid: &str,
        critical: bool,
        value: Vec<u8>,
    ) -> Result<(), BuilderError> {
        wire::check_output_budget([oid.len(), value.len()])?;
        let oid = wire::oid(oid)?;
        if reserved(oid.as_bytes()) {
            return Err(BuilderError::ReservedExtensionOid);
        }
        if self.extra.len() == MAX_EXTENSIONS && !self.extra.contains_key(&oid) {
            return Err(BuilderError::LimitExceeded);
        }
        wire::check_output_budget(
            [oid.as_bytes().len(), value.len()].into_iter().chain(
                self.extra
                    .iter()
                    .filter(|(existing, _)| **existing != oid)
                    .flat_map(|(oid, (_, value))| [oid.as_bytes().len(), value.len()]),
            ),
        )?;
        if validate_der(&value).is_err() {
            return Err(BuilderError::InvalidExtension);
        }
        self.extra.insert(oid, (critical, value));
        Ok(())
    }

    pub(super) fn payload_len(&self, other_extensions: usize) -> Result<usize, BuilderError> {
        let count = other_extensions
            + self.extra.len()
            + usize::from(!self.san.is_empty())
            + usize::from(!self.usage.is_empty())
            + usize::from(!self.eku.is_empty());
        if count > MAX_EXTENSIONS || self.san.len() > MAX_SANS || self.eku.len() > MAX_EKUS {
            return Err(BuilderError::LimitExceeded);
        }
        wire::check_output_budget(
            self.san
                .iter()
                .map(|san| match san {
                    SubjectAltName::Dns(text)
                    | SubjectAltName::Email(text)
                    | SubjectAltName::Uri(text)
                    | SubjectAltName::UserPrincipalName(text) => text.len(),
                    SubjectAltName::Ip(IpAddr::V4(_)) => 4,
                    SubjectAltName::Ip(IpAddr::V6(_)) => 16,
                })
                .chain(self.eku.iter().map(|eku| eku.as_oid().len()))
                .chain(
                    self.extra
                        .iter()
                        .flat_map(|(oid, (_, value))| [oid.as_bytes().len(), value.len()]),
                ),
        )
    }

    pub(super) fn write_standard(
        &self,
        out: &mut Vec<u8>,
        empty_subject: bool,
    ) -> Result<(), BuilderError> {
        if !self.usage.is_empty() {
            let bytes = self.usage.0.to_le_bytes();
            let value = if bytes[1] == 0 {
                &bytes[..1]
            } else {
                &bytes[..]
            };
            let mut bits = Vec::with_capacity(5);
            let unused = value
                .last()
                .map_or(0, |n| n.trailing_zeros().to_le_bytes()[0]);
            write_bit_string_with_unused(&mut bits, value, unused);
            write_extension(out, KEY_USAGE_OID, true, &bits);
        }
        if !self.eku.is_empty() {
            let timestamping = self
                .eku
                .iter()
                .any(|eku| eku.as_oid() == oids::TIME_STAMPING);
            if timestamping && self.eku.len() != 1 {
                return Err(BuilderError::InvalidExtendedKeyUsage);
            }
            let purposes = distinct_oids(self.eku.iter().map(ExtendedKeyUsage::as_oid))?;
            write_sequence_extension(out, EKU_OID, timestamping, |out| {
                for oid in purposes {
                    write_oid(out, oid.as_bytes());
                }
            });
        }
        if !self.san.is_empty() {
            let mut names = Vec::new();
            for san in &self.san {
                write_san(&mut names, san)?;
            }
            write_sequence_extension(out, SAN_OID, empty_subject, |out| {
                out.extend_from_slice(&names);
            });
        }
        Ok(())
    }

    pub(super) fn write_extra(&self, out: &mut Vec<u8>) {
        for (oid, (critical, value)) in &self.extra {
            write_extension(out, oid.as_bytes(), *critical, value);
        }
    }
}

#[cfg(feature = "pki")]
fn reserved(oid: &[u8]) -> bool {
    matches!(
        oid,
        BASIC_CONSTRAINTS_OID
            | KEY_USAGE_OID
            | EKU_OID
            | SAN_OID
            | SKI_OID
            | AKI_OID
            | AIA_OID
            | CERTIFICATE_POLICIES_OID
            | CRL_DISTRIBUTION_POINTS_OID
            | NAME_CONSTRAINTS_OID
    )
}

#[cfg(feature = "pki")]
fn issuer_supported_critical(oid: &[u8]) -> bool {
    matches!(oid, BASIC_CONSTRAINTS_OID | KEY_USAGE_OID)
}

#[cfg(feature = "pki")]
fn write_extension(out: &mut Vec<u8>, oid: &[u8], critical: bool, value: &[u8]) {
    write_extension_with(out, oid, critical, |out| out.extend_from_slice(value));
}

#[cfg(feature = "pki")]
fn write_extension_with(
    out: &mut Vec<u8>,
    oid: &[u8],
    critical: bool,
    value: impl FnOnce(&mut Vec<u8>),
) {
    write_sequence(out, |out| {
        write_oid(out, oid);
        if critical {
            write_tlv(out, 1, &[0xff]);
        }
        write_octet_string_with(out, value);
    });
}

#[cfg(feature = "pki")]
fn write_sequence_extension(
    out: &mut Vec<u8>,
    oid: &[u8],
    critical: bool,
    f: impl FnOnce(&mut Vec<u8>),
) {
    write_extension_with(out, oid, critical, |out| write_sequence(out, f));
}

#[cfg(feature = "pki")]
pub(super) fn write_name_constraints(
    out: &mut Vec<u8>,
    nc: &NameConstraints,
) -> Result<(), BuilderError> {
    if nc.is_empty() {
        return Err(BuilderError::InvalidNameConstraints);
    }
    if nc.permitted.len() + nc.excluded.len() > MAX_NAME_CONSTRAINTS {
        return Err(BuilderError::LimitExceeded);
    }
    let encode_subtrees = |subtrees: &[GeneralSubtree]| -> Result<Vec<u8>, BuilderError> {
        let mut buf = Vec::new();
        for subtree in subtrees {
            write_sequence(&mut buf, |out| match subtree {
                GeneralSubtree::Dns(s) => write_tlv(out, 0x82, s.as_bytes()),
                GeneralSubtree::Email(s) => write_tlv(out, 0x81, s.as_bytes()),
                GeneralSubtree::Uri(s) => write_tlv(out, 0x86, s.as_bytes()),
                GeneralSubtree::IpV4 { network, mask } => {
                    let mut octets = [0_u8; 8];
                    octets[..4].copy_from_slice(&network.octets());
                    octets[4..].copy_from_slice(&mask.octets());
                    write_tlv(out, 0x87, &octets);
                }
                GeneralSubtree::IpV6 { network, mask } => {
                    let mut octets = [0_u8; 32];
                    octets[..16].copy_from_slice(&network.octets());
                    octets[16..].copy_from_slice(&mask.octets());
                    write_tlv(out, 0x87, &octets);
                }
            });
        }
        Ok(buf)
    };
    for subtree in nc.permitted.iter().chain(&nc.excluded) {
        match subtree {
            GeneralSubtree::Dns(s) | GeneralSubtree::Email(s) | GeneralSubtree::Uri(s) => {
                if s.is_empty() || !s.is_ascii() || s.bytes().any(|b| b.is_ascii_control()) {
                    return Err(BuilderError::InvalidNameConstraints);
                }
            }
            GeneralSubtree::IpV4 { .. } | GeneralSubtree::IpV6 { .. } => {}
        }
    }
    let permitted_der = (!nc.permitted.is_empty())
        .then(|| encode_subtrees(&nc.permitted))
        .transpose()?;
    let excluded_der = (!nc.excluded.is_empty())
        .then(|| encode_subtrees(&nc.excluded))
        .transpose()?;
    write_sequence_extension(out, NAME_CONSTRAINTS_OID, true, |out| {
        if let Some(der) = &permitted_der {
            write_tlv(out, 0xa0, der);
        }
        if let Some(der) = &excluded_der {
            write_tlv(out, 0xa1, der);
        }
    });
    Ok(())
}

#[cfg(feature = "pki")]
pub(super) fn write_basic_constraints(out: &mut Vec<u8>, bc: BasicConstraints) {
    write_sequence_extension(out, BASIC_CONSTRAINTS_OID, bc.critical, |out| {
        if bc.is_ca {
            write_tlv(out, 1, &[0xff]);
        }
        if let Some(limit) = bc.path_len {
            write_integer_unsigned(out, &[limit]);
        }
    });
}

#[cfg(feature = "pki")]
pub(super) fn write_key_identifiers(out: &mut Vec<u8>, ski: &[u8], aki: Option<&[u8]>) {
    write_extension_with(out, SKI_OID, false, |out| write_octet_string(out, ski));
    if let Some(aki) = aki {
        write_sequence_extension(out, AKI_OID, false, |out| write_tlv(out, 0x80, aki));
    }
}

#[cfg(feature = "pki")]
pub(super) fn write_aia(
    out: &mut Vec<u8>,
    entries: &[AccessDescription],
) -> Result<(), BuilderError> {
    if !entries.is_empty() {
        let mut content = Vec::new();
        for entry in entries {
            let oid = wire::oid(&entry.method_oid)?;
            if !valid_retrieval_uri(&entry.location_uri) {
                return Err(BuilderError::InvalidAuthorityInfoAccess);
            }
            write_sequence(&mut content, |out| {
                write_oid(out, oid.as_bytes());
                write_tlv(out, 0x86, entry.location_uri.as_bytes());
            });
        }
        write_sequence_extension(out, AIA_OID, false, |out| out.extend_from_slice(&content));
    }
    Ok(())
}

#[cfg(feature = "pki")]
pub(super) fn write_policies(out: &mut Vec<u8>, policies: &[String]) -> Result<(), BuilderError> {
    if !policies.is_empty() {
        let policies = distinct_oids(policies.iter().map(String::as_str))?;
        write_sequence_extension(out, CERTIFICATE_POLICIES_OID, false, |out| {
            for policy in policies {
                write_sequence(out, |out| write_oid(out, policy.as_bytes()));
            }
        });
    }
    Ok(())
}

#[cfg(feature = "pki")]
pub(super) fn write_crl_points(out: &mut Vec<u8>, uris: &[String]) -> Result<(), BuilderError> {
    if !uris.is_empty() {
        if uris.iter().any(|uri| !valid_retrieval_uri(uri)) {
            return Err(BuilderError::InvalidCrlDistributionPoint);
        }
        write_sequence_extension(out, CRL_DISTRIBUTION_POINTS_OID, false, |out| {
            for uri in uris {
                write_sequence(out, |out| {
                    write_constructed(out, 0xa0, |out| {
                        write_constructed(out, 0xa0, |out| write_tlv(out, 0x86, uri.as_bytes()));
                    });
                });
            }
        });
    }
    Ok(())
}

#[cfg(feature = "pki")]
fn distinct_oids<'a>(texts: impl Iterator<Item = &'a str>) -> Result<Vec<Oid>, BuilderError> {
    let mut seen = BTreeSet::new();
    let mut oids = Vec::new();
    for text in texts {
        let oid = wire::oid(text)?;
        if !seen.insert(oid.clone()) {
            return Err(BuilderError::InvalidOid);
        }
        oids.push(oid);
    }
    Ok(oids)
}

#[cfg(feature = "pki")]
fn write_san(out: &mut Vec<u8>, san: &SubjectAltName) -> Result<(), BuilderError> {
    match san {
        SubjectAltName::Dns(name) if valid_dns(name, true) => write_tlv(out, 0x82, name.as_bytes()),
        SubjectAltName::Email(mail) if valid_email(mail) => write_tlv(out, 0x81, mail.as_bytes()),
        SubjectAltName::Uri(uri) if valid_uri(uri) => write_tlv(out, 0x86, uri.as_bytes()),
        SubjectAltName::Ip(IpAddr::V4(ip)) => write_tlv(out, 0x87, &ip.octets()),
        SubjectAltName::Ip(IpAddr::V6(ip)) => write_tlv(out, 0x87, &ip.octets()),
        SubjectAltName::UserPrincipalName(upn) if valid_upn(upn) => {
            write_constructed(out, 0xa0, |out| {
                write_oid(out, UPN);
                write_constructed(out, 0xa0, |out| write_utf8_string(out, upn));
            });
        }
        _ => return Err(BuilderError::InvalidSan),
    }
    Ok(())
}

#[cfg(feature = "pki")]
fn valid_dns(name: &str, wildcards: bool) -> bool {
    if name.len() > 253 {
        return false;
    }
    let labels = if let Some(suffix) = name.strip_prefix("*.") {
        if !wildcards || !suffix.contains('.') {
            return false;
        }
        suffix
    } else {
        name
    };
    labels.split('.').all(|label| {
        (1..=63).contains(&label.len())
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

#[cfg(feature = "pki")]
fn valid_email(mail: &str) -> bool {
    mail.split_once('@').is_some_and(|(local, domain)| {
        local.split('.').all(|atom| {
            !atom.is_empty()
                && atom
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&b))
        }) && valid_dns(domain, false)
    })
}

#[cfg(feature = "pki")]
fn valid_upn(upn: &str) -> bool {
    upn.split_once('@').is_some_and(|(local, realm)| {
        !local.is_empty()
            && !local
                .chars()
                .any(|ch| ch.is_control() || ch.is_whitespace())
            && valid_dns(realm, false)
    })
}

#[cfg(feature = "pki")]
fn valid_retrieval_uri(uri: &str) -> bool {
    uri.split_once("://").is_some_and(|(scheme, _)| {
        ["http", "https", "ldap"]
            .iter()
            .any(|allowed| scheme.eq_ignore_ascii_case(allowed))
            && valid_uri(uri)
    })
}

#[cfg(feature = "pki")]
fn valid_uri(uri: &str) -> bool {
    let Some((scheme, part)) = uri.split_once(':') else {
        return false;
    };
    let mut scheme = scheme.bytes();
    if !scheme.next().is_some_and(|b| b.is_ascii_alphabetic())
        || !scheme.all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b))
    {
        return false;
    }
    let rest = if let Some(hier_part) = part.strip_prefix("//") {
        let (authority, rest) =
            hier_part.split_at(hier_part.find(['/', '?', '#']).unwrap_or(hier_part.len()));
        if !valid_authority(authority) {
            return false;
        }
        rest
    } else {
        if part.is_empty() || part.starts_with('#') {
            return false;
        }
        part
    };
    let (path_query, fragment) = rest.split_once('#').unwrap_or((rest, ""));
    let (path, query) = path_query.split_once('?').unwrap_or((path_query, ""));
    valid_uri_chars(path, b":@/")
        && valid_uri_chars(query, b":@/?")
        && valid_uri_chars(fragment, b":@/?")
}

#[cfg(feature = "pki")]
fn valid_authority(authority: &str) -> bool {
    let host_port = if let Some((user_info, host_port)) = authority.split_once('@') {
        if !valid_uri_chars(user_info, b":") {
            return false;
        }
        host_port
    } else {
        authority
    };
    if let Some(literal) = host_port.strip_prefix('[') {
        let Some((host, suffix)) = literal.split_once(']') else {
            return false;
        };
        host.parse::<Ipv6Addr>().is_ok()
            && (suffix.is_empty() || suffix.strip_prefix(':').is_some_and(valid_port))
    } else {
        let (host, port) = host_port.split_once(':').unwrap_or((host_port, ""));
        let dns_host = host.strip_suffix('.').unwrap_or(host);
        let looks_numeric = dns_host
            .bytes()
            .all(|byte| byte.is_ascii_digit() || byte == b'.');
        (host.parse::<Ipv4Addr>().is_ok() || (!looks_numeric && valid_dns(dns_host, false)))
            && valid_port(port)
    }
}

#[cfg(feature = "pki")]
fn valid_port(port: &str) -> bool {
    port.bytes().all(|b| b.is_ascii_digit())
}

#[cfg(feature = "pki")]
fn uri_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=".contains(&b)
}

#[cfg(feature = "pki")]
fn valid_uri_chars(text: &str, additional: &[u8]) -> bool {
    let mut bytes = text.as_bytes();
    while let Some((&byte, rest)) = bytes.split_first() {
        bytes = rest;
        if byte == b'%' {
            let [a, b, remaining @ ..] = bytes else {
                return false;
            };
            if !a.is_ascii_hexdigit() || !b.is_ascii_hexdigit() {
                return false;
            }
            bytes = remaining;
        } else if !uri_char(byte) && !additional.contains(&byte) {
            return false;
        }
    }
    true
}

#[derive(Clone, Debug)]
struct Extension {
    oid: Range<usize>,
    value: Range<usize>,
    critical: bool,
}

#[derive(Clone, Debug, Default)]
pub(super) struct ExtensionIndex(Vec<Extension>);

impl ExtensionIndex {
    pub(super) fn parse(der: &[u8], extensions: DerTlv<'_>) -> Result<Self, DerError> {
        wire::require(extensions, 0, 16, true)?;
        let mut input = nonempty(extensions.content)?;
        let mut seen = BTreeSet::new();
        let mut index = Vec::new();
        while !input.is_empty() {
            if index.len() == MAX_EXTENSIONS {
                return Err(DerError);
            }
            let mut fields = wire::seq(&mut input)?.content;
            let oid = wire::take(&mut fields, 0, 6, false)?.content;
            if !seen.insert(oid) {
                return Err(DerError);
            }
            // Check printable arc bounds before retaining an extension for inspection.
            wire::oid_text(oid)?;
            let mut value = wire::take_any(&mut fields)?;
            let critical = has_tag(value, 0, 1, false);
            if critical {
                if value.content != [0xff] {
                    return Err(DerError); // DEFAULT FALSE must be omitted in DER.
                }
                value = wire::take_any(&mut fields)?;
            }
            wire::require(value, 0, 4, false)?;
            wire::finish(fields)?;
            validate_der(value.content)?;
            validate_known(oid, value.content, critical)?;
            index.push(Extension {
                oid: wire::range(der, oid),
                value: wire::range(der, value.content),
                critical,
            });
        }
        Ok(Self(index))
    }

    fn get<'a>(&self, der: &'a [u8], oid: &[u8]) -> Option<(&'a [u8], bool)> {
        self.0
            .iter()
            .find(|ext| &der[ext.oid.clone()] == oid)
            .map(|ext| (&der[ext.value.clone()], ext.critical))
    }

    pub(super) fn all(&self, der: &[u8]) -> Vec<ParsedExtension> {
        self.0
            .iter()
            .map(|ext| ParsedExtension {
                oid: wire::oid_text(&der[ext.oid.clone()]).expect("OID was validated"),
                critical: ext.critical,
                value_der: der[ext.value.clone()].to_vec(),
            })
            .collect()
    }

    #[cfg(feature = "pki")]
    pub(super) fn has_unsupported_issuer_critical(&self, der: &[u8]) -> bool {
        self.0
            .iter()
            .any(|ext| ext.critical && !issuer_supported_critical(&der[ext.oid.clone()]))
    }

    pub(super) fn basic_constraints(&self, der: &[u8]) -> Option<BasicConstraints> {
        let (value, critical) = self.get(der, BASIC_CONSTRAINTS_OID)?;
        parse_basic_constraints(value, critical).ok()
    }

    pub(super) fn key_usage(&self, der: &[u8]) -> Option<KeyUsage> {
        parse_key_usage(self.get(der, KEY_USAGE_OID)?.0).ok()
    }

    pub(super) fn eku(&self, der: &[u8]) -> Vec<ExtendedKeyUsage> {
        let mut purposes = Vec::new();
        if let Some((value, _)) = self.get(der, EKU_OID) {
            parse_eku(value, |oid| purposes.push(ExtendedKeyUsage::from_oid(oid)))
                .expect("EKU was validated");
        }
        purposes
    }

    pub(super) fn sans(&self, der: &[u8]) -> Vec<SubjectAltName> {
        let mut sans = Vec::new();
        if let Some((value, _)) = self.get(der, SAN_OID) {
            parse_san(value, |name| match name {
                GeneralName::Dns(s) => sans.push(SubjectAltName::Dns(s.to_owned())),
                GeneralName::Email(s) => sans.push(SubjectAltName::Email(s.to_owned())),
                GeneralName::Uri(s) => sans.push(SubjectAltName::Uri(s.to_owned())),
                GeneralName::Ip(ip) => sans.push(SubjectAltName::Ip(ip)),
                GeneralName::Upn(s) => sans.push(SubjectAltName::UserPrincipalName(s.to_owned())),
                GeneralName::Other => {}
            })
            .expect("SAN was validated");
        }
        sans
    }

    pub(super) fn ski<'a>(&self, der: &'a [u8]) -> Option<&'a [u8]> {
        wire::unwrapped(self.get(der, SKI_OID)?.0, 4, false).ok()
    }

    pub(super) fn aki<'a>(&self, der: &'a [u8]) -> Option<&'a [u8]> {
        parse_aki(self.get(der, AKI_OID)?.0).ok().flatten()
    }

    pub(super) fn aia(&self, der: &[u8]) -> Vec<AccessDescription> {
        let mut entries = Vec::new();
        if let Some((value, _)) = self.get(der, AIA_OID) {
            parse_aia(value, |method_oid, location_uri| {
                entries.push(AccessDescription {
                    method_oid,
                    location_uri: location_uri.to_owned(),
                });
            })
            .expect("AIA was validated");
        }
        entries
    }

    pub(super) fn crl_points(&self, der: &[u8]) -> Vec<String> {
        let mut points = Vec::new();
        if let Some((value, _)) = self.get(der, CRL_DISTRIBUTION_POINTS_OID) {
            parse_crl_points(value, |uri| points.push(uri.to_owned()))
                .expect("CRL points were validated");
        }
        points
    }
}

fn validate_known(oid: &[u8], value: &[u8], critical: bool) -> Result<(), DerError> {
    match oid {
        BASIC_CONSTRAINTS_OID => parse_basic_constraints(value, critical).map(|_| ()),
        KEY_USAGE_OID => parse_key_usage(value).map(|_| ()),
        EKU_OID => parse_eku(value, |_| {}),
        SAN_OID => parse_san(value, |_| {}),
        SKI_OID => wire::unwrapped(value, 4, false).map(|_| ()),
        AKI_OID => parse_aki(value).map(|_| ()),
        AIA_OID => parse_aia(value, |_, _| {}),
        CRL_DISTRIBUTION_POINTS_OID => parse_crl_points(value, |_| {}),
        CERTIFICATE_POLICIES_OID => validate_policies(value),
        _ => Ok(()),
    }
}

fn parse_basic_constraints(value: &[u8], critical: bool) -> Result<BasicConstraints, DerError> {
    let mut fields = wire::unwrapped(value, 16, true)?;
    let is_ca = fields.first() == Some(&1);
    if is_ca && wire::take(&mut fields, 0, 1, false)?.content != [0xff] {
        return Err(DerError);
    }
    let path_len = if fields.is_empty() {
        None
    } else {
        // Don't let a constraint outside our supported range turn into an unlimited CA.
        let integer = wire::magnitude(wire::take_any(&mut fields)?)?;
        if !is_ca {
            return Err(DerError);
        }
        Some(match integer {
            [] => 0,
            [n] => *n,
            _ => return Err(DerError),
        })
    };
    wire::finish(fields)?;
    Ok(BasicConstraints {
        is_ca,
        path_len,
        critical,
    })
}

fn parse_key_usage(value: &[u8]) -> Result<KeyUsage, DerError> {
    let bytes = wire::unwrapped(value, 3, false)?;
    match bytes {
        [unused, b] if *b != 0 && u32::from(*unused) == b.trailing_zeros() => {
            Ok(KeyUsage(u16::from(*b)))
        }
        [7, b, 0x80] => Ok(KeyUsage(u16::from_le_bytes([*b, 0x80]))),
        _ => Err(DerError),
    }
}

fn parse_eku(value: &[u8], mut record: impl FnMut(String)) -> Result<(), DerError> {
    let mut fields = nonempty(wire::unwrapped(value, 16, true)?)?;
    let mut seen = BTreeSet::new();
    while !fields.is_empty() {
        if seen.len() == MAX_EKUS {
            return Err(DerError);
        }
        let oid = wire::take(&mut fields, 0, 6, false)?.content;
        if !seen.insert(oid) {
            return Err(DerError);
        }
        record(wire::oid_text(oid)?);
    }
    Ok(())
}

enum GeneralName<'a> {
    Dns(&'a str),
    Email(&'a str),
    Uri(&'a str),
    Ip(IpAddr),
    Upn(&'a str),
    Other,
}

fn read_general_name<'a>(fields: &mut &'a [u8]) -> Result<GeneralName<'a>, DerError> {
    let tlv = wire::take_any(fields)?;
    if tlv.class != 2 {
        return Err(DerError);
    }
    match (tlv.number, tlv.constructed) {
        (0, true) => {
            let mut fields = tlv.content;
            let oid = wire::take(&mut fields, 0, 6, false)?.content;
            let explicit = wire::take(&mut fields, 2, 0, true)?;
            wire::finish(fields)?;
            let value = crate::der::DerCursor::new(explicit.content).read_exact_tlv()?;
            if oid == UPN {
                wire::require(value, 0, 12, false)?;
                Ok(GeneralName::Upn(
                    str::from_utf8(value.content).map_err(|_| DerError)?,
                ))
            } else {
                Ok(GeneralName::Other)
            }
        }
        (1 | 2 | 6, false) => {
            if !tlv.content.is_ascii() {
                return Err(DerError);
            }
            let text = str::from_utf8(tlv.content).map_err(|_| DerError)?;
            Ok(match tlv.number {
                1 => GeneralName::Email(text),
                2 => GeneralName::Dns(text),
                _ => GeneralName::Uri(text),
            })
        }
        (7, false) => parse_ip(tlv.content).map(GeneralName::Ip),
        (4, true) => {
            name::validate(wire::unwrapped(tlv.content, 16, true)?)?;
            Ok(GeneralName::Other)
        }
        (8, false) => {
            wire::oid_text(tlv.content)?;
            Ok(GeneralName::Other)
        }
        (3 | 5, true) => Ok(GeneralName::Other),
        _ => Err(DerError),
    }
}

fn parse_ip(bytes: &[u8]) -> Result<IpAddr, DerError> {
    if let Ok(octets) = <[u8; 4]>::try_from(bytes) {
        Ok(Ipv4Addr::from(octets).into())
    } else {
        let octets = <[u8; 16]>::try_from(bytes).map_err(|_| DerError)?;
        Ok(Ipv6Addr::from(octets).into())
    }
}

fn nonempty(input: &[u8]) -> Result<&[u8], DerError> {
    if input.is_empty() {
        Err(DerError)
    } else {
        Ok(input)
    }
}

fn general_names(
    mut names: &[u8],
    mut consume: impl FnMut(GeneralName<'_>),
) -> Result<(), DerError> {
    nonempty(names)?;
    let mut remaining = MAX_SANS;
    while !names.is_empty() {
        wire::charge_object(&mut remaining)?;
        consume(read_general_name(&mut names)?);
    }
    Ok(())
}

fn parse_san(value: &[u8], record: impl FnMut(GeneralName<'_>)) -> Result<(), DerError> {
    general_names(wire::unwrapped(value, 16, true)?, record)
}

fn parse_aki(value: &[u8]) -> Result<Option<&[u8]>, DerError> {
    let mut fields = wire::unwrapped(value, 16, true)?;
    let key_id = if fields.first() == Some(&0x80) {
        Some(wire::take(&mut fields, 2, 0, false)?.content)
    } else {
        None
    };
    if !fields.is_empty() {
        general_names(wire::take(&mut fields, 2, 1, true)?.content, |_| {})?;
        let serial = wire::take(&mut fields, 2, 2, false)?.content;
        if serial.is_empty() {
            return Err(DerError);
        }
    }
    wire::finish(fields)?;
    Ok(key_id)
}

fn parse_aia(value: &[u8], mut record: impl FnMut(String, &str)) -> Result<(), DerError> {
    let mut fields = nonempty(wire::unwrapped(value, 16, true)?)?;
    let mut remaining = MAX_AIA_ENTRIES;
    while !fields.is_empty() {
        wire::charge_object(&mut remaining)?;
        let mut entry = wire::seq(&mut fields)?.content;
        let oid = wire::oid_text(wire::take(&mut entry, 0, 6, false)?.content)?;
        if let GeneralName::Uri(uri) = read_general_name(&mut entry)? {
            record(oid, uri);
        }
        wire::finish(entry)?;
    }
    Ok(())
}

fn parse_crl_points(value: &[u8], mut record: impl FnMut(&str)) -> Result<(), DerError> {
    let mut fields = nonempty(wire::unwrapped(value, 16, true)?)?;
    let mut remaining = MAX_CRL_DP_ENTRIES;
    while !fields.is_empty() {
        wire::charge_object(&mut remaining)?;
        let mut entry = wire::seq(&mut fields)?.content;
        let named = entry.first() == Some(&0xa0);
        if named {
            let mut point = wire::take(&mut entry, 2, 0, true)?.content;
            let choice = wire::take_any(&mut point)?;
            wire::finish(point)?;
            if has_tag(choice, 2, 0, true) {
                general_names(choice.content, |name| {
                    if let GeneralName::Uri(uri) = name {
                        record(uri);
                    }
                })?;
            } else {
                wire::require(choice, 2, 1, true)?;
                name::validate_rdn(choice.content)?;
            }
        }
        if entry.first() == Some(&0x81) {
            validate_implicit_bits(wire::take(&mut entry, 2, 1, false)?.content)?;
        }
        if !entry.is_empty() {
            general_names(wire::take(&mut entry, 2, 2, true)?.content, |_| {})?;
        } else if !named {
            return Err(DerError);
        }
        wire::finish(entry)?;
    }
    Ok(())
}

fn validate_policies(value: &[u8]) -> Result<(), DerError> {
    let mut fields = nonempty(wire::unwrapped(value, 16, true)?)?;
    let mut remaining = MAX_POLICY_OIDS;
    while !fields.is_empty() {
        wire::charge_object(&mut remaining)?;
        let mut policy = wire::seq(&mut fields)?.content;
        wire::take(&mut policy, 0, 6, false)?;
        if !policy.is_empty() {
            nonempty(wire::seq(&mut policy)?.content)?;
        }
        wire::finish(policy)?;
    }
    Ok(())
}

pub(super) fn validate_implicit_bits(bytes: &[u8]) -> Result<(), DerError> {
    match bytes {
        [0, ..] => Ok(()),
        [unused @ 1..=7, body @ ..]
            if body.last().is_some_and(|b| b & ((1 << unused) - 1) == 0) =>
        {
            Ok(())
        }
        _ => Err(DerError),
    }
}
