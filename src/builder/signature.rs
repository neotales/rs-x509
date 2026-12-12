#[cfg(feature = "pqc")]
use super::mldsa::Variant;
use super::wire;
use crate::der::{
    DerError, DerTlv, ED25519_OID, SHA256_OID, SHA384_OID, SHA512_OID, has_tag,
    parse_algorithm_identifier,
};
#[cfg(feature = "pki")]
use crate::der::{write_constructed, write_integer_unsigned, write_oid, write_sequence, write_tlv};
use sha2::{Digest, Sha256, Sha384, Sha512};

const ECDSA_256: &[u8] = b"\x2a\x86\x48\xce\x3d\x04\x03\x02";
const ECDSA_384: &[u8] = b"\x2a\x86\x48\xce\x3d\x04\x03\x03";
const ECDSA_512: &[u8] = b"\x2a\x86\x48\xce\x3d\x04\x03\x04";
const RSA_256: &[u8] = b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b";
const RSA_384: &[u8] = b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0c";
const RSA_512: &[u8] = b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0d";
const PSS: &[u8] = b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0a";
const MGF1: &[u8] = b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x08";

/// Supported X.509 and PKCS#10 signature schemes.
///
/// RSA-PSS uses MGF1 with the signing hash, digest-length salt and trailer field 1.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum SignatureScheme {
    /// Pure Ed25519, without a prehash or algorithm parameters.
    Ed25519,
    /// Pure ML-DSA-44 with an empty context and absent algorithm parameters.
    ///
    /// Requires the `pqc` feature.
    #[cfg(feature = "pqc")]
    MlDsa44,
    /// Pure ML-DSA-65 with an empty context and absent algorithm parameters.
    ///
    /// Requires the `pqc` feature.
    #[cfg(feature = "pqc")]
    MlDsa65,
    /// Pure ML-DSA-87 with an empty context and absent algorithm parameters.
    ///
    /// Requires the `pqc` feature.
    #[cfg(feature = "pqc")]
    MlDsa87,
    /// ECDSA with SHA-256.
    EcdsaSha256,
    /// ECDSA with SHA-384.
    EcdsaSha384,
    /// ECDSA with SHA-512.
    EcdsaSha512,
    /// RSA PKCS#1 v1.5 with SHA-256.
    RsaPkcs1Sha256,
    /// RSA PKCS#1 v1.5 with SHA-384.
    RsaPkcs1Sha384,
    /// RSA PKCS#1 v1.5 with SHA-512.
    RsaPkcs1Sha512,
    /// RSA-PSS with SHA-256.
    RsaPssSha256,
    /// RSA-PSS with SHA-384.
    RsaPssSha384,
    /// RSA-PSS with SHA-512.
    RsaPssSha512,
}

#[derive(Clone, Copy)]
pub(super) enum Hash {
    Sha256,
    Sha384,
    Sha512,
}

#[derive(Clone, Copy)]
pub(super) enum Kind {
    Ed25519,
    #[cfg(feature = "pqc")]
    MlDsa(Variant),
    Ecdsa(Hash),
    RsaPkcs1(Hash),
    RsaPss(Hash),
}

impl SignatureScheme {
    pub(super) const fn kind(self) -> Kind {
        use Hash::{Sha256, Sha384, Sha512};
        match self {
            Self::Ed25519 => Kind::Ed25519,
            #[cfg(feature = "pqc")]
            Self::MlDsa44 => Kind::MlDsa(Variant::MlDsa44),
            #[cfg(feature = "pqc")]
            Self::MlDsa65 => Kind::MlDsa(Variant::MlDsa65),
            #[cfg(feature = "pqc")]
            Self::MlDsa87 => Kind::MlDsa(Variant::MlDsa87),
            Self::EcdsaSha256 => Kind::Ecdsa(Sha256),
            Self::EcdsaSha384 => Kind::Ecdsa(Sha384),
            Self::EcdsaSha512 => Kind::Ecdsa(Sha512),
            Self::RsaPkcs1Sha256 => Kind::RsaPkcs1(Sha256),
            Self::RsaPkcs1Sha384 => Kind::RsaPkcs1(Sha384),
            Self::RsaPkcs1Sha512 => Kind::RsaPkcs1(Sha512),
            Self::RsaPssSha256 => Kind::RsaPss(Sha256),
            Self::RsaPssSha384 => Kind::RsaPss(Sha384),
            Self::RsaPssSha512 => Kind::RsaPss(Sha512),
        }
    }

    #[cfg(feature = "pki")]
    const fn oid(self) -> &'static [u8] {
        match self {
            Self::Ed25519 => ED25519_OID,
            #[cfg(feature = "pqc")]
            Self::MlDsa44 => Variant::MlDsa44.oid(),
            #[cfg(feature = "pqc")]
            Self::MlDsa65 => Variant::MlDsa65.oid(),
            #[cfg(feature = "pqc")]
            Self::MlDsa87 => Variant::MlDsa87.oid(),
            Self::EcdsaSha256 => ECDSA_256,
            Self::EcdsaSha384 => ECDSA_384,
            Self::EcdsaSha512 => ECDSA_512,
            Self::RsaPkcs1Sha256 => RSA_256,
            Self::RsaPkcs1Sha384 => RSA_384,
            Self::RsaPkcs1Sha512 => RSA_512,
            Self::RsaPssSha256 | Self::RsaPssSha384 | Self::RsaPssSha512 => PSS,
        }
    }

    #[cfg(feature = "pki")]
    pub(super) fn algorithm_der(self) -> Vec<u8> {
        let mut der = Vec::with_capacity(80);
        write_sequence(&mut der, |out| {
            write_oid(out, self.oid());
            match self.kind() {
                Kind::RsaPkcs1(_) => write_tlv(out, 5, &[]),
                Kind::RsaPss(hash) => write_sequence(out, |out| {
                    write_constructed(out, 0xa0, |out| hash.write_identifier(out));
                    write_constructed(out, 0xa1, |out| {
                        write_sequence(out, |out| {
                            write_oid(out, MGF1);
                            hash.write_identifier(out);
                        });
                    });
                    write_constructed(out, 0xa2, |out| write_integer_unsigned(out, &[hash.len()]));
                }),
                Kind::Ed25519 | Kind::Ecdsa(_) => {}
                #[cfg(feature = "pqc")]
                Kind::MlDsa(_) => {}
            }
        });
        der
    }

    pub(super) fn inspect(algorithm: DerTlv<'_>) -> Result<(&[u8], Option<Self>), DerError> {
        let (oid, params) = parse_algorithm_identifier(algorithm).map_err(|()| DerError)?;
        #[cfg(feature = "pqc")]
        if let Some(variant) = Variant::from_oid(oid) {
            return if params.is_none() {
                Ok((oid, Some(variant.scheme())))
            } else {
                Err(DerError)
            };
        }
        let scheme = match oid {
            ED25519_OID if params.is_none() => Some(Self::Ed25519),
            ECDSA_256 if params.is_none() => Some(Self::EcdsaSha256),
            ECDSA_384 if params.is_none() => Some(Self::EcdsaSha384),
            ECDSA_512 if params.is_none() => Some(Self::EcdsaSha512),
            RSA_256 if null_or_absent(params) => Some(Self::RsaPkcs1Sha256),
            RSA_384 if null_or_absent(params) => Some(Self::RsaPkcs1Sha384),
            RSA_512 if null_or_absent(params) => Some(Self::RsaPkcs1Sha512),
            PSS => parse_pss(params),
            _ => None,
        };
        Ok((oid, scheme))
    }
}

pub(super) fn null_or_absent(value: Option<DerTlv<'_>>) -> bool {
    value.is_none_or(|tlv| has_tag(tlv, 0, 5, false))
}

fn parse_pss(params: Option<DerTlv<'_>>) -> Option<SignatureScheme> {
    let params = params?;
    // Supported SHA-2, MGF1/SHA-2, and digest-length salt differ from the
    // defaults and must be explicit.
    let mut fields = wire::unwrapped(params.encoded, 16, true).ok()?;
    let mut hash = wire::take(&mut fields, 2, 0, true).ok()?.content;
    let hash_alg = wire::seq(&mut hash).ok()?;
    wire::finish(hash).ok()?;
    let (digest, digest_params) = parse_algorithm_identifier(hash_alg).ok()?;
    let (hash, scheme) = match digest {
        SHA256_OID => (Hash::Sha256, SignatureScheme::RsaPssSha256),
        SHA384_OID => (Hash::Sha384, SignatureScheme::RsaPssSha384),
        SHA512_OID => (Hash::Sha512, SignatureScheme::RsaPssSha512),
        _ => return None,
    };
    if !null_or_absent(digest_params) {
        return None;
    }
    let mut mgf_field = wire::take(&mut fields, 2, 1, true).ok()?.content;
    let (mgf, mgf_params) = parse_algorithm_identifier(wire::seq(&mut mgf_field).ok()?).ok()?;
    wire::finish(mgf_field).ok()?;
    let (mgf_digest, mgf_digest_params) = parse_algorithm_identifier(mgf_params?).ok()?;
    if mgf != MGF1 || mgf_digest != digest || !null_or_absent(mgf_digest_params) {
        return None;
    }
    let salt = wire::take(&mut fields, 2, 2, true).ok()?.content;
    if wire::unwrapped(salt, 2, false).ok()? != [hash.len()] {
        return None;
    }
    // RFC 4055 §3.1 requires verifiers to recognize explicit 1 as well as
    // the absent default. We only emit the latter.
    if !fields.is_empty() {
        let trailer = wire::take(&mut fields, 2, 3, true).ok()?.content;
        if wire::unwrapped(trailer, 2, false).ok()? != [1] {
            return None;
        }
    }
    wire::finish(fields).ok()?;
    Some(scheme)
}

impl Hash {
    const fn len(self) -> u8 {
        match self {
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }

    #[cfg(feature = "pki")]
    fn write_identifier(self, out: &mut Vec<u8>) {
        write_sequence(out, |out| {
            write_oid(
                out,
                match self {
                    Self::Sha256 => SHA256_OID,
                    Self::Sha384 => SHA384_OID,
                    Self::Sha512 => SHA512_OID,
                },
            );
            write_tlv(out, 5, &[]);
        });
    }

    pub(super) fn with_digest<T>(self, message: &[u8], f: impl FnOnce(&[u8]) -> T) -> T {
        match self {
            Self::Sha256 => f(&<[u8; 32]>::from(Sha256::digest(message))),
            Self::Sha384 => f(&<[u8; 48]>::from(Sha384::digest(message))),
            Self::Sha512 => f(&<[u8; 64]>::from(Sha512::digest(message))),
        }
    }
}
