use std::{fmt, sync::Arc};

#[cfg(feature = "pqc")]
use ml_dsa::{MlDsa44, MlDsa65, MlDsa87, VerifyingKey};
#[cfg(feature = "pki")]
use p256::elliptic_curve::rand_core::{TryCryptoRng, TryRng};
#[cfg(feature = "pki")]
use p256::pkcs8::{EncodePublicKey as _, PrivateKeyInfoRef};
use rsa::signature::hazmat::PrehashVerifier as _;
#[cfg(feature = "pki")]
use rsa::signature::{Signer as _, hazmat::PrehashSigner as _};
use rsa::traits::PublicKeyParts as _;
use sha2::{Digest, Sha256, Sha384, Sha512};
#[cfg(feature = "pki")]
use subtle::ConstantTimeEq as _;
#[cfg(feature = "pki")]
use zeroize::{ZeroizeOnDrop, Zeroizing};

#[cfg(all(feature = "pki", feature = "pqc"))]
use super::mldsa::MldsaPrivate;
#[cfg(feature = "pqc")]
use super::mldsa::{self, Variant};
use super::{
    BuilderError, SignatureScheme,
    signature::{Hash, Kind, null_or_absent},
    wire,
};
use crate::der::{
    EC_OID, ED25519_OID, P256_CURVE_OID, P384_CURVE_OID, P521_CURVE_OID, RSA_OID, has_tag,
};
#[cfg(feature = "pki")]
use crate::der::{
    parse_algorithm_identifier, write_bit_string, write_constructed, write_integer_unsigned,
    write_octet_string, write_octet_string_with, write_oid, write_sequence, write_tlv,
};
#[cfg(feature = "pem")]
use crate::pem;
#[cfg(feature = "pki")]
use crate::rsa_components;

const MIN_RSA_BITS: usize = 2048;
const MAX_RSA_BITS: usize = 16_384;

/// Supported subject public-key algorithms.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum KeyAlgorithm {
    /// Ed25519.
    Ed25519,
    /// RFC 9881 ML-DSA-44.
    ///
    /// Requires the `pqc` feature.
    #[cfg(feature = "pqc")]
    MlDsa44,
    /// RFC 9881 ML-DSA-65.
    ///
    /// Requires the `pqc` feature.
    #[cfg(feature = "pqc")]
    MlDsa65,
    /// RFC 9881 ML-DSA-87.
    ///
    /// Requires the `pqc` feature.
    #[cfg(feature = "pqc")]
    MlDsa87,
    /// NIST P-256.
    EcdsaP256,
    /// NIST P-384.
    EcdsaP384,
    /// NIST P-521.
    EcdsaP521,
    /// RSA with the indicated actual modulus size.
    Rsa {
        /// Number of significant bits in the modulus.
        bits: usize,
    },
}

#[cfg(feature = "pki")]
struct OsRng;

#[cfg(feature = "pki")]
impl TryRng for OsRng {
    type Error = BuilderError;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut bytes = [0; 4];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u32::from_le_bytes(bytes))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut bytes = [0; 8];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u64::from_le_bytes(bytes))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        getrandom::fill(dst).map_err(|_| BuilderError::Entropy)
    }
}

#[cfg(feature = "pki")]
impl TryCryptoRng for OsRng {}

#[cfg(feature = "pki")]
#[derive(ZeroizeOnDrop)]
pub(crate) enum PrivateMaterial {
    Ed25519(ed25519_dalek::SigningKey),
    #[cfg(feature = "pqc")]
    MlDsa44(MldsaPrivate<MlDsa44>),
    #[cfg(feature = "pqc")]
    MlDsa65(MldsaPrivate<MlDsa65>),
    #[cfg(feature = "pqc")]
    MlDsa87(MldsaPrivate<MlDsa87>),
    P256(p256::ecdsa::SigningKey),
    P384(p384::ecdsa::SigningKey),
    P521(p521::ecdsa::SigningKey),
    Rsa(rsa::PrivateKey),
}

#[cfg(feature = "pki")]
/// Caller-owned signing key. Crate-owned secret buffers are wiped on drop.
///
/// Upstream pure-Rust backends, including `ml-dsa`, `rsa`, `ecdsa`, and
/// `rfc6979`, can leave transient signing or key-expansion data in stack or
/// heap buffers that this crate cannot wipe. This crate does not wipe
/// caller-owned inputs or copies.
///
/// It is not cloneable or comparable. Unencrypted PKCS#8 export is explicit;
/// the caller must protect any copies it makes.
#[derive(ZeroizeOnDrop)]
pub struct PrivateKey {
    material: PrivateMaterial,
    #[zeroize(skip)]
    public: PublicKey,
}

#[cfg(feature = "pki")]
impl fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PrivateKey([REDACTED])")
    }
}

#[cfg(feature = "pki")]
impl PrivateKey {
    /// Generates a key with system randomness.
    ///
    /// # Errors
    /// Returns a key size, entropy, or backend error immediately.
    pub fn generate(algorithm: KeyAlgorithm) -> Result<Self, BuilderError> {
        match algorithm {
            KeyAlgorithm::Ed25519 => Self::generate_ed25519(),
            #[cfg(feature = "pqc")]
            KeyAlgorithm::MlDsa44 => Self::generate_mldsa44(),
            #[cfg(feature = "pqc")]
            KeyAlgorithm::MlDsa65 => Self::generate_mldsa65(),
            #[cfg(feature = "pqc")]
            KeyAlgorithm::MlDsa87 => Self::generate_mldsa87(),
            KeyAlgorithm::EcdsaP256 => Self::generate_p256(),
            KeyAlgorithm::EcdsaP384 => Self::generate_p384(),
            KeyAlgorithm::EcdsaP521 => Self::generate_p521(),
            KeyAlgorithm::Rsa { bits } => Self::generate_rsa(bits),
        }
    }

    /// Generates an Ed25519 key with system randomness.
    ///
    /// # Errors
    /// Returns an entropy or backend encoding error.
    pub fn generate_ed25519() -> Result<Self, BuilderError> {
        let mut seed = Zeroizing::new([0; 32]);
        OsRng.try_fill_bytes(seed.as_mut())?;
        Self::from_material(PrivateMaterial::Ed25519(
            ed25519_dalek::SigningKey::from_bytes(&seed),
        ))
    }

    /// Generates an ML-DSA-44 key with system randomness.
    ///
    /// Requires the `pqc` feature.
    ///
    /// # Errors
    /// Returns [`BuilderError::Entropy`] if system randomness fails.
    #[cfg(feature = "pqc")]
    pub fn generate_mldsa44() -> Result<Self, BuilderError> {
        Self::from_material(PrivateMaterial::MlDsa44(MldsaPrivate::generate()?))
    }

    /// Generates an ML-DSA-65 key with system randomness.
    ///
    /// Requires the `pqc` feature.
    ///
    /// # Errors
    /// Returns [`BuilderError::Entropy`] if system randomness fails.
    #[cfg(feature = "pqc")]
    pub fn generate_mldsa65() -> Result<Self, BuilderError> {
        Self::from_material(PrivateMaterial::MlDsa65(MldsaPrivate::generate()?))
    }

    /// Generates an ML-DSA-87 key with system randomness.
    ///
    /// Requires the `pqc` feature.
    ///
    /// # Errors
    /// Returns [`BuilderError::Entropy`] if system randomness fails.
    #[cfg(feature = "pqc")]
    pub fn generate_mldsa87() -> Result<Self, BuilderError> {
        Self::from_material(PrivateMaterial::MlDsa87(MldsaPrivate::generate()?))
    }

    /// Generates a NIST P-256 key with system randomness.
    ///
    /// # Errors
    /// Returns an entropy or backend encoding error.
    pub fn generate_p256() -> Result<Self, BuilderError> {
        Self::generate_ec::<32>(0xff, |raw| {
            p256::ecdsa::SigningKey::from_slice(raw)
                .ok()
                .map(PrivateMaterial::P256)
        })
    }

    /// Generates a NIST P-384 key with system randomness.
    ///
    /// # Errors
    /// Returns an entropy or backend encoding error.
    pub fn generate_p384() -> Result<Self, BuilderError> {
        Self::generate_ec::<48>(0xff, |raw| {
            p384::ecdsa::SigningKey::from_slice(raw)
                .ok()
                .map(PrivateMaterial::P384)
        })
    }

    /// Generates a NIST P-521 key with system randomness.
    ///
    /// # Errors
    /// Returns an entropy or backend encoding error.
    pub fn generate_p521() -> Result<Self, BuilderError> {
        Self::generate_ec::<66>(1, |raw| {
            p521::ecdsa::SigningKey::from_slice(raw)
                .ok()
                .map(PrivateMaterial::P521)
        })
    }

    fn generate_ec<const N: usize>(
        high_byte_mask: u8,
        parse_scalar: impl Fn(&[u8]) -> Option<PrivateMaterial>,
    ) -> Result<Self, BuilderError> {
        let mut scalar = Zeroizing::new([0; N]);
        for _ in 0..128 {
            OsRng.try_fill_bytes(scalar.as_mut())?;
            scalar[0] &= high_byte_mask;
            if let Some(key) = parse_scalar(scalar.as_slice()) {
                return Self::from_material(key);
            }
        }
        Err(BuilderError::Entropy)
    }

    /// Generates a two-prime RSA key in `2048..=16384` bits, in 1024-bit increments.
    ///
    /// # Errors
    /// Returns a key size, entropy, or backend error.
    pub fn generate_rsa(bits: usize) -> Result<Self, BuilderError> {
        rsa_size(bits)?;
        if !bits.is_multiple_of(1024) {
            return Err(BuilderError::RsaKeySizeRefused);
        }
        let key = rsa::PrivateKey::new(&mut OsRng, bits).map_err(|error| {
            if error == rsa::Error::Rng {
                BuilderError::Entropy
            } else {
                BuilderError::InvalidKey
            }
        })?;
        Self::from_material(PrivateMaterial::Rsa(key))
    }

    /// Imports exactly one unencrypted PKCS#8 key.
    ///
    /// RSA keys must have two balanced factors accepted by the backend and a
    /// 2048–16384-bit modulus. Import checks component bounds and CRT consistency
    /// but is not a primality certificate for the supplied factors.
    ///
    /// With `pqc`, imports the RFC 9881 seed-only, expanded-only, and combined
    /// formats. Seed-only import derives all key material from the seed.
    /// Combined import compares the supplied expansion with the derived
    /// expansion in constant time. Expanded-only import checks the length,
    /// packed coefficient ranges, public-key hash (`tr`), and low coefficients
    /// (`t0`) against the derived public key and key equation. All forms check
    /// that any embedded public key matches. Prefer seed-only or combined keys
    /// for imports from untrusted sources: without a seed, import cannot check
    /// that the expanded key came from a seed.
    ///
    /// # Errors
    /// Rejects malformed, inconsistent, unsupported, or out-of-policy keys.
    pub fn from_pkcs8_der(der: &[u8]) -> Result<Self, BuilderError> {
        let invalid = |_| BuilderError::InvalidKey;
        let mut fields = wire::document(der).map_err(invalid)?.content;
        let version = wire::take(&mut fields, 0, 2, false).map_err(invalid)?;
        let (oid, params) = parse_algorithm_identifier(wire::seq(&mut fields).map_err(invalid)?)
            .map_err(|()| BuilderError::InvalidKey)?;
        let private = one_asymmetric_key_private(&mut fields).map_err(invalid)?;
        if oid == ED25519_OID {
            if params.is_some() {
                return Err(BuilderError::InvalidKey);
            }
            return import_ed25519(private, one_asymmetric_key_public(version.content, fields)?);
        }
        #[cfg(feature = "pqc")]
        if let Some(variant) = Variant::from_oid(oid) {
            if params.is_some() {
                return Err(BuilderError::InvalidKey);
            }
            let public = one_asymmetric_key_public(version.content, fields)?;
            let material = match variant {
                Variant::MlDsa44 => PrivateMaterial::MlDsa44(MldsaPrivate::import(private)?),
                Variant::MlDsa65 => PrivateMaterial::MlDsa65(MldsaPrivate::import(private)?),
                Variant::MlDsa87 => PrivateMaterial::MlDsa87(MldsaPrivate::import(private)?),
            };
            let key = Self::from_material(material)?;
            if let Some(public) = public
                && !key.public.matches_payload(public)?
            {
                return Err(BuilderError::InvalidKey);
            }
            return Ok(key);
        }
        let info = PrivateKeyInfoRef::try_from(der).map_err(|_| BuilderError::InvalidKey)?;
        let mut inner_public = None;
        let material = match info.algorithm.oid.as_bytes() {
            EC_OID => {
                let curve = info
                    .algorithm
                    .parameters_oid()
                    .map_err(|_| BuilderError::InvalidKey)?;
                let (material, public) = import_ec(curve.as_bytes(), info.private_key.as_bytes())?;
                inner_public = public;
                material
            }
            RSA_OID => {
                if info.algorithm.parameters_any().ok() != Some(p256::pkcs8::der::asn1::Null.into())
                {
                    return Err(BuilderError::InvalidKey);
                }
                PrivateMaterial::Rsa(import_rsa(info.private_key.as_bytes())?)
            }
            _ => return Err(BuilderError::UnsupportedAlgorithm),
        };
        let outer_public = info
            .public_key
            .map(|bits| bits.as_bytes().ok_or(BuilderError::InvalidKey))
            .transpose()?;
        let key = Self::from_material(material)?;
        for encoded in [inner_public, outer_public].into_iter().flatten() {
            if !key.public.matches_payload(encoded)? {
                return Err(BuilderError::InvalidKey);
            }
        }
        Ok(key)
    }

    /// Imports one unencrypted `PRIVATE KEY` PEM block.
    ///
    /// Uses the same ML-DSA checks as [`Self::from_pkcs8_der`], including
    /// consistency checks for expanded-only keys. Prefer seed-only or combined
    /// keys for imports from untrusted sources.
    ///
    /// # Errors
    /// Rejects invalid framing or any key rejected by [`Self::from_pkcs8_der`].
    #[cfg(feature = "pem")]
    pub fn from_pkcs8_pem(pem: &str) -> Result<Self, BuilderError> {
        Self::from_pkcs8_der(&pem::decode_der_zeroizing(pem, "PRIVATE KEY")?)
    }

    /// Imports an unencrypted PKCS#1 (`RSAPrivateKey`) DER key.
    ///
    /// Applies the same RSA size (`2048..=16384` bits) and component checks as
    /// [`Self::from_pkcs8_der`].
    ///
    /// # Errors
    /// Rejects malformed, inconsistent, or out-of-policy RSA keys.
    pub fn from_pkcs1_der(der: &[u8]) -> Result<Self, BuilderError> {
        Self::from_material(PrivateMaterial::Rsa(import_rsa(der)?))
    }

    /// Imports an unencrypted `RSA PRIVATE KEY` PEM block (PKCS#1).
    ///
    /// # Errors
    /// Rejects invalid framing or any key rejected by [`Self::from_pkcs1_der`].
    #[cfg(feature = "pem")]
    pub fn from_pkcs1_pem(pem: &str) -> Result<Self, BuilderError> {
        Self::from_pkcs1_der(&pem::decode_der_zeroizing(pem, "RSA PRIVATE KEY")?)
    }

    /// Imports an unencrypted SEC1 (`ECPrivateKey`, RFC 5915) DER key with an
    /// explicit `[0]` named-curve OID (P-256, P-384, or P-521).
    ///
    /// # Errors
    /// Rejects malformed SEC1 keys, missing or unsupported curve OIDs, or
    /// mismatched embedded public keys.
    pub fn from_sec1_der(der: &[u8]) -> Result<Self, BuilderError> {
        let invalid = |_| BuilderError::InvalidKey;
        let mut fields = wire::document(der).map_err(invalid)?.content;
        let version = wire::take(&mut fields, 0, 2, false).map_err(invalid)?;
        if version.content != [1] {
            return Err(BuilderError::InvalidKey);
        }
        let _private = wire::take(&mut fields, 0, 4, false).map_err(invalid)?;
        if fields.first() != Some(&0xa0) {
            return Err(BuilderError::UnsupportedAlgorithm);
        }
        let params = wire::take(&mut fields, 2, 0, true).map_err(invalid)?;
        let mut params_inner = params.content;
        let curve = wire::take(&mut params_inner, 0, 6, false).map_err(invalid)?;
        wire::finish(params_inner).map_err(invalid)?;
        let (material, inner_public) = import_ec(curve.content, der)?;
        let key = Self::from_material(material)?;
        if let Some(encoded) = inner_public
            && !key.public.matches_payload(encoded)?
        {
            return Err(BuilderError::InvalidKey);
        }
        Ok(key)
    }

    /// Imports an unencrypted `EC PRIVATE KEY` PEM block (SEC1 / RFC 5915).
    ///
    /// # Errors
    /// Rejects invalid framing or any key rejected by [`Self::from_sec1_der`].
    #[cfg(feature = "pem")]
    pub fn from_sec1_pem(pem: &str) -> Result<Self, BuilderError> {
        Self::from_sec1_der(&pem::decode_der_zeroizing(pem, "EC PRIVATE KEY")?)
    }

    /// Exports this key as password-protected RFC 5958 `EncryptedPrivateKeyInfo` DER
    /// using PBES2 (`PBKDF2-HMAC-SHA256` with 100,000 iterations + `AES-256-CBC`).
    ///
    /// # Errors
    /// Rejects an empty or oversized passphrase, entropy failures, or encoding errors.
    #[cfg(feature = "pkcs12")]
    pub fn to_encrypted_pkcs8_der(
        &self,
        passphrase: &str,
    ) -> Result<Zeroizing<Vec<u8>>, BuilderError> {
        let pkcs8 = self.to_pkcs8_der()?;
        crate::pkcs12::encode_encrypted_pkcs8(pkcs8, passphrase, 100_000)
            .map_err(|_| BuilderError::Encoding)
    }

    /// Exports this key as a password-protected `ENCRYPTED PRIVATE KEY` PEM block.
    ///
    /// # Errors
    /// Returns the same errors as [`Self::to_encrypted_pkcs8_der`] or PEM errors.
    #[cfg(all(feature = "pkcs12", feature = "pem"))]
    pub fn to_encrypted_pkcs8_pem(
        &self,
        passphrase: &str,
    ) -> Result<Zeroizing<String>, BuilderError> {
        let der = self.to_encrypted_pkcs8_der(passphrase)?;
        Ok(pem::encode_zeroizing("ENCRYPTED PRIVATE KEY", &der)?)
    }

    /// Imports a password-protected RFC 5958 `EncryptedPrivateKeyInfo` DER key
    /// encrypted with PBES2 (`PBKDF2-HMAC-SHA256` + `AES-256-CBC`).
    ///
    /// Enforces [`crate::Pkcs12ImportPolicy::strict`] KDF salt and iteration bounds.
    ///
    /// # Errors
    /// Rejects legacy encryption algorithms, out-of-policy KDF parameters, wrong
    /// passphrases, or malformed inner PKCS#8 keys.
    #[cfg(feature = "pkcs12")]
    pub fn from_encrypted_pkcs8_der(der: &[u8], passphrase: &str) -> Result<Self, BuilderError> {
        let policy = crate::Pkcs12ImportPolicy::strict();
        let pkcs8 = crate::pkcs12::decode_encrypted_pkcs8(der, passphrase, &policy)
            .map_err(|_| BuilderError::InvalidKey)?;
        Self::from_pkcs8_der(&pkcs8)
    }

    /// Imports a password-protected `ENCRYPTED PRIVATE KEY` PEM block.
    ///
    /// # Errors
    /// Rejects invalid framing or any key rejected by [`Self::from_encrypted_pkcs8_der`].
    #[cfg(all(feature = "pkcs12", feature = "pem"))]
    pub fn from_encrypted_pkcs8_pem(pem: &str, passphrase: &str) -> Result<Self, BuilderError> {
        let der = pem::decode_der_zeroizing(pem, "ENCRYPTED PRIVATE KEY")?;
        Self::from_encrypted_pkcs8_der(&der, passphrase)
    }

    /// Runs a 20-base Miller-Rabin probable-primality check on imported RSA prime
    /// factors (error probability `< 2^-40`) in addition to CRT validation.
    ///
    /// Returns `Ok(())` immediately for non-RSA keys. Call this on untrusted RSA
    /// import paths where composite factors must be rejected.
    ///
    /// # Errors
    /// Returns [`BuilderError::InvalidKey`] if an RSA prime factor fails validation
    /// or probable-primality testing.
    pub fn verify_rsa_primality(&self) -> Result<(), BuilderError> {
        match &self.material {
            PrivateMaterial::Rsa(key) => rsa_components::verify_primality(key)
                .then_some(())
                .ok_or(BuilderError::InvalidKey),
            _ => Ok(()),
        }
    }

    #[cfg(feature = "ssh-keypair")]
    pub(crate) fn from_rsa_pkcs1_der(der: &[u8]) -> Result<Self, BuilderError> {
        Self::from_pkcs1_der(der)
    }

    pub(crate) fn from_material(material: PrivateMaterial) -> Result<Self, BuilderError> {
        let (public, spki) = match &material {
            PrivateMaterial::Ed25519(key) => {
                let public = key.verifying_key();
                let mut der = Vec::with_capacity(44);
                write_sequence(&mut der, |out| {
                    out.extend_from_slice(crate::ED25519_ALGORITHM_IDENTIFIER);
                    write_bit_string(out, public.as_bytes());
                });
                return Ok(Self {
                    public: PublicKey::with_bits(
                        PublicMaterial::Ed25519(public),
                        der,
                        public.as_bytes(),
                    ),
                    material,
                });
            }
            #[cfg(feature = "pqc")]
            PrivateMaterial::MlDsa44(key) => {
                let public = mldsa_spki(key.public(), Variant::MlDsa44, PublicMaterial::MlDsa44);
                return Ok(Self { material, public });
            }
            #[cfg(feature = "pqc")]
            PrivateMaterial::MlDsa65(key) => {
                let public = mldsa_spki(key.public(), Variant::MlDsa65, PublicMaterial::MlDsa65);
                return Ok(Self { material, public });
            }
            #[cfg(feature = "pqc")]
            PrivateMaterial::MlDsa87(key) => {
                let public = mldsa_spki(key.public(), Variant::MlDsa87, PublicMaterial::MlDsa87);
                return Ok(Self { material, public });
            }
            PrivateMaterial::P256(key) => {
                let public = key.verifying_key();
                (PublicMaterial::P256(*public), public.to_public_key_der())
            }
            PrivateMaterial::P384(key) => {
                let public = key.verifying_key();
                (PublicMaterial::P384(*public), public.to_public_key_der())
            }
            PrivateMaterial::P521(key) => {
                let public = key.verifying_key();
                (PublicMaterial::P521(*public), public.to_public_key_der())
            }
            PrivateMaterial::Rsa(key) => {
                let public = key.to_public_key();
                let spki = rsa_components::encode_spki(&public);
                (PublicMaterial::Rsa(public), spki)
            }
        };
        let der = spki.map_err(|_| BuilderError::Encoding)?.into_vec();
        Ok(Self {
            material,
            public: PublicKey::from_material(public, der)?,
        })
    }

    /// Returns the key algorithm.
    #[must_use]
    pub fn algorithm(&self) -> KeyAlgorithm {
        self.public.algorithm()
    }

    /// Returns the default scheme for the key: curve-appropriate ECDSA, pure
    /// Ed25519, pure ML-DSA matching the key's parameter set, or RSA PKCS#1
    /// v1.5 with SHA-256.
    #[must_use]
    pub fn default_signature_scheme(&self) -> SignatureScheme {
        match self.algorithm() {
            KeyAlgorithm::Ed25519 => SignatureScheme::Ed25519,
            #[cfg(feature = "pqc")]
            KeyAlgorithm::MlDsa44 => SignatureScheme::MlDsa44,
            #[cfg(feature = "pqc")]
            KeyAlgorithm::MlDsa65 => SignatureScheme::MlDsa65,
            #[cfg(feature = "pqc")]
            KeyAlgorithm::MlDsa87 => SignatureScheme::MlDsa87,
            KeyAlgorithm::EcdsaP256 => SignatureScheme::EcdsaSha256,
            KeyAlgorithm::EcdsaP384 => SignatureScheme::EcdsaSha384,
            KeyAlgorithm::EcdsaP521 => SignatureScheme::EcdsaSha512,
            KeyAlgorithm::Rsa { .. } => SignatureScheme::RsaPkcs1Sha256,
        }
    }

    /// Returns the precomputed public key without deriving it again.
    #[must_use]
    pub fn public_key(&self) -> PublicKey {
        self.public.clone()
    }

    /// Exports unencrypted PKCS#8 DER in a zeroizing buffer.
    ///
    /// ML-DSA keys export in seed-only form when a seed is available, or
    /// expanded-only form otherwise.
    ///
    /// # Errors
    /// Returns [`BuilderError::Encoding`] if the backend cannot encode the key.
    pub fn to_pkcs8_der(&self) -> Result<Zeroizing<Vec<u8>>, BuilderError> {
        Ok(match &self.material {
            PrivateMaterial::Ed25519(key) => export_ed25519(key),
            #[cfg(feature = "pqc")]
            PrivateMaterial::MlDsa44(key) => key.export(Variant::MlDsa44),
            #[cfg(feature = "pqc")]
            PrivateMaterial::MlDsa65(key) => key.export(Variant::MlDsa65),
            #[cfg(feature = "pqc")]
            PrivateMaterial::MlDsa87(key) => key.export(Variant::MlDsa87),
            PrivateMaterial::P256(key) => export_ec(
                P256_CURVE_OID,
                &Zeroizing::new(key.to_bytes()),
                key.verifying_key().to_sec1_point(false).as_bytes(),
            ),
            PrivateMaterial::P384(key) => export_ec(
                P384_CURVE_OID,
                &Zeroizing::new(key.to_bytes()),
                key.verifying_key().to_sec1_point(false).as_bytes(),
            ),
            PrivateMaterial::P521(key) => export_ec(
                P521_CURVE_OID,
                &Zeroizing::new(key.to_bytes()),
                key.verifying_key().to_sec1_point(false).as_bytes(),
            ),
            PrivateMaterial::Rsa(key) => rsa_components::encode_pkcs8(key)
                .map_err(|_| BuilderError::Encoding)?
                .to_bytes(),
        })
    }

    /// Exports unencrypted PKCS#8 PEM in a zeroizing buffer.
    ///
    /// # Errors
    /// Returns an encoding error if the key cannot be exported.
    #[cfg(feature = "pem")]
    pub fn to_pkcs8_pem(&self) -> Result<Zeroizing<String>, BuilderError> {
        Ok(pem::encode_zeroizing("PRIVATE KEY", &self.to_pkcs8_der()?)?)
    }

    pub(super) fn max_signature_len(&self) -> usize {
        match self.algorithm() {
            KeyAlgorithm::Ed25519 => 64,
            #[cfg(feature = "pqc")]
            KeyAlgorithm::MlDsa44 => 2420,
            #[cfg(feature = "pqc")]
            KeyAlgorithm::MlDsa65 => 3309,
            #[cfg(feature = "pqc")]
            KeyAlgorithm::MlDsa87 => 4627,
            // Maximum DER SEQUENCE of two positive scalar INTEGERs.
            KeyAlgorithm::EcdsaP256 => 72,
            KeyAlgorithm::EcdsaP384 => 104,
            KeyAlgorithm::EcdsaP521 => 139,
            KeyAlgorithm::Rsa { bits } => bits.div_ceil(8),
        }
    }

    pub(super) fn sign(
        &self,
        scheme: SignatureScheme,
        message: &[u8],
    ) -> Result<Vec<u8>, BuilderError> {
        match (&self.material, scheme.kind()) {
            (PrivateMaterial::Ed25519(key), Kind::Ed25519) => key
                .try_sign(message)
                .map(|sig| sig.to_bytes().to_vec())
                .map_err(|_| BuilderError::SigningFailed),
            #[cfg(feature = "pqc")]
            (PrivateMaterial::MlDsa44(key), Kind::MlDsa(Variant::MlDsa44)) => key.sign(message),
            #[cfg(feature = "pqc")]
            (PrivateMaterial::MlDsa65(key), Kind::MlDsa(Variant::MlDsa65)) => key.sign(message),
            #[cfg(feature = "pqc")]
            (PrivateMaterial::MlDsa87(key), Kind::MlDsa(Variant::MlDsa87)) => key.sign(message),
            (PrivateMaterial::P256(key), Kind::Ecdsa(hash)) => {
                hash.with_digest(message, |digest| {
                    let sig: p256::ecdsa::DerSignature = key
                        .sign_prehash(digest)
                        .map_err(|_| BuilderError::SigningFailed)?;
                    Ok(sig.as_bytes().to_vec())
                })
            }
            (PrivateMaterial::P384(key), Kind::Ecdsa(hash)) => {
                hash.with_digest(message, |digest| {
                    let sig: p384::ecdsa::DerSignature = key
                        .sign_prehash(digest)
                        .map_err(|_| BuilderError::SigningFailed)?;
                    Ok(sig.as_bytes().to_vec())
                })
            }
            (PrivateMaterial::P521(key), Kind::Ecdsa(hash)) => {
                hash.with_digest(message, |digest| {
                    let sig: p521::ecdsa::DerSignature = key
                        .sign_prehash(digest)
                        .map_err(|_| BuilderError::SigningFailed)?;
                    Ok(sig.as_bytes().to_vec())
                })
            }
            (PrivateMaterial::Rsa(key), kind @ (Kind::RsaPkcs1(_) | Kind::RsaPss(_))) => {
                sign_rsa(key, kind, message)
            }
            _ => Err(BuilderError::UnsupportedAlgorithm),
        }
    }
}

#[derive(PartialEq)]
enum PublicMaterial {
    Ed25519(ed25519_dalek::VerifyingKey),
    #[cfg(feature = "pqc")]
    MlDsa44(VerifyingKey<MlDsa44>),
    #[cfg(feature = "pqc")]
    MlDsa65(VerifyingKey<MlDsa65>),
    #[cfg(feature = "pqc")]
    MlDsa87(VerifyingKey<MlDsa87>),
    P256(p256::ecdsa::VerifyingKey),
    P384(p384::ecdsa::VerifyingKey),
    P521(p521::ecdsa::VerifyingKey),
    Rsa(rsa::PublicKey),
}

struct PublicKeyData {
    material: PublicMaterial,
    der: Vec<u8>,
    key_identifier: [u8; 20],
}

/// Validated public key and its original DER `SubjectPublicKeyInfo`.
///
/// Equality compares the SPKI encoding. Use [`Self::same_key`] to compare
/// normalized public key components across accepted encodings.
#[derive(Clone)]
pub struct PublicKey(Arc<PublicKeyData>);

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublicKey")
            .field("algorithm", &self.algorithm())
            .finish_non_exhaustive()
    }
}

impl PartialEq for PublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.as_spki_der() == other.as_spki_der()
    }
}

impl Eq for PublicKey {}

impl PublicKey {
    #[cfg(feature = "pki")]
    pub(crate) fn matches_payload(&self, bytes: &[u8]) -> Result<bool, BuilderError> {
        let (_, original) = spki_fields(self.as_spki_der())?;
        if original == bytes {
            return Ok(true);
        }
        // An embedded EC public key may use either point encoding.
        Ok(match &self.0.material {
            PublicMaterial::P256(key) => key.to_sec1_point(true).as_bytes() == bytes,
            PublicMaterial::P384(key) => key.to_sec1_point(true).as_bytes() == bytes,
            PublicMaterial::P521(key) => key.to_sec1_point(true).as_bytes() == bytes,
            _ => false,
        })
    }

    /// Imports exactly one DER SPKI with a supported, validated public key.
    ///
    /// RSA modulus sizes are 2048–16384 bits; the RSA backend bounds the odd
    /// public exponent to `3..=(2^33 - 1)`.
    ///
    /// # Errors
    /// Rejects invalid DER, unsupported algorithms, or invalid key components.
    pub fn from_spki_der(der: &[u8]) -> Result<Self, BuilderError> {
        let (spki, bits) = spki_fields(der)?;
        #[cfg(feature = "pqc")]
        if let Some(variant) = spki.mldsa {
            let material = match variant {
                Variant::MlDsa44 => PublicMaterial::MlDsa44(mldsa::decode_public(bits)?),
                Variant::MlDsa65 => PublicMaterial::MlDsa65(mldsa::decode_public(bits)?),
                Variant::MlDsa87 => PublicMaterial::MlDsa87(mldsa::decode_public(bits)?),
            };
            return Ok(Self::with_bits(material, der.to_vec(), bits));
        }
        let material = match spki.oid {
            ED25519_OID if spki.params.is_none() => {
                let bytes = bits.try_into().map_err(|_| BuilderError::InvalidKey)?;
                let key = ed25519_dalek::VerifyingKey::from_bytes(bytes)
                    .map_err(|_| BuilderError::InvalidKey)?;
                if key.is_weak() || key.to_edwards().compress().to_bytes() != *bytes {
                    return Err(BuilderError::InvalidKey);
                }
                PublicMaterial::Ed25519(key)
            }
            EC_OID => match spki
                .params
                .filter(|p| has_tag(*p, 0, 6, false))
                .map(|p| p.content)
            {
                Some(P256_CURVE_OID) => PublicMaterial::P256(
                    p256::ecdsa::VerifyingKey::from_sec1_bytes(bits)
                        .map_err(|_| BuilderError::InvalidKey)?,
                ),
                Some(P384_CURVE_OID) => PublicMaterial::P384(
                    p384::ecdsa::VerifyingKey::from_sec1_bytes(bits)
                        .map_err(|_| BuilderError::InvalidKey)?,
                ),
                Some(P521_CURVE_OID) => PublicMaterial::P521(
                    p521::ecdsa::VerifyingKey::from_sec1_bytes(bits)
                        .map_err(|_| BuilderError::InvalidKey)?,
                ),
                _ => return Err(BuilderError::UnsupportedAlgorithm),
            },
            RSA_OID if null_or_absent(spki.params) => PublicMaterial::Rsa(parse_rsa_public(bits)?),
            _ => return Err(BuilderError::UnsupportedAlgorithm),
        };
        Ok(Self::with_bits(material, der.to_vec(), bits))
    }

    /// Imports a single `PUBLIC KEY` PEM block.
    ///
    /// # Errors
    /// Rejects invalid framing or an invalid or unsupported public key.
    #[cfg(feature = "pem")]
    pub fn from_spki_pem(pem: &str) -> Result<Self, BuilderError> {
        Self::from_spki_der(&pem::decode_der(pem, "PUBLIC KEY")?)
    }

    #[cfg(feature = "pki")]
    fn from_material(material: PublicMaterial, der: Vec<u8>) -> Result<Self, BuilderError> {
        let (_, bits) = spki_fields(&der)?;
        let key_identifier = key_identifier(bits);
        Ok(Self(Arc::new(PublicKeyData {
            material,
            der,
            key_identifier,
        })))
    }

    fn with_bits(material: PublicMaterial, der: Vec<u8>, bits: &[u8]) -> Self {
        Self(Arc::new(PublicKeyData {
            material,
            der,
            key_identifier: key_identifier(bits),
        }))
    }

    /// Borrows the original DER SPKI.
    #[must_use]
    pub fn as_spki_der(&self) -> &[u8] {
        &self.0.der
    }

    /// Encodes the SPKI as `PUBLIC KEY` PEM.
    ///
    /// # Errors
    /// Returns an error if the PEM encoder rejects the payload.
    #[cfg(feature = "pem")]
    pub fn to_spki_pem(&self) -> Result<String, BuilderError> {
        Ok(pem::encode("PUBLIC KEY", self.as_spki_der())?)
    }

    /// Returns the decoded public-key algorithm.
    #[must_use]
    pub fn algorithm(&self) -> KeyAlgorithm {
        match &self.0.material {
            PublicMaterial::Ed25519(_) => KeyAlgorithm::Ed25519,
            #[cfg(feature = "pqc")]
            PublicMaterial::MlDsa44(_) => KeyAlgorithm::MlDsa44,
            #[cfg(feature = "pqc")]
            PublicMaterial::MlDsa65(_) => KeyAlgorithm::MlDsa65,
            #[cfg(feature = "pqc")]
            PublicMaterial::MlDsa87(_) => KeyAlgorithm::MlDsa87,
            PublicMaterial::P256(_) => KeyAlgorithm::EcdsaP256,
            PublicMaterial::P384(_) => KeyAlgorithm::EcdsaP384,
            PublicMaterial::P521(_) => KeyAlgorithm::EcdsaP521,
            PublicMaterial::Rsa(key) => KeyAlgorithm::Rsa {
                bits: key.n().bit_width_vartime() as usize,
            },
        }
    }

    /// Returns SHA-256 truncated to 20 bytes over the SPKI BIT STRING payload.
    #[must_use]
    pub fn key_identifier(&self) -> [u8; 20] {
        self.0.key_identifier
    }

    /// Compares decoded public key components, not the SPKI encoding.
    #[must_use]
    pub fn same_key(&self, other: &Self) -> bool {
        self.0.material == other.0.material
    }

    /// Verifies a signature over `message` using the given scheme.
    ///
    /// ECDSA signatures use the DER `(r, s)` form. ML-DSA uses raw FIPS 204
    /// signatures and an empty context. This verifies only the signature.
    ///
    /// # Errors
    /// Returns [`BuilderError::InvalidSignature`] for a malformed or incorrect
    /// signature or [`BuilderError::UnsupportedAlgorithm`] for an incompatible scheme.
    pub fn verify_signature(
        &self,
        scheme: SignatureScheme,
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), BuilderError> {
        let kind = scheme.kind();
        if matches!(
            (&self.0.material, kind),
            (
                PublicMaterial::P256(_) | PublicMaterial::P384(_) | PublicMaterial::P521(_),
                Kind::Ecdsa(_)
            )
        ) {
            // Bound work and reject noncanonical, trailing or non-der data before the backend.
            if signature.len() > 141 || wire::document(signature).is_err() {
                return Err(BuilderError::InvalidSignature);
            }
        }
        match (&self.0.material, kind) {
            (PublicMaterial::Ed25519(key), Kind::Ed25519) => {
                let sig = ed25519_dalek::Signature::from_slice(signature)
                    .map_err(|_| BuilderError::InvalidSignature)?;
                key.verify_strict(message, &sig)
                    .map_err(|_| BuilderError::InvalidSignature)
            }
            #[cfg(feature = "pqc")]
            (PublicMaterial::MlDsa44(key), Kind::MlDsa(Variant::MlDsa44)) => {
                mldsa::verify(key, message, signature)
            }
            #[cfg(feature = "pqc")]
            (PublicMaterial::MlDsa65(key), Kind::MlDsa(Variant::MlDsa65)) => {
                mldsa::verify(key, message, signature)
            }
            #[cfg(feature = "pqc")]
            (PublicMaterial::MlDsa87(key), Kind::MlDsa(Variant::MlDsa87)) => {
                mldsa::verify(key, message, signature)
            }
            (PublicMaterial::P256(key), Kind::Ecdsa(hash)) => {
                let sig = p256::ecdsa::DerSignature::from_bytes(signature)
                    .map_err(|_| BuilderError::InvalidSignature)?;
                hash.with_digest(message, |digest| key.verify_prehash(digest, &sig))
                    .map_err(|_| BuilderError::InvalidSignature)
            }
            (PublicMaterial::P384(key), Kind::Ecdsa(hash)) => {
                let sig = p384::ecdsa::DerSignature::from_bytes(signature)
                    .map_err(|_| BuilderError::InvalidSignature)?;
                hash.with_digest(message, |digest| key.verify_prehash(digest, &sig))
                    .map_err(|_| BuilderError::InvalidSignature)
            }
            (PublicMaterial::P521(key), Kind::Ecdsa(hash)) => {
                let sig = p521::ecdsa::DerSignature::from_bytes(signature)
                    .map_err(|_| BuilderError::InvalidSignature)?;
                hash.with_digest(message, |digest| key.verify_prehash(digest, &sig))
                    .map_err(|_| BuilderError::InvalidSignature)
            }
            (PublicMaterial::Rsa(key), kind @ (Kind::RsaPkcs1(_) | Kind::RsaPss(_))) => {
                verify_rsa(key, kind, message, signature)
            }
            _ => Err(BuilderError::UnsupportedAlgorithm),
        }
    }
}

#[cfg(all(feature = "pki", feature = "pqc"))]
fn mldsa_spki<P: ml_dsa::MlDsaParams>(
    key: VerifyingKey<P>,
    variant: Variant,
    material: impl FnOnce(VerifyingKey<P>) -> PublicMaterial,
) -> PublicKey {
    let bits = key.encode();
    let algorithm = variant.algorithm_der();
    let size = crate::der::tlv_size(algorithm.len() + crate::der::tlv_size(bits.len() + 1));
    let mut der = Vec::with_capacity(size);
    write_sequence(&mut der, |out| {
        out.extend_from_slice(algorithm);
        write_bit_string(out, &bits);
    });
    PublicKey::with_bits(material(key), der, &bits)
}

fn key_identifier(bits: &[u8]) -> [u8; 20] {
    let mut id = [0; 20];
    id.copy_from_slice(&Sha256::digest(bits)[..20]);
    id
}

fn spki_fields(der: &[u8]) -> Result<(wire::Spki<'_>, &[u8]), BuilderError> {
    let parse = || {
        let spki = wire::parse_spki(wire::document(der)?.content)?;
        let bits = wire::bit_bytes(spki.bits)?;
        Ok::<_, crate::der::DerError>((spki, bits))
    };
    parse().map_err(|_| BuilderError::InvalidKey)
}

#[cfg(feature = "pki")]
fn one_asymmetric_key_private<'a>(fields: &mut &'a [u8]) -> Result<&'a [u8], crate::der::DerError> {
    let private = wire::take(fields, 0, 4, false)?.content;
    if matches!(fields.first(), Some(0x80 | 0xa0)) {
        let attrs = wire::take(fields, 2, 0, true)?;
        validate_pkcs8_attributes(attrs.content)?;
    }
    // The EC/RSA decoder permits future extension fields. An attributes
    // field is not an extension and may occur only once, before the public key.
    let mut tail = *fields;
    while !tail.is_empty() {
        let field = wire::take_any(&mut tail)?;
        if field.class == 2 && field.number == 0 {
            return Err(crate::der::DerError);
        }
    }
    Ok(private)
}

#[cfg(feature = "pki")]
fn one_asymmetric_key_public<'a>(
    version: &[u8],
    mut fields: &'a [u8],
) -> Result<Option<&'a [u8]>, BuilderError> {
    let invalid = |_| BuilderError::InvalidKey;
    let public = match version {
        [0] => None,
        [1] => {
            let bits = wire::take(&mut fields, 2, 1, false).map_err(invalid)?;
            let [0, public @ ..] = bits.content else {
                return Err(BuilderError::InvalidKey);
            };
            Some(public)
        }
        _ => return Err(BuilderError::InvalidKey),
    };
    wire::finish(fields).map_err(invalid)?;
    Ok(public)
}

#[cfg(feature = "pki")]
fn validate_pkcs8_attributes(mut attrs: &[u8]) -> Result<(), crate::der::DerError> {
    use crate::der::DerError;

    let mut previous = None;
    while !attrs.is_empty() {
        let attribute = wire::seq(&mut attrs)?;
        // The document validator orders the universal attrValues SET OF,
        // but cannot recognize the outer IMPLICIT [0] as another SET OF.
        if previous.is_some_and(|prev| prev > attribute.encoded) {
            return Err(DerError);
        }
        previous = Some(attribute.encoded);
        let mut fields = attribute.content;
        wire::take(&mut fields, 0, 6, false)?;
        wire::take(&mut fields, 0, 17, true)?;
        wire::finish(fields)?;
    }
    Ok(())
}

#[cfg(feature = "pki")]
fn import_ed25519(private: &[u8], public: Option<&[u8]>) -> Result<PrivateKey, BuilderError> {
    let seed: &[u8; 32] = wire::unwrapped(private, 4, false)
        .map_err(|_| BuilderError::InvalidKey)?
        .try_into()
        .map_err(|_| BuilderError::InvalidKey)?;
    let seed = Zeroizing::new(*seed);
    let key = ed25519_dalek::SigningKey::from_bytes(&seed);
    if public.is_some_and(|bytes| bytes != key.verifying_key().as_bytes()) {
        return Err(BuilderError::InvalidKey);
    }
    PrivateKey::from_material(PrivateMaterial::Ed25519(key))
}

#[cfg(feature = "pki")]
fn export_ed25519(key: &ed25519_dalek::SigningKey) -> Zeroizing<Vec<u8>> {
    // RFC 8410 OneAsymmetricKey v2. Reserve before copying the seed so the
    // allocation never grows while it contains secret bytes.
    let mut out = Zeroizing::new(Vec::with_capacity(96));
    let seed = Zeroizing::new(key.to_bytes());
    write_sequence(&mut out, |out| {
        write_integer_unsigned(out, &[1]);
        out.extend_from_slice(crate::ED25519_ALGORITHM_IDENTIFIER);
        write_octet_string_with(out, |out| write_octet_string(out, seed.as_slice()));
        let mut public = [0; 33]; // zero unused bits, then the encoded point
        public[1..].copy_from_slice(key.verifying_key().as_bytes());
        write_tlv(out, 0x81, &public);
    });
    out
}

#[cfg(feature = "pki")]
fn import_ec<'a>(
    curve: &[u8],
    der: &'a [u8],
) -> Result<(PrivateMaterial, Option<&'a [u8]>), BuilderError> {
    // Parse the RFC 5915 fields without deriving the public point just to
    // check the optional copy. The signing key derives it once below.
    let fields = || {
        let mut fields = wire::document(der)?.content;
        if wire::take(&mut fields, 0, 2, false)?.content != [1] {
            return Err(crate::der::DerError);
        }
        let scalar = wire::take(&mut fields, 0, 4, false)?.content;
        if fields.first() == Some(&0xa0) {
            let params = wire::take(&mut fields, 2, 0, true)?.content;
            if wire::unwrapped(params, 6, false)? != curve {
                return Err(crate::der::DerError);
            }
        }
        let public = if fields.is_empty() {
            None
        } else {
            let wrapper = wire::take(&mut fields, 2, 1, true)?.content;
            Some(wire::bit_bytes(
                crate::der::DerCursor::new(wrapper).read_exact_tlv()?,
            )?)
        };
        wire::finish(fields)?;
        Ok::<_, crate::der::DerError>((scalar, public))
    };
    let (scalar, public) = fields().map_err(|_| BuilderError::InvalidKey)?;
    let material = match curve {
        P256_CURVE_OID if scalar.len() == 32 => p256::ecdsa::SigningKey::from_slice(scalar)
            .ok()
            .map(PrivateMaterial::P256),
        P384_CURVE_OID if scalar.len() == 48 => p384::ecdsa::SigningKey::from_slice(scalar)
            .ok()
            .map(PrivateMaterial::P384),
        P521_CURVE_OID if scalar.len() == 66 => p521::ecdsa::SigningKey::from_slice(scalar)
            .ok()
            .map(PrivateMaterial::P521),
        P256_CURVE_OID | P384_CURVE_OID | P521_CURVE_OID => None,
        _ => return Err(BuilderError::UnsupportedAlgorithm),
    }
    .ok_or(BuilderError::InvalidKey)?;
    Ok((material, public))
}

#[cfg(feature = "pki")]
fn export_ec(curve: &[u8], secret: &[u8], public: &[u8]) -> Zeroizing<Vec<u8>> {
    // The largest supported encoding (P-521, uncompressed public point)
    // uses fewer than 256 bytes. Reserve before copying the scalar.
    let mut out = Zeroizing::new(Vec::with_capacity(256));
    write_sequence(&mut out, |out| {
        write_integer_unsigned(out, &[0]);
        write_sequence(out, |out| {
            write_oid(out, EC_OID);
            write_oid(out, curve);
        });
        write_octet_string_with(out, |out| {
            write_sequence(out, |out| {
                write_integer_unsigned(out, &[1]);
                write_octet_string(out, secret);
                write_constructed(out, 0xa1, |out| write_bit_string(out, public));
            });
        });
    });
    out
}

fn rsa_size(bits: usize) -> Result<(), BuilderError> {
    if !(MIN_RSA_BITS..=MAX_RSA_BITS).contains(&bits) {
        return Err(BuilderError::RsaKeySizeRefused);
    }
    Ok(())
}

fn rsa_integer<'a>(fields: &mut &'a [u8]) -> Result<&'a [u8], BuilderError> {
    let value = wire::take_any(fields)
        .and_then(wire::magnitude)
        .map_err(|_| BuilderError::InvalidKey)?;
    if value.is_empty() {
        return Err(BuilderError::InvalidKey);
    }
    Ok(value)
}

fn rsa_modulus<'a>(fields: &mut &'a [u8]) -> Result<(&'a [u8], usize), BuilderError> {
    let modulus = rsa_integer(fields)?;
    let bits = modulus.len() * 8 - modulus[0].leading_zeros() as usize;
    rsa_size(bits)?;
    if modulus.last().is_none_or(|byte| byte & 1 == 0) {
        return Err(BuilderError::InvalidKey);
    }
    Ok((modulus, bits))
}

fn rsa_exponent<'a>(fields: &mut &'a [u8]) -> Result<&'a [u8], BuilderError> {
    let exponent = rsa_integer(fields)?;
    // Match the backend maximum before allocating a big integer.
    if exponent.len() > 5
        || (exponent.len() == 5 && exponent[0] != 1)
        || exponent == [1]
        || exponent.last().is_none_or(|byte| byte & 1 == 0)
    {
        return Err(BuilderError::InvalidKey);
    }
    Ok(exponent)
}

fn parse_rsa_public(der: &[u8]) -> Result<rsa::PublicKey, BuilderError> {
    let mut fields = wire::document(der)
        .map_err(|_| BuilderError::InvalidKey)?
        .content;
    let (modulus, _) = rsa_modulus(&mut fields)?;
    let exponent = rsa_exponent(&mut fields)?;
    wire::finish(fields).map_err(|_| BuilderError::InvalidKey)?;
    let uint = |bytes: &[u8]| {
        let bits = u32::try_from(bytes.len() * 8).map_err(|_| BuilderError::InvalidKey)?;
        rsa::BoxedUint::from_be_slice(bytes, bits).map_err(|_| BuilderError::InvalidKey)
    };
    rsa::PublicKey::new_with_size_limits(
        uint(modulus)?,
        uint(exponent)?,
        MIN_RSA_BITS..=MAX_RSA_BITS,
    )
    .map_err(|_| BuilderError::InvalidKey)
}

#[cfg(feature = "pki")]
fn import_rsa(pkcs1: &[u8]) -> Result<rsa::PrivateKey, BuilderError> {
    let mut fields = wire::document(pkcs1)
        .map_err(|_| BuilderError::InvalidKey)?
        .content;
    let version = wire::take(&mut fields, 0, 2, false).map_err(|_| BuilderError::InvalidKey)?;
    if version.content != [0] {
        return Err(BuilderError::InvalidKey);
    }
    let (modulus, bits) = rsa_modulus(&mut fields)?;
    let exponent = rsa_exponent(&mut fields)?;
    let d = rsa_integer(&mut fields)?;
    let p = rsa_integer(&mut fields)?;
    let q = rsa_integer(&mut fields)?;
    for _ in 0..3 {
        let component = rsa_integer(&mut fields)?;
        if rsa_components::magnitude_bits(component) > bits.div_ceil(2) {
            return Err(BuilderError::InvalidKey);
        }
    }
    wire::finish(fields).map_err(|_| BuilderError::InvalidKey)?;
    let key = rsa_components::two_prime_key(modulus, exponent, d, p, q)
        .ok_or(BuilderError::InvalidKey)?;
    // The backend recomputes the CRT tuple. Reject (rather than silently repair)
    // inconsistent encoded components. The SecretDocument wipes on drop.
    let canonical = rsa_components::encode_pkcs1(&key).map_err(|_| BuilderError::InvalidKey)?;
    if !bool::from(canonical.as_bytes().ct_eq(pkcs1)) {
        return Err(BuilderError::InvalidKey);
    }
    Ok(key)
}

macro_rules! with_rsa_padding {
    ($kind:expr, $message:expr, |$padding:ident, $digest:ident| $op:expr) => {{
        macro_rules! apply {
            ($ctor:ty, $hash:ty, $pad:expr) => {{
                let $padding: $ctor = $pad;
                let $digest = <$hash>::digest($message);
                $op
            }};
        }
        match $kind {
            Kind::RsaPkcs1(Hash::Sha256) => apply!(
                rsa::Pkcs1v15Sign,
                Sha256,
                rsa::Pkcs1v15Sign::new::<Sha256>()
            ),
            Kind::RsaPkcs1(Hash::Sha384) => apply!(
                rsa::Pkcs1v15Sign,
                Sha384,
                rsa::Pkcs1v15Sign::new::<Sha384>()
            ),
            Kind::RsaPkcs1(Hash::Sha512) => apply!(
                rsa::Pkcs1v15Sign,
                Sha512,
                rsa::Pkcs1v15Sign::new::<Sha512>()
            ),
            Kind::RsaPss(Hash::Sha256) => apply!(rsa::Pss<Sha256>, Sha256, rsa::Pss::new()),
            Kind::RsaPss(Hash::Sha384) => apply!(rsa::Pss<Sha384>, Sha384, rsa::Pss::new()),
            Kind::RsaPss(Hash::Sha512) => apply!(rsa::Pss<Sha512>, Sha512, rsa::Pss::new()),
            _ => return Err(BuilderError::UnsupportedAlgorithm),
        }
    }};
}

#[cfg(feature = "pki")]
fn sign_rsa(key: &rsa::PrivateKey, kind: Kind, message: &[u8]) -> Result<Vec<u8>, BuilderError> {
    with_rsa_padding!(kind, message, |padding, digest| key
        .sign_with_rng(&mut OsRng, padding, &digest))
    .map_err(|err| {
        if err == rsa::Error::Rng {
            BuilderError::Entropy
        } else {
            BuilderError::SigningFailed
        }
    })
}

fn verify_rsa(
    key: &rsa::PublicKey,
    kind: Kind,
    message: &[u8],
    signature: &[u8],
) -> Result<(), BuilderError> {
    if signature.len() != key.size() {
        return Err(BuilderError::InvalidSignature);
    }
    with_rsa_padding!(kind, message, |padding, digest| key
        .verify(padding, &digest, signature))
    .map_err(|_| BuilderError::InvalidSignature)
}
