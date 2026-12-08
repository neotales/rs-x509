//! Key generation, PKCS#8 import, SubjectKeyIdentifier, and signing for [`super::CertificateBuilder`].

use std::fmt;

use p256::ecdsa::{DerSignature as P256DerSignature, SigningKey as P256SigningKey};
use p256::elliptic_curve::rand_core::{TryCryptoRng, TryRng};
use p384::ecdsa::{DerSignature as P384DerSignature, SigningKey as P384SigningKey};
use p521::ecdsa::{DerSignature as P521DerSignature, SigningKey as P521SigningKey};
use rsa::pkcs8::{
    DecodePrivateKey as _, EncodePrivateKey as _, EncodePublicKey as _, PrivateKeyInfoRef,
};
use rsa::signature::{
    RandomizedSigner as _, SignatureEncoding as _, Signer as _, hazmat::PrehashSigner as _,
};
use rsa::traits::PublicKeyParts as _;
use sha2::{Digest, Sha256, Sha384, Sha512};
use zeroize::{Zeroize, Zeroizing};

use super::{BuilderError, RsaPadding, SigningHash, der};
use crate::pem;

const OID_ED25519: &str = "1.3.101.112";
const OID_RSA_ENCRYPTION: &str = "1.2.840.113549.1.1.1";
const OID_EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
const OID_P256_CURVE: &str = "1.2.840.10045.3.1.7";
const OID_P384_CURVE: &str = "1.3.132.0.34";
const OID_P521_CURVE: &str = "1.3.132.0.35";

const OID_ECDSA_SHA256: &str = "1.2.840.10045.4.3.2";
const OID_ECDSA_SHA384: &str = "1.2.840.10045.4.3.3";
const OID_ECDSA_SHA512: &str = "1.2.840.10045.4.3.4";

const OID_RSA_SHA256: &str = "1.2.840.113549.1.1.11";
const OID_RSA_SHA384: &str = "1.2.840.113549.1.1.12";
const OID_RSA_SHA512: &str = "1.2.840.113549.1.1.13";
const OID_RSASSA_PSS: &str = "1.2.840.113549.1.1.10";
const OID_MGF1: &str = "1.2.840.113549.1.1.8";

const OID_SHA256: &str = "2.16.840.1.101.3.4.2.1";
const OID_SHA384: &str = "2.16.840.1.101.3.4.2.2";
const OID_SHA512: &str = "2.16.840.1.101.3.4.2.3";

const MIN_RSA_BITS: usize = 2048;
const MAX_RSA_BITS: usize = 16384;

pub(crate) struct OsRng;

impl TryRng for OsRng {
    type Error = BuilderError;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut bytes = [0_u8; 4];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u32::from_le_bytes(bytes))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut bytes = [0_u8; 8];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u64::from_le_bytes(bytes))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        getrandom::fill(dst).map_err(|_| BuilderError::Entropy)
    }
}

impl TryCryptoRng for OsRng {}

enum KeyMaterial {
    Ed25519(ed25519_dalek::SigningKey),
    P256(p256::SecretKey),
    P384(p384::SecretKey),
    P521(p521::SecretKey),
    Rsa(Box<rsa::PrivateKey>),
}

impl Drop for KeyMaterial {
    fn drop(&mut self) {
        match self {
            Self::Ed25519(key) => {
                let mut zero = [0_u8; 32];
                *key = ed25519_dalek::SigningKey::from_bytes(&zero);
                zero.zeroize();
            }
            Self::P256(_) | Self::P384(_) | Self::P521(_) | Self::Rsa(_) => {
                // `SecretKey` and `rsa::PrivateKey` zeroize on drop.
            }
        }
    }
}

pub(crate) struct SubjectKey {
    material: KeyMaterial,
    pkcs8_der: Zeroizing<Vec<u8>>,
    spki_der: Vec<u8>,
}

impl fmt::Debug for SubjectKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SubjectKey")
            .field("spki_len", &self.spki_der.len())
            .finish_non_exhaustive()
    }
}

impl SubjectKey {
    pub(crate) fn generate_ed25519() -> Result<Self, BuilderError> {
        let mut seed = Zeroizing::new([0_u8; 32]);
        getrandom::fill(seed.as_mut()).map_err(|_| BuilderError::Entropy)?;
        let signing = ed25519_dalek::SigningKey::from_bytes(&seed);
        Self::from_ed25519(signing)
    }

    pub(crate) fn generate_p256() -> Result<Self, BuilderError> {
        for _ in 0..128 {
            let mut raw = Zeroizing::new([0_u8; 32]);
            getrandom::fill(raw.as_mut()).map_err(|_| BuilderError::Entropy)?;
            if let Ok(secret) = p256::SecretKey::from_slice(raw.as_slice()) {
                return Self::from_p256(secret);
            }
        }
        Err(BuilderError::Entropy)
    }

    pub(crate) fn generate_p384() -> Result<Self, BuilderError> {
        for _ in 0..128 {
            let mut raw = Zeroizing::new([0_u8; 48]);
            getrandom::fill(raw.as_mut()).map_err(|_| BuilderError::Entropy)?;
            if let Ok(secret) = p384::SecretKey::from_slice(raw.as_slice()) {
                return Self::from_p384(secret);
            }
        }
        Err(BuilderError::Entropy)
    }

    pub(crate) fn generate_p521() -> Result<Self, BuilderError> {
        for _ in 0..128 {
            let mut raw = Zeroizing::new([0_u8; 66]);
            getrandom::fill(raw.as_mut()).map_err(|_| BuilderError::Entropy)?;
            raw[0] &= 1;
            if let Ok(secret) = p521::SecretKey::from_slice(raw.as_slice()) {
                return Self::from_p521(secret);
            }
        }
        Err(BuilderError::Entropy)
    }

    pub(crate) fn generate_rsa(bits: usize) -> Result<Self, BuilderError> {
        validate_rsa_bits(bits)?;
        let key = rsa::PrivateKey::new(&mut OsRng, bits).map_err(|_| BuilderError::InvalidKey)?;
        Self::from_rsa(key)
    }

    pub(crate) fn from_pkcs8_der(der_bytes: &[u8]) -> Result<Self, BuilderError> {
        let info = PrivateKeyInfoRef::try_from(der_bytes).map_err(|_| BuilderError::InvalidKey)?;
        let oid = info.algorithm.oid.to_string();
        match oid.as_str() {
            OID_ED25519 => {
                let signing = ed25519_dalek::SigningKey::from_pkcs8_der(der_bytes)
                    .map_err(|_| BuilderError::InvalidKey)?;
                Self::from_ed25519(signing)
            }
            OID_EC_PUBLIC_KEY => {
                let curve_oid = info
                    .algorithm
                    .parameters_oid()
                    .map_err(|_| BuilderError::CurveRefused)?;
                match curve_oid.to_string().as_str() {
                    OID_P256_CURVE => {
                        let secret = p256::SecretKey::from_pkcs8_der(der_bytes)
                            .map_err(|_| BuilderError::InvalidKey)?;
                        Self::from_p256(secret)
                    }
                    OID_P384_CURVE => {
                        let secret = p384::SecretKey::from_pkcs8_der(der_bytes)
                            .map_err(|_| BuilderError::InvalidKey)?;
                        Self::from_p384(secret)
                    }
                    OID_P521_CURVE => {
                        let secret = p521::SecretKey::from_pkcs8_der(der_bytes)
                            .map_err(|_| BuilderError::InvalidKey)?;
                        Self::from_p521(secret)
                    }
                    _ => Err(BuilderError::CurveRefused),
                }
            }
            OID_RSA_ENCRYPTION => {
                let key = rsa::PrivateKey::from_pkcs8_der(der_bytes)
                    .map_err(|_| BuilderError::InvalidKey)?;
                validate_rsa_bits(usize::try_from(key.n().bit_width()).unwrap_or(0))?;
                Self::from_rsa(key)
            }
            _ => Err(BuilderError::InvalidKey),
        }
    }

    pub(crate) fn from_pkcs8_pem(pem_text: &str) -> Result<Self, BuilderError> {
        let der_bytes = Zeroizing::new(
            pem::decode(pem_text, "PRIVATE KEY").map_err(|_| BuilderError::InvalidKey)?,
        );
        Self::from_pkcs8_der(&der_bytes)
    }

    fn from_ed25519(signing: ed25519_dalek::SigningKey) -> Result<Self, BuilderError> {
        let doc = signing
            .to_pkcs8_der()
            .map_err(|_| BuilderError::InvalidKey)?;
        let pkcs8_der = Zeroizing::new(doc.as_bytes().to_vec());
        let spki_der = signing
            .verifying_key()
            .to_public_key_der()
            .map_err(|_| BuilderError::InvalidKey)?
            .as_bytes()
            .to_vec();
        Ok(Self {
            material: KeyMaterial::Ed25519(signing),
            pkcs8_der,
            spki_der,
        })
    }

    fn from_p256(secret: p256::SecretKey) -> Result<Self, BuilderError> {
        let doc = secret
            .to_pkcs8_der()
            .map_err(|_| BuilderError::InvalidKey)?;
        let pkcs8_der = Zeroizing::new(doc.as_bytes().to_vec());
        let spki_der = secret
            .public_key()
            .to_public_key_der()
            .map_err(|_| BuilderError::InvalidKey)?
            .as_bytes()
            .to_vec();
        Ok(Self {
            material: KeyMaterial::P256(secret),
            pkcs8_der,
            spki_der,
        })
    }

    fn from_p384(secret: p384::SecretKey) -> Result<Self, BuilderError> {
        let doc = secret
            .to_pkcs8_der()
            .map_err(|_| BuilderError::InvalidKey)?;
        let pkcs8_der = Zeroizing::new(doc.as_bytes().to_vec());
        let spki_der = secret
            .public_key()
            .to_public_key_der()
            .map_err(|_| BuilderError::InvalidKey)?
            .as_bytes()
            .to_vec();
        Ok(Self {
            material: KeyMaterial::P384(secret),
            pkcs8_der,
            spki_der,
        })
    }

    fn from_p521(secret: p521::SecretKey) -> Result<Self, BuilderError> {
        let doc = secret
            .to_pkcs8_der()
            .map_err(|_| BuilderError::InvalidKey)?;
        let pkcs8_der = Zeroizing::new(doc.as_bytes().to_vec());
        let spki_der = secret
            .public_key()
            .to_public_key_der()
            .map_err(|_| BuilderError::InvalidKey)?
            .as_bytes()
            .to_vec();
        Ok(Self {
            material: KeyMaterial::P521(secret),
            pkcs8_der,
            spki_der,
        })
    }

    fn from_rsa(key: rsa::PrivateKey) -> Result<Self, BuilderError> {
        let doc = key.to_pkcs8_der().map_err(|_| BuilderError::InvalidKey)?;
        let pkcs8_der = Zeroizing::new(doc.as_bytes().to_vec());
        let spki_der = key
            .to_public_key()
            .to_public_key_der()
            .map_err(|_| BuilderError::InvalidKey)?
            .as_bytes()
            .to_vec();
        Ok(Self {
            material: KeyMaterial::Rsa(Box::new(key)),
            pkcs8_der,
            spki_der,
        })
    }

    pub(crate) fn spki_der(&self) -> &[u8] {
        &self.spki_der
    }

    pub(crate) fn pkcs8_der(&self) -> Zeroizing<Vec<u8>> {
        self.pkcs8_der.clone()
    }

    pub(crate) fn pkcs8_pem(&self) -> Result<Zeroizing<String>, BuilderError> {
        pem::encode("PRIVATE KEY", &self.pkcs8_der)
            .map(Zeroizing::new)
            .map_err(|_| BuilderError::Encoding)
    }

    pub(crate) fn subject_key_identifier(&self) -> Result<[u8; 20], BuilderError> {
        subject_key_identifier_for_spki(&self.spki_der)
    }

    pub(crate) fn signature_algorithm_der(
        &self,
        hash: Option<SigningHash>,
        rsa_padding: RsaPadding,
    ) -> Result<Vec<u8>, BuilderError> {
        match &self.material {
            KeyMaterial::Ed25519(_) => {
                if hash.is_some() {
                    return Err(BuilderError::UnsupportedHash);
                }
                Ok(der::sequence(&der::oid(OID_ED25519)?))
            }
            KeyMaterial::P256(_) | KeyMaterial::P384(_) | KeyMaterial::P521(_) => {
                let hash = hash.unwrap_or(SigningHash::Sha256);
                let alg_oid = match hash {
                    SigningHash::Sha256 => OID_ECDSA_SHA256,
                    SigningHash::Sha384 => OID_ECDSA_SHA384,
                    SigningHash::Sha512 => OID_ECDSA_SHA512,
                };
                Ok(der::sequence(&der::oid(alg_oid)?))
            }
            KeyMaterial::Rsa(_) => {
                let hash = hash.unwrap_or(SigningHash::Sha256);
                match rsa_padding {
                    RsaPadding::Pkcs1v15 => {
                        let alg_oid = match hash {
                            SigningHash::Sha256 => OID_RSA_SHA256,
                            SigningHash::Sha384 => OID_RSA_SHA384,
                            SigningHash::Sha512 => OID_RSA_SHA512,
                        };
                        let mut inner = der::oid(alg_oid)?;
                        inner.extend_from_slice(&der::null());
                        Ok(der::sequence(&inner))
                    }
                    RsaPadding::Pss => encode_rsa_pss_alg_id(hash),
                }
            }
        }
    }

    pub(crate) fn sign(
        &self,
        tbs_der: &[u8],
        hash: Option<SigningHash>,
        rsa_padding: RsaPadding,
    ) -> Result<Vec<u8>, BuilderError> {
        match &self.material {
            KeyMaterial::Ed25519(key) => {
                if hash.is_some() {
                    return Err(BuilderError::UnsupportedHash);
                }
                Ok(key.sign(tbs_der).to_bytes().to_vec())
            }
            KeyMaterial::P256(secret) => {
                let signing = P256SigningKey::from(secret);
                let digest = hash_bytes(hash.unwrap_or(SigningHash::Sha256), tbs_der);
                let sig: P256DerSignature = signing
                    .sign_prehash(&digest)
                    .map_err(|_| BuilderError::Encoding)?;
                Ok(sig.to_bytes().to_vec())
            }
            KeyMaterial::P384(secret) => {
                let signing = P384SigningKey::from(secret);
                let digest = hash_bytes(hash.unwrap_or(SigningHash::Sha256), tbs_der);
                let sig: P384DerSignature = signing
                    .sign_prehash(&digest)
                    .map_err(|_| BuilderError::Encoding)?;
                Ok(sig.to_bytes().to_vec())
            }
            KeyMaterial::P521(secret) => {
                let signing = P521SigningKey::from(secret);
                let digest = hash_bytes(hash.unwrap_or(SigningHash::Sha256), tbs_der);
                let sig: P521DerSignature = signing
                    .sign_prehash(&digest)
                    .map_err(|_| BuilderError::Encoding)?;
                Ok(sig.to_bytes().to_vec())
            }
            KeyMaterial::Rsa(key) => {
                let hash = hash.unwrap_or(SigningHash::Sha256);
                sign_rsa(key.as_ref(), tbs_der, hash, rsa_padding)
            }
        }
    }
}

pub(crate) fn subject_key_identifier_for_spki(spki_der: &[u8]) -> Result<[u8; 20], BuilderError> {
    let bit_bytes = der::spki_bitstring_bytes(spki_der)?;
    let digest = Sha256::digest(bit_bytes);
    let mut ski = [0_u8; 20];
    ski.copy_from_slice(&digest[..20]);
    Ok(ski)
}

fn validate_rsa_bits(bits: usize) -> Result<(), BuilderError> {
    if !(MIN_RSA_BITS..=MAX_RSA_BITS).contains(&bits) || !bits.is_multiple_of(1024) {
        return Err(BuilderError::RsaKeySizeRefused);
    }
    Ok(())
}

fn hash_bytes(hash: SigningHash, input: &[u8]) -> Vec<u8> {
    match hash {
        SigningHash::Sha256 => Sha256::digest(input).to_vec(),
        SigningHash::Sha384 => Sha384::digest(input).to_vec(),
        SigningHash::Sha512 => Sha512::digest(input).to_vec(),
    }
}

fn encode_rsa_pss_alg_id(hash: SigningHash) -> Result<Vec<u8>, BuilderError> {
    let (hash_oid, salt_len) = match hash {
        SigningHash::Sha256 => (OID_SHA256, 32_u8),
        SigningHash::Sha384 => (OID_SHA384, 48_u8),
        SigningHash::Sha512 => (OID_SHA512, 64_u8),
    };
    let mut hash_alg_inner = der::oid(hash_oid)?;
    hash_alg_inner.extend_from_slice(&der::null());
    let hash_alg = der::sequence(&hash_alg_inner);

    let mut mgf1_inner = der::oid(OID_MGF1)?;
    mgf1_inner.extend_from_slice(&hash_alg);
    let mgf1 = der::sequence(&mgf1_inner);

    let mut pss_params_inner = Vec::new();
    pss_params_inner.extend_from_slice(&der::explicit_tag(0, &hash_alg));
    pss_params_inner.extend_from_slice(&der::explicit_tag(1, &mgf1));
    pss_params_inner.extend_from_slice(&der::explicit_tag(2, &der::positive_integer(&[salt_len])));
    let pss_params = der::sequence(&pss_params_inner);

    let mut alg_id = der::oid(OID_RSASSA_PSS)?;
    alg_id.extend_from_slice(&pss_params);
    Ok(der::sequence(&alg_id))
}

fn sign_rsa(
    key: &rsa::PrivateKey,
    tbs_der: &[u8],
    hash: SigningHash,
    padding: RsaPadding,
) -> Result<Vec<u8>, BuilderError> {
    match (padding, hash) {
        (RsaPadding::Pkcs1v15, SigningHash::Sha256) => {
            let sk = rsa::pkcs1v15::SigningKey::<Sha256>::new(key.clone());
            Ok(sk.sign(tbs_der).to_vec())
        }
        (RsaPadding::Pkcs1v15, SigningHash::Sha384) => {
            let sk = rsa::pkcs1v15::SigningKey::<Sha384>::new(key.clone());
            Ok(sk.sign(tbs_der).to_vec())
        }
        (RsaPadding::Pkcs1v15, SigningHash::Sha512) => {
            let sk = rsa::pkcs1v15::SigningKey::<Sha512>::new(key.clone());
            Ok(sk.sign(tbs_der).to_vec())
        }
        (RsaPadding::Pss, SigningHash::Sha256) => {
            let sk = rsa::pss::SigningKey::<Sha256>::new(key.clone());
            sk.try_sign_with_rng(&mut OsRng, tbs_der)
                .map(|sig| sig.to_vec())
                .map_err(|_| BuilderError::Encoding)
        }
        (RsaPadding::Pss, SigningHash::Sha384) => {
            let sk = rsa::pss::SigningKey::<Sha384>::new(key.clone());
            sk.try_sign_with_rng(&mut OsRng, tbs_der)
                .map(|sig| sig.to_vec())
                .map_err(|_| BuilderError::Encoding)
        }
        (RsaPadding::Pss, SigningHash::Sha512) => {
            let sk = rsa::pss::SigningKey::<Sha512>::new(key.clone());
            sk.try_sign_with_rng(&mut OsRng, tbs_der)
                .map(|sig| sig.to_vec())
                .map_err(|_| BuilderError::Encoding)
        }
    }
}
