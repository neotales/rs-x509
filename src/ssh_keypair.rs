//! Conversion of SSH key pairs into X.509 and PKCS#8 objects.

use aes::cipher::{KeyIvInit as _, StreamCipher as _};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ed25519_dalek::{SigningKey, VerifyingKey};
use subtle::ConstantTimeEq;

use crate::{openssh_bcrypt, pem};
use p256::elliptic_curve::sec1::ToSec1Point as _;
use p256::pkcs8::PrivateKeyInfoRef;
use p256::{PublicKey as P256PublicKey, SecretKey as P256SecretKey};
use rsa::traits::{PrivateKeyParts as _, PublicKeyParts as _};
use rsa::{BoxedUint, PublicKey as RsaPublicKey};
use time::OffsetDateTime;
use zeroize::Zeroizing;

use crate::builder::PrivateMaterial;
use crate::der::{
    EC_OID, ED25519_OID, P256_CURVE_OID, RSA_OID, write_integer_unsigned, write_sequence,
};
use crate::rsa_components::{
    magnitude_bits, two_prime_key, uint_from_be as rsa_uint_from_be, uint_to_be as rsa_uint_to_be,
};
use crate::ssh_wire::Reader;
use crate::{
    BuilderError, Certificate, CertificateBuilder, DistinguishedName, KeyAlgorithm, PrivateKey,
    PublicKey, Validity,
};

const OPENSSH_MAGIC: &[u8] = b"openssh-key-v1\0";
const OPENSSH_CIPHER_NONE: &[u8] = b"none";
const OPENSSH_CIPHER_AES256_CTR: &[u8] = b"aes256-ctr";
const OPENSSH_KDF_NONE: &[u8] = b"none";
const OPENSSH_KDF_BCRYPT: &[u8] = b"bcrypt";
const OPENSSH_P256_CURVE: &[u8] = b"nistp256";

const SSH_RSA: &[u8] = b"ssh-rsa";
const SSH_ED25519: &[u8] = b"ssh-ed25519";
const SSH_ECDSA_P256: &[u8] = b"ecdsa-sha2-nistp256";

const ED25519_SEED_LENGTH: usize = 32;
const ED25519_SECRET_LENGTH: usize = 64;
const P256_PRIVATE_SCALAR_LENGTH: usize = 32;
const P256_POINT_LENGTH: usize = 65;
const NONE_BLOCK_SIZE: usize = 8;
const AES_BLOCK_SIZE: usize = 16;
const OPENSSH_DERIVED_KEY_LENGTH: usize = 48;
const MAX_PUBLIC_BLOB: usize = 4096;
const MAX_PUBLIC_LINE: usize = MAX_PUBLIC_BLOB.div_ceil(3) * 4 + 4096;
const MAX_PRIVATE_PEM: usize = 2 * pem::MAXIMUM_DECODED_LENGTH.div_ceil(3) * 4;
const MAX_BCRYPT_SALT: usize = 1024;

/// The generated X.509 certificate, PKCS#8 private key, and public key.
#[derive(Debug)]
pub struct X509KeyPair {
    certificate: Certificate,
    private_key: PrivateKey,
}

impl X509KeyPair {
    /// Borrows the self-signed certificate. Export DER or PEM using its accessors.
    #[must_use]
    pub const fn certificate(&self) -> &Certificate {
        &self.certificate
    }

    /// Borrows the key. Unencrypted PKCS#8 export is explicit and zeroizing.
    #[must_use]
    pub const fn private_key(&self) -> &PrivateKey {
        &self.private_key
    }

    /// Returns the shared public key, suitable for DER or PEM SPKI export.
    #[must_use]
    pub fn public_key(&self) -> PublicKey {
        self.private_key.public_key()
    }

    /// Consumes the pair and returns the certificate and private signing key.
    #[must_use]
    pub fn into_parts(self) -> (Certificate, PrivateKey) {
        (self.certificate, self.private_key)
    }
}

/// Certificate metadata for an SSH-to-X.509 conversion.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SshKeyToX509 {
    /// The certificate subject common name.
    pub common_name: String,
    /// The inclusive certificate validity start, in Unix seconds.
    pub not_before_unix: i64,
    /// The inclusive certificate validity end, in Unix seconds.
    pub not_after_unix: i64,
}

/// An error converting an SSH key pair into X.509 and PKCS#8 objects.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum SshKeyError {
    /// The private key is malformed or internally inconsistent.
    InvalidPrivateKey,
    /// The authorized-key public line is malformed.
    InvalidPublicKey,
    /// The private and public keys do not identify the same key pair.
    KeyMismatch,
    /// The OpenSSH private key is encrypted or cannot be decrypted.
    EncryptedKey,
    /// The OpenSSH bcrypt parameters exceed the import work budget.
    KdfWorkLimitExceeded,
    /// A private-key, public-key, cipher, or KDF algorithm is unsupported.
    UnsupportedAlgorithm,
    /// The certificate subject or validity request is invalid.
    InvalidCertificateRequest,
    /// The private key or public key input exceeded a size limit.
    LimitExceeded,
    /// The operating system could not supply signing entropy.
    Entropy,
    /// The signing backend failed to produce a certificate signature.
    SigningFailed,
}

impl std::fmt::Display for SshKeyError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let message = match self {
            Self::InvalidPrivateKey => "invalid SSH private key",
            Self::InvalidPublicKey => "invalid SSH public key",
            Self::KeyMismatch => "SSH private and public keys do not match",
            Self::EncryptedKey => "encrypted SSH private key could not be decrypted",
            Self::KdfWorkLimitExceeded => "OpenSSH bcrypt parameters exceed the import work budget",
            Self::UnsupportedAlgorithm => "unsupported SSH key or encryption algorithm",
            Self::InvalidCertificateRequest => "invalid X.509 certificate request",
            Self::LimitExceeded => "SSH key input exceeds a size limit",
            Self::Entropy => "operating-system entropy unavailable for X.509 issuance",
            Self::SigningFailed => "X.509 certificate signing failed",
        };
        formatter.write_str(message)
    }
}

impl std::error::Error for SshKeyError {}

/// Converts an SSH private key and matching authorized-key line into X.509.
///
/// The private key may use the OpenSSH v1 container, PKCS#1 RSA, or PKCS#8
/// Ed25519, RSA, or NIST P-256. OpenSSH private keys may be unencrypted or
/// encrypted with bcrypt key derivation and AES-256-CTR. The resulting
/// certificate is self-signed by the converted private key, with a fresh
/// random serial. AES-CTR is unauthenticated legacy encryption; a successful
/// import does not authenticate the origin of the key file.
///
/// RSA import requires a 2048–16384-bit modulus, two balanced factors (each
/// within the rounded-up half-modulus bit width), and consistent encoded CRT
/// fields. This checks RSA arithmetic consistency, not factor primality.
///
/// # Errors
///
/// Returns [`SshKeyError`] when private or public key parsing fails, an
/// encrypted key cannot be decrypted, the keys do not match, the algorithm is
/// unsupported, or the certificate request is invalid. A bcrypt budget refusal
/// is [`SshKeyError::KdfWorkLimitExceeded`]; retrying another passphrase will not help.
pub fn ssh_keypair_to_x509(
    private_key: &str,
    public_key: &str,
    request: &SshKeyToX509,
    passphrase: Option<&[u8]>,
) -> Result<X509KeyPair, SshKeyError> {
    if private_key.len() > MAX_PRIVATE_PEM || public_key.len() > MAX_PUBLIC_LINE {
        return Err(SshKeyError::LimitExceeded);
    }
    let not_before = OffsetDateTime::from_unix_timestamp(request.not_before_unix)
        .map_err(|_| SshKeyError::InvalidCertificateRequest)?;
    let not_after = OffsetDateTime::from_unix_timestamp(request.not_after_unix)
        .map_err(|_| SshKeyError::InvalidCertificateRequest)?;
    let validity =
        Validity::new(not_before, not_after).map_err(|_| SshKeyError::InvalidCertificateRequest)?;
    let public = parse_authorized_public_key(public_key)?;
    let private_key = parse_private_key(private_key, &public, passphrase)?;
    let subject = DistinguishedName::new().common_name(&request.common_name);
    let certificate = CertificateBuilder::new(subject, validity)
        .self_sign(&private_key)
        .map_err(|error| match error {
            BuilderError::Entropy => SshKeyError::Entropy,
            BuilderError::SigningFailed => SshKeyError::SigningFailed,
            _ => SshKeyError::InvalidCertificateRequest,
        })?;
    Ok(X509KeyPair {
        certificate,
        private_key,
    })
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum PublicKeyMaterial {
    Ed25519([u8; ED25519_SEED_LENGTH]),
    Rsa { modulus: Vec<u8>, exponent: Vec<u8> },
    P256([u8; P256_POINT_LENGTH]),
}

impl PublicKeyMaterial {
    fn key_type(&self) -> &'static [u8] {
        match self {
            Self::Ed25519(_) => SSH_ED25519,
            Self::Rsa { .. } => SSH_RSA,
            Self::P256(_) => SSH_ECDSA_P256,
        }
    }

    fn ensure_matches(&self, private: &PrivateKey) -> Result<(), SshKeyError> {
        let public = private.public_key();
        let mut rsa = Vec::new();
        let payload: &[u8] = match (self, public.algorithm()) {
            (Self::Ed25519(point), KeyAlgorithm::Ed25519) => point,
            (Self::P256(point), KeyAlgorithm::EcdsaP256) => point,
            (Self::Rsa { modulus, exponent }, KeyAlgorithm::Rsa { .. }) => {
                write_sequence(&mut rsa, |out| {
                    write_integer_unsigned(out, modulus);
                    write_integer_unsigned(out, exponent);
                });
                &rsa
            }
            _ => return Err(SshKeyError::KeyMismatch),
        };
        if !public
            .matches_payload(payload)
            .map_err(|_| SshKeyError::InvalidPrivateKey)?
        {
            return Err(SshKeyError::KeyMismatch);
        }
        Ok(())
    }
}

fn parse_private_key(
    private_key: &str,
    public: &PublicKeyMaterial,
    passphrase: Option<&[u8]>,
) -> Result<PrivateKey, SshKeyError> {
    if let Ok(openssh) = decode_openssh_pem(private_key) {
        return parse_openssh_private(openssh.as_slice(), public, passphrase);
    }

    let key = if let Ok(pkcs1) = pem::decode_zeroizing(private_key, "RSA PRIVATE KEY") {
        PrivateKey::from_rsa_pkcs1_der(&pkcs1).map_err(|_| SshKeyError::InvalidPrivateKey)?
    } else if let Ok(pkcs8) = pem::decode_zeroizing(private_key, "PRIVATE KEY") {
        parse_pkcs8_private(&pkcs8)?
    } else {
        return Err(SshKeyError::InvalidPrivateKey);
    };
    public.ensure_matches(&key)?;
    Ok(key)
}

fn parse_pkcs8_private(der: &[u8]) -> Result<PrivateKey, SshKeyError> {
    let info = PrivateKeyInfoRef::try_from(der).map_err(|_| SshKeyError::InvalidPrivateKey)?;
    match info.algorithm.oid.as_bytes() {
        ED25519_OID | RSA_OID => {}
        EC_OID
            if info
                .algorithm
                .parameters_oid()
                .map_err(|_| SshKeyError::InvalidPrivateKey)?
                .as_bytes()
                == P256_CURVE_OID => {}
        _ => return Err(SshKeyError::UnsupportedAlgorithm),
    }
    PrivateKey::from_pkcs8_der(der).map_err(|_| SshKeyError::InvalidPrivateKey)
}

enum OpenSshProtection<'a> {
    None,
    Aes256Ctr { salt: &'a [u8], rounds: u32 },
}

fn parse_openssh_private(
    blob: &[u8],
    public: &PublicKeyMaterial,
    passphrase: Option<&[u8]>,
) -> Result<PrivateKey, SshKeyError> {
    let mut reader = SshReader::new(blob);
    if reader.read_exact(OPENSSH_MAGIC.len()) != Some(OPENSSH_MAGIC) {
        return Err(SshKeyError::InvalidPrivateKey);
    }

    let cipher_name = reader.read_string().ok_or(SshKeyError::InvalidPrivateKey)?;
    let kdf_name = reader.read_string().ok_or(SshKeyError::InvalidPrivateKey)?;
    let kdf_options = reader.read_string().ok_or(SshKeyError::InvalidPrivateKey)?;
    let protection = match (cipher_name, kdf_name) {
        (OPENSSH_CIPHER_NONE, OPENSSH_KDF_NONE) => {
            if kdf_options.is_empty() {
                OpenSshProtection::None
            } else {
                return Err(SshKeyError::InvalidPrivateKey);
            }
        }
        (OPENSSH_CIPHER_AES256_CTR, OPENSSH_KDF_BCRYPT) => {
            let mut options = SshReader::new(kdf_options);
            let salt = options
                .read_string()
                .ok_or(SshKeyError::InvalidPrivateKey)?;
            let rounds = options.read_u32().ok_or(SshKeyError::InvalidPrivateKey)?;
            if !options.is_empty() || !(1..=MAX_BCRYPT_SALT).contains(&salt.len()) || rounds == 0 {
                return Err(SshKeyError::InvalidPrivateKey);
            }
            if rounds > openssh_bcrypt::DEFAULT_MAX_ROUNDS {
                return Err(SshKeyError::KdfWorkLimitExceeded);
            }
            OpenSshProtection::Aes256Ctr { salt, rounds }
        }
        _ => return Err(SshKeyError::UnsupportedAlgorithm),
    };

    let key_count = reader.read_u32().ok_or(SshKeyError::InvalidPrivateKey)?;
    if key_count != 1 {
        return Err(SshKeyError::InvalidPrivateKey);
    }
    let public_blob = reader.read_string().ok_or(SshKeyError::InvalidPrivateKey)?;
    let private_block = reader.read_string().ok_or(SshKeyError::InvalidPrivateKey)?;
    let block_size = match protection {
        OpenSshProtection::None => NONE_BLOCK_SIZE,
        OpenSshProtection::Aes256Ctr { .. } => AES_BLOCK_SIZE,
    };
    if !reader.is_empty() || !valid_private_block(private_block, block_size) {
        return Err(SshKeyError::InvalidPrivateKey);
    }
    let embedded_public = parse_public_blob(public_blob).map_err(|error| match error {
        PublicBlobError::Invalid => SshKeyError::InvalidPrivateKey,
        PublicBlobError::Unsupported => SshKeyError::UnsupportedAlgorithm,
    })?;
    if embedded_public != *public {
        return Err(SshKeyError::KeyMismatch);
    }

    match protection {
        OpenSshProtection::None => parse_openssh_private_section(private_block, block_size, public),
        OpenSshProtection::Aes256Ctr { salt, rounds } => {
            let passphrase = passphrase.ok_or(SshKeyError::EncryptedKey)?;
            let mut derived = Zeroizing::new([0; OPENSSH_DERIVED_KEY_LENGTH]);
            openssh_bcrypt::derive_key_into(
                passphrase,
                salt,
                rounds,
                openssh_bcrypt::DEFAULT_MAX_ROUNDS,
                &mut derived[..],
            )
            .map_err(|error| match error {
                openssh_bcrypt::OpenSshBcryptError::RoundsExceedLimit
                | openssh_bcrypt::OpenSshBcryptError::BlocksExceedLimit => {
                    SshKeyError::KdfWorkLimitExceeded
                }
                _ => SshKeyError::EncryptedKey,
            })?;
            let (key, iv) = derived.split_at(32);
            let mut stream = ctr::Ctr128BE::<aes::Aes256>::new_from_slices(key, iv)
                .map_err(|_| SshKeyError::EncryptedKey)?;
            let mut decrypted = Zeroizing::new(private_block.to_vec());
            stream
                .try_apply_keystream(decrypted.as_mut_slice())
                .map_err(|_| SshKeyError::EncryptedKey)?;
            parse_openssh_private_section(decrypted.as_slice(), block_size, public)
                .map_err(|_| SshKeyError::EncryptedKey)
        }
    }
}

fn parse_openssh_private_section(
    bytes: &[u8],
    block_size: usize,
    public: &PublicKeyMaterial,
) -> Result<PrivateKey, SshKeyError> {
    let mut reader = SshReader::new(bytes);
    let first_check = reader.read_u32().ok_or(SshKeyError::InvalidPrivateKey)?;
    let second_check = reader.read_u32().ok_or(SshKeyError::InvalidPrivateKey)?;
    if !bool::from(first_check.ct_eq(&second_check)) {
        return Err(SshKeyError::InvalidPrivateKey);
    }

    let key_type = reader.read_string().ok_or(SshKeyError::InvalidPrivateKey)?;
    let key = match key_type {
        value if value == SSH_ED25519 => parse_openssh_ed25519(&mut reader)?,
        value if value == SSH_RSA => parse_openssh_rsa(&mut reader)?,
        value if value == SSH_ECDSA_P256 => parse_openssh_p256(&mut reader)?,
        _ => return Err(SshKeyError::UnsupportedAlgorithm),
    };

    reader.read_string().ok_or(SshKeyError::InvalidPrivateKey)?;
    if !valid_padding(bytes, reader.remaining(), block_size) {
        return Err(SshKeyError::InvalidPrivateKey);
    }
    let key = PrivateKey::from_material(key).map_err(|_| SshKeyError::InvalidPrivateKey)?;
    public.ensure_matches(&key)?;
    Ok(key)
}

fn parse_openssh_ed25519(reader: &mut SshReader<'_>) -> Result<PrivateMaterial, SshKeyError> {
    let declared_public =
        copy_array::<32>(reader.read_string().ok_or(SshKeyError::InvalidPrivateKey)?)
            .map_err(|()| SshKeyError::InvalidPrivateKey)?;
    let secret = reader.read_string().ok_or(SshKeyError::InvalidPrivateKey)?;
    if secret.len() != ED25519_SECRET_LENGTH {
        return Err(SshKeyError::InvalidPrivateKey);
    }
    let seed_bytes = secret
        .get(..ED25519_SEED_LENGTH)
        .ok_or(SshKeyError::InvalidPrivateKey)?;
    let secret_public = secret
        .get(ED25519_SEED_LENGTH..)
        .ok_or(SshKeyError::InvalidPrivateKey)?;
    if secret_public != declared_public {
        return Err(SshKeyError::KeyMismatch);
    }

    let seed = seed_bytes
        .try_into()
        .map_err(|_| SshKeyError::InvalidPrivateKey)?;
    let key = SigningKey::from_bytes(seed);
    let derived_public = key.verifying_key().to_bytes();
    if derived_public != declared_public {
        return Err(SshKeyError::KeyMismatch);
    }
    Ok(PrivateMaterial::Ed25519(key))
}

fn parse_openssh_rsa(reader: &mut SshReader<'_>) -> Result<PrivateMaterial, SshKeyError> {
    let modulus = read_private_mpint(reader)?;
    let exponent = read_private_mpint(reader)?;
    let private_exponent = read_private_mpint(reader)?;
    let inverse_q_mod_p = read_private_mpint(reader)?;
    let prime1 = read_private_mpint(reader)?;
    let prime2 = read_private_mpint(reader)?;

    if magnitude_bits(inverse_q_mod_p) > magnitude_bits(modulus).div_ceil(2) {
        return Err(SshKeyError::InvalidPrivateKey);
    }
    let key = two_prime_key(modulus, exponent, private_exponent, prime1, prime2)
        .ok_or(SshKeyError::InvalidPrivateKey)?;
    let coefficient = Zeroizing::new(key.qinv().ok_or(SshKeyError::InvalidPrivateKey)?.retrieve());
    let expected = Zeroizing::new(
        BoxedUint::from_be_slice(inverse_q_mod_p, coefficient.bits_precision())
            .map_err(|_| SshKeyError::InvalidPrivateKey)?,
    );
    if !bool::from(coefficient.ct_eq(&expected)) {
        return Err(SshKeyError::InvalidPrivateKey);
    }

    Ok(PrivateMaterial::Rsa(key))
}

fn parse_openssh_p256(reader: &mut SshReader<'_>) -> Result<PrivateMaterial, SshKeyError> {
    let curve = reader.read_string().ok_or(SshKeyError::InvalidPrivateKey)?;
    if curve != OPENSSH_P256_CURVE {
        return Err(SshKeyError::UnsupportedAlgorithm);
    }
    let declared_point = reader.read_string().ok_or(SshKeyError::InvalidPrivateKey)?;
    if declared_point.len() != P256_POINT_LENGTH || declared_point.first() != Some(&0x04) {
        return Err(SshKeyError::InvalidPrivateKey);
    }

    let scalar = reader
        .read_positive_mpint()
        .ok_or(SshKeyError::InvalidPrivateKey)?;
    if scalar.len() > P256_PRIVATE_SCALAR_LENGTH {
        return Err(SshKeyError::InvalidPrivateKey);
    }
    let mut scalar_bytes = Zeroizing::new([0_u8; P256_PRIVATE_SCALAR_LENGTH]);
    let offset = P256_PRIVATE_SCALAR_LENGTH
        .checked_sub(scalar.len())
        .ok_or(SshKeyError::InvalidPrivateKey)?;
    let destination = scalar_bytes
        .get_mut(offset..)
        .ok_or(SshKeyError::InvalidPrivateKey)?;
    destination.copy_from_slice(scalar);
    let secret_key = P256SecretKey::from_slice(scalar_bytes.as_slice())
        .map_err(|_| SshKeyError::InvalidPrivateKey)?;
    let signing_key = p256::ecdsa::SigningKey::from(secret_key);
    if signing_key.verifying_key().to_sec1_point(false).as_bytes() != declared_point {
        return Err(SshKeyError::KeyMismatch);
    }

    Ok(PrivateMaterial::P256(signing_key))
}

fn read_private_mpint<'a>(reader: &mut SshReader<'a>) -> Result<&'a [u8], SshKeyError> {
    reader
        .read_positive_mpint()
        .ok_or(SshKeyError::InvalidPrivateKey)
}

fn uint_from_be(bytes: &[u8]) -> Result<BoxedUint, SshKeyError> {
    rsa_uint_from_be(bytes).ok_or(SshKeyError::InvalidPrivateKey)
}

fn parse_authorized_public_key(line: &str) -> Result<PublicKeyMaterial, SshKeyError> {
    let record = line
        .strip_suffix("\r\n")
        .or_else(|| line.strip_suffix('\n'))
        .unwrap_or(line);
    if record.contains(['\r', '\n']) {
        return Err(SshKeyError::InvalidPublicKey);
    }
    let mut fields = record.split_ascii_whitespace();
    let key_type = fields.next().ok_or(SshKeyError::InvalidPublicKey)?;
    if key_type != "ssh-rsa" && key_type != "ssh-ed25519" && key_type != "ecdsa-sha2-nistp256" {
        return Err(SshKeyError::UnsupportedAlgorithm);
    }
    let encoded = fields.next().ok_or(SshKeyError::InvalidPublicKey)?;
    if encoded.len() > MAX_PUBLIC_BLOB.div_ceil(3) * 4 {
        return Err(SshKeyError::LimitExceeded);
    }
    if !encoded.len().is_multiple_of(4) {
        return Err(SshKeyError::InvalidPublicKey);
    }
    let padding = usize::from(encoded.ends_with('=')) + usize::from(encoded.ends_with("=="));
    if encoded.len() / 4 * 3 - padding > MAX_PUBLIC_BLOB {
        return Err(SshKeyError::LimitExceeded);
    }
    let blob = STANDARD
        .decode(encoded)
        .map_err(|_| SshKeyError::InvalidPublicKey)?;
    let public = parse_public_blob(&blob).map_err(|error| match error {
        PublicBlobError::Invalid => SshKeyError::InvalidPublicKey,
        PublicBlobError::Unsupported => SshKeyError::UnsupportedAlgorithm,
    })?;
    if public.key_type() != key_type.as_bytes() {
        return Err(SshKeyError::InvalidPublicKey);
    }
    Ok(public)
}

#[derive(Clone, Copy)]
enum PublicBlobError {
    Invalid,
    Unsupported,
}

fn parse_public_blob(blob: &[u8]) -> Result<PublicKeyMaterial, PublicBlobError> {
    if blob.len() > MAX_PUBLIC_BLOB {
        return Err(PublicBlobError::Invalid);
    }
    let mut reader = SshReader::new(blob);
    let key_type = reader.read_string().ok_or(PublicBlobError::Invalid)?;
    let public = match key_type {
        value if value == SSH_ED25519 => {
            let bytes = copy_array::<32>(reader.read_string().ok_or(PublicBlobError::Invalid)?)
                .map_err(|()| PublicBlobError::Invalid)?;
            let key = VerifyingKey::from_bytes(&bytes).map_err(|_| PublicBlobError::Invalid)?;
            if key.is_weak() || key.to_edwards().compress().to_bytes() != bytes {
                return Err(PublicBlobError::Invalid);
            }
            PublicKeyMaterial::Ed25519(bytes)
        }
        value if value == SSH_RSA => {
            let exponent = reader
                .read_positive_mpint()
                .ok_or(PublicBlobError::Invalid)?;
            let modulus = reader
                .read_positive_mpint()
                .ok_or(PublicBlobError::Invalid)?;
            if exponent.len() > 5 {
                return Err(PublicBlobError::Invalid);
            }
            let key = RsaPublicKey::new_with_size_limits(
                uint_from_be(modulus).map_err(|_| PublicBlobError::Invalid)?,
                uint_from_be(exponent).map_err(|_| PublicBlobError::Invalid)?,
                // Accept a syntactically valid blob so private-key policy supplies the error.
                1024..=16_384,
            )
            .map_err(|_| PublicBlobError::Invalid)?;
            rsa_public_key_material(&key)
        }
        value if value == SSH_ECDSA_P256 => {
            let curve = reader.read_string().ok_or(PublicBlobError::Invalid)?;
            if curve == OPENSSH_P256_CURVE {
                let point = reader.read_string().ok_or(PublicBlobError::Invalid)?;
                if point.len() != P256_POINT_LENGTH || point.first() != Some(&0x04) {
                    return Err(PublicBlobError::Invalid);
                }
                let key =
                    P256PublicKey::from_sec1_bytes(point).map_err(|_| PublicBlobError::Invalid)?;
                p256_public_key_material(&key).map_err(|_| PublicBlobError::Invalid)?
            } else {
                return Err(PublicBlobError::Unsupported);
            }
        }
        _ => return Err(PublicBlobError::Unsupported),
    };
    if !reader.is_empty() {
        return Err(PublicBlobError::Invalid);
    }
    Ok(public)
}

fn rsa_public_key_material(key: &RsaPublicKey) -> PublicKeyMaterial {
    PublicKeyMaterial::Rsa {
        modulus: rsa_uint_to_be(key.n().as_ref()),
        exponent: rsa_uint_to_be(key.e()),
    }
}

fn p256_public_key_material(key: &P256PublicKey) -> Result<PublicKeyMaterial, SshKeyError> {
    let encoded = key.to_sec1_point(false);
    let point = copy_array::<P256_POINT_LENGTH>(encoded.as_bytes())
        .map_err(|()| SshKeyError::InvalidPrivateKey)?;
    Ok(PublicKeyMaterial::P256(point))
}

struct SshReader<'a>(Reader<'a>);

impl<'a> SshReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self(Reader::new(bytes))
    }

    fn read_exact(&mut self, length: usize) -> Option<&'a [u8]> {
        self.0.take(length).ok()
    }

    fn read_string(&mut self) -> Option<&'a [u8]> {
        self.0.read_string().ok()
    }

    fn read_u32(&mut self) -> Option<u32> {
        self.0.read_uint32().ok()
    }

    fn read_positive_mpint(&mut self) -> Option<&'a [u8]> {
        self.0.read_positive_mpint_magnitude().ok()
    }

    fn remaining(&self) -> &'a [u8] {
        self.0.remaining()
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

fn valid_private_block(block: &[u8], block_size: usize) -> bool {
    block.len() >= 16 && block.len().is_multiple_of(block_size)
}

fn valid_padding(block: &[u8], padding: &[u8], block_size: usize) -> bool {
    valid_private_block(block, block_size)
        && padding.len() < block_size
        && padding
            .iter()
            .copied()
            .eq(1..=u8::try_from(padding.len()).unwrap_or_default())
}

fn copy_array<const N: usize>(bytes: &[u8]) -> Result<[u8; N], ()> {
    bytes.try_into().map_err(|_| ())
}

fn decode_openssh_pem(input: &str) -> Result<Zeroizing<Vec<u8>>, SshKeyError> {
    pem::decode_zeroizing(input, "OPENSSH PRIVATE KEY").map_err(|_| SshKeyError::InvalidPrivateKey)
}

#[cfg(test)]
mod tests {
    use super::{OPENSSH_MAGIC, SshKeyError, SshKeyToX509, ssh_keypair_to_x509, valid_padding};
    use crate::pem;
    use crate::rsa_components::{encode_pkcs1, encode_pkcs8};
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use ed25519_dalek::SigningKey;
    use pkcs1::der::{Decode as _, asn1::AsUintRef as _};
    use rsa::PrivateKey;
    use rsa::traits::PublicKeyParts as _;

    #[test]
    fn private_block_padding_is_aligned_minimal_and_incrementing() {
        for size in [8, 16] {
            assert!(valid_padding(&[0; 32], &[], size));
            assert!(valid_padding(&[0; 32], &[1, 2, 3], size));
            assert!(!valid_padding(&[0; 31], &[1, 2, 3], size));
            assert!(!valid_padding(&[0; 32], &[1, 2, 1], size));
            assert!(!valid_padding(
                &[0; 32],
                &(1..=16).collect::<Vec<_>>(),
                size
            ));
        }
    }

    #[test]
    fn balanced_rsa_pkcs_imports_and_signs_certificates() {
        let mut rng = getrandom::rand_core::UnwrapErr(getrandom::SysRng);
        let private_key = PrivateKey::new(&mut rng, 2048).expect("test RSA key generation");

        let pkcs8 = encode_pkcs8(&private_key).expect("RSA key should encode as PKCS#8");
        let pkcs1 = encode_pkcs1(&private_key).expect("RSA key should encode as PKCS#1");
        let public_key = private_key.to_public_key();
        let pkcs1_pem = pem::encode_zeroizing("RSA PRIVATE KEY", pkcs1.as_bytes())
            .expect("PKCS#1 RSA key should encode as PEM");
        let pkcs8_pem = pem::encode_zeroizing("PRIVATE KEY", pkcs8.as_bytes())
            .expect("PKCS#8 RSA key should encode as PEM");
        let mut ssh_pub_blob = ssh_string(b"ssh-rsa");
        ssh_pub_blob.extend_from_slice(&ssh_mpint(&super::rsa_uint_to_be(public_key.e())));
        ssh_pub_blob.extend_from_slice(&ssh_mpint(&super::rsa_uint_to_be(public_key.n().as_ref())));
        let authorized_rsa = format!("ssh-rsa {} test-rsa", STANDARD.encode(&ssh_pub_blob));
        for pem_key in [&pkcs1_pem, &pkcs8_pem] {
            let pair = ssh_keypair_to_x509(pem_key, &authorized_rsa, &request(), None)
                .expect("balanced RSA key pair should convert to X.509");
            pair.certificate()
                .verify_signature_with(&pair.public_key())
                .unwrap();
        }
        // Keep the key and its public values unchanged. Check each supplied
        // CRT field instead of accepting a silently recomputed tuple.
        let parts = pkcs1::RsaPrivateKeyRef::from_der(pkcs1.as_bytes()).unwrap();
        for component in [parts.exponent1, parts.exponent2, parts.coefficient] {
            let component = component.as_uint_ref().as_bytes();
            let end =
                component.as_ptr().addr() - pkcs1.as_bytes().as_ptr().addr() + component.len();
            let mut inconsistent = pkcs1.to_bytes();
            inconsistent[end - 1] ^= 1;
            let inconsistent = pem::encode_zeroizing("RSA PRIVATE KEY", &inconsistent).unwrap();
            assert_eq!(
                ssh_keypair_to_x509(&inconsistent, &authorized_rsa, &request(), None).unwrap_err(),
                SshKeyError::InvalidPrivateKey
            );
        }
    }

    fn ssh_string(value: &[u8]) -> Vec<u8> {
        let length = u32::try_from(value.len()).expect("test SSH value is short");
        let mut encoded = length.to_be_bytes().to_vec();
        encoded.extend_from_slice(value);
        encoded
    }

    fn ssh_mpint(magnitude: &[u8]) -> Vec<u8> {
        let mut positive = magnitude.to_vec();
        if positive.first().is_some_and(|byte| byte & 0x80 != 0) {
            positive.insert(0, 0);
        }
        ssh_string(&positive)
    }

    fn seed_range(start: u8) -> [u8; 32] {
        std::array::from_fn(|index| start + u8::try_from(index).expect("test seed offset is small"))
    }

    fn ed25519_public_blob(seed: &[u8; 32]) -> Vec<u8> {
        let public = SigningKey::from_bytes(seed).verifying_key().to_bytes();
        let mut blob = ssh_string(b"ssh-ed25519");
        blob.extend_from_slice(&ssh_string(&public));
        blob
    }

    fn ed25519_private_section(seed: &[u8; 32]) -> Vec<u8> {
        let public = SigningKey::from_bytes(seed).verifying_key().to_bytes();
        let mut secret = seed.to_vec();
        secret.extend_from_slice(&public);

        let mut section = 0x1234_u32.to_be_bytes().to_vec();
        section.extend_from_slice(&0x1234_u32.to_be_bytes());
        section.extend_from_slice(&ssh_string(b"ssh-ed25519"));
        section.extend_from_slice(&ssh_string(&public));
        section.extend_from_slice(&ssh_string(&secret));
        section.extend_from_slice(&ssh_string(b"test comment"));
        add_openssh_padding(&mut section, 8);
        section
    }

    fn add_openssh_padding(value: &mut Vec<u8>, block_size: usize) {
        let remainder = value.len() % block_size;
        let padding_length = if remainder == 0 {
            0
        } else {
            block_size - remainder
        };
        for padding_value in 1..=padding_length {
            value.push(
                u8::try_from(padding_value).expect("test OpenSSH padding value fits in a byte"),
            );
        }
    }

    fn build_unencrypted_openssh(seed: &[u8; 32]) -> String {
        let public_blob = ed25519_public_blob(seed);
        let private_section = ed25519_private_section(seed);

        let mut blob = OPENSSH_MAGIC.to_vec();
        blob.extend_from_slice(&ssh_string(b"none"));
        blob.extend_from_slice(&ssh_string(b"none"));
        blob.extend_from_slice(&ssh_string(&[]));
        blob.extend_from_slice(&1_u32.to_be_bytes());
        blob.extend_from_slice(&ssh_string(&public_blob));
        blob.extend_from_slice(&ssh_string(&private_section));
        pem::encode("OPENSSH PRIVATE KEY", &blob).expect("test OpenSSH private key should encode")
    }

    fn authorized_ed25519(seed: &[u8; 32]) -> String {
        format!(
            "ssh-ed25519 {} test comment",
            STANDARD.encode(ed25519_public_blob(seed))
        )
    }

    fn request() -> SshKeyToX509 {
        SshKeyToX509 {
            common_name: "ssh.example".to_owned(),
            not_before_unix: 0,
            not_after_unix: 5,
        }
    }

    #[test]
    fn converts_unencrypted_openssh_ed25519() {
        let seed = seed_range(32);
        let private_key = build_unencrypted_openssh(&seed);
        let public_key = authorized_ed25519(&seed);
        let result = ssh_keypair_to_x509(&private_key, &public_key, &request(), None)
            .expect("OpenSSH Ed25519 key pair should convert");

        let der = result.private_key().to_pkcs8_der().unwrap();
        let decoded = crate::PrivateKey::from_pkcs8_der(&der).unwrap();
        assert!(decoded.public_key().same_key(&result.public_key()));
        assert_eq!(
            &result.public_key().as_spki_der()[12..],
            SigningKey::from_bytes(&seed).verifying_key().as_bytes()
        );
        assert!(
            result
                .certificate()
                .to_pem()
                .unwrap()
                .starts_with("-----BEGIN CERTIFICATE-----\n")
        );
        assert!(format!("{result:?}").contains("[REDACTED]"));
    }

    #[test]
    fn rejects_mismatched_authorized_key() {
        let seed = seed_range(32);
        let private_key = build_unencrypted_openssh(&seed);
        let public_key = authorized_ed25519(&seed_range(64));
        assert_eq!(
            ssh_keypair_to_x509(&private_key, &public_key, &request(), None).unwrap_err(),
            SshKeyError::KeyMismatch
        );
    }

    #[test]
    fn encrypted_openssh_requires_passphrase() {
        let seed = seed_range(32);
        let public_blob = ed25519_public_blob(&seed);
        let mut private_section = ed25519_private_section(&seed);
        private_section.resize(private_section.len().next_multiple_of(16), 0);
        let mut kdf_options = ssh_string(b"test salt");
        let rounds_offset = kdf_options.len();
        kdf_options.extend_from_slice(&1_u32.to_be_bytes());

        let mut blob = OPENSSH_MAGIC.to_vec();
        blob.extend_from_slice(&ssh_string(b"aes256-ctr"));
        blob.extend_from_slice(&ssh_string(b"bcrypt"));
        let rounds_offset = blob.len() + 4 + rounds_offset;
        blob.extend_from_slice(&ssh_string(&kdf_options));
        blob.extend_from_slice(&1_u32.to_be_bytes());
        blob.extend_from_slice(&ssh_string(&public_blob));
        blob.extend_from_slice(&ssh_string(&private_section));
        let private_key =
            pem::encode("OPENSSH PRIVATE KEY", &blob).expect("encrypted test header should encode");
        let public_key = authorized_ed25519(&seed);

        assert_eq!(
            ssh_keypair_to_x509(&private_key, &public_key, &request(), None).unwrap_err(),
            SshKeyError::EncryptedKey
        );
        blob[rounds_offset..rounds_offset + 4].copy_from_slice(&4097_u32.to_be_bytes());
        let over_budget = pem::encode_zeroizing("OPENSSH PRIVATE KEY", &blob).unwrap();
        assert_eq!(
            ssh_keypair_to_x509(&over_budget, &public_key, &request(), Some(b"password"))
                .unwrap_err(),
            SshKeyError::KdfWorkLimitExceeded
        );
    }
}
