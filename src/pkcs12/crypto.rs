use aes::{
    Aes256,
    cipher::{Block, BlockCipherDecrypt as _, BlockCipherEncrypt as _, KeyInit as _},
};
use hmac::{
    Hmac,
    digest::{FixedOutput as _, Output, Update as _},
};
use sha2::{Digest, Sha256};
use subtle::{ConstantTimeEq as _, ConstantTimeLess as _};
use zeroize::Zeroizing;

use super::{MAX_PASSWORD_BYTES, Pkcs12Error};

pub(super) const BLOCK_BYTES: usize = 16;
pub(super) const SALT_BYTES: usize = 16;
pub(super) const DIGEST_BYTES: usize = 32;
type HmacSha256 = Hmac<Sha256>;

pub(super) fn random<const N: usize>() -> Result<Zeroizing<[u8; N]>, Pkcs12Error> {
    let mut bytes = Zeroizing::new([0; N]);
    getrandom::fill(bytes.as_mut()).map_err(|_| Pkcs12Error::Entropy)?;
    Ok(bytes)
}

pub(super) fn bmp_password(passphrase: &str) -> Result<Zeroizing<Vec<u8>>, Pkcs12Error> {
    if passphrase.len() > MAX_PASSWORD_BYTES
        || passphrase
            .chars()
            .any(|ch| ch == '\0' || ch.len_utf16() != 1)
    {
        return Err(Pkcs12Error::InvalidPassword);
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(2 * (passphrase.len() + 1)));
    for unit in passphrase.encode_utf16() {
        bytes.extend_from_slice(&unit.to_be_bytes());
    }
    bytes.extend_from_slice(&[0, 0]);
    Ok(bytes)
}

fn hmac(key: &[u8]) -> HmacSha256 {
    HmacSha256::new_from_slice(key).expect("HMAC accepts any key length")
}

// RFC 8018 PBKDF2, specialized to one full SHA-256 output block for AES-256.
fn pbkdf2(passphrase: &str, salt: &[u8], iterations: u32) -> Zeroizing<Output<HmacSha256>> {
    let prf = hmac(passphrase.as_bytes());
    let mut first = prf.clone();
    first.update(salt);
    first.update(&1_u32.to_be_bytes());
    let mut digest = Zeroizing::new(Output::<HmacSha256>::default());
    first.finalize_into(&mut digest);
    let mut key = digest.clone();
    for _ in 1..iterations {
        let mut next = prf.clone();
        next.update(&digest);
        next.finalize_into(&mut digest);
        xor(&mut key, &digest);
    }
    key
}

pub(super) fn mac(
    bmp_password: &[u8],
    salt: &[u8],
    iterations: u32,
    authenticated_safe: &[u8],
) -> Zeroizing<Output<HmacSha256>> {
    let key = mac_key(bmp_password, salt, iterations);
    let mut mac = hmac(&key);
    mac.update(authenticated_safe);
    let mut tag = Zeroizing::new(Output::<HmacSha256>::default());
    mac.finalize_into(&mut tag);
    tag
}

fn mac_key(bmp_password: &[u8], salt: &[u8], iterations: u32) -> Zeroizing<Output<Sha256>> {
    // RFC 7292 Appendix B.2: v = 64, ID = 3. Repeat salt and password to a
    // multiple of v. We need only one u-byte block, so I is never adjusted.
    let mut hash = Sha256::new();
    Digest::update(&mut hash, [3; 64]);
    for input in [salt, bmp_password] {
        let mut block = Zeroizing::new([0; 64]);
        let mut repeated = input.iter().copied().cycle();
        for _ in 0..input.len().div_ceil(64) {
            for byte in &mut *block {
                *byte = repeated.next().expect("nonempty repeated input");
            }
            Digest::update(&mut hash, block.as_slice());
        }
    }
    let mut key = Zeroizing::new(Output::<Sha256>::default());
    Digest::finalize_into(hash, &mut key);
    for _ in 1..iterations {
        let mut hash = Sha256::new();
        Digest::update(&mut hash, key.as_slice());
        Digest::finalize_into(hash, &mut key);
    }
    key
}

pub(super) fn padded_len(len: usize) -> usize {
    len + (BLOCK_BYTES - len % BLOCK_BYTES)
}

pub(super) fn encrypt(
    bytes: &mut Zeroizing<Vec<u8>>,
    passphrase: &str,
    salt: &[u8],
    iterations: u32,
    iv: &[u8; BLOCK_BYTES],
) {
    let padded = padded_len(bytes.len());
    let padding = u8::try_from(padded - bytes.len()).expect("PKCS#7 padding fits in a byte");
    bytes.resize(padded, padding);
    let key = pbkdf2(passphrase, salt, iterations);
    let cipher = Aes256::new(&key);
    let mut previous = Zeroizing::new(*iv);
    let mut block = Zeroizing::new(Block::<Aes256>::default());
    for chunk in bytes.as_chunks_mut::<BLOCK_BYTES>().0 {
        block.copy_from_slice(chunk);
        xor(&mut block, previous.as_slice());
        cipher.encrypt_block(&mut block);
        chunk.copy_from_slice(&block);
        previous.copy_from_slice(&block);
    }
}

pub(super) fn decrypt(
    ciphertext: &[u8],
    passphrase: &str,
    salt: &[u8],
    iterations: u32,
    iv: &[u8; BLOCK_BYTES],
) -> Result<Zeroizing<Vec<u8>>, Pkcs12Error> {
    let (chunks, tail) = ciphertext.as_chunks::<BLOCK_BYTES>();
    if chunks.is_empty() || !tail.is_empty() {
        return Err(Pkcs12Error::InvalidDer);
    }
    let key = pbkdf2(passphrase, salt, iterations);
    let cipher = Aes256::new(&key);
    let mut previous = Zeroizing::new(*iv);
    let mut block = Zeroizing::new(Block::<Aes256>::default());
    let mut plaintext = Zeroizing::new(Vec::with_capacity(ciphertext.len()));
    for chunk in chunks {
        block.copy_from_slice(chunk);
        cipher.decrypt_block(&mut block);
        xor(&mut block, previous.as_slice());
        plaintext.extend_from_slice(&block);
        previous.copy_from_slice(chunk);
    }
    let padding = padding_len(&block)?;
    let len = plaintext.len() - padding;
    plaintext.truncate(len);
    Ok(plaintext)
}

fn padding_len(block: &Block<Aes256>) -> Result<usize, Pkcs12Error> {
    let padding = block[BLOCK_BYTES - 1];
    let mut valid = 0_u8.ct_lt(&padding) & padding.ct_lt(&17);
    for (byte, offset) in block.iter().rev().zip(0_u8..) {
        valid &= !offset.ct_lt(&padding) | byte.ct_eq(&padding);
    }
    if bool::from(valid) {
        Ok(usize::from(padding))
    } else {
        Err(Pkcs12Error::InvalidDer)
    }
}

fn xor(left: &mut [u8], right: &[u8]) {
    for (left, right) in left.iter_mut().zip(right) {
        *left ^= right;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 6070-style inputs (its published vectors use SHA-1); expected
    // SHA-256 output from OpenSSL PBKDF2 with password, salt and two rounds.
    #[test]
    fn pbkdf2_hmac_sha256_known_answer() {
        assert_eq!(
            pbkdf2("password", b"salt", 2).as_slice(),
            b"\xae\x4d\x0c\x95\xaf\x6b\x46\xd3\x2d\x0a\xdf\xf9\x28\xf0\x6d\xd0\
              \x2a\x30\x3f\x8e\xf3\xc2\x51\xdf\xd6\xe2\xd8\x5a\x95\x47\x4c\x43"
        );
    }

    // Independent OpenSSL PKCS12KDF SHA-256 vector, ID 3, 2048 rounds,
    // using the terminated BMP password and salt shown here.
    #[test]
    fn appendix_b_sha256_mac_key_known_answer() {
        let password = bmp_password("smeg").unwrap();
        assert_eq!(
            mac_key(&password, b"\x0a\x58\xcf\x64\x53\x0d\x82\x3f", 2048).as_slice(),
            b"\xe4\x38\x8c\xd8\x89\x83\x08\x3b\x1d\x15\x52\x86\x74\x06\xcb\x34\
              \x26\xe1\x6c\xbc\xf4\x35\x8c\x7b\xf5\xa9\x7c\xdb\x2a\x11\xdb\x46"
        );
    }

    // Exercise every padding length and byte position in the CBC codec.
    #[test]
    fn accepts_only_complete_pkcs7_padding() {
        for padding in 1_u8..=16 {
            let mut block = Block::<Aes256>::default();
            let start = BLOCK_BYTES - usize::from(padding);
            block[start..].fill(padding);
            assert_eq!(padding_len(&block).unwrap(), usize::from(padding));
            for position in start..BLOCK_BYTES - 1 {
                block[position] ^= 1;
                assert!(padding_len(&block).is_err());
                block[position] ^= 1;
            }
        }
        for invalid in [0, 17, 255] {
            assert!(padding_len(&Block::<Aes256>::from([invalid; BLOCK_BYTES])).is_err());
        }
    }
}
