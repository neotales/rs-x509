//! OpenSSH `bcrypt_pbkdf` key derivation.
//!
//! This is the key derivation function used by OpenSSH, not the OpenBSD
//! `$2a$` password-hash format.

use blowfish::Blowfish;
use sha2::{Digest, Sha512};
use zeroize::{Zeroize, Zeroizing};

/// Bytes produced by one bcrypt hash operation.
const BLOCK_SIZE: usize = 32;

/// Blowfish encrypts two big-endian words at a time.
const BLOWFISH_BLOCK_SIZE: usize = 8;

/// One Blowfish word in the output byte order.
const WORD_SIZE: usize = 4;

/// bcrypt's expensive key schedule repeats this many times.
const EXPAND_ITERATIONS: usize = 64;

/// Each output block is encrypted this many times.
const ENCRYPT_ITERATIONS: usize = 64;

/// Default round budget for key derivation or untrusted imports.
pub const DEFAULT_MAX_ROUNDS: u32 = 4_096;

/// Default total work budget, in bcrypt blocks (`rounds × ceil(output_len / 32)`).
pub const DEFAULT_MAX_BLOCKS: u64 = 8_192;

/// Hard ceiling for an explicitly configured round budget.
pub const MAX_ROUNDS: u32 = 1_048_576;

/// Largest accepted password length.
const MAX_PASSWORD_BYTES: usize = 1 << 20;

/// Largest accepted salt length.
const MAX_SALT_BYTES: usize = 1 << 20;

/// Largest accepted derived-key length.
const MAX_OUTPUT_BYTES: usize = 1024;

/// Text encrypted by each bcrypt hash operation.
const MAGIC: [u8; BLOCK_SIZE] = *b"OxychromaticBlowfishSwatDynamite";

/// Invalid OpenSSH bcrypt key-derivation input.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum OpenSshBcryptError {
    /// The password was empty.
    EmptyPassword,
    /// The password exceeded 1,048,576 bytes.
    PasswordTooLong,
    /// The round count or configured budget was outside 1..=1,048,576.
    InvalidRounds,
    /// The round count exceeds the configured budget.
    RoundsExceedLimit,
    /// The total number of bcrypt blocks exceeds the configured budget.
    BlocksExceedLimit,
    /// The salt was empty or exceeded 1,048,576 bytes.
    InvalidSalt,
    /// The requested output was empty or exceeded 1,024 bytes.
    InvalidOutputLength,
}

impl std::fmt::Display for OpenSshBcryptError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let message = match self {
            Self::EmptyPassword => "OpenSSH bcrypt KDF password must not be empty",
            Self::PasswordTooLong => "OpenSSH bcrypt KDF passwords must not exceed 1,048,576 bytes",
            Self::InvalidRounds => {
                "OpenSSH bcrypt KDF rounds and round budget must be between 1 and 1,048,576"
            }
            Self::RoundsExceedLimit => {
                "OpenSSH bcrypt KDF rounds exceed the configured work budget"
            }
            Self::BlocksExceedLimit => {
                "OpenSSH bcrypt KDF blocks exceed the configured work budget"
            }
            Self::InvalidSalt => "OpenSSH bcrypt KDF salt must be between 1 and 1,048,576 bytes",
            Self::InvalidOutputLength => {
                "OpenSSH bcrypt KDF output must be between 1 and 1,024 bytes"
            }
        };
        formatter.write_str(message)
    }
}

impl std::error::Error for OpenSshBcryptError {}

/// Derives a zeroizing key with OpenSSH's `bcrypt_pbkdf` and the default budgets.
///
/// This enforces [`DEFAULT_MAX_ROUNDS`] and [`DEFAULT_MAX_BLOCKS`].
/// The password and salt are hashed with `SHA-512`, and their hashes drive the
/// bcrypt key schedule. This is not compatible with the `$2a$` password-hash
/// format implemented by password-hashing libraries.
///
/// # Examples
///
/// ```
/// use neotales_x509::openssh_bcrypt::{self, OpenSshBcryptError};
///
/// let key = openssh_bcrypt::derive_key(b"password", b"salt", 4, 32)?;
/// assert_eq!(key.len(), 32);
///
/// let rejected = openssh_bcrypt::derive_key(b"", b"salt", 4, 32);
/// assert_eq!(rejected, Err(OpenSshBcryptError::EmptyPassword));
/// # Ok::<(), OpenSshBcryptError>(())
/// ```
/// # Errors
///
/// Returns [`OpenSshBcryptError`] for invalid inputs or work above either budget.
pub fn derive_key(
    password: &[u8],
    salt: &[u8],
    rounds: u32,
    output_len: usize,
) -> Result<Zeroizing<Vec<u8>>, OpenSshBcryptError> {
    derive_key_with_max_rounds(password, salt, rounds, DEFAULT_MAX_ROUNDS, output_len)
}

/// Derives a zeroizing key using an explicit round budget and [`DEFAULT_MAX_BLOCKS`].
///
/// Use [`derive_key_with_limits`] to change the total work budget.
///
/// # Errors
/// Returns [`OpenSshBcryptError`] for invalid inputs or work above either budget.
pub fn derive_key_with_max_rounds(
    passphrase: &[u8],
    salt: &[u8],
    rounds: u32,
    max_rounds: u32,
    output_len: usize,
) -> Result<Zeroizing<Vec<u8>>, OpenSshBcryptError> {
    derive_key_with_limits(
        passphrase,
        salt,
        rounds,
        max_rounds,
        DEFAULT_MAX_BLOCKS,
        output_len,
    )
}

/// Derives a zeroizing key with explicit round and total block budgets.
///
/// The total work is `rounds × ceil(output_len / 32)`. A zero block budget
/// refuses all work. Raise the default budgets only for trusted offline input;
/// for untrusted imports, bound worker concurrency as well as per-call work.
///
/// # Errors
/// Returns [`OpenSshBcryptError`] for invalid inputs or work above either budget.
pub fn derive_key_with_limits(
    passphrase: &[u8],
    salt: &[u8],
    rounds: u32,
    max_rounds: u32,
    max_blocks: u64,
    output_len: usize,
) -> Result<Zeroizing<Vec<u8>>, OpenSshBcryptError> {
    validate_inputs(passphrase, salt, rounds, max_rounds, max_blocks, output_len)?;
    let mut key = Zeroizing::new(vec![0; output_len]);
    bcrypt_pbkdf(passphrase, salt, rounds, &mut key);
    Ok(key)
}

/// Derives a key directly into the caller's buffer using an explicit round budget.
///
/// Also enforces [`DEFAULT_MAX_BLOCKS`]. The caller must wipe `output` after use.
///
/// # Errors
/// Returns [`OpenSshBcryptError`] for invalid inputs or work above either budget.
/// On error, `output` is not modified.
pub fn derive_key_into(
    passphrase: &[u8],
    salt: &[u8],
    rounds: u32,
    max_rounds: u32,
    output: &mut [u8],
) -> Result<(), OpenSshBcryptError> {
    validate_inputs(
        passphrase,
        salt,
        rounds,
        max_rounds,
        DEFAULT_MAX_BLOCKS,
        output.len(),
    )?;
    bcrypt_pbkdf(passphrase, salt, rounds, output);
    Ok(())
}

fn validate_inputs(
    password: &[u8],
    salt: &[u8],
    rounds: u32,
    max_rounds: u32,
    max_blocks: u64,
    output_len: usize,
) -> Result<(), OpenSshBcryptError> {
    if !(1..=MAX_ROUNDS).contains(&rounds) || !(1..=MAX_ROUNDS).contains(&max_rounds) {
        return Err(OpenSshBcryptError::InvalidRounds);
    }
    if rounds > max_rounds {
        return Err(OpenSshBcryptError::RoundsExceedLimit);
    }
    if password.is_empty() {
        return Err(OpenSshBcryptError::EmptyPassword);
    }
    if password.len() > MAX_PASSWORD_BYTES {
        return Err(OpenSshBcryptError::PasswordTooLong);
    }
    if salt.is_empty() || salt.len() > MAX_SALT_BYTES {
        return Err(OpenSshBcryptError::InvalidSalt);
    }
    if output_len == 0 || output_len > MAX_OUTPUT_BYTES {
        return Err(OpenSshBcryptError::InvalidOutputLength);
    }
    let blocks = u64::try_from(output_len.div_ceil(BLOCK_SIZE))
        .map_err(|_| OpenSshBcryptError::InvalidOutputLength)?;
    if u64::from(rounds) * blocks > max_blocks {
        return Err(OpenSshBcryptError::BlocksExceedLimit);
    }

    Ok(())
}

fn bcrypt_pbkdf(password: &[u8], salt: &[u8], rounds: u32, output: &mut [u8]) {
    let stride = output.len().div_ceil(BLOCK_SIZE);
    let password_hash = sha512(&[password]);
    for (block, counter) in (0..stride).zip(1_u32..) {
        let initial_salt_hash = sha512(&[salt, &counter.to_be_bytes()]);
        let mut current = Zeroizing::new([0u8; BLOCK_SIZE]);
        bcrypt_hash(
            password_hash.as_slice(),
            initial_salt_hash.as_slice(),
            &mut current,
        );

        let mut accumulated = Zeroizing::new([0u8; BLOCK_SIZE]);
        accumulated.copy_from_slice(current.as_slice());

        for _ in 2..=rounds {
            let round_salt_hash = sha512(&[current.as_slice()]);
            bcrypt_hash(
                password_hash.as_slice(),
                round_salt_hash.as_slice(),
                &mut current,
            );
            for (accumulated_byte, current_byte) in accumulated.iter_mut().zip(current.iter()) {
                *accumulated_byte ^= *current_byte;
            }
        }

        // OpenSSH interleaves the blocks, truncating each column at the end.
        for (destination, &byte) in output[block..]
            .iter_mut()
            .step_by(stride)
            .zip(accumulated.iter())
        {
            *destination = byte;
        }
    }
}

/// Runs OpenSSH's 32-byte bcrypt hash over pre-hashed password and salt.
fn bcrypt_hash(password_hash: &[u8], salt_hash: &[u8], output: &mut [u8; BLOCK_SIZE]) {
    let mut state = Blowfish::bc_init_state();
    state.salted_expand_key(salt_hash, password_hash);
    for _ in 0..EXPAND_ITERATIONS {
        state.bc_expand_key(salt_hash);
        state.bc_expand_key(password_hash);
    }

    output.copy_from_slice(&MAGIC);
    // `as_chunks` rather than `chunks_exact`: the buffer is a fixed 32 bytes and
    // every chunk size here divides it exactly, so the remainder is always empty
    // and the defensive "could not get a second word" branches were unreachable.
    for block in output
        .as_mut_slice()
        .as_chunks_mut::<BLOWFISH_BLOCK_SIZE>()
        .0
    {
        for _ in 0..ENCRYPT_ITERATIONS {
            let [left, right] = {
                let (words, _) = block.as_chunks::<WORD_SIZE>();
                state.bc_encrypt([read_u32_be(&words[0]), read_u32_be(&words[1])])
            };
            for (destination, word) in block
                .as_chunks_mut::<WORD_SIZE>()
                .0
                .iter_mut()
                .zip([left, right])
            {
                write_u32_be(destination, word);
            }
        }
    }

    for word in output.as_mut_slice().as_chunks_mut::<WORD_SIZE>().0 {
        word.reverse();
    }
}

/// Hashes slices without concatenating them and wipes the digest buffer.
fn sha512(parts: &[&[u8]]) -> Zeroizing<[u8; 64]> {
    let mut hasher = Sha512::new();
    for part in parts {
        hasher.update(part);
    }
    let mut digest = hasher.finalize();
    let mut hash = Zeroizing::new([0u8; 64]);
    hash.copy_from_slice(digest.as_slice());
    digest.as_mut_slice().zeroize();
    hash
}

/// Reads one big-endian Blowfish word.
fn read_u32_be(bytes: &[u8]) -> u32 {
    bytes
        .iter()
        .fold(0u32, |word, byte| (word << 8) | u32::from(*byte))
}

/// Writes one big-endian Blowfish word.
fn write_u32_be(bytes: &mut [u8], word: u32) {
    for (destination, byte) in bytes.iter_mut().zip(word.to_be_bytes()) {
        *destination = byte;
    }
}

#[cfg(test)]
mod tests {
    use super::{
        DEFAULT_MAX_BLOCKS, DEFAULT_MAX_ROUNDS, MAX_ROUNDS, OpenSshBcryptError, derive_key,
        derive_key_into, derive_key_with_limits, derive_key_with_max_rounds, validate_inputs,
    };

    #[test]
    fn matches_published_openssh_vector() {
        let derived = derive_key(b"password", b"salt", 4, 32)
            .expect("OpenSSH bcrypt vector should derive successfully");
        assert_eq!(
            derived.as_slice(),
            decode_hex("5BBF0CC293587F1C3635555C27796598D47E579071BF427E9D8FBE842ABA34D9"),
        );
    }

    #[test]
    fn rejects_zero_rounds_and_output_length() {
        assert_eq!(
            derive_key(b"password", b"salt", 0, 32),
            Err(OpenSshBcryptError::InvalidRounds),
        );
        assert_eq!(
            derive_key(b"password", b"salt", 1, 0),
            Err(OpenSshBcryptError::InvalidOutputLength),
        );
    }

    #[test]
    fn matches_openbsd_two_block_vector_at_partial_lengths() {
        // Prefixes of OpenBSD's published 64-byte vector (same stride of two).
        // regress/lib/libutil/bcrypt_pbkdf/bcrypt_pbkdf_test.c, "bigger key".
        let expected = decode_hex(concat!(
            "e1367ec5151a33faac4cc1c144cd23fa15d5548493ecc99b9b5d9c0d3b27bec7",
            "6227ea66088b849b20ab7aa478010246",
        ));
        let mut output = [0; 48];
        derive_key_into(b"password", b"salt", 8, 8, &mut output).unwrap();
        assert_eq!(output.as_slice(), expected);
        assert_eq!(
            derive_key_with_max_rounds(b"password", b"salt", 8, 16, 33)
                .unwrap()
                .as_slice(),
            &expected[..33],
        );
        let short = derive_key(b"password", b"salt", 4, 17).unwrap();
        assert_eq!(
            short.as_slice(),
            decode_hex("5bbf0cc293587f1c3635555c27796598d4")
        );
    }

    #[test]
    fn enforces_default_and_explicit_round_budgets() {
        let rounds = DEFAULT_MAX_ROUNDS + 1;
        assert_eq!(
            derive_key(b"password", b"salt", rounds, 1),
            Err(OpenSshBcryptError::RoundsExceedLimit),
        );
        assert_eq!(
            derive_key_with_max_rounds(b"password", b"salt", 1, MAX_ROUNDS + 1, 1),
            Err(OpenSshBcryptError::InvalidRounds),
        );
        // Check that an explicit higher budget passes validation without making
        // the debug suite run thousands of bcrypt rounds.
        assert_eq!(
            validate_inputs(b"password", b"salt", rounds, rounds, DEFAULT_MAX_BLOCKS, 1),
            Ok(())
        );
        let mut output = [0xa5; 17];
        assert_eq!(
            derive_key_into(b"password", b"salt", 4, 3, &mut output),
            Err(OpenSshBcryptError::RoundsExceedLimit),
        );
        assert_eq!(output, [0xa5; 17]);
        assert_eq!(
            derive_key_into(b"password", b"", 1, 1, &mut output),
            Err(OpenSshBcryptError::InvalidSalt)
        );
    }

    #[test]
    fn bounds_total_bcrypt_work_by_output_stride() {
        // Check the exact default boundaries without doing thousands of hashes.
        for (rounds, len) in [(4_096, 48), (256, 1024)] {
            assert_eq!(
                validate_inputs(b"password", b"salt", rounds, 4_096, 8_192, len),
                Ok(())
            );
        }
        assert_eq!(
            derive_key(b"password", b"salt", 257, 1024),
            Err(OpenSshBcryptError::BlocksExceedLimit)
        );
        assert_eq!(
            derive_key_with_max_rounds(b"password", b"salt", 4_097, 4_097, 48),
            Err(OpenSshBcryptError::BlocksExceedLimit)
        );
        assert_eq!(
            derive_key_with_limits(b"password", b"salt", 2, 2, 3, 33),
            Err(OpenSshBcryptError::BlocksExceedLimit)
        );
        assert!(derive_key_with_limits(b"password", b"salt", 2, 2, 4, 33).is_ok());
    }

    fn decode_hex(value: &str) -> Vec<u8> {
        value
            .as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| {
                let pair = std::str::from_utf8(pair).expect("test vector should be ASCII");
                u8::from_str_radix(pair, 16).expect("test vector should be hexadecimal")
            })
            .collect()
    }
}
