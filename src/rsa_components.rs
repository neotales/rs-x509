//! Bounded RSA integer conversion and DER-only key encoding.

#[cfg(any(feature = "openssh-cert", feature = "ssh-keypair"))]
use p256::elliptic_curve::bigint::{ByteOrder, Encoding as _};
#[cfg(feature = "pki")]
use p256::elliptic_curve::bigint::{
    Odd,
    modular::{BoxedMontyForm, BoxedMontyParams},
};
#[cfg(feature = "pki")]
use p256::pkcs8::{PrivateKeyInfoRef, SubjectPublicKeyInfoRef};
#[cfg(feature = "pki")]
use pkcs1::{
    RsaPrivateKeyRef, RsaPublicKeyRef, UintRef,
    der::{
        Document, SecretDocument,
        asn1::{BitStringRef, OctetStringRef},
    },
};
use rsa::BoxedUint;
#[cfg(feature = "pki")]
use rsa::traits::{PrivateKeyParts as _, PublicKeyParts as _};
#[cfg(feature = "pki")]
use zeroize::Zeroizing;

pub(crate) fn uint_from_be(bytes: &[u8]) -> Option<BoxedUint> {
    if bytes.is_empty() || bytes.len() > 2048 {
        return None;
    }
    let precision = u32::try_from(bytes.len() * 8).ok()?;
    BoxedUint::from_be_slice(bytes, precision).ok()
}

#[cfg(any(feature = "openssh-cert", feature = "ssh-keypair"))]
pub(crate) fn uint_to_be(value: &BoxedUint) -> Vec<u8> {
    let bytes = value.to_bytes(ByteOrder::BigEndian);
    let bytes = bytes.as_ref();
    let first_nonzero = bytes
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or(bytes.len());
    bytes[first_nonzero..].to_vec()
}

#[cfg(feature = "pki")]
pub(crate) fn magnitude_bits(bytes: &[u8]) -> usize {
    bytes.len() * 8
        - bytes
            .first()
            .map_or(0, |first| first.leading_zeros() as usize)
}

/// Imports two factors using a public modulus-derived storage width.
#[cfg(feature = "pki")]
pub(crate) fn two_prime_key(
    modulus: &[u8],
    exponent: &[u8],
    d: &[u8],
    p: &[u8],
    q: &[u8],
) -> Option<rsa::PrivateKey> {
    let bits = magnitude_bits(modulus);
    let prime_bits = bits.div_ceil(2);
    if !(2048..=16_384).contains(&bits)
        || modulus.last().is_none_or(|byte| byte & 1 == 0)
        || exponent.len() > 5
        || exponent == [1]
        || exponent.last().is_none_or(|byte| byte & 1 == 0)
        || magnitude_bits(d) > bits
        || [p, q].iter().any(|value| {
            !(2..=prime_bits).contains(&magnitude_bits(value))
                || value.last().is_none_or(|byte| byte & 1 == 0)
        })
    {
        return None;
    }
    let bits = u32::try_from(bits).ok()?;
    let at_modulus_width = |value| BoxedUint::from_be_slice(value, bits).ok();
    rsa::PrivateKey::from_components(
        uint_from_be(modulus)?,
        uint_from_be(exponent)?,
        at_modulus_width(d)?,
        vec![at_modulus_width(p)?, at_modulus_width(q)?],
    )
    .ok()
}

// rsa's optional encoding feature enables PEM upstream. Keep its arithmetic
// backend, but use the typed DER codecs without their PEM features.
#[cfg(feature = "pki")]
pub(crate) fn encode_pkcs1(key: &rsa::PrivateKey) -> pkcs1::Result<SecretDocument> {
    let [prime1, prime2] = key.primes() else {
        return Err(pkcs1::Error::Crypto);
    };
    let dp = key.dp().ok_or(pkcs1::Error::Crypto)?;
    let dq = key.dq().ok_or(pkcs1::Error::Crypto)?;
    let qinv = Zeroizing::new(key.qinv().ok_or(pkcs1::Error::Crypto)?.retrieve());
    let modulus = key.n_bytes();
    let public_exponent = key.e_bytes();
    let private_exponent = Zeroizing::new(key.d().to_be_bytes());
    let prime1 = Zeroizing::new(prime1.to_be_bytes());
    let prime2 = Zeroizing::new(prime2.to_be_bytes());
    let dp = Zeroizing::new(dp.to_be_bytes());
    let dq = Zeroizing::new(dq.to_be_bytes());
    let qinv_bytes = Zeroizing::new(qinv.to_be_bytes());
    Ok(SecretDocument::encode_msg(&RsaPrivateKeyRef {
        modulus: UintRef::new(&modulus)?,
        public_exponent: UintRef::new(&public_exponent)?,
        private_exponent: UintRef::new(&private_exponent)?,
        prime1: UintRef::new(&prime1)?,
        prime2: UintRef::new(&prime2)?,
        exponent1: UintRef::new(&dp)?,
        exponent2: UintRef::new(&dq)?,
        coefficient: UintRef::new(&qinv_bytes)?,
        other_prime_infos: None,
    })?)
}

#[cfg(feature = "pki")]
pub(crate) fn verify_primality(key: &rsa::PrivateKey) -> bool {
    if key.validate().is_err() {
        return false;
    }
    let primes = key.primes();
    if primes.len() != 2 {
        return false;
    }
    primes.iter().all(is_probable_prime)
}

#[cfg(feature = "pki")]
fn is_probable_prime(odd_n: &Odd<BoxedUint>) -> bool {
    const BASES: [u32; 20] = [
        2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71,
    ];
    let n = odd_n.as_ref();
    let bits = n.bits_precision();
    let one = BoxedUint::one_with_precision(bits);
    let Ok(two) = BoxedUint::from_be_slice(&2_u32.to_be_bytes(), bits) else {
        return false;
    };
    if n <= &two {
        return false;
    }
    let n_minus_1 = n.wrapping_sub(&one);
    let trailing_zeros = n_minus_1.trailing_zeros();
    if trailing_zeros == 0 {
        return false;
    }
    let d = n_minus_1
        .shr_vartime(trailing_zeros)
        .unwrap_or_else(|| one.clone());
    let params = BoxedMontyParams::new_vartime(odd_n.clone());
    let monty_one = BoxedMontyForm::one(&params);
    let monty_neg_one = BoxedMontyForm::new(n_minus_1, &params);

    for base in BASES {
        let Ok(a) = BoxedUint::from_be_slice(&base.to_be_bytes(), bits) else {
            return false;
        };
        if a >= *n {
            continue;
        }
        let mut x = BoxedMontyForm::new(a, &params).pow(&d);
        if x == monty_one || x == monty_neg_one {
            continue;
        }
        let mut passed = false;
        for _ in 1..trailing_zeros {
            x = x.square();
            if x == monty_neg_one {
                passed = true;
                break;
            }
        }
        if !passed {
            return false;
        }
    }
    true
}

#[cfg(feature = "pki")]
pub(crate) fn encode_pkcs8(key: &rsa::PrivateKey) -> pkcs1::Result<SecretDocument> {
    let private_key = encode_pkcs1(key)?;
    let info = PrivateKeyInfoRef::new(
        pkcs1::ALGORITHM_ID,
        OctetStringRef::new(private_key.as_bytes())?,
    );
    Ok(SecretDocument::encode_msg(&info)?)
}

#[cfg(feature = "pki")]
pub(crate) fn encode_spki(key: &rsa::PublicKey) -> Result<Document, p256::pkcs8::spki::Error> {
    let n = key.n_bytes();
    let e = key.e_bytes();
    let public_key = Document::encode_msg(&RsaPublicKeyRef {
        modulus: UintRef::new(&n)?,
        public_exponent: UintRef::new(&e)?,
    })?;
    SubjectPublicKeyInfoRef {
        algorithm: pkcs1::ALGORITHM_ID,
        subject_public_key: BitStringRef::new(0, public_key.as_bytes())?,
    }
    .try_into()
}
