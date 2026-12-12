//! RFC 9881 algorithm identifiers and the FIPS 204 backend adapter.

#[cfg(feature = "pqc")]
use ml_dsa::{MlDsaParams, Signature, VerifyingKey};

#[cfg(feature = "pqc")]
use super::{BuilderError, SignatureScheme};
use crate::{
    ML_DSA_44_ALGORITHM_IDENTIFIER, ML_DSA_65_ALGORITHM_IDENTIFIER, ML_DSA_87_ALGORITHM_IDENTIFIER,
};

#[derive(Clone, Copy)]
pub(super) enum Variant {
    MlDsa44,
    MlDsa65,
    MlDsa87,
}

impl Variant {
    pub(super) fn from_oid(oid: &[u8]) -> Option<Self> {
        [Self::MlDsa44, Self::MlDsa65, Self::MlDsa87]
            .into_iter()
            .find(|variant| variant.oid() == oid)
    }

    pub(super) const fn algorithm_der(self) -> &'static [u8] {
        match self {
            Self::MlDsa44 => ML_DSA_44_ALGORITHM_IDENTIFIER,
            Self::MlDsa65 => ML_DSA_65_ALGORITHM_IDENTIFIER,
            Self::MlDsa87 => ML_DSA_87_ALGORITHM_IDENTIFIER,
        }
    }

    pub(super) const fn oid(self) -> &'static [u8] {
        self.algorithm_der().split_at(4).1 // Skip the SEQUENCE and OBJECT IDENTIFIER headers.
    }

    pub(super) const fn public_key_len(self) -> usize {
        match self {
            Self::MlDsa44 => 1312,
            Self::MlDsa65 => 1952,
            Self::MlDsa87 => 2592,
        }
    }

    #[cfg(feature = "pqc")]
    pub(super) const fn scheme(self) -> SignatureScheme {
        match self {
            Self::MlDsa44 => SignatureScheme::MlDsa44,
            Self::MlDsa65 => SignatureScheme::MlDsa65,
            Self::MlDsa87 => SignatureScheme::MlDsa87,
        }
    }
}

#[cfg(feature = "pqc")]
pub(super) fn decode_public<P: MlDsaParams>(bytes: &[u8]) -> Result<VerifyingKey<P>, BuilderError> {
    let encoded = bytes.try_into().map_err(|_| BuilderError::InvalidKey)?;
    Ok(VerifyingKey::decode(encoded))
}

#[cfg(feature = "pqc")]
pub(super) fn verify<P: MlDsaParams>(
    key: &VerifyingKey<P>,
    message: &[u8],
    signature: &[u8],
) -> Result<(), BuilderError> {
    let encoded = signature
        .try_into()
        .map_err(|_| BuilderError::InvalidSignature)?;
    let signature = Signature::decode(encoded).ok_or(BuilderError::InvalidSignature)?;
    key.verify_with_context(message, &[], &signature)
        .then_some(())
        .ok_or(BuilderError::InvalidSignature)
}

#[cfg(all(feature = "pki", feature = "pqc"))]
mod expanded_check;

#[cfg(all(feature = "pki", feature = "pqc"))]
mod private {
    use ml_dsa::{
        ExpandedSigningKey, ExpandedSigningKeyBytes, Keypair as _, Seed, SigningKey,
        common::typenum::Unsigned as _,
    };
    use subtle::ConstantTimeEq as _;
    use zeroize::{ZeroizeOnDrop, Zeroizing};

    use super::{BuilderError, MlDsaParams, Variant, VerifyingKey};
    use crate::{
        builder::wire,
        der::{DerCursor, DerError, has_tag, tlv_size, write_length, write_tlv},
    };

    pub(crate) enum MldsaPrivate<P: MlDsaParams> {
        Seed(Box<SigningKey<P>>),
        Expanded(Box<ExpandedSigningKey<P>>),
    }

    // Both boxed backend keys wipe their secret state on drop.
    impl<P: MlDsaParams> ZeroizeOnDrop for MldsaPrivate<P> {}

    impl<P: MlDsaParams> MldsaPrivate<P> {
        pub(in crate::builder) fn generate() -> Result<Self, BuilderError> {
            let mut seed = Zeroizing::new([0; 32]);
            getrandom::fill(seed.as_mut()).map_err(|_| BuilderError::Entropy)?;
            Ok(Self::Seed(Box::new(SigningKey::from_seed((&*seed).into()))))
        }

        #[expect(
            deprecated,
            reason = "RFC 9881 also supports expanded keys without seeds"
        )]
        pub(in crate::builder) fn import(choice: &[u8]) -> Result<Self, BuilderError> {
            match parse_choice(choice).map_err(|_| BuilderError::InvalidKey)? {
                KeyChoice::Seed(seed, expanded) => {
                    let supplied: Option<&ExpandedSigningKeyBytes<P>> = expanded
                        .map(<&ExpandedSigningKeyBytes<P>>::try_from)
                        .transpose()
                        .map_err(|_| BuilderError::InvalidKey)?;
                    let key = Box::new(SigningKey::<P>::from_seed(seed));
                    if let Some(supplied) = supplied {
                        let derived = Zeroizing::new(key.expanded_key().to_expanded());
                        if !bool::from(derived.as_slice().ct_eq(supplied.as_slice())) {
                            return Err(BuilderError::InvalidKey);
                        }
                    }
                    Ok(Self::Seed(key))
                }
                KeyChoice::Expanded(bytes) => {
                    let encoded: &ExpandedSigningKeyBytes<P> =
                        bytes.try_into().map_err(|_| BuilderError::InvalidKey)?;
                    // The backend asserts if a packed s1 or s2 coefficient is
                    // out of range. The remaining fields use all their bit patterns.
                    if !valid_short_coefficients(bytes, P::K::USIZE) {
                        return Err(BuilderError::InvalidKey);
                    }
                    let key = Box::new(ExpandedSigningKey::from_expanded(encoded));
                    if !super::expanded_check::is_consistent(encoded, &key.verifying_key()) {
                        return Err(BuilderError::InvalidKey);
                    }
                    Ok(Self::Expanded(key))
                }
            }
        }

        #[expect(deprecated, reason = "expanded-only imports have no seed to export")]
        pub(in crate::builder) fn export(&self, variant: Variant) -> Zeroizing<Vec<u8>> {
            let algorithm = variant.algorithm_der();
            match self {
                Self::Seed(key) => encode_pkcs8(algorithm, 0x80, key.as_seed()),
                Self::Expanded(key) => {
                    let expanded = Zeroizing::new(key.to_expanded());
                    encode_pkcs8(algorithm, 0x04, &expanded)
                }
            }
        }

        pub(in crate::builder) fn public(&self) -> VerifyingKey<P> {
            match self {
                Self::Seed(key) => key.verifying_key(),
                Self::Expanded(key) => key.verifying_key(),
            }
        }

        pub(in crate::builder) fn sign(&self, message: &[u8]) -> Result<Vec<u8>, BuilderError> {
            let expanded = match self {
                Self::Seed(key) => key.expanded_key(),
                Self::Expanded(key) => key.as_ref(),
            };
            expanded
                .sign_randomized(message, &[], &mut getrandom::SysRng)
                .map(|sig| sig.encode().to_vec())
                .map_err(|_| BuilderError::SigningFailed)
        }
    }

    enum KeyChoice<'a> {
        Seed(&'a Seed, Option<&'a [u8]>),
        Expanded(&'a [u8]),
    }

    fn parse_choice(der: &[u8]) -> Result<KeyChoice<'_>, DerError> {
        let tlv = DerCursor::new(der).read_exact_tlv()?;
        // The typed seed borrows the caller's bytes instead of making a secret copy.
        if has_tag(tlv, 2, 0, false) {
            let seed = tlv.content.try_into().map_err(|_| DerError)?;
            Ok(KeyChoice::Seed(seed, None))
        } else if has_tag(tlv, 0, 4, false) {
            Ok(KeyChoice::Expanded(tlv.content))
        } else if has_tag(tlv, 0, 16, true) {
            let mut fields = tlv.content;
            let seed = wire::take(&mut fields, 0, 4, false)?
                .content
                .try_into()
                .map_err(|_| DerError)?;
            let expanded = wire::take(&mut fields, 0, 4, false)?.content;
            wire::finish(fields)?;
            Ok(KeyChoice::Seed(seed, Some(expanded)))
        } else {
            Err(DerError)
        }
    }

    fn valid_short_coefficients(bytes: &[u8], k: usize) -> bool {
        // FIPS 204 skEncode: rho (32), K (32), tr (64), s1, s2, t0
        // (416 bytes per polynomial). ML-DSA-65 has eta=4; the others use eta=2.
        let short = &bytes[128..bytes.len() - k * 416];
        let mut invalid = 0;
        if k == 6 {
            for &byte in short {
                invalid |= u8::from((byte & 0xf) > 8) | u8::from((byte >> 4) > 8);
            }
        } else {
            for &[a, b, c] in short.as_chunks::<3>().0 {
                let mut word = u32::from_le_bytes([a, b, c, 0]);
                for _ in 0..8 {
                    invalid |= u8::from(word & 7 > 4);
                    word >>= 3;
                }
            }
        }
        invalid == 0
    }

    fn encode_pkcs8(algorithm: &[u8], tag: u8, bytes: &[u8]) -> Zeroizing<Vec<u8>> {
        const VERSION: &[u8] = &[0x02, 1, 0];
        let choice = tlv_size(bytes.len());
        let content = VERSION.len() + algorithm.len() + tlv_size(choice);
        let mut der = Zeroizing::new(Vec::with_capacity(tlv_size(content)));
        der.push(0x30);
        write_length(&mut der, content);
        der.extend_from_slice(VERSION);
        der.extend_from_slice(algorithm);
        der.push(0x04);
        write_length(&mut der, choice);
        write_tlv(&mut der, tag, bytes);
        der
    }
}

#[cfg(all(feature = "pki", feature = "pqc"))]
pub(super) use private::MldsaPrivate;

#[cfg(all(test, feature = "pqc"))]
mod tests;
