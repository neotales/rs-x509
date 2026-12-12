use ml_dsa::{MlDsa44, MlDsa65, MlDsa87, Seed, SigningKey};

use super::{MlDsaParams, Variant};
use crate::{
    BuilderError, KeyAlgorithm, PublicKey,
    der::{write_sequence, write_tlv},
};

fn with_null(variant: Variant) -> Vec<u8> {
    let mut algorithm = Vec::new();
    write_sequence(&mut algorithm, |out| {
        write_tlv(out, 0x06, variant.oid());
        write_tlv(out, 0x05, &[]);
    });
    algorithm
}

fn spki(algorithm: &[u8], unused: u8, bits: &[u8]) -> Vec<u8> {
    let mut der = Vec::new();
    write_sequence(&mut der, |out| {
        out.extend_from_slice(algorithm);
        write_tlv(out, 0x03, &[&[unused], bits].concat());
    });
    der
}

// Check the exact codec bounds even with only the verification feature enabled.
fn check_public_codec<P: MlDsaParams>(
    variant: Variant,
    algorithm: KeyAlgorithm,
    public_len: usize,
    sig_len: usize,
) {
    // Fixed, public test seed. The inspector does not expose a signing API.
    let key = SigningKey::<P>::from_seed(&Seed::default());
    let bits = key.as_ref().encode();
    assert_eq!(bits.len(), public_len);
    let message = b"RFC 9881 verification";
    let sig = key
        .expanded_key()
        .sign_deterministic(message, &[])
        .unwrap()
        .encode();
    assert_eq!(sig.len(), sig_len);

    let alg = variant.algorithm_der();
    let public = PublicKey::from_spki_der(&spki(alg, 0, &bits)).unwrap();
    assert_eq!(public.algorithm(), algorithm);
    public
        .verify_signature(variant.scheme(), message, &sig)
        .unwrap();
    for invalid in [
        spki(&with_null(variant), 0, &bits),
        spki(alg, 0, &bits[..public_len - 1]),
        spki(alg, 0, &[bits.as_slice(), &[0]].concat()),
        spki(alg, 1, &[bits.as_slice(), &[0]].concat()[1..]),
    ] {
        assert_eq!(
            PublicKey::from_spki_der(&invalid),
            Err(BuilderError::InvalidKey)
        );
    }
    for invalid in [&sig[..sig_len - 1], &[sig.as_slice(), &[0]].concat()] {
        assert_eq!(
            public.verify_signature(variant.scheme(), message, invalid),
            Err(BuilderError::InvalidSignature)
        );
    }
    assert_eq!(
        public.verify_signature(variant.scheme(), b"changed message", &sig),
        Err(BuilderError::InvalidSignature)
    );
    let other_context = key
        .expanded_key()
        .sign_deterministic(message, b"other")
        .unwrap()
        .encode();
    assert_eq!(
        public.verify_signature(variant.scheme(), message, &other_context),
        Err(BuilderError::InvalidSignature)
    );
}

#[test]
fn enforces_rfc9881_spki_and_signature_encodings() {
    check_public_codec::<MlDsa44>(Variant::MlDsa44, KeyAlgorithm::MlDsa44, 1312, 2420);
    check_public_codec::<MlDsa65>(Variant::MlDsa65, KeyAlgorithm::MlDsa65, 1952, 3309);
    check_public_codec::<MlDsa87>(Variant::MlDsa87, KeyAlgorithm::MlDsa87, 2592, 4627);
}

#[cfg(feature = "pki")]
mod issuance {
    use super::*;
    use crate::{
        Certificate, CertificateBuilder, CertificateRequest, DistinguishedName, PrivateKey,
        RequestBuilder, Validity,
        builder::wire,
        der::{tlv_size, write_bit_string, write_octet_string_with},
    };
    use time::Duration;
    use zeroize::Zeroizing;

    fn pkcs8(
        algorithm: &[u8],
        choice_len: usize,
        write_choice: impl FnOnce(&mut Vec<u8>),
    ) -> Zeroizing<Vec<u8>> {
        let len = tlv_size(3 + algorithm.len() + choice_len) + 10;
        let mut der = Zeroizing::new(Vec::with_capacity(len));
        write_sequence(&mut der, |out| {
            write_tlv(out, 0x02, &[0]);
            out.extend_from_slice(algorithm);
            write_octet_string_with(out, write_choice);
        });
        der
    }

    fn both(alg: &[u8], seed: &[u8], expanded: &[u8]) -> Zeroizing<Vec<u8>> {
        let len = tlv_size(seed.len()) + tlv_size(expanded.len());
        pkcs8(alg, tlv_size(len), |out| {
            write_sequence(out, |out| {
                write_tlv(out, 0x04, seed);
                write_tlv(out, 0x04, expanded);
            });
        })
    }

    fn expanded_pkcs8(alg: &[u8], expanded: &[u8], public: Option<&[u8]>) -> Zeroizing<Vec<u8>> {
        let fields = 3
            + alg.len()
            + tlv_size(tlv_size(expanded.len()))
            + public.map_or(0, |bits| tlv_size(bits.len() + 1));
        let mut der = Zeroizing::new(Vec::with_capacity(tlv_size(fields)));
        write_sequence(&mut der, |out| {
            write_tlv(out, 0x02, &[u8::from(public.is_some())]);
            out.extend_from_slice(alg);
            write_octet_string_with(out, |out| write_tlv(out, 0x04, expanded));
            if let Some(bits) = public {
                write_tlv(out, 0x81, &[&[0], bits].concat());
            }
        });
        der
    }

    #[expect(deprecated, reason = "constructing expanded-only PKCS#8 test inputs")]
    fn rejects_inconsistent_expansion<P: MlDsaParams>(variant: Variant) {
        use ml_dsa::common::typenum::Unsigned as _;

        let key = SigningKey::<P>::from_seed(&Seed::default());
        let mut expanded = Zeroizing::new(key.expanded_key().to_expanded());
        let public = key.as_ref().encode();
        let alg = variant.algorithm_der();
        let start_t0 = expanded.len() - P::T0Size::USIZE;
        for outer_public in [None, Some(public.as_slice())] {
            let valid = expanded_pkcs8(alg, &expanded, outer_public);
            assert!(PrivateKey::from_pkcs8_der(&valid).is_ok());
            // A one-bit change in t0 need not break a pairwise signature check.
            for offset in [64, 127, start_t0, expanded.len() - 1] {
                expanded[offset] ^= 1;
                let corrupt = expanded_pkcs8(alg, &expanded, outer_public);
                assert_eq!(
                    PrivateKey::from_pkcs8_der(&corrupt).unwrap_err(),
                    BuilderError::InvalidKey
                );
                expanded[offset] ^= 1;
            }
        }
    }

    #[test]
    fn expanded_only_pkcs8_rejects_corrupted_tr_and_t0_even_with_matching_public_key() {
        rejects_inconsistent_expansion::<MlDsa44>(Variant::MlDsa44);
        rejects_inconsistent_expansion::<MlDsa65>(Variant::MlDsa65);
        rejects_inconsistent_expansion::<MlDsa87>(Variant::MlDsa87);
    }

    // Exercise the private-key codec at each exact field size without logging key bytes.
    #[expect(
        deprecated,
        reason = "constructing fixture bytes for expanded key import"
    )]
    fn check_private_codec<P: MlDsaParams>(variant: Variant, expanded_len: usize) {
        let seed = Seed::default();
        let signing_key = SigningKey::<P>::from_seed(&seed);
        let mut expanded = Zeroizing::new(signing_key.expanded_key().to_expanded());
        assert_eq!(expanded.len(), expanded_len);
        let alg = variant.algorithm_der();
        let seed_only = pkcs8(alg, tlv_size(seed.len()), |out| write_tlv(out, 0x80, &seed));
        let expanded_only = pkcs8(alg, tlv_size(expanded.len()), |out| {
            write_tlv(out, 0x04, &expanded);
        });
        let combined = both(alg, &seed, &expanded);
        for (source, expected) in [
            (&seed_only, &seed_only),
            (&expanded_only, &expanded_only),
            (&combined, &seed_only),
        ] {
            let imported = PrivateKey::from_pkcs8_der(source).unwrap();
            let exported = imported.to_pkcs8_der().unwrap();
            assert!(exported.as_slice() == expected.as_slice());
            let csr = RequestBuilder::new(DistinguishedName::new().common_name("Test"))
                .sign(&imported)
                .unwrap();
            assert_eq!(csr.signature_scheme(), Some(variant.scheme()));
            let public = csr.verify_signature().unwrap().public_key().clone();
            let encoded = signing_key.as_ref().encode();
            assert_eq!(public.as_spki_der(), spki(alg, 0, &encoded));
            #[cfg(feature = "pem")]
            {
                let pem = imported.to_pkcs8_pem().unwrap();
                let reimported = PrivateKey::from_pkcs8_pem(&pem).unwrap();
                assert!(reimported.to_pkcs8_der().unwrap().as_slice() == expected.as_slice());
            }
        }

        let short = &expanded[..expanded_len - 1];
        for invalid in [
            both(alg, &[1; 32], &expanded),
            both(alg, &seed, short),
            pkcs8(alg, tlv_size(short.len()), |out| {
                write_tlv(out, 0x04, short);
            }),
            pkcs8(alg, tlv_size(31), |out| write_tlv(out, 0x80, &seed[..31])),
            pkcs8(alg, tlv_size(32) + 2, |out| {
                write_tlv(out, 0x80, &seed);
                write_tlv(out, 0x05, &[]);
            }),
            pkcs8(&with_null(variant), tlv_size(32), |out| {
                write_tlv(out, 0x80, &seed);
            }),
        ] {
            assert_eq!(
                PrivateKey::from_pkcs8_der(&invalid).unwrap_err(),
                BuilderError::InvalidKey
            );
        }
        expanded[128] = 0xff; // Invalid FIPS 204 short coefficient; never enter the backend decoder.
        let invalid = pkcs8(alg, tlv_size(expanded.len()), |out| {
            write_tlv(out, 0x04, &expanded);
        });
        assert_eq!(
            PrivateKey::from_pkcs8_der(&invalid).unwrap_err(),
            BuilderError::InvalidKey
        );
    }

    #[test]
    fn checks_rfc9881_pkcs8_choices_and_rejects_malformed_fields() {
        check_private_codec::<MlDsa44>(Variant::MlDsa44, 2560);
        check_private_codec::<MlDsa65>(Variant::MlDsa65, 4032);
        check_private_codec::<MlDsa87>(Variant::MlDsa87, 4896);
    }

    #[test]
    fn checks_signed_object_algorithm_identifiers_and_hedged_signing() {
        let key = PrivateKey::generate_mldsa44().unwrap();
        let name = DistinguishedName::new().common_name("Test");
        let builder = RequestBuilder::new(name.clone());
        let first = builder.sign(&key).unwrap();
        let second = builder.sign(&key).unwrap();
        let a = wire::parse_signed(first.as_der()).unwrap();
        let b = wire::parse_signed(second.as_der()).unwrap();
        assert_eq!(a.body.encoded, b.body.encoded);
        assert_eq!(a.algorithm.encoded, Variant::MlDsa44.algorithm_der());
        assert_ne!(a.signature, b.signature);
        let null = with_null(Variant::MlDsa44);
        assert_eq!(
            CertificateRequest::from_der(&wire::signed_sequence(
                a.body.encoded,
                &null,
                a.signature
            )),
            Err(BuilderError::InvalidRequest)
        );

        let validity = Validity::from_now(Duration::days(1)).unwrap();
        let cert = CertificateBuilder::root_ca(name, validity)
            .self_sign(&key)
            .unwrap();
        let signed = wire::parse_signed(cert.as_der()).unwrap();
        let mismatched = wire::signed_sequence(
            signed.body.encoded,
            Variant::MlDsa65.algorithm_der(),
            signed.signature,
        );
        assert_eq!(
            Certificate::from_der(&mismatched),
            Err(BuilderError::InvalidCertificate)
        );

        let mut fields = signed.body.content;
        let version = wire::take_any(&mut fields).unwrap();
        let serial = wire::take_any(&mut fields).unwrap();
        wire::seq(&mut fields).unwrap();
        let mut invalid = Vec::new();
        write_sequence(&mut invalid, |out| {
            write_sequence(out, |out| {
                out.extend_from_slice(version.encoded);
                out.extend_from_slice(serial.encoded);
                out.extend_from_slice(&null);
                out.extend_from_slice(fields);
            });
            out.extend_from_slice(&null);
            write_bit_string(out, signed.signature);
        });
        assert_eq!(
            Certificate::from_der(&invalid),
            Err(BuilderError::InvalidCertificate)
        );
    }
}
