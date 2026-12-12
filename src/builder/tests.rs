use super::{
    BuilderError, Certificate, CertificateBuilder, CertificateRequest, DistinguishedName, Issuer,
    PrivateKey, PublicKey, RequestBuilder, SignatureScheme, Validity, wire,
};
use crate::der::{
    AIA_OID, BASIC_CONSTRAINTS_OID, CERTIFICATE_POLICIES_OID, CRL_DISTRIBUTION_POINTS_OID,
    ED25519_OID, EKU_OID, EXTENSION_REQUEST_OID, KEY_USAGE_OID, RSA_OID, SAN_OID, SHA384_OID,
    SKI_OID, encode_x509_time, write_bit_string, write_constructed, write_integer_unsigned,
    write_octet_string, write_octet_string_with, write_oid, write_sequence, write_tlv,
};
use time::{OffsetDateTime, macros::datetime};

const START: OffsetDateTime = datetime!(2025-01-01 0:00 UTC);
const END: OffsetDateTime = datetime!(2030-01-01 0:00 UTC);
const NULL: &[u8] = &[5, 0];

fn object(write: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    let mut out = Vec::new();
    write_sequence(&mut out, write);
    out
}

fn name() -> DistinguishedName {
    DistinguishedName::new().common_name("Schema test")
}

fn validity() -> Validity {
    Validity::new(START, END).unwrap()
}

fn extension(oid: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
    object(|out| {
        write_oid(out, oid);
        if critical {
            write_tlv(out, 1, &[0xff]);
        }
        write_octet_string(out, value);
    })
}

fn test_cert(key: &PrivateKey, version: Option<u8>, optional: &[u8], outer: &[u8]) -> Vec<u8> {
    let alg = SignatureScheme::Ed25519.algorithm_der();
    let name = name().encode().unwrap();
    let body = object(|out| {
        if let Some(version) = version {
            write_constructed(out, 0xa0, |out| write_integer_unsigned(out, &[version]));
        }
        write_integer_unsigned(out, &[1]);
        out.extend_from_slice(&alg);
        out.extend_from_slice(&name);
        write_sequence(out, |out| {
            encode_x509_time(out, START).unwrap();
            encode_x509_time(out, END).unwrap();
        });
        out.extend_from_slice(&name);
        out.extend_from_slice(key.public_key().as_spki_der());
        out.extend_from_slice(optional);
    });
    wire::signed_sequence(
        &body,
        outer,
        &key.sign(SignatureScheme::Ed25519, &body).unwrap(),
    )
}

fn cert_extensions(extensions: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    write_constructed(&mut out, 0xa3, |out| {
        write_sequence(out, |out| {
            for ext in extensions {
                out.extend_from_slice(ext);
            }
        });
    });
    out
}

#[test]
fn version_gates_optional_fields_and_requires_identical_signature_algorithms() {
    let key = PrivateKey::generate_ed25519().unwrap();
    let alg = SignatureScheme::Ed25519.algorithm_der();
    let ids = [0x81, 2, 0, 0x11, 0x82, 2, 0, 0x22];
    let ca = extension(BASIC_CONSTRAINTS_OID, true, &[0x30, 3, 1, 1, 0xff]);
    let extensions = cert_extensions(&[&ca]);
    for (encoded, optional, expected) in [
        (None, &[][..], 1),
        (Some(1), &ids, 2),
        (Some(2), extensions.as_slice(), 3),
    ] {
        let cert = Certificate::from_der(&test_cert(&key, encoded, optional, &alg)).unwrap();
        assert_eq!(cert.version(), expected);
        cert.verify_signature_with(&key.public_key()).unwrap();
    }
    for (encoded, optional) in [
        (Some(0), &[][..]),
        (Some(3), &[][..]),
        (None, &ids),
        (Some(1), extensions.as_slice()),
        (Some(2), &[0x82, 1, 9]),
    ] {
        assert_eq!(
            Certificate::from_der(&test_cert(&key, encoded, optional, &alg)),
            Err(BuilderError::InvalidCertificate),
        );
    }
    let wrong_alg = object(|out| {
        write_oid(out, ED25519_OID);
        out.extend_from_slice(NULL);
    });
    let mut trailing = test_cert(&key, None, &[], &alg);
    trailing.extend_from_slice(NULL);
    assert_eq!(
        Certificate::from_der(&trailing),
        Err(BuilderError::InvalidCertificate)
    );
    assert_eq!(
        Certificate::from_der(&test_cert(&key, None, &[], &wrong_alg)),
        Err(BuilderError::InvalidCertificate)
    );
}

#[test]
fn rejects_duplicate_extensions_and_never_treats_malformed_ski_as_absent() {
    let key = PrivateKey::generate_ed25519().unwrap();
    let alg = SignatureScheme::Ed25519.algorithm_der();
    let ca = extension(BASIC_CONSTRAINTS_OID, true, &[0x30, 3, 1, 1, 0xff]);
    let unknown = extension(&[0x2a, 3, 19], false, NULL);
    for invalid in [
        cert_extensions(&[&ca, &ca]),
        cert_extensions(&[&unknown, &unknown]),
        cert_extensions(&[&ca, &extension(SKI_OID, false, NULL)]),
    ] {
        assert_eq!(
            Certificate::from_der(&test_cert(&key, Some(2), &invalid, &alg)),
            Err(BuilderError::InvalidCertificate)
        );
    }
    let no_ku = test_cert(&key, Some(2), &cert_extensions(&[&ca]), &alg);
    let cert = Certificate::from_der(&no_ku).unwrap();
    let pkcs8 = key.to_pkcs8_der().unwrap();
    assert_eq!(
        Issuer::new(cert, PrivateKey::from_pkcs8_der(&pkcs8).unwrap()).unwrap_err(),
        BuilderError::IssuerLacksKeyCertSign
    );

    let ku = extension(KEY_USAGE_OID, true, &[3, 2, 2, 4]);
    let no_ski = test_cert(&key, Some(2), &cert_extensions(&[&ca, &ku]), &alg);
    let issuer = Issuer::new(Certificate::from_der(&no_ski).unwrap(), key).unwrap();
    assert_eq!(issuer.certificate().subject_key_identifier(), None);
    let leaf = issuer
        .issue_at(
            &CertificateBuilder::new(name(), validity()),
            &issuer.public_key(),
            START,
        )
        .unwrap();
    assert_eq!(
        leaf.authority_key_identifier(),
        Some(issuer.public_key().key_identifier().to_vec())
    );
}

fn attr(oid: &[u8], values: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    object(|out| {
        write_oid(out, oid);
        write_constructed(out, 0x31, values);
    })
}

fn test_request(key: &PrivateKey, version: u8, attrs: &[&[u8]]) -> Vec<u8> {
    let subject = name().encode().unwrap();
    let info = object(|out| {
        write_integer_unsigned(out, &[version]);
        out.extend_from_slice(&subject);
        out.extend_from_slice(key.public_key().as_spki_der());
        write_constructed(out, 0xa0, |out| {
            for attr in attrs {
                out.extend_from_slice(attr);
            }
        });
    });
    let sig = key.sign(SignatureScheme::Ed25519, &info).unwrap();
    wire::signed_sequence(&info, &SignatureScheme::Ed25519.algorithm_der(), &sig)
}

// Construct foreign DER independently of the capped builders to exercise the inspectors.
#[test]
fn certificate_and_csr_reject_excessive_extension_objects() {
    let key = PrivateKey::generate_ed25519().unwrap();
    let alg = SignatureScheme::Ed25519.algorithm_der();
    let check = |exts: &[Vec<u8>], accepted: bool| {
        let refs: Vec<_> = exts.iter().map(Vec::as_slice).collect();
        let cert = test_cert(&key, Some(2), &cert_extensions(&refs), &alg);
        let attr = attr(EXTENSION_REQUEST_OID, |out| {
            write_sequence(out, |out| {
                for ext in exts {
                    out.extend_from_slice(ext);
                }
            });
        });
        let csr = test_request(&key, 0, &[&attr]);
        assert_eq!(Certificate::from_der(&cert).is_ok(), accepted);
        assert_eq!(CertificateRequest::from_der(&csr).is_ok(), accepted);
    };
    for (count, accepted) in [(128, true), (129, false)] {
        let extensions: Vec<_> = (0..count)
            .map(|n| extension(&[0x2a, 3, n / 2, n % 2], false, NULL))
            .collect();
        check(&extensions, accepted);
    }
    for (oid, limit) in [
        (SAN_OID, 256_u16),
        (EKU_OID, 64),
        (CERTIFICATE_POLICIES_OID, 64),
        (AIA_OID, 64),
        (CRL_DISTRIBUTION_POINTS_OID, 64),
    ] {
        for (count, accepted) in [(limit, true), (limit + 1, false)] {
            let value = object(|out| {
                for n in 0..count {
                    let n = n.to_le_bytes()[0];
                    match oid {
                        SAN_OID => write_tlv(out, 0x82, b"host.example"),
                        EKU_OID => write_oid(out, &[0x2a, 3, n]),
                        CERTIFICATE_POLICIES_OID => {
                            write_sequence(out, |out| write_oid(out, &[0x2a, 3, n]));
                        }
                        AIA_OID => write_sequence(out, |out| {
                            write_oid(out, &[0x2a, 3, n]);
                            write_tlv(out, 0x86, b"https://host.example/issuer");
                        }),
                        _ => write_sequence(out, |out| {
                            write_constructed(out, 0xa0, |out| {
                                write_constructed(out, 0xa0, |out| {
                                    write_tlv(out, 0x86, b"https://host.example/crl");
                                });
                            });
                        }),
                    }
                }
            });
            check(&[extension(oid, false, &value)], accepted);
        }
    }
}

#[test]
fn foreign_name_budgets_count_rdns_and_attributes() {
    let attribute = object(|out| {
        write_oid(out, &[0x55, 4, 3]);
        write_tlv(out, 12, b"Name");
    });
    for (rdns, attrs_per_rdn, accepted) in
        [(64, 1, true), (65, 1, false), (2, 32, true), (2, 33, false)]
    {
        let name = object(|out| {
            for _ in 0..rdns {
                write_constructed(out, 0x31, |out| {
                    for _ in 0..attrs_per_rdn {
                        out.extend_from_slice(&attribute);
                    }
                });
            }
        });
        assert_eq!(DistinguishedName::decode(&name).is_ok(), accepted);
    }
}

#[test]
fn ed25519_pkcs8_accepts_v1_and_matching_v2_public_key() {
    use zeroize::Zeroizing;

    let seed = Zeroizing::new([42; 32]); // test-only seed
    let public = ed25519_dalek::SigningKey::from_bytes(&seed).verifying_key();
    let mut v1 = Zeroizing::new(Vec::with_capacity(48));
    write_sequence(&mut v1, |out| {
        write_integer_unsigned(out, &[0]);
        out.extend_from_slice(crate::ED25519_ALGORITHM_IDENTIFIER);
        write_octet_string_with(out, |out| write_octet_string(out, seed.as_slice()));
    });
    let key = PrivateKey::from_pkcs8_der(&v1).unwrap();
    assert_eq!(&key.public_key().as_spki_der()[12..], public.as_bytes());
    let mut v2 = key.to_pkcs8_der().unwrap();
    assert!(
        key.public_key()
            .same_key(&PrivateKey::from_pkcs8_der(&v2).unwrap().public_key())
    );
    *v2.last_mut().unwrap() ^= 1; // corrupt only the public key
    assert_eq!(
        PrivateKey::from_pkcs8_der(&v2).unwrap_err(),
        BuilderError::InvalidKey
    );
    v1[4] = 1; // v2 without an embedded public key
    assert_eq!(
        PrivateKey::from_pkcs8_der(&v1).unwrap_err(),
        BuilderError::InvalidKey
    );
}

#[test]
fn rejects_challenge_password_and_ambiguous_csr_fields() {
    let key = PrivateKey::generate_ed25519().unwrap();
    let challenge = attr(b"\x2a\x86\x48\x86\xf7\x0d\x01\x09\x07", |out| {
        write_tlv(out, 12, b"test-only attribute value");
    });
    let der = test_request(&key, 0, &[&challenge]);
    assert_eq!(
        CertificateRequest::from_der(&der),
        Err(BuilderError::UnsupportedAttribute)
    );
    #[cfg(feature = "pem")]
    assert_eq!(
        CertificateRequest::from_pem(&crate::pem::encode("CERTIFICATE REQUEST", &der).unwrap()),
        Err(BuilderError::UnsupportedAttribute)
    );

    let ext = extension(&[0x2a, 3, 19], false, NULL);
    let ext_attr = attr(EXTENSION_REQUEST_OID, |out| {
        write_sequence(out, |out| out.extend_from_slice(&ext));
    });
    let dup_ext = attr(EXTENSION_REQUEST_OID, |out| {
        write_sequence(out, |out| {
            out.extend_from_slice(&ext);
            out.extend_from_slice(&ext);
        });
    });
    let other_attr = attr(&[0x2a, 3, 19], |out| write_tlv(out, 12, b"value"));
    let mut unsorted = [ext_attr.as_slice(), other_attr.as_slice()];
    unsorted.sort_unstable_by(|a, b| b.cmp(a));
    for (version, attrs) in [
        (1, vec![]),
        (0, vec![ext_attr.as_slice(), ext_attr.as_slice()]),
        (0, vec![dup_ext.as_slice()]),
        (0, unsorted.to_vec()),
    ] {
        assert_eq!(
            CertificateRequest::from_der(&test_request(&key, version, &attrs)),
            Err(BuilderError::InvalidRequest)
        );
    }
}

#[test]
fn pop_rejects_invalid_algorithm_parameters_before_verification() {
    let key = PrivateKey::generate_ed25519().unwrap();
    let request = RequestBuilder::new(name()).sign(&key).unwrap();
    let signed = wire::parse_signed(request.as_der()).unwrap();
    let ed_with_null = object(|out| {
        write_oid(out, ED25519_OID);
        out.extend_from_slice(NULL);
    });
    let unknown = object(|out| write_oid(out, &[0x2a, 3, 9]));
    for alg in [ed_with_null, unknown] {
        let replaced = wire::signed_sequence(signed.body.encoded, &alg, signed.signature);
        let parsed = CertificateRequest::from_der(&replaced).unwrap();
        assert_eq!(parsed.signature_scheme(), None);
        assert_eq!(
            parsed.verify_signature(),
            Err(BuilderError::UnsupportedAlgorithm)
        );
    }

    let rsa = PrivateKey::generate_rsa(2048).unwrap();
    let scheme = SignatureScheme::RsaPssSha384;
    let request = RequestBuilder::new(name())
        .signature_scheme(scheme)
        .sign(&rsa)
        .unwrap();
    let signed = wire::parse_signed(request.as_der()).unwrap();
    let alg = signed.algorithm.encoded;
    let mask_hash_last_byte = alg
        .windows(SHA384_OID.len())
        .rposition(|window| window == SHA384_OID)
        .unwrap()
        + SHA384_OID.len()
        - 1;
    for index in [mask_hash_last_byte, alg.len() - 1] {
        let mut invalid = alg.to_vec();
        invalid[index] ^= 1;
        let replaced = wire::signed_sequence(signed.body.encoded, &invalid, signed.signature);
        assert_eq!(
            CertificateRequest::from_der(&replaced)
                .unwrap()
                .verify_signature(),
            Err(BuilderError::UnsupportedAlgorithm)
        );
    }

    let (pss_oid, params) = crate::der::parse_algorithm_identifier(signed.algorithm).unwrap();
    for (trailer, accepted) in [(1, true), (2, false)] {
        let explicit = object(|out| {
            write_oid(out, pss_oid);
            write_sequence(out, |out| {
                out.extend_from_slice(params.unwrap().content);
                write_constructed(out, 0xa3, |out| write_integer_unsigned(out, &[trailer]));
            });
        });
        let replaced = wire::signed_sequence(signed.body.encoded, &explicit, signed.signature);
        let result = CertificateRequest::from_der(&replaced)
            .unwrap()
            .verify_signature();
        if accepted {
            assert!(result.is_ok());
        } else {
            assert_eq!(result, Err(BuilderError::UnsupportedAlgorithm));
        }
    }
}

#[test]
fn rsa_import_preflights_components_and_compares_crt_values() {
    let key = PrivateKey::generate_rsa(2048).unwrap();
    let mut der = key.to_pkcs8_der().unwrap();
    *der.last_mut().unwrap() ^= 1;
    assert_eq!(
        PrivateKey::from_pkcs8_der(&der).unwrap_err(),
        BuilderError::InvalidKey
    );

    for (width, crt, expected) in [
        (128, 1, BuilderError::RsaKeySizeRefused),
        (256, 129, BuilderError::InvalidKey),
    ] {
        let modulus = vec![0xff; width];
        let pkcs1 = object(|out| {
            write_integer_unsigned(out, &[0]);
            write_integer_unsigned(out, &modulus);
            for value in [3, 11, 7, 13, 5, 9] {
                write_integer_unsigned(out, &[value]);
            }
            write_integer_unsigned(out, &vec![0xff; crt]);
        });
        let pkcs8 = object(|out| {
            write_integer_unsigned(out, &[0]);
            write_sequence(out, |out| {
                write_oid(out, RSA_OID);
                out.extend_from_slice(NULL);
            });
            write_octet_string(out, &pkcs1);
        });
        assert_eq!(PrivateKey::from_pkcs8_der(&pkcs8).unwrap_err(), expected);
    }
}

#[test]
fn spki_import_normalizes_accepted_rsa_and_ec_encodings() {
    let make_rsa = |bits, exponent, null| {
        let mut modulus = vec![0xff; usize::div_ceil(bits, 8)];
        modulus[0] >>= (8 - bits % 8) % 8;
        let rsa = object(|out| {
            write_integer_unsigned(out, &modulus);
            write_integer_unsigned(out, &[exponent]);
        });
        object(|out| {
            write_sequence(out, |out| {
                write_oid(out, RSA_OID);
                if null {
                    out.extend_from_slice(NULL);
                }
            });
            write_bit_string(out, &rsa);
        })
    };
    for bits in [2048, 2049, 16_384] {
        let absent = PublicKey::from_spki_der(&make_rsa(bits, 3, false)).unwrap();
        let null = PublicKey::from_spki_der(&make_rsa(bits, 3, true)).unwrap();
        assert_ne!(absent, null);
        assert!(absent.same_key(&null));
    }
    for (bits, exponent, expected) in [
        (2047, 3, BuilderError::RsaKeySizeRefused),
        (16_385, 3, BuilderError::RsaKeySizeRefused),
        (2048, 1, BuilderError::InvalidKey),
        (2048, 4, BuilderError::InvalidKey),
    ] {
        assert_eq!(
            PublicKey::from_spki_der(&make_rsa(bits, exponent, true)),
            Err(expected)
        );
    }

    let key = PrivateKey::generate_p256().unwrap();
    let uncompressed = key.public_key();
    let mut fields = wire::document(uncompressed.as_spki_der()).unwrap().content;
    let alg = wire::seq(&mut fields).unwrap();
    let bits = wire::bit_bytes(wire::take_any(&mut fields).unwrap()).unwrap();
    let verifying = p256::ecdsa::VerifyingKey::from_sec1_bytes(bits).unwrap();
    let compressed = object(|out| {
        out.extend_from_slice(alg.encoded);
        write_bit_string(out, verifying.to_sec1_point(true).as_bytes());
    });
    let compressed = PublicKey::from_spki_der(&compressed).unwrap();
    assert_ne!(uncompressed, compressed);
    assert_ne!(uncompressed.key_identifier(), compressed.key_identifier());
    assert!(uncompressed.same_key(&compressed));
    let not_a_point = object(|out| {
        out.extend_from_slice(alg.encoded);
        write_bit_string(out, &[0]);
    });
    assert_eq!(
        PublicKey::from_spki_der(&not_a_point),
        Err(BuilderError::InvalidKey)
    );
}
