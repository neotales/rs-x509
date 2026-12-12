use ed25519_dalek::Signer as _;

use super::{BuilderError, Certificate, KeyUsage};
use crate::{
    CertificateRequest, ED25519_ALGORITHM_IDENTIFIER,
    builder::mldsa::Variant,
    der::{KEY_USAGE_OID, write_sequence, write_tlv},
};

const NAME: &[u8] = b"\x30\x11\x31\x0f\x30\x0d\x06\x03\x55\x04\x03\x0c\x06\x49\x73\x73\x75\x65\x72";
const VALIDITY: &[u8] = b"\x30\x1e\x17\x0d260101000000Z\x17\x0d270101000000Z";
const ALLOWED_USAGE: u8 = 0xc6;

fn sequence(write: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    let mut der = Vec::new();
    write_sequence(&mut der, write);
    der
}

fn subject_spki(variant: Variant, params: &[u8], len: usize, unused: u8) -> Vec<u8> {
    sequence(|out| {
        write_sequence(out, |out| {
            write_tlv(out, 0x06, variant.oid());
            out.extend_from_slice(params);
        });
        let mut bits = vec![0; len + 1];
        bits[0] = unused;
        write_tlv(out, 0x03, &bits);
    })
}

fn signed(body: &[u8]) -> Vec<u8> {
    let signer = ed25519_dalek::SigningKey::from_bytes(&[0; 32]); // Public test seed.
    let mut bits = [0; 65];
    bits[1..].copy_from_slice(&signer.sign(body).to_bytes());
    sequence(|out| {
        out.extend_from_slice(body);
        out.extend_from_slice(ED25519_ALGORITHM_IDENTIFIER);
        write_tlv(out, 0x03, &bits);
    })
}

fn certificate(spki: &[u8], usage: u8) -> Vec<u8> {
    let extensions = sequence(|out| {
        write_sequence(out, |out| {
            write_tlv(out, 0x06, KEY_USAGE_OID);
            write_tlv(out, 0x04, &[0x03, 2, 1, usage]);
        });
    });
    signed(&sequence(|out| {
        out.extend_from_slice(&[0xa0, 3, 2, 1, 2, 2, 1, 1]); // v3, serial 1
        out.extend_from_slice(ED25519_ALGORITHM_IDENTIFIER);
        out.extend_from_slice(NAME);
        out.extend_from_slice(VALIDITY);
        out.extend_from_slice(NAME);
        out.extend_from_slice(spki);
        write_tlv(out, 0xa3, &extensions);
    }))
}

fn request(spki: &[u8]) -> Vec<u8> {
    signed(&sequence(|out| {
        write_tlv(out, 0x02, &[0]);
        out.extend_from_slice(NAME);
        out.extend_from_slice(spki);
        write_tlv(out, 0xa0, &[]);
    }))
}

// Test the shared SPKI parser independently of the ML-DSA verification backend.
#[test]
fn imports_enforce_rfc9881_subject_key_framing_before_key_decoding() {
    for (variant, len) in [
        (Variant::MlDsa44, 1312),
        (Variant::MlDsa65, 1952),
        (Variant::MlDsa87, 2592),
    ] {
        let good = subject_spki(variant, &[], len, 0);
        assert!(Certificate::from_der(&certificate(&good, ALLOWED_USAGE)).is_ok());
        assert!(CertificateRequest::from_der(&request(&good)).is_ok());
        for bad in [
            subject_spki(variant, &[0x05, 0], len, 0),
            subject_spki(variant, &[0x04, 0], len, 0),
            subject_spki(variant, &[], len - 1, 0),
            subject_spki(variant, &[], len + 1, 0),
            subject_spki(variant, &[], len, 1),
        ] {
            assert_eq!(
                Certificate::from_der(&certificate(&bad, ALLOWED_USAGE)),
                Err(BuilderError::InvalidCertificate)
            );
            assert_eq!(
                CertificateRequest::from_der(&request(&bad)),
                Err(BuilderError::InvalidRequest)
            );
        }
    }
}

#[test]
fn imports_enforce_rfc9881_key_usage_even_with_a_classical_issuer() {
    let spki = subject_spki(Variant::MlDsa65, &[], 1952, 0);
    let cert = Certificate::from_der(&certificate(&spki, ALLOWED_USAGE)).unwrap();
    assert_eq!(
        cert.key_usage(),
        Some(
            KeyUsage::DIGITAL_SIGNATURE
                | KeyUsage::CONTENT_COMMITMENT
                | KeyUsage::KEY_CERT_SIGN
                | KeyUsage::CRL_SIGN
        )
    );
    for forbidden in [0x20, 0x10, 0x08] {
        assert_eq!(
            Certificate::from_der(&certificate(&spki, ALLOWED_USAGE | forbidden)),
            Err(BuilderError::InvalidCertificate)
        );
    }
}

// An invalid usage cannot reach Issuer through public import. Keep the original
// index and change only the DER to exercise the issuer's independent guard.
#[cfg(all(feature = "pki", feature = "pqc"))]
#[test]
fn issuer_rechecks_rfc9881_key_usage_with_a_matching_key() {
    use super::{CertificateBuilder, DistinguishedName, Issuer, PrivateKey, Validity};
    use time::Duration;

    let key = PrivateKey::generate_mldsa44().unwrap();
    let pkcs8 = key.to_pkcs8_der().unwrap();
    let cert = CertificateBuilder::root_ca(
        DistinguishedName::new().common_name("Test CA"),
        Validity::from_now(Duration::days(1)).unwrap(),
    )
    .self_sign(&key)
    .unwrap();
    assert!(Issuer::new(cert.clone(), key).is_ok());

    let ext = [0x06, 3, 0x55, 0x1d, 0x0f, 1, 1, 0xff, 4, 4, 3, 2, 1, 6];
    let offset = cert.der.windows(ext.len()).position(|w| w == ext).unwrap() + ext.len() - 1;
    for (byte, flag) in [
        (0x20, KeyUsage::KEY_ENCIPHERMENT),
        (0x08, KeyUsage::KEY_AGREEMENT),
    ] {
        let mut invalid = cert.clone();
        invalid.der[offset] |= byte;
        assert!(invalid.key_usage().unwrap().contains(flag));
        assert_eq!(
            Certificate::from_der(&invalid.der),
            Err(BuilderError::InvalidCertificate)
        );
        let key = PrivateKey::from_pkcs8_der(&pkcs8).unwrap();
        assert_eq!(
            Issuer::new(invalid, key).unwrap_err(),
            BuilderError::InvalidKeyUsage
        );
    }
}
