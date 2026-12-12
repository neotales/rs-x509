//! Inspection and signature verification without certificate issuance or PEM.
#![cfg(feature = "inspect")]

use neotales_x509::{Certificate, KeyAlgorithm};

#[test]
fn inspects_and_verifies_a_der_certificate_without_signing_features() {
    let der = include_bytes!("fixtures/validity-2045.der");
    let certificate = Certificate::from_der(der).unwrap();
    let public = certificate.public_key().unwrap();
    assert_eq!(public.algorithm(), KeyAlgorithm::Ed25519);
    assert_eq!(certificate.as_der(), der);
    certificate.verify_signature_with(&public).unwrap();
}
