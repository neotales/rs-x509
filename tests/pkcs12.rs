//! Public API tests for password-protected PKCS#12 bundles.
#![cfg(feature = "pkcs12")]

use neotales_x509::{
    Certificate, CertificateBuilder, DistinguishedName, KeyAlgorithm, Pkcs12, Pkcs12Builder,
    Pkcs12Error, PrivateKey, RequestBuilder, Validity,
    pkcs12::{MAX_BAGS, MAX_ITERATIONS, MAX_PFX_BYTES, MIN_ITERATIONS},
};
use time::Duration;

const PASS: &str = "unit-test-pässphrase";

fn fixture(algorithm: KeyAlgorithm) -> (Certificate, PrivateKey) {
    let key = PrivateKey::generate(algorithm).unwrap();
    let cert = CertificateBuilder::new(
        DistinguishedName::new().common_name("PFX test"),
        Validity::from_now(Duration::days(1)).unwrap(),
    )
    .self_sign(&key)
    .unwrap();
    (cert, key)
}

#[test]
fn round_trips_signing_keys_and_preserves_chain_and_name() {
    let (root, _) = fixture(KeyAlgorithm::Ed25519);
    let (mid, _) = fixture(KeyAlgorithm::EcdsaP256);
    for algorithm in [
        KeyAlgorithm::Ed25519,
        KeyAlgorithm::EcdsaP256,
        KeyAlgorithm::EcdsaP384,
        KeyAlgorithm::EcdsaP521,
        KeyAlgorithm::Rsa { bits: 2048 },
        #[cfg(feature = "pqc")]
        KeyAlgorithm::MlDsa44,
        #[cfg(feature = "pqc")]
        KeyAlgorithm::MlDsa65,
        #[cfg(feature = "pqc")]
        KeyAlgorithm::MlDsa87,
    ] {
        let (cert, key) = fixture(algorithm);
        let pfx = Pkcs12Builder::new(&cert, &key)
            .unwrap()
            .chain([&mid, &root])
            .friendly_name("clé-鍵")
            .iterations(MIN_ITERATIONS)
            .build(PASS)
            .unwrap();
        let parsed = Pkcs12::from_der_with_max_iterations(&pfx, PASS, MIN_ITERATIONS).unwrap();
        assert_eq!(parsed.friendly_name(), Some("clé-鍵"));
        assert_eq!(parsed.private_key().algorithm(), algorithm);
        assert!(!format!("{parsed:?}").contains("clé-鍵"));
        let (recovered, key, chain) = parsed.into_parts();
        assert_eq!(recovered, cert);
        assert!(chain.iter().eq([&mid, &root]));
        let verified = RequestBuilder::new(DistinguishedName::new().common_name("Recovered"))
            .sign(&key)
            .unwrap()
            .verify_signature()
            .unwrap();
        assert!(verified.public_key().same_key(&cert.public_key().unwrap()));
    }
}

#[test]
fn validates_builder_options_and_rejects_a_mismatched_key_immediately() {
    let (cert, key) = fixture(KeyAlgorithm::Ed25519);
    let wrong_key = PrivateKey::generate_ed25519().unwrap();
    assert!(matches!(
        Pkcs12Builder::new(&cert, &wrong_key),
        Err(Pkcs12Error::KeyMismatch)
    ));
    let builder = || Pkcs12Builder::new(&cert, &key).unwrap();
    assert!(matches!(
        builder().build(""),
        Err(Pkcs12Error::EmptyPassword)
    ));
    for password in ["\0", "\u{1f4a1}", &"a".repeat(4097)] {
        assert!(matches!(
            builder().build(password),
            Err(Pkcs12Error::InvalidPassword)
        ));
    }
    for invalid in ["name\n", "name\0", "\u{1f4a1}", &"a".repeat(2049)] {
        assert!(matches!(
            builder().friendly_name(invalid).build(PASS),
            Err(Pkcs12Error::InvalidFriendlyName)
        ));
    }
    for count in [0, MIN_ITERATIONS - 1, MAX_ITERATIONS + 1] {
        assert!(matches!(
            builder().iterations(count).build(PASS),
            Err(Pkcs12Error::IterationLimit)
        ));
    }
    assert!(matches!(
        builder()
            .chain(std::iter::repeat_n(&cert, MAX_BAGS - 1))
            .build(PASS),
        Err(Pkcs12Error::LimitExceeded)
    ));
}

#[test]
fn rejects_invalid_input_before_decrypting() {
    let (cert, key) = fixture(KeyAlgorithm::EcdsaP256);
    let builder = Pkcs12Builder::new(&cert, &key)
        .unwrap()
        .iterations(MIN_ITERATIONS);
    let mut pfx = builder.build(PASS).unwrap();
    assert_ne!(pfx.as_slice(), builder.build(PASS).unwrap().as_slice());
    assert!(matches!(
        Pkcs12::from_der(&pfx, "wrong password"),
        Err(Pkcs12Error::InvalidMac)
    ));
    assert!(matches!(
        Pkcs12::from_der_with_max_iterations(&pfx, "wrong password", MIN_ITERATIONS - 1),
        Err(Pkcs12Error::IterationLimit)
    ));
    assert!(matches!(
        Pkcs12::from_der(&vec![0; MAX_PFX_BYTES + 1], PASS),
        Err(Pkcs12Error::LimitExceeded)
    ));
    assert!(matches!(
        Pkcs12::from_der(&pfx[..pfx.len() - 1], PASS),
        Err(Pkcs12Error::InvalidDer)
    ));
    pfx.push(0);
    assert!(matches!(
        Pkcs12::from_der(&pfx, PASS),
        Err(Pkcs12Error::InvalidDer)
    ));
    pfx.pop();
    // The first AES-256-CBC algorithm identifier is followed by its IV and
    // the context-specific encrypted cert contents, not the PFX MAC.
    let marker = b"\x06\x09\x60\x86\x48\x01\x65\x03\x04\x01\x2a\x04\x10";
    let offset = pfx
        .windows(marker.len())
        .position(|bytes| bytes == marker)
        .unwrap()
        + marker.len()
        + 16;
    assert_eq!(pfx[offset], 0x80);
    let length = pfx[offset + 1];
    let header_len = if length < 128 {
        2
    } else {
        2 + usize::from(length & 0x7f)
    };
    pfx[offset + header_len] ^= 1;
    assert!(matches!(
        Pkcs12::from_der(&pfx, PASS),
        Err(Pkcs12Error::InvalidMac)
    ));
}
