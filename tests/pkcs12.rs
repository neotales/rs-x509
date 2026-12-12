//! Public API tests for password-protected PKCS#12 bundles.
#![cfg(feature = "pkcs12")]

use neotales_x509::{
    Certificate, CertificateBuilder, DistinguishedName, KeyAlgorithm, Pkcs12, Pkcs12Builder,
    Pkcs12Error, Pkcs12ImportPolicy, PrivateKey, RequestBuilder, Validity,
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
fn round_trips_signing_keys_and_preserves_non_ca_extras_and_name() {
    let (extra_a, _) = fixture(KeyAlgorithm::Ed25519);
    let (extra_b, _) = fixture(KeyAlgorithm::EcdsaP256);
    for cert in [&extra_a, &extra_b] {
        assert!(!cert.basic_constraints().is_some_and(|bc| bc.is_ca));
    }
    let policy = Pkcs12ImportPolicy::default().max_iterations(MIN_ITERATIONS);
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
            .chain([&extra_b, &extra_a])
            .friendly_name("clé-鍵")
            .iterations(MIN_ITERATIONS)
            .build(PASS)
            .unwrap();
        let parsed = Pkcs12::from_der_with_policy(&pfx, PASS, &policy).unwrap();
        assert!(
            parsed
                .additional_certificates()
                .iter()
                .eq([&extra_b, &extra_a])
        );
        assert_eq!(parsed.friendly_name(), Some("clé-鍵"));
        assert_eq!(parsed.private_key().algorithm(), algorithm);
        assert!(!format!("{parsed:?}").contains("clé-鍵"));
        let (recovered, key, chain) = parsed.into_parts();
        assert_eq!(recovered, cert);
        assert!(chain.iter().eq([&extra_b, &extra_a]));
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
        Pkcs12::from_der_with_policy(
            &pfx,
            "wrong password",
            &Pkcs12ImportPolicy::strict().max_iterations(MIN_ITERATIONS - 1)
        ),
        Err(Pkcs12Error::IterationLimit)
    ));
    assert!(matches!(
        Pkcs12::from_der(&pfx, ""),
        Err(Pkcs12Error::EmptyPassword)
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
    let ivs: Vec<_> = pfx
        .windows(marker.len())
        .enumerate()
        .filter_map(|(offset, bytes)| (bytes == marker).then_some(offset + marker.len()))
        .collect();
    assert_eq!(ivs.len(), 2);
    assert_ne!(pfx[ivs[0]..][..16], pfx[ivs[1]..][..16]);
    let offset = ivs[0] + 16;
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

// Locate the outer fields of a genuine export, then replace only MacData.
// The authSafe must remain unchanged so these tests exercise pre-MAC checks.
#[test]
fn rejects_missing_noncanonical_weak_or_legacy_mac_before_password_conversion() {
    let (cert, key) = fixture(KeyAlgorithm::Ed25519);
    let pfx = Pkcs12Builder::new(&cert, &key)
        .unwrap()
        .iterations(MIN_ITERATIONS)
        .build(PASS)
        .unwrap();
    let (outer, _) = field(&pfx, 0x30);
    let (_, after_version) = field(outer, 2);
    let (_, mac_data) = field(after_version, 0x30);
    let auth = &outer[..outer.len() - mac_data.len()];
    let (mac, _) = field(mac_data, 0x30);
    let (_, salt_and_count) = field(mac, 0x30);
    let digest_info = &mac[..mac.len() - salt_and_count.len()];
    let (salt, _) = field(salt_and_count, 4);
    let wrap = |digest: &[u8], salt: &[u8], count: &[u8]| {
        der(
            0x30,
            &[auth, &der(0x30, &[digest, &der(4, &[salt]), count])],
        )
    };
    assert!(matches!(
        Pkcs12::from_der(&der(0x30, &[auth]), PASS),
        Err(Pkcs12Error::UnsupportedFormat)
    ));
    let compat = Pkcs12ImportPolicy::strict().min_iterations(1);
    for policy in [Pkcs12ImportPolicy::strict(), compat] {
        assert!(matches!(
            Pkcs12::from_der_with_policy(&wrap(digest_info, salt, b"\x02\x01\x01"), PASS, &policy),
            Err(Pkcs12Error::InvalidDer)
        ));
    }
    for count in [
        b"".as_slice(),
        b"\x02\x01\x00",
        b"\x02\x01\xff",
        b"\x02\x02\x07\xff",
    ] {
        assert!(matches!(
            Pkcs12::from_der(&wrap(digest_info, salt, count), "\0"),
            Err(Pkcs12Error::IterationLimit)
        ));
    }
    assert!(matches!(
        Pkcs12::from_der(&wrap(digest_info, &salt[..7], b"\x02\x02\x08\x00"), "\0"),
        Err(Pkcs12Error::SaltTooShort)
    ));
    let sha1_digest_info = der(
        0x30,
        &[
            b"\x30\x07\x06\x05\x2b\x0e\x03\x02\x1a",
            &der(4, &[&[0; 20]]),
        ],
    );
    assert!(matches!(
        Pkcs12::from_der(&wrap(&sha1_digest_info, salt, b"\x02\x02\x08\x00"), PASS),
        Err(Pkcs12Error::UnsupportedFormat)
    ));
}

fn field(encoded: &[u8], tag: u8) -> (&[u8], &[u8]) {
    assert_eq!(encoded[0], tag);
    let (offset, len) = if encoded[1] < 128 {
        (2, usize::from(encoded[1]))
    } else {
        let offset = 2 + usize::from(encoded[1] & 0x7f);
        let len = encoded[2..offset]
            .iter()
            .fold(0, |n, &b| (n << 8) | usize::from(b));
        (offset, len)
    };
    (&encoded[offset..offset + len], &encoded[offset + len..])
}

fn der(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let len: usize = parts.iter().map(|part| part.len()).sum();
    let mut out = vec![tag];
    if len < 128 {
        out.push(u8::try_from(len).unwrap());
    } else {
        let bytes = len.to_be_bytes();
        let start = bytes.iter().position(|&b| b != 0).unwrap();
        out.push(0x80 | u8::try_from(bytes.len() - start).unwrap());
        out.extend_from_slice(&bytes[start..]);
    }
    out.extend(parts.iter().flat_map(|part| part.iter().copied()));
    out
}
