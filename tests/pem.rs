//! Public PEM framing, size, and DER contracts.
#![cfg(feature = "pem")]

use neotales_x509::pem::{
    MAXIMUM_BUNDLE_BLOCKS, MAXIMUM_BUNDLE_DECODED_LENGTH, MAXIMUM_DECODED_LENGTH, PemError, decode,
    decode_bundle, decode_der, decode_der_bundle, encode, encode_bundle, encode_zeroizing,
    validate_der,
};

const LABEL: &str = "CERTIFICATE";
const SEQUENCE: &[u8] = &[0x30, 3, 2, 1, 1];
const NULL: &[u8] = &[5, 0];

#[test]
fn encodes_one_exactly_sized_output_and_round_trips_payloads() {
    for len in [1, 2, 3, 47, 48, 49, 96, 97, 4096, MAXIMUM_DECODED_LENGTH] {
        let data = vec![0xa5; len];
        let pem = encode(LABEL, &data).unwrap();
        let zeroizing = encode_zeroizing(LABEL, &data).unwrap();
        let base64 = len.div_ceil(3) * 4;
        let expected_size = 2 * LABEL.len() + 32 + base64 + base64.div_ceil(64);
        assert_eq!(pem.len(), expected_size);
        assert_eq!(pem.capacity(), expected_size);
        assert_eq!(zeroizing.capacity(), expected_size);
        assert_eq!(zeroizing.as_str(), pem);
        assert_eq!(decode(&pem, LABEL).unwrap(), data);
    }
    assert_eq!(
        encode("TEST DATA", SEQUENCE).unwrap(),
        "-----BEGIN TEST DATA-----\nMAMCAQE=\n-----END TEST DATA-----\n",
    );
}

#[test]
fn handles_ascii_whitespace_and_rejects_extra_blocks_and_text() {
    let pem = encode(LABEL, SEQUENCE).unwrap();
    assert_eq!(decode_der(&pem, LABEL).unwrap(), SEQUENCE);
    let crlf = "\t\r\n-----BEGIN CERTIFICATE-----\r\n MA MC\tAQE=\r\n-----END CERTIFICATE-----";
    assert_eq!(decode_der(crlf, LABEL).unwrap(), SEQUENCE);
    assert_eq!(decode(&pem, "PRIVATE KEY"), Err(PemError::LabelMismatch));
    assert_eq!(
        decode(&format!("{pem}{pem}"), LABEL),
        Err(PemError::Framing)
    );
    assert_eq!(decode(&format!("{pem}text"), LABEL), Err(PemError::Framing));
    assert_eq!(
        decode(&format!("\u{a0}{pem}"), LABEL),
        Err(PemError::Framing)
    );
    assert_eq!(
        decode(&format!("{pem}\u{2003}"), LABEL),
        Err(PemError::Framing)
    );
    assert_eq!(
        decode(&pem.replace("MA", "MA\u{a0}"), LABEL),
        Err(PemError::Base64)
    );
    assert_eq!(
        decode(&pem.replace("MAMCAQE=", "AB=="), LABEL),
        Err(PemError::Base64)
    );
    assert_eq!(
        decode_der(&encode(LABEL, &[3, 0]).unwrap(), LABEL),
        Err(PemError::Der)
    );
    assert_eq!(validate_der(&[0x30, 3, 2, 1]), Err(PemError::Der));
}

#[test]
fn checks_rfc7468_labels() {
    for label in [
        "CERTIFICATE",
        "PRIVATE KEY",
        "PUBLIC KEY",
        "CERTIFICATE REQUEST",
        "OPENSSH PRIVATE KEY",
        "RSA PRIVATE KEY",
        "EC PRIVATE KEY",
        "X509 CRL",
        "X-TEST DATA",
        "TEST_~",
    ] {
        assert_eq!(decode(&encode(label, NULL).unwrap(), label).unwrap(), NULL);
    }
    for label in [
        "",
        "-TEST",
        "TEST-",
        " TEST",
        "TEST ",
        "TEST  DATA",
        "TEST--DATA",
        "TEST -DATA",
        "TEST\nDATA",
        "TEST\rDATA",
        "A\tB",
        "A\0B",
        "É",
    ] {
        assert_eq!(encode(label, NULL), Err(PemError::Label), "{label:?}");
    }
}

#[test]
fn rejects_oversize_single_block_input() {
    // Rejected on raw size, before even checking framing.
    let raw_limit = 2 * MAXIMUM_DECODED_LENGTH.div_ceil(3) * 4;
    assert_eq!(
        decode(&" ".repeat(raw_limit + 1), LABEL),
        Err(PemError::Length)
    );
    // The encoded count can fit while the decoded length exceeds the cap.
    let body = "AAAA".repeat(MAXIMUM_DECODED_LENGTH.div_ceil(3));
    let oversized = format!("-----BEGIN {LABEL}-----\n{body}\n-----END {LABEL}-----");
    assert_eq!(decode(&oversized, LABEL), Err(PemError::Length));
}

#[test]
fn bundles_preserve_order_and_reject_mixed_labels_or_bad_der() {
    let single = encode_bundle(LABEL, [SEQUENCE]).unwrap();
    assert_eq!(decode_bundle(&single, LABEL).unwrap(), [SEQUENCE]);
    let multi = encode_bundle(LABEL, [SEQUENCE, NULL]).unwrap();
    assert_eq!(
        decode_der_bundle(&multi.replace('\n', "\r\n"), LABEL).unwrap(),
        [SEQUENCE, NULL]
    );
    let other = encode("PUBLIC KEY", NULL).unwrap();
    assert_eq!(
        decode_bundle(&format!("{single}\r\n \t{other}"), LABEL),
        Err(PemError::LabelMismatch)
    );
    assert_eq!(
        decode_bundle(&format!("{single}\u{a0}{single}"), LABEL),
        Err(PemError::Framing)
    );
    let bad_der = encode(LABEL, &[3, 0]).unwrap();
    assert_eq!(
        decode_der_bundle(&format!("{single}{bad_der}"), LABEL),
        Err(PemError::Der)
    );
    assert_eq!(encode_bundle(LABEL, []), Err(PemError::BundleLimit));
    assert_eq!(decode_bundle("\r\n\t ", LABEL), Err(PemError::BundleLimit));
}

#[test]
fn applies_bundle_count_and_aggregate_budgets() {
    let max_count = encode_bundle(LABEL, [NULL; MAXIMUM_BUNDLE_BLOCKS]).unwrap();
    assert_eq!(
        decode_bundle(&max_count, LABEL).unwrap().len(),
        MAXIMUM_BUNDLE_BLOCKS
    );
    let one = encode(LABEL, NULL).unwrap();
    assert_eq!(
        decode_bundle(&format!("{max_count}{one}"), LABEL),
        Err(PemError::BundleLimit)
    );
    assert_eq!(
        encode_bundle(LABEL, [NULL; MAXIMUM_BUNDLE_BLOCKS + 1]),
        Err(PemError::BundleLimit)
    );

    let large = vec![0; MAXIMUM_DECODED_LENGTH];
    let count = MAXIMUM_BUNDLE_DECODED_LENGTH / MAXIMUM_DECODED_LENGTH;
    let max_size = encode_bundle(LABEL, std::iter::repeat_n(large.as_slice(), count)).unwrap();
    assert_eq!(
        decode_bundle(&max_size, LABEL)
            .unwrap()
            .iter()
            .map(Vec::len)
            .sum::<usize>(),
        MAXIMUM_BUNDLE_DECODED_LENGTH
    );
    assert_eq!(
        decode_bundle(&format!("{max_size}{one}"), LABEL),
        Err(PemError::BundleLimit)
    );
    assert_eq!(
        encode_bundle(
            LABEL,
            std::iter::repeat_n(large.as_slice(), count).chain([NULL])
        ),
        Err(PemError::BundleLimit),
    );
}
