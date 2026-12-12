//! Standalone wire fixtures for the RFC 6187 and legacy SSH X.509 codecs.
#![cfg(feature = "ssh-x509")]

use base64::{Engine as _, engine::general_purpose::STANDARD};
use neotales_x509::ssh::{
    Rfc6187Chain, SshX509Error, from_legacy_authorized_key, from_legacy_ssh_wire,
    from_rfc6187_authorized_key, from_rfc6187_wire, to_legacy_authorized_key, to_legacy_ssh_wire,
    to_rfc6187_authorized_key, to_rfc6187_wire,
};

const ALGORITHM: &str = "x509v3-ecdsa-sha2-nistp256";
const ALGORITHM_STRING: &[u8] = b"\x00\x00\x00\x1ax509v3-ecdsa-sha2-nistp256";
const UNAUTHORIZED_OCSP: &[u8] = b"\x30\x03\x0a\x01\x06";
const MAX_WIRE: usize = 4 * 1024 * 1024;

fn leaf() -> Vec<u8> {
    STANDARD
        .decode(include_str!("data/rfc6187-leaf.b64").trim())
        .unwrap()
}

fn issuer() -> Vec<u8> {
    STANDARD
        .decode(include_str!("data/rfc6187-issuer.b64").trim())
        .unwrap()
}

fn single_wire() -> Vec<u8> {
    [
        ALGORITHM_STRING,
        b"\x00\x00\x00\x01", // certificate-count
        b"\x00\x00\x01\x85",
        &leaf(),
        b"\x00\x00\x00\x00", // ocsp-response-count
    ]
    .concat()
}

#[test]
fn single_certificate_wire_includes_both_counts() {
    let cert = leaf();
    let chain = Rfc6187Chain::from_certificates(vec![cert.clone()]).unwrap();
    assert_eq!(chain.algorithm(), ALGORITHM);
    assert_eq!(chain.certificates(), &[cert]);
    assert_eq!(chain.ocsp_responses(), &[] as &[Vec<u8>]);
    assert_eq!(to_rfc6187_wire(&chain).unwrap(), single_wire());
    assert_eq!(from_rfc6187_wire(&single_wire()).unwrap(), chain);
}

#[test]
fn multi_certificate_wire_preserves_order_and_ocsp() {
    let certs = [leaf(), issuer()];
    let expected = [
        ALGORITHM_STRING,
        b"\x00\x00\x00\x02",
        b"\x00\x00\x01\x85",
        &certs[0],
        b"\x00\x00\x01\x2a",
        &certs[1],
        b"\x00\x00\x00\x01",
        b"\x00\x00\x00\x05",
        UNAUTHORIZED_OCSP,
    ]
    .concat();
    let chain =
        Rfc6187Chain::new(ALGORITHM, certs.to_vec(), vec![UNAUTHORIZED_OCSP.to_vec()]).unwrap();
    assert_eq!(to_rfc6187_wire(&chain).unwrap(), expected);
    assert_eq!(from_rfc6187_wire(&expected).unwrap(), chain);
    assert_eq!(chain.certificates(), &certs);
    assert_eq!(chain.ocsp_responses(), &[UNAUTHORIZED_OCSP]);

    let line = to_rfc6187_authorized_key(&chain).unwrap();
    assert_eq!(line, format!("{ALGORITHM} {}", STANDARD.encode(expected)));
    assert_eq!(
        from_rfc6187_authorized_key(&format!("{line} comment")).unwrap(),
        chain
    );
}

#[test]
fn ocsp_status_requires_response_bytes_only_on_success() {
    // The codec checks the envelope, not the contents of the response OCTET STRING.
    let successful = b"\x30\x0e\x0a\x01\x00\xa0\x09\x30\x07\x06\x02\x2a\x03\x04\x01\x00";
    assert!(Rfc6187Chain::new(ALGORITHM, vec![leaf()], vec![successful.to_vec()]).is_ok());
    let mut error_with_payload = successful.to_vec();
    error_with_payload[4] = 6;
    for invalid in [&b"\x30\x03\x0a\x01\x00"[..], &error_with_payload] {
        assert_eq!(
            Rfc6187Chain::new(ALGORITHM, vec![leaf()], vec![invalid.to_vec()]),
            Err(SshX509Error::InvalidOcspResponse)
        );
    }
}

#[test]
fn rejects_invalid_leaf_points_and_mismatched_signature_identifiers() {
    let mut invalid_ec = leaf();
    let point = invalid_ec
        .windows(4)
        .position(|bytes| bytes == b"\x03\x42\x00\x04")
        .unwrap()
        + 4;
    invalid_ec[point..point + 64].fill(0);
    let mut invalid_ed25519 = issuer();
    let point = invalid_ed25519
        .windows(8)
        .position(|bytes| bytes == b"\x06\x03\x2b\x65\x70\x03\x21\x00")
        .unwrap()
        + 8;
    invalid_ed25519[point..point + 32].fill(0);
    let mut mismatch = leaf();
    let identifier = mismatch
        .windows(5)
        .rposition(|bytes| bytes == b"\x06\x03\x2b\x65\x70")
        .unwrap();
    mismatch[identifier + 4] ^= 1;
    for der in [invalid_ec, invalid_ed25519, mismatch] {
        assert_eq!(
            Rfc6187Chain::from_certificates(vec![der]),
            Err(SshX509Error::InvalidCertificate)
        );
    }
}

#[test]
fn rejects_truncation_trailing_bytes_and_unreasonable_counts() {
    let mut wire = single_wire();
    for end in 0..wire.len() {
        assert_eq!(
            from_rfc6187_wire(&wire[..end]),
            Err(SshX509Error::InvalidWire),
            "cut at {end}"
        );
    }
    for count in [65_u32, u32::MAX] {
        let mut invalid = wire.clone();
        let start = ALGORITHM_STRING.len();
        invalid[start..start + 4].copy_from_slice(&count.to_be_bytes());
        assert_eq!(
            from_rfc6187_wire(&invalid),
            Err(SshX509Error::LimitExceeded)
        );
        let ocsp_count = invalid.len() - 4;
        invalid[start..start + 4].copy_from_slice(&1_u32.to_be_bytes());
        invalid[ocsp_count..].copy_from_slice(&count.to_be_bytes());
        assert_eq!(
            from_rfc6187_wire(&invalid),
            Err(SshX509Error::LimitExceeded)
        );
    }
    wire.push(0);
    assert_eq!(from_rfc6187_wire(&wire), Err(SshX509Error::InvalidWire));
    assert_eq!(
        from_rfc6187_wire(&vec![0; MAX_WIRE + 1]),
        Err(SshX509Error::LimitExceeded)
    );
    assert_eq!(
        Rfc6187Chain::new(ALGORITHM, vec![leaf()], vec![UNAUTHORIZED_OCSP.to_vec(); 2]),
        Err(SshX509Error::InvalidWire)
    );
    assert_eq!(
        Rfc6187Chain::new(ALGORITHM, vec![leaf()], vec![b"\x30\x00".to_vec()]),
        Err(SshX509Error::InvalidOcspResponse)
    );
}

#[test]
fn validates_wire_algorithms_and_does_not_confuse_legacy_with_rfc6187() {
    let mut wire = single_wire();
    wire[4] = b'X';
    assert_eq!(
        from_rfc6187_wire(&wire),
        Err(SshX509Error::UnsupportedAlgorithm)
    );
    assert_eq!(
        Rfc6187Chain::new("x509v3-ecdsa-sha2-nistp521", vec![leaf()], vec![]),
        Err(SshX509Error::AlgorithmMismatch)
    );
    for dss in ["x509v3-ssh-dss", "x509v3-sign-dss"] {
        assert_eq!(
            Rfc6187Chain::new(dss, vec![leaf()], vec![]),
            Err(SshX509Error::UnsupportedDss)
        );
    }
    assert_eq!(
        Rfc6187Chain::from_certificates(vec![issuer()]),
        Err(SshX509Error::UnsupportedAlgorithm)
    );
    let legacy = to_legacy_ssh_wire(&leaf()).unwrap();
    assert_eq!(from_legacy_ssh_wire(&legacy).unwrap(), leaf());
    assert!(from_rfc6187_wire(&legacy).is_err());
    assert!(from_legacy_ssh_wire(&single_wire()).is_err());
}

#[test]
fn authorized_key_inputs_are_single_records_with_bounded_base64() {
    let legacy = to_legacy_authorized_key(&leaf()).unwrap();
    let counted = to_rfc6187_authorized_key(&from_rfc6187_wire(&single_wire()).unwrap()).unwrap();
    for separator in ["\n", "\r", "\r\n"] {
        assert_eq!(
            from_legacy_authorized_key(&format!("{legacy}{separator}{legacy}")),
            Err(SshX509Error::InvalidWire)
        );
        assert_eq!(
            from_rfc6187_authorized_key(&format!("{counted}{separator}")),
            Err(SshX509Error::InvalidWire)
        );
    }
    assert_eq!(
        from_rfc6187_authorized_key(&format!("{ALGORITHM} $$$$")),
        Err(SshX509Error::InvalidBase64)
    );
    assert_eq!(
        from_rfc6187_authorized_key(&counted.replacen(ALGORITHM, "x509v3-ssh-rsa", 1)),
        Err(SshX509Error::AlgorithmMismatch)
    );
    let oversized = format!("{ALGORITHM} {}", "A".repeat(MAX_WIRE.div_ceil(3) * 4 + 4));
    assert_eq!(
        from_rfc6187_authorized_key(&oversized),
        Err(SshX509Error::LimitExceeded)
    );
    assert_eq!(
        from_legacy_authorized_key(&oversized),
        Err(SshX509Error::LimitExceeded)
    );
}
