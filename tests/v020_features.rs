//! Integration tests for 0.2.0 features: X.509 v2 CRLs, Name Constraints,
//! self-issued CA rollover, encrypted PKCS#8, SEC1/PKCS#1 import, RSA primality
//! checks, `CertificateChain` ordering, PEM fast path, OpenSSH single-pass verify
//! & typed request builders, and Debug redaction.

#![cfg(all(feature = "pki", feature = "pem"))]

use std::net::{Ipv4Addr, Ipv6Addr};
use time::{Duration, OffsetDateTime};

use neotales_x509::{
    BuilderError, CertificateBuilder, CertificateChain, Crl, CrlBuilder, CrlReason,
    DistinguishedName, GeneralSubtree, Issuer, KeyUsage, NameConstraints, PrivateKey,
    RevokedCertificate, SerialNumber, SubjectAltName, Validity,
};

#[test]
fn crl_v2_issue_parse_verify_and_policy_checks() {
    let now = OffsetDateTime::now_utc();
    let validity = Validity::new(now - Duration::hours(1), now + Duration::days(30)).unwrap();
    let ca_key = PrivateKey::generate_ed25519().unwrap();
    let ca_cert = CertificateBuilder::root_ca(
        DistinguishedName::new().common_name("CRL Test Root"),
        validity,
    )
    .self_sign(&ca_key)
    .unwrap();
    let issuer = Issuer::new(ca_cert, ca_key).unwrap();

    // Empty CRL (omits revokedCertificates per RFC 5280 §5.1.2.6)
    let empty_crl = issuer
        .issue_crl(
            &CrlBuilder::new(now)
                .next_update(now + Duration::days(7))
                .crl_number(SerialNumber::from_u64(1).unwrap()),
        )
        .unwrap();
    let empty_pem = empty_crl.to_pem().unwrap();
    assert!(empty_pem.starts_with("-----BEGIN X509 CRL-----\n"));
    let parsed_empty = Crl::from_pem(&empty_pem).unwrap();
    assert_eq!(parsed_empty.as_der(), empty_crl.as_der());
    parsed_empty
        .verify_signature_with(&issuer.public_key())
        .unwrap();

    // Populated CRL with reason codes
    let s1 = SerialNumber::from_u64(42).unwrap();
    let s2 = SerialNumber::from_u64(99).unwrap();
    let crl = issuer
        .issue_crl(
            &CrlBuilder::new(now)
                .next_update(now + Duration::days(7))
                .crl_number(SerialNumber::from_u64(2).unwrap())
                .add_revoked(RevokedCertificate::new(s1, now).with_reason(CrlReason::KeyCompromise))
                .add_revoked(RevokedCertificate::new(s2, now)),
        )
        .unwrap();
    let parsed = Crl::from_der(crl.as_der()).unwrap();
    parsed.verify_signature_with(&issuer.public_key()).unwrap();
    assert_eq!(parsed.issuer_der(), issuer.certificate().subject_der());

    // nextUpdate <= thisUpdate rejected
    assert_eq!(
        issuer
            .issue_crl(&CrlBuilder::new(now).next_update(now))
            .unwrap_err(),
        BuilderError::EndNotAfterStart
    );

    // CA without cRLSign is rejected
    let no_crl_key = PrivateKey::generate_ed25519().unwrap();
    let no_crl_cert = CertificateBuilder::root_ca(
        DistinguishedName::new().common_name("No CRL Sign CA"),
        validity,
    )
    .key_usage(KeyUsage::KEY_CERT_SIGN)
    .self_sign(&no_crl_key)
    .unwrap();
    let no_crl_issuer = Issuer::new(no_crl_cert, no_crl_key).unwrap();
    assert_eq!(
        no_crl_issuer.issue_crl(&CrlBuilder::new(now)).unwrap_err(),
        BuilderError::IssuerLacksCrlSign
    );
}

#[test]
fn name_constraints_ca_only_and_cidr_validation() {
    let validity = Validity::from_now(Duration::days(30)).unwrap();
    let ca_key = PrivateKey::generate_p256().unwrap();
    let nc = NameConstraints::new()
        .permit(GeneralSubtree::Dns("example.com".into()))
        .permit(GeneralSubtree::ipv4_cidr(Ipv4Addr::new(192, 0, 2, 0), 24).unwrap())
        .permit(
            GeneralSubtree::ipv6_cidr(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0), 32).unwrap(),
        )
        .exclude(GeneralSubtree::Dns("bad.example.com".into()))
        .exclude(GeneralSubtree::Email("admin@example.com".into()));

    let ca = CertificateBuilder::root_ca(
        DistinguishedName::new().common_name("Constrained Root"),
        validity,
    )
    .name_constraints(nc.clone())
    .self_sign(&ca_key)
    .unwrap();

    // Name Constraints OID 2.5.29.30 must be present and critical
    let ext = ca
        .extensions()
        .into_iter()
        .find(|e| e.oid == "2.5.29.30")
        .expect("Name Constraints extension must be present");
    assert!(ext.critical);

    // Non-CA with Name Constraints is rejected
    assert_eq!(
        CertificateBuilder::tls_server(
            DistinguishedName::new().common_name("leaf.example.com"),
            vec![SubjectAltName::Dns("leaf.example.com".into())],
            validity,
        )
        .name_constraints(nc)
        .self_sign(&ca_key)
        .unwrap_err(),
        BuilderError::InvalidNameConstraints
    );

    // Empty Name Constraints rejected
    assert_eq!(
        CertificateBuilder::root_ca(DistinguishedName::new().common_name("Empty NC"), validity)
            .name_constraints(NameConstraints::new())
            .self_sign(&ca_key)
            .unwrap_err(),
        BuilderError::InvalidNameConstraints
    );

    // Invalid CIDR host bits / prefix rejected
    assert_eq!(
        GeneralSubtree::ipv4_cidr(Ipv4Addr::new(192, 0, 2, 1), 24).unwrap_err(),
        BuilderError::InvalidNameConstraints
    );
    assert_eq!(
        GeneralSubtree::ipv4_cidr(Ipv4Addr::UNSPECIFIED, 33).unwrap_err(),
        BuilderError::InvalidNameConstraints
    );
    assert_eq!(
        GeneralSubtree::ipv6_cidr(Ipv6Addr::LOCALHOST, 64).unwrap_err(),
        BuilderError::InvalidNameConstraints
    );
}

#[test]
fn self_issued_ca_rollover_preserves_path_len_budget() {
    let now = OffsetDateTime::now_utc();
    let validity = Validity::new(now - Duration::hours(1), now + Duration::days(30)).unwrap();
    let ca_dn = DistinguishedName::new().common_name("Rollover CA");
    let old_key = PrivateKey::generate_ed25519().unwrap();
    let old_ca = CertificateBuilder::intermediate_ca(ca_dn.clone(), validity, Some(0))
        .self_sign(&old_key)
        .unwrap();
    let issuer = Issuer::new(old_ca, old_key).unwrap();

    // Non-self-issued subordinate CA under path_len = 0 must fail
    let sub_key = PrivateKey::generate_ed25519().unwrap();
    let sub_profile = CertificateBuilder::intermediate_ca(
        DistinguishedName::new().common_name("Different Sub CA"),
        validity,
        Some(0),
    );
    assert_eq!(
        issuer
            .issue_at(&sub_profile, &sub_key.public_key(), now)
            .unwrap_err(),
        BuilderError::PathLenExceeded
    );

    // Self-issued rollover CA (subject == issuer) under path_len = 0 succeeds via explicit rollover API
    let new_key = PrivateKey::generate_ed25519().unwrap();
    let rollover_profile = CertificateBuilder::intermediate_ca(ca_dn, validity, Some(0));
    let rollover = issuer
        .issue_rollover_ca_at(&rollover_profile, &new_key.public_key(), now)
        .unwrap();
    rollover
        .verify_signature_with(&issuer.public_key())
        .unwrap();

    // Non-self-issued subject rejected by issue_rollover_ca_at
    assert_eq!(
        issuer
            .issue_rollover_ca_at(&sub_profile, &sub_key.public_key(), now)
            .unwrap_err(),
        BuilderError::InvalidDistinguishedName
    );
}

#[test]
fn certificate_zero_copy_views_and_unordered_chain_ordering() {
    let validity = Validity::from_now(Duration::days(30)).unwrap();
    let root_key = PrivateKey::generate_ed25519().unwrap();
    let root = CertificateBuilder::root_ca(DistinguishedName::new().common_name("Root"), validity)
        .self_sign(&root_key)
        .unwrap();
    let root_issuer = Issuer::new(root.clone(), root_key).unwrap();

    let inter_key = PrivateKey::generate_ed25519().unwrap();
    let inter = root_issuer
        .issue(
            &CertificateBuilder::intermediate_ca(
                DistinguishedName::new().common_name("Intermediate"),
                validity,
                Some(0),
            ),
            &inter_key.public_key(),
        )
        .unwrap();
    let inter_issuer = Issuer::new(inter.clone(), inter_key).unwrap();

    let leaf_key = PrivateKey::generate_ed25519().unwrap();
    let leaf = inter_issuer
        .issue(
            &CertificateBuilder::tls_server(
                DistinguishedName::new().common_name("leaf.example"),
                vec![SubjectAltName::Dns("leaf.example".into())],
                validity,
            ),
            &leaf_key.public_key(),
        )
        .unwrap();

    // Zero-copy views
    assert_ne!(leaf.tbs_der(), []);
    assert_eq!(leaf.signature_bytes().len(), 64);
    assert_eq!(
        leaf.subject_key_identifier_bytes(),
        leaf.subject_key_identifier().as_deref()
    );
    assert_eq!(
        leaf.authority_key_identifier_bytes(),
        inter.subject_key_identifier_bytes()
    );

    // Unordered bag [root, leaf, inter] -> ordered [leaf, inter, root]
    let ordered =
        CertificateChain::from_unordered(vec![root.clone(), leaf.clone(), inter.clone()]).unwrap();
    assert_eq!(ordered.as_slice(), &[leaf, inter, root]);
}

#[cfg(feature = "pkcs12")]
#[test]
fn encrypted_pkcs8_round_trip_and_policy() {
    let passphrase = "v020-encrypted-pkcs8-passphrase";
    let ed = PrivateKey::generate_ed25519().unwrap();
    let p256 = PrivateKey::generate_p256().unwrap();

    for key in [ed, p256] {
        let enc_pem = key.to_encrypted_pkcs8_pem(passphrase).unwrap();
        assert!(enc_pem.starts_with("-----BEGIN ENCRYPTED PRIVATE KEY-----\n"));
        let decoded = PrivateKey::from_encrypted_pkcs8_pem(&enc_pem, passphrase).unwrap();
        assert!(decoded.public_key().same_key(&key.public_key()));

        // Wrong passphrase rejected
        assert_eq!(
            PrivateKey::from_encrypted_pkcs8_pem(&enc_pem, "wrong-pass").unwrap_err(),
            BuilderError::InvalidKey
        );
        // Empty passphrase rejected on export
        assert_eq!(
            key.to_encrypted_pkcs8_der("").unwrap_err(),
            BuilderError::Encoding
        );
    }
}

#[test]
fn rsa_primality_check_and_debug_redaction() {
    let rsa_key = PrivateKey::generate_rsa(2048).unwrap();
    rsa_key.verify_rsa_primality().unwrap();

    let ed_key = PrivateKey::generate_ed25519().unwrap();
    ed_key.verify_rsa_primality().unwrap();

    // Debug output must redact secret key material
    let dbg_rsa = format!("{rsa_key:?}");
    assert!(!dbg_rsa.contains("PRIVATE KEY"));
    let dbg_ed = format!("{ed_key:?}");
    assert!(!dbg_ed.contains("PRIVATE KEY"));
}

#[cfg(all(feature = "openssh-cert", feature = "inspect"))]
#[test]
fn openssh_single_pass_verify_policy_getters_and_request_builders() {
    use neotales_x509::openssh_cert::{
        CertifiedPublicKey, OpenSshCertRequest, sign_openssh_certificate,
    };
    use neotales_x509::ssh_cert::{
        CertificateType, VerificationPolicy, parse_certificate,
        verify_parsed_certificate_with_policy,
    };
    use std::net::IpAddr;

    let ca_seed = [0x42_u8; 32];
    let subject_key = PrivateKey::generate_ed25519().unwrap();
    let subject_spki = subject_key.public_key().as_spki_der().to_vec();
    let raw_subject: [u8; 32] = subject_spki[subject_spki.len() - 32..].try_into().unwrap();

    let request = OpenSshCertRequest::user(7, "alice-id", ["alice", "deploy"])
        .source_address("192.0.2.0/24")
        .force_command("/usr/bin/true")
        .permit_pty()
        .permit_port_forwarding();

    let wire = sign_openssh_certificate(
        &ca_seed,
        &CertifiedPublicKey::Ed25519(raw_subject),
        1_700_000_000,
        1_700_003_600,
        &request,
    )
    .unwrap();

    let parsed = parse_certificate(&wire).unwrap();
    let ip: IpAddr = "192.0.2.42".parse().unwrap();
    let policy = VerificationPolicy::new(
        parsed.signature_key_blob(),
        CertificateType::User,
        "alice",
        1_700_000_100,
    )
    .client_ip(ip)
    .allow_force_command_for_caller_enforcement(true);

    assert_eq!(policy.ca_key_blob(), parsed.signature_key_blob());
    assert_eq!(policy.certificate_type(), CertificateType::User);
    assert_eq!(policy.principal(), "alice");
    assert_eq!(policy.now(), 1_700_000_100);
    assert_eq!(policy.client_ip_addr(), Some(ip));
    assert!(policy.allows_force_command());
    assert!(!policy.allows_legacy_1024_rsa());

    let verified = verify_parsed_certificate_with_policy(&parsed, &policy).unwrap();
    assert_eq!(verified.serial(), 7);
    assert_eq!(verified.force_command(), Some(b"/usr/bin/true".as_slice()));
}
