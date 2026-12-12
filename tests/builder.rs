//! Public PKI API, signature matrix, and issuance policy tests.
#![cfg(feature = "pki")]

use std::net::IpAddr;

#[cfg(feature = "pem")]
use neotales_x509::pem;
use neotales_x509::{
    AccessDescription, BasicConstraints, BuilderError, Certificate, CertificateBuilder,
    CertificateChain, CertificateRequest, DistinguishedName, ExtendedKeyUsage, Issuer,
    KeyAlgorithm, KeyUsage, ParsedExtension, PrivateKey, PublicKey, RequestBuilder, SerialNumber,
    SignatureScheme, SubjectAltName, Validity,
};
use time::{
    Duration, OffsetDateTime, PlainDateTime,
    macros::{datetime, offset},
};
use zeroize::ZeroizeOnDrop;

#[test]
fn pkcs8_attributes_require_attribute_structure_and_der_set_order() {
    use zeroize::Zeroizing;

    const A: &[u8] = &[0x30, 10, 6, 2, 0x2a, 1, 0x31, 4, 5, 0, 5, 0];
    const B: &[u8] = &[0x30, 10, 6, 2, 0x2a, 2, 0x31, 4, 4, 0, 5, 0];
    const UNSORTED_VALUES: &[u8] = &[0x30, 10, 6, 2, 0x2a, 2, 0x31, 4, 5, 0, 4, 0];
    const WRONG_VALUE_TAG: &[u8] = &[0x30, 8, 6, 2, 0x2a, 2, 0x30, 2, 5, 0];

    let import = |attributes: &[&[u8]]| {
        let len = u8::try_from(attributes.iter().map(|attr| attr.len()).sum::<usize>()).unwrap();
        let mut der = Zeroizing::new(Vec::with_capacity(50 + usize::from(len)));
        der.extend_from_slice(&[0x30, 48 + len, 2, 1, 0]);
        der.extend_from_slice(neotales_x509::ED25519_ALGORITHM_IDENTIFIER);
        der.extend_from_slice(&[4, 34, 4, 32]);
        der.extend_from_slice(&[42; 32]); // Public test seed.
        der.extend_from_slice(&[0xa0, len]);
        for attribute in attributes {
            der.extend_from_slice(attribute);
        }
        PrivateKey::from_pkcs8_der(&der)
    };
    assert_eq!(import(&[A, B]).unwrap().algorithm(), KeyAlgorithm::Ed25519);
    for malformed in [
        &[&[5, 0][..]][..], // Attribute must be a SEQUENCE.
        &[WRONG_VALUE_TAG],
        &[UNSORTED_VALUES],
        &[B, A],
    ] {
        assert_eq!(import(malformed).unwrap_err(), BuilderError::InvalidKey);
    }
}

#[test]
fn classical_pkcs8_does_not_treat_a_second_attributes_field_as_an_extension() {
    use zeroize::Zeroizing;

    let mut der = Zeroizing::new(Vec::with_capacity(71));
    der.extend_from_slice(&[
        0x30, 65, 2, 1, 0, // OneAsymmetricKey v1
        0x30, 19, 6, 7, 0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1, // id-ecPublicKey
        6, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7, // P-256
        4, 39, 0x30, 37, 2, 1, 1, 4, 32, // ECPrivateKey
    ]);
    der.extend_from_slice(&[42; 32]); // Public test scalar.
    assert_eq!(
        PrivateKey::from_pkcs8_der(&der).unwrap().algorithm(),
        KeyAlgorithm::EcdsaP256
    );
    der[1] += 2;
    der.extend_from_slice(&[0xa0, 0]);
    assert!(PrivateKey::from_pkcs8_der(&der).is_ok());
    der[1] += 2;
    der.extend_from_slice(&[0xa0, 0]);
    assert_eq!(
        PrivateKey::from_pkcs8_der(&der).unwrap_err(),
        BuilderError::InvalidKey
    );
}

#[cfg(feature = "pqc")]
mod pqc {
    use super::*;

    fn tls_leaf() -> CertificateBuilder {
        CertificateBuilder::tls_server(name("pq.example"), [dns("pq.example")], window())
    }

    #[test]
    fn issues_pq_and_mixed_algorithm_chains() {
        let root_key = PrivateKey::generate_mldsa87().unwrap();
        let root_cert = CertificateBuilder::root_ca(name("PQ Root"), window())
            .self_sign(&root_key)
            .unwrap();
        assert_eq!(root_cert.signature_scheme(), Some(SignatureScheme::MlDsa87));
        root_cert
            .verify_signature_with(&root_key.public_key())
            .unwrap();
        let root = Issuer::new(root_cert, root_key).unwrap();

        let mid_key = PrivateKey::generate_mldsa65().unwrap();
        let mid_cert = root
            .issue_at(
                &CertificateBuilder::intermediate_ca(name("PQ Intermediate"), window(), Some(0)),
                &mid_key.public_key(),
                NOW,
            )
            .unwrap();
        assert_eq!(mid_cert.signature_scheme(), Some(SignatureScheme::MlDsa87));
        mid_cert.verify_signature_with(&root.public_key()).unwrap();
        let mid = Issuer::new(mid_cert, mid_key).unwrap();

        let pq_key = PrivateKey::generate_mldsa44().unwrap();
        let p256_key = PrivateKey::generate_p256().unwrap();
        for subject in [pq_key.public_key(), p256_key.public_key()] {
            let leaf = mid.issue_at(&tls_leaf(), &subject, NOW).unwrap();
            assert_eq!(leaf.signature_scheme(), Some(SignatureScheme::MlDsa65));
            assert!(leaf.public_key().unwrap().same_key(&subject));
            leaf.verify_signature_with(&mid.public_key()).unwrap();
        }

        let (classical, public) = super::root(Some(0));
        let leaf = classical
            .issue_at(&tls_leaf(), &pq_key.public_key(), NOW)
            .unwrap();
        assert_eq!(leaf.signature_scheme(), Some(SignatureScheme::Ed25519));
        assert_eq!(
            leaf.public_key().unwrap().algorithm(),
            KeyAlgorithm::MlDsa44
        );
        leaf.verify_signature_with(&public).unwrap();
    }

    #[test]
    #[cfg(feature = "pem")]
    fn verifies_pq_request_pem_before_issuance() {
        let validity = Validity::from_now(Duration::days(30)).unwrap();
        let ca_key = PrivateKey::generate_mldsa87().unwrap();
        let ca = CertificateBuilder::root_ca(name("PQ Root"), validity)
            .self_sign(&ca_key)
            .unwrap();
        let issuer = Issuer::new(ca, ca_key).unwrap();

        let (request, retained_key) = RequestBuilder::new(name("requested.example"))
            .add_san(dns("requested.example"))
            .generate_and_sign(KeyAlgorithm::MlDsa65)
            .unwrap();
        let pem = request.to_pem().unwrap();
        let verified = CertificateRequest::from_pem(&pem)
            .unwrap()
            .verify_signature()
            .unwrap();
        assert_eq!(
            verified.request().signature_scheme(),
            Some(SignatureScheme::MlDsa65)
        );

        let approved = CertificateBuilder::tls_server(
            name("approved.example"),
            [dns("approved.example")],
            validity,
        );
        let cert = issuer.issue_request(&verified, &approved).unwrap();
        assert_eq!(cert.subject_alt_names(), [dns("approved.example")]);
        assert!(
            cert.public_key()
                .unwrap()
                .same_key(&retained_key.public_key())
        );
        cert.verify_signature_with(&issuer.public_key()).unwrap();

        let mut tampered = request.into_der();
        let pos = tampered
            .windows(b"requested.example".len())
            .position(|bytes| bytes == b"requested.example")
            .unwrap();
        tampered[pos] = b'x';
        assert_eq!(
            CertificateRequest::from_der(&tampered)
                .unwrap()
                .verify_signature(),
            Err(BuilderError::InvalidSignature)
        );
    }

    #[test]
    fn rejects_incompatible_pq_schemes_and_key_usage() {
        let key = PrivateKey::generate_mldsa44().unwrap();
        for scheme in [SignatureScheme::MlDsa65, SignatureScheme::Ed25519] {
            assert_eq!(
                tls_leaf().signature_scheme(scheme).self_sign(&key),
                Err(BuilderError::UnsupportedAlgorithm)
            );
            assert_eq!(
                key.public_key().verify_signature(scheme, b"message", &[]),
                Err(BuilderError::UnsupportedAlgorithm)
            );
        }
        for flag in [
            KeyUsage::KEY_ENCIPHERMENT,
            KeyUsage::DATA_ENCIPHERMENT,
            KeyUsage::KEY_AGREEMENT,
            KeyUsage::ENCIPHER_ONLY,
            KeyUsage::DECIPHER_ONLY,
        ] {
            let usage = KeyUsage::DIGITAL_SIGNATURE | flag;
            assert_eq!(
                tls_leaf().key_usage(usage).self_sign(&key),
                Err(BuilderError::InvalidKeyUsage)
            );
            assert_eq!(
                RequestBuilder::new(name("PQ Usage"))
                    .key_usage(usage)
                    .sign(&key),
                Err(BuilderError::InvalidKeyUsage)
            );
        }
    }
}

const START: OffsetDateTime = datetime!(2025-01-01 0:00 UTC);
const END: OffsetDateTime = datetime!(2030-01-01 0:00 UTC);
const NOW: OffsetDateTime = datetime!(2025-02-01 0:00 UTC);

fn name(cn: &str) -> DistinguishedName {
    DistinguishedName::new().common_name(cn)
}

fn dns(host: &str) -> SubjectAltName {
    SubjectAltName::Dns(host.to_owned())
}

fn email(mailbox: &str) -> SubjectAltName {
    SubjectAltName::Email(mailbox.to_owned())
}

fn window() -> Validity {
    Validity::new(START, END).unwrap()
}

fn root(limit: Option<u8>) -> (Issuer, PublicKey) {
    let key = PrivateKey::generate_ed25519().unwrap();
    let public = key.public_key();
    let certificate = CertificateBuilder::intermediate_ca(name("Root"), window(), limit)
        .self_sign(&key)
        .unwrap();
    (Issuer::new(certificate, key).unwrap(), public)
}

fn check_hierarchy(root_key: PrivateKey, intermediate_key: PrivateKey, scheme: SignatureScheme) {
    let root_public = root_key.public_key();
    let root = CertificateBuilder::root_ca(name("Root CA"), window())
        .signature_scheme(scheme)
        .self_sign(&root_key)
        .unwrap();
    assert_eq!(root.signature_scheme(), Some(scheme));
    root.verify_signature_with(&root_public).unwrap();
    let root = Issuer::new(root, root_key).unwrap();

    let intermediate_public = intermediate_key.public_key();
    let intermediate = root
        .issue_at(
            &CertificateBuilder::intermediate_ca(name("Issuing CA"), window(), Some(0))
                .signature_scheme(scheme),
            &intermediate_public,
            NOW,
        )
        .unwrap();
    intermediate.verify_signature_with(&root_public).unwrap();
    assert_eq!(intermediate.issuer_der(), root.certificate().subject_der());
    assert_eq!(
        intermediate.authority_key_identifier(),
        root.certificate().subject_key_identifier()
    );

    let request = RequestBuilder::new(name("Signature matrix"))
        .signature_scheme(scheme)
        .sign(&intermediate_key)
        .unwrap();
    assert_eq!(request.signature_scheme(), Some(scheme));
    assert!(
        request
            .verify_signature()
            .unwrap()
            .public_key()
            .same_key(&intermediate_public)
    );
    let intermediate = Issuer::new(intermediate, intermediate_key).unwrap();
    let leaf_key = PrivateKey::generate_ed25519().unwrap();
    for (profile, purpose) in [
        (
            CertificateBuilder::tls_server(
                name("service.example"),
                vec![dns("service.example")],
                window(),
            ),
            ExtendedKeyUsage::ServerAuth,
        ),
        (
            CertificateBuilder::tls_client(name("TLS client"), window()),
            ExtendedKeyUsage::ClientAuth,
        ),
        (
            CertificateBuilder::code_signing(name("Code signer"), window()),
            ExtendedKeyUsage::CodeSigning,
        ),
        (
            CertificateBuilder::email(name("Email signer"), "alice@example.test", window()),
            ExtendedKeyUsage::EmailProtection,
        ),
    ] {
        let leaf = intermediate
            .issue_at(
                &profile.signature_scheme(scheme),
                &leaf_key.public_key(),
                NOW,
            )
            .unwrap();
        assert_eq!(leaf.signature_scheme(), Some(scheme));
        leaf.verify_signature_with(&intermediate.public_key())
            .unwrap();
        assert_eq!(
            leaf.verify_signature_with(&root_public),
            Err(BuilderError::InvalidSignature)
        );
        assert_eq!(
            leaf.authority_key_identifier(),
            intermediate.certificate().subject_key_identifier()
        );
        assert_eq!(leaf.key_usage(), Some(KeyUsage::DIGITAL_SIGNATURE));
        assert_eq!(leaf.extended_key_usage(), [purpose]);
        assert!(!leaf.basic_constraints().unwrap().is_ca);
        assert!(leaf.public_key().unwrap().same_key(&leaf_key.public_key()));
    }
}

#[test]
fn ed25519_and_all_nist_curves_sign_three_level_hierarchies() {
    for (algorithm, scheme) in [
        (KeyAlgorithm::Ed25519, SignatureScheme::Ed25519),
        (KeyAlgorithm::EcdsaP256, SignatureScheme::EcdsaSha256),
        (KeyAlgorithm::EcdsaP384, SignatureScheme::EcdsaSha384),
        (KeyAlgorithm::EcdsaP521, SignatureScheme::EcdsaSha512),
    ] {
        let key = PrivateKey::generate(algorithm).unwrap();
        assert_eq!(key.algorithm(), algorithm);
        assert_eq!(key.default_signature_scheme(), scheme);
        let reloaded = PrivateKey::from_pkcs8_der(&key.to_pkcs8_der().unwrap()).unwrap();
        assert!(key.public_key().same_key(&reloaded.public_key()));
        let public = PublicKey::from_spki_der(key.public_key().as_spki_der()).unwrap();
        assert_eq!(key.public_key(), public);
        #[cfg(feature = "pem")]
        {
            let reloaded = PrivateKey::from_pkcs8_pem(&key.to_pkcs8_pem().unwrap()).unwrap();
            assert!(key.public_key().same_key(&reloaded.public_key()));
            let reloaded = PublicKey::from_spki_pem(&public.to_spki_pem().unwrap()).unwrap();
            assert_eq!(public, reloaded);
        }
        check_hierarchy(key, PrivateKey::generate(algorithm).unwrap(), scheme);
    }
}

#[test]
fn all_six_rsa_schemes_sign_three_level_hierarchies() {
    let root = PrivateKey::generate_rsa(2048).unwrap();
    let intermediate = PrivateKey::generate_rsa(2048).unwrap();
    assert_eq!(root.algorithm(), KeyAlgorithm::Rsa { bits: 2048 });
    assert_eq!(
        root.default_signature_scheme(),
        SignatureScheme::RsaPkcs1Sha256
    );
    let root_der = root.to_pkcs8_der().unwrap();
    let intermediate_der = intermediate.to_pkcs8_der().unwrap();
    for scheme in [
        SignatureScheme::RsaPkcs1Sha256,
        SignatureScheme::RsaPkcs1Sha384,
        SignatureScheme::RsaPkcs1Sha512,
        SignatureScheme::RsaPssSha256,
        SignatureScheme::RsaPssSha384,
        SignatureScheme::RsaPssSha512,
    ] {
        check_hierarchy(
            PrivateKey::from_pkcs8_der(&root_der).unwrap(),
            PrivateKey::from_pkcs8_der(&intermediate_der).unwrap(),
            scheme,
        );
    }
}

#[test]
fn proof_of_possession_does_not_authorize_requested_fields() {
    let key = PrivateKey::generate_ed25519().unwrap();
    let ca_public = key.public_key();
    let validity = Validity::from_start_and_duration(
        OffsetDateTime::now_utc() - Duration::minutes(1),
        Duration::days(1),
    )
    .unwrap();
    let cert = CertificateBuilder::root_ca(name("Enrollment CA"), validity)
        .self_sign(&key)
        .unwrap();
    let ca = Issuer::new(cert, key).unwrap();
    let request_profile = RequestBuilder::new(name("Unapproved name"))
        .add_san(dns("unapproved.example"))
        .key_usage(KeyUsage::KEY_CERT_SIGN)
        .extended_key_usage([ExtendedKeyUsage::CodeSigning])
        .extra_extension("1.2.3.4", true, [5, 0])
        .unwrap();
    let subject_key = PrivateKey::generate_p256().unwrap();
    let request = request_profile.sign(&subject_key).unwrap();
    let (generated, generated_key) = request_profile
        .generate_and_sign(KeyAlgorithm::EcdsaP521)
        .unwrap();
    let approved = CertificateBuilder::tls_server(
        name("Approved name"),
        vec![dns("approved.example")],
        validity,
    );
    for (request, key) in [(request, subject_key), (generated, generated_key)] {
        #[cfg(feature = "pem")]
        assert_eq!(
            CertificateRequest::from_pem(&request.to_pem().unwrap()).unwrap(),
            request
        );
        let parsed = CertificateRequest::from_der(request.as_der()).unwrap();
        assert_eq!(parsed, request);
        let mut trailing = parsed.as_der().to_vec();
        trailing.push(0);
        assert_eq!(
            CertificateRequest::from_der(&trailing),
            Err(BuilderError::InvalidRequest)
        );
        let mut changed = parsed.as_der().to_vec();
        let start = changed
            .windows(b"Unapproved name".len())
            .position(|w| w == b"Unapproved name")
            .unwrap();
        changed[start] ^= 1; // Leave the encoding and signature intact; change signed request info.
        assert_eq!(
            CertificateRequest::from_der(&changed)
                .unwrap()
                .verify_signature(),
            Err(BuilderError::InvalidSignature),
        );
        let verified = parsed.verify_signature().unwrap();
        assert_eq!(verified.request(), &request);
        assert_eq!(verified.subject_der(), request.subject_der());
        assert_eq!(verified.subject().unwrap(), name("Unapproved name"));
        assert_eq!(verified.requested_sans(), [dns("unapproved.example")]);
        assert_eq!(
            verified.requested_key_usage(),
            Some(KeyUsage::KEY_CERT_SIGN)
        );
        assert_eq!(
            verified.requested_extended_key_usage(),
            [ExtendedKeyUsage::CodeSigning]
        );
        assert!(
            verified
                .requested_extensions()
                .iter()
                .any(|ext| ext.oid == "1.2.3.4" && ext.critical)
        );
        assert!(verified.public_key().same_key(&key.public_key()));
        let issued = ca.issue_request(&verified, &approved).unwrap();
        issued.verify_signature_with(&ca_public).unwrap();
        assert_eq!(issued.subject().unwrap(), name("Approved name"));
        assert_eq!(issued.subject_alt_names(), [dns("approved.example")]);
        assert_eq!(issued.key_usage(), Some(KeyUsage::DIGITAL_SIGNATURE));
        assert_eq!(issued.extended_key_usage(), [ExtendedKeyUsage::ServerAuth]);
        assert!(issued.extensions().iter().all(|ext| ext.oid != "1.2.3.4"));
        assert_eq!(
            issued.subject_public_key_info_der(),
            key.public_key().as_spki_der()
        );
        assert_eq!(verified.into_request().into_der(), request.into_der());
    }
}

fn inspection_issuer() -> Issuer {
    let (root, _) = root(None);
    let mid_key = PrivateKey::generate_p384().unwrap();
    let mid = root
        .issue_at(
            &CertificateBuilder::intermediate_ca(name("Intermediate"), window(), Some(0)),
            &mid_key.public_key(),
            NOW,
        )
        .unwrap();
    #[cfg(feature = "pem")]
    assert_eq!(
        Issuer::from_pem(&mid.to_pem().unwrap(), &mid_key.to_pkcs8_pem().unwrap())
            .unwrap()
            .certificate(),
        &mid
    );
    Issuer::new(mid, mid_key).unwrap()
}

#[test]
fn certificate_inspection_round_trips_typed_and_raw_fields() {
    let mid = inspection_issuer();
    assert_eq!(mid.path_len_constraint(), Some(0));
    let subject = DistinguishedName::parse(r"CN=One\, Two, O=Example, C=US, DC=example").unwrap();
    let key = PrivateKey::generate_ed25519().unwrap().public_key();
    let sans = vec![
        dns("*.example.test"),
        email("alice@example.test"),
        SubjectAltName::Ip("127.0.0.1".parse::<IpAddr>().unwrap()),
        SubjectAltName::Ip("2001:db8::1".parse().unwrap()),
        SubjectAltName::Uri("https://[2001:db8::2]:8080/path%20component?a=b#c".into()),
        SubjectAltName::UserPrincipalName("álîçé@example.test".into()),
    ];
    let serial = SerialNumber::from_be_bytes(&[0, 0, 0xff, 0x42]).unwrap();
    let aia = AccessDescription {
        method_oid: "1.2.3.45".into(),
        location_uri: "ldap://pki.example/cert".into(),
    };
    let crl = ["https://pki.example/one.crl", "http://pki.example/two.crl"];
    let eku = [
        ExtendedKeyUsage::ServerAuth,
        ExtendedKeyUsage::Oid("1.2.3.45".into()),
    ];
    let builder = CertificateBuilder::tls_server(subject.clone(), sans.clone(), window())
        .serial(serial.clone())
        .extended_key_usage(eku.clone())
        .authority_info_access([aia.clone()])
        .add_aia_ocsp("http://pki.example/ocsp")
        .add_aia_ca_issuers("http://pki.example/issuer.cer")
        .crl_distribution_points([crl[0]])
        .add_crl_distribution_point(crl[1])
        .certificate_policies(["1.2.3.6", "2.999.10"])
        .extra_extension("1.2.3.101", false, [5, 0])
        .unwrap()
        .extra_extension("1.2.3.100", false, [5, 0])
        .unwrap()
        .extra_extension("1.2.3.100", true, [4, 1, 42])
        .unwrap();
    let issued = mid.issue_at(&builder, &key, NOW).unwrap();
    let leaf = Certificate::from_der(issued.as_der()).unwrap();
    assert_eq!(issued, leaf);
    assert_eq!(leaf.version(), 3);
    assert_eq!(leaf.serial_number(), serial);
    assert_eq!(leaf.signature_algorithm_oid(), "1.2.840.10045.4.3.3");
    assert_eq!(leaf.subject().unwrap(), subject);
    assert_eq!(leaf.issuer().unwrap(), name("Intermediate"));
    assert_eq!(leaf.issuer_der(), mid.certificate().subject_der());
    assert_eq!(leaf.validity(), window());
    assert_eq!(leaf.public_key().unwrap(), key);
    assert_eq!(
        leaf.basic_constraints(),
        Some(BasicConstraints {
            is_ca: false,
            path_len: None,
            critical: false
        })
    );
    assert_eq!(leaf.key_usage(), Some(KeyUsage::DIGITAL_SIGNATURE));
    assert_eq!(leaf.extended_key_usage(), eku);
    assert_eq!(leaf.subject_alt_names(), sans);
    assert_eq!(
        leaf.subject_key_identifier(),
        Some(key.key_identifier().to_vec())
    );
    assert_eq!(
        leaf.authority_key_identifier(),
        mid.certificate().subject_key_identifier()
    );
    let access = leaf.authority_info_access();
    assert_eq!(access[0], aia);
    assert_eq!(access[1].location_uri, "http://pki.example/ocsp");
    assert_eq!(access[2].location_uri, "http://pki.example/issuer.cer");
    assert_eq!(leaf.crl_distribution_points(), crl);
    let extensions = leaf.extensions();
    assert_eq!(
        &extensions[extensions.len() - 2..],
        [
            ParsedExtension {
                oid: "1.2.3.100".into(),
                critical: true,
                value_der: vec![4, 1, 42]
            },
            ParsedExtension {
                oid: "1.2.3.101".into(),
                critical: false,
                value_der: vec![5, 0]
            },
        ]
    );
    assert!(extensions.iter().any(|ext| ext.oid == "2.5.29.32"));
    leaf.verify_signature_with(&mid.public_key()).unwrap();
    assert_eq!(issued.into_der(), leaf.into_der());
}

#[test]
fn leaf_first_bundle_preserves_order_without_validating_a_path() {
    let key = PrivateKey::generate_ed25519().unwrap();
    let cert = |cn| {
        CertificateBuilder::new(name(cn), window())
            .self_sign(&key)
            .unwrap()
    };
    let leaf = cert("leaf");
    // The other entries aren't issuers: this tests transport, not trust.
    let bundle = CertificateChain::new(vec![leaf.clone(), cert("middle"), cert("end")]).unwrap();

    assert_eq!(bundle.len(), 3);
    assert!(!bundle.is_empty());
    assert_eq!(bundle.leaf(), &leaf);
    assert_eq!(bundle.after_leaf(), &bundle.as_slice()[1..]);
    #[cfg(feature = "pem")]
    {
        let pem = bundle.to_pem().unwrap();
        assert!(Certificate::from_pem(&pem).is_err());
        assert_eq!(CertificateChain::from_pem(&pem).unwrap(), bundle);
    }
    assert_eq!(bundle.into_vec()[0], leaf);
    assert_eq!(
        CertificateChain::new(Vec::new()),
        Err(BuilderError::EmptyChain)
    );
}

#[test]
fn only_issued_leaves_can_have_an_empty_subject_with_critical_san() {
    let (issuer, public) = root(None);
    let key = PrivateKey::generate_ed25519().unwrap();
    let profile = CertificateBuilder::empty_subject(window()).san([dns("only-san.example")]);
    let cert = issuer.issue_at(&profile, &key.public_key(), NOW).unwrap();
    assert!(cert.subject().unwrap().is_empty());
    assert_eq!(cert.subject_der(), [0x30, 0]);
    assert!(
        cert.extensions()
            .iter()
            .any(|ext| ext.oid == "2.5.29.17" && ext.critical)
    );
    cert.verify_signature_with(&public).unwrap();
    assert_eq!(profile.self_sign(&key), Err(BuilderError::MissingSubject)); // Issuer DN cannot be empty.
    assert_eq!(
        issuer.issue_at(
            &CertificateBuilder::empty_subject(window()),
            &key.public_key(),
            NOW
        ),
        Err(BuilderError::MissingSubject),
    );
    assert_eq!(
        issuer.issue_at(
            &CertificateBuilder::root_ca(DistinguishedName::new(), window())
                .san([dns("not-a-ca.example")]),
            &key.public_key(),
            NOW
        ),
        Err(BuilderError::MissingSubject),
    );
    assert_eq!(
        RequestBuilder::empty_subject().sign(&key),
        Err(BuilderError::MissingSubject)
    );
    let request = RequestBuilder::empty_subject()
        .san([dns("only-san.example")])
        .sign(&key)
        .unwrap()
        .verify_signature()
        .unwrap();
    assert!(request.subject().unwrap().is_empty());
    assert!(
        issuer
            .issue_request_at(&request, &profile, NOW)
            .unwrap()
            .subject()
            .unwrap()
            .is_empty()
    );
}

#[test]
fn checked_validity_and_serial_boundaries() {
    let interval = Validity::new(
        datetime!(2025-01-01 01:00:00.900 +01:00),
        datetime!(2025-01-01 0:00:01.900 UTC),
    )
    .unwrap();
    assert_eq!(interval.not_before(), START);
    assert_eq!(interval.not_after(), START + Duration::seconds(1));
    assert!(interval.contains(interval.not_before()));
    assert!(interval.contains(interval.not_after()));
    assert!(!interval.contains(interval.not_after() + Duration::nanoseconds(1)));
    assert_eq!(
        Validity::new(START, START + Duration::nanoseconds(999)),
        Err(BuilderError::EndNotAfterStart)
    );
    assert_eq!(
        Validity::new(END, START),
        Err(BuilderError::EndNotAfterStart)
    );
    assert_eq!(
        Validity::new(START, PlainDateTime::MAX.assume_offset(offset!(-1))),
        Err(BuilderError::InvalidValidity)
    );
    assert_eq!(
        Validity::new(PlainDateTime::MIN.assume_offset(offset!(+1)), END),
        Err(BuilderError::InvalidValidity)
    );
    assert_eq!(
        Validity::from_start_and_duration(PlainDateTime::MAX.assume_utc(), Duration::days(1)),
        Err(BuilderError::InvalidValidity)
    );
    assert_eq!(
        Validity::from_now(Duration::MAX),
        Err(BuilderError::InvalidValidity)
    );
    let time_key = PrivateKey::generate_ed25519().unwrap();
    let crossing = Validity::new(
        datetime!(2049-12-31 23:59:59 UTC),
        datetime!(2050-01-01 0:00 UTC),
    )
    .unwrap();
    let cert = CertificateBuilder::new(name("Time encoding"), crossing)
        .self_sign(&time_key)
        .unwrap();
    assert_eq!(cert.validity(), crossing);
    assert!(cert.as_der().windows(15).any(|w| w == b"20500101000000Z"));
    assert!(cert.as_der().windows(13).any(|w| w == b"491231235959Z"));

    assert_eq!(SerialNumber::from_u64(0), Err(BuilderError::InvalidSerial));
    assert_eq!(
        SerialNumber::from_be_bytes(&[0; 20]),
        Err(BuilderError::InvalidSerial)
    );
    assert_eq!(
        SerialNumber::from_be_bytes(&[0x80; 20]),
        Err(BuilderError::InvalidSerial)
    );
    assert_eq!(
        SerialNumber::from_be_bytes(&[0x7f; 21]),
        Err(BuilderError::InvalidSerial)
    );
    assert_eq!(
        SerialNumber::from_be_bytes(&[0x80; 19])
            .unwrap()
            .as_be_bytes(),
        &[0x80; 19]
    );
    assert_eq!(
        SerialNumber::from_be_bytes(&[0x7f; 20])
            .unwrap()
            .as_be_bytes(),
        &[0x7f; 20]
    );
    assert_eq!(
        SerialNumber::from_u64(u64::MAX).unwrap().as_be_bytes(),
        &[0xff; 8]
    );
    for _ in 0..8 {
        let serial = SerialNumber::random().unwrap();
        assert!(serial.as_be_bytes().iter().any(|&b| b != 0));
        assert!(serial.as_be_bytes().len() < 16 || serial.as_be_bytes()[0] < 0x80);
    }
}

#[test]
fn issuer_enforces_clock_window_path_budget_and_matching_key() {
    let (issuer, public) = root(Some(1));
    let unlimited = CertificateBuilder::intermediate_ca(name("Child"), window(), None);
    let too_deep = CertificateBuilder::intermediate_ca(name("Child"), window(), Some(1));
    let allowed = CertificateBuilder::intermediate_ca(name("Child"), window(), Some(0));
    let key = PrivateKey::generate_ed25519().unwrap();
    for profile in [&unlimited, &too_deep] {
        assert_eq!(
            issuer.issue_at(profile, &key.public_key(), NOW),
            Err(BuilderError::PathLenExceeded)
        );
    }
    let child = issuer.issue_at(&allowed, &key.public_key(), END).unwrap();
    child.verify_signature_with(&public).unwrap();
    assert_eq!(
        Issuer::new(child.clone(), PrivateKey::generate_ed25519().unwrap()).unwrap_err(),
        BuilderError::KeyMismatch
    );
    let child = Issuer::new(child, key).unwrap();
    assert_eq!(
        child.issue_at(&allowed, &public, NOW),
        Err(BuilderError::PathLenExceeded)
    );
    assert_eq!(
        issuer.issue_at(&allowed, &public, END + Duration::nanoseconds(1)),
        Err(BuilderError::IssuerExpired)
    );
    assert_eq!(
        issuer.issue_at(&allowed, &public, START - Duration::seconds(1)),
        Err(BuilderError::IssuerExpired)
    );
    let outside = Validity::new(START, END + Duration::days(1)).unwrap();
    let exceeds = CertificateBuilder::new(name("Past issuer"), outside);
    assert_eq!(
        issuer.issue_at(&exceeds, &public, NOW),
        Err(BuilderError::ValidityExceedsIssuer)
    );

    let historic = Validity::new(
        datetime!(2000-01-01 0:00 UTC),
        datetime!(2001-01-01 0:00 UTC),
    )
    .unwrap();
    let key = PrivateKey::generate_ed25519().unwrap();
    let old = CertificateBuilder::root_ca(name("Old CA"), historic)
        .self_sign(&key)
        .unwrap();
    let old = Issuer::new(old, key).unwrap();
    assert_eq!(
        old.issue(
            &CertificateBuilder::new(name("Historical leaf"), historic),
            &public
        ),
        Err(BuilderError::IssuerExpired)
    );
}

#[test]
fn rejects_contradictory_constraints_and_key_usages() {
    let key = PrivateKey::generate_ed25519().unwrap();
    for usage in [
        KeyUsage::KEY_CERT_SIGN,
        KeyUsage::ENCIPHER_ONLY,
        KeyUsage::DECIPHER_ONLY,
        KeyUsage::KEY_ENCIPHERMENT,
        KeyUsage::DATA_ENCIPHERMENT,
        KeyUsage::KEY_AGREEMENT,
    ] {
        assert_eq!(
            CertificateBuilder::new(name("Leaf"), window())
                .key_usage(usage)
                .self_sign(&key),
            Err(BuilderError::InvalidKeyUsage)
        );
    }
    assert_eq!(
        CertificateBuilder::new(name("CA"), window())
            .ca_with_path_len(None)
            .self_sign(&key),
        Err(BuilderError::InvalidKeyUsage)
    );
    assert_eq!(
        CertificateBuilder::root_ca(name("CA"), window())
            .basic_constraints(BasicConstraints {
                is_ca: true,
                path_len: None,
                critical: false
            })
            .self_sign(&key),
        Err(BuilderError::InvalidBasicConstraints),
    );
    assert_eq!(
        CertificateBuilder::new(name("Leaf"), window())
            .basic_constraints(BasicConstraints {
                is_ca: false,
                path_len: Some(0),
                critical: true
            })
            .self_sign(&key),
        Err(BuilderError::PathLenWithoutCa),
    );
    let leaf = CertificateBuilder::new(name("Leaf"), window())
        .self_sign(&key)
        .unwrap();
    assert_eq!(
        Issuer::new(leaf, key).unwrap_err(),
        BuilderError::IssuerNotCa
    );
}

#[test]
fn rejects_reserved_or_noncanonical_oids_and_malformed_extension_values() {
    let leaf = || CertificateBuilder::new(name("Leaf"), window());
    let key = PrivateKey::generate_ed25519().unwrap();
    for oid in [
        "2.5.29.19",
        "2.5.29.15",
        "2.5.29.37",
        "2.5.29.17",
        "2.5.29.14",
        "2.5.29.35",
        "1.3.6.1.5.5.7.1.1",
        "2.5.29.32",
        "2.5.29.31",
    ] {
        assert_eq!(
            leaf().extra_extension(oid, true, [5, 0]).unwrap_err(),
            BuilderError::ReservedExtensionOid
        );
    }
    for oid in ["2.5.29.019", "2.05.29.19", "1.2.+3", "1.2.٣", "1.02.3.4"] {
        assert_eq!(
            leaf().extra_extension(oid, true, [5, 0]).unwrap_err(),
            BuilderError::InvalidOid
        );
        assert_eq!(
            leaf().certificate_policies([oid]).self_sign(&key),
            Err(BuilderError::InvalidOid)
        );
        assert_eq!(
            leaf()
                .extended_key_usage([ExtendedKeyUsage::Oid(oid.into())])
                .self_sign(&key),
            Err(BuilderError::InvalidOid)
        );
        let aia = AccessDescription {
            method_oid: oid.into(),
            location_uri: "https://pki.example".into(),
        };
        assert_eq!(
            leaf().authority_info_access([aia]).self_sign(&key),
            Err(BuilderError::InvalidOid)
        );
    }
    assert_eq!(
        leaf()
            .extra_extension("1.2.3.4", true, [5, 0, 5, 0])
            .unwrap_err(),
        BuilderError::InvalidExtension
    );
    assert_eq!(
        RequestBuilder::new(name("Request"))
            .extra_extension("2.5.29.019", true, [5, 0])
            .unwrap_err(),
        BuilderError::InvalidOid
    );
    assert_eq!(
        leaf()
            .certificate_policies(["1.2.3.4", "1.2.3.4"])
            .self_sign(&key),
        Err(BuilderError::InvalidOid)
    );
}

#[test]
fn validates_san_aia_and_crl_locations_before_signing() {
    let key = PrivateKey::generate_ed25519().unwrap();
    let leaf = || CertificateBuilder::new(name("Leaf"), window());
    for host in [
        "",
        "a..test",
        "a.test.",
        "-a.test",
        "a-.test",
        "a t.test",
        "*.test",
        "x.*.test",
        "a\0.test",
        "a\u{7f}.test",
        "ä.test",
        &"a".repeat(64),
    ] {
        assert_eq!(
            leaf().add_san(dns(host)).self_sign(&key),
            Err(BuilderError::InvalidSan),
            "{host:?}"
        );
    }
    for mailbox in [
        "@example.test",
        "a@@example.test",
        "a b@example.test",
        "a@example..test",
        "a@*.example.test",
        "a\t@example.test",
        "a\0@example.test",
        ".alice@example.test",
        "alice.@example.test",
        "a..b@example.test",
        "\"alice\"@example.test",
    ] {
        assert_eq!(
            leaf().add_san(email(mailbox)).self_sign(&key),
            Err(BuilderError::InvalidSan),
            "{mailbox:?}"
        );
    }
    for uri in [
        "relative",
        "urn:",
        "https://",
        "https:///path",
        "://host.test",
        "1http://host.test",
        "https://host.test/has space",
        "https://host.test/a\n",
        "https://host.test/\u{7f}",
        "https://host.test/\0",
        "https://host.test/%zz",
        "https://host.test:xyz/a",
        "https://[not-a-literal]/",
        "https://[v1.abc]/",
        "https://a_b.test/a",
        "https://192.0.2.999/a",
        "https://exa%6dple.test/a",
        "https://host.test/a#b#c",
    ] {
        assert_eq!(
            leaf()
                .add_san(SubjectAltName::Uri(uri.into()))
                .self_sign(&key),
            Err(BuilderError::InvalidSan),
            "{uri:?}"
        );
        assert_eq!(
            leaf().add_aia_ocsp(uri).self_sign(&key),
            Err(BuilderError::InvalidAuthorityInfoAccess),
            "{uri:?}"
        );
        assert_eq!(
            leaf().add_crl_distribution_point(uri).self_sign(&key),
            Err(BuilderError::InvalidCrlDistributionPoint),
            "{uri:?}"
        );
    }
    for upn in [
        "no-at",
        "a\0@example.test",
        "a\u{85}@example.test",
        "@example.test",
        "a@",
        "a@realm..test",
        "a b@example.test",
        "a@*.example.test",
    ] {
        let name = SubjectAltName::UserPrincipalName(upn.into());
        assert_eq!(
            RequestBuilder::empty_subject().add_san(name).sign(&key),
            Err(BuilderError::InvalidSan)
        );
    }
}

#[test]
fn supports_absolute_uri_sans_but_requires_a_retrieval_scheme_for_aia_and_crls() {
    let key = PrivateKey::generate_ed25519().unwrap();
    let leaf = || CertificateBuilder::new(name("Leaf"), window());
    let valid_sans = [
        "urn:uuid:550e8400-e29b-41d4-a716-446655440000",
        "https://example.com/id",
        "spiffe://example.org/workload",
        "custom:/path?q",
        "https://192.0.2.1/a",
        "https://[2001:db8::1]:443/a",
    ]
    .map(|uri| SubjectAltName::Uri(uri.into()));
    let cert = leaf()
        .san(valid_sans.clone())
        .add_san(email("alice.ops+test@example.test"))
        .add_san(SubjectAltName::UserPrincipalName(
            "älice@example.test".into(),
        ))
        .add_aia_ca_issuers("LDAP://directory.example/ca")
        .add_crl_distribution_point("https://pki.example/crl")
        .self_sign(&key)
        .unwrap();
    assert!(cert.subject_alt_names().starts_with(&valid_sans));

    for non_retrieval in [
        "urn:oid:1.2.3",
        "spiffe://example.org/workload",
        "https:/cert",
    ] {
        assert_eq!(
            leaf().add_aia_ocsp(non_retrieval).self_sign(&key),
            Err(BuilderError::InvalidAuthorityInfoAccess)
        );
        assert_eq!(
            leaf()
                .add_crl_distribution_point(non_retrieval)
                .self_sign(&key),
            Err(BuilderError::InvalidCrlDistributionPoint)
        );
    }
}

#[test]
fn restricts_key_usage_by_subject_key_family_for_certificates_and_csrs() {
    for (key, allowed, refused) in [
        (
            PrivateKey::generate_rsa(2048).unwrap(),
            KeyUsage::KEY_ENCIPHERMENT,
            KeyUsage::KEY_AGREEMENT,
        ),
        (
            PrivateKey::generate_p256().unwrap(),
            KeyUsage::KEY_AGREEMENT,
            KeyUsage::KEY_ENCIPHERMENT,
        ),
        (
            PrivateKey::generate_ed25519().unwrap(),
            KeyUsage::DIGITAL_SIGNATURE,
            KeyUsage::DATA_ENCIPHERMENT,
        ),
    ] {
        let profile = || CertificateBuilder::new(name("Usage"), window());
        let request = || RequestBuilder::new(name("Usage"));
        assert_eq!(
            profile()
                .key_usage(allowed)
                .self_sign(&key)
                .unwrap()
                .key_usage(),
            Some(allowed)
        );
        assert!(request().key_usage(allowed).sign(&key).is_ok());
        assert_eq!(
            profile().key_usage(refused).self_sign(&key),
            Err(BuilderError::InvalidKeyUsage)
        );
        assert_eq!(
            request().key_usage(refused).sign(&key),
            Err(BuilderError::InvalidKeyUsage)
        );
    }
}

#[test]
fn timestamping_is_critical_and_exclusive() {
    let key = PrivateKey::generate_ed25519().unwrap();
    let profile = || CertificateBuilder::timestamping(name("Timestamping"), window());
    let cert = profile().self_sign(&key).unwrap();
    assert_eq!(cert.extended_key_usage(), [ExtendedKeyUsage::TimeStamping]);
    assert!(
        cert.extensions()
            .iter()
            .any(|ext| { ext.oid == neotales_x509::EXTENDED_KEY_USAGE && ext.critical })
    );
    for timestamping in [
        ExtendedKeyUsage::TimeStamping,
        ExtendedKeyUsage::Oid(neotales_x509::oids::TIME_STAMPING.into()),
    ] {
        assert_eq!(
            profile()
                .extended_key_usage([timestamping, ExtendedKeyUsage::ServerAuth])
                .self_sign(&key),
            Err(BuilderError::InvalidExtendedKeyUsage)
        );
    }
}

#[test]
fn builders_refuse_excessive_objects_and_encoded_output_before_signing() {
    let key = PrivateKey::generate_ed25519().unwrap();
    let leaf = || CertificateBuilder::new(name("Budget"), window());
    let request = || RequestBuilder::new(name("Budget"));
    let many_sans = vec![dns("leaf.example"); 257];
    assert!(request().san(many_sans[..256].to_vec()).sign(&key).is_ok());
    assert_eq!(
        request().san(many_sans.clone()).sign(&key),
        Err(BuilderError::LimitExceeded)
    );
    assert_eq!(
        leaf().san(many_sans).self_sign(&key),
        Err(BuilderError::LimitExceeded)
    );
    let ekus = (0..65)
        .map(|n| ExtendedKeyUsage::Oid(format!("1.2.3.{n}")))
        .collect::<Vec<_>>();
    assert_eq!(
        request().extended_key_usage(ekus).sign(&key),
        Err(BuilderError::LimitExceeded)
    );
    let many_rdns = (0..65).fold(DistinguishedName::new(), |dn, _| dn.common_name("RDN"));
    assert_eq!(
        CertificateBuilder::new(many_rdns, window()).self_sign(&key),
        Err(BuilderError::LimitExceeded)
    );
    let policies = (0..65).map(|n| format!("1.2.3.{n}"));
    assert_eq!(
        leaf().certificate_policies(policies).self_sign(&key),
        Err(BuilderError::LimitExceeded)
    );
    let uri = "https://pki.example/crl";
    assert_eq!(
        leaf()
            .crl_distribution_points(std::iter::repeat_n(uri, 65))
            .self_sign(&key),
        Err(BuilderError::LimitExceeded)
    );
    let too_much_aia = (0..65).fold(leaf(), |profile, _| profile.add_aia_ocsp(uri));
    assert_eq!(
        too_much_aia.self_sign(&key),
        Err(BuilderError::LimitExceeded)
    );
    let many_extensions = (0..127).fold(leaf(), |profile, n| {
        profile
            .extra_extension(format!("1.2.3.{n}"), false, [5, 0])
            .unwrap()
    });
    assert_eq!(
        many_extensions.self_sign(&key),
        Err(BuilderError::LimitExceeded)
    );

    // The raw inputs fit, but the encoded document with a signature cannot.
    // A mismatched signature scheme would otherwise fail inside the signer.
    let huge = format!("urn:example:{}", "x".repeat(1024 * 1024 - 160));
    let san = SubjectAltName::Uri(huge);
    assert_eq!(
        request()
            .add_san(san.clone())
            .signature_scheme(SignatureScheme::EcdsaSha256)
            .sign(&key),
        Err(BuilderError::LimitExceeded)
    );
    assert_eq!(
        leaf()
            .add_san(san)
            .signature_scheme(SignatureScheme::EcdsaSha256)
            .self_sign(&key),
        Err(BuilderError::LimitExceeded)
    );
}

#[test]
fn key_errors_are_immediate_and_debug_is_redacted() {
    fn check_wipes_on_drop(_: &impl ZeroizeOnDrop) {}
    let key = PrivateKey::generate_ed25519().unwrap();
    check_wipes_on_drop(&key);
    assert_eq!(format!("{key:?}"), "PrivateKey([REDACTED])");
    for size in [1024, 2047, 2049, 16_385, usize::MAX] {
        assert_eq!(
            PrivateKey::generate_rsa(size).unwrap_err(),
            BuilderError::RsaKeySizeRefused
        );
    }
    let mut encoded = key.to_pkcs8_der().unwrap();
    encoded.push(0);
    assert_eq!(
        PrivateKey::from_pkcs8_der(&encoded).unwrap_err(),
        BuilderError::InvalidKey
    );
    #[cfg(feature = "pem")]
    assert!(
        PrivateKey::from_pkcs8_pem(&pem::encode_zeroizing("RSA PRIVATE KEY", &encoded).unwrap())
            .is_err()
    );
    let mut spki = key.public_key().as_spki_der().to_vec();
    spki.push(0);
    assert_eq!(
        PublicKey::from_spki_der(&spki),
        Err(BuilderError::InvalidKey)
    );
    for scheme in [SignatureScheme::EcdsaSha512, SignatureScheme::RsaPssSha256] {
        assert_eq!(
            RequestBuilder::new(name("Request"))
                .signature_scheme(scheme)
                .sign(&key),
            Err(BuilderError::UnsupportedAlgorithm)
        );
    }
    assert_eq!(
        key.public_key()
            .verify_signature(SignatureScheme::Ed25519, b"message", &[0; 64]),
        Err(BuilderError::InvalidSignature)
    );
}
