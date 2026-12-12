//! Integration tests for [`neotales_x509::CertificateBuilder`].
#![allow(missing_docs)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ed25519_dalek::{Signature as EdSignature, Verifier as _, VerifyingKey as EdVerifyingKey};
use neotales_x509::{
    BuilderError, CertificateBuilder, DistinguishedName, ExtendedKeyUsage, IssuerMaterial,
    KeyUsage, RsaPadding, SigningHash, SubjectAltName, pem,
};
use p256::ecdsa::{
    DerSignature as P256DerSignature, VerifyingKey as P256VerifyingKey,
    signature::hazmat::PrehashVerifier as _,
};
use rsa::pkcs8::DecodePublicKey as _;
use sha2::{Digest, Sha256, Sha384, Sha512};
use time::{Duration, OffsetDateTime};
use x509_parser::extensions::ParsedExtension;
use x509_parser::prelude::{FromDer as _, X509Certificate};

fn name(input: &str) -> DistinguishedName {
    DistinguishedName::parse(input).unwrap()
}

fn find_ski(cert: &X509Certificate<'_>) -> Option<Vec<u8>> {
    cert.extensions()
        .iter()
        .find_map(|ext| match ext.parsed_extension() {
            ParsedExtension::SubjectKeyIdentifier(id) => Some(id.0.to_vec()),
            _ => None,
        })
}

fn find_aki(cert: &X509Certificate<'_>) -> Option<Vec<u8>> {
    cert.extensions()
        .iter()
        .find_map(|ext| match ext.parsed_extension() {
            ParsedExtension::AuthorityKeyIdentifier(aki) => {
                aki.key_identifier.as_ref().map(|k| k.0.to_vec())
            }
            _ => None,
        })
}

fn verify_cert_sig_with_issuer(child_der: &[u8], issuer_der: &[u8]) {
    let (_, child) = X509Certificate::from_der(child_der).expect("parse child cert");
    let (_, issuer) = X509Certificate::from_der(issuer_der).expect("parse issuer cert");
    let tbs = child.tbs_certificate.as_ref();
    let sig = child.signature_value.as_ref();
    let alg = child.signature_algorithm.algorithm.to_id_string();
    verify_signature_by_oid(issuer.public_key().raw, &alg, tbs, sig);
}

fn verify_signature_by_oid(spki_der: &[u8], alg_oid: &str, tbs: &[u8], sig: &[u8]) {
    let (_, spki) =
        x509_parser::x509::SubjectPublicKeyInfo::from_der(spki_der).expect("parse spki");
    match alg_oid {
        "1.3.101.112" => {
            let key_bytes: [u8; 32] = spki
                .subject_public_key
                .as_ref()
                .try_into()
                .expect("ed25519 pk len");
            let vk = EdVerifyingKey::from_bytes(&key_bytes).expect("ed25519 vk");
            let ed_sig = EdSignature::from_slice(sig).expect("ed25519 sig");
            vk.verify(tbs, &ed_sig).expect("ed25519 verify");
        }
        "1.2.840.10045.4.3.2" => {
            let vk = P256VerifyingKey::from_sec1_bytes(spki.subject_public_key.as_ref())
                .expect("p256 vk");
            let der_sig = P256DerSignature::from_bytes(sig).expect("p256 sig");
            vk.verify_prehash(&Sha256::digest(tbs), &der_sig)
                .expect("p256 sha256 verify");
        }
        "1.2.840.10045.4.3.3" => {
            let vk = p384::ecdsa::VerifyingKey::from_sec1_bytes(spki.subject_public_key.as_ref())
                .expect("p384 vk");
            let der_sig = p384::ecdsa::DerSignature::from_bytes(sig).expect("p384 sig");
            p384::ecdsa::signature::hazmat::PrehashVerifier::verify_prehash(
                &vk,
                &Sha384::digest(tbs),
                &der_sig,
            )
            .expect("p384 sha384 verify");
        }
        "1.2.840.10045.4.3.4" => {
            let vk = p521::ecdsa::VerifyingKey::from_sec1_bytes(spki.subject_public_key.as_ref())
                .expect("p521 vk");
            let der_sig = p521::ecdsa::DerSignature::from_bytes(sig).expect("p521 sig");
            p521::ecdsa::signature::hazmat::PrehashVerifier::verify_prehash(
                &vk,
                &Sha512::digest(tbs),
                &der_sig,
            )
            .expect("p521 sha512 verify");
        }
        "1.2.840.113549.1.1.11" => {
            let pk = rsa::PublicKey::from_public_key_der(spki_der).expect("rsa pk");
            let vk = rsa::pkcs1v15::VerifyingKey::<Sha256>::new(pk);
            let s = rsa::pkcs1v15::Signature::try_from(sig).expect("rsa sig");
            vk.verify(tbs, &s).expect("rsa pkcs1v15 sha256 verify");
        }
        "1.2.840.113549.1.1.10" => {
            let pk = rsa::PublicKey::from_public_key_der(spki_der).expect("rsa pk");
            let vk = rsa::pss::VerifyingKey::<Sha384>::new(pk);
            let s = rsa::pss::Signature::try_from(sig).expect("rsa pss sig");
            vk.verify(tbs, &s).expect("rsa pss sha384 verify");
        }
        other => panic!("unexpected signature OID in test: {other}"),
    }
}

#[test]
fn full_pki_chain_ca_intermediate_and_leafs_verify() {
    let now = OffsetDateTime::now_utc().replace_nanosecond(0).unwrap();
    let ca_end = now + Duration::days(3650);
    let mid_end = now + Duration::days(1825);
    let leaf_end = now + Duration::days(365);

    let ca = CertificateBuilder::new()
        .subject(name("CN=Example Root CA, O=Neotales, C=US"))
        .validity(now, ca_end)
        .ca(Some(1))
        .key_usage(KeyUsage::KEY_CERT_SIGN | KeyUsage::CRL_SIGN, true)
        .generate_ed25519()
        .unwrap()
        .build()
        .unwrap();

    verify_cert_sig_with_issuer(&ca.certificate.der, &ca.certificate.der);
    let (_, ca_parsed) = X509Certificate::from_der(&ca.certificate.der).unwrap();
    assert!(ca_parsed.basic_constraints().unwrap().unwrap().value.ca);
    assert_eq!(
        ca_parsed
            .basic_constraints()
            .unwrap()
            .unwrap()
            .value
            .path_len_constraint,
        Some(1)
    );
    // Root has SKI and no AKI.
    let ca_ski = find_ski(&ca_parsed).expect("root SKI present");
    assert!(find_aki(&ca_parsed).is_none());

    let intermediate = CertificateBuilder::new()
        .subject(name("CN=Example Intermediate, O=Neotales"))
        .validity(now, mid_end)
        .ca(Some(0))
        .key_usage(KeyUsage::KEY_CERT_SIGN | KeyUsage::CRL_SIGN, true)
        .generate_ecdsa_p256()
        .unwrap()
        .issuer(&ca)
        .unwrap()
        .build()
        .unwrap();

    verify_cert_sig_with_issuer(&intermediate.certificate.der, &ca.certificate.der);
    let (_, mid_parsed) = X509Certificate::from_der(&intermediate.certificate.der).unwrap();
    assert_eq!(mid_parsed.issuer(), ca_parsed.subject());
    assert_eq!(find_aki(&mid_parsed).expect("intermediate AKI"), ca_ski);
    let mid_subject_kid = find_ski(&mid_parsed).expect("intermediate SKI");

    // Server leaf (Ed25519 subject key, signed by P-256 intermediate)
    let server = CertificateBuilder::new()
        .subject(name("CN=app.example"))
        .validity(now, leaf_end)
        .key_usage(KeyUsage::DIGITAL_SIGNATURE, true)
        .extended_key_usage(&[ExtendedKeyUsage::ServerAuth], false)
        .san(&[
            SubjectAltName::Dns("app.example".into()),
            SubjectAltName::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            SubjectAltName::Ip(IpAddr::V6(Ipv6Addr::LOCALHOST)),
            SubjectAltName::Email("ops@app.example".into()),
            SubjectAltName::Uri("https://app.example/id".into()),
            SubjectAltName::UserPrincipalName("svc@app.example".into()),
        ])
        .authority_info_access(
            &["http://ocsp.example/responder"],
            &["http://ca.example/intermediate.crt"],
        )
        .certificate_policies(&["1.2.3.4.5"])
        .extra_extension("1.2.3.4.99", false, vec![0x04, 0x02, 0xaa, 0xbb])
        .generate_ed25519()
        .unwrap()
        .issuer(&intermediate)
        .unwrap()
        .build()
        .unwrap();

    verify_cert_sig_with_issuer(&server.certificate.der, &intermediate.certificate.der);
    let (_, srv_parsed) = X509Certificate::from_der(&server.certificate.der).unwrap();
    assert_eq!(find_aki(&srv_parsed).expect("leaf AKI"), mid_subject_kid);
    assert!(srv_parsed.subject_alternative_name().unwrap().is_some());
    assert!(
        srv_parsed
            .extended_key_usage()
            .unwrap()
            .unwrap()
            .value
            .server_auth
    );

    // Client leaf with P-384 and default end (inherits issuer's not_after)
    let client = CertificateBuilder::new()
        .subject(name("CN=client.example"))
        .not_before(now)
        .key_usage(KeyUsage::DIGITAL_SIGNATURE, true)
        .extended_key_usage(&[ExtendedKeyUsage::ClientAuth], false)
        .generate_ecdsa_p384()
        .unwrap()
        .issuer(&intermediate)
        .unwrap()
        .build()
        .unwrap();
    verify_cert_sig_with_issuer(&client.certificate.der, &intermediate.certificate.der);
    let (_, cli_parsed) = X509Certificate::from_der(&client.certificate.der).unwrap();
    assert_eq!(
        cli_parsed.validity().not_after.timestamp(),
        mid_end.unix_timestamp()
    );
}

#[test]
fn p384_intermediate_and_p521_code_signing_leaf_verify() {
    let now = OffsetDateTime::now_utc().replace_nanosecond(0).unwrap();
    let ca_end = now + Duration::days(3650);
    let mid_end = now + Duration::days(1825);
    let leaf_end = now + Duration::days(365);

    let ca = CertificateBuilder::new()
        .subject(name("CN=P384 Root"))
        .validity(now, ca_end)
        .ca(Some(1))
        .key_usage(KeyUsage::KEY_CERT_SIGN | KeyUsage::CRL_SIGN, true)
        .signing_hash(SigningHash::Sha384)
        .generate_ecdsa_p384()
        .unwrap()
        .build()
        .unwrap();

    // Code signing leaf with P-521 signed by P-384 intermediate CA using SHA-384
    let mid_p384 = CertificateBuilder::new()
        .subject(name("CN=P384 Intermediate"))
        .validity(now, mid_end)
        .ca(Some(0))
        .signing_hash(SigningHash::Sha384)
        .generate_ecdsa_p384()
        .unwrap()
        .issuer(&ca)
        .unwrap()
        .build()
        .unwrap();
    verify_cert_sig_with_issuer(&mid_p384.certificate.der, &ca.certificate.der);

    let code_signer = CertificateBuilder::new()
        .subject(name("CN=Code Signer"))
        .validity(now, leaf_end)
        .key_usage(
            KeyUsage::DIGITAL_SIGNATURE | KeyUsage::CONTENT_COMMITMENT,
            true,
        )
        .extended_key_usage(&[ExtendedKeyUsage::CodeSigning], false)
        .signing_hash(SigningHash::Sha384)
        .generate_ecdsa_p521()
        .unwrap()
        .issuer(&mid_p384)
        .unwrap()
        .build()
        .unwrap();
    verify_cert_sig_with_issuer(&code_signer.certificate.der, &mid_p384.certificate.der);
}

#[test]
fn rsa_2048_pkcs1_and_pss_and_csr_and_issuer_material() {
    let rsa_ca = CertificateBuilder::new()
        .subject(name("CN=RSA CA"))
        .ca(None)
        .key_usage(KeyUsage::KEY_CERT_SIGN, true)
        .rsa_padding(RsaPadding::Pss)
        .signing_hash(SigningHash::Sha384)
        .generate_rsa(2048)
        .unwrap()
        .build()
        .unwrap();

    verify_cert_sig_with_issuer(&rsa_ca.certificate.der, &rsa_ca.certificate.der);

    let issuer_material =
        IssuerMaterial::from_pem(&rsa_ca.certificate.pem, &rsa_ca.private_key.pem).unwrap();
    let leaf = CertificateBuilder::new()
        .subject(name("CN=rsa-leaf.example"))
        .serial(42_u64)
        .rsa_padding(RsaPadding::Pss)
        .signing_hash(SigningHash::Sha384)
        .generate_ed25519()
        .unwrap()
        .issuer(&issuer_material)
        .unwrap()
        .build()
        .unwrap();
    verify_cert_sig_with_issuer(&leaf.certificate.der, &rsa_ca.certificate.der);
    let (_, leaf_parsed) = X509Certificate::from_der(&leaf.certificate.der).unwrap();
    assert_eq!(leaf_parsed.raw_serial(), &[42]);

    // PKCS#10 CSR test (PEM label CERTIFICATE REQUEST, no private key, verified signature)
    let csr = CertificateBuilder::new()
        .san(&[SubjectAltName::Dns("csr.example".into())])
        .extended_key_usage(&[ExtendedKeyUsage::ServerAuth], false)
        .generate_ecdsa_p256()
        .unwrap()
        .subject(name("CN=csr.example"))
        .build_request()
        .unwrap();
    let csr_der = pem::decode_der(&csr.pem, "CERTIFICATE REQUEST").unwrap();
    assert_eq!(csr_der, csr.der);
    assert!(!csr.pem.contains("PRIVATE KEY"));
    let (_, parsed_csr) =
        x509_parser::certification_request::X509CertificationRequest::from_der(&csr.der).unwrap();
    verify_signature_by_oid(
        parsed_csr.certification_request_info.subject_pki.raw,
        &parsed_csr.signature_algorithm.algorithm.to_id_string(),
        parsed_csr.certification_request_info.raw,
        parsed_csr.signature_value.as_ref(),
    );
}

#[test]
fn setters_replace_and_clear_and_private_key_debug_is_redacted() {
    let cert = CertificateBuilder::new()
        .subject(name("CN=First"))
        .subject(name("CN=Second"))
        .san(&[SubjectAltName::Dns("old.example".into())])
        .san(&[])
        .extended_key_usage(&[ExtendedKeyUsage::ServerAuth], true)
        .extended_key_usage(&[], false)
        .extra_extension("1.2.3.99.1", false, vec![0x05, 0x00])
        .extra_extension("1.2.3.99.1", true, vec![0x01, 0x01, 0xff])
        .generate_rsa(1024)
        .unwrap()
        // Replaced by valid Ed25519 key call before build.
        .generate_ed25519()
        .unwrap()
        .build()
        .unwrap();

    let dbg = format!("{cert:?}");
    assert!(dbg.contains("[REDACTED]"));
    assert!(!dbg.contains("BEGIN PRIVATE KEY"));

    let (_, parsed) = X509Certificate::from_der(&cert.certificate.der).unwrap();
    assert_eq!(parsed.subject().to_string(), "CN=Second");
    assert!(parsed.subject_alternative_name().unwrap().is_none());
    assert!(parsed.extended_key_usage().unwrap().is_none());
    let custom = parsed
        .extensions()
        .iter()
        .find(|ext| ext.oid.to_id_string() == "1.2.3.99.1")
        .expect("custom ext kept");
    assert!(custom.critical);
    assert_eq!(custom.value, &[0x01, 0x01, 0xff]);
}

#[test]
fn rejects_noncanonical_and_reserved_extension_oids_before_signing() {
    for (oid, error) in [
        ("2.5.29.19", BuilderError::ReservedExtensionOid),
        ("2.5.29.019", BuilderError::InvalidOid),
        ("2.5.29.+19", BuilderError::InvalidOid),
        ("1.2.3.099.1", BuilderError::InvalidOid),
    ] {
        let builder = || {
            CertificateBuilder::new()
                .subject(name("CN=Leaf"))
                .extra_extension(oid, true, [0x30, 0x00])
                .generate_ed25519()
                .unwrap()
        };
        assert_eq!(builder().build().unwrap_err(), error);
        assert_eq!(builder().build_request().unwrap_err(), error);
    }
    assert_eq!(
        CertificateBuilder::new()
            .subject(name("CN=Leaf"))
            .extra_extension("1.2.3.99.1", false, [0x05, 0x00, 0x05, 0x00])
            .generate_ed25519()
            .unwrap()
            .build()
            .unwrap_err(),
        BuilderError::Encoding,
    );
}

#[test]
fn builder_enforces_all_typed_error_variants() {
    let now = OffsetDateTime::now_utc().replace_nanosecond(0).unwrap();
    let end = now + Duration::days(30);

    assert_eq!(
        CertificateBuilder::new()
            .generate_ed25519()
            .unwrap()
            .build()
            .unwrap_err(),
        BuilderError::MissingSubject
    );
    assert_eq!(
        CertificateBuilder::new()
            .subject(name("CN=NoKey"))
            .build()
            .unwrap_err(),
        BuilderError::MissingKey
    );
    assert_eq!(
        CertificateBuilder::new()
            .subject(name("CN=BadDates"))
            .validity(end, now)
            .generate_ed25519()
            .unwrap()
            .build()
            .unwrap_err(),
        BuilderError::EndNotAfterStart
    );
    assert_eq!(
        CertificateBuilder::new()
            .subject(name("CN=PathLenNoCa"))
            .path_len(Some(0))
            .generate_ed25519()
            .unwrap()
            .build()
            .unwrap_err(),
        BuilderError::PathLenWithoutCa
    );
    assert_eq!(
        CertificateBuilder::new()
            .subject(name("CN=SmallRsa"))
            .generate_rsa(1024)
            .unwrap()
            .build()
            .unwrap_err(),
        BuilderError::RsaKeySizeRefused
    );
    assert_eq!(
        CertificateBuilder::new()
            .subject(name("CN=BadSerialZero"))
            .serial(0_u32)
            .generate_ed25519()
            .unwrap()
            .build()
            .unwrap_err(),
        BuilderError::InvalidSerial
    );
    assert_eq!(
        CertificateBuilder::new()
            .subject(name("CN=BadSerialHighBit"))
            .serial(&[0x80_u8, 0x01][..])
            .generate_ed25519()
            .unwrap()
            .build()
            .unwrap_err(),
        BuilderError::InvalidSerial
    );
    assert_eq!(
        CertificateBuilder::new()
            .subject(name("CN=EdHash"))
            .signing_hash(SigningHash::Sha512)
            .generate_ed25519()
            .unwrap()
            .build()
            .unwrap_err(),
        BuilderError::UnsupportedHash
    );
    assert_eq!(
        CertificateBuilder::new()
            .subject(name("CN=Reserved"))
            .extra_extension("2.5.29.17", false, vec![0x30, 0x00])
            .generate_ed25519()
            .unwrap()
            .build()
            .unwrap_err(),
        BuilderError::ReservedExtensionOid
    );

    // Unsupported/refused EC curve in PKCS#8 (secp256k1 OID 1.3.132.0.10):
    // minimal valid PKCS#8 wrapper with EC public key + secp256k1 curve OID
    let secp256k1_pkcs8 = vec![
        0x30, 0x17, 0x02, 0x01, 0x00, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02,
        0x01, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x0a, 0x04, 0x00,
    ];
    assert_eq!(
        CertificateBuilder::new()
            .subject(name("CN=Secp256k1"))
            .private_key_pkcs8_der(&secp256k1_pkcs8)
            .unwrap()
            .build()
            .unwrap_err(),
        BuilderError::CurveRefused
    );
}

#[test]
fn builder_enforces_issuer_policy_errors() {
    let now = OffsetDateTime::now_utc().replace_nanosecond(0).unwrap();
    let end = now + Duration::days(30);

    // Issuer policy errors:
    let non_ca = CertificateBuilder::new()
        .subject(name("CN=NotCA"))
        .validity(now, end)
        .generate_ed25519()
        .unwrap()
        .build()
        .unwrap();
    assert_eq!(
        CertificateBuilder::new()
            .subject(name("CN=UnderLeaf"))
            .validity(now, end)
            .generate_ed25519()
            .unwrap()
            .issuer(&non_ca)
            .unwrap()
            .build()
            .unwrap_err(),
        BuilderError::IssuerNotCa
    );

    let ca_without_cert_sign = CertificateBuilder::new()
        .subject(name("CN=NoCertSignCA"))
        .validity(now, end)
        .ca(Some(1))
        .key_usage(KeyUsage::CRL_SIGN, true)
        .generate_ed25519()
        .unwrap()
        .build()
        .unwrap();
    assert_eq!(
        CertificateBuilder::new()
            .subject(name("CN=Leaf"))
            .validity(now, end)
            .generate_ed25519()
            .unwrap()
            .issuer(&ca_without_cert_sign)
            .unwrap()
            .build()
            .unwrap_err(),
        BuilderError::IssuerCannotSignCertificates
    );

    let ca_pathlen_zero = CertificateBuilder::new()
        .subject(name("CN=ZeroPathCA"))
        .validity(now, end)
        .ca(Some(0))
        .key_usage(KeyUsage::KEY_CERT_SIGN, true)
        .generate_ed25519()
        .unwrap()
        .build()
        .unwrap();
    assert_eq!(
        CertificateBuilder::new()
            .subject(name("CN=SubCA"))
            .validity(now, end)
            .ca(Some(0))
            .generate_ed25519()
            .unwrap()
            .issuer(&ca_pathlen_zero)
            .unwrap()
            .build()
            .unwrap_err(),
        BuilderError::IssuerPathLengthExceeded
    );

    assert_eq!(
        CertificateBuilder::new()
            .subject(name("CN=OutsideValidity"))
            .validity(now, end + Duration::days(1))
            .generate_ed25519()
            .unwrap()
            .issuer(&ca_pathlen_zero)
            .unwrap()
            .build()
            .unwrap_err(),
        BuilderError::ValidityOutsideIssuer
    );
}

#[test]
fn issuer_key_mismatch_returns_key_mismatch() {
    let now = OffsetDateTime::now_utc().replace_nanosecond(0).unwrap();
    let end = now + Duration::days(30);
    let ca_one = CertificateBuilder::new()
        .subject(name("CN=CAOne"))
        .validity(now, end)
        .ca(Some(1))
        .key_usage(KeyUsage::KEY_CERT_SIGN, true)
        .generate_ed25519()
        .unwrap()
        .build()
        .unwrap();
    let other_ca = CertificateBuilder::new()
        .subject(name("CN=OtherCA"))
        .validity(now, end)
        .ca(Some(1))
        .key_usage(KeyUsage::KEY_CERT_SIGN, true)
        .generate_ed25519()
        .unwrap()
        .build()
        .unwrap();
    let mismatched = IssuerMaterial::from_der(
        ca_one.certificate.der.clone(),
        other_ca.private_key.der.to_vec(),
    );
    assert_eq!(
        CertificateBuilder::new()
            .subject(name("CN=Leaf"))
            .validity(now, end)
            .generate_ed25519()
            .unwrap()
            .issuer(&mismatched)
            .unwrap()
            .build()
            .unwrap_err(),
        BuilderError::KeyMismatch
    );
}
