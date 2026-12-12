//! Independent OpenSSL checks for RFC 5280 chains and PKCS#10 exchange.
#![cfg(all(unix, feature = "pki", feature = "pem"))]

use std::{
    fs,
    io::{ErrorKind, Write as _},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::atomic::{AtomicUsize, Ordering},
};

use neotales_x509::{
    Certificate, CertificateBuilder, CertificateRequest, DistinguishedName, Issuer, KeyUsage,
    PrivateKey, RequestBuilder, SignatureScheme, SubjectAltName, Validity,
};
use time::{Duration, OffsetDateTime};
use zeroize::Zeroizing;

fn available() -> bool {
    match Command::new("openssl").arg("version").output() {
        Ok(output) => {
            assert!(
                output.status.success(),
                "`openssl version` failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            true
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {
            assert!(
                std::env::var_os("CI").is_none()
                    && std::env::var_os("NEOTALES_REQUIRE_OPENSSL").is_none(),
                "OpenSSL interop is required, but openssl was not found on PATH"
            );
            eprintln!("Skipping OpenSSL interop: openssl not found on PATH");
            false
        }
        Err(err) => panic!("could not start OpenSSL: {err}"),
    }
}

fn openssl(cwd: &Path, args: &[&str], input: &[u8]) -> Vec<u8> {
    let mut child = Command::new("openssl")
        .args(args)
        .current_dir(cwd)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "openssl {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        fs::create_dir_all(&target).unwrap();
        loop {
            let path = target.join(format!(
                "openssl-interop-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
                Err(error) => panic!("could not create OpenSSL scratch directory: {error}"),
            }
        }
    }

    fn write_cert(&self, file: &str, cert: &Certificate) {
        fs::write(self.0.join(file), cert.to_pem().unwrap()).unwrap();
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn name(cn: &str) -> DistinguishedName {
    DistinguishedName::new().common_name(cn)
}

fn window() -> Validity {
    let now = OffsetDateTime::now_utc();
    Validity::new(now - Duration::days(1), now + Duration::days(1)).unwrap()
}

#[test]
fn openssl_reads_rsa_pkcs8_and_agrees_on_spki_der() {
    if !available() {
        return;
    }
    let scratch = Scratch::new();
    let key = PrivateKey::generate_rsa(2048).unwrap();
    let der = key.to_pkcs8_der().unwrap();
    let public = openssl(
        &scratch.0,
        &["pkey", "-inform", "DER", "-pubout", "-outform", "DER"],
        &der,
    );
    assert_eq!(public, key.public_key().as_spki_der());
}

#[test]
fn verifies_strict_three_tier_chain_and_generated_csrs() {
    if !available() {
        return;
    }
    let dir = Scratch::new();
    let validity = window();
    let root_key = PrivateKey::generate_p521().unwrap();
    let root = CertificateBuilder::root_ca(name("OpenSSL Interop Root"), validity)
        .self_sign(&root_key)
        .unwrap();
    dir.write_cert("root.pem", &root);
    let root = Issuer::new(root, root_key).unwrap();

    let mid_key = PrivateKey::generate_rsa(2048).unwrap();
    let mid_profile = CertificateBuilder::intermediate_ca(
        name("OpenSSL Interop Intermediate"),
        validity,
        Some(0),
    );
    let mid = root.issue(&mid_profile, &mid_key.public_key()).unwrap();
    dir.write_cert("intermediate.pem", &mid);

    // OpenSSL verifies every emitted RSA AlgorithmIdentifier, including the three PSS parameter sets.
    for scheme in [
        SignatureScheme::RsaPkcs1Sha256,
        SignatureScheme::RsaPkcs1Sha384,
        SignatureScheme::RsaPkcs1Sha512,
        SignatureScheme::RsaPssSha256,
        SignatureScheme::RsaPssSha384,
        SignatureScheme::RsaPssSha512,
    ] {
        let request = RequestBuilder::new(name("Generated CSR"))
            .signature_scheme(scheme)
            .sign(&mid_key)
            .unwrap();
        openssl(
            &dir.0,
            &["req", "-noout", "-verify"],
            request.to_pem().unwrap().as_bytes(),
        );
    }
    let mid = Issuer::new(mid, mid_key).unwrap();
    let leaf_key = PrivateKey::generate_ed25519().unwrap();
    let sans = vec![
        SubjectAltName::Dns("tls.example.test".into()),
        SubjectAltName::Ip("127.0.0.1".parse().unwrap()),
    ];
    let leaf_profile = CertificateBuilder::tls_server(name("tls.example.test"), sans, validity)
        .signature_scheme(SignatureScheme::RsaPssSha384)
        .add_crl_distribution_point("https://pki.example.test/issuer.crl");
    let leaf = mid.issue(&leaf_profile, &leaf_key.public_key()).unwrap();
    dir.write_cert("leaf.pem", &leaf);
    for (flag, value) in [
        ("-verify_hostname", "tls.example.test"),
        ("-verify_ip", "127.0.0.1"),
    ] {
        let out = openssl(
            &dir.0,
            &[
                "verify",
                "-x509_strict",
                "-purpose",
                "sslserver",
                flag,
                value,
                "-CAfile",
                "root.pem",
                "-untrusted",
                "intermediate.pem",
                "leaf.pem",
            ],
            &[],
        );
        assert_eq!(str::from_utf8(&out).unwrap().trim(), "leaf.pem: OK");
    }
    let text = openssl(
        &dir.0,
        &[
            "x509",
            "-in",
            "leaf.pem",
            "-noout",
            "-ext",
            "crlDistributionPoints",
        ],
        &[],
    );
    assert!(
        str::from_utf8(&text)
            .unwrap()
            .contains("URI:https://pki.example.test/issuer.crl")
    );
}

#[test]
fn verifies_external_csr_and_issues_using_only_approved_fields() {
    if !available() {
        return;
    }
    let dir = Scratch::new();
    // OpenSSL generates this test-only applicant key into memory, not a file.
    let external_key = Zeroizing::new(openssl(
        &dir.0,
        &[
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:2048",
        ],
        &[],
    ));
    let request_pem = openssl(
        &dir.0,
        &[
            "req",
            "-new",
            "-key",
            "/dev/stdin",
            "-subj",
            "/CN=not-approved.example.test",
            "-sha384",
            "-sigopt",
            "rsa_padding_mode:pss",
            "-sigopt",
            "rsa_pss_saltlen:digest",
            "-addext",
            "subjectAltName=DNS:not-approved.example.test",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=keyCertSign",
        ],
        &external_key,
    );
    let request = CertificateRequest::from_pem(str::from_utf8(&request_pem).unwrap()).unwrap();
    assert_eq!(
        request.signature_scheme(),
        Some(SignatureScheme::RsaPssSha384)
    );
    let verified = request.verify_signature().unwrap();
    assert_eq!(
        verified.requested_key_usage(),
        Some(KeyUsage::KEY_CERT_SIGN)
    );
    assert!(
        verified
            .requested_extensions()
            .iter()
            .any(|ext| ext.oid == "2.5.29.19" && ext.critical)
    );

    let validity = window();
    let root_key = PrivateKey::generate_ed25519().unwrap();
    let root = CertificateBuilder::root_ca(name("External CSR Root"), validity)
        .self_sign(&root_key)
        .unwrap();
    dir.write_cert("root.pem", &root);
    let ca = Issuer::new(root, root_key).unwrap();
    let approved = CertificateBuilder::tls_server(
        name("approved.example.test"),
        vec![SubjectAltName::Dns("approved.example.test".to_owned())],
        validity,
    );
    let issued = ca.issue_request(&verified, &approved).unwrap();
    assert_eq!(issued.subject().unwrap(), name("approved.example.test"));
    assert!(!issued.basic_constraints().unwrap().is_ca);
    assert_eq!(issued.key_usage(), Some(KeyUsage::DIGITAL_SIGNATURE));
    assert_eq!(
        issued.subject_public_key_info_der(),
        verified.public_key().as_spki_der()
    );
    dir.write_cert("approved.pem", &issued);
    let out = openssl(
        &dir.0,
        &[
            "verify",
            "-x509_strict",
            "-purpose",
            "sslserver",
            "-verify_hostname",
            "approved.example.test",
            "-CAfile",
            "root.pem",
            "approved.pem",
        ],
        &[],
    );
    assert_eq!(str::from_utf8(&out).unwrap().trim(), "approved.pem: OK");
}

#[test]
fn preserves_nonstandard_length_subject_key_identifier_from_external_issuer() {
    if !available() {
        return;
    }
    let dir = Scratch::new();
    let key = PrivateKey::generate_ed25519().unwrap();
    let root = openssl(
        &dir.0,
        &[
            "req",
            "-new",
            "-x509",
            "-key",
            "/dev/stdin",
            "-subj",
            "/CN=External SKI",
            "-days",
            "2",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
            "-addext",
            "subjectKeyIdentifier=01:23:45:67:89",
        ],
        key.to_pkcs8_pem().unwrap().as_bytes(),
    );
    let issuer_cert = Certificate::from_pem(str::from_utf8(&root).unwrap()).unwrap();
    let ski = vec![0x01, 0x23, 0x45, 0x67, 0x89];
    assert_eq!(issuer_cert.subject_key_identifier(), Some(ski.clone()));
    let now = OffsetDateTime::now_utc();
    let leaf_validity = Validity::from_start_and_duration(now, Duration::days(1)).unwrap();
    let issuer = Issuer::new(issuer_cert, key).unwrap();
    let leaf = issuer
        .issue_at(
            &CertificateBuilder::tls_client(name("Leaf"), leaf_validity),
            &PrivateKey::generate_ed25519().unwrap().public_key(),
            now,
        )
        .unwrap();
    assert_eq!(leaf.authority_key_identifier(), Some(ski));
    assert_ne!(
        leaf.authority_key_identifier(),
        Some(issuer.public_key().key_identifier().to_vec())
    );
    leaf.verify_signature_with(&issuer.public_key()).unwrap();
}
