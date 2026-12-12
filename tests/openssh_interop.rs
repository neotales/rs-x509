//! Interoperability with independently generated OpenSSH keys and certificates.
#![cfg(all(unix, feature = "ssh-keypair"))]

use std::{
    fs,
    io::ErrorKind,
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::{AtomicUsize, Ordering},
};

use neotales_x509::ssh_keypair::{SshKeyError, SshKeyToX509, ssh_keypair_to_x509};
use zeroize::Zeroizing;

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        fs::create_dir_all(&target).unwrap();
        loop {
            let path = target.join(format!(
                "openssh-interop-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
                Err(error) => panic!("could not create OpenSSH test directory: {error}"),
            }
        }
    }

    fn ssh_keygen(&self, args: &[&str]) -> String {
        let output = Command::new("ssh-keygen")
            .args(args)
            .current_dir(&self.0)
            .env("LC_ALL", "C")
            .output()
            .expect("OpenSSH ssh-keygen is required for this interoperability test");
        assert!(
            output.status.success(),
            "ssh-keygen {args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    }

    fn generate(&self, name: &str, algorithm: &str, bits: &str, passphrase: &str) {
        self.ssh_keygen(&[
            "-q",
            "-t",
            algorithm,
            "-b",
            bits,
            "-f",
            name,
            "-N",
            passphrase,
            "-C",
            "ephemeral-test",
        ]);
    }

    fn read_public(&self, name: &str) -> String {
        fs::read_to_string(self.0.join(name)).unwrap()
    }

    fn read_ephemeral_private(&self, name: &str) -> Zeroizing<String> {
        Zeroizing::new(fs::read_to_string(self.0.join(name)).unwrap())
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn x509_request() -> SshKeyToX509 {
    SshKeyToX509 {
        common_name: "ssh.example".into(),
        not_before_unix: 1_800_000_000,
        not_after_unix: 1_800_086_400,
    }
}

#[test]
fn imports_real_bcrypt_aes256_ctr_and_rejects_wrong_or_missing_passphrases() {
    let scratch = Scratch::new();
    let password = "test-passphrase";
    scratch.ssh_keygen(&[
        "-q",
        "-t",
        "ed25519",
        "-a",
        "4",
        "-Z",
        "aes256-ctr",
        "-N",
        password,
        "-f",
        "encrypted",
        "-C",
        "ephemeral-test",
    ]);
    let private = scratch.read_ephemeral_private("encrypted");
    let public = scratch.read_public("encrypted.pub");
    let request = x509_request();

    for password in [None, Some(b"wrong-passphrase".as_slice())] {
        assert_eq!(
            ssh_keypair_to_x509(&private, &public, &request, password).unwrap_err(),
            SshKeyError::EncryptedKey
        );
    }

    let convert =
        || ssh_keypair_to_x509(&private, &public, &request, Some(password.as_bytes())).unwrap();
    let pair = convert();
    pair.certificate()
        .verify_signature_with(&pair.public_key())
        .unwrap();
    let exported = pair.private_key().to_pkcs8_der().unwrap();
    let reloaded = neotales_x509::PrivateKey::from_pkcs8_der(&exported).unwrap();
    assert!(reloaded.public_key().same_key(&pair.public_key()));
    assert_ne!(
        pair.certificate().serial_number(),
        convert().certificate().serial_number()
    );
    assert_eq!(
        pair.certificate().validity().not_after().unix_timestamp(),
        request.not_after_unix
    );
}

#[test]
fn imports_real_unencrypted_ec_and_rsa_openssh_keypairs() {
    let scratch = Scratch::new();
    for (kind, bits) in [("ecdsa", "256"), ("rsa", "2048")] {
        scratch.generate(kind, kind, bits, "");
        let private = scratch.read_ephemeral_private(kind);
        let public = scratch.read_public(&format!("{kind}.pub"));
        let pair = ssh_keypair_to_x509(&private, &public, &x509_request(), None).unwrap();
        pair.certificate()
            .verify_signature_with(&pair.public_key())
            .unwrap();
    }
}

#[test]
fn imports_real_pkcs1_rsa_pem_from_ssh_keygen() {
    let scratch = Scratch::new();
    scratch.ssh_keygen(&[
        "-q", "-t", "rsa", "-b", "2048", "-m", "PEM", "-f", "rsa", "-N", "",
    ]);
    let private = scratch.read_ephemeral_private("rsa");
    assert!(private.starts_with("-----BEGIN RSA PRIVATE KEY-----"));
    let public = scratch.read_public("rsa.pub");
    let pair = ssh_keypair_to_x509(&private, &public, &x509_request(), None).unwrap();
    pair.certificate()
        .verify_signature_with(&pair.public_key())
        .unwrap();
}

#[cfg(feature = "openssh-cert")]
mod certificates {
    use super::{Scratch, x509_request};
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use neotales_x509::{
        openssh_cert::{
            CertifiedPublicKey, OpenSshCertError, OpenSshCertRequest, parse_untrusted_embedded_key,
            sign_openssh_certificate, sign_openssh_certificate_from_unvalidated_x509,
            verified_openssh_certificate_to_x509_identity,
        },
        ssh_cert::{
            CRITICAL_OPTION_FORCE_COMMAND, CRITICAL_OPTION_SOURCE_ADDRESS, CertificateError,
            CertificateType, VerificationPolicy, parse_certificate, verify_certificate,
            verify_certificate_with_policy,
        },
        ssh_keypair::ssh_keypair_to_x509,
    };
    use std::fs;

    fn wire(line: &str) -> Vec<u8> {
        STANDARD
            .decode(line.split_ascii_whitespace().nth(1).unwrap())
            .unwrap()
    }

    fn nested_option(name: &str, value: &str) -> (String, Vec<u8>) {
        let mut payload = u32::try_from(value.len()).unwrap().to_be_bytes().to_vec();
        payload.extend_from_slice(value.as_bytes());
        (name.to_owned(), payload)
    }

    #[test]
    fn direct_issuance_and_verification_require_enforcement_of_user_options() {
        let ca_seed = [42; 32];
        let ca = ed25519_dalek::SigningKey::from_bytes(&ca_seed).verifying_key();
        let subject = ed25519_dalek::SigningKey::from_bytes(&[23; 32]).verifying_key();
        let subject = CertifiedPublicKey::Ed25519(subject.to_bytes());
        let mut request = OpenSshCertRequest {
            kind: CertificateType::User,
            serial: 42,
            key_id: "direct-signer".into(),
            principals: vec!["ssh.example".into()],
            nonce: None,
            critical_options: vec![],
            extensions: vec![],
        };
        let sign = |request: &OpenSshCertRequest| {
            sign_openssh_certificate(&ca_seed, &subject, 10, 20, request)
        };
        let policy =
            VerificationPolicy::new(ca.as_bytes(), CertificateType::User, "ssh.example", 10);

        request.critical_options = vec![nested_option(
            CRITICAL_OPTION_SOURCE_ADDRESS,
            "192.0.2.0/24",
        )];
        let source = sign(&request).unwrap();
        assert_eq!(
            verify_certificate(
                &source,
                CertificateType::User,
                "ssh.example",
                10,
                &[CRITICAL_OPTION_SOURCE_ADDRESS],
                ca.as_bytes(),
            ),
            Err(CertificateError::MissingClientIp)
        );
        assert!(
            verify_certificate_with_policy(
                &source,
                &policy.client_ip("192.0.2.1".parse().unwrap())
            )
            .is_ok()
        );
        assert_eq!(
            verify_certificate_with_policy(
                &source,
                &policy.client_ip("::ffff:192.0.2.1".parse().unwrap())
            ),
            Err(CertificateError::SourceAddressMismatch)
        );
        request.critical_options = vec![nested_option(
            CRITICAL_OPTION_SOURCE_ADDRESS,
            "192.0.2.1/24",
        )];
        assert_eq!(sign(&request), Err(OpenSshCertError::InvalidSsh));

        request.critical_options = vec![nested_option(
            CRITICAL_OPTION_FORCE_COMMAND,
            "/usr/bin/true",
        )];
        let command = sign(&request).unwrap();
        assert_eq!(
            verify_certificate_with_policy(&command, &policy),
            Err(CertificateError::CriticalOptionNotAllowed)
        );
        let enforce = policy.allow_force_command_for_caller_enforcement(true);
        assert_eq!(
            verify_certificate_with_policy(&command, &enforce)
                .unwrap()
                .force_command(),
            Some(b"/usr/bin/true".as_slice())
        );

        request.critical_options = vec![("unknown@example.test".into(), vec![])];
        let unknown = sign(&request).unwrap();
        assert_eq!(
            verify_certificate_with_policy(
                &unknown,
                &policy.allowed_critical_options(&["unknown@example.test"])
            ),
            Err(CertificateError::CriticalOptionNotAllowed)
        );

        request.kind = CertificateType::Host;
        for (name, value) in [
            (CRITICAL_OPTION_SOURCE_ADDRESS, "192.0.2.0/24"),
            (CRITICAL_OPTION_FORCE_COMMAND, "/usr/bin/true"),
        ] {
            request.critical_options = vec![nested_option(name, value)];
            assert_eq!(sign(&request), Err(OpenSshCertError::InvalidSsh));
        }
    }

    #[test]
    fn ca_pinned_host_verification_rejects_user_only_options() {
        let scratch = Scratch::new();
        scratch.generate("ca", "ed25519", "256", "");
        scratch.generate("host", "ed25519", "256", "");
        let ca = wire(&scratch.read_public("ca.pub"));
        for option in [
            "critical:source-address=192.0.2.0/24",
            "critical:force-command=/usr/bin/true",
        ] {
            scratch.ssh_keygen(&[
                "-q",
                "-h",
                "-s",
                "ca",
                "-I",
                "role-test",
                "-n",
                "ssh.example",
                "-O",
                option,
                "host.pub",
            ]);
            let blob = wire(&scratch.read_public("host-cert.pub"));
            let parsed = parse_certificate(&blob).unwrap();
            assert_eq!(parsed.critical_options().len(), 1);
            let policy = VerificationPolicy::new(
                &ca,
                CertificateType::Host,
                "ssh.example",
                parsed.valid_after(),
            )
            .allow_force_command_for_caller_enforcement(true)
            .client_ip("192.0.2.1".parse().unwrap());
            assert_eq!(
                verify_certificate_with_policy(&blob, &policy),
                Err(CertificateError::InvalidCriticalOption)
            );
        }
    }

    #[test]
    fn verifies_real_user_and_host_certificates_with_each_classical_ca() {
        let scratch = Scratch::new();
        scratch.generate("wrong-ca", "ed25519", "256", "");
        let wrong_ca = wire(&scratch.read_public("wrong-ca.pub"));

        for (kind, bits) in [("ed25519", "256"), ("ecdsa", "256"), ("rsa", "2048")] {
            let ca = format!("{kind}-ca");
            let subject = format!("{kind}-subject");
            let public = format!("{subject}.pub");
            scratch.generate(&ca, kind, bits, "");
            scratch.generate(&subject, kind, bits, "");
            let ca_blob = wire(&scratch.read_public(&format!("{ca}.pub")));
            let subject_blob = wire(&scratch.read_public(&public));

            for role in [CertificateType::User, CertificateType::Host] {
                let mut args = vec![
                    "-q",
                    "-s",
                    &ca,
                    "-I",
                    "interop",
                    "-n",
                    "ssh.example",
                    "-V",
                    "20260101000000Z:20310101000000Z",
                ];
                if role == CertificateType::User {
                    args.extend(["-O", "source-address=192.0.2.0/24,2001:db8::/32"]);
                } else {
                    args.push("-h");
                }
                args.push(&public);
                scratch.ssh_keygen(&args);
                let blob = wire(&scratch.read_public(&format!("{subject}-cert.pub")));
                let certificate = parse_certificate(&blob).unwrap();
                let start = certificate.valid_after();
                let policy = VerificationPolicy::new(&ca_blob, role, "ssh.example", start);
                let verify = |policy| verify_certificate_with_policy(&blob, &policy);
                let verified = verify(policy.client_ip("192.0.2.22".parse().unwrap())).unwrap();
                assert_eq!(verified.subject_public_key_blob(), subject_blob);
                assert_eq!(verified.signature_key_blob(), ca_blob);

                let identity = verified_openssh_certificate_to_x509_identity(&verified).unwrap();
                assert_eq!(identity.signature_key_blob, ca_blob);
                assert_eq!(identity.certificate_type, role);
                assert_eq!(identity.principals, ["ssh.example"]);
                assert_eq!(identity.valid_after, start);
                assert_eq!(identity.valid_before, certificate.valid_before());
                assert_eq!(identity.critical_options, certificate.critical_options());

                assert_eq!(
                    verify(VerificationPolicy::new(
                        &wrong_ca,
                        role,
                        "ssh.example",
                        start
                    ))
                    .unwrap_err(),
                    CertificateError::SignatureKeyMismatch
                );
                assert_eq!(
                    verify(
                        VerificationPolicy::new(&ca_blob, role, "other", start)
                            .client_ip("192.0.2.22".parse().unwrap())
                    )
                    .unwrap_err(),
                    CertificateError::PrincipalMismatch
                );
                assert_eq!(
                    verify(
                        VerificationPolicy::new(
                            &ca_blob,
                            role,
                            "ssh.example",
                            certificate.valid_before()
                        )
                        .client_ip("192.0.2.22".parse().unwrap())
                    )
                    .unwrap_err(),
                    CertificateError::Expired
                );
                if role == CertificateType::User {
                    assert_eq!(
                        verify(policy).unwrap_err(),
                        CertificateError::MissingClientIp
                    );
                    assert!(verify(policy.client_ip("2001:db8::cafe".parse().unwrap())).is_ok());
                    for ip in ["192.0.3.25", "2001:db9::1"] {
                        assert_eq!(
                            verify(policy.client_ip(ip.parse().unwrap())).unwrap_err(),
                            CertificateError::SourceAddressMismatch
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn verifies_legacy_rsa_1024_only_with_explicit_opt_in() {
        let scratch = Scratch::new();
        scratch.generate("legacy", "rsa", "1024", "");
        scratch.ssh_keygen(&[
            "-q",
            "-s",
            "legacy",
            "-I",
            "legacy",
            "-n",
            "ssh.example",
            "legacy.pub",
        ]);
        let ca = wire(&scratch.read_public("legacy.pub"));
        let blob = wire(&scratch.read_public("legacy-cert.pub"));
        let policy = VerificationPolicy::new(&ca, CertificateType::User, "ssh.example", 0);
        assert_eq!(
            verify_certificate_with_policy(&blob, &policy).unwrap_err(),
            CertificateError::RsaKeyTooSmall
        );
        assert!(verify_certificate_with_policy(&blob, &policy.allow_legacy_1024_rsa(true)).is_ok());
    }

    #[test]
    fn ssh_keygen_reads_ed25519_p256_and_high_bit_rsa_certificates_we_sign() {
        let scratch = Scratch::new();
        let ca_seed = [42; 32];
        let ca = ed25519_dalek::SigningKey::from_bytes(&ca_seed)
            .verifying_key()
            .to_bytes();
        for (algorithm, bits, displayed_type) in [
            ("ed25519", "256", "ssh-ed25519-cert-v01@openssh.com"),
            ("ecdsa", "256", "ecdsa-sha2-nistp256-cert-v01@openssh.com"),
            ("rsa", "2048", "ssh-rsa-cert-v01@openssh.com"),
        ] {
            scratch.generate(algorithm, algorithm, bits, "");
            let pair = ssh_keypair_to_x509(
                &scratch.read_ephemeral_private(algorithm),
                &scratch.read_public(&format!("{algorithm}.pub")),
                &x509_request(),
                None,
            )
            .unwrap();
            let der = pair.certificate().as_der();
            let request = OpenSshCertRequest {
                kind: CertificateType::Host,
                serial: 42,
                key_id: "from-x509".into(),
                principals: vec!["ssh.example".into()],
                nonce: None,
                critical_options: vec![],
                extensions: vec![],
            };
            let sign =
                || sign_openssh_certificate_from_unvalidated_x509(der, &request, &ca_seed).unwrap();
            let blob = sign();
            let first = parse_untrusted_embedded_key(&blob).unwrap();
            let second = parse_untrusted_embedded_key(&sign()).unwrap();
            assert_eq!(first.certificate().nonce().len(), 32);
            assert_ne!(first.certificate().nonce(), second.certificate().nonce());
            let not_after = u64::try_from(x509_request().not_after_unix).unwrap();
            let policy =
                VerificationPolicy::new(&ca, CertificateType::Host, "ssh.example", not_after);
            let verified = verify_certificate_with_policy(&blob, &policy).unwrap();
            assert_eq!(verified.valid_before(), not_after + 1);
            let identity = verified_openssh_certificate_to_x509_identity(&verified).unwrap();
            assert_eq!(
                identity.subject_public_key_info,
                pair.public_key().as_spki_der()
            );

            let name = format!("{algorithm}-from-x509.pub");
            fs::write(
                scratch.0.join(&name),
                format!("{displayed_type} {}\n", STANDARD.encode(&blob)),
            )
            .unwrap();
            let report = scratch.ssh_keygen(&["-L", "-f", &name]);
            assert!(report.contains(displayed_type), "{report}");
            assert!(report.contains("host certificate"), "{report}");
            assert!(report.contains("ssh.example"), "{report}");
        }
    }
}
