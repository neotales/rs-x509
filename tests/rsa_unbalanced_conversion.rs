//! Public conversion coverage for an intentionally unbalanced RSA test key.
#![cfg(feature = "ssh-keypair")]

use neotales_x509::ssh_keypair::{SshKeyError, SshKeyToX509, ssh_keypair_to_x509};

const PRIVATE_PKCS1: &str = include_str!("data/rsa-unbalanced-pkcs1.pem");
const PRIVATE_PKCS8: &str = include_str!("data/rsa-unbalanced-pkcs8.pem");
const PRIVATE_OPENSSH: &str = include_str!("data/rsa-unbalanced-openssh.pem");
const PUBLIC_SSH: &str = include_str!("data/rsa-unbalanced.pub");

#[test]
fn x509_conversion_rejects_unbalanced_rsa_in_all_supported_containers() {
    let request = SshKeyToX509 {
        common_name: "unbalanced-test-only".to_owned(),
        not_before_unix: 1_700_000_000,
        not_after_unix: 1_700_086_400,
    };

    for private_key in [PRIVATE_PKCS1, PRIVATE_PKCS8, PRIVATE_OPENSSH] {
        assert_eq!(
            ssh_keypair_to_x509(private_key, PUBLIC_SSH, &request, None).unwrap_err(),
            SshKeyError::InvalidPrivateKey
        );
    }
}
