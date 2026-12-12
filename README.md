# neotales-x509

Issue X.509 PKI certificates and PKCS#10 requests, inspect certificates, encode strict PEM, and opt in to SSH and OpenSSH conversions.

[![Neotales](https://github.com/neotales/brand/raw/main/assets/logo.png)](https://github.com/neotales/rs-x509)

[![crates.io](https://img.shields.io/crates/v/neotales-x509.svg)](https://crates.io/crates/neotales-x509) [![docs.rs](https://docs.rs/neotales-x509/badge.svg)](https://docs.rs/neotales-x509) [![CI](https://github.com/neotales/rs-x509/actions/workflows/ci.yml/badge.svg)](https://github.com/neotales/rs-x509/actions/workflows/ci.yml)

By [x0craft](https://github.com/x0craft).

## Install

```sh
cargo add neotales-x509
```

The default features are `pki` and `pem`. Choose `inspect` for inspection without issuance. Optional SSH features are `openssh-bcrypt`, `openssh-cert`, `ssh-mldsa`, `ssh-x509`, `ssh-keypair`, and `ssh-compat` (all SSH features). The issuance samples also need `cargo add time`.

## What you can do

**🔐 Issue a private PKI.** Keep each private key with its owner. The bundle contains public certificates in leaf-first order.

```rust
use neotales_x509::{CertificateBuilder, CertificateChain, DistinguishedName, Issuer, PrivateKey, SubjectAltName, Validity};
use time::Duration;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let validity = Validity::from_now(Duration::days(30))?;
    let key = PrivateKey::generate_ed25519()?;
    let root = CertificateBuilder::root_ca(DistinguishedName::new().common_name("Root"), validity).self_sign(&key)?;
    let root = Issuer::new(root, key)?;
    let key = PrivateKey::generate_p256()?;
    let cert = root.issue(&CertificateBuilder::intermediate_ca(DistinguishedName::new().common_name("Intermediate"), validity, Some(0)), &key.public_key())?;
    let intermediate = Issuer::new(cert, key)?;
    let key = PrivateKey::generate_p256()?;
    let profile = CertificateBuilder::tls_server(DistinguishedName::new().common_name("service.example"), vec![SubjectAltName::Dns("service.example".into())], validity);
    let leaf = intermediate.issue(&profile, &key.public_key())?;
    leaf.verify_signature_with(&intermediate.public_key())?;
    let chain = CertificateChain::new(vec![leaf, intermediate.certificate().clone(), root.certificate().clone()])?;
    println!("{}", chain.to_pem()?);
    Ok(())
}
```

See [the complete hierarchy example](examples/pki_hierarchy.rs) for client issuance and signature checks.

**📝 Create a CSR for a certificate authority, or sign one.** Submit only the CSR PEM to an authority such as step-ca or Vault. Retain the private key locally.

```rust
use neotales_x509::{CertificateBuilder, CertificateRequest, DistinguishedName, Issuer, PrivateKey, RequestBuilder, SubjectAltName, Validity};
use time::Duration;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let validity = Validity::from_now(Duration::days(30))?;
    let ca_key = PrivateKey::generate_ed25519()?;
    let ca = CertificateBuilder::root_ca(DistinguishedName::new().common_name("CA"), validity).self_sign(&ca_key)?;
    let issuer = Issuer::new(ca, ca_key)?;
    let key = PrivateKey::generate_p256()?;
    let request = RequestBuilder::new(DistinguishedName::new().common_name("service.example"))
        .add_san(SubjectAltName::Dns("service.example".into())).sign(&key)?;
    let submission = request.to_pem()?;
    let verified = CertificateRequest::from_pem(&submission)?.verify_signature()?;
    let approved = CertificateBuilder::tls_server(DistinguishedName::new().common_name("service.example"), vec![SubjectAltName::Dns("service.example".into())], validity);
    let certificate = issuer.issue_request(&verified, &approved)?;
    assert!(certificate.public_key()?.same_key(&key.public_key()));
    certificate.verify_signature_with(&issuer.public_key())?;
    Ok(())
}
```

The CA must independently approve the subject and SAN. `verify_signature` proves key possession, not domain or identity authorization; `verify_signature_with` checks one signature, not full RFC 5280 chain validation. See [the CSR example](examples/csr_and_issue.rs).

**📄 Inspect certificates and encode strict PEM.** `decode_der` checks structural DER; `encode` does not validate its input.

```rust
use neotales_x509::{Certificate, pem};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let input = std::fs::read_to_string("certificate.pem")?;
    let cert = Certificate::from_pem(&input)?;
    println!("{:?}", cert.subject()?);
    let block = pem::encode("CERTIFICATE", cert.as_der())?;
    let der = pem::decode_der(&block, "CERTIFICATE")?;
    let bundle = pem::encode_bundle("CERTIFICATE", [der.as_slice()])?;
    let decoded = pem::decode_der_bundle(&bundle, "CERTIFICATE")?;
    assert_eq!(decoded[0], der);
    Ok(())
}
```

**🔑 Convert and verify SSH certificates and keys (opt-in features).** `openssh-cert` enables `ssh_cert::verify_certificate_with_policy`; with `inspect` it also enables `openssh_cert`. `ssh-x509` enables `ssh::to_rfc6187_wire` and the distinct legacy two-string `ssh::to_legacy_ssh_wire`, which is not RFC 6187. `ssh-keypair` enables `ssh_keypair`; `openssh-bcrypt` enables `openssh_bcrypt`. See [the DER conversion example](examples/der_to_authorized_key.rs).

## Licence

[MIT](LICENSE.md)
