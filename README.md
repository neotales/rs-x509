# neotales-x509

Issue and inspect X.509 certificates, create a CSR (certificate signing request),
and convert certificates and keys for SSH.

[![Neotales](https://github.com/neotales/brand/raw/main/assets/logo.png)](https://github.com/neotales/rs-x509)

[![crates.io](https://img.shields.io/crates/v/neotales-x509.svg)](https://crates.io/crates/neotales-x509) [![docs.rs](https://docs.rs/neotales-x509/badge.svg)](https://docs.rs/neotales-x509) [![CI](https://github.com/neotales/rs-x509/actions/workflows/ci.yml/badge.svg)](https://github.com/neotales/rs-x509/actions/workflows/ci.yml)

By [x0craft](https://github.com/x0craft).

## Install

```sh
cargo add neotales-x509
```

The default features are `pki` and `pem`. For inspection without issuance, use
`--no-default-features --features inspect,pem` when adding the crate. The
issuance samples also need `cargo add time`. SSH support is opt-in.

## What you can do

**🔐 Issue a private PKI.** Keep each private key with its owner. The bundle
contains public certificates in leaf-first order.

```rust
use neotales_x509::{
    CertificateBuilder, CertificateChain, DistinguishedName, Issuer, PrivateKey,
    SubjectAltName, Validity,
};
use time::Duration;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let validity = Validity::from_now(Duration::days(30))?;
    let ca_key = PrivateKey::generate_ed25519()?;
    let ca_name = DistinguishedName::new().common_name("Example Root");
    let root = CertificateBuilder::root_ca(ca_name, validity).self_sign(&ca_key)?;
    let issuer = Issuer::new(root.clone(), ca_key)?;

    let key = PrivateKey::generate_p256()?;
    let profile = CertificateBuilder::tls_server(
        DistinguishedName::new().common_name("service.example"),
        [SubjectAltName::Dns("service.example".into())],
        validity,
    );
    let leaf = issuer.issue(&profile, &key.public_key())?;
    leaf.verify_signature_with(&issuer.public_key())?; // One signature, not path validation.
    let chain = CertificateChain::new(vec![leaf, root])?;
    assert_eq!(chain.after_leaf().len(), 1); // The tail can include a root.
    println!("{}", chain.to_pem()?);
    Ok(())
}
```

See [the hierarchy example](examples/pki_hierarchy.rs) for an intermediate CA
and client issuance.

**📝 Enroll with a certificate authority.** The requester sends only the CSR
PEM, for example to step-ca or Vault, and keeps the private key. Persist the
key in protected local storage before exiting the requester process.

```rust
use neotales_x509::{
    BuilderError, Certificate, CertificateBuilder, CertificateRequest, DistinguishedName,
    Issuer, PrivateKey, RequestBuilder, SubjectAltName, Validity,
};
use time::Duration;

fn create_submission(host: &str) -> Result<(PrivateKey, String), BuilderError> {
    let key = PrivateKey::generate_p256()?;
    let request = RequestBuilder::new(DistinguishedName::new().common_name(host))
        .add_san(SubjectAltName::Dns(host.into()))
        .sign(&key)?;
    Ok((key, request.to_pem()?))
}

fn issue_submission(
    issuer: &Issuer,
    incoming_csr_pem: &str,
    approved: CertificateBuilder,
) -> Result<Certificate, BuilderError> {
    let verified = CertificateRequest::from_pem(incoming_csr_pem)?.verify_signature()?;
    // Proof of possession does not authorize a name. Approve the subject and
    // SAN independently; never copy them from the request into `approved`.
    issuer.issue_request(&verified, &approved)
}

fn main() -> Result<(), BuilderError> {
    let (local_key, csr_pem) = create_submission("service.example")?;
    // Only the PEM crosses the enrollment boundary.

    let validity = Validity::from_now(Duration::days(30))?;
    let ca_key = PrivateKey::generate_ed25519()?;
    let ca_name = DistinguishedName::new().common_name("Enrollment CA");
    let ca = CertificateBuilder::root_ca(ca_name, validity).self_sign(&ca_key)?;
    let issuer = Issuer::new(ca, ca_key)?;
    let approved = CertificateBuilder::tls_server(
        DistinguishedName::new().common_name("service.example"),
        [SubjectAltName::Dns("service.example".into())],
        validity,
    );
    let certificate = issue_submission(&issuer, &csr_pem, approved)?;
    assert!(certificate.public_key()?.same_key(&local_key.public_key()));
    Ok(())
}
```

See also [the in-process CSR example](examples/csr_and_issue.rs).

**📄 Inspect certificates and encode strict PEM.** Pass the contents of a
`CERTIFICATE` PEM file. `decode_der` checks structural DER; `encode` does not.

```rust
use neotales_x509::{Certificate, pem};

fn inspect_certificate(input: &str) -> Result<(), Box<dyn std::error::Error>> {
    let cert = Certificate::from_pem(input)?;
    println!("{:?}", cert.subject()?);
    let block = pem::encode("CERTIFICATE", cert.as_der())?;
    let der = pem::decode_der(&block, "CERTIFICATE")?;
    let bundle = pem::encode_bundle("CERTIFICATE", [der.as_slice()])?;
    let decoded = pem::decode_der_bundle(&bundle, "CERTIFICATE")?;
    assert_eq!(decoded[0], der);
    Ok(())
}
# fn main() -> Result<(), Box<dyn std::error::Error>> {
#     use neotales_x509::{CertificateBuilder, DistinguishedName, PrivateKey, Validity};
#     let validity = Validity::from_now(time::Duration::days(1))?;
#     let key = PrivateKey::generate_ed25519()?;
#     let name = DistinguishedName::new().common_name("Example");
#     let cert = CertificateBuilder::root_ca(name, validity).self_sign(&key)?;
#     inspect_certificate(&cert.to_pem()?)
# }
```

**🔑 Encode an RFC 6187 authorized-key record.** Enable `ssh-x509` and pass
the bytes of a DER certificate. A P-256 leaf produces a line of the form
`x509v3-ecdsa-sha2-nistp256 <base64>`. Ordinary OpenSSH does not implement RFC 6187.

```rust
use neotales_x509::ssh::{Rfc6187Chain, SshX509Error, to_rfc6187_authorized_key};

fn authorized_key(certificate_der: Vec<u8>) -> Result<String, SshX509Error> {
    let chain = Rfc6187Chain::from_certificates(vec![certificate_der])?;
    to_rfc6187_authorized_key(&chain)
}
# fn main() -> Result<(), Box<dyn std::error::Error>> {
#     use neotales_x509::{CertificateBuilder, DistinguishedName, PrivateKey, Validity};
#     let validity = Validity::from_now(time::Duration::days(1))?;
#     let key = PrivateKey::generate_p256()?;
#     let name = DistinguishedName::new().common_name("Example");
#     let cert = CertificateBuilder::new(name, validity).self_sign(&key)?;
#     let line = authorized_key(cert.into_der())?;
#     assert!(line.starts_with("x509v3-ecdsa-sha2-nistp256 "));
#     Ok(())
# }
```

```sh
cargo run --features ssh-x509 --example der_to_authorized_key -- leaf.der
```

Use `openssh-cert` for OpenSSH v01 verification instead. Add `inspect` for the
bridge to X.509; `ssh-mldsa` enables ML-DSA verification. SSH key-pair import and
the bcrypt KDF are available via `ssh-keypair` and `openssh-bcrypt`, respectively.

## Licence

[MIT](LICENSE.md)
