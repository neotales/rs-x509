# neotales-x509

Issue and inspect classical (Ed25519, ECDSA, RSA) and RFC 9881 post-quantum ML-DSA X.509 certificates, sign PKCS#10 certificate signing requests (CSRs), read and write strict PEM, and convert classical certificates for SSH.

[![Neotales](https://github.com/neotales/brand/raw/main/assets/logo.png)](https://github.com/neotales/rs-x509)

[![crates.io](https://img.shields.io/crates/v/neotales-x509.svg)](https://crates.io/crates/neotales-x509) [![docs.rs](https://docs.rs/neotales-x509/badge.svg)](https://docs.rs/neotales-x509) [![CI](https://github.com/neotales/rs-x509/actions/workflows/ci.yml/badge.svg)](https://github.com/neotales/rs-x509/actions/workflows/ci.yml)

By [x0craft](https://github.com/x0craft).

## Install

```sh
cargo add neotales-x509
```

The defaults are `pki`, `pem`, and `pqc`. For classical-only issuance, use
`--no-default-features --features pki,pem`. To inspect and verify ML-DSA in DER
without issuance, use `--no-default-features --features pqc`. Use `pqc,pem` for PEM too.

SSH support is opt-in. `ssh-mldsa` parses and verifies Go-vendor pure ML-DSA
certificates and the OpenSSH composites `ssh-mldsa44-ed25519` and
`ssh-mldsa87-p384`. It is independent of X.509 `pqc` and does not issue SSH certificates.

## What you can do

**⚛️ Issue post-quantum ML-DSA certificates (RFC 9881).** This CA uses
ML-DSA-65 to sign a certificate for an ML-DSA-44 TLS server key. Keep the
default features and run `cargo add time` for this issuance sample.

```rust
use neotales_x509::{
    CertificateBuilder, DistinguishedName, Issuer, PrivateKey, SignatureScheme, SubjectAltName,
    Validity,
};
use time::Duration;

fn main() -> Result<(), neotales_x509::BuilderError> {
    let validity = Validity::from_now(Duration::days(30))?;
    let ca_key = PrivateKey::generate_mldsa65()?;
    let ca_name = DistinguishedName::new().common_name("Example PQ CA");
    let ca = CertificateBuilder::root_ca(ca_name, validity).self_sign(&ca_key)?;
    let issuer = Issuer::new(ca, ca_key)?;

    let leaf_key = PrivateKey::generate_mldsa44()?;
    let profile = CertificateBuilder::tls_server(
        DistinguishedName::new().common_name("pq.example"),
        [SubjectAltName::Dns("pq.example".into())],
        validity,
    );
    let leaf = issuer.issue(&profile, &leaf_key.public_key())?;
    assert_eq!(leaf.signature_scheme(), Some(SignatureScheme::MlDsa65));
    leaf.verify_signature_with(&issuer.public_key())?; // One signature, not path validation.
    Ok(())
}
```

Tests with OpenSSL 4.0.3 cover strict chain verification, CSRs for all three
ML-DSA parameter sets, and ML-DSA-65 PKCS#8 exchange.

The `oids` module exports RFC 9935 identifiers only for ML-KEM-512, ML-KEM-768,
and ML-KEM-1024. The crate does not implement ML-KEM key operations or issuance
for ML-KEM subject keys.

**📝 Enroll with a certificate authority.** Use the defaults or `pki,pem` for
this classical request. Send only `submission` to the certificate authority (CA).
Keep `key` in protected local storage if you need it after the process exits.

```rust
use neotales_x509::{
    CertificateRequest, DistinguishedName, KeyAlgorithm, RequestBuilder, SubjectAltName,
};

fn main() -> Result<(), neotales_x509::BuilderError> {
    let (request, key) = RequestBuilder::new(DistinguishedName::new().common_name("client.example"))
        .add_san(SubjectAltName::Dns("client.example".into()))
        .generate_and_sign(KeyAlgorithm::EcdsaP256)?;
    let submission = request.to_pem()?; // Send only this PEM to the CA.
    let verified = CertificateRequest::from_pem(&submission)?.verify_signature()?;
    assert!(verified.public_key().same_key(&key.public_key()));
    Ok(())
}
```

For a post-quantum CSR, pass `KeyAlgorithm::MlDsa65` with `pqc` enabled, as in the
[ML-DSA hierarchy](examples/pqc_pki.rs). See [CSR issuance](examples/csr_and_issue.rs)
for how the CA approves the subject and alternative names independently.
The [classical hierarchy](examples/pki_hierarchy.rs) produces a leaf-first PEM bundle.

**🔍 Inspect certificates or convert them for SSH.** Read subjects and extensions
with `Certificate::from_pem`. Ordinary OpenSSH does not accept RFC 6187 records.
Run the [authorized-key example](examples/der_to_authorized_key.rs) from a checkout
with a classical leaf certificate in DER, such as P-256. Do not use the ML-DSA leaf above.

```sh
cargo run --features ssh-x509 --example der_to_authorized_key -- leaf.der
```

## Licence

[MIT](LICENSE.md)
