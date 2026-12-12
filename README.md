# neotales-x509

Issue and inspect classical (Ed25519, ECDSA, RSA) and [post-quantum](#what-pq-and-pqc-mean) ([ML-DSA](#ml-dsa-44-ml-dsa-65-and-ml-dsa-87)) X.509 certificates, create and sign PKCS#10 certificate signing requests (CSRs), export PEM and PFX (PKCS#12), and convert SSH certificates and keys.

[![Neotales](https://github.com/neotales/brand/raw/main/assets/logo.png)](https://github.com/neotales/rs-x509)

[![crates.io](https://img.shields.io/crates/v/neotales-x509.svg)](https://crates.io/crates/neotales-x509) [![docs.rs](https://docs.rs/neotales-x509/badge.svg)](https://docs.rs/neotales-x509) [![CI](https://github.com/neotales/rs-x509/actions/workflows/ci.yml/badge.svg)](https://github.com/neotales/rs-x509/actions/workflows/ci.yml)

By [x0craft](https://github.com/x0craft).

## Install

```sh
cargo add neotales-x509
```

The defaults are `pki`, `pem`, `pqc`, and `pkcs12`. For classical issuance with
PEM only, use `--no-default-features --features pki,pem`. For classical issuance
with both PEM and PFX exports, as in the first example, use
`--no-default-features --features pki,pem,pkcs12`. To inspect and verify
without issuance, use `--no-default-features --features pqc` for classical and
ML-DSA DER, or `--no-default-features --features inspect,pem` for classical DER and PEM.
Run `cargo add time` for the certificate issuance examples.

SSH support is opt-in through `openssh-cert`, `ssh-mldsa`, `ssh-x509`,
`ssh-keypair`, and `openssh-bcrypt`.

## What you can do

**🔐 Build a CA, intermediate CA, and server certificate, and export PEM and PFX.**
The root signs the intermediate. The intermediate can issue server certificates
but cannot add another intermediate (`Some(0)`). The server certificate has DNS
and IP subject alternative names (SANs).

The example produces in-memory PFX DER bytes and PEM text for you to save as
needed. The PEM chain starts with the server certificate; keep the root PEM
separate for trust configuration. The PKCS#8 PEM key is unencrypted and needs
protected storage. Never print private keys or passphrases. PFX bundles the
server key, certificate, and chain under one passphrase. Use a strong, unique
passphrase when exporting a real key.

```rust
use neotales_x509::{
    CertificateBuilder, CertificateChain, DistinguishedName, Issuer, Pkcs12Builder, PrivateKey,
    SubjectAltName, Validity,
};
use time::Duration;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let validity = Validity::from_now(Duration::days(30))?;
    let root_key = PrivateKey::generate_ed25519()?;
    let root = CertificateBuilder::root_ca(
        DistinguishedName::new().common_name("Example Root"),
        validity,
    )
    .self_sign(&root_key)?;
    let root_issuer = Issuer::new(root.clone(), root_key)?;

    let intermediate_key = PrivateKey::generate_p256()?;
    let intermediate = root_issuer.issue(
        &CertificateBuilder::intermediate_ca(
            DistinguishedName::new().common_name("Example Intermediate"),
            validity,
            Some(0),
        ),
        &intermediate_key.public_key(),
    )?;
    let intermediate_issuer = Issuer::new(intermediate.clone(), intermediate_key)?;

    let server_key = PrivateKey::generate_p256()?;
    let server = intermediate_issuer.issue(
        &CertificateBuilder::tls_server(
            DistinguishedName::new().common_name("service.example"),
            [
                SubjectAltName::Dns("service.example".into()),
                SubjectAltName::Ip("127.0.0.1".parse()?),
            ],
            validity,
        ),
        &server_key.public_key(),
    )?;
    // One signature, not path validation.
    server.verify_signature_with(&intermediate_issuer.public_key())?;
    // One signature, not path validation.
    intermediate.verify_signature_with(&root_issuer.public_key())?;

    let pfx = Pkcs12Builder::new(&server, &server_key)?
        .chain([&intermediate, &root])
        .friendly_name("service.example")
        .build("change-me-passphrase")?;
    let server_chain_pem = CertificateChain::new(vec![server, intermediate])?.to_pem()?;
    let root_pem = root.to_pem()?;
    let server_key_pem = server_key.to_pkcs8_pem()?;
    assert!(server_chain_pem.contains("BEGIN CERTIFICATE"));
    assert!(root_pem.contains("BEGIN CERTIFICATE"));
    assert!(server_key_pem.starts_with("-----BEGIN PRIVATE KEY-----"));
    assert!(!pfx.is_empty());
    Ok(())
}
```

`verify_signature_with` checks one signature, not a full [RFC 5280](https://www.rfc-editor.org/rfc/rfc5280) certification path.
From a checkout, run the [PKI hierarchy example](examples/pki_hierarchy.rs)
with `cargo run --example pki_hierarchy`.

**⚛️ Issue post-quantum ML-DSA certificates ([RFC 9881](https://www.rfc-editor.org/rfc/rfc9881)).**
This CA uses [ML-DSA-65](#ml-dsa-44-ml-dsa-65-and-ml-dsa-87) to sign a certificate
for an ML-DSA-44 TLS server key. See [what PQ and PQC mean](#what-pq-and-pqc-mean)
and the [ML-DSA hierarchy example](examples/pqc_pki.rs).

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
    // One signature, not path validation.
    leaf.verify_signature_with(&issuer.public_key())?;
    Ok(())
}
```

Tests with OpenSSL 4.0.3 cover strict chain verification, CSRs for all three
ML-DSA parameter sets, and bidirectional ML-DSA-65 PKCS#8 and PKCS#12 exchange.
[ML-KEM](#ml-kem-512-ml-kem-768-and-ml-kem-1024) is a separate family. The crate
provides [RFC 9935](https://www.rfc-editor.org/rfc/rfc9935) identifiers for it in `oids`.

**📝 Create a CSR for a certificate authority and sign incoming CSRs.** Send
only `submission` to the CA. Keep `key` in protected local storage if you need
it after the process exits. Verifying the request signature proves possession
of the key, not control of the requested DNS name.

```rust
use neotales_x509::{
    CertificateRequest, DistinguishedName, KeyAlgorithm, RequestBuilder, SubjectAltName,
};

fn main() -> Result<(), neotales_x509::BuilderError> {
    let (request, key) =
        RequestBuilder::new(DistinguishedName::new().common_name("client.example"))
            .add_san(SubjectAltName::Dns("client.example".into()))
            .generate_and_sign(KeyAlgorithm::EcdsaP256)?;
    let submission = request.to_pem()?;
    let verified = CertificateRequest::from_pem(&submission)?.verify_signature()?;
    assert!(verified.public_key().same_key(&key.public_key()));
    Ok(())
}
```

For a post-quantum CSR, pass `KeyAlgorithm::MlDsa65` with `pqc` enabled.
See [CSR issuance](examples/csr_and_issue.rs) for `Issuer::issue_request` and how
the CA approves the subject and alternative names independently.

**🔍 Inspect certificates and convert classical certificates for SSH.**
Use `Certificate::from_pem` to inspect a certificate. Use `Pkcs12::from_der`
to authenticate and decrypt a PBES2 (PBKDF2-HMAC-SHA256 and AES-256-CBC) and
SHA-256 MAC PFX bundle.
`openssh-cert` handles OpenSSH certificates. `ssh-mldsa` adds verify-only support
for Go-vendor pure ML-DSA and the OpenSSH composites `ssh-mldsa44-ed25519` and
`ssh-mldsa87-p384`, independent of X.509 `pqc`.

Ordinary OpenSSH does not accept [RFC 6187](https://www.rfc-editor.org/rfc/rfc6187)
records. Run the [`ssh-x509` conversion example](examples/der_to_authorized_key.rs)
from a checkout with a classical leaf certificate in DER, such as P-256.

```sh
cargo run --features ssh-x509 --example der_to_authorized_key -- leaf.der
```

## Algorithms and post-quantum terms

### What PQ and PQC mean

PQ means *post-quantum*. PQC means [post-quantum cryptography](https://en.wikipedia.org/wiki/Post-quantum_cryptography).
PQC public-key algorithms aim to resist attacks from classical computers and
future quantum computers large enough to run attacks like Shor's algorithm,
which would break RSA and elliptic-curve cryptography.

### ML-DSA-44, ML-DSA-65, and ML-DSA-87

ML-DSA stands for Module-Lattice-Based Digital Signature Algorithm. It
standardizes the algorithm formerly known as CRYSTALS-Dilithium. Use it to
sign certificates and CSRs where the software that verifies them supports
ML-DSA. The parameter sets trade larger keys and signatures for a higher
NIST security category.

| Parameter set | NIST category | Public key | Signature |
| ------------- | ------------: | ---------: | --------: |
| ML-DSA-44     |             2 |    1,312 B |   2,420 B |
| ML-DSA-65     |             3 |    1,952 B |   3,309 B |
| ML-DSA-87     |             5 |    2,592 B |   4,627 B |

See [NIST FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) and
[ML-DSA on Wikipedia](https://en.wikipedia.org/wiki/ML-DSA).

### ML-KEM-512, ML-KEM-768, and ML-KEM-1024

ML-KEM stands for Module-Lattice-Based Key-Encapsulation Mechanism. It
standardizes the algorithm formerly known as CRYSTALS-Kyber. Two parties can
use it to establish a shared secret for encryption. It cannot sign a certificate
or a conventional CSR. ML-KEM-512, ML-KEM-768, and ML-KEM-1024 are NIST
categories 1, 3, and 5, respectively. NIST recommends ML-KEM-768 as the default
parameter set in [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final).

For ML-KEM, `neotales-x509` exports only the object identifiers and DER
algorithm identifiers in `oids`. It does not perform ML-KEM key operations or
issue certificates with ML-KEM subject keys.
See [Kyber on Wikipedia](https://en.wikipedia.org/wiki/Kyber).

### Classical algorithms and related standards

- **Ed25519** is an Edwards-curve signature algorithm with compact keys and signatures.
  See [RFC 8410](https://www.rfc-editor.org/rfc/rfc8410) and [EdDSA](https://en.wikipedia.org/wiki/EdDSA#Ed25519).
- **ECDSA** signs with NIST P-256, P-384, or P-521 keys.
  See [RFC 5480](https://www.rfc-editor.org/rfc/rfc5480) and [ECDSA](https://en.wikipedia.org/wiki/Elliptic_Curve_Digital_Signature_Algorithm).
- **RSA** can sign with PKCS#1 v1.5 or PSS padding.
  See [RFC 8017](https://www.rfc-editor.org/rfc/rfc8017) and [RSA](https://en.wikipedia.org/wiki/RSA_cryptosystem).

Format references:
[PKCS#10 CSR, RFC 2986](https://www.rfc-editor.org/rfc/rfc2986),
[PEM, RFC 7468](https://www.rfc-editor.org/rfc/rfc7468),
[PKCS#8 keys, RFC 5958](https://www.rfc-editor.org/rfc/rfc5958),
and [PKCS#12 (PFX), RFC 7292](https://www.rfc-editor.org/rfc/rfc7292) with
[password-based encryption, RFC 8018](https://www.rfc-editor.org/rfc/rfc8018).

## Licence

[MIT](LICENSE.md)
