# neotales-x509

Issue and inspect classical and RFC 9881 post-quantum ML-DSA X.509 certificates and PKCS#10 CSRs, read and write strict PEM, and convert X.509 and SSH formats.

[![Neotales](https://github.com/neotales/brand/raw/main/assets/logo.png)](https://github.com/neotales/rs-x509)

[![crates.io](https://img.shields.io/crates/v/neotales-x509.svg)](https://crates.io/crates/neotales-x509) [![docs.rs](https://docs.rs/neotales-x509/badge.svg)](https://docs.rs/neotales-x509) [![CI](https://github.com/neotales/rs-x509/actions/workflows/ci.yml/badge.svg)](https://github.com/neotales/rs-x509/actions/workflows/ci.yml)

By [x0craft](https://github.com/x0craft).

## Install

```sh
cargo add neotales-x509
```

The defaults are `pki`, `pem`, and `pqc`. For classical-only issuance, add
`--no-default-features --features pki,pem` to the command. For inspection without
issuance, use `--no-default-features --features inspect,pem`. Add `pqc` to
inspect and verify ML-DSA certificates and CSRs without key generation.
Run `cargo add time` for the samples.

SSH support is opt-in. Use `openssh-cert` for OpenSSH v01 verification and
`ssh-mldsa` for ML-DSA and the composite schemes `mldsa44-ed25519` and
`mldsa87-p384`. Use `ssh-x509` for RFC 6187 records, `ssh-keypair` for
key-pair conversion, or `openssh-bcrypt` for the bcrypt KDF.

## What you can do

**⚛️ Issue post-quantum ML-DSA certificates (RFC 9881).** This CA uses
ML-DSA-65 to sign a certificate for an ML-DSA-44 TLS server key.

```rust
use neotales_x509::{
	CertificateBuilder, DistinguishedName, Issuer, PrivateKey, SubjectAltName, Validity,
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
	leaf.verify_signature_with(&issuer.public_key())?; // One signature, not path validation.
	Ok(())
}
```

Certificates, CSRs, and PKCS#8 keys support ML-DSA-44, ML-DSA-65, and
ML-DSA-87 and interoperate with OpenSSL 4+. See the [PQ hierarchy example](examples/pqc_pki.rs).
The `oids` module also exports RFC 9935 OIDs and DER algorithm identifiers for
ML-KEM-512, ML-KEM-768, and ML-KEM-1024. ML-KEM is for key encapsulation.

**Enroll with a certificate authority.** Send the CSR PEM and keep the
private key. The CA verifies possession of the key and approves the subject
and SAN independently.

```rust
use neotales_x509::{CertificateRequest, DistinguishedName, KeyAlgorithm, RequestBuilder};

fn main() -> Result<(), neotales_x509::BuilderError> {
	let (request, key) = RequestBuilder::new(DistinguishedName::new().common_name("client.example"))
		.generate_and_sign(KeyAlgorithm::EcdsaP256)?;
	let submission = request.to_pem()?;
	let verified = CertificateRequest::from_pem(&submission)?.verify_signature()?;
	assert!(verified.public_key().same_key(&key.public_key()));
	Ok(())
}
```

See [CSR issuance](examples/csr_and_issue.rs) for `Issuer::issue_request`
and the [classical hierarchy](examples/pki_hierarchy.rs) for a leaf-first PEM bundle.

**Inspect certificates or convert them for SSH.** Read subjects, SANs, and
extensions with `Certificate::from_pem`. For RFC 6187, run the
[authorized-key example](examples/der_to_authorized_key.rs):

```sh
cargo run --features ssh-x509 --example der_to_authorized_key -- leaf.der
```

Ordinary OpenSSH does not consume RFC 6187 records.

## Licence

[MIT](LICENSE.md)
