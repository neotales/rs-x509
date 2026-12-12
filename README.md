# neotales-x509

Issue and inspect X.509 certificates, exchange PKCS#10 requests, and encode PEM. Opt in to SSH certificate transport, OpenSSH CA-pinned verification, or OpenSSH key-pair conversion. This crate does not validate PKIX paths or revocation status.

By [x0craft](https://github.com/x0craft).

![Neotales](https://github.com/neotales/brand/raw/main/assets/logo.png)

**Parse X.509, keep the trust decision.** The identifiers, the wire format, and the places where a certificate is not quite DER are the hard part. This crate does that work. You still choose who to trust.

## Install 📦

```sh
cargo add neotales-x509
```

## Cargo features

The defaults are `pki` and `pem`. Disable default features for the dependency-free OID catalog or to choose only the capabilities you need.

| Feature | Capability |
| --- | --- |
| `pem` | Bounded PEM blocks and bundles |
| `inspect` | DER certificate and CSR inspection and signature checks |
| `pki` | Key generation and import, certificate issuance, and CSR signing; includes `inspect` |
| `ssh-x509` | Counted RFC 6187 transport and a separate legacy two-string codec |
| `openssh-cert` | Classical OpenSSH v01 parsing and CA-pinned verification; the `openssh_cert` conversion adapter also requires `inspect` |
| `ssh-mldsa` | ML-DSA and composite SSH certificate algorithms; includes `openssh-cert` |
| `openssh-bcrypt` | OpenSSH bcrypt key derivation |
| `ssh-keypair` | OpenSSH, PKCS#1, and PKCS#8 import and self-signed conversion; includes `pki`, `pem`, and `openssh-bcrypt` |
| `ssh-compat` | All SSH features |

## Convert a DER certificate

The included example takes an RSA or NIST ECDSA leaf in DER and writes a counted RFC 6187 authorized-key record:

```sh
cargo run --no-default-features --features ssh-x509 --example der_to_authorized_key -- certificate.der
```

For existing two-string records, use `ssh::{to_legacy_ssh_wire, from_legacy_ssh_wire, to_legacy_authorized_key, from_legacy_authorized_key}`. These functions preserve the nonstandard legacy format, including its Ed25519 name. RFC 6187 does not define an Ed25519 key algorithm.

## Verify and convert OpenSSH certificates

Use `ssh_cert::verify_certificate_with_policy` with your trusted CA key, expected role and principal, and verification time. Critical options are rejected by default. If you allow one, follow `VerificationPolicy`'s enforcement requirements. Pass the verified result to `openssh_cert::verified_openssh_certificate_to_x509_identity` to retain the signer and restrictions. `parse_untrusted_embedded_key` and `untrusted_openssh_certificate_to_x509_identity` check integrity against the embedded key, not against a trusted CA.

`openssh_cert::x509_to_openssh_certificate` is a raw signer. Authorize the source X.509 certificate, principal mapping, and lifetime before calling it.

## Import an OpenSSH key pair

With `ssh-keypair` enabled, `ssh_keypair_to_x509` imports matching Ed25519, P-256 or balanced RSA keys. It accepts unencrypted OpenSSH containers and legacy bcrypt/AES-256-CTR containers. The result exposes `certificate()`, `private_key()`, and `public_key()`; call `private_key().to_pkcs8_pem()` only when you need an unencrypted, zeroizing export. Never log or print that export.

## Test 🧪

```sh
cargo test --all-features
```

The Unix interop tests require OpenSSH `ssh-keygen` on `PATH`.

## Licence 📜

MIT. See [LICENSE.md](LICENSE.md).
