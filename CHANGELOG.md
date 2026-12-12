# Changelog

All notable changes to `neotales-x509` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-12

### Added

- Added bounded PEM bundles, zeroizing PEM output, and caller-buffer and explicit-budget OpenSSH bcrypt derivation.
- Added DER-first certificate and chain inspection, explicit certificate signature checks, and external PKCS#10 parsing with proof-of-possession verification.
- Added the counted RFC 6187 chain and OCSP wire codec and CA-pinned OpenSSH `VerificationPolicy`.
- Added caller-owned `PrivateKey` and `PublicKey`, reusable `Issuer`, named PKI profiles, CRL distribution points, and `CertificateChain`.
- Added key-first `RequestBuilder`, external CSR parsing and proof-of-possession verification, and issuance using an explicitly approved certificate profile.
- Added CIDR `source-address` enforcement and a 2048-bit RSA floor to `VerificationPolicy`.

### Changed

- OpenSSH bcrypt derivation now returns `Zeroizing<Vec<u8>>` and defaults to a 4,096-round limit. Use `derive_key_with_max_rounds` for trusted offline data that needs a higher budget.
- PEM accepts LF and CRLF with ASCII whitespace only. Invalid requested labels and mismatched input labels are distinct errors.
- **Breaking:** Generate or import a `PrivateKey` independently of the builders. Use `RequestBuilder::sign` for CSRs, `CertificateBuilder::self_sign` for self-signing, and a reusable `Issuer` for approved issuance. Use `as_der` and `to_pem` in place of public certificate and CSR fields.
- **Breaking:** Defaults are `pki` and `pem`. Enable the SSH capabilities you use, or `ssh-compat` for all SSH modules.
- **Breaking:** The former `ssh::{to_ssh_wire, from_ssh_wire, to_authorized_key, from_authorized_key}` are now explicitly `*_legacy_*` APIs for the original nonstandard two-string format. Use the `*_rfc6187_*` APIs for counted chains.
- **Breaking:** OpenSSH embedded-key-only parsing and identity extraction are explicitly named untrusted operations. For CA-authenticated extraction, pass a `VerifiedCertificate` to `verified_openssh_certificate_to_x509_identity`.
- **Breaking:** `ssh_keypair_to_x509` now returns shared certificate and key types with explicit exports, and no longer depends on `rcgen` or `ring`.

### Security

- Unified structural DER checks across PEM and X.509 conversion, compare builder extension OIDs by canonical identity, and reject noncanonical SSH `mpint` encodings.
- Bound PEM input before allocating, avoid growing private PEM buffers, and explicitly enable zeroization for the Blowfish key schedule and SHA-2 state.
- Require critical CA Basic Constraints and certificate-signing Key Usage for issuers, enforce validity and path-length limits, and sign RSA artifacts with fallible, blinded operations without cloning private keys.
- Bound SSH certificate, key and list inputs before allocating or deriving keys. Require balanced RSA imports with consistent CRT fields, default to a 2048-bit RSA floor for CA-pinned verification, and validate allowed source-address and force-command options.
- Check ciphertext alignment before bcrypt and use checked UTC and duration arithmetic. Validate SAN, AIA, and CRL distribution points before issuance.

### Fixed

- Fixed positive RSA high-bit `mpint` round trips and acceptance of valid short ECDSA scalars whose encoding totals `2*N` bytes.
- Preserve a path-length constraint regardless of `.path_len().ca()` order and preserve non-20-byte issuer SKIs in the authority key identifier.
- Document the inclusive RFC 5280 `notAfter` boundary.

### Migration

- Replace builder-owned key generation and `build` with `PrivateKey::generate_*`, `CertificateBuilder::self_sign`, or `Issuer::issue`. Replace `build_request` with `RequestBuilder::sign(&key)`. Use `Issuer::issue_request` for verified requests and a CA-approved profile.
- Replace builder `.generate_ecdsa_p256()`, `.generate_ecdsa_p384()`, and `.generate_ecdsa_p521()` with `PrivateKey::generate_p256()`, `generate_p384()`, and `generate_p521()`. Import keys with `PrivateKey::from_pkcs8_der` or `from_pkcs8_pem` instead of the builder's `private_key_pkcs8_der` or `private_key_pem`. Replace `.issuer(&ca)?.build()` with a reusable `Issuer` and `issuer.issue(&profile, &key.public_key())`.
- Rename the former `ssh::to_ssh_wire` and `from_ssh_wire` to `to_legacy_ssh_wire` and `from_legacy_ssh_wire`; likewise use `to_legacy_authorized_key` and `from_legacy_authorized_key`. The `*_rfc6187_*` functions use counted chains and OCSP responses, not the legacy two-string format.
- Replace embedded-key-only OpenSSH identity conversion with the explicitly untrusted APIs, or use `ssh_cert::verify_certificate_with_policy` and `openssh_cert::verified_openssh_certificate_to_x509_identity` for CA-authenticated identity conversion.
- `openssh_bcrypt::derive_key` returns zeroizing output and has a 4,096-round default budget. Use `derive_key_with_max_rounds` for trusted input that needs a higher limit.
- Public errors marked `#[non_exhaustive]` require a wildcard arm in downstream matches.
- SSH functionality is no longer enabled by default. Consumers such as `age`, `ssh`, `vaults`, and `vaelimago` must select their needed SSH features; `features = ["ssh-compat"]` enables the complete previous SSH feature set.
- `rcgen` and `ring` have been removed.

For a compatibility migration in each consumer's `Cargo.toml`:

```toml
neotales-x509 = { version = "0.1", features = ["ssh-compat"] }
```

Replace `ssh-compat` with the narrower features the consumer actually uses.

## [0.0.0-alpha.7] - 2026-12-10

### Security

- Updated `p521` dependency requirement from `0.14.0` to `0.14.1` and ran `cargo update` to resolve `p521 0.14.1` (`RUSTSEC-2026-0662`), `ecdsa 0.17.1`, and `serde`/`serde_core`/`serde_derive` `1.0.230`.

### Changed

- Replaced Python helper scripts in `.github/workflows/` with VaelJS (`vjs`) via `.github/actions/setup-vjs` and `.github/scripts/`.

## [0.0.0-alpha.6]

### Changed

- Bumped the prerelease version without further code changes.

## [0.0.0-alpha.5]

### Added

- Added RFC 9881 ML-DSA and RFC 9935 ML-KEM OIDs and composite post-quantum OpenSSH certificate support.

### Security

- Enabled zeroization for cipher state.

## [0.0.0-alpha.4]

### Changed

- Updated `zeroize` to 1.9.2 and unified dependency requirements.

## [0.0.0-alpha.3] - 2026-12-03

### Security

- Updated `curve25519-dalek` to `5.1.0` in `Cargo.lock` to address `RUSTSEC-2026-0620` (Scalar Multiplication Arithmetic Bug in AVX-512 Backend).

## [0.0.0-alpha.2] - 2026-11-25

### Security

- Implemented `std::fmt::Debug` manually on `X509KeyPair` so `private_key_der` and `private_key_pem` render as `"[REDACTED]"` instead of exposing private key material.
- Migrated `rsa` from `0.9.10` to `0.10.0` (with the `pkcs1v15` feature), removing exposure to `RUSTSEC-2023-0071` (Marvin Attack) and deleting the advisory ignore from `deny.toml`.
- Pinned `zeroize` to `=1.9.1`.

### Added

- Added wide-prime RSA key import support (`rsa_uint_from_be` / `rsa_uint_to_be`) and explicit `1024..=16_384`-bit RSA modulus bounds checking in `ssh_cert` and `ssh_keypair`.
- Added unbalanced RSA fixtures (`tests/data/rsa-unbalanced-*`) and integration tests covering RSA certificate modulus limits (`tests/rsa_certificate_limits.rs`) and unbalanced RSA conversion rejection (`tests/rsa_unbalanced_conversion.rs`).

### Changed

- Pinned the Rust toolchain and declared MSRV (`package.rust-version`) to `1.100` (`1.100.0`).
- Updated package author metadata to `x0craft`, configured CI workflows to run on `dev` and feature branches, and scheduled daily dependency/advisory audits.

### Fixed

- Fixed the `X509KeyPair` snippet in `README.md` to call `private_key_pem.as_str()` when printing `Zeroizing<String>`.

## [0.0.0-alpha.1] - 2026-11-19

### Added

- Initial standalone prerelease of `neotales-x509`.
- Added X.509 object identifier constants (`ED25519_OID`, `ED25519_ALGORITHM_IDENTIFIER`, `oids`).
- Added legacy two-string DER certificate ↔ SSH wire/authorized-key conversions (`ssh`).
- Added OpenSSH v01 certificate parsing, serialization, signature verification, and X.509 identity conversion (`openssh_cert`, `ssh_cert`), supporting Ed25519, ECDSA (P-256, P-384, P-521), RSA, and ML-DSA.
- Added OpenSSH private/public keypair to self-signed X.509 certificate and PKCS#8 conversion (`ssh_keypair_to_x509`), including `openssh_bcrypt` decryption.
- Added single-block PEM encoding and decoding (`pem`).
- Added CI, `cargo-deny` / `cargo-audit`, and OIDC trusted-publishing release workflows.
