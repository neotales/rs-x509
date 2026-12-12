# Changelog

All notable changes to `neotales-x509` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Added bounded PEM bundles, zeroizing PEM output, and caller-buffer and explicit-budget OpenSSH bcrypt derivation.
- Added DER-first certificate and chain inspection, explicit certificate signature checks, and external PKCS#10 parsing with proof-of-possession verification.
- Added the counted RFC 6187 chain and OCSP wire codec and CA-pinned OpenSSH `VerificationPolicy`.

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

## [0.0.0-alpha.7] - 2026-12-10

### Security

- Updated `p521` dependency requirement from `0.14.0` to `0.14.1` and ran `cargo update` to resolve `p521 0.14.1` (`RUSTSEC-2026-0662`), `ecdsa 0.17.1`, and `serde`/`serde_core`/`serde_derive` `1.0.230`.

### Changed

- Replaced Python helper scripts in `.github/workflows/` with VaelJS (`vjs`) via `.github/actions/setup-vjs` and `.github/scripts/`.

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
