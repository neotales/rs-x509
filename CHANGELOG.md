# Changelog

All notable changes to `neotales-x509` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.0] - 2026-12-20

### Added
- **X.509 v2 CRLs (`Crl`, `CrlBuilder`, `RevokedCertificate`, `CrlReason`, `Issuer::issue_crl`):**
  direct v2 CRL generation and inspection with `KeyUsage::CRL_SIGN` enforcement,
  AKI and optional `cRLNumber` extensions, and DER/PEM export.
- **Name Constraints (`NameConstraints`, `GeneralSubtree`):** CA-only critical
  RFC 5280 §4.2.1.10 Name Constraints extension generation with DNS, email, URI,
  and canonical IPv4/IPv6 CIDR helpers.
- **Self-issued CA rollover:** `Issuer::issue_rollover_ca` and
  `Issuer::issue_rollover_ca_at` preserve `pathLenConstraint` for self-issued CA
  rollover certificates (`subject == issuer`) per RFC 5280 §6.1.4 without
  altering `Issuer::issue_at`.
- **Key formats & hardening:**
  - Encrypted PKCS#8 (`ENCRYPTED PRIVATE KEY`) export and import via PBES2
    (`PBKDF2-HMAC-SHA256` + `AES-256-CBC`) under `pkcs12`.
  - General PKI import adapters for PKCS#1 (`PrivateKey::from_pkcs1_der` /
    `from_pkcs1_pem`) and SEC1 (`PrivateKey::from_sec1_der` / `from_sec1_pem`).
  - Optional 20-base Miller-Rabin RSA probable-primality check
    (`PrivateKey::verify_rsa_primality`).
- **OpenSSH `0.2.0` ergonomics & single-pass verification:**
  - `ssh_cert::verify_parsed_certificate` and `verify_parsed_certificate_with_policy`
    to avoid double-parsing certificates after `known_hosts`/principal lookups.
  - Read-only `VerificationPolicy` getters (`ca_key_blob`, `certificate_type`,
    `principal`, `now`, `client_ip_addr`, `allows_force_command`,
    `allows_legacy_1024_rsa`).
  - Typed `OpenSshCertRequest` builders (`user`, `host`, `with_nonce`,
    `force_command`, `source_address`, `add_extension`, `permit_*`).
- **Performance, memory, and usability:**
  - Opt-in `simd` Cargo feature (`ed25519-dalek?/fast`).
  - Streaming PEM decode fast path removing intermediate whitespace-stripped heap
    allocations.
  - Zero-copy `Certificate` views (`tbs_der`, `signature_bytes`,
    `subject_key_identifier_bytes`, `authority_key_identifier_bytes`) and
    `CertificateChain::from_unordered`.

## [0.1.0] - 2026-12-12

### Added

- Added bounded PEM bundles, zeroizing PEM output, and caller-buffer and explicit-budget OpenSSH bcrypt derivation.
- Added DER-first certificate and chain inspection, explicit signature checks, and external PKCS#10 proof-of-possession verification with lazy extension inspection.
- Added `Rfc6187Chain` for counted certificate and OCSP wire transport and `VerificationPolicy` for CA-pinned OpenSSH verification.
- Added caller-owned `PrivateKey` and `PublicKey`, reusable `Issuer`, named PKI profiles, CRL distribution points, and `CertificateChain`.
- Added key-first `RequestBuilder` and CA issuance using an independently approved certificate profile.
- Added RFC 9881 ML-DSA-44, ML-DSA-65, and ML-DSA-87 certificate and CSR signing and inspection. The `pqc` feature also supports verification without `pki`.
- ML-DSA PKCS#8 imports accept seed-only, expanded-only, and combined keys. Export uses seed-only when a seed is available and expanded-only otherwise.
- Added `oids::ML_KEM_*_ALGORITHM_IDENTIFIER` re-exports as aliases for the existing RFC 9935 constants. They do not add ML-KEM key operations.
- Added `Pkcs12Builder`, `Pkcs12`, `Pkcs12ImportPolicy`, and `Pkcs12Error` for PFX export and import. PBES2 uses PBKDF2-HMAC-SHA256 with AES-256-CBC; the SHA-256 MAC uses the separate RFC 7292 Appendix B KDF. `Pkcs12::additional_certificates` returns unvalidated certificates in wire order, not trust anchors or a validated chain. The README and PKI hierarchy example show both PEM and PFX export.

### Changed

- OpenSSH bcrypt derivation returns `Zeroizing<Vec<u8>>` and defaults to 4,096 rounds and 8,192 total blocks (`rounds × ceil(output_len / 32)`). `derive_key_with_max_rounds` retains the default block limit; `derive_key_with_limits` configures both for trusted offline data. SSH key-pair import reports `KdfWorkLimitExceeded` separately from a decryption failure.
- PEM accepts LF and CRLF with ASCII whitespace only. Invalid requested labels and mismatched input labels are distinct errors.
- Defaults are `pki`, `pem`, `pqc`, and `pkcs12`. For classical-only issuance without PFX support, enable `pki` and `pem` without default features. docs.rs builds all features.
- Updated CI scripts to VaelJS 0.0.0-alpha.15 and replaced the tag check's TOML parser with Cargo metadata.
- `ssh_keypair_to_x509` returns shared certificate and key types with explicit exports. This crate no longer depends on `rcgen`, `ring`, or `x509-parser`.

### Security

- Unified structural DER checks across PEM and X.509 conversion, compare builder extension OIDs by canonical identity, and reject noncanonical SSH `mpint` encodings.
- Bound PEM input before allocating, avoid growing private PEM buffers, and explicitly enable zeroization for the Blowfish key schedule and SHA-2 state.
- Require critical CA Basic Constraints and certificate-signing Key Usage for issuers, enforce validity and path-length limits, and sign RSA artifacts with fallible, blinded operations without cloning private keys.
- Bound SSH inputs before allocating or deriving keys, check ciphertext alignment, and require balanced RSA imports with consistent CRT fields. CA-pinned verification defaults to a 2048-bit RSA floor.
- Reject unknown critical options and user-only `source-address` or `force-command` on host certificates. `VerificationPolicy::client_ip` opts into `source-address` and checks strict CIDRs against the trusted peer address. `force-command` requires explicit opt-in and caller enforcement.
- Bound certificate and CSR object counts and the size of signed output before signing. Reject requests containing PKCS#9 `challengePassword`. Use zeroizing buffers for Ed25519 PKCS#8 import and export.
- Enforce subject key-family Key Usage, a sole and critical `timeStamping` EKU, and stricter SAN, AIA, and CRL distribution point syntax.
- Reject inconsistent expanded-only ML-DSA keys, noncanonical PKCS#8 attributes, and imported certificates that violate the RFC 9881 subject-key profile.
- Authenticate PFX input before decryption, bound DER size and KDF work, and reject legacy protection algorithms and certificate-key mismatches. Strict import requires at least 2,048 iterations and eight salt bytes per KDF and rejects empty passphrases by default.
- Validate RFC 6187 leaf key contents, matching certificate signature identifiers, and OCSP status/response framing. Legacy SHA-1 RSA selection is explicit.
- Manual release dispatch checks and dry-runs only, including when dispatched on a tag.

### Fixed

- Fixed positive RSA high-bit `mpint` round trips and acceptance of valid short ECDSA scalars whose encoding totals `2*N` bytes.
- Preserve non-20-byte issuer SKIs in the authority key identifier and use checked validity arithmetic. X.509 `notAfter` is inclusive.

### Migration

- Build a checked `Validity::new(not_before, not_after)` or `Validity::from_now(duration)` and pass it to `CertificateBuilder::new(subject, validity)` instead of chaining `.subject()` and `.validity()`. Replace separate CA and path length setters with `ca_with_path_len(Option<u8>)` or `CertificateBuilder::intermediate_ca(subject, validity, limit)`. Convert former `Option<u32>` limits with a checked `u8` conversion.
- Generate keys with `PrivateKey::generate_ed25519`, `generate_p256`, `generate_p384`, `generate_p521`, or `generate_rsa`. Replace the builder's `private_key_pkcs8_der` or `private_key_pem` with `PrivateKey::from_pkcs8_der` or `from_pkcs8_pem`. Use `self_sign(&key)` for self-signing and `RequestBuilder::sign(&key)` instead of `build_request`.
- Replace `IssuerMaterial` with `Issuer::new(certificate, private_key)` or `Issuer::from_pem`. Replace `.issuer(&ca)?.build()` with `issuer.issue(&profile, &key.public_key())`. For a verified request use `issuer.issue_request(&verified, &approved)`. Use `as_der`, `to_pem`, and `to_pkcs8_pem` in place of direct fields. Replace `SigningHash` and `RsaPadding` with `SignatureScheme`, for example `SignatureScheme::RsaPssSha256`.
- Replace `CertificateChain::intermediates()` with `after_leaf()`. It returns the unvalidated tail, including a root if one was supplied. `CertificateBuilder::tls_server` accepts arrays as well as vectors, and `CertificateBuilder::email` takes the mailbox string instead of a `SubjectAltName`.
- Rename `ssh::to_ssh_wire` and `from_ssh_wire` to `to_legacy_ssh_wire` and `from_legacy_ssh_wire`; likewise use `to_legacy_authorized_key` and `from_legacy_authorized_key`. For RFC 6187 use `Rfc6187Chain` with the `*_rfc6187_*` functions; they do not read the legacy two-string format.
- Rename `openssh_cert::parse` to `parse_untrusted_embedded_key`, `openssh_certificate_to_x509_identity` to `untrusted_openssh_certificate_to_x509_identity` for non-authentication use, and `OpenSshCertKind` to `OpenSshCertificateKind`. `openssh_cert::to_wire` is infallible. For authenticated identity extraction, call `ssh_cert::verify_certificate_with_policy(&wire, &policy)?` and pass `&verified` to `openssh_cert::verified_openssh_certificate_to_x509_identity`.
- Rename `x509_to_openssh_certificate` to `sign_openssh_certificate_from_unvalidated_x509` when deliberately using X.509 as an unchecked source of key and validity. Prefer `sign_openssh_certificate(&ca_seed, &subject_key, valid_after, valid_before, &request)` with a caller-authorized key and interval.
- Public errors marked `#[non_exhaustive]` require a wildcard arm in downstream matches.

#### Consumer-specific dependency and source changes

`ssh-compat` restores feature availability, not old signatures or acceptance
policy. Use the following narrower configurations:

- **`neotales-age`**: use `version = "0.1", default-features = false, features = ["openssh-bcrypt"]`.
  In `src/ssh.rs`, use the derived key directly instead of `Zeroizing::new(derived)`.
  Retain the `EmptyPassword` mapping and wildcard. Report `RoundsExceedLimit` as
  a work-budget refusal for encrypted keys above 4,096 rounds, not a passphrase failure.
- **`neotales-ssh`**: use `version = "0.1", default-features = false, features = ["openssh-cert", "ssh-mldsa", "openssh-bcrypt"]`.
  Remove the extra zeroizing wrapper in `src/openssh_key.rs`, map `RoundsExceedLimit`,
  and add a wildcard for the non-exhaustive KDF error (including `BlocksExceedLimit`).
  Keep the certificate re-exports in `src/cert.rs` as re-exports to preserve
  type identity. Expose `VerificationPolicy` for peer-IP and other explicit
  policy settings; the existing verifier now applies the RSA floor.
- **`neotales-vaults`**: use `version = "0.1", optional = true, default-features = false, features = ["pem"]`.
  Keep the existing validation in `src/crypto.rs`. Use `pem::encode_zeroizing`
  directly for private-key PEM and retain zeroizing ownership of decoded private
  DER. Its separate `rcgen` and `x509-parser` dependencies are unaffected.
- **`vaelimago-ssh`**: use `version = "0.1", default-features = false, features = ["pki", "pem", "openssh-cert"]`.
  In `crates/vaelimago-ssh/src/certs.rs`, replace
  `new().subject().validity().generate_ed25519().build()` with checked `Validity`,
  separate `PrivateKey::generate_ed25519()`, and
  `CertificateBuilder::new(subject, validity).self_sign(&key)`. Return
  `cert.to_pem()` and `key.to_pkcs8_pem()` instead of direct fields. Use the
  actual DNS or IP SAN, not just a common name, for hostname-verified HTTPS.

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
