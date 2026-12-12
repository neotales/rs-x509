# neotales-x509 contributor notes

Use Rust 1.100.0 and edition 2024. Preserve the crate's unsafe-code prohibition
and lint settings. Do not print or log private keys. Do not use emoji outside
the README.

Before submitting changes, run `cargo fmt --all -- --check`, `cargo clippy
--all-targets --all-features -- -D warnings`, `cargo test --all-targets
--all-features`, and `cargo test --doc` with and without `--all-features`.
Run `RUSTDOCFLAGS="-D warnings" cargo doc --all-features --no-deps`.

Check the feature matrix using `cargo check --no-default-features` and
`cargo check --no-default-features --features FEATURE` for each of `pem`,
`inspect`, `pqc`, `pki`, `pki,pem`, `pkcs12`, `pki,pem,pkcs12`,
`openssh-bcrypt`, `openssh-cert`, `ssh-mldsa`,
`ssh-x509`, `ssh-keypair`, `openssh-cert,inspect`, and `ssh-compat`. Also run
`cargo check` for the default features.

OpenSSL and OpenSSH interoperability tests require the corresponding executables
on `PATH`. Set `NEOTALES_REQUIRE_OPENSSL_PQC=1` with OpenSSL 4.0.3 to require
ML-DSA interoperability. A signature check does not validate an X.509 path or
authorize an OpenSSH identity. Keep the RFC 6187 codec separate from the
legacy wire format.

The default `pkcs12` feature uses the shared DER codec. Verify the PFX MAC
before decrypting any safe or key. Do not add legacy encryption or MAC
algorithms.
