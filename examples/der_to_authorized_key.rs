//! Print the RFC 6187 authorized-key line for a DER X.509 certificate.
//!
//! RFC 6187 uses counted certificate and OCSP lists. The separate legacy
//! two-string format is not RFC 6187; use the `ssh::to_legacy_*` functions
//! only when compatibility with that format is required.

use neotales_x509::ssh::{Rfc6187Chain, to_rfc6187_authorized_key};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let certificate_path = std::env::args_os().nth(1).ok_or(
        "usage: cargo run --features ssh-x509 --example der_to_authorized_key -- <certificate.der>",
    )?;
    let certificate_der = std::fs::read(certificate_path)?;
    let chain = Rfc6187Chain::from_certificates(vec![certificate_der])?;
    let authorized_key = to_rfc6187_authorized_key(&chain)?;
    println!("{authorized_key}");
    Ok(())
}
