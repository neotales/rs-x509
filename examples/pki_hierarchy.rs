//! Issue a private hierarchy and print public certificate information.

use neotales_x509::{
    CertificateBuilder, CertificateChain, DistinguishedName, Issuer, PrivateKey, SubjectAltName,
    Validity,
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
    let root = Issuer::new(root, root_key)?;

    let intermediate_key = PrivateKey::generate_p256()?;
    let intermediate_cert = root.issue(
        &CertificateBuilder::intermediate_ca(
            DistinguishedName::new().common_name("Example Intermediate"),
            validity,
            Some(0),
        ),
        &intermediate_key.public_key(),
    )?;
    let intermediate = Issuer::new(intermediate_cert, intermediate_key)?;

    let server_key = PrivateKey::generate_p256()?;
    let server = intermediate.issue(
        &CertificateBuilder::tls_server(
            DistinguishedName::new().common_name("service.example"),
            vec![
                SubjectAltName::Dns("service.example".into()),
                SubjectAltName::Ip("127.0.0.1".parse()?),
            ],
            validity,
        ),
        &server_key.public_key(),
    )?;
    let client_key = PrivateKey::generate_p256()?;
    let client = intermediate.issue(
        &CertificateBuilder::tls_client(
            DistinguishedName::new().common_name("Example Client"),
            validity,
        ),
        &client_key.public_key(),
    )?;
    server.verify_signature_with(&intermediate.public_key())?;
    client.verify_signature_with(&intermediate.public_key())?;
    intermediate
        .certificate()
        .verify_signature_with(&root.public_key())?;
    root.certificate()
        .verify_signature_with(&root.public_key())?;

    println!("Subject: {:?}", server.subject()?);
    println!("SANs: {:?}", server.subject_alt_names());
    println!("Validity: {:?}", server.validity());
    println!(
        "Authority key identifier: {:?}",
        server.authority_key_identifier()
    );
    let chain = CertificateChain::new(vec![
        server,
        intermediate.certificate().clone(),
        root.certificate().clone(),
    ])?;
    println!("Certificates after the leaf: {}", chain.after_leaf().len());
    println!("{}", chain.to_pem()?);
    Ok(())
}
