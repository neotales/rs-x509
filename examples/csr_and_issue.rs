//! Retain a requester key, verify a CSR, and issue an approved certificate.

use neotales_x509::{
    CertificateBuilder, CertificateRequest, DistinguishedName, Issuer, PrivateKey, RequestBuilder,
    SubjectAltName, Validity,
};
use time::Duration;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let validity = Validity::from_now(Duration::days(30))?;
    let ca_key = PrivateKey::generate_ed25519()?;
    let ca =
        CertificateBuilder::root_ca(DistinguishedName::new().common_name("Example CA"), validity)
            .self_sign(&ca_key)?;
    let issuer = Issuer::new(ca, ca_key)?;

    let key = PrivateKey::generate_p256()?;
    let request = RequestBuilder::new(DistinguishedName::new().common_name("service.example"))
        .add_san(SubjectAltName::Dns("service.example".into()))
        .sign(&key)?;
    let submission = request.to_pem()?;
    println!("{submission}");

    let verified = CertificateRequest::from_pem(&submission)?.verify_signature()?;
    println!("Requested subject: {:?}", verified.subject()?);
    println!("Requested SANs: {:?}", verified.requested_sans());
    // The CA authorizes these values independently of the request.
    let approved = CertificateBuilder::tls_server(
        DistinguishedName::new().common_name("service.example"),
        vec![SubjectAltName::Dns("service.example".into())],
        validity,
    );
    let certificate = issuer.issue_request(&verified, &approved)?;
    assert!(certificate.public_key()?.same_key(&key.public_key()));
    certificate.verify_signature_with(&issuer.public_key())?;
    println!("{}", certificate.to_pem()?);
    Ok(())
}
