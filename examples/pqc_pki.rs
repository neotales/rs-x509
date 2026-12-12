//! Issue an ML-DSA hierarchy and verify a PKCS#10 request.

use neotales_x509::{
    BuilderError, CertificateBuilder, CertificateRequest, DistinguishedName, Issuer, KeyAlgorithm,
    PrivateKey, RequestBuilder, SubjectAltName, Validity,
};
use time::Duration;

fn main() -> Result<(), BuilderError> {
    let validity = Validity::from_now(Duration::days(30))?;
    let root_key = PrivateKey::generate_mldsa87()?;
    let root_cert = CertificateBuilder::root_ca(name("PQ root"), validity)
        .ca_with_path_len(Some(1))
        .self_sign(&root_key)?;
    let root = Issuer::new(root_cert, root_key)?;

    // The applicant keeps intermediate_key and sends the CSR PEM.
    let (request, intermediate_key) =
        RequestBuilder::new(name("PQ intermediate")).generate_and_sign(KeyAlgorithm::MlDsa65)?;
    let verified = CertificateRequest::from_pem(&request.to_pem()?)?.verify_signature()?;
    let approved = CertificateBuilder::intermediate_ca(name("PQ intermediate"), validity, Some(0));
    let intermediate_cert = root.issue_request(&verified, &approved)?;
    let intermediate = Issuer::new(intermediate_cert, intermediate_key)?;

    let leaf_key = PrivateKey::generate_mldsa44()?;
    let profile = CertificateBuilder::tls_server(
        name("pq.example"),
        [SubjectAltName::Dns("pq.example".into())],
        validity,
    );
    let leaf = intermediate.issue(&profile, &leaf_key.public_key())?;

    // These are signature checks, not path validation.
    root.certificate()
        .verify_signature_with(&root.public_key())?;
    intermediate
        .certificate()
        .verify_signature_with(&root.public_key())?;
    leaf.verify_signature_with(&intermediate.public_key())?;

    println!("Verified CSR: {:?}", verified.public_key().algorithm());
    for cert in [&leaf, intermediate.certificate(), root.certificate()] {
        println!(
            "Subject key: {:?}; signature: {:?}",
            cert.public_key()?.algorithm(),
            cert.signature_scheme()
        );
    }
    Ok(())
}

fn name(common_name: &str) -> DistinguishedName {
    DistinguishedName::new().common_name(common_name)
}
