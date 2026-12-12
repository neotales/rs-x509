//! X.509 certificate issuance, inspection, and PKCS#10 proof of possession.

mod certificate;
mod error;
mod extensions;
mod keys;
#[cfg(feature = "pqc")]
mod mldsa;
#[cfg(feature = "ssh-keypair")]
pub(crate) use keys::PrivateMaterial;
mod name;
mod request;
mod signature;
#[cfg(all(test, feature = "pki"))]
mod tests;
mod values;
mod wire;

pub use certificate::{Certificate, CertificateChain};
#[cfg(feature = "pki")]
pub use certificate::{CertificateBuilder, Issuer};
pub use error::BuilderError;
pub use extensions::{
    AccessDescription, BasicConstraints, ExtendedKeyUsage, KeyUsage, ParsedExtension,
    SubjectAltName,
};
#[cfg(feature = "pki")]
pub use keys::PrivateKey;
pub use keys::{KeyAlgorithm, PublicKey};
pub use name::DistinguishedName;
#[cfg(feature = "pki")]
pub use request::RequestBuilder;
pub use request::{CertificateRequest, VerifiedCertificateRequest};
pub use signature::SignatureScheme;
pub use values::{SerialNumber, Validity};
