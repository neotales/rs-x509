#![forbid(unsafe_code)]

//! Classical and post-quantum X.509 issuance and inspection, PKCS#10 requests,
//! PEM, PKCS#12, and opt-in SSH codecs.
//!
//! Keep the `PrivateKey` when creating a request with `RequestBuilder`.
//! Certificate authorities verify proof of possession, then supply an approved
//! `CertificateBuilder` profile to `Issuer::issue_request`. Neither proof
//! of possession nor a certificate signature check establishes trust.
//! SSH conversion is available separately in the SSH modules.
//! Default features are `pki`, `pem`, `pqc`, and `pkcs12`. To issue only classical
//! certificates, disable default features and enable `pki` and `pem`.
//! `pqc` alone enables DER inspection and verification for ML-DSA-44, ML-DSA-65,
//! and ML-DSA-87. Combine it with `pki` for key generation, RFC 9881 PKCS#8
//! import and export, and signing. Add `pem` for PEM access.
//! SSH and `OpenSSH` modules require their respective opt-in features.
//!
//! ## Issue a leaf under a private CA
//!
//! ```
//! # #[cfg(feature = "pki")]
//! # fn main() -> Result<(), neotales_x509::BuilderError> {
//! use neotales_x509::{
//!     CertificateBuilder, DistinguishedName, Issuer, PrivateKey, SubjectAltName, Validity,
//! };
//! use time::Duration;
//!
//! let validity = Validity::from_now(Duration::days(30))?;
//! let root_key = PrivateKey::generate_ed25519()?;
//! let root = CertificateBuilder::root_ca(
//!     DistinguishedName::new().common_name("Example Root"), validity,
//! ).self_sign(&root_key)?;
//! let issuer = Issuer::new(root, root_key)?;
//!
//! let leaf_key = PrivateKey::generate_p256()?;
//! let profile = CertificateBuilder::tls_server(
//!     DistinguishedName::new().common_name("service.example"),
//!     vec![SubjectAltName::Dns("service.example".into())],
//!     validity,
//! );
//! let leaf = issuer.issue(&profile, &leaf_key.public_key())?;
//! leaf.verify_signature_with(&issuer.public_key())?; // Signature only, not trust.
//! # Ok(())
//! # }
//! # #[cfg(not(feature = "pki"))]
//! # fn main() {}
//! ```
//!
//! ## Create and verify a PKCS#10 request
//!
//! ```
//! # #[cfg(all(feature = "pki", feature = "pem"))]
//! # fn main() -> Result<(), neotales_x509::BuilderError> {
//! use neotales_x509::{
//!     CertificateBuilder, CertificateRequest, DistinguishedName, Issuer, PrivateKey,
//!     RequestBuilder, SubjectAltName, Validity,
//! };
//! use time::Duration;
//!
//! let key = PrivateKey::generate_p384()?;
//! let request = RequestBuilder::new(DistinguishedName::new().common_name("service.example"))
//!     .add_san(SubjectAltName::Dns("service.example".into()))
//!     .sign(&key)?;
//! let submission = request.to_pem()?; // Send the request, not the retained key.
//!
//! let validity = Validity::from_now(Duration::days(30))?;
//! let ca_key = PrivateKey::generate_ed25519()?;
//! let ca = CertificateBuilder::root_ca(
//!     DistinguishedName::new().common_name("Example CA"), validity,
//! ).self_sign(&ca_key)?;
//! let issuer = Issuer::new(ca, ca_key)?;
//! let verified = CertificateRequest::from_pem(&submission)?.verify_signature()?;
//! // The CA independently authorizes the subject and SAN.
//! let approved = CertificateBuilder::tls_server(
//!     DistinguishedName::new().common_name("service.example"),
//!     vec![SubjectAltName::Dns("service.example".into())], validity,
//! );
//! let certificate = issuer.issue_request(&verified, &approved)?;
//! assert!(certificate.public_key()?.same_key(&key.public_key()));
//! certificate.verify_signature_with(&issuer.public_key())?;
//! # Ok(())
//! # }
//! # #[cfg(not(all(feature = "pki", feature = "pem")))]
//! # fn main() {}
//! ```

#[cfg(all(
    doctest,
    feature = "pki",
    feature = "pem",
    feature = "pqc",
    feature = "pkcs12"
))]
#[doc = include_str!("../README.md")]
mod readme_doctests {}

#[cfg(feature = "inspect")]
pub mod builder;
#[cfg(any(feature = "inspect", feature = "pem", feature = "ssh-x509"))]
pub(crate) mod der;
#[cfg(all(feature = "openssh-cert", feature = "inspect"))]
pub mod openssh_cert;
#[cfg(feature = "pem")]
pub mod pem;
#[cfg(feature = "pkcs12")]
pub mod pkcs12;
#[cfg(feature = "ssh-x509")]
pub mod ssh;
#[cfg(feature = "openssh-cert")]
pub mod ssh_cert;
#[cfg(feature = "ssh-keypair")]
pub mod ssh_keypair;

#[cfg(feature = "openssh-bcrypt")]
pub mod openssh_bcrypt;
#[cfg(any(feature = "openssh-cert", feature = "pki"))]
mod rsa_components;
#[cfg(any(
    feature = "openssh-cert",
    feature = "ssh-x509",
    feature = "ssh-keypair"
))]
mod ssh_wire;

#[cfg(feature = "inspect")]
pub use builder::{
    AccessDescription, BasicConstraints, BuilderError, Certificate, CertificateChain,
    CertificateRequest, Crl, CrlReason, DistinguishedName, ExtendedKeyUsage, GeneralSubtree,
    KeyAlgorithm, KeyUsage, NameConstraints, ParsedExtension, PublicKey, RevokedCertificate,
    SerialNumber, SignatureScheme, SubjectAltName, Validity, VerifiedCertificateRequest,
};
#[cfg(feature = "pki")]
pub use builder::{CertificateBuilder, CrlBuilder, Issuer, PrivateKey, RequestBuilder};
#[cfg(all(feature = "openssh-cert", feature = "inspect"))]
pub use openssh_cert::OpenSshCertError;
#[cfg(feature = "pkcs12")]
pub use pkcs12::{Pkcs12, Pkcs12Builder, Pkcs12Error, Pkcs12ImportPolicy};
#[cfg(feature = "ssh-x509")]
pub use ssh::SshX509Error;
#[cfg(feature = "ssh-keypair")]
pub use ssh_keypair::{SshKeyError, SshKeyToX509, X509KeyPair, ssh_keypair_to_x509};

/// RFC 8410 Ed25519 object identifier.
pub const ED25519_OID: &str = "1.3.101.112";

/// DER `AlgorithmIdentifier` for Ed25519, with no parameters.
pub const ED25519_ALGORITHM_IDENTIFIER: &[u8] = &[0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70];

/// RFC 9881 ML-DSA-44 object identifier.
pub const ML_DSA_44_OID: &str = "2.16.840.1.101.3.4.3.17";

/// RFC 9881 DER `AlgorithmIdentifier` for ML-DSA-44 (parameters omitted).
pub const ML_DSA_44_ALGORITHM_IDENTIFIER: &[u8] = &[
    0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11,
];

/// RFC 9881 ML-DSA-65 object identifier.
pub const ML_DSA_65_OID: &str = "2.16.840.1.101.3.4.3.18";

/// RFC 9881 DER `AlgorithmIdentifier` for ML-DSA-65 (parameters omitted).
pub const ML_DSA_65_ALGORITHM_IDENTIFIER: &[u8] = &[
    0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12,
];

/// RFC 9881 ML-DSA-87 object identifier.
pub const ML_DSA_87_OID: &str = "2.16.840.1.101.3.4.3.19";

/// RFC 9881 DER `AlgorithmIdentifier` for ML-DSA-87 (parameters omitted).
pub const ML_DSA_87_ALGORITHM_IDENTIFIER: &[u8] = &[
    0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13,
];

/// RFC 9935 ML-KEM-512 object identifier.
pub const ML_KEM_512_OID: &str = "2.16.840.1.101.3.4.4.1";

/// RFC 9935 DER `AlgorithmIdentifier` for ML-KEM-512 (parameters omitted).
pub const ML_KEM_512_ALGORITHM_IDENTIFIER: &[u8] = &[
    0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x01,
];

/// RFC 9935 ML-KEM-768 object identifier.
pub const ML_KEM_768_OID: &str = "2.16.840.1.101.3.4.4.2";

/// RFC 9935 DER `AlgorithmIdentifier` for ML-KEM-768 (parameters omitted).
pub const ML_KEM_768_ALGORITHM_IDENTIFIER: &[u8] = &[
    0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x02,
];

/// RFC 9935 ML-KEM-1024 object identifier.
pub const ML_KEM_1024_OID: &str = "2.16.840.1.101.3.4.4.3";

/// RFC 9935 DER `AlgorithmIdentifier` for ML-KEM-1024 (parameters omitted).
pub const ML_KEM_1024_ALGORITHM_IDENTIFIER: &[u8] = &[
    0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x03,
];

/// Basic constraints extension.
pub const BASIC_CONSTRAINTS: &str = "2.5.29.19";

/// Subject alternative name extension.
pub const SUBJECT_ALT_NAME: &str = "2.5.29.17";

/// Extended key usage extension.
pub const EXTENDED_KEY_USAGE: &str = "2.5.29.37";

/// Authority information access extension.
pub const AUTHORITY_INFO_ACCESS: &str = "1.3.6.1.5.5.7.1.1";

/// Extended key usage and related object identifiers from the established object identifier set.
#[allow(
    clippy::doc_markdown,
    reason = "algorithm names in this catalog are proper nouns, not Rust items"
)]
pub mod oids {
    /// Windows Update (`1.3.6.1.4.1.311.76.6.1`).
    pub const WINDOWS_UPDATE: &str = "1.3.6.1.4.1.311.76.6.1";
    /// Windows third-party application component.
    pub const WINDOWS_THIRD_PARTY_APPLICATION_COMPONENT: &str = "1.3.6.1.4.1.311.10.3.25";
    /// Windows system component verification.
    pub const WINDOWS_SYSTEM_COMPONENT_VERIFICATION: &str = "1.3.6.1.4.1.311.10.3.6";
    /// Windows TCB component.
    pub const WINDOWS_TCB_COMPONENT: &str = "1.3.6.1.4.1.311.10.3.23";
    /// Windows software extension verification.
    pub const WINDOWS_SOFTWARE_EXTENSION_VERIFICATION: &str = "1.3.6.1.4.1.311.10.3.26";
    /// Windows Store.
    pub const WINDOWS_STORE: &str = "1.3.6.1.4.1.311.76.3.1";
    /// Windows kits component.
    pub const WINDOWS_KITS_COMPONENT: &str = "1.3.6.1.4.1.311.10.3.20";
    /// Windows hardware driver attested verification.
    pub const WINDOWS_HARDWARE_DRIVER_ATTESTED_VERIFICATION: &str = "1.3.6.1.4.1.311.10.3.5.1";
    /// Windows hardware driver verification.
    pub const WINDOWS_HARDWARE_DRIVER_VERIFICATION: &str = "1.3.6.1.4.1.311.10.3.5";
    /// Windows hardware driver extended verification.
    pub const WINDOWS_HARDWARE_DRIVER_EXTENDED_VERIFICATION: &str = "1.3.6.1.4.1.311.10.3.39";
    /// Windows RT verification.
    pub const WINDOWS_RT_VERIFICATION: &str = "1.3.6.1.4.1.311.10.3.21";
    /// Key recovery.
    pub const KEY_RECOVERY: &str = "1.3.6.1.4.1.311.10.3.11";
    /// Key recovery agent.
    pub const KEY_RECOVERY_AGENT: &str = "1.3.6.1.4.1.311.21.6";
    /// Key pack licenses.
    pub const KEY_PACK_LICENSES: &str = "1.3.6.1.4.1.311.10.6.1";
    /// Early launch anti-malware driver.
    pub const EARLY_LAUNCH_ANTIMALWARE_DRIVER: &str = "1.3.6.1.4.1.311.61.4.1";
    /// Kernel-mode code signing.
    pub const KERNEL_MODE_CODE_SIGNING: &str = "1.3.6.1.4.1.311.61.1.1";
    /// Attestation identity key certificate.
    pub const ATTESTATION_IDENTITY_KEY_CERTIFICATE: &str = "2.23.133.8.3";
    /// Smart card logon.
    pub const SMART_CARD_LOGON: &str = "1.3.6.1.4.1.311.20.2.2";
    /// KDC authentication.
    pub const KDC_AUTHENTICATION: &str = "1.3.6.1.5.2.3.5";
    /// Embedded Windows system component verification.
    pub const EMBEDDED_WINDOWS_SYSTEM_COMPONENT_VERIFICATION: &str = "1.3.6.1.4.1.311.10.3.8";
    /// IPsec tunnel termination.
    pub const IP_SECURITY_TUNNEL_TERMINATION: &str = "1.3.6.1.5.5.7.3.6";
    /// IPsec IKE intermediate.
    pub const IP_SECURITY_IKE_INTERMEDIATE: &str = "1.3.6.1.5.5.8.2.2";
    /// IPsec user.
    pub const IP_SECURITY_USER: &str = "1.3.6.1.5.5.7.3.7";
    /// License server verification.
    pub const LICENSE_SERVER_VERIFICATION: &str = "1.3.6.1.4.1.311.10.6.2";
    /// Dynamic code generator.
    pub const DYNAMIC_CODE_GENERATOR: &str = "1.3.6.1.4.1.311.76.5.1";
    /// Time stamping.
    pub const TIME_STAMPING: &str = "1.3.6.1.5.5.7.3.8";
    /// File recovery.
    pub const FILE_RECOVERY: &str = "1.3.6.1.4.1.311.10.3.4.1";
    /// SPC relaxed PE marker check.
    pub const SPC_RELAXED_PE_MARKER_CHECK: &str = "1.3.6.1.4.1.311.2.6.1";
    /// Endorsement key certificate.
    pub const ENDORSEMENT_KEY_CERTIFICATE: &str = "2.23.133.8.1";
    /// SPC encrypted digest retry count.
    pub const SPC_ENCRYPTED_DIGEST_RETRY_COUNT: &str = "1.3.6.1.4.1.311.2.6.2";
    /// Encrypting file system.
    pub const ENCRYPTING_FILE_SYSTEM: &str = "1.3.6.1.4.1.311.10.3.4";
    /// Server authentication.
    pub const SERVER_AUTHENTICATION: &str = "1.3.6.1.5.5.7.3.1";
    /// HAL extension.
    pub const HAL_EXTENSION: &str = "1.3.6.1.4.1.311.61.5.1";
    /// Secure email.
    pub const SECURE_EMAIL: &str = "1.3.6.1.5.5.7.3.4";
    /// IPsec end system.
    pub const IP_SECURITY_END_SYSTEM: &str = "1.3.6.1.5.5.7.3.5";
    /// Root list signer.
    pub const ROOT_LIST_SIGNER: &str = "1.3.6.1.4.1.311.10.3.9";
    /// Disallowed list.
    pub const DISALLOWED_LIST: &str = "1.3.6.1.4.1.311.10.3.30";
    /// Revoked list signer.
    pub const REVOKED_LIST_SIGNER: &str = "1.3.6.1.4.1.311.10.3.19";
    /// Qualified subordination.
    pub const QUALIFIED_SUBORDINATION: &str = "1.3.6.1.4.1.311.10.3.10";
    /// Document signing.
    pub const DOCUMENT_SIGNING: &str = "1.3.6.1.4.1.311.10.3.12";
    /// Protected process verification.
    pub const PROTECTED_PROCESS_VERIFICATION: &str = "1.3.6.1.4.1.311.10.3.24";
    /// Document encryption.
    pub const DOCUMENT_ENCRYPTION: &str = "1.3.6.1.4.1.311.80.1";
    /// Protected process light verification.
    pub const PROTECTED_PROCESS_LIGHT_VERIFICATION: &str = "1.3.6.1.4.1.311.10.3.22";
    /// Directory service email replication.
    pub const DIRECTORY_SERVICE_EMAIL_REPLICATION: &str = "1.3.6.1.4.1.311.21.19";
    /// Private key archival.
    pub const PRIVATE_KEY_ARCHIVAL: &str = "1.3.6.1.4.1.311.21.5";
    /// Digital rights.
    pub const DIGITAL_RIGHTS: &str = "1.3.6.1.4.1.311.10.5.1";
    /// Preview build signing.
    pub const PREVIEW_BUILD_SIGNING: &str = "1.3.6.1.4.1.311.10.3.27";
    /// Certificate request agent.
    pub const CERTIFICATE_REQUEST_AGENT: &str = "1.3.6.1.4.1.311.20.2.1";
    /// Platform certificate.
    pub const PLATFORM_CERTIFICATE: &str = "2.23.133.8.2";
    /// CTL usage.
    pub const CTL_USAGE: &str = "1.3.6.1.4.1.311.20.1";
    /// OCSP signing.
    pub const OCSP_SIGNING: &str = "1.3.6.1.5.5.7.3.9";
    /// Code signing.
    pub const CODE_SIGNING: &str = "1.3.6.1.5.5.7.3.3";
    /// Microsoft trust list signing.
    pub const MICROSOFT_TRUST_LIST_SIGNING: &str = "1.3.6.1.4.1.311.10.3.1";
    /// Microsoft time stamping.
    pub const MICROSOFT_TIME_STAMPING: &str = "1.3.6.1.4.1.311.10.3.2";
    /// Microsoft publisher.
    pub const MICROSOFT_PUBLISHER: &str = "1.3.6.1.4.1.311.76.8.1";
    /// Client authentication.
    pub const CLIENT_AUTHENTICATION: &str = "1.3.6.1.5.5.7.3.2";
    /// Lifetime signing.
    pub const LIFETIME_SIGNING: &str = "1.3.6.1.4.1.311.10.3.13";
    /// Any purpose.
    pub const ANY_PURPOSE: &str = "2.5.29.37.0";
    /// DNS server trust.
    pub const DOMAIN_NAME_SYSTEM_SERVER_TRUST: &str = "1.3.6.1.4.1.311.64.1.1";
    /// OEM Windows system component verification.
    pub const OEM_WINDOWS_SYSTEM_COMPONENT_VERIFICATION: &str = "1.3.6.1.4.1.311.10.3.7";
    /// Subject key identifier.
    pub const SUBJECT_KEY_IDENTIFIER: &str = "2.5.29.14";
    /// MAC address.
    pub const MAC_ADDRESS: &str = "1.3.6.1.1.1.1.22";
    /// Authority key identifier.
    pub const AUTHORITY_KEY_IDENTIFIER: &str = "2.5.29.35";
    /// DSA.
    pub const DSA: &str = "1.2.840.10040.4.1";
    /// RSA.
    pub const RSA: &str = "1.2.840.113549.1.1.1";
    /// Elliptic curve public key.
    pub const EC: &str = "1.2.840.10045.2.1";
    /// User principal name.
    pub const USER_PRINCIPAL_NAME: &str = "1.3.6.1.4.1.311.20.2.3";
    /// RFC 9881 ML-DSA-44 (`2.16.840.1.101.3.4.3.17`).
    pub const ML_DSA_44: &str = super::ML_DSA_44_OID;
    /// RFC 9881 ML-DSA-65 (`2.16.840.1.101.3.4.3.18`).
    pub const ML_DSA_65: &str = super::ML_DSA_65_OID;
    /// RFC 9881 ML-DSA-87 (`2.16.840.1.101.3.4.3.19`).
    pub const ML_DSA_87: &str = super::ML_DSA_87_OID;
    /// RFC 9935 ML-KEM-512 (`2.16.840.1.101.3.4.4.1`).
    pub const ML_KEM_512: &str = super::ML_KEM_512_OID;
    /// RFC 9935 ML-KEM-768 (`2.16.840.1.101.3.4.4.2`).
    pub const ML_KEM_768: &str = super::ML_KEM_768_OID;
    /// RFC 9935 ML-KEM-1024 (`2.16.840.1.101.3.4.4.3`).
    pub const ML_KEM_1024: &str = super::ML_KEM_1024_OID;
    pub use super::{
        ML_KEM_512_ALGORITHM_IDENTIFIER, ML_KEM_768_ALGORITHM_IDENTIFIER,
        ML_KEM_1024_ALGORITHM_IDENTIFIER,
    };
}

#[cfg(test)]
mod pqc_oid_tests {
    use super::*;

    #[test]
    fn rfc_9881_and_9935_oids_match_algorithm_identifiers() {
        let cases = [
            (
                ML_DSA_44_OID,
                oids::ML_DSA_44,
                ML_DSA_44_ALGORITHM_IDENTIFIER,
                0x03_u8,
                0x11_u8,
            ),
            (
                ML_DSA_65_OID,
                oids::ML_DSA_65,
                ML_DSA_65_ALGORITHM_IDENTIFIER,
                0x03,
                0x12,
            ),
            (
                ML_DSA_87_OID,
                oids::ML_DSA_87,
                ML_DSA_87_ALGORITHM_IDENTIFIER,
                0x03,
                0x13,
            ),
            (
                ML_KEM_512_OID,
                oids::ML_KEM_512,
                ML_KEM_512_ALGORITHM_IDENTIFIER,
                0x04,
                0x01,
            ),
            (
                ML_KEM_768_OID,
                oids::ML_KEM_768,
                ML_KEM_768_ALGORITHM_IDENTIFIER,
                0x04,
                0x02,
            ),
            (
                ML_KEM_1024_OID,
                oids::ML_KEM_1024,
                ML_KEM_1024_ALGORITHM_IDENTIFIER,
                0x04,
                0x03,
            ),
        ];
        for (top, nested, der, family, variant) in cases {
            assert_eq!(top, nested);
            assert_eq!(
                der,
                &[
                    0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, family,
                    variant
                ]
            );
        }
    }
}
