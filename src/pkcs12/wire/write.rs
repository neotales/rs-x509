use zeroize::Zeroizing;

use super::{
    AES256_CBC, CERT_BAG, DATA, ENCRYPTED_DATA, FRIENDLY_NAME, HMAC_SHA256, LOCAL_KEY_ID, PBES2,
    PBKDF2, SHROUDED_KEY_BAG, X509_CERT,
};
use crate::{
    der::{
        SHA256_OID, tlv_size, write_constructed, write_integer_unsigned, write_octet_string,
        write_octet_string_with, write_oid, write_sequence, write_tlv,
    },
    pkcs12::{
        MAX_NAME_BYTES, MAX_PFX_BYTES, Pkcs12Builder, Pkcs12Error,
        crypto::{self, BLOCK_BYTES, DIGEST_BYTES, SALT_BYTES},
    },
};

pub(in crate::pkcs12) fn encode(
    builder: &Pkcs12Builder<'_>,
    passphrase: &str,
) -> Result<Zeroizing<Vec<u8>>, Pkcs12Error> {
    let bmp_password = crypto::bmp_password(passphrase)?;
    let attributes = encode_attributes(&builder.local_key_id, builder.friendly_name.as_deref())?;
    let key = builder.private_key.to_pkcs8_der()?;
    let certificate_bags_len = cert_bag_len(builder.certificate.as_der().len(), attributes.len())
        .and_then(|leaf| {
            builder.chain.iter().try_fold(leaf, |total, cert| {
                bounded_sum([total, cert_bag_len(cert.as_der().len(), 0)?])
            })
        })
        .ok_or(Pkcs12Error::LimitExceeded)?;
    let cert_capacity =
        padded_capacity(tlv_len([certificate_bags_len])).ok_or(Pkcs12Error::LimitExceeded)?;
    let key_capacity = padded_capacity(Some(key.len())).ok_or(Pkcs12Error::LimitExceeded)?;
    let pfx_len = pfx_len(
        cert_capacity,
        key_capacity,
        attributes.len(),
        builder.iterations,
    )
    .ok_or(Pkcs12Error::LimitExceeded)?;

    let mut cert_contents = Zeroizing::new(Vec::with_capacity(cert_capacity));
    write_sequence(&mut cert_contents, |out| {
        write_cert_bag(out, builder.certificate.as_der(), &attributes);
        for cert in &builder.chain {
            write_cert_bag(out, cert.as_der(), &[]);
        }
    });
    let cert_safe = Encrypted::seal(cert_contents, passphrase, builder.iterations)?;
    let mut key_contents = Zeroizing::new(Vec::with_capacity(key_capacity));
    key_contents.extend_from_slice(&key);
    drop(key);
    let key_safe = Encrypted::seal(key_contents, passphrase, builder.iterations)?;

    let mut auth_safe = Vec::new();
    write_sequence(&mut auth_safe, |out| {
        write_encrypted_safe(out, &cert_safe);
        write_key_safe(out, &key_safe, &attributes);
    });
    let pfx = seal_pfx(&auth_safe, &bmp_password, builder.iterations)?;
    debug_assert_eq!(pfx.len(), pfx_len);
    Ok(pfx)
}

// Size the full envelope before deriving any keys without allocating temporary
// buffers or constructing placeholder salts/IVs.
fn pfx_len(
    cert_ciphertext: usize,
    key_ciphertext: usize,
    attrs: usize,
    rounds: u32,
) -> Option<usize> {
    let pbes2 = pbes2_len(rounds)?;
    let mac = mac_data_len(rounds)?;

    let encrypted_content_info =
        tlv_len([tlv_size(DATA.len()), pbes2, tlv_len([cert_ciphertext])?])?;
    let encrypted_data = tlv_len([3, encrypted_content_info])?; // version INTEGER 0
    let cert_safe = content_info_len(ENCRYPTED_DATA, encrypted_data)?;

    let encrypted_key = tlv_len([pbes2, tlv_len([key_ciphertext])?])?;
    let key_bag = tlv_len([
        tlv_size(SHROUDED_KEY_BAG.len()),
        tlv_len([encrypted_key])?,
        attrs,
    ])?;
    let key_safe = content_info_len(DATA, tlv_len([tlv_len([key_bag])?])?)?;

    let auth_safe = tlv_len([cert_safe, key_safe])?;
    tlv_len([3, content_info_len(DATA, tlv_len([auth_safe])?)?, mac]) // version INTEGER 3
}

fn integer_len(n: u32) -> usize {
    let bytes = n.to_be_bytes();
    let first = bytes
        .iter()
        .position(|&b| b != 0)
        .unwrap_or(bytes.len() - 1);
    let body = &bytes[first..];
    tlv_size(body.len() + usize::from(body[0] >= 0x80))
}

fn algorithm_len(oid: &[u8], params_len: usize) -> Option<usize> {
    tlv_len([tlv_size(oid.len()), params_len])
}

fn pbes2_len(rounds: u32) -> Option<usize> {
    let hmac_sha256 = algorithm_len(HMAC_SHA256, tlv_size(0))?;
    let pbkdf2_params = tlv_len([tlv_size(SALT_BYTES), integer_len(rounds), hmac_sha256])?;
    let pbkdf2 = algorithm_len(PBKDF2, pbkdf2_params)?;
    let aes256_cbc = algorithm_len(AES256_CBC, tlv_size(BLOCK_BYTES))?;
    algorithm_len(PBES2, tlv_len([pbkdf2, aes256_cbc])?)
}

fn mac_data_len(rounds: u32) -> Option<usize> {
    let sha256 = algorithm_len(SHA256_OID, tlv_size(0))?;
    let digest_info = tlv_len([sha256, tlv_size(DIGEST_BYTES)])?;
    let iter = if rounds == 1 { 0 } else { integer_len(rounds) };
    tlv_len([digest_info, tlv_size(SALT_BYTES), iter])
}

fn bounded_sum<const N: usize>(parts: [usize; N]) -> Option<usize> {
    let len = parts.into_iter().try_fold(0_usize, usize::checked_add)?;
    (len <= MAX_PFX_BYTES).then_some(len)
}

fn tlv_len<const N: usize>(parts: [usize; N]) -> Option<usize> {
    // The shared codec sizes only bounded payloads. A DER header on a
    // MAX_PFX_BYTES payload cannot overflow usize, but may exceed the limit.
    bounded_sum([tlv_size(bounded_sum(parts)?)])
}

fn padded_capacity(len: Option<usize>) -> Option<usize> {
    let len = bounded_sum([len?])?;
    bounded_sum([crypto::padded_len(len)])
}

fn content_info_len(oid: &[u8], value: usize) -> Option<usize> {
    tlv_len([tlv_size(oid.len()), tlv_len([value])?])
}

fn seal_pfx(
    auth_safe: &[u8],
    bmp_password: &[u8],
    iterations: u32,
) -> Result<Zeroizing<Vec<u8>>, Pkcs12Error> {
    let salt = crypto::random::<SALT_BYTES>()?;
    let tag = crypto::mac(bmp_password, salt.as_slice(), iterations, auth_safe);
    let mut pfx = Zeroizing::new(Vec::new());
    write_sequence(&mut pfx, |out| {
        integer(out, 3);
        content_info(out, DATA, |out| write_octet_string(out, auth_safe));
        write_mac_data(out, &tag, salt.as_slice(), iterations);
    });
    if pfx.len() > MAX_PFX_BYTES {
        return Err(Pkcs12Error::LimitExceeded);
    }
    Ok(pfx)
}

fn write_mac_data(out: &mut Vec<u8>, tag: &[u8], salt: &[u8], iterations: u32) {
    write_sequence(out, |out| {
        write_sequence(out, |out| {
            algorithm(out, SHA256_OID, null);
            write_octet_string(out, tag);
        });
        write_octet_string(out, salt);
        if iterations != 1 {
            integer(out, iterations);
        }
    });
}

fn encode_attributes(id: &[u8; 20], name: Option<&str>) -> Result<Vec<u8>, Pkcs12Error> {
    let mut id_attr = Vec::new();
    attribute(&mut id_attr, LOCAL_KEY_ID, |out| {
        write_octet_string(out, id);
    });
    let mut attrs = vec![id_attr];
    if let Some(name) = name {
        if name.len() > MAX_NAME_BYTES * 3 / 2
            || name
                .chars()
                .any(|ch| ch.is_control() || ch.len_utf16() != 1)
        {
            return Err(Pkcs12Error::InvalidFriendlyName);
        }
        let bytes: Vec<_> = name.encode_utf16().flat_map(u16::to_be_bytes).collect();
        if bytes.len() > MAX_NAME_BYTES {
            return Err(Pkcs12Error::InvalidFriendlyName);
        }
        let mut encoded = Vec::new();
        attribute(&mut encoded, FRIENDLY_NAME, |out| {
            write_tlv(out, 0x1e, &bytes);
        });
        attrs.push(encoded);
    }
    attrs.sort_unstable();
    let mut out = Vec::new();
    write_constructed(&mut out, 0x31, |out| {
        for attr in &attrs {
            out.extend_from_slice(attr);
        }
    });
    Ok(out)
}

fn attribute(out: &mut Vec<u8>, oid: &[u8], value: impl FnOnce(&mut Vec<u8>)) {
    write_sequence(out, |out| {
        write_oid(out, oid);
        write_constructed(out, 0x31, value);
    });
}

fn cert_bag_len(der_len: usize, attributes_len: usize) -> Option<usize> {
    let cert_bag = content_info_len(X509_CERT, tlv_len([der_len])?)?;
    tlv_len([
        tlv_size(CERT_BAG.len()),
        tlv_len([cert_bag])?,
        attributes_len,
    ])
}

fn write_cert_bag(out: &mut Vec<u8>, cert: &[u8], attributes: &[u8]) {
    write_sequence(out, |out| {
        write_oid(out, CERT_BAG);
        write_constructed(out, 0xa0, |out| {
            content_info(out, X509_CERT, |out| write_octet_string(out, cert));
        });
        out.extend_from_slice(attributes);
    });
}

fn write_key_safe(out: &mut Vec<u8>, safe: &Encrypted, attributes: &[u8]) {
    content_info(out, DATA, |out| {
        write_octet_string_with(out, |out| {
            write_sequence(out, |out| {
                write_sequence(out, |out| {
                    write_oid(out, SHROUDED_KEY_BAG);
                    write_constructed(out, 0xa0, |out| {
                        write_sequence(out, |out| {
                            safe.write_algorithm(out);
                            write_octet_string(out, &safe.ciphertext);
                        });
                    });
                    out.extend_from_slice(attributes);
                });
            });
        });
    });
}

fn write_encrypted_safe(out: &mut Vec<u8>, safe: &Encrypted) {
    content_info(out, ENCRYPTED_DATA, |out| {
        write_sequence(out, |out| {
            integer(out, 0);
            write_sequence(out, |out| {
                write_oid(out, DATA);
                safe.write_algorithm(out);
                write_tlv(out, 0x80, &safe.ciphertext); // [0] IMPLICIT OCTET STRING
            });
        });
    });
}

struct Encrypted {
    salt: Zeroizing<[u8; SALT_BYTES]>,
    iv: Zeroizing<[u8; BLOCK_BYTES]>,
    iterations: u32,
    ciphertext: Zeroizing<Vec<u8>>,
}

impl Encrypted {
    fn seal(
        mut plaintext: Zeroizing<Vec<u8>>,
        passphrase: &str,
        iterations: u32,
    ) -> Result<Self, Pkcs12Error> {
        let salt = crypto::random::<SALT_BYTES>()?;
        let iv = crypto::random::<BLOCK_BYTES>()?;
        crypto::encrypt(&mut plaintext, passphrase, salt.as_slice(), iterations, &iv);
        Ok(Self {
            salt,
            iv,
            iterations,
            ciphertext: plaintext,
        })
    }

    fn write_algorithm(&self, out: &mut Vec<u8>) {
        write_pbes2(
            out,
            self.salt.as_slice(),
            self.iterations,
            self.iv.as_slice(),
        );
    }
}

fn write_pbes2(out: &mut Vec<u8>, salt: &[u8], iterations: u32, iv: &[u8]) {
    algorithm(out, PBES2, |out| {
        write_sequence(out, |out| {
            algorithm(out, PBKDF2, |out| {
                write_sequence(out, |out| {
                    write_octet_string(out, salt);
                    integer(out, iterations);
                    algorithm(out, HMAC_SHA256, null);
                });
            });
            algorithm(out, AES256_CBC, |out| {
                write_octet_string(out, iv);
            });
        });
    });
}

pub(crate) fn encode_encrypted_pkcs8(
    pkcs8_der: Zeroizing<Vec<u8>>,
    passphrase: &str,
    iterations: u32,
) -> Result<Zeroizing<Vec<u8>>, Pkcs12Error> {
    if passphrase.is_empty() || passphrase.len() > crate::pkcs12::MAX_PASSWORD_BYTES {
        return Err(Pkcs12Error::InvalidPassword);
    }
    if !(crate::pkcs12::MIN_ITERATIONS..=crate::pkcs12::MAX_ITERATIONS).contains(&iterations) {
        return Err(Pkcs12Error::IterationLimit);
    }
    let encrypted = Encrypted::seal(pkcs8_der, passphrase, iterations)?;
    let mut out = Zeroizing::new(Vec::new());
    write_sequence(&mut out, |out| {
        encrypted.write_algorithm(out);
        write_octet_string(out, &encrypted.ciphertext);
    });
    if out.len() > MAX_PFX_BYTES {
        return Err(Pkcs12Error::LimitExceeded);
    }
    Ok(out)
}

fn integer(out: &mut Vec<u8>, n: u32) {
    write_integer_unsigned(out, &n.to_be_bytes());
}

fn null(out: &mut Vec<u8>) {
    write_tlv(out, 5, &[]);
}

fn algorithm(out: &mut Vec<u8>, oid: &[u8], params: impl FnOnce(&mut Vec<u8>)) {
    write_sequence(out, |out| {
        write_oid(out, oid);
        params(out);
    });
}

fn content_info(out: &mut Vec<u8>, oid: &[u8], content: impl FnOnce(&mut Vec<u8>)) {
    algorithm(out, oid, |out| write_constructed(out, 0xa0, content));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        CertificateBuilder, DistinguishedName, Pkcs12, Pkcs12ImportPolicy, PrivateKey, Validity,
        pkcs12::MIN_ITERATIONS,
    };

    const PASSWORD: &str = "test pfx";

    fn authenticated(rounds: u32, infos: impl FnOnce(&mut Vec<u8>)) -> Zeroizing<Vec<u8>> {
        let mut auth_safe = Vec::new();
        write_sequence(&mut auth_safe, infos);
        seal_pfx(&auth_safe, &crypto::bmp_password(PASSWORD).unwrap(), rounds).unwrap()
    }

    // Exercise the exact codec size boundary without performing high-cost KDFs.
    #[test]
    fn full_envelope_size_preflight_matches_der_and_rejects_overhead_overflow() {
        let attrs = encode_attributes(&[0; 20], Some("name")).unwrap();
        let encrypted = |len| Encrypted {
            salt: Zeroizing::new([0; SALT_BYTES]),
            iv: Zeroizing::new([0; BLOCK_BYTES]),
            iterations: 1,
            ciphertext: Zeroizing::new(vec![0; len]),
        };
        for cert_len in [16, 128, 256, 65_536] {
            let pfx = authenticated(1, |out| {
                write_encrypted_safe(out, &encrypted(cert_len));
                write_key_safe(out, &encrypted(64), &attrs);
            });
            assert_eq!(pfx_len(cert_len, 64, attrs.len(), 1), Some(pfx.len()));
        }
        assert_eq!(
            pfx_len(MAX_PFX_BYTES - 64, 64, attrs.len(), MIN_ITERATIONS),
            None
        );
        assert_eq!(pfx_len(usize::MAX, 64, attrs.len(), MIN_ITERATIONS), None);
    }

    // Encode empty encrypted safes to exercise the import KDF budget without
    // generating certificates or running the out-of-policy KDF.
    #[test]
    fn authenticates_before_checking_pbes2_and_limits_total_work() {
        let empty_safe = || {
            let mut der = Zeroizing::new(Vec::with_capacity(BLOCK_BYTES));
            write_sequence(&mut der, |_| {});
            der
        };
        let limit = Pkcs12ImportPolicy::strict()
            .min_iterations(1)
            .max_iterations(2);
        let safe = Encrypted::seal(empty_safe(), PASSWORD, 3).unwrap();
        let pfx = authenticated(1, |out| write_encrypted_safe(out, &safe));
        assert!(matches!(
            Pkcs12::from_der_with_policy(&pfx, "wrong", &limit),
            Err(Pkcs12Error::InvalidMac)
        ));
        assert!(matches!(
            Pkcs12::from_der_with_policy(&pfx, PASSWORD, &limit),
            Err(Pkcs12Error::IterationLimit)
        ));

        let safe = Encrypted::seal(empty_safe(), PASSWORD, 2).unwrap();
        let pfx = authenticated(1, |out| {
            for _ in 0..3 {
                write_encrypted_safe(out, &safe);
            }
        });
        assert!(matches!(
            Pkcs12::from_der_with_policy(&pfx, PASSWORD, &limit),
            Err(Pkcs12Error::IterationLimit)
        ));
        assert!(matches!(
            Pkcs12::from_der_with_policy(&pfx, PASSWORD, &limit.max_iterations(3)),
            Err(Pkcs12Error::MissingKey)
        ));
    }

    // Authenticate malformed envelopes so the tests reach the PBES2 codec.
    #[test]
    fn rejects_legacy_and_malformed_encryption_parameters() {
        let fixture = |protection: &dyn Fn(&mut Vec<u8>), ciphertext: &[u8]| {
            authenticated(MIN_ITERATIONS, |out| {
                content_info(out, ENCRYPTED_DATA, |out| {
                    write_sequence(out, |out| {
                        integer(out, 0);
                        write_sequence(out, |out| {
                            write_oid(out, DATA);
                            protection(out);
                            write_tlv(out, 0x80, ciphertext);
                        });
                    });
                });
            })
        };
        let iv = [0; BLOCK_BYTES];
        for oid in [
            b"\x2a\x86\x48\x86\xf7\x0d\x01\x0c\x01\x03", // SHA-1 with 3-key 3DES
            b"\x2a\x86\x48\x86\xf7\x0d\x01\x0c\x01\x06", // SHA-1 with 40-bit RC2
        ] {
            let pfx = fixture(&|out| algorithm(out, oid, null), &iv);
            assert!(matches!(
                Pkcs12::from_der(&pfx, PASSWORD),
                Err(Pkcs12Error::UnsupportedFormat)
            ));
        }
        let salt = [0; SALT_BYTES];
        let implicit_prf = |out: &mut Vec<u8>| {
            algorithm(out, PBES2, |out| {
                write_sequence(out, |out| {
                    algorithm(out, PBKDF2, |out| {
                        write_sequence(out, |out| {
                            write_octet_string(out, &salt);
                            integer(out, MIN_ITERATIONS);
                        });
                    });
                    algorithm(out, AES256_CBC, |out| write_octet_string(out, &iv));
                });
            });
        };
        let pfx = fixture(&implicit_prf, &iv);
        assert!(matches!(
            Pkcs12::from_der(&pfx, PASSWORD),
            Err(Pkcs12Error::UnsupportedFormat)
        ));
        let with_params = |salt: &[u8], rounds, iv: &[u8], ciphertext: &[u8]| {
            fixture(&|out| write_pbes2(out, salt, rounds, iv), ciphertext)
        };
        let weak = with_params(&salt, MIN_ITERATIONS - 1, &iv, &iv);
        assert!(matches!(
            Pkcs12::from_der(&weak, PASSWORD),
            Err(Pkcs12Error::IterationLimit)
        ));
        let short = with_params(&salt[..7], MIN_ITERATIONS, &iv, &iv);
        assert!(matches!(
            Pkcs12::from_der(&short, "wrong"),
            Err(Pkcs12Error::InvalidMac)
        ));
        assert!(matches!(
            Pkcs12::from_der(&short, PASSWORD),
            Err(Pkcs12Error::SaltTooShort)
        ));
        for (iv, ciphertext) in [(&iv[..15], &iv[..]), (&iv[..], &[]), (&iv[..], &iv[..15])] {
            let pfx = with_params(&salt, MIN_ITERATIONS, iv, ciphertext);
            assert!(matches!(
                Pkcs12::from_der(&pfx, PASSWORD),
                Err(Pkcs12Error::InvalidDer)
            ));
        }
    }

    // Build authenticated inner DER without the export builder's key-match
    // guard, so import has to make the identity decision itself.
    #[test]
    fn rejects_malformed_or_ambiguous_authenticated_identities() {
        let key = PrivateKey::generate_ed25519().unwrap();
        let other = PrivateKey::generate_ed25519().unwrap();
        let cert = |key: &PrivateKey| {
            CertificateBuilder::new(
                DistinguishedName::new().common_name("Import fixture"),
                Validity::from_now(time::Duration::days(1)).unwrap(),
            )
            .self_sign(key)
            .unwrap()
        };
        let leaf = cert(&key);
        let unrelated = cert(&other);
        let pkcs8 = key.to_pkcs8_der().unwrap();
        let mut contents = Zeroizing::new(Vec::with_capacity(crypto::padded_len(pkcs8.len())));
        contents.extend_from_slice(&pkcs8);
        let encrypted = Encrypted::seal(contents, PASSWORD, 1).unwrap();
        let key_attrs = encode_attributes(&[1; 20], None).unwrap();
        let parse = |bags: &dyn Fn(&mut Vec<u8>), trailing: &[u8], keys| {
            let pfx = authenticated(1, |out| {
                content_info(out, DATA, |out| {
                    write_octet_string_with(out, |out| {
                        write_sequence(out, bags);
                        out.extend_from_slice(trailing);
                    });
                });
                for _ in 0..keys {
                    write_key_safe(out, &encrypted, &key_attrs);
                }
            });
            Pkcs12::from_der_with_policy(
                &pfx,
                PASSWORD,
                &Pkcs12ImportPolicy::strict().min_iterations(1),
            )
        };
        let bare = |out: &mut Vec<u8>| write_cert_bag(out, leaf.as_der(), &[]);
        assert!(matches!(
            parse(&bare, b"\x05\x00", 1),
            Err(Pkcs12Error::InvalidDer)
        ));
        assert!(matches!(
            parse(&bare, &[], 2),
            Err(Pkcs12Error::AmbiguousIdentity)
        ));
        let twice = |out: &mut Vec<u8>| {
            bare(out);
            bare(out);
        };
        assert!(matches!(
            parse(&twice, &[], 1),
            Err(Pkcs12Error::AmbiguousIdentity)
        ));
        let wrong = |out: &mut Vec<u8>| write_cert_bag(out, unrelated.as_der(), &key_attrs);
        for bags in [&wrong as &dyn Fn(&mut Vec<u8>), &|_| {}] {
            assert!(matches!(parse(bags, &[], 1), Err(Pkcs12Error::KeyMismatch)));
        }
        let conflicting = encode_attributes(&[2; 20], None).unwrap();
        let wrong_id = |out: &mut Vec<u8>| write_cert_bag(out, leaf.as_der(), &conflicting);
        assert!(matches!(
            parse(&wrong_id, &[], 1),
            Err(Pkcs12Error::KeyMismatch)
        ));
        let ranked = |out: &mut Vec<u8>| {
            twice(out);
            write_cert_bag(out, leaf.as_der(), &key_attrs);
        };
        assert_eq!(
            parse(&ranked, &[], 1)
                .unwrap()
                .additional_certificates()
                .len(),
            2
        );

        let duplicate_attrs = |out: &mut Vec<u8>| {
            let mut attrs = Vec::new();
            write_constructed(&mut attrs, 0x31, |out| {
                for _ in 0..2 {
                    attribute(out, LOCAL_KEY_ID, |out| write_octet_string(out, &[1; 20]));
                }
            });
            write_cert_bag(out, leaf.as_der(), &attrs);
        };
        assert!(matches!(
            parse(&duplicate_attrs, &[], 1),
            Err(Pkcs12Error::InvalidDer)
        ));
    }
}
