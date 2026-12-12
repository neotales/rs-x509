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
        crypto::{self, BLOCK_BYTES, SALT_BYTES},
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
        + builder
            .chain
            .iter()
            .map(|cert| cert_bag_len(cert.as_der().len(), 0))
            .sum::<usize>();
    let cert_capacity = crypto::padded_len(tlv_size(certificate_bags_len));
    let key_capacity = crypto::padded_len(key.len());
    if cert_capacity + key_capacity > MAX_PFX_BYTES {
        return Err(Pkcs12Error::LimitExceeded);
    }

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
    seal_pfx(&auth_safe, &bmp_password, builder.iterations)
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
        write_sequence(out, |out| {
            write_sequence(out, |out| {
                algorithm(out, SHA256_OID, null);
                write_octet_string(out, &tag);
            });
            write_octet_string(out, salt.as_slice());
            if iterations != 1 {
                integer(out, iterations);
            }
        });
    });
    if pfx.len() > MAX_PFX_BYTES {
        return Err(Pkcs12Error::LimitExceeded);
    }
    Ok(pfx)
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

fn cert_bag_len(der_len: usize, attributes_len: usize) -> usize {
    let cert_bag = tlv_size(tlv_size(X509_CERT.len()) + tlv_size(tlv_size(der_len)));
    tlv_size(tlv_size(CERT_BAG.len()) + tlv_size(cert_bag) + attributes_len)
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
        algorithm(out, PBES2, |out| {
            write_sequence(out, |out| {
                algorithm(out, PBKDF2, |out| {
                    write_sequence(out, |out| {
                        write_octet_string(out, self.salt.as_slice());
                        integer(out, self.iterations);
                        algorithm(out, HMAC_SHA256, null);
                    });
                });
                algorithm(out, AES256_CBC, |out| {
                    write_octet_string(out, self.iv.as_slice());
                });
            });
        });
    }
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
    use crate::Pkcs12;

    // Encode empty encrypted safes to exercise the import KDF budget without
    // generating certificates or running the out-of-policy KDF.
    #[test]
    fn authenticates_before_checking_pbes2_and_limits_total_work() {
        let password = "test pfx";
        let bmp = crypto::bmp_password(password).unwrap();
        let empty_safe = || {
            let mut der = Zeroizing::new(Vec::with_capacity(BLOCK_BYTES));
            write_sequence(&mut der, |_| {});
            der
        };
        let mut auth_safe = Vec::new();
        let mut safe = Encrypted::seal(empty_safe(), password, 3).unwrap();
        write_sequence(&mut auth_safe, |out| write_encrypted_safe(out, &safe));
        let pfx = seal_pfx(&auth_safe, &bmp, 1).unwrap();
        assert!(matches!(
            Pkcs12::from_der_with_max_iterations(&pfx, "wrong", 2),
            Err(Pkcs12Error::InvalidMac)
        ));
        assert!(matches!(
            Pkcs12::from_der_with_max_iterations(&pfx, password, 2),
            Err(Pkcs12Error::IterationLimit)
        ));

        safe = Encrypted::seal(empty_safe(), password, 2).unwrap();
        auth_safe.clear();
        write_sequence(&mut auth_safe, |out| {
            for _ in 0..3 {
                write_encrypted_safe(out, &safe);
            }
        });
        let pfx = seal_pfx(&auth_safe, &bmp, 1).unwrap();
        assert!(matches!(
            Pkcs12::from_der_with_max_iterations(&pfx, password, 2),
            Err(Pkcs12Error::IterationLimit)
        ));
        assert!(matches!(
            Pkcs12::from_der_with_max_iterations(&pfx, password, 3),
            Err(Pkcs12Error::MissingKey)
        ));
    }
}
