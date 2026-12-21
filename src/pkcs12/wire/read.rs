use subtle::ConstantTimeEq as _;
use zeroize::Zeroizing;

use super::{
    AES256_CBC, CERT_BAG, DATA, ENCRYPTED_DATA, FRIENDLY_NAME, HMAC_SHA256, LOCAL_KEY_ID, PBES2,
    PBKDF2, SHROUDED_KEY_BAG, X509_CERT,
};
use crate::{
    Certificate, PrivateKey,
    der::{
        DerCursor, DerTlv, SHA256_OID, has_tag, next_tlv, parse_algorithm_identifier, validated_tlv,
    },
    pkcs12::{MAX_BAGS, MAX_NAME_BYTES, Pkcs12, Pkcs12Error, Pkcs12ImportPolicy, crypto},
};

const SEQUENCE: u8 = 0x30;
const OCTETS: u8 = 0x04;
const EXPLICIT: u8 = 0xa0;
const OID: u8 = 0x06;
const INTEGER: u8 = 0x02;
const SET: u8 = 0x31;

pub(in crate::pkcs12) fn decode(
    der: &[u8],
    passphrase: &str,
    policy: &Pkcs12ImportPolicy,
) -> Result<Pkcs12, Pkcs12Error> {
    let auth_safe = authenticated_safe(der, passphrase, policy)?;
    let mut infos = document(auth_safe)?;
    let mut bags = Bags::default();
    let mut budget = Budget {
        policy,
        remaining_iterations: 2 * policy.max_iterations,
    };
    for _ in 0..MAX_BAGS {
        if infos.is_empty() {
            return bags.finish();
        }
        let (oid, value) = content_info(take(&mut infos, SEQUENCE)?.content)?;
        match oid {
            DATA => bags.read(exact(value, OCTETS)?.content, passphrase, &mut budget)?,
            ENCRYPTED_DATA => {
                let plaintext = open_encrypted_safe(value, passphrase, &mut budget)?;
                bags.read(&plaintext, passphrase, &mut budget)?;
            }
            _ => return Err(Pkcs12Error::UnsupportedFormat),
        }
    }
    finish(infos).map_err(|_| Pkcs12Error::LimitExceeded)?;
    bags.finish()
}

// Keep unauthenticated bytes out of every decryption path. `document` checks
// the complete outer DER without allocating; the authSafe octets are opaque here.
fn authenticated_safe<'a>(
    der: &'a [u8],
    password: &str,
    policy: &Pkcs12ImportPolicy,
) -> Result<&'a [u8], Pkcs12Error> {
    let mut pfx = document(der)?;
    if take(&mut pfx, INTEGER)?.content != [3] {
        return Err(Pkcs12Error::UnsupportedFormat);
    }
    let (oid, value) = content_info(take(&mut pfx, SEQUENCE)?.content)?;
    require_oid(oid, DATA)?;
    let auth_safe = exact(value, OCTETS)?.content;
    if pfx.is_empty() {
        return Err(Pkcs12Error::UnsupportedFormat); // MAC required.
    }
    let mut mac_data = exact(pfx, SEQUENCE)?.content;
    let mut digest_info = take(&mut mac_data, SEQUENCE)?.content;
    let (digest, params) = algorithm(&mut digest_info)?;
    require_oid(digest, SHA256_OID)?;
    null_or_absent(params)?;
    let tag = exact(digest_info, OCTETS)?.content;
    let salt = take(&mut mac_data, OCTETS)?.content;
    if tag.len() != crypto::DIGEST_BYTES {
        return Err(Pkcs12Error::InvalidDer);
    }
    check_salt(salt, policy)?;
    let rounds = if mac_data.is_empty() {
        if !policy.allow_default_mac_iterations_one {
            return Err(Pkcs12Error::IterationLimit);
        }
        check_iterations(1, policy)?
    } else {
        let count = exact(mac_data, INTEGER)?;
        // DER requires the DEFAULT value in MacData to be omitted.
        if count.content == [1] {
            return Err(Pkcs12Error::InvalidDer);
        }
        iterations(count, policy)?
    };
    let bmp = crypto::bmp_password(password)?;
    let actual = crypto::mac(&bmp, salt, rounds, auth_safe);
    if !bool::from(actual.as_slice().ct_eq(tag)) {
        return Err(Pkcs12Error::InvalidMac);
    }
    Ok(auth_safe)
}

fn open_encrypted_safe(
    value: &[u8],
    passphrase: &str,
    budget: &mut Budget<'_>,
) -> Result<Zeroizing<Vec<u8>>, Pkcs12Error> {
    let mut fields = exact(value, SEQUENCE)?.content;
    if take(&mut fields, INTEGER)?.content != [0] {
        return Err(Pkcs12Error::UnsupportedFormat);
    }
    let mut info = exact(fields, SEQUENCE)?.content;
    require_oid(take(&mut info, OID)?.content, DATA)?;
    let pbes2 = Pbes2::parse(&mut info, budget)?;
    pbes2.open(exact(info, 0x80)?.content, passphrase)
}

#[derive(Default)]
struct Bags {
    certificates: Vec<(Certificate, Attributes)>,
    key: Option<(PrivateKey, Attributes)>,
    count: usize,
}

impl Bags {
    fn read(
        &mut self,
        der: &[u8],
        passphrase: &str,
        budget: &mut Budget<'_>,
    ) -> Result<(), Pkcs12Error> {
        let mut bags = document(der)?;
        while !bags.is_empty() {
            if self.count == MAX_BAGS {
                return Err(Pkcs12Error::LimitExceeded);
            }
            self.count += 1;
            let mut bag = take(&mut bags, SEQUENCE)?.content;
            let oid = take(&mut bag, OID)?.content;
            let value = take(&mut bag, EXPLICIT)?.content;
            let attrs = read_attributes(bag)?;
            match oid {
                CERT_BAG => {
                    let (oid, value) = content_info(exact(value, SEQUENCE)?.content)?;
                    require_oid(oid, X509_CERT)?;
                    let certificate = Certificate::from_der(exact(value, OCTETS)?.content)?;
                    self.certificates.push((certificate, attrs));
                }
                SHROUDED_KEY_BAG => {
                    if self.key.is_some() {
                        return Err(Pkcs12Error::AmbiguousIdentity);
                    }
                    let mut info = exact(value, SEQUENCE)?.content;
                    let pbes2 = Pbes2::parse(&mut info, budget)?;
                    let pkcs8 = pbes2.open(exact(info, OCTETS)?.content, passphrase)?;
                    self.key = Some((PrivateKey::from_pkcs8_der(&pkcs8)?, attrs));
                }
                _ => return Err(Pkcs12Error::UnsupportedFormat),
            }
        }
        Ok(())
    }

    fn finish(mut self) -> Result<Pkcs12, Pkcs12Error> {
        let (private_key, key_attrs) = self.key.ok_or(Pkcs12Error::MissingKey)?;
        let public = private_key.public_key();
        let mut best = None;
        let mut ambiguous = false;
        for (index, (cert, attrs)) in self.certificates.iter().enumerate() {
            let both_ids = key_attrs.id.as_ref().zip(attrs.id.as_ref());
            if both_ids.is_some_and(|(key, cert)| key != cert)
                || !cert.public_key().is_ok_and(|key| key.same_key(&public))
            {
                continue;
            }
            // Prefer a matching localKeyId pair over missing metadata. It is
            // only a tie-breaker: a matching key is required either way.
            let paired = both_ids.is_some();
            match best {
                Some((_, previous)) if previous == paired => ambiguous = true,
                Some((_, true)) => {}
                _ => {
                    best = Some((index, paired));
                    ambiguous = false;
                }
            }
        }
        let (leaf, _) = best.ok_or(Pkcs12Error::KeyMismatch)?;
        if ambiguous {
            return Err(Pkcs12Error::AmbiguousIdentity);
        }
        let (certificate, leaf_attrs) = self.certificates.remove(leaf);
        Ok(Pkcs12 {
            certificate,
            private_key,
            additional_certificates: self
                .certificates
                .into_iter()
                .map(|(cert, _)| cert)
                .collect(),
            friendly_name: key_attrs.name.or(leaf_attrs.name),
        })
    }
}

#[derive(Default)]
struct Attributes {
    id: Option<Vec<u8>>,
    name: Option<String>,
}

fn read_attributes(der: &[u8]) -> Result<Attributes, Pkcs12Error> {
    let mut attrs = Attributes::default();
    if der.is_empty() {
        return Ok(attrs);
    }
    let mut fields = exact(der, SET)?.content;
    while !fields.is_empty() {
        let mut attr = take(&mut fields, SEQUENCE)?.content;
        let oid = take(&mut attr, OID)?.content;
        let values = exact(attr, SET)?.content;
        if values.is_empty() {
            return Err(Pkcs12Error::InvalidDer);
        }
        match oid {
            LOCAL_KEY_ID if attrs.id.is_none() => {
                attrs.id = Some(exact(values, OCTETS)?.content.to_vec());
            }
            FRIENDLY_NAME if attrs.name.is_none() => {
                attrs.name = Some(read_name(exact(values, 0x1e)?.content)?);
            }
            LOCAL_KEY_ID | FRIENDLY_NAME => return Err(Pkcs12Error::InvalidDer),
            _ => {} // Ignore unrecognized attributes, not unrecognized bags.
        }
    }
    Ok(attrs)
}

fn read_name(bytes: &[u8]) -> Result<String, Pkcs12Error> {
    let (units, rest) = bytes.as_chunks::<2>();
    if bytes.len() > MAX_NAME_BYTES || !rest.is_empty() {
        return Err(Pkcs12Error::InvalidFriendlyName);
    }
    units
        .iter()
        .map(|unit| {
            char::from_u32(u32::from(u16::from_be_bytes(*unit)))
                .filter(|ch| !ch.is_control())
                .ok_or(Pkcs12Error::InvalidFriendlyName)
        })
        .collect()
}

struct Budget<'a> {
    policy: &'a Pkcs12ImportPolicy,
    remaining_iterations: u32,
}

struct Pbes2<'a> {
    salt: &'a [u8],
    iterations: u32,
    iv: &'a [u8; crypto::BLOCK_BYTES],
}

impl<'a> Pbes2<'a> {
    fn parse(fields: &mut &'a [u8], budget: &mut Budget<'_>) -> Result<Self, Pkcs12Error> {
        let (oid, params) = algorithm(fields)?;
        require_oid(oid, PBES2)?;
        let mut fields = required_params(params, SEQUENCE)?.content;
        let (kdf, params) = algorithm(&mut fields)?;
        require_oid(kdf, PBKDF2)?;
        let mut kdf_params = required_params(params, SEQUENCE)?.content;
        let salt = take(&mut kdf_params, OCTETS)?.content;
        check_salt(salt, budget.policy)?;
        let rounds = iterations(take(&mut kdf_params, INTEGER)?, budget.policy)?;
        if kdf_params.first() == Some(&INTEGER) && take(&mut kdf_params, INTEGER)?.content != [32] {
            return Err(Pkcs12Error::UnsupportedFormat);
        }
        if kdf_params.is_empty() {
            return Err(Pkcs12Error::UnsupportedFormat); // Omitted PRF means SHA-1.
        }
        let (prf, params) = algorithm(&mut kdf_params)?;
        finish(kdf_params)?;
        require_oid(prf, HMAC_SHA256)?;
        null_or_absent(params)?;

        let (cipher, params) = algorithm(&mut fields)?;
        finish(fields)?;
        require_oid(cipher, AES256_CBC)?;
        let iv = required_params(params, OCTETS)?
            .content
            .try_into()
            .map_err(|_| Pkcs12Error::InvalidDer)?;
        budget.remaining_iterations = budget
            .remaining_iterations
            .checked_sub(rounds)
            .ok_or(Pkcs12Error::IterationLimit)?;
        Ok(Self {
            salt,
            iterations: rounds,
            iv,
        })
    }

    fn open(self, ciphertext: &[u8], passphrase: &str) -> Result<Zeroizing<Vec<u8>>, Pkcs12Error> {
        crypto::decrypt(ciphertext, passphrase, self.salt, self.iterations, self.iv)
    }
}

pub(crate) fn decode_encrypted_pkcs8(
    der: &[u8],
    passphrase: &str,
    policy: &Pkcs12ImportPolicy,
) -> Result<Zeroizing<Vec<u8>>, Pkcs12Error> {
    if der.len() > crate::pkcs12::MAX_PFX_BYTES {
        return Err(Pkcs12Error::LimitExceeded);
    }
    if passphrase.is_empty() || passphrase.len() > crate::pkcs12::MAX_PASSWORD_BYTES {
        return Err(Pkcs12Error::InvalidPassword);
    }
    let mut info = exact(der, SEQUENCE)?.content;
    let mut budget = Budget {
        policy,
        remaining_iterations: policy.max_iterations,
    };
    let pbes2 = Pbes2::parse(&mut info, &mut budget)?;
    let ciphertext = exact(info, OCTETS)?.content;
    pbes2.open(ciphertext, passphrase)
}

fn check_salt(salt: &[u8], policy: &Pkcs12ImportPolicy) -> Result<(), Pkcs12Error> {
    if salt.is_empty() {
        Err(Pkcs12Error::InvalidDer)
    } else if salt.len() < policy.min_salt_len {
        Err(Pkcs12Error::SaltTooShort)
    } else {
        Ok(())
    }
}

fn iterations(integer: DerTlv<'_>, policy: &Pkcs12ImportPolicy) -> Result<u32, Pkcs12Error> {
    if integer.content[0] & 0x80 != 0 {
        return Err(Pkcs12Error::IterationLimit);
    }
    let bytes = integer
        .content
        .strip_prefix(&[0])
        .unwrap_or(integer.content);
    if bytes.len() > 4 {
        return Err(Pkcs12Error::IterationLimit);
    }
    let rounds = bytes.iter().fold(0, |n, &byte| (n << 8) | u32::from(byte));
    check_iterations(rounds, policy)
}

fn check_iterations(rounds: u32, policy: &Pkcs12ImportPolicy) -> Result<u32, Pkcs12Error> {
    if rounds == 0 || !(policy.min_iterations..=policy.max_iterations).contains(&rounds) {
        return Err(Pkcs12Error::IterationLimit);
    }
    Ok(rounds)
}

fn content_info(mut fields: &[u8]) -> Result<(&[u8], &[u8]), Pkcs12Error> {
    let oid = take(&mut fields, OID)?.content;
    Ok((oid, exact(fields, EXPLICIT)?.content))
}

fn algorithm<'a>(fields: &mut &'a [u8]) -> Result<(&'a [u8], Option<DerTlv<'a>>), Pkcs12Error> {
    parse_algorithm_identifier(take(fields, SEQUENCE)?).map_err(|()| Pkcs12Error::InvalidDer)
}

fn require_oid(actual: &[u8], expected: &[u8]) -> Result<(), Pkcs12Error> {
    if actual == expected {
        Ok(())
    } else {
        Err(Pkcs12Error::UnsupportedFormat)
    }
}

fn null_or_absent(params: Option<DerTlv<'_>>) -> Result<(), Pkcs12Error> {
    if params.is_none_or(|tlv| has_tag(tlv, 0, 5, false)) {
        Ok(())
    } else {
        Err(Pkcs12Error::UnsupportedFormat)
    }
}

fn required_params(params: Option<DerTlv<'_>>, tag: u8) -> Result<DerTlv<'_>, Pkcs12Error> {
    require_tag(params.ok_or(Pkcs12Error::InvalidDer)?, tag)
}

fn document(der: &[u8]) -> Result<&[u8], Pkcs12Error> {
    let value = validated_tlv(der).map_err(|_| Pkcs12Error::InvalidDer)?;
    Ok(require_tag(value, SEQUENCE)?.content)
}

fn require_tag(value: DerTlv<'_>, tag: u8) -> Result<DerTlv<'_>, Pkcs12Error> {
    if has_tag(value, tag >> 6, u32::from(tag & 0x1f), tag & 0x20 != 0) {
        Ok(value)
    } else {
        Err(Pkcs12Error::InvalidDer)
    }
}

fn take<'a>(input: &mut &'a [u8], tag: u8) -> Result<DerTlv<'a>, Pkcs12Error> {
    require_tag(next_tlv(input).map_err(|()| Pkcs12Error::InvalidDer)?, tag)
}

fn exact(input: &[u8], tag: u8) -> Result<DerTlv<'_>, Pkcs12Error> {
    let value = DerCursor::new(input)
        .read_exact_tlv()
        .map_err(|_| Pkcs12Error::InvalidDer)?;
    require_tag(value, tag)
}

fn finish(input: &[u8]) -> Result<(), Pkcs12Error> {
    if input.is_empty() {
        Ok(())
    } else {
        Err(Pkcs12Error::InvalidDer)
    }
}
