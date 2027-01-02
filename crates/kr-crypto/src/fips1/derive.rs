use aws_lc_rs::{digest, error::Unspecified, hkdf, hmac};
use kr_proto::envelope::ObjectKind;
use kr_proto::scope::Scope;
use kr_proto::{CollectionId, Digest};
use zeroize::Zeroizing;

use crate::secret::{SECRET_SIZE, Secret};

const COLLECTION_LABEL: &[u8] = b"Krypton sync kr-fips-1 collection key\0";
const OBJECT_LABEL: &[u8] = b"Krypton sync kr-fips-1 object key\0";
const COMMITMENT_LABEL: &[u8] = b"Krypton sync kr-fips-1 epoch commitment\0";

pub(super) fn sha256(input: &[&[u8]]) -> digest::Digest {
    let mut hash = digest::Context::new(&digest::SHA256);
    for part in input {
        hash.update(part);
    }
    hash.finish()
}

pub(super) fn digest(input: &[&[u8]]) -> Digest {
    let mut output = [0; 32];
    output.copy_from_slice(sha256(input).as_ref());
    output
}

pub(super) fn keyed_id(key: &Secret, domain: &[u8], input: &[u8]) -> Digest {
    mac(
        key.expose(),
        &[&(domain.len() as u64).to_be_bytes(), domain, input],
    )
}

pub(super) fn mac(key: &[u8], input: &[&[u8]]) -> Digest {
    let key = hmac::Key::new(hmac::HMAC_SHA256, key);
    let mut context = hmac::Context::with_key(&key);
    for part in input {
        context.update(part);
    }
    let mut output = [0; 32];
    output.copy_from_slice(context.sign().as_ref());
    output
}

pub(super) fn epoch_commitment(key: &Secret, scope: &Scope) -> Result<Digest, Unspecified> {
    let mut binding = Vec::new();
    scope.bind(&mut binding);
    let mut commitment = [0; 32];
    extract_expand(
        key.expose(),
        &scope.vault_id,
        &[COMMITMENT_LABEL, &binding],
        &mut commitment,
    )?;
    Ok(commitment)
}

pub(super) fn collection_key(
    epoch: &Secret,
    vault_id: &[u8; 32],
    collection: &CollectionId,
) -> Result<Secret, Unspecified> {
    expand(epoch.expose(), vault_id, &[COLLECTION_LABEL, collection])
}

pub(super) fn object_key(
    collection: &Secret,
    kind: ObjectKind,
    object_id: &[u8],
) -> Result<Secret, Unspecified> {
    expand(
        collection.expose(),
        &[],
        &[OBJECT_LABEL, &[kind as u8], object_id],
    )
}

fn expand(input: &[u8], salt: &[u8], info: &[&[u8]]) -> Result<Secret, Unspecified> {
    let mut output = Zeroizing::new([0; SECRET_SIZE]);
    extract_expand(input, salt, info, &mut *output)?;
    Ok(Secret::from_bytes(*output))
}

pub(super) fn extract_expand(
    input: &[u8],
    salt: &[u8],
    info: &[&[u8]],
    output: &mut [u8],
) -> Result<(), Unspecified> {
    let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, salt);
    salt.extract(input)
        .expand(info, Length(output.len()))?
        .fill(output)
}

struct Length(usize);

impl hkdf::KeyType for Length {
    fn len(&self) -> usize {
        self.0
    }
}
