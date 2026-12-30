use aws_lc_rs::error::Unspecified;
use zeroize::Zeroizing;

use super::derive::{extract_expand, mac};
use super::seal::NONCE_SIZE;

const LABEL: &[u8] = b"HPKE-v1";
const EMPTY_SALT: &[u8; 32] = &[0; 32];

pub(super) struct Schedule<const KEY_SIZE: usize> {
    pub(super) key: Zeroizing<[u8; KEY_SIZE]>,
    pub(super) nonce: [u8; NONCE_SIZE],
}

/// RFC 9180 §5.1, base mode, HKDF-SHA256, sequence zero.
pub(super) fn schedule<const KEY_SIZE: usize>(
    kem_id: u16,
    aead_id: u16,
    info: &[u8],
    shared_secret: &[u8; 32],
) -> Result<Schedule<KEY_SIZE>, Unspecified> {
    let mut suite = *b"HPKE\x00\x00\x00\x01\x00\x00";
    suite[4..6].copy_from_slice(&kem_id.to_be_bytes());
    suite[8..].copy_from_slice(&aead_id.to_be_bytes());
    let psk_id_hash = mac(EMPTY_SALT, &[LABEL, &suite, b"psk_id_hash"]);
    let info_hash = mac(EMPTY_SALT, &[LABEL, &suite, b"info_hash", info]);
    let mut labeled_ikm = *b"HPKE-v1HPKE\x00\x00\x00\x01\x00\x00secret";
    labeled_ikm[LABEL.len()..LABEL.len() + suite.len()].copy_from_slice(&suite);

    let mut key = Zeroizing::new([0; KEY_SIZE]);
    let mut nonce = [0; NONCE_SIZE];
    for (label, output) in [
        (b"key".as_slice(), key.as_mut_slice()),
        (b"base_nonce", &mut nonce),
    ] {
        let len = u16::try_from(output.len())
            .map_err(|_| Unspecified)?
            .to_be_bytes();
        let expanded = [
            &len[..],
            LABEL,
            &suite,
            label,
            &[0],
            &psk_id_hash,
            &info_hash,
        ];
        extract_expand(&labeled_ikm, shared_secret, &expanded, output)?;
    }
    Ok(Schedule { key, nonce })
}
