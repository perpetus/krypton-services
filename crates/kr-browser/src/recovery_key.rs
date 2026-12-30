//! A recovery key as text that a person can write down and type in again. The
//! format is defined in `spec/profiles/recovery-key.md`.

use kr_crypto::fips1::Fips1;
use kr_crypto::profile::Profile;
use kr_crypto::secret::{SECRET_SIZE, Secret};
use zeroize::Zeroizing;

/// Without I, L, O and U, which are easy to mistake for something else.
const LETTERS: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const VERSION: u8 = 1;
const DOMAIN: &[u8] = b"Krypton recovery key v1\0";
const CHECK_SIZE: usize = 2;
const SIZE: usize = 1 + SECRET_SIZE + CHECK_SIZE;
const LETTER_COUNT: usize = SIZE * 8 / 5;
const GROUP: usize = 4;

/// The text isn't a recovery key, so there must be a mistake in it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Mistyped;

/// Cleared from memory when dropped. It has no `Debug`, so it can't reach a log.
pub struct RecoveryKey(Zeroizing<String>);

impl RecoveryKey {
    pub(crate) fn new(secret: &Secret) -> Self {
        let bytes = Zeroizing::new([&[VERSION][..], secret.expose()].concat());
        let check = check(&bytes);
        let mut text = Zeroizing::new(String::with_capacity(LETTER_COUNT * 2));
        let (mut buffer, mut bits, mut count) = (0_u32, 0, 0);
        for byte in bytes.iter().chain(&check) {
            buffer = buffer << 8 | u32::from(*byte);
            bits += 8;
            while bits >= 5 {
                bits -= 5;
                if count != 0 && count % GROUP == 0 {
                    text.push('-');
                }
                text.push(char::from(LETTERS[(buffer >> bits & 31) as usize]));
                count += 1;
            }
        }
        Self(text)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Reads it however it was typed: with other gaps, in lower case, or with a
    /// letter that looks like the digit.
    pub(crate) fn read(text: &str) -> Result<Secret, Mistyped> {
        let mut bytes = Zeroizing::new([0; SIZE]);
        let (mut buffer, mut bits, mut size) = (0_u32, 0, 0);
        for letter in text.chars().filter(|letter| !is_gap(*letter)) {
            buffer = buffer << 5 | value(letter).ok_or(Mistyped)?;
            bits += 5;
            if bits >= 8 {
                bits -= 8;
                *bytes.get_mut(size).ok_or(Mistyped)? = (buffer >> bits) as u8;
                size += 1;
            }
        }
        let (content, stated) = bytes.split_at(SIZE - CHECK_SIZE);
        let (version, secret) = content.split_at(1);
        if size != SIZE || bits != 0 || version != [VERSION] || check(content) != stated {
            return Err(Mistyped);
        }
        let mut copy = Zeroizing::new([0; SECRET_SIZE]);
        copy.copy_from_slice(secret);
        Ok(Secret::from_bytes(*copy))
    }
}

/// Lets an update of the format be told from a mistake, and a mistake from a
/// key of other data.
fn check(content: &[u8]) -> [u8; CHECK_SIZE] {
    let input = Zeroizing::new([DOMAIN, content].concat());
    let digest = Fips1.digest(&input);
    [digest[0], digest[1]]
}

fn is_gap(letter: char) -> bool {
    letter.is_whitespace() || letter == '-' || ('\u{2010}'..='\u{2015}').contains(&letter)
}

fn value(letter: char) -> Option<u32> {
    let letter = match letter.to_ascii_uppercase() {
        'O' => '0',
        'I' | 'L' => '1',
        letter => letter,
    };
    let place = LETTERS.iter().position(|own| char::from(*own) == letter)?;
    u32::try_from(place).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secret() -> Secret {
        Secret::from_bytes(std::array::from_fn(|index| (index * 7 + 3) as u8))
    }

    /// Written once. A change here means that keys on paper stop working.
    const KEY: &str = "041G-M48R-3WK2-TD1V-894N-0NTY-CNP7-6YM1-H27S-D7D4-NESB-KG67-SVAX-RG58";

    #[test]
    fn the_text_never_changes() {
        assert_eq!(RecoveryKey::new(&secret()).as_str(), KEY);
    }

    #[test]
    fn it_can_be_typed_in_many_ways() {
        let key = RecoveryKey::new(&secret());
        let text = key.as_str();
        let ways = [
            text.to_owned(),
            text.to_lowercase(),
            text.replace('-', ""),
            text.replace('-', " "),
            text.replace('-', "\r\n"),
            text.replace('-', "\u{2013}"),
            text.replace('0', "o").replace('1', "l"),
            format!("  {text}\n"),
        ];
        for way in ways {
            let read = RecoveryKey::read(&way);
            assert!(read.is_ok_and(|read| read.same_as(&secret())));
        }
    }

    #[test]
    fn mistakes_are_noticed() {
        let key = RecoveryKey::new(&secret());
        let letters: Vec<char> = key.as_str().replace('-', "").chars().collect();
        let is_mistyped =
            |letters: &[char]| RecoveryKey::read(&letters.iter().collect::<String>()).is_err();
        for place in 0..letters.len() {
            let mut changed = letters.clone();
            changed[place] = if changed[place] == 'Z' { 'A' } else { 'Z' };
            assert!(is_mistyped(&changed));
            let mut missing = letters.clone();
            missing.remove(place);
            assert!(is_mistyped(&missing));
            if place != 0 && letters[place] != letters[place - 1] {
                let mut swapped = letters.clone();
                swapped.swap(place, place - 1);
                assert!(is_mistyped(&swapped));
            }
        }
        for text in ["", "-", "U", &key.as_str()[..20], &key.as_str().repeat(2)] {
            assert!(RecoveryKey::read(text).is_err());
        }
    }
}
