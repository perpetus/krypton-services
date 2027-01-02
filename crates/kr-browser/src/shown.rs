//! What the browser shows, and what it still has to take over.
//!
//! The browser writes its data and a `revision` in one step, so both survive a
//! crash or neither does. That tells two things apart that look the same: the
//! user removed something, or the browser lost its last seconds.

use std::collections::BTreeMap;

use kr_client::{Batch, Client, Journal};
use kr_crypto::fips1::{Fips1, SystemEntropy};
use kr_engine::log::Op;
use kr_features::collection::Collection;
use kr_features::lww_map::LwwMap;
use kr_proto::diagnostics::ErrorCode;
use kr_proto::wire::{Fields, Writer};

use crate::catalog::{Item, Kind, Lists};
use crate::mirror::Mirror;
use crate::records::{OFFER, SHOWN};

/// What the browser has at one moment.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Browser {
    /// Goes up with every change, in the same write.
    pub revision: u64,
    /// The last `Apply` that it took over, also in the same write.
    pub applied: u64,
    /// The kinds that the user wants to sync.
    pub lists: Lists,
}

/// What the browser should show from now on, if it is still at the revision
/// `expects`. All of it counts, or nothing.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Apply {
    pub number: u64,
    pub expects: u64,
    /// The browser's revision afterwards.
    pub revision: u64,
    pub lists: BTreeMap<Kind, Vec<Item>>,
}

type Mirrors = BTreeMap<Kind, Mirror>;

#[derive(Default)]
pub(crate) struct Shown {
    browser: Browser,
    /// The kinds that are in line with the vault, apart from what the browser
    /// still has to take over.
    mirrors: Mirrors,
    /// The number of the last offer.
    last_offer: u64,
    offer: Option<Offer>,
    /// The revision that the browser had already left when it got an offer.
    outdated: Option<u64>,
    /// What the browser didn't show exactly as it was offered. It isn't asked
    /// again until something changes.
    refused: Mirrors,
}

struct Offer {
    number: u64,
    revision: u64,
    targets: Mirrors,
}

impl Shown {
    pub fn new(browser: Browser) -> Self {
        Self {
            last_offer: browser.applied,
            browser,
            ..Self::default()
        }
    }

    pub fn browser(&self) -> &Browser {
        &self.browser
    }

    /// Goes on from the journal with what the browser has now.
    pub fn restore(journal: &Journal, browser: Browser) -> Result<Self, ErrorCode> {
        let mut shown = Self::default();
        let mut known = 0;
        if let Some(record) = journal.get(SHOWN) {
            let ([revision, last_offer], mirrors) = decode(record)?;
            (known, shown.last_offer, shown.mirrors) = (revision, last_offer, mirrors);
        }
        if let Some(record) = journal.get(OFFER) {
            let ([revision, number], targets) = decode(record)?;
            shown.last_offer = number;
            if browser.applied == number {
                let offer = Offer {
                    number,
                    revision,
                    targets,
                };
                shown.take_over(offer, &browser);
                known = revision;
            }
        }
        shown.last_offer = shown.last_offer.max(browser.applied);
        if browser.revision < known {
            // The browser lost changes. Joining again brings them back.
            shown.mirrors.clear();
        }
        shown.browser = browser;
        Ok(shown)
    }

    fn take_over(&mut self, offer: Offer, browser: &Browser) {
        for (kind, target) in offer.targets {
            let list = browser.lists.get(&kind);
            let mirror = match list.filter(|_| browser.revision == offer.revision) {
                Some(list) => target
                    .clone()
                    .adopt(list.items.clone(), self.mirrors.get(&kind)),
                None => target.clone(),
            };
            if mirror.items().eq(target.items()) {
                self.refused.remove(&kind);
            } else {
                self.refused.insert(kind, target);
            }
            self.mirrors.insert(kind, mirror);
        }
    }

    pub fn save(&self, batch: &mut Batch) {
        let numbers = [self.browser.revision, self.last_offer];
        batch.put(SHOWN, encode(numbers, &self.mirrors));
        match &self.offer {
            Some(offer) => batch.put(
                OFFER,
                encode([offer.revision, offer.number], &offer.targets),
            ),
            None => batch.delete(OFFER),
        }
    }

    /// Takes over what the browser has now. Returns what the user changed, and
    /// whether the vault has something that the browser never got.
    pub fn follow(
        &mut self,
        browser: Browser,
        client: &Client<Fips1>,
    ) -> Result<(Vec<Op>, bool), ErrorCode> {
        self.browser = browser;
        let lists = &self.browser.lists;
        self.mirrors.retain(|kind, _| lists.contains_key(kind));
        let (mut ops, mut is_behind) = (Vec::new(), false);
        for (kind, mirror) in &mut self.mirrors {
            let Some((list, merged)) = lists.get(kind).zip(merged(client, *kind)) else {
                continue;
            };
            let edit = mirror.follow(list.items.clone(), merged, &mut SystemEntropy)?;
            ops.extend(edit.ops);
            is_behind |= edit.is_behind;
        }
        Ok((ops, is_behind))
    }

    /// Whether every kind that the user wants is in line with the vault.
    pub fn is_joined(&self) -> bool {
        self.browser.lists.len() == self.mirrors.len()
    }

    /// Brings the kinds together that aren't yet. The client has to be current.
    pub fn join(&mut self, client: &Client<Fips1>) -> Result<Vec<Op>, ErrorCode> {
        let mut ops = Vec::new();
        for (&kind, list) in &self.browser.lists {
            if self.mirrors.contains_key(&kind) {
                continue;
            }
            let Some(merged) = merged(client, kind) else {
                continue;
            };
            let (mirror, edit) =
                Mirror::join(kind, list.items.clone(), merged, &mut SystemEntropy)?;
            ops.extend(edit.ops);
            self.mirrors.insert(kind, mirror);
        }
        Ok(ops)
    }

    /// Whether the browser shows everything that it was told to.
    pub fn is_settled(&self) -> bool {
        self.offer.is_none() && self.is_joined()
    }

    /// Whether the browser could take over something now.
    pub fn can_offer(&self) -> bool {
        self.offer.is_none() && self.outdated != Some(self.browser.revision)
    }

    /// What the browser should show, if that differs from what it does, and what
    /// the vault has lost of it.
    pub fn offer(&mut self, client: &Client<Fips1>) -> Result<(Option<Apply>, Vec<Op>), ErrorCode> {
        let mut ops = Vec::new();
        let mut targets = Mirrors::new();
        for (&kind, mirror) in &mut self.mirrors {
            let Some(merged) = merged(client, kind) else {
                continue;
            };
            let collection = kind.collection();
            let next_id = self.browser.lists.get(&kind).map_or(0, |list| list.next_id);
            // The client seals every edit as soon as it is ready, and before that
            // there is no offer.
            debug_assert!(
                mirror
                    .entities()
                    .iter()
                    .chain(merged.entities())
                    .all(|e| !client.is_pending(&collection, e))
            );
            let (target, edit) = mirror.target(merged, next_id)?;
            ops.extend(edit.ops);
            if target.items().eq(mirror.items()) {
                *mirror = target;
                continue;
            }
            let refused = self.refused.get(&kind);
            if !refused.is_some_and(|refused| refused.items().eq(target.items())) {
                targets.insert(kind, target);
            }
        }
        if targets.is_empty() {
            return Ok((None, ops));
        }
        self.last_offer += 1;
        let revision = self.browser.revision + 1;
        let lists = targets
            .iter()
            .map(|(kind, target)| (*kind, target.items().cloned().collect()))
            .collect();
        self.offer = Some(Offer {
            number: self.last_offer,
            revision,
            targets,
        });
        let apply = Apply {
            number: self.last_offer,
            expects: self.browser.revision,
            revision,
            lists,
        };
        Ok((Some(apply), ops))
    }

    /// The browser's answer: what it shows now, or nothing if it had moved on.
    /// Returns whether it took the offer. `None` if nobody waits for an answer.
    pub fn answered(&mut self, number: u64, browser: Option<Browser>) -> Option<bool> {
        let offer = self.offer.take_if(|offer| offer.number == number)?;
        let Some(browser) = browser else {
            self.outdated = Some(offer.revision - 1);
            return Some(false);
        };
        self.take_over(offer, &browser);
        self.browser = browser;
        Some(true)
    }
}

pub(crate) fn as_map(collection: &Collection) -> Option<&LwwMap> {
    match collection {
        Collection::LwwMap(map) => Some(map),
        Collection::OrderedTree(_) => None,
    }
}

fn merged(client: &Client<Fips1>, kind: Kind) -> Option<&LwwMap> {
    client.collection(&kind.collection()).and_then(as_map)
}

fn encode([revision, number]: [u64; 2], mirrors: &Mirrors) -> Vec<u8> {
    let mut record = Writer::new();
    record.uint(1, revision);
    record.uint(2, number);
    for (kind, mirror) in mirrors {
        record.message(3, |message| {
            message.present(1, &kind.collection());
            message.present(2, &mirror.encode());
        });
    }
    record.finish()
}

fn decode(record: &[u8]) -> Result<([u64; 2], Mirrors), ErrorCode> {
    let (mut numbers, mut mirrors) = ([0; 2], Mirrors::new());
    for field in Fields::new(record) {
        let field = field?;
        match field.number {
            part @ 1..=2 => numbers[part as usize - 1] = field.uint()?,
            3 => {
                let (mut kind, mut mirror) = (None, &[][..]);
                for part in Fields::new(field.bytes()?) {
                    let part = part?;
                    match part.number {
                        1 => {
                            let collection = part.array()?;
                            let kinds = Kind::ALL.into_iter();
                            kind = kinds
                                .into_iter()
                                .find(|kind| kind.collection() == collection);
                        }
                        2 => mirror = part.bytes()?,
                        _ => (),
                    }
                }
                if let Some(kind) = kind {
                    mirrors.insert(kind, Mirror::decode(kind, mirror)?);
                }
            }
            _ => (),
        }
    }
    Ok((numbers, mirrors))
}
