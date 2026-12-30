//! Who may change what. Every device judges every change by these rules.

use kr_engine::audit::{PrincipalId, Role};
use kr_engine::membership::{Reason, Record};
use kr_proto::diagnostics::ErrorCode::{AuthDenied, AuthRevoked, EngineChainConflict, ProtoBody};
use kr_proto::envelope::ProfileId;

use crate::samples::{Members, OWNER, device, member, number, point};

const ADMIN: u8 = 2;
const EDITOR: u8 = 3;
const READER: u8 = 4;
const SECRET: u8 = 5;
const NEW: u8 = 9;

fn vault() -> Members {
    let mut vault = Members::new();
    vault.add(ADMIN, Role::Admin);
    vault.add(EDITOR, Role::Editor);
    vault.add(READER, Role::Reader);
    vault.add(SECRET, Role::UserRecovery);
    vault
}

fn role_change(vault: &Members, signed_by: u8, who: u8, role: Role) -> Record {
    let mut record = vault.next(signed_by, Reason::RoleChange);
    record.members.get_mut(&device(who)).unwrap().role = role;
    record
}

#[test]
fn only_owners_and_admins_change_the_members() {
    let vault = vault();
    for (signer, expected) in [
        (OWNER, Ok(())),
        (ADMIN, Ok(())),
        (EDITOR, Err(AuthDenied)),
        (READER, Err(AuthDenied)),
        (SECRET, Err(AuthDenied)),
        (NEW, Err(AuthDenied)),
    ] {
        let adding = vault.adding(signer, NEW, Role::Reader);
        assert_eq!(vault.judge(adding, false), expected);
        let removing = vault.removing(signer, EDITOR, None);
        assert_eq!(vault.judge(removing, true), expected);
        let rotation = vault.next(signer, Reason::Rotate);
        assert_eq!(vault.judge(rotation, true), expected);
    }
}

#[test]
fn an_admin_has_no_power_over_owners_admins_and_secrets() {
    let vault = vault();
    for role in [Role::Owner, Role::Admin, Role::UserRecovery] {
        let adding = vault.adding(ADMIN, NEW, role);
        assert_eq!(vault.judge(adding, false), Err(AuthDenied));
        let adding = vault.adding(OWNER, NEW, role);
        assert_eq!(vault.judge(adding, false), Ok(()));
    }
    for old in [OWNER, SECRET] {
        let removing = vault.removing(ADMIN, old, None);
        assert!(vault.judge(removing, true).is_err());
    }
    let promotion = role_change(&vault, ADMIN, EDITOR, Role::Owner);
    assert_eq!(vault.judge(promotion, false), Err(AuthDenied));
}

#[test]
fn a_personal_vault_has_no_back_door() {
    let vault = vault();
    for role in [Role::TenantAuthority, Role::EscrowRecovery] {
        let adding = vault.adding(OWNER, NEW, role);
        assert_eq!(vault.judge(adding, false), Err(ProtoBody));
    }
}

#[test]
fn a_removal_needs_a_new_key_and_the_end_of_the_log() {
    let vault = vault();
    let removing = vault.removing(OWNER, EDITOR, Some(point(3, 7, 30)));
    assert_eq!(vault.judge(removing.clone(), true), Ok(()));
    assert_eq!(vault.judge(removing.clone(), false), Err(ProtoBody));
    let mut without_end = removing.clone();
    without_end.cutoffs.clear();
    assert_eq!(vault.judge(without_end, true), Err(ProtoBody));
    let mut someone_else = removing;
    someone_else.cutoffs.insert(device(READER), None);
    assert_eq!(vault.judge(someone_else, true), Err(ProtoBody));
}

#[test]
fn a_change_does_only_what_it_says() {
    let vault = vault();
    // A key that changes unnoticed, or doesn't where it should.
    let adding = vault.adding(OWNER, NEW, Role::Owner);
    let mut renamed = adding.clone();
    renamed.reason = Reason::Rotate;
    assert_eq!(vault.judge(renamed, true), Err(ProtoBody));
    let rotation = vault.next(OWNER, Reason::Rotate);
    assert_eq!(vault.judge(rotation, false), Err(ProtoBody));

    // One change can't hide another.
    let mut both = adding.clone();
    both.members.remove(&device(READER));
    both.cutoffs.insert(device(READER), None);
    assert_eq!(vault.judge(both, true), Err(ProtoBody));
    let mut also_role = adding.clone();
    also_role.members.get_mut(&device(EDITOR)).unwrap().role = Role::Owner;
    assert_eq!(vault.judge(also_role, false), Err(ProtoBody));

    // Nobody's keys are swapped.
    for swap in [
        (|record: &mut Record| {
            record
                .members
                .get_mut(&device(EDITOR))
                .unwrap()
                .signing_public_key[1] ^= 1;
        }) as fn(&mut Record),
        |record| {
            record
                .members
                .get_mut(&device(EDITOR))
                .unwrap()
                .kem_public_key[1] ^= 1
        },
        |record| record.members.get_mut(&device(EDITOR)).unwrap().principal = PrincipalId([0; 32]),
        |record| record.members.get_mut(&device(EDITOR)).unwrap().added_by = None,
        |record| record.members.get_mut(&device(SECRET)).unwrap().unlock = None,
    ] {
        let mut swapped = adding.clone();
        swap(&mut swapped);
        assert_eq!(vault.judge(swapped, false), Err(ProtoBody));
    }
    let mut wrong_size = adding;
    let new = wrong_size.members.get_mut(&device(NEW)).unwrap();
    new.kem_public_key.pop();
    assert_eq!(vault.judge(wrong_size, false), Err(ProtoBody));
}

#[test]
fn changes_follow_each_other() {
    let vault = vault();
    let rotation = vault.next(OWNER, Reason::Rotate);
    let mut skipped = rotation.clone();
    skipped.epoch = number(rotation.epoch.get() + 1);
    let mut other_past = rotation.clone();
    other_past.previous = Some([0xee; 32]);
    let mut other_vault = rotation.clone();
    other_vault.vault.profile = ProfileId::Modern1;
    for record in [skipped, other_past, other_vault] {
        assert_eq!(vault.judge(record, true), Err(EngineChainConflict));
    }
    let again = Record {
        reason: Reason::Create,
        ..rotation
    };
    assert_eq!(vault.judge(again, true), Err(AuthDenied));
}

#[test]
fn a_device_never_comes_back_under_the_same_name() {
    let mut vault = vault();
    vault.remove(EDITOR, None);
    let adding = vault.adding(OWNER, EDITOR, Role::Editor);
    assert_eq!(vault.judge(adding, false), Err(AuthDenied));
}

#[test]
fn somebody_always_owns_the_vault() {
    let mut vault = vault();
    let removing = vault.removing(OWNER, OWNER, None);
    assert_eq!(vault.judge(removing, true), Err(ProtoBody));
    let demotion = role_change(&vault, OWNER, OWNER, Role::Editor);
    assert_eq!(vault.judge(demotion, false), Err(ProtoBody));
    vault.add(NEW, Role::Owner);
    let removing = vault.removing(NEW, OWNER, None);
    assert_eq!(vault.judge(removing, true), Ok(()));
}

#[test]
fn a_secret_lets_in_one_device_of_the_same_user() {
    let vault = vault();
    let mut recovery = vault.adding(SECRET, NEW, Role::Owner);
    recovery.reason = Reason::Recover;
    assert_eq!(vault.judge(recovery.clone(), false), Ok(()));
    assert_eq!(vault.judge(recovery.clone(), true), Err(AuthDenied));

    for change in [
        (|record: &mut Record| record.signed_by = device(OWNER)) as fn(&mut Record),
        |record| record.members.get_mut(&device(NEW)).unwrap().role = Role::Editor,
        |record| {
            let new = record.members.get_mut(&device(NEW)).unwrap();
            new.principal = PrincipalId([0; 32]);
        },
        |record| {
            let second = member(NEW + 1, Role::Owner, Some(SECRET));
            record.members.insert(device(NEW + 1), second);
        },
        |record| _ = record.members.remove(&device(EDITOR)),
        |record| record.members.get_mut(&device(EDITOR)).unwrap().role = Role::Reader,
        |record| _ = record.cutoffs.insert(device(EDITOR), None),
        // Keys that somebody else may hold.
        |record| {
            let new = record.members.get_mut(&device(NEW)).unwrap();
            new.kem_public_key = vec![EDITOR; 1249];
        },
    ] {
        let mut changed = recovery.clone();
        change(&mut changed);
        assert_eq!(vault.judge(changed, false), Err(AuthDenied));
    }
}

#[test]
fn a_writer_cannot_be_demoted() {
    let mut vault = vault();
    for role in [Role::Reader, Role::Commenter] {
        let demotion = role_change(&vault, OWNER, EDITOR, role);
        assert_eq!(vault.judge(demotion, false), Err(ProtoBody));
    }
    let promotion = role_change(&vault, OWNER, READER, Role::Editor);
    let since = promotion.epoch;
    vault.accept(promotion, false);
    let before = number(since.get() - 1);
    assert!(vault.chain.writer_key(&device(READER), before).is_none());
    assert!(vault.chain.writer_key(&device(READER), since).is_some());
}

#[test]
fn a_removed_log_counts_up_to_its_end() {
    let mut vault = vault();
    let last = point(3, 7, 30);
    let joined = number(3);
    vault.remove(EDITOR, Some(last));
    let removed = vault.chain.latest().unwrap().epoch;
    let judge = |epoch, sequence, digest: u8| {
        let digest = [digest; 32];
        let sequence = number(sequence);
        vault
            .chain
            .authorize(&device(EDITOR), epoch, sequence, &digest)
    };
    assert_eq!(judge(joined, 2, 0), Ok(()));
    assert_eq!(judge(joined, 3, 7), Ok(()));
    assert_eq!(judge(joined, 3, 8), Err(AuthRevoked));
    assert_eq!(judge(joined, 4, 0), Err(AuthRevoked));
    assert_eq!(judge(number(2), 1, 0), Err(AuthDenied));
    assert_eq!(judge(removed, 1, 0), Err(AuthDenied));
    let writers: Vec<_> = vault.chain.writers().map(|(id, _)| id[0]).collect();
    assert_eq!(writers, [OWNER, ADMIN, EDITOR]);
}
