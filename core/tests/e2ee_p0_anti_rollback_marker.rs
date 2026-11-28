#![cfg(feature = "mlkem-pqcrypto")]

use safe_e2ee_core::anti_rollback::{
    AntiRollbackDomain, AntiRollbackMarker, AntiRollbackScope, InMemoryMonotonicVersionStore,
    MonotonicRollbackStore, MonotonicVersionStore, RollbackStoreEntry,
};

fn replay_scope() -> AntiRollbackScope {
    AntiRollbackScope::new(
        "@bob:example.org",
        "BOB_PHONE",
        AntiRollbackDomain::ReplayState,
        "alice-bob-hybrid-session",
    )
}

#[test]
fn accepts_first_marker_with_state_digest() -> anyhow::Result<()> {
    let mut store = InMemoryMonotonicVersionStore::new();
    let scope = replay_scope();

    let marker = AntiRollbackMarker::commit_initial_with_state_digest(
        &mut store,
        scope,
        b"replay-state-v1",
    )?;

    assert_eq!(marker.generation(), 1);
    assert!(marker.state_digest().is_some());
    marker.verify_against_rollback_store(&store)?;
    marker.verify_state_digest(b"replay-state-v1")?;
    assert!(marker.verify_state_digest(b"different-state").is_err());

    Ok(())
}

#[test]
fn accepts_strictly_increasing_marker() -> anyhow::Result<()> {
    let mut store = InMemoryMonotonicVersionStore::new();
    let marker_v1 = AntiRollbackMarker::commit_initial_with_state_digest(
        &mut store,
        replay_scope(),
        b"state-v1",
    )?;

    let marker_v2 = AntiRollbackMarker::commit_next_after_loaded_with_state_digest(
        &mut store,
        &marker_v1,
        b"state-v2",
    )?;

    assert_eq!(marker_v2.generation(), 2);
    marker_v2.verify_against_rollback_store(&store)?;
    marker_v2.verify_state_digest(b"state-v2")?;

    Ok(())
}

#[test]
fn rejects_lower_marker_after_trusted_generation_advances() -> anyhow::Result<()> {
    let mut store = InMemoryMonotonicVersionStore::new();
    let marker_v1 = AntiRollbackMarker::commit_initial_with_state_digest(
        &mut store,
        replay_scope(),
        b"state-v1",
    )?;
    let marker_v2 = AntiRollbackMarker::commit_next_after_loaded_with_state_digest(
        &mut store,
        &marker_v1,
        b"state-v2",
    )?;

    marker_v2.verify_against_rollback_store(&store)?;

    // Simulates normal encrypted state storage being rolled back to v1 while
    // the trusted monotonic store still remembers v2.
    assert!(marker_v1.verify_against_rollback_store(&store).is_err());

    Ok(())
}

#[test]
fn rejects_equal_marker_with_different_state_digest() -> anyhow::Result<()> {
    let mut store = InMemoryMonotonicVersionStore::new();
    let marker_v1 = AntiRollbackMarker::commit_initial_with_state_digest(
        &mut store,
        replay_scope(),
        b"authentic-state-v1",
    )?;

    let forged_same_generation = AntiRollbackMarker::new_with_state_digest(
        replay_scope(),
        marker_v1.generation(),
        b"attacker-replaced-state-v1",
    );

    assert_eq!(forged_same_generation.generation(), marker_v1.generation());
    assert!(forged_same_generation
        .verify_against_rollback_store(&store)
        .is_err());

    Ok(())
}

#[test]
fn rejects_missing_marker_in_production_validation() {
    let store = InMemoryMonotonicVersionStore::new();
    let marker = AntiRollbackMarker::new_with_state_digest(replay_scope(), 1, b"state-v1");

    assert!(marker.verify_against_rollback_store(&store).is_err());
    assert!(marker.verify_against_store(&store).is_err());
}

#[test]
fn marker_is_bound_to_owner_device_domain_and_scope() -> anyhow::Result<()> {
    let mut store = InMemoryMonotonicVersionStore::new();
    let replay_marker = AntiRollbackMarker::commit_initial_with_state_digest(
        &mut store,
        replay_scope(),
        b"replay-state-v1",
    )?;

    let wrong_domain_marker = AntiRollbackMarker::new_with_state_digest(
        AntiRollbackScope::new(
            "@bob:example.org",
            "BOB_PHONE",
            AntiRollbackDomain::TrustState,
            "alice-bob-hybrid-session",
        ),
        replay_marker.generation(),
        b"replay-state-v1",
    );

    let wrong_device_marker = AntiRollbackMarker::new_with_state_digest(
        AntiRollbackScope::new(
            "@bob:example.org",
            "BOB_LAPTOP",
            AntiRollbackDomain::ReplayState,
            "alice-bob-hybrid-session",
        ),
        replay_marker.generation(),
        b"replay-state-v1",
    );

    assert!(wrong_domain_marker
        .verify_against_rollback_store(&store)
        .is_err());
    assert!(wrong_device_marker
        .verify_against_rollback_store(&store)
        .is_err());

    Ok(())
}

#[test]
fn compare_and_set_rejects_stale_concurrent_writer() -> anyhow::Result<()> {
    let mut store = InMemoryMonotonicVersionStore::new();
    let scope = replay_scope();
    let scope_id = scope.canonical_id();

    store.compare_and_set_version(&scope_id, None, 1)?;

    // Writer A advances from v1 to v2.
    store.compare_and_set_version(&scope_id, Some(1), 2)?;

    // Writer B prepared from stale v1 and must not overwrite v2.
    assert!(store
        .compare_and_set_version(&scope_id, Some(1), 2)
        .is_err());

    Ok(())
}

#[test]
fn compare_and_advance_rejects_stale_or_non_increasing_writer() -> anyhow::Result<()> {
    let mut store = InMemoryMonotonicVersionStore::new();
    let scope_id = replay_scope().canonical_id();
    let digest_v1 = Some(AntiRollbackMarker::state_digest_for_bytes(b"v1"));
    let digest_v2 = Some(AntiRollbackMarker::state_digest_for_bytes(b"v2"));

    let entry_v1 = RollbackStoreEntry::new(1, digest_v1);
    let entry_v2 = RollbackStoreEntry::new(2, digest_v2);

    store.compare_and_advance(&scope_id, None, entry_v1.clone())?;

    assert!(store
        .compare_and_advance(&scope_id, Some(entry_v1.clone()), entry_v1.clone())
        .is_err());

    store.compare_and_advance(&scope_id, Some(entry_v1.clone()), entry_v2)?;

    assert!(store
        .compare_and_advance(
            &scope_id,
            Some(entry_v1),
            RollbackStoreEntry::new(3, digest_v1)
        )
        .is_err());

    Ok(())
}

#[test]
fn strong_rollback_store_rejects_generation_only_marker() -> anyhow::Result<()> {
    let mut store = InMemoryMonotonicVersionStore::new();
    let scope = replay_scope();
    let generation_only = AntiRollbackMarker::commit_initial(&mut store, scope)?;

    assert!(generation_only.state_digest().is_none());
    assert!(generation_only
        .verify_against_rollback_store(&store)
        .is_err());

    Ok(())
}
