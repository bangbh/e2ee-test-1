#![cfg(feature = "mlkem-pqcrypto")]

use std::{
    collections::{HashSet, VecDeque},
    fs,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};

use safe_e2ee_core::{
    ec_message_ratchet::{ECKeyPair, ECMessageRatchetState},
    ec_pq_epoch_ratchet::{DecryptResult, EcPqEpochRatchetLimits, EcPqEpochRatchetState},
    general_sparse_pq::{generate_pq_epoch_prekeys, GeneralSparsePQState},
    replay_protection::ReplayProtectionState,
};

const SID: &str = "safemeet-assurance-stateful-trace";
static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Clone)]
struct Message {
    from_alice: bool,
    bytes: Vec<u8>,
    plaintext: Vec<u8>,
    accepted_once: bool,
}

fn temp_root(tag: &str) -> PathBuf {
    let n = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "safe-e2ee-assurance-{tag}-{}-{n}",
        std::process::id()
    ))
}

fn pair(epoch_size: u64) -> (EcPqEpochRatchetState, EcPqEpochRatchetState) {
    let alice_ec = ECKeyPair::new();
    let bob_ec = ECKeyPair::new();
    let alice_ec_public = alice_ec.public_key_bytes();
    let bob_ec_public = bob_ec.public_key_bytes();

    let (alice_public, alice_private) = generate_pq_epoch_prekeys(30_000, 128);
    let (bob_public, bob_private) = generate_pq_epoch_prekeys(40_000, 128);

    let limits = EcPqEpochRatchetLimits {
        max_pending_messages: 16,
        max_skipped_message_keys: 32,
        max_future_epoch_gap: 4,
    };

    let alice = EcPqEpochRatchetState::new_with_limits(
        ECMessageRatchetState::new(alice_ec, bob_ec_public),
        GeneralSparsePQState::try_new(epoch_size, bob_public, alice_private)
            .expect("controlled assurance epoch size must be non-zero"),
        limits,
    )
    .expect("controlled assurance limits must be non-zero");
    let bob = EcPqEpochRatchetState::new_with_limits(
        ECMessageRatchetState::new(bob_ec, alice_ec_public),
        GeneralSparsePQState::try_new(epoch_size, alice_public, bob_private)
            .expect("controlled assurance epoch size must be non-zero"),
        limits,
    )
    .expect("controlled assurance limits must be non-zero");
    (alice, bob)
}

fn next_u64(state: &mut u64) -> u64 {
    let mut x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    x
}

#[test]
fn randomized_replay_reorder_mutation_trace_preserves_core_invariants() {
    for seed0 in 1u64..=64 {
        let root = temp_root("trace");
        fs::create_dir_all(&root).unwrap();
        let mut alice_replay =
            ReplayProtectionState::load_from_path("alice", root.join("alice.log")).unwrap();
        let mut bob_replay =
            ReplayProtectionState::load_from_path("bob", root.join("bob.log")).unwrap();
        let (mut alice, mut bob) = pair(1 + (seed0 % 4));
        let mut queue: VecDeque<Message> = VecDeque::new();
        let mut seed = seed0 | 1;
        let mut seq_a = 0u64;
        let mut seq_b = 0u64;
        let mut generated: HashSet<Vec<u8>> = HashSet::new();
        let mut exposed: HashSet<Vec<u8>> = HashSet::new();

        for step in 0..160u64 {
            match (next_u64(&mut seed) % 10) as u8 {
                0 | 1 => {
                    let p = format!("A:{seed0}:{seq_a}:{step}").into_bytes();
                    seq_a += 1;
                    if let Ok(bytes) = alice.encrypt_next(SID, &p) {
                        generated.insert(p.clone());
                        if queue.len() < 64 {
                            queue.push_back(Message {
                                from_alice: true,
                                bytes,
                                plaintext: p,
                                accepted_once: false,
                            });
                        }
                    }
                }
                2 | 3 => {
                    let p = format!("B:{seed0}:{seq_b}:{step}").into_bytes();
                    seq_b += 1;
                    if let Ok(bytes) = bob.encrypt_next(SID, &p) {
                        generated.insert(p.clone());
                        if queue.len() < 64 {
                            queue.push_back(Message {
                                from_alice: false,
                                bytes,
                                plaintext: p,
                                accepted_once: false,
                            });
                        }
                    }
                }
                4 | 5 => {
                    let idx = if queue.is_empty() {
                        0
                    } else {
                        (next_u64(&mut seed) as usize) % queue.len()
                    };
                    if let Some(msg) = queue.get_mut(idx) {
                        let result = if msg.from_alice {
                            bob.decrypt_or_buffer_with_replay(
                                &mut bob_replay,
                                "ALICE",
                                SID,
                                &msg.bytes,
                            )
                        } else {
                            alice.decrypt_or_buffer_with_replay(
                                &mut alice_replay,
                                "BOB",
                                SID,
                                &msg.bytes,
                            )
                        };
                        match result {
                            Ok(DecryptResult::Decrypted(p)) => {
                                assert_eq!(p, msg.plaintext);
                                assert!(generated.contains(&p));
                                assert!(
                                    exposed.insert(p.clone()),
                                    "plaintext exposed more than once across direct/pending paths"
                                );
                                assert!(
                                    !msg.accepted_once,
                                    "same queued replay object exposed plaintext twice"
                                );
                                msg.accepted_once = true;
                            }
                            Ok(DecryptResult::Buffered) | Err(_) => {}
                        }
                    }
                }
                6 => {
                    if let Some(msg) = queue.front() {
                        let mut bad = msg.bytes.clone();
                        if !bad.is_empty() {
                            let i = (next_u64(&mut seed) as usize) % bad.len();
                            bad[i] ^= 1 << ((seed as u8) & 7);
                            let r = if msg.from_alice {
                                bob.decrypt_or_buffer_with_replay(
                                    &mut bob_replay,
                                    "ALICE",
                                    SID,
                                    &bad,
                                )
                            } else {
                                alice.decrypt_or_buffer_with_replay(
                                    &mut alice_replay,
                                    "BOB",
                                    SID,
                                    &bad,
                                )
                            };
                            assert!(!matches!(r, Ok(DecryptResult::Decrypted(_))));
                        }
                    }
                }
                7 => {
                    if let Ok(values) =
                        bob.try_decrypt_pending_with_replay(&mut bob_replay, "ALICE", SID)
                    {
                        for p in values {
                            assert!(generated.contains(&p));
                            assert!(
                                exposed.insert(p),
                                "pending path exposed plaintext more than once"
                            );
                        }
                    }
                    if let Ok(values) =
                        alice.try_decrypt_pending_with_replay(&mut alice_replay, "BOB", SID)
                    {
                        for p in values {
                            assert!(generated.contains(&p));
                            assert!(
                                exposed.insert(p),
                                "pending path exposed plaintext more than once"
                            );
                        }
                    }
                }
                8 => {
                    let _ = queue.pop_front();
                }
                _ => {
                    let _ = queue.pop_back();
                }
            }

            assert!(alice.pending_message_count() <= 16);
            assert!(bob.pending_message_count() <= 16);
        }

        let _ = fs::remove_dir_all(&root);
    }
}
