//! PILOT measurement harness (added for the IEEE ComMag pilot; not part of the original source).
//! Measures real wire sizes produced by the SafeMeet code paths and a vodozemac classical baseline.
//! Output: CSV lines on stdout prefixed with "CSV,".
//!
//! Run (production policy EveryMessage):
//!   SAFEMEET_PILOT_EPOCH=8 SAFEMEET_PILOT_BATCH=64 cargo run --release --example pilot_sizes \
//!       --no-default-features --features production
//! Run (FirstMessageOnly, non-production build because that constructor is cfg-gated):
//!   SAFEMEET_PILOT_POLICY=first ... --features mlkem-pqcrypto

#![cfg(feature = "mlkem-pqcrypto")]

mod support;

use anyhow::{bail, Result};
use safe_e2ee_core::{
    production::prelude::RoomOutboundSession, room_group_policy::RoomOutboundEncryptContext,
};
use std::sync::atomic::Ordering;
use support::*;
use vodozemac::olm::{Account, OlmMessage, SessionConfig};

const PLAINTEXT_SIZES: [usize; 4] = [32, 256, 1024, 2048];

fn policy_label() -> String {
    std::env::var("SAFEMEET_PILOT_POLICY").unwrap_or_else(|_| "every".to_string())
}

fn classical_olm_normal_size(pt: &[u8]) -> Result<(usize, usize)> {
    let alice = Account::new();
    let mut bob = Account::new();
    bob.generate_one_time_keys(1);
    let otk = *bob.one_time_keys().values().next().expect("otk");
    bob.mark_keys_as_published();
    let mut a =
        alice.create_outbound_session(SessionConfig::version_1(), bob.curve25519_key(), otk)?;
    let first = a.encrypt(pt)?;
    let prekey_len = first.to_parts().1.len();
    let pre = match first {
        OlmMessage::PreKey(m) => m,
        _ => bail!("expected prekey"),
    };
    let inbound =
        bob.create_inbound_session(SessionConfig::version_1(), alice.curve25519_key(), &pre)?;
    let mut b = inbound.session;
    let reply = b.encrypt(b"ack")?;
    a.decrypt(&reply)?;
    let normal = a.encrypt(pt)?;
    if !matches!(normal, OlmMessage::Normal(_)) {
        bail!("expected normal Olm message");
    }
    Ok((prekey_len, normal.to_parts().1.len()))
}

fn megolm_size(pt: &[u8]) -> usize {
    let mut s = vodozemac::megolm::GroupSession::new(vodozemac::megolm::SessionConfig::version_1());
    s.encrypt(pt).to_bytes().len()
}

fn main() -> Result<()> {
    let policy = policy_label();
    let epoch = pilot_epoch_size();
    let batch = pilot_batch_count();
    let n_msgs: usize = std::env::var("SAFEMEET_PILOT_N")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(48);

    // ---- Static objects: device bundle + signed PQ prekey batch -------------------------
    let now = now_unix();
    let dev = create_device("@probe:example.org", "PROBE", 90_000, now)?;
    let bundle_bytes = dev.bundle.to_canonical_frame_bytes()?;
    let batch_bytes = dev.pq_batch.to_canonical_frame_bytes()?;
    println!("CSV,static,bundle,{},{}", batch, bundle_bytes.len());
    println!("CSV,static,pq_batch,{},{}", batch, batch_bytes.len());
    println!(
        "CSV,static,mldsa_pub,{},{}",
        batch,
        dev.bundle.mldsa_identity_public_key_bytes.len()
    );

    // ---- Classical baselines --------------------------------------------------------------
    for &n in PLAINTEXT_SIZES.iter() {
        let pt = vec![0x61u8; n];
        let (pre, normal) = classical_olm_normal_size(&pt)?;
        println!("CSV,baseline,olm_prekey,{n},{pre}");
        println!("CSV,baseline,olm_normal,{n},{normal}");
        println!("CSV,baseline,megolm,{n},{}", megolm_size(&pt));
    }

    // ---- SafeMeet pairwise (EC-PQ epoch inner + Olm outer) ---------------------------------
    for &n in PLAINTEXT_SIZES.iter() {
        let mut world = PairwiseWorld::setup(false)?;
        if n == PLAINTEXT_SIZES[0] {
            println!(
                "CSV,initial,inner,{},{}",
                INITIAL_TEXT.len(),
                PILOT_INITIAL_INNER_LEN.load(Ordering::Relaxed)
            );
            println!(
                "CSV,initial,hybrid_payload,{},{}",
                INITIAL_TEXT.len(),
                PILOT_INITIAL_HYBRID_LEN.load(Ordering::Relaxed)
            );
            println!(
                "CSV,initial,olm_outer,{},{}",
                INITIAL_TEXT.len(),
                PILOT_INITIAL_OUTER_LEN.load(Ordering::Relaxed)
            );
        }
        // Bob replies once so Alice's outer Olm moves from PreKey to Normal messages.
        let reply = world.bob_send_olm(b"ack")?;
        let _ = world.alice_receive_olm(&reply)?;
        let pt = vec![0x62u8; n];
        for i in 0..n_msgs {
            let (inner, outer) = world.alice_send_olm(&pt)?;
            let outer_len = outer.to_parts().1.len();
            let kind = if matches!(outer, OlmMessage::Normal(_)) {
                "normal"
            } else {
                "prekey"
            };
            let res = world.bob_receive_olm(&outer)?;
            require_plaintext(res, &pt)?;
            println!(
                "CSV,pairwise,{policy}:e{epoch}:{kind},{n},{i},{},{}",
                inner.len(),
                outer_len
            );
        }
    }

    // ---- SafeMeet room message + room-key share --------------------------------------------
    let mut world = PairwiseWorld::setup(false)?;
    let mut outbound = RoomOutboundSession::new(ROOM_ID, ALICE_USER, ALICE_DEVICE);
    let room_key = outbound.room_key_payload();
    let share_ct = {
        let mut transport = PairwiseInnerRoomKeyTransport::new(&mut world);
        let share = world_e2ee_seal(&mut transport, &room_key)?;
        share
    };
    let share_outer = world.alice_session.encrypt(&share_ct)?;
    println!("CSV,room,room_key_share_inner,0,{}", share_ct.len());
    println!(
        "CSV,room,room_key_share_olm_outer,0,{}",
        share_outer.to_parts().1.len()
    );

    for &n in PLAINTEXT_SIZES.iter() {
        let pt = vec![0x63u8; n];
        let ctx = RoomOutboundEncryptContext {
            room_id: ROOM_ID.to_string(),
            session_id: outbound.session_id.clone(),
            sender_user_id: ALICE_USER.to_string(),
            sender_device_id: ALICE_DEVICE.to_string(),
            room_epoch: 1,
            current_room_epoch: 1,
            member_epoch: 1,
            current_member_epoch: 1,
            sender_is_room_member: true,
            sender_device_is_allowed: true,
            session_is_active: true,
        };
        let env = world
            .e2ee
            .encrypt_room_message_with_policy(&mut outbound, &pt, &ctx)?;
        println!(
            "CSV,room,room_message,{n},{}",
            env.to_canonical_frame_bytes()?.len()
        );
    }
    Ok(())
}

fn world_e2ee_seal(
    transport: &mut PairwiseInnerRoomKeyTransport<'_>,
    room_key: &safe_e2ee_core::room_session::RoomKeyPayload,
) -> Result<Vec<u8>> {
    let e2ee = safe_e2ee_core::production::ProductionE2eeContext::new();
    let enc = e2ee.seal_room_key_for_device(transport, room_key, BOB_USER, BOB_DEVICE)?;
    Ok(enc.ciphertext)
}
