//! Device-cost benchmark for the sticky-PQ defense (research; run on a phone via Termux).
//! Prints one JSON line: per-operation median / p95 in microseconds, CPU description,
//! and writes every sample to mobile_bench_samples.csv.

#![cfg(feature = "mlkem-pqcrypto")]

mod support;

use anyhow::Result;
use safe_e2ee_core::{
    mldsa_identity::MLDSAIdentityKeyPair,
    room_key_distribution::{open_room_key_from_device, seal_room_key_for_device},
    room_key_migration_policy::{
        plan_room_key_recipients, pq_capability_commitment_message, verify_bound_commitment,
        DeviceCapability, PqCapabilityPins, RecipientDevice, RoomKeyMigrationPolicy,
    },
    room_session::RoomOutboundSession,
};
use std::io::Write;
use std::time::Instant;
use support::*;
use vodozemac::Ed25519Keypair;

fn sample<F: FnMut() -> Result<()>>(n: usize, mut f: F) -> Result<Vec<f64>> {
    f()?; // warm-up
    let mut v = Vec::with_capacity(n);
    for _ in 0..n {
        let t = Instant::now();
        f()?;
        v.push(t.elapsed().as_secs_f64() * 1e6);
    }
    Ok(v)
}

fn summary(v: &[f64]) -> serde_json::Value {
    let mut s = v.to_vec();
    s.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let q = |p: f64| s[((s.len() as f64 - 1.0) * p).round() as usize];
    serde_json::json!({"n": s.len(), "median_us": q(0.5), "p95_us": q(0.95)})
}

fn cpu() -> String {
    std::fs::read_to_string("/proc/cpuinfo")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| {
                    l.starts_with("model name")
                        || l.starts_with("Hardware")
                        || l.starts_with("CPU part")
                })
                .map(|l| l.to_string())
        })
        .unwrap_or_else(|| std::env::consts::ARCH.to_string())
}

fn main() -> Result<()> {
    let n: usize = std::env::var("BENCH_N")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(200);
    if std::env::var("SAFEMEET_PILOT_BATCH").is_err() {
        std::env::set_var("SAFEMEET_PILOT_BATCH", "200");
    }
    let master = Ed25519Keypair::new();
    let pq = MLDSAIdentityKeyPair::new();
    let pk = pq.public_key_bytes();
    let msg = pq_capability_commitment_message("@bob:example.org", &pk);
    let (pq_sig, m_sig) = (pq.sign(&msg), master.sign(&msg));
    let trusted = master.public_key();
    let create = sample(n, || {
        let _ = (pq.sign(&msg), master.sign(&msg));
        Ok(())
    })?;
    let verify = sample(n, || {
        verify_bound_commitment(
            "@bob:example.org",
            &pk,
            &pq_sig,
            &master.public_key(),
            &m_sig,
            Some(&trusted),
        )
    })?;
    let devices: Vec<RecipientDevice> = (0..50)
        .map(|i| RecipientDevice {
            user_id: format!("@u{}", i / 2),
            device_id: format!("D{i}"),
            capability: if i % 3 == 0 {
                DeviceCapability::LegacyClassical
            } else {
                DeviceCapability::Pq
            },
            cross_signed: true,
        })
        .collect();
    let mut pins = PqCapabilityPins::new();
    for u in 0..25 {
        pins.pin_verified(&format!("@u{u}"), &pk)?;
    }
    let plan = sample(n, || {
        let _ = plan_room_key_recipients(RoomKeyMigrationPolicy::StickyPq, &devices, &pins);
        Ok(())
    })?;
    let mut world = PairwiseWorld::setup(false)?;
    let outbound = RoomOutboundSession::new(ROOM_ID, ALICE_USER, ALICE_DEVICE);
    let rk = outbound.room_key_payload();
    let share = sample(n.min(100), || {
        let mut t = PairwiseInnerRoomKeyTransport::new(&mut world);
        let enc = seal_room_key_for_device(&mut t, &rk, BOB_USER, BOB_DEVICE)?;
        let _ = open_room_key_from_device(&mut t, &enc, BOB_USER, BOB_DEVICE)?;
        Ok(())
    })?;
    let mut f = std::fs::File::create("mobile_bench_samples.csv")?;
    writeln!(f, "operation,sample_us")?;
    for (name, v) in [
        ("create_commitment", &create),
        ("verify_bound_commitment", &verify),
        ("sticky_plan_50_devices", &plan),
        ("pq_room_key_share_seal_open", &share),
    ] {
        for x in v.iter() {
            writeln!(f, "{name},{x:.3}")?;
        }
    }
    println!(
        "{}",
        serde_json::json!({
            "arch": std::env::consts::ARCH, "cpu": cpu(),
            "create_commitment": summary(&create),
            "verify_bound_commitment": summary(&verify),
            "sticky_plan_50_devices": summary(&plan),
            "pq_room_key_share_seal_open": summary(&share),
            "samples_csv": "mobile_bench_samples.csv",
        })
    );
    Ok(())
}
