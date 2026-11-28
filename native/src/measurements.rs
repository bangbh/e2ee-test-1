use anyhow::{bail, Context, Result};
use safe_e2ee_core::{
    mldsa_identity::MLDSAIdentityKeyPair,
    room_key_distribution::{open_room_key_from_device, seal_room_key_for_device},
    room_key_migration_policy::{
        plan_room_key_recipients, pq_capability_commitment_message, verify_bound_commitment,
        DeviceCapability, PqCapabilityPins, RecipientDevice, RoomKeyMigrationPolicy,
    },
    room_session::RoomOutboundSession,
};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap, fs::{self, File}, hint::black_box,
    io::Write, path::Path, time::{Instant, SystemTime, UNIX_EPOCH},
};
use vodozemac::Ed25519Keypair;
use crate::support::{
    PairwiseWorld, PairwiseInnerRoomKeyTransport, ROOM_ID, ALICE_USER,
    ALICE_DEVICE, BOB_USER, BOB_DEVICE,
};

fn samples<F: FnMut() -> Result<()>>(n: usize, mut f: F) -> Result<Vec<f64>> {
    for _ in 0..3 { f()?; }
    let mut result = Vec::with_capacity(n);
    for _ in 0..n {
        let start = Instant::now();
        f()?;
        result.push(start.elapsed().as_secs_f64() * 1e6);
    }
    Ok(result)
}
fn statistics(input: &[f64]) -> Value {
    let mut v = input.to_vec();
    v.sort_by(|a,b| a.total_cmp(b));
    let pct = |p: f64| -> f64 { v[(((v.len()-1) as f64)*p).round() as usize] };
    json!({"n":v.len(),"median_us":pct(0.50),"p95_us":pct(0.95),"p99_us":pct(0.99)})
}
fn recipients(n: usize) -> Vec<RecipientDevice> {
    (0..n).map(|i| RecipientDevice {
        user_id: format!("@u{}",i/2),
        device_id:format!("D{i}"),
        capability: if i % 3 == 0 {DeviceCapability::LegacyClassical} else {DeviceCapability::Pq},
        cross_signed:true,
    }).collect()
}

pub fn run_benchmark(iterations: usize, dir: &Path) -> Result<String> {
    if iterations == 0 { bail!("iterations must be positive"); }
    fs::create_dir_all(dir).context("create Android private benchmark dir")?;
    let dir = fs::canonicalize(dir).context("resolve absolute benchmark directory")?;
    // The original SafeMeet example uses relative on-disk trust/replay test paths.
    // Android app private storage is the only writable cwd; no real user secrets are used.
    std::env::set_current_dir(&dir).context("set app private working directory")?;
    std::env::set_var("SAFEMEET_PILOT_BATCH", "200"); // same batch as original mobile_bench.rs
    let mut results: BTreeMap<String, Vec<f64>> = BTreeMap::new();

    let master = Ed25519Keypair::new();
    let pq = MLDSAIdentityKeyPair::new();
    let pk = pq.public_key_bytes();
    let message = pq_capability_commitment_message("@bob:example.org", &pk);
    let (pq_sig, master_sig) = (pq.sign(&message), master.sign(&message));
    let trusted = master.public_key();
    results.insert("create_commitment".into(), samples(iterations, || {
        black_box(pq.sign(&message));
        black_box(master.sign(&message));
        Ok(())
    })?);
    results.insert("verify_bound_commitment".into(), samples(iterations, || {
        verify_bound_commitment("@bob:example.org", &pk, &pq_sig,
            &trusted, &master_sig, Some(&trusted))
    })?);

    let mut pins = PqCapabilityPins::new();
    for u in 0..50 { pins.pin_verified(&format!("@u{u}"), &pk)?; }
    for n_devices in [10usize, 50, 100] {
        let d = recipients(n_devices);
        let sticky = format!("sticky_plan_{n_devices}_devices");
        results.insert(sticky, samples(iterations, || {
            black_box(plan_room_key_recipients(RoomKeyMigrationPolicy::StickyPq, &d, &pins));
            Ok(())
        })?);
        let fallback = format!("user_fallback_plan_{n_devices}_devices");
        results.insert(fallback, samples(iterations, || {
            black_box(plan_room_key_recipients(RoomKeyMigrationPolicy::UserFallback, &d, &pins));
            Ok(())
        })?);
    }
    // Sanity-check an actual device-list hiding attack: legacy device D0 remains,
    // PQ device D1 of @u0 disappears. Fallback permits D0, StickyPq must refuse.
    let attack_devices: Vec<RecipientDevice> = recipients(50).into_iter().filter(|d|
        !(d.user_id == "@u0" && d.capability == DeviceCapability::Pq)
    ).collect();
    let unsafe_plan = plan_room_key_recipients(RoomKeyMigrationPolicy::UserFallback, &attack_devices, &pins);
    let protected_plan = plan_room_key_recipients(RoomKeyMigrationPolicy::StickyPq, &attack_devices, &pins);
    if !unsafe_plan.classical.iter().any(|(u,_)| u == "@u0")
        || protected_plan.classical.iter().any(|(u,_)| u == "@u0")
        || !protected_plan.alerts.iter().any(|a| format!("{a:?}").contains("PqCapabilityWithdrawn")) {
        bail!("the downgrade behavior sanity check failed; benchmark stopped");
    }
    results.insert("sticky_attack_plan_50_devices".into(), samples(iterations, || {
        black_box(plan_room_key_recipients(RoomKeyMigrationPolicy::StickyPq, &attack_devices, &pins));
        Ok(())
    })?);

    // This is the real SafeMeet E2EE round trip, not a synthetic crypto loop.
    // Set up the two end-point sessions outside the timed section.
    let mut world = PairwiseWorld::setup(false).context("initialize SafeMeet production PQ pairwise session")?;
    let outbound = RoomOutboundSession::new(ROOM_ID, ALICE_USER, ALICE_DEVICE);
    let room_key = outbound.room_key_payload();
    results.insert("pq_room_key_share_seal_open".into(), samples(iterations.min(100), || {
        let mut tx = PairwiseInnerRoomKeyTransport::new(&mut world);
        let encrypted = seal_room_key_for_device(&mut tx, &room_key, BOB_USER, BOB_DEVICE)?;
        black_box(open_room_key_from_device(&mut tx, &encrypted, BOB_USER, BOB_DEVICE)?);
        Ok(())
    })?);

    let run_id = SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis();
    let csv_name = format!("safemeet_arm64_{run_id}.csv");
    let json_name = format!("safemeet_arm64_{run_id}.json");
    let mut csv = File::create(dir.join(&csv_name))?;
    writeln!(csv, "operation,sample_us")?;
    for (operation, timings) in &results {
        for value in timings { writeln!(csv,"{operation},{value:.6}")?; }
    }
    csv.flush()?;
    let summaries = results.iter().map(|(k,v)| (k.clone(),statistics(v)))
        .collect::<serde_json::Map<String, Value>>();
    let report = json!({
        "status":"ok", "suite":"SafeMeet v16 original Rust crypto + account PQ floor policy",
        "architecture":std::env::consts::ARCH, "os":std::env::consts::OS,
        "iterations_requested":iterations,
        "units":"microseconds", "warmup_per_operation":3,
        "policy_scenario":"2 devices/user; every third device legacy; all user accounts pinned; same test data as original v16 for n=50",
        "attack_check":{"victim":"@u0", "user_fallback_exposed":true,
           "sticky_floor_blocks_classical":true},
        "cryptographic_roundtrips":iterations.min(100),
        "summary":summaries, "csv_file":csv_name, "json_file":json_name,
        "measurement_notes":"Benchmark only. In-process SafeMeet pairwise-world, no live Synapse or network RTT. All timing values are observed; not simulated. Native release build on the device."
    });
    fs::write(dir.join(&json_name),serde_json::to_vec_pretty(&report)?)?;
    Ok(report.to_string())
}
