//! Differential check between the Coq model (extracted to OCaml) and the Rust module.
//! Writes `cases.txt` (inputs) and `rust_out.txt` (module decisions) in the driver's format.
use safe_e2ee_core::room_key_migration_policy::*;
use std::io::Write;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

fn main() -> anyhow::Result<()> {
    let n: usize = std::env::var("CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(100_000);
    let dir = std::env::var("OUT").unwrap_or_else(|_| ".".into());
    let mut rng = Rng(0x5EED_1234_ABCD_0001);
    let mut cases = std::fs::File::create(format!("{dir}/cases.txt"))?;
    let mut out = std::fs::File::create(format!("{dir}/rust_out.txt"))?;
    for _ in 0..n {
        let pol = ["strict", "user_fallback", "sticky"][rng.below(3) as usize];
        let policy = match pol {
            "strict" => RoomKeyMigrationPolicy::StrictPq,
            "user_fallback" => RoomKeyMigrationPolicy::UserFallback,
            _ => RoomKeyMigrationPolicy::StickyPq,
        };
        let users = 1 + rng.below(6);
        let members: Vec<u64> = (1..=users).filter(|_| rng.below(5) != 0).collect();
        let pins: Vec<u64> = (1..=users + 1).filter(|_| rng.below(2) == 0).collect();
        let nd = rng.below(10);
        let devs: Vec<(u64, bool)> = (0..nd)
            .map(|_| (1 + rng.below(users + 1), rng.below(2) == 0))
            .collect();
        let mut p = PqCapabilityPins::new();
        for u in &pins {
            p.pin_verified(&format!("@u{u}"), &[*u as u8 + 1])?;
        }
        let rd: Vec<RecipientDevice> = devs
            .iter()
            .enumerate()
            .map(|(i, (o, pq))| RecipientDevice {
                user_id: format!("@u{o}"),
                device_id: format!("D{i}"),
                capability: if *pq {
                    DeviceCapability::Pq
                } else {
                    DeviceCapability::LegacyClassical
                },
                cross_signed: true,
            })
            .collect();
        let ms: Vec<String> = members.iter().map(|u| format!("@u{u}")).collect();
        let plan = plan_room_key_recipients_for_members(policy, &ms, &rd, &p);
        let j = |v: &[u64]| {
            v.iter()
                .map(|x| x.to_string())
                .collect::<Vec<_>>()
                .join(",")
        };
        writeln!(
            cases,
            "{pol}|{}|{}|{}",
            j(&pins),
            j(&members),
            devs.iter()
                .map(|(o, pq)| format!("{o}:{}", if *pq { "P" } else { "L" }))
                .collect::<Vec<_>>()
                .join(",")
        )?;
        let mut c: Vec<String> = plan
            .classical
            .iter()
            .map(|(u, d)| {
                let i: usize = d[1..].parse().unwrap();
                format!("{}:{}", &u[2..], if devs[i].1 { "P" } else { "L" })
            })
            .collect();
        c.sort();
        let mut a: Vec<u64> = plan
            .alerts
            .iter()
            .filter_map(|x| match x {
                MigrationAlert::PqCapabilityWithdrawn { user_id }
                | MigrationAlert::PinnedMemberWithoutDevices { user_id } => {
                    Some(user_id[2..].parse().unwrap())
                }
                _ => None,
            })
            .collect();
        a.sort();
        a.dedup();
        writeln!(out, "C={};A={}", c.join(","), j(&a))?;
    }
    println!("wrote {n} cases");
    Ok(())
}
