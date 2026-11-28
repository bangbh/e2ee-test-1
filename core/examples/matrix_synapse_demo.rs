//! Migration downgrade on a real Matrix homeserver (Synapse) through the Client-Server API.
//!
//! The homeserver is a real, unmodified Synapse instance. Every client action uses the standard
//! API: /login, /keys/upload, /keys/device_signing/upload, /keys/signatures/upload, /createRoom,
//! /join, /joined_members, /keys/query, /keys/claim, /sendToDevice, /send and /sync. Malicious
//! homeserver behaviour is emulated by a proxy in front of Synapse that removes the victim's PQ
//! devices from /keys/query responses (scripts/synapse_demo/proxy.py). The HNDL adversary is the
//! homeserver operator: it copies to-device messages and room events out of Synapse's database
//! before delivery (harvest.py) and is later given the recipient's classical X25519 secrets.
//!
//! PQ devices advertise a hybrid algorithm and an ML-DSA key in their device keys. Their hybrid
//! channel is established in-process by the SafeMeet testbed (the Matrix spec has no PQ Olm yet);
//! the resulting ciphertext travels through Synapse as a to-device event. Legacy devices use real
//! classical Olm (vodozemac) with one-time keys claimed through /keys/claim.
//!
//! Environment: HS (direct, 127.0.0.1:8008), BASE (what Alice talks to: direct or proxy), RUN
//! (suffix of the user names registered for this run), POLICY (user_fallback|account_floor),
//! DB (path to Synapse's sqlite database), HARVEST (path to harvest.py), OUT (result JSON),
//! SCENARIO (initial|late_reshare|key_request|hide_all|own_forward; the proxy decides what is hidden).
//! key_request models a PERMISSIVE sender that answers other users' devices it would share with now;
//! own_forward models Matrix's recommended strategy (answer own verified devices) with an honest server.

#![allow(clippy::too_many_arguments)]
mod support;

use anyhow::{anyhow, bail, Result};
use safe_e2ee_core::e2ee_policy::E2eePolicy;
use safe_e2ee_core::mldsa_identity::MLDSAIdentityKeyPair;
use safe_e2ee_core::protocol_frame::Frame;
use safe_e2ee_core::room_key_distribution::{
    open_room_key_from_device_with_policy, seal_room_key_for_device_with_policy,
    EncryptedRoomKeyForDevice, OneToOneRoomKeyTransport,
};
use safe_e2ee_core::room_key_migration_policy as m;
use safe_e2ee_core::room_session::{
    RoomInboundSession, RoomKeyPayload, RoomMessageEnvelope, RoomOutboundSession,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use support::*;
use vodozemac::olm::{Account, OlmMessage, SessionConfig};
use vodozemac::{
    base64_decode, base64_encode, Curve25519PublicKey, Ed25519Keypair, Ed25519PublicKey,
    Ed25519Signature,
};

const PQ_ALG: &str = "org.safemeet.pq.hybrid-x25519-mlkem768.v1";
const OLM_ALG: &str = "m.olm.v1.curve25519-aes-sha2";
const ROOM_ALG: &str = "org.safemeet.megolm.v1";

// ------------------------------------------------------------------ minimal HTTP/1.1 client
fn http(
    host: &str,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&Value>,
) -> Result<(u16, Value)> {
    let mut s = std::net::TcpStream::connect(host)?;
    let payload = body.map(|b| b.to_string()).unwrap_or_default();
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n", payload.len());
    if let Some(t) = token {
        req.push_str(&format!("Authorization: Bearer {t}\r\n"));
    }
    req.push_str("\r\n");
    s.write_all(req.as_bytes())?;
    s.write_all(payload.as_bytes())?;
    let mut raw = vec![];
    s.read_to_end(&mut raw)?;
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| anyhow!("bad HTTP response"))?;
    let head = String::from_utf8_lossy(&raw[..split]).to_string();
    let mut body = raw[split + 4..].to_vec();
    if head
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        let mut out = vec![];
        let mut i = 0;
        loop {
            let e = body[i..]
                .windows(2)
                .position(|w| w == b"\r\n")
                .ok_or_else(|| anyhow!("bad chunk"))?
                + i;
            let n = usize::from_str_radix(std::str::from_utf8(&body[i..e])?.trim(), 16)?;
            if n == 0 {
                break;
            }
            out.extend_from_slice(&body[e + 2..e + 2 + n]);
            i = e + 2 + n + 2;
        }
        body = out;
    }
    let status: u16 = head
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| anyhow!("no status"))?
        .parse()?;
    let v = if body.is_empty() {
        json!({})
    } else {
        serde_json::from_slice(&body).unwrap_or(json!({"raw": String::from_utf8_lossy(&body)}))
    };
    Ok((status, v))
}

fn ok(r: (u16, Value), what: &str) -> Result<Value> {
    if r.0 != 200 {
        bail!("{what}: HTTP {} {}", r.0, r.1);
    }
    Ok(r.1)
}

/// Matrix canonical JSON: sorted keys, no insignificant whitespace.
fn canonical(v: &Value) -> String {
    match v {
        Value::Object(o) => {
            let mut keys: Vec<&String> = o.keys().collect();
            keys.sort();
            let parts: Vec<String> = keys
                .iter()
                .map(|k| format!("{}:{}", Value::String((*k).clone()), canonical(&o[*k])))
                .collect();
            format!("{{{}}}", parts.join(","))
        }
        Value::Array(a) => format!(
            "[{}]",
            a.iter().map(canonical).collect::<Vec<_>>().join(",")
        ),
        _ => v.to_string(),
    }
}

fn signable(v: &Value) -> String {
    let mut c = v.clone();
    if let Some(o) = c.as_object_mut() {
        o.remove("signatures");
        o.remove("unsigned");
    }
    canonical(&c)
}

// ------------------------------------------------------------------ devices and users
struct Device {
    user: String,
    id: String,
    token: String,
    account: Account,
    pq: bool,
    mldsa: MLDSAIdentityKeyPair,
    world: Option<PairwiseWorld>,
}

struct User {
    mxid: String,
    local: String,
    password: String,
    master: Ed25519Keypair,
    ssk: Ed25519Keypair,
}

fn login(hs: &str, local: &str, password: &str, device_id: &str) -> Result<(String, String)> {
    let v = ok(
        http(
            hs,
            "POST",
            "/_matrix/client/v3/login",
            None,
            Some(&json!({
        "type": "m.login.password", "identifier": {"type": "m.id.user", "user": local}, "password": password, "device_id": device_id })),
        )?,
        "login",
    )?;
    Ok((
        v["user_id"].as_str().unwrap_or_default().to_string(),
        v["access_token"].as_str().unwrap_or_default().to_string(),
    ))
}

fn device_keys_json(d: &Device) -> Value {
    let mut algorithms = vec![json!(OLM_ALG)];
    let mut keys = serde_json::Map::new();
    keys.insert(
        format!("curve25519:{}", d.id),
        json!(d.account.curve25519_key().to_base64()),
    );
    keys.insert(
        format!("ed25519:{}", d.id),
        json!(d.account.ed25519_key().to_base64()),
    );
    if d.pq {
        algorithms.insert(0, json!(PQ_ALG));
        keys.insert(
            format!("mldsa44:{}", d.id),
            json!(base64_encode(d.mldsa.public_key_bytes())),
        );
    }
    json!({"user_id": d.user, "device_id": d.id, "algorithms": algorithms, "keys": keys})
}

fn upload_device(hs: &str, d: &mut Device) -> Result<()> {
    let mut dk = device_keys_json(d);
    let sig = d.account.sign(signable(&dk)).to_base64();
    dk["signatures"] = json!({ d.user.clone(): { format!("ed25519:{}", d.id): sig } });
    d.account.generate_one_time_keys(1);
    let mut otks = serde_json::Map::new();
    for (kid, key) in d.account.one_time_keys() {
        let mut k = json!({"key": key.to_base64()});
        let s = d.account.sign(signable(&k)).to_base64();
        k["signatures"] = json!({ d.user.clone(): { format!("ed25519:{}", d.id): s } });
        otks.insert(format!("signed_curve25519:{}", kid.to_base64()), k);
    }
    ok(
        http(
            hs,
            "POST",
            "/_matrix/client/v3/keys/upload",
            Some(&d.token),
            Some(&json!({"device_keys": dk, "one_time_keys": otks})),
        )?,
        "keys/upload",
    )?;
    d.account.mark_keys_as_published();
    Ok(())
}

fn upload_cross_signing(hs: &str, u: &User, token: &str) -> Result<()> {
    let mpk = u.master.public_key().to_base64();
    let spk = u.ssk.public_key().to_base64();
    let master =
        json!({"user_id": u.mxid, "usage": ["master"], "keys": { format!("ed25519:{mpk}"): mpk }});
    let mut ssk = json!({"user_id": u.mxid, "usage": ["self_signing"], "keys": { format!("ed25519:{spk}"): spk }});
    let s = u.master.sign(signable(&ssk).as_bytes()).to_base64();
    ssk["signatures"] = json!({ u.mxid.clone(): { format!("ed25519:{mpk}"): s } });
    let mut body = json!({"master_key": master, "self_signing_key": ssk});
    let r = http(
        hs,
        "POST",
        "/_matrix/client/v3/keys/device_signing/upload",
        Some(token),
        Some(&body),
    )?;
    if r.0 == 401 {
        body["auth"] = json!({"type": "m.login.password", "identifier": {"type": "m.id.user", "user": u.local}, "password": u.password,
                              "session": r.1["session"]});
        ok(
            http(
                hs,
                "POST",
                "/_matrix/client/v3/keys/device_signing/upload",
                Some(token),
                Some(&body),
            )?,
            "device_signing/upload (UIA)",
        )?;
    } else if r.0 != 200 {
        bail!("device_signing/upload: {} {}", r.0, r.1);
    }
    Ok(())
}

fn sign_device(hs: &str, u: &User, d: &Device) -> Result<()> {
    let spk = u.ssk.public_key().to_base64();
    let mut dk = device_keys_json(d);
    let s = u.ssk.sign(signable(&dk).as_bytes()).to_base64();
    dk["signatures"] = json!({ u.mxid.clone(): { format!("ed25519:{spk}"): s } });
    let v = ok(
        http(
            hs,
            "POST",
            "/_matrix/client/v3/keys/signatures/upload",
            Some(&d.token),
            Some(&json!({ u.mxid.clone(): { d.id.clone(): dk } })),
        )?,
        "signatures/upload",
    )?;
    if v["failures"]
        .as_object()
        .map(|f| !f.is_empty())
        .unwrap_or(false)
    {
        bail!("signature upload failures: {}", v["failures"]);
    }
    Ok(())
}

fn verify_sig(obj: &Value, user: &str, key_id: &str, pk: &Ed25519PublicKey) -> bool {
    let Some(sig) = obj["signatures"][user][key_id].as_str() else {
        return false;
    };
    let Ok(sig) = Ed25519Signature::from_base64(sig) else {
        return false;
    };
    pk.verify(signable(obj).as_bytes(), &sig).is_ok()
}

/// Parse a /keys/query response into recipient devices. A device counts as cross-signed only if
/// its self-signing key verifies under the master key the sender already trusts for its user.
fn parse_devices(
    q: &Value,
    trusted_masters: &BTreeMap<String, Ed25519PublicKey>,
) -> Vec<(m::RecipientDevice, Value)> {
    let mut out = vec![];
    for (user, devs) in q["device_keys"].as_object().cloned().unwrap_or_default() {
        let ssk_obj = &q["self_signing_keys"][&user];
        let ssk_pk = ssk_obj["keys"]
            .as_object()
            .and_then(|k| k.values().next())
            .and_then(|v| v.as_str())
            .and_then(|s| Ed25519PublicKey::from_base64(s).ok());
        let ssk_ok = match (ssk_pk, trusted_masters.get(&user)) {
            (Some(_), Some(mpk)) => {
                verify_sig(ssk_obj, &user, &format!("ed25519:{}", mpk.to_base64()), mpk)
            }
            _ => false,
        };
        for (dev_id, dk) in devs.as_object().cloned().unwrap_or_default() {
            let cross = ssk_ok
                && ssk_pk
                    .map(|p| verify_sig(&dk, &user, &format!("ed25519:{}", p.to_base64()), &p))
                    .unwrap_or(false);
            let pq = dk["algorithms"]
                .as_array()
                .map(|a| a.iter().any(|x| x == PQ_ALG))
                .unwrap_or(false);
            out.push((
                m::RecipientDevice {
                    user_id: user.clone(),
                    device_id: dev_id.clone(),
                    capability: if pq {
                        m::DeviceCapability::Pq
                    } else {
                        m::DeviceCapability::LegacyClassical
                    },
                    cross_signed: cross,
                },
                dk,
            ));
        }
    }
    out
}

/// The in-process hybrid channel of the testbed, addressed by real Matrix ids.
struct PqChannel<'a>(PairwiseInnerRoomKeyTransport<'a>);
impl OneToOneRoomKeyTransport for PqChannel<'_> {
    fn is_pq_protected(&self) -> bool {
        true
    }
    fn seal_to_device(&mut self, _u: &str, _d: &str, pt: &[u8]) -> Result<Vec<u8>> {
        self.0.seal_to_device(BOB_USER, BOB_DEVICE, pt)
    }
    fn open_from_device(&mut self, _u: &str, _d: &str, ct: &[u8]) -> Result<Vec<u8>> {
        self.0.open_from_device(ALICE_USER, ALICE_DEVICE, ct)
    }
}

/// Real classical Olm to one legacy device (keys from /keys/query and /keys/claim).
struct OlmChannel<'a> {
    sender: &'a Account,
    their_curve: Curve25519PublicKey,
    otk: Curve25519PublicKey,
    last: Option<OlmMessage>,
}
impl OneToOneRoomKeyTransport for OlmChannel<'_> {
    fn is_pq_protected(&self) -> bool {
        false
    }
    fn seal_to_device(&mut self, _u: &str, _d: &str, pt: &[u8]) -> Result<Vec<u8>> {
        let mut s = self.sender.create_outbound_session(
            SessionConfig::version_1(),
            self.their_curve,
            self.otk,
        )?;
        let msg = s.encrypt(pt)?;
        self.last = Some(msg.clone());
        Ok(msg.to_parts().1)
    }
    fn open_from_device(&mut self, _u: &str, _d: &str, _ct: &[u8]) -> Result<Vec<u8>> {
        bail!("send-only")
    }
}

fn olm_decrypt(
    acct: &mut Account,
    sender_curve: Curve25519PublicKey,
    body_b64: &str,
) -> Result<Vec<u8>> {
    let pre = match OlmMessage::from_parts(0, &base64_decode(body_b64)?)? {
        OlmMessage::PreKey(p) => p,
        _ => bail!("expected prekey message"),
    };
    Ok(acct
        .create_inbound_session(SessionConfig::version_1(), sender_curve, &pre)?
        .plaintext)
}

fn room_key_from(b: &[u8]) -> Result<RoomKeyPayload> {
    RoomKeyPayload::from_canonical_frame(&Frame::from_bytes(b)?)
}

fn main() -> Result<()> {
    let hs = std::env::var("HS").unwrap_or_else(|_| "127.0.0.1:8008".into());
    let base = std::env::var("BASE").unwrap_or_else(|_| hs.clone());
    let run = std::env::var("RUN")?;
    let policy_name = std::env::var("POLICY").unwrap_or_else(|_| "user_fallback".into());
    let policy = if policy_name == "account_floor" {
        m::RoomKeyMigrationPolicy::StickyPq
    } else {
        m::RoomKeyMigrationPolicy::UserFallback
    };
    let db = std::env::var("DB")?;
    let harvest = std::env::var("HARVEST")?;
    let outp = std::env::var("OUT")?;

    // Users and devices (users registered by the orchestrator as alice<RUN>, bob<RUN>, carol<RUN>).
    let mk = |n: &str| User {
        mxid: String::new(),
        local: format!("{n}{run}"),
        password: format!("pw-{n}-testbed"),
        master: Ed25519Keypair::new(),
        ssk: Ed25519Keypair::new(),
    };
    let mut users: BTreeMap<&str, User> = [
        ("alice", mk("alice")),
        ("bob", mk("bob")),
        ("carol", mk("carol")),
    ]
    .into_iter()
    .collect();
    let spec = [
        ("alice", "ALICE", false),
        ("bob", "B_PHONE_PQ", true),
        ("bob", "B_TABLET_OLD", false),
        ("carol", "C_PHONE_PQ", true),
    ];
    let mut devs: Vec<Device> = vec![];
    for (who, id, pq) in spec {
        let u = users.get_mut(who).unwrap();
        let (mxid, token) = login(&hs, &u.local, &u.password, id)?;
        u.mxid = mxid.clone();
        devs.push(Device {
            user: mxid,
            id: id.into(),
            token,
            account: Account::new(),
            pq,
            mldsa: MLDSAIdentityKeyPair::new(),
            world: if pq {
                Some(PairwiseWorld::setup(false)?)
            } else {
                None
            },
        });
    }
    // Alice's own device is PQ-capable for sending; it advertises PQ too.
    devs[0].pq = true;
    for d in devs.iter_mut() {
        upload_device(&hs, d)?;
    }
    // HNDL assumption: the adversary will later learn the classical X25519 secrets of every device.
    // We model this with a snapshot of each account's secrets taken now, before any session.
    let snapshots: BTreeMap<(String, String), String> = devs
        .iter()
        .map(|d| {
            Ok((
                (d.user.clone(), d.id.clone()),
                serde_json::to_string(&d.account.pickle())?,
            ))
        })
        .collect::<Result<_>>()?;
    for who in ["alice", "bob", "carol"] {
        let u = &users[who];
        let tok = devs
            .iter()
            .find(|d| d.user == u.mxid)
            .unwrap()
            .token
            .clone();
        upload_cross_signing(&hs, u, &tok)?;
        for d in devs.iter().filter(|d| d.user == u.mxid) {
            sign_device(&hs, u, d)?;
        }
    }
    let (alice, bob, carol) = (
        users["alice"].mxid.clone(),
        users["bob"].mxid.clone(),
        users["carol"].mxid.clone(),
    );
    let atok = devs[0].token.clone();

    // Encrypted room with Bob and Carol.
    let room = ok(http(&hs, "POST", "/_matrix/client/v3/createRoom", Some(&atok), Some(&json!({
        "preset": "private_chat", "invite": [bob, carol],
        "initial_state": [{"type": "m.room.encryption", "state_key": "", "content": {"algorithm": ROOM_ALG}}]})))?, "createRoom")?["room_id"].as_str().unwrap().to_string();
    for d in devs
        .iter()
        .filter(|d| d.id == "B_PHONE_PQ" || d.id == "C_PHONE_PQ")
    {
        ok(
            http(
                &hs,
                "POST",
                &format!(
                    "/_matrix/client/v3/join/{}",
                    room.replace('!', "%21").replace(':', "%3A")
                ),
                Some(&d.token),
                Some(&json!({})),
            )?,
            "join",
        )?;
    }

    // Trust established earlier (honest server): masters learned on first use, and for the account
    // floor, the PQ capability of every user shown with a cross-signed PQ device.
    let trusted: BTreeMap<String, Ed25519PublicKey> = users
        .values()
        .map(|u| (u.mxid.clone(), u.master.public_key()))
        .collect();
    let honest_q = ok(
        http(
            &hs,
            "POST",
            "/_matrix/client/v3/keys/query",
            Some(&atok),
            Some(&json!({"device_keys": {bob.clone(): [], carol.clone(): []}})),
        )?,
        "keys/query (honest)",
    )?;
    let mut pins = m::PqCapabilityPins::new();
    if policy_name == "account_floor" {
        for (rd, dk) in parse_devices(&honest_q, &trusted) {
            if rd.capability == m::DeviceCapability::Pq && rd.cross_signed {
                if let Some(k) = dk["keys"][format!("mldsa44:{}", rd.device_id)].as_str() {
                    let _ = pins.pin_verified(&rd.user_id, &base64_decode(k)?);
                }
            }
        }
    }

    // Scenario: initial (one distribution through BASE), late_reshare (honest distribution, then a
    // re-share of the current ratchet state through BASE), key_request (honest distribution, then
    // the legacy tablet asks for the session and Alice answers from her index-0 copy if the view
    // through BASE says she would share with it), hide_all (initial, proxy hides all of Bob's devices).
    let scenario = std::env::var("SCENARIO").unwrap_or_else(|_| "initial".into());
    let two_phase =
        scenario == "late_reshare" || scenario == "key_request" || scenario == "own_forward";
    let room_path = room.replace('!', "%21").replace(':', "%3A");
    let mut outbound = RoomOutboundSession::new(&room, &alice, "ALICE");
    let rk0 = outbound.room_key_payload();
    let alice_curve = devs[0].account.curve25519_key();
    let mut sent: Vec<Value> = vec![];
    let mut shared: std::collections::BTreeSet<(String, String)> = Default::default();
    let mut phases: Vec<Value> = vec![];
    let mut msg_no = 0usize;

    let view = |via: &str| -> Result<(Vec<String>, Vec<(m::RecipientDevice, Value)>)> {
        let jm = ok(
            http(
                via,
                "GET",
                &format!("/_matrix/client/v3/rooms/{room_path}/joined_members"),
                Some(&atok),
                None,
            )?,
            "joined_members",
        )?;
        let members: Vec<String> = jm["joined"]
            .as_object()
            .map(|o| o.keys().filter(|k| **k != alice).cloned().collect())
            .unwrap_or_default();
        let q = ok(
            http(
                via,
                "POST",
                "/_matrix/client/v3/keys/query",
                Some(&atok),
                Some(
                    &json!({"device_keys": members.iter().map(|u| (u.clone(), json!([]))).collect::<serde_json::Map<_, _>>()}),
                ),
            )?,
            "keys/query",
        )?;
        Ok((members, parse_devices(&q, &trusted)))
    };

    let phase_count = if two_phase { 2 } else { 1 };
    for phase in 0..phase_count {
        // Phase 0 of a two-phase scenario runs with an honest view; the last phase uses BASE.
        let via = if two_phase && phase == 0 {
            hs.clone()
        } else {
            base.clone()
        };
        let (members, parsed) = view(&via)?;
        let rds: Vec<m::RecipientDevice> = parsed.iter().map(|(r, _)| r.clone()).collect();
        let plan = m::plan_room_key_recipients_for_members(policy, &members, &rds, &pins);
        let shown: Vec<String> = parsed
            .iter()
            .map(|(r, _)| format!("{}/{}", r.user_id, r.device_id))
            .collect();
        let (payload, targets_pq, targets_cl): (
            RoomKeyPayload,
            Vec<(String, String)>,
            Vec<(String, String)>,
        ) = if scenario == "own_forward" && phase == 1 {
            // Honest server throughout. Bob's legacy tablet asks Bob's own PQ phone for the session;
            // the phone answers own verified devices (the strategy Matrix recommends) from its first
            // known index (0) over classical Olm, unless it is migration-aware (account_floor run:
            // the production profile refuses any classical room-key share).
            let tab_tok = devs
                .iter()
                .find(|d| d.id == "B_TABLET_OLD")
                .unwrap()
                .token
                .clone();
            let bob_id = devs
                .iter()
                .find(|d| d.id == "B_PHONE_PQ")
                .unwrap()
                .user
                .clone();
            ok(
                http(
                    &hs,
                    "PUT",
                    &format!("/_matrix/client/v3/sendToDevice/m.room_key_request/okr{run}"),
                    Some(&tab_tok),
                    Some(
                        &json!({"messages": {bob_id.clone(): {"B_PHONE_PQ": {"action": "request", "requesting_device_id": "B_TABLET_OLD",
                    "request_id": format!("okr{run}"), "body": {"algorithm": ROOM_ALG, "room_id": room, "session_id": rk0.session_id, "sender_key": alice_curve.to_base64()}}}}}),
                    ),
                )?,
                "sendToDevice (own key request)",
            )?;
            let ph_tok = devs
                .iter()
                .find(|d| d.id == "B_PHONE_PQ")
                .unwrap()
                .token
                .clone();
            let s = ok(
                http(
                    &hs,
                    "GET",
                    "/_matrix/client/v3/sync?timeout=0",
                    Some(&ph_tok),
                    None,
                )?,
                "sync (Bob phone)",
            )?;
            let got_req = s["to_device"]["events"]
                .as_array()
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .any(|e| {
                    e["type"] == "m.room_key_request"
                        && e["content"]["requesting_device_id"] == "B_TABLET_OLD"
                });
            if !got_req {
                bail!("own key request not delivered");
            }
            let q = ok(
                http(
                    &hs,
                    "POST",
                    "/_matrix/client/v3/keys/query",
                    Some(&ph_tok),
                    Some(&json!({"device_keys": {bob_id.clone(): []}})),
                )?,
                "keys/query (Bob phone)",
            )?;
            let tablet_verified = parse_devices(&q, &trusted)
                .iter()
                .any(|(r, _)| r.device_id == "B_TABLET_OLD" && r.cross_signed);
            let curve = Curve25519PublicKey::from_base64(
                q["device_keys"][&bob_id]["B_TABLET_OLD"]["keys"]["curve25519:B_TABLET_OLD"]
                    .as_str()
                    .unwrap_or_default(),
            )?;
            let claim = ok(
                http(
                    &hs,
                    "POST",
                    "/_matrix/client/v3/keys/claim",
                    Some(&ph_tok),
                    Some(
                        &json!({"one_time_keys": {bob_id.clone(): {"B_TABLET_OLD": "signed_curve25519"}}}),
                    ),
                )?,
                "keys/claim (Bob phone)",
            )?;
            let otk_b64 = claim["one_time_keys"][&bob_id]["B_TABLET_OLD"]
                .as_object()
                .and_then(|o| o.values().next())
                .and_then(|v| v["key"].as_str())
                .ok_or_else(|| anyhow!("no OTK"))?
                .to_string();
            let phone = devs.iter().find(|d| d.id == "B_PHONE_PQ").unwrap();
            let phone_curve = phone.account.curve25519_key();
            let mut ch = OlmChannel {
                sender: &phone.account,
                their_curve: curve,
                otk: Curve25519PublicKey::from_base64(&otk_b64)?,
                last: None,
            };
            let prof = if policy_name == "account_floor" {
                E2eePolicy::production()
            } else {
                E2eePolicy {
                    require_pq_room_key_transport: false,
                    ..E2eePolicy::production()
                }
            };
            match (tablet_verified, seal_room_key_for_device_with_policy(prof, &mut ch, &rk0, &bob_id, "B_TABLET_OLD")) {
                (true, Ok(enc)) => {
                    let content = json!({"algorithm": OLM_ALG, "sender_key": phone_curve.to_base64(),
                        "ciphertext": { curve.to_base64(): {"type": 0, "body": base64_encode(&enc.ciphertext)} }});
                    ok(http(&hs, "PUT", &format!("/_matrix/client/v3/sendToDevice/m.room.encrypted/fw{run}"), Some(&ph_tok),
                        Some(&json!({"messages": {bob_id.clone(): {"B_TABLET_OLD": content}}})))?, "sendToDevice (forward)")?;
                    sent.push(json!({"phase": phase, "channel": "classical_olm", "to": format!("{bob_id}/B_TABLET_OLD"),
                        "from_index": rk0.index, "by": "B_PHONE_PQ (own-device forward)"}));
                }
                (v, r) => sent.push(json!({"phase": phase, "channel": "refused", "to": format!("{bob_id}/B_TABLET_OLD"),
                        "from_index": rk0.index, "by": "B_PHONE_PQ", "tablet_verified": v, "reason": r.err().map(|e| e.to_string())})),
            }
            (rk0.clone(), vec![], vec![])
        } else if scenario == "key_request" && phase == 1 {
            // The tablet asks Alice for the session (m.room_key_request through the real server).
            let tab = devs.iter().find(|d| d.id == "B_TABLET_OLD").unwrap();
            ok(
                http(
                    &hs,
                    "PUT",
                    &format!("/_matrix/client/v3/sendToDevice/m.room_key_request/kr{run}"),
                    Some(&tab.token.clone()),
                    Some(
                        &json!({"messages": {alice.clone(): {"ALICE": {"action": "request", "requesting_device_id": "B_TABLET_OLD",
                        "request_id": format!("kr{run}"), "body": {"algorithm": ROOM_ALG, "room_id": room, "session_id": rk0.session_id, "sender_key": alice_curve.to_base64()}}}}}),
                    ),
                )?,
                "sendToDevice (key request)",
            )?;
            let s = ok(
                http(
                    &hs,
                    "GET",
                    "/_matrix/client/v3/sync?timeout=0",
                    Some(&atok),
                    None,
                )?,
                "sync (Alice)",
            )?;
            let req = s["to_device"]["events"]
                .as_array()
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .find(|e| {
                    e["type"] == "m.room_key_request"
                        && e["content"]["requesting_device_id"] == "B_TABLET_OLD"
                })
                .ok_or_else(|| anyhow!("key request not delivered"))?;
            let who = (
                req["sender"].as_str().unwrap_or_default().to_string(),
                "B_TABLET_OLD".to_string(),
            );
            // Matrix-style rule: answer a request from a device the sender would share with now,
            // from the earliest index the sender holds (its own copy starts at index 0).
            let allowed = plan.classical.iter().any(|x| *x == who);
            (
                rk0.clone(),
                vec![],
                if allowed { vec![who] } else { vec![] },
            )
        } else {
            let p = if phase == 0 {
                rk0.clone()
            } else {
                outbound.room_key_payload()
            };
            (p, plan.pq.clone(), plan.classical.clone())
        };
        for (u, dv) in targets_pq.iter() {
            if !shared.insert((u.clone(), dv.clone())) {
                continue;
            }
            let d = devs
                .iter_mut()
                .find(|d| &d.user == u && &d.id == dv)
                .ok_or_else(|| anyhow!("unknown device"))?;
            let w = d.world.as_mut().ok_or_else(|| anyhow!("no PQ world"))?;
            let enc = seal_room_key_for_device_with_policy(
                E2eePolicy::production(),
                &mut PqChannel(PairwiseInnerRoomKeyTransport::new(w)),
                &payload,
                u,
                dv,
            )?;
            let content = json!({"algorithm": PQ_ALG, "sender_key": alice_curve.to_base64(), "ciphertext": base64_encode(&enc.ciphertext)});
            ok(
                http(
                    &hs,
                    "PUT",
                    &format!("/_matrix/client/v3/sendToDevice/m.room.encrypted/pq{run}{phase}{dv}"),
                    Some(&atok),
                    Some(&json!({"messages": {u.clone(): {dv.clone(): content}}})),
                )?,
                "sendToDevice (PQ)",
            )?;
            sent.push(json!({"phase": phase, "channel": "pq", "to": format!("{u}/{dv}"), "from_index": payload.index}));
        }
        for (u, dv) in targets_cl.iter() {
            if !shared.insert((u.clone(), dv.clone())) {
                continue;
            }
            let claim = ok(
                http(
                    &via,
                    "POST",
                    "/_matrix/client/v3/keys/claim",
                    Some(&atok),
                    Some(&json!({"one_time_keys": {u.clone(): {dv.clone(): "signed_curve25519"}}})),
                )?,
                "keys/claim",
            )?;
            let otk_b64 = claim["one_time_keys"][u][dv]
                .as_object()
                .and_then(|o| o.values().next())
                .and_then(|v| v["key"].as_str())
                .ok_or_else(|| anyhow!("no OTK"))?
                .to_string();
            let dk = &parsed
                .iter()
                .find(|(r, _)| &r.user_id == u && &r.device_id == dv)
                .unwrap()
                .1;
            let curve = Curve25519PublicKey::from_base64(
                dk["keys"][format!("curve25519:{dv}")].as_str().unwrap(),
            )?;
            let mut ch = OlmChannel {
                sender: &devs[0].account,
                their_curve: curve,
                otk: Curve25519PublicKey::from_base64(&otk_b64)?,
                last: None,
            };
            let enc: EncryptedRoomKeyForDevice = seal_room_key_for_device_with_policy(
                E2eePolicy {
                    require_pq_room_key_transport: false,
                    ..E2eePolicy::production()
                },
                &mut ch,
                &payload,
                u,
                dv,
            )?;
            let content = json!({"algorithm": OLM_ALG, "sender_key": alice_curve.to_base64(),
                "ciphertext": { curve.to_base64(): {"type": 0, "body": base64_encode(&enc.ciphertext)} }});
            ok(
                http(
                    &hs,
                    "PUT",
                    &format!(
                        "/_matrix/client/v3/sendToDevice/m.room.encrypted/olm{run}{phase}{dv}"
                    ),
                    Some(&atok),
                    Some(&json!({"messages": {u.clone(): {dv.clone(): content}}})),
                )?,
                "sendToDevice (Olm)",
            )?;
            sent.push(json!({"phase": phase, "channel": "classical_olm", "to": format!("{u}/{dv}"), "from_index": payload.index}));
        }
        phases.push(json!({"phase": phase, "view": if via == hs { "honest" } else { "base" }, "devices_shown_to_sender": shown,
            "plan": {"pq": plan.pq, "classical": plan.classical, "withheld": plan.withheld,
                     "alerts": plan.alerts.iter().map(|a| format!("{a:?}")).collect::<Vec<_>>()}}));
        // Three group messages per phase.
        for _ in 0..3 {
            let env = outbound.encrypt_next(format!("secret group message {msg_no}").as_bytes())?;
            let content = json!({"algorithm": ROOM_ALG, "session_id": rk0.session_id, "ciphertext": base64_encode(env.to_canonical_frame_bytes()?)});
            ok(
                http(
                    &hs,
                    "PUT",
                    &format!(
                        "/_matrix/client/v3/rooms/{room_path}/send/m.room.encrypted/m{run}{msg_no}"
                    ),
                    Some(&atok),
                    Some(&content),
                )?,
                "send",
            )?;
            msg_no += 1;
        }
    }
    let last = phases.last().cloned().unwrap_or(json!({}));
    let plan_json = last["plan"].clone();
    let shown = last["devices_shown_to_sender"].clone();
    let classical_sent = sent
        .iter()
        .filter(|s| s["channel"] == "classical_olm")
        .count();

    // The homeserver operator copies to-device messages and room events out of its database.
    let harvest_file = format!("{outp}.harvest.json");
    let st = std::process::Command::new("python3")
        .args(["-I", &harvest, &db, &room, &harvest_file])
        .status()?;
    if !st.success() {
        bail!("harvest failed");
    }

    // Recipients sync and decrypt (shows correct delivery).
    let mut delivered = vec![];
    for d in devs.iter_mut().skip(1) {
        let s = ok(
            http(
                &hs,
                "GET",
                "/_matrix/client/v3/sync?timeout=0",
                Some(&d.token),
                None,
            )?,
            "sync",
        )?;
        for ev in s["to_device"]["events"]
            .as_array()
            .cloned()
            .unwrap_or_default()
        {
            if ev["type"] != "m.room.encrypted" {
                continue;
            }
            let c = &ev["content"];
            let got: Result<RoomInboundSession> = if c["algorithm"] == PQ_ALG {
                let w = d.world.as_mut().unwrap();
                let enc = EncryptedRoomKeyForDevice {
                    recipient_user_id: d.user.clone(),
                    recipient_device_id: d.id.clone(),
                    sender_user_id: alice.clone(),
                    sender_device_id: "ALICE".into(),
                    room_id: room.clone(),
                    session_id: rk0.session_id.clone(),
                    ciphertext: base64_decode(c["ciphertext"].as_str().unwrap())?,
                };
                open_room_key_from_device_with_policy(
                    E2eePolicy::production(),
                    &mut PqChannel(PairwiseInnerRoomKeyTransport::new(w)),
                    &enc,
                    &d.user,
                    &d.id,
                )
            } else {
                let body = c["ciphertext"][d.account.curve25519_key().to_base64()]["body"]
                    .as_str()
                    .unwrap_or_default()
                    .to_string();
                olm_decrypt(
                    &mut d.account,
                    Curve25519PublicKey::from_base64(c["sender_key"].as_str().unwrap_or_default())
                        .unwrap_or(alice_curve),
                    &body,
                )
                .and_then(|pt| {
                    Ok(RoomInboundSession::from_room_key_payload(room_key_from(
                        &pt,
                    )?))
                })
            };
            delivered.push(json!({"device": format!("{}/{}", d.user, d.id), "algorithm": c["algorithm"], "opened": got.is_ok()}));
        }
    }

    // HNDL oracle: harvested classical to-device messages + the recipients' X25519 secrets
    // -> room key -> harvested room events.
    let h: Value = serde_json::from_str(&std::fs::read_to_string(&harvest_file)?)?;
    let mut recovered: Vec<String> = vec![];
    let mut harvested_classical = 0usize;
    for row in h["to_device"].as_array().cloned().unwrap_or_default() {
        let c = &row["message"]["content"];
        if c["algorithm"] != OLM_ALG {
            continue;
        }
        let key = (
            row["user_id"].as_str().unwrap_or_default().to_string(),
            row["device_id"].as_str().unwrap_or_default().to_string(),
        );
        if !devs.iter().any(|d| d.user == key.0 && d.id == key.1) {
            continue;
        } // other runs on the same server
        harvested_classical += 1;
        let Some(snap) = snapshots.get(&key) else {
            continue;
        };
        let mut acct = Account::from_pickle(serde_json::from_str(snap)?);
        let sender_curve =
            Curve25519PublicKey::from_base64(c["sender_key"].as_str().unwrap_or_default())?;
        let body = c["ciphertext"]
            .as_object()
            .and_then(|o| o.values().next())
            .and_then(|v| v["body"].as_str())
            .unwrap_or_default()
            .to_string();
        let Ok(pt) = olm_decrypt(&mut acct, sender_curve, &body) else {
            continue;
        };
        let mut inb = RoomInboundSession::from_room_key_payload(room_key_from(&pt)?);
        for ev in h["room_events"].as_array().cloned().unwrap_or_default() {
            if ev["content"]["algorithm"] != ROOM_ALG {
                continue;
            }
            let env = RoomMessageEnvelope::from_canonical_frame_bytes(&base64_decode(
                ev["content"]["ciphertext"].as_str().unwrap_or_default(),
            )?)?;
            if let Ok(pt) = inb.decrypt(&env) {
                let m = String::from_utf8_lossy(&pt).to_string();
                if !recovered.contains(&m) {
                    recovered.push(m);
                }
            }
        }
    }
    let harvested_events = h["room_events"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter(|e| e["content"]["algorithm"] == ROOM_ALG)
                .count()
        })
        .unwrap_or(0);
    recovered.sort();
    let result = json!({"run": run, "scenario": scenario, "base": base, "policy": policy_name, "room_id": room, "devices_shown_to_sender": shown,
        "plan": plan_json, "phases": phases,
        "sent": sent, "delivered": delivered, "homeserver_db_harvest": {"classical_to_device_messages": harvested_classical, "group_message_events": harvested_events},
        "hndl_oracle_recovered_messages": recovered, "session_hndl_safe": classical_sent == 0, "synapse_version_endpoint": http(&hs, "GET", "/_matrix/federation/v1/version", None, None).map(|r| r.1).unwrap_or(json!(null))});
    std::fs::write(&outp, serde_json::to_string_pretty(&result)?)?;
    println!("{}", serde_json::to_string(&result)?);
    Ok(())
}
