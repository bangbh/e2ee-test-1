//! Flow 8 - Server integration and security events
//! Run: cargo run --example flow_8 --no-default-features --features production

#![cfg(feature = "mlkem-pqcrypto")]

mod support;

use anyhow::{anyhow, Result};
use safe_e2ee_core::{
    backup_envelope::{BackupExportContext, BackupRecoveryKey},
    device_bundle::{DevicePublicBundle, ExpectedDeviceIdentity},
    e2ee_secret_store::{E2eeSecretRecord, E2eeSecretRecordKey, E2eeSecretRecordType},
    e2ee_security_event::E2eeSecurityEventKind,
    production::advanced::{sign_room_state_event, unsigned_room_create_event},
    room_session::{RoomMessageEnvelope, RoomOutboundSession},
    verified_room_state::{TrustedRoomSigners, VerifiedRoomState},
};
use support::*;

// ============================================================================
// EXPLANATION HELPER
//
// Chỉ dùng để hiển thị INPUT / OUTPUT / ĐÚNG / SAI của từng bước.
// KHÔNG tham gia vào thuật toán E2EE.
// ============================================================================

fn explain_step(
    step_id: &str,
    input: &str,
    input_meaning: &str,
    output: &str,
    output_meaning: &str,
    correct_when: &str,
    wrong_when: &str,
) {
    println!();
    println!("======================================================================");
    println!("[STEP CONTRACT] {step_id}");
    println!("----------------------------------------------------------------------");
    println!("[INPUT]");
    println!("  {input}");
    println!();
    println!("[INPUT LÀ GÌ?]");
    println!("  {input_meaning}");
    println!();
    println!("[OUTPUT]");
    println!("  {output}");
    println!();
    println!("[OUTPUT LÀ GÌ?]");
    println!("  {output_meaning}");
    println!();
    println!("[ĐÚNG KHI]");
    println!("  {correct_when}");
    println!();
    println!("[SAI KHI]");
    println!("  {wrong_when}");
    println!("======================================================================");
    println!();
}

fn main() -> Result<()> {
    banner(8, "Server integration / security events");
    let now = now_unix();
    let e2ee = safe_e2ee_core::production::ProductionE2eeContext::new();
    let alice = create_device(ALICE_USER, ALICE_DEVICE, 100_000, now)?;
    let mut server = DemoServer::new();

    explain_step(
        "F8-01",
        "Alice DevicePublicBundle + Server device directory.",
        "Server chỉ lưu/tra cứu public bundle. Client vẫn phải parse và verify_expected sau lookup; Server không phải trust authority.",
        "returned canonical bundle bytes + parsed verified bundle + active device list.",
        "Đây là public routing/directory output dùng cho peer bootstrap.",
        "Server trả đúng bytes và client verify_expected() thành công.",
        "Server sửa/trả nhầm bundle hoặc client bỏ qua verify_expected => sai.",
    );

    step(
        "F8-01",
        "Device directory put/get/list: public lookup, not trust authority",
    );
    server.put_bundle(&alice.bundle)?;
    let returned = server.get_bundle(ALICE_USER, ALICE_DEVICE)?;
    let parsed = DevicePublicBundle::from_canonical_frame_bytes(&returned)?;
    parsed.verify_expected(ExpectedDeviceIdentity::new(ALICE_USER, ALICE_DEVICE))?;
    println!(
        "[CHECK] list_devices({ALICE_USER}) = {:?}",
        server.list_devices(ALICE_USER)
    );
    show_blob("server-stored canonical DevicePublicBundle", &returned);
    pass("client still performs verify_expected after server lookup");

    explain_step(
        "F8-02",
        "Alice signed PQ public batch + Server claim queue.",
        "Client publish signed public PQ material; claim phải remove-on-claim/atomic để cùng batch không được cấp lặp.",
        "first=Some(batch), second=None.",
        "first bytes là signed public batch cho peer; None lần hai là explicit exhaustion.",
        "First claim thành công và second claim không trả cùng batch.",
        "Second claim vẫn trả batch hoặc Server tự downgrade policy => sai.",
    );

    step("F8-02", "PQ publish + atomic claim");
    server.publish_pq_batch(&alice.pq_batch)?;
    let first = server
        .claim_pq_batch(ALICE_USER, ALICE_DEVICE)?
        .ok_or_else(|| anyhow!("first PQ claim unexpectedly empty"))?;
    show_blob("first claimed signed PQ batch", &first);
    let second = server.claim_pq_batch(ALICE_USER, ALICE_DEVICE)?;
    if second.is_some() {
        return Err(anyhow!("same mock batch was claimable twice"));
    }
    pass("remove-on-claim gives an explicit exhausted result on second claim");

    explain_step(
        "F8-03",
        "Valid EC-PQ 1:1 ciphertext từ Alice + opaque relay queue.",
        "Server chỉ relay ciphertext unchanged. Bob decrypt bằng endpoint ratchet; Server không có plaintext/key.",
        "delivered opaque bytes + Bob authenticated plaintext.",
        "delivered phải byte-for-byte bằng input ciphertext; Bob plaintext phải bằng Alice text.",
        "Server không sửa bytes và Bob transactional decrypt trả đúng text.",
        "Server sửa bytes, decrypt fail hoặc Server cần plaintext để relay => sai boundary.",
    );

    step("F8-03", "Opaque 1:1 relay/sync");
    let mut world = PairwiseWorld::setup(false)?;
    let text = b"Flow 8 opaque relay message";
    println!(
        "[ALICE SEND PLAINTEXT] {:?}",
        String::from_utf8_lossy(text)
    );
    let mut prepared = world.prepare_alice_inner(text)?;
    let opaque_1to1 = prepared.envelope_bytes().to_vec();
    world.commit_alice_inner(&mut prepared)?;
    server.relay_opaque_1to1(opaque_1to1.clone());
    let delivered = server.pop_opaque_1to1()?;
    if delivered != opaque_1to1 {
        return Err(anyhow!("server modified opaque 1:1 bytes"));
    }
    let receive_result = world.bob_open_inner_transactional(&delivered)?;
    if let Some(p) = receive_result.plaintext() {
        println!(
            "[BOB RECEIVE PLAINTEXT] {:?}",
            String::from_utf8_lossy(p)
        );
    }
    require_plaintext(receive_result, text)?;
    pass("server relayed opaque ciphertext unchanged and never decrypted it");

    explain_step(
        "F8-04",
        "Signed room-state event + room_id + trusted signer set.",
        "Server lưu/sync event nhưng client phải verify signer/order/state semantics. v0.1.1 chưa có public canonical event serializer nên demo lưu typed event.",
        "events + VerifiedRoomState.",
        "VerifiedRoomState là client-side authenticated room head sau khi kiểm tra event.",
        "Client nhận đúng event và from_create_event() verify thành công.",
        "Signer/order/state sai hoặc client tin Server event mà không verify => sai.",
    );

    step("F8-04", "Signed room-state event store/sync");
    info("Core v0.1.1 has signed room-state event types but no public canonical event byte serializer; mock server stores the typed event to avoid inventing a wire format.");
    let mut signers = TrustedRoomSigners::new();
    signers.add_verified_device(
        ExpectedDeviceIdentity::new(ALICE_USER, ALICE_DEVICE),
        alice.bundle.mldsa_identity_public_key_bytes.clone(),
    );
    let create = sign_room_state_event(
        unsigned_room_create_event(ROOM_ID, "$flow8-create", ALICE_USER, ALICE_DEVICE),
        &alice.mldsa,
    )?;
    server.append_room_state_event(ROOM_ID, create);
    let events = server.sync_room_state_events(ROOM_ID);
    if events.len() != 1 {
        return Err(anyhow!("expected one room-state event"));
    }
    let room_state = VerifiedRoomState::from_create_event(&signers, &events[0])?;
    println!("[CHECK] verified room head={}", room_state.last_event_id());
    pass("server stores event; client verifies signer/order/state semantics");

    explain_step(
        "F8-05",
        "Canonical RoomMessageEnvelope bytes từ sender room session.",
        "Server fan-out group ciphertext; không có room sender key/plaintext.",
        "group_delivered + parsed_group metadata.",
        "Server phải trả nguyên canonical bytes; client parse metadata/ciphertext ở endpoint.",
        "group_delivered == group_bytes và canonical parse thành công.",
        "Server thay ciphertext hoặc cần raw room key/plaintext để fan-out => sai.",
    );

    step("F8-05", "Opaque group message relay");
    let mut room_out = RoomOutboundSession::new(ROOM_ID, ALICE_USER, ALICE_DEVICE);
    let group_plaintext = b"opaque group payload";
    println!(
        "[GROUP PLAINTEXT BEFORE ENCRYPT] {:?}",
        String::from_utf8_lossy(group_plaintext)
    );
    let group = room_out.encrypt_next(group_plaintext)?;
    let group_bytes = group.to_canonical_frame_bytes()?;
    server.relay_group(group_bytes.clone());
    let group_delivered = server.pop_group()?;
    let parsed_group = RoomMessageEnvelope::from_canonical_frame_bytes(&group_delivered)?;
    println!(
        "[CHECK] group envelope room={} session={} message_index={}",
        parsed_group.room_id, parsed_group.session_id, parsed_group.message_index
    );
    if group_delivered != group_bytes {
        return Err(anyhow!("server changed group ciphertext"));
    }
    pass("server fan-out boundary handles only canonical opaque RoomMessageEnvelope bytes");

    explain_step(
        "F8-06",
        "user/device revocation command + Server active-device directory.",
        "Server routing phải loại revoked device khỏi active list. Đây vẫn không thay thế local trust revocation enforcement.",
        "active list không còn revoked device.",
        "Routing metadata giúp host ngừng gửi public material/ciphertext mới tới device đã revoke.",
        "list_devices() không chứa revoked device.",
        "Revoked device vẫn active hoặc client chỉ dựa Server mà bỏ local trust checks => sai.",
    );

    step("F8-06", "Device revocation routing metadata");
    server.revoke_device(ALICE_USER, ALICE_DEVICE);
    println!(
        "[CHECK] active list after revoke = {:?}",
        server.list_devices(ALICE_USER)
    );
    if server
        .list_devices(ALICE_USER)
        .contains(&ALICE_DEVICE.to_owned())
    {
        return Err(anyhow!("revoked device still returned as active"));
    }
    pass("server routing excludes revoked device; client-side trust must still enforce revocation independently");

    explain_step(
        "F8-07",
        "Client-side recovery key + BackupExportContext + typed secret record.",
        "Client seal backup trước khi upload. Server chỉ lưu opaque encrypted backup bytes; recovery key không upload.",
        "downloaded backup bytes + restored typed record.",
        "Downloaded bytes phải mở được ở client với exact context/key và khôi phục đúng record.",
        "Server round-trip không đổi ciphertext và restore đúng record.",
        "Server cần recovery key/raw secret, bytes bị sửa hoặc restore mismatch => sai.",
    );

    step("F8-07", "Encrypted backup blob upload/download");
    let recovery = BackupRecoveryKey::from_high_entropy_bytes(vec![0x77; 32])?;
    let backup_ctx = BackupExportContext::new(ALICE_USER, ALICE_DEVICE, "flow8-backup", 1, now);
    let record = E2eeSecretRecord::new(
        E2eeSecretRecordKey::new(
            ALICE_USER,
            ALICE_DEVICE,
            E2eeSecretRecordType::TrustStore,
            "flow8/trust",
            1,
        ),
        b"backup-secret-demo".as_slice(),
    );
    let envelope = e2ee.seal_backup_records(backup_ctx.clone(), &recovery, &[record.clone()])?;
    let backup_bytes = envelope.to_bytes()?;
    server.upload_backup(
        ALICE_USER,
        ALICE_DEVICE,
        "flow8-backup",
        backup_bytes.clone(),
    );
    let downloaded = server.download_backup(ALICE_USER, ALICE_DEVICE, "flow8-backup")?;
    show_blob("opaque encrypted backup", &downloaded);
    let restored = e2ee.open_backup_records(&backup_ctx, &recovery, &downloaded)?;
    if restored != vec![record] {
        return Err(anyhow!("backup blob restore mismatch"));
    }
    pass("server stores only encrypted BackupExportEnvelope bytes; recovery key stays client-side");

    explain_step(
        "F8-08",
        "Security event kind + human-readable message + raw user/device/session identifiers.",
        "Core security event phải redact/hash identifiers trước khi Debug/log/metrics để observability không làm lộ sensitive IDs.",
        "rendered redacted event + metric_key.",
        "Rendered string không được chứa raw ALICE_USER/ALICE_DEVICE/raw_session.",
        "Raw identifiers không xuất hiện trong Debug/log form.",
        "Bất kỳ raw user/device/session/secret xuất hiện trong rendered log => privacy/security failure.",
    );

    step("F8-08", "Emit redacted security event");
    let raw_session = "hybrid-session-sensitive-demo-id";
    let event = e2ee
        .security_event(
            E2eeSecurityEventKind::DeviceBundleRejectedIdentityMismatch,
            "expected device identity mismatch",
        )
        .with_user(ALICE_USER)
        .with_device(ALICE_DEVICE)
        .with_session(raw_session);
    let rendered = format!("{event:?}");
    println!("[CHECK] security event = {rendered}");
    println!("[CHECK] metric key = {}", event.metric_key());
    if rendered.contains(ALICE_USER)
        || rendered.contains(ALICE_DEVICE)
        || rendered.contains(raw_session)
    {
        return Err(anyhow!("redacted security event leaked raw identifier"));
    }
    pass("Debug/log form contains redacted hash prefixes, not raw user/device/session ids or secrets");

    println!();
    println!("======================================================================");
    println!("[FINAL FLOW 8 SERVER BOUNDARY CHECK]");
    println!("======================================================================");
    println!("F8-01  Public device directory -> client verifies bundle");
    println!("F8-02  Signed PQ batch -> atomic one-time claim");
    println!("F8-03  Opaque 1:1 ciphertext -> unchanged relay -> endpoint plaintext");
    println!("F8-04  Signed room event -> Server stores, client verifies");
    println!("F8-05  Opaque group envelope -> Server fan-out only");
    println!("F8-06  Revocation -> routing metadata excludes device");
    println!("F8-07  Encrypted backup blob -> Server never sees recovery key");
    println!("F8-08  Security event -> raw identifiers redacted");
    println!();
    println!("[PASS] FINAL: Server was not used as trust authority");
    println!("[PASS] FINAL: Server handled public/opaque data only");
    println!("[PASS] FINAL: 1:1 ciphertext survived relay unchanged and decrypted at endpoint");
    println!("[PASS] FINAL: backup remained encrypted at Server boundary");
    println!("[PASS] FINAL: security-event logs contained no raw identifiers");

    finish(8);
    Ok(())
}
