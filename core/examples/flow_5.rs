//! Flow 5 - Multi-device, trust, rotation and revocation
//! Run: cargo run --example flow_5 --no-default-features --features production

#![cfg(feature = "mlkem-pqcrypto")]

mod support;

use anyhow::{anyhow, Result};
use safe_e2ee_core::{
    device_bundle::{DevicePublicBundle, ExpectedDeviceIdentity},
    identity_verification::{
        device_identity_fingerprint, CrossSigningVerification, CrossSigningVerifier,
        DeviceIdentityEvidence, IdentityVerificationRequirement,
    },
    production::ProductionE2eeContext,
    trust_store::{TrustStore, VerificationState},
};
use support::*;
use vodozemac::olm::SessionConfig;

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

struct DemoCrossSigningVerifier;

impl CrossSigningVerifier for DemoCrossSigningVerifier {
    fn verify_cross_signing(
        &self,
        expected: ExpectedDeviceIdentity<'_>,
        bundle: &DevicePublicBundle,
    ) -> Result<CrossSigningVerification> {
        Ok(CrossSigningVerification {
            subject_user_id: expected.user_id.to_owned(),
            subject_device_id: expected.device_id.to_owned(),
            fingerprint: device_identity_fingerprint(bundle),
            signer_user_id: BOB_USER.to_owned(),
            signer_device_id: "BOB_CROSS_SIGNING_KEY".to_owned(),
            signature_chain_id: "demo-host-verified-chain".to_owned(),
            verified: true,
        })
    }
}

fn main() -> Result<()> {
    banner(5, "Multi-device / trust / rotation / revocation");
    let now = now_unix();
    let e2ee = ProductionE2eeContext::new();
    let alice = create_device(ALICE_USER, ALICE_DEVICE, 60_000, now)?;
    let bob_phone = create_device(BOB_USER, BOB_DEVICE, 70_000, now)?;
    let bob_laptop = create_device(BOB_USER, BOB_LAPTOP, 80_000, now)?;

    let mut server = DemoServer::new();
    server.put_bundle(&bob_phone.bundle)?;
    server.put_bundle(&bob_laptop.bundle)?;

    explain_step(
        "F5-01",
        "BOB_USER và device directory hiện có trên Server.",
        "Alice cần biết Bob đang có những device nào để xử lý từng endpoint riêng. Server list chỉ là routing metadata, không phải bằng chứng trust.",
        "devices = Vec<String> chứa device_id active của Bob.",
        "Mỗi device_id sẽ được dùng ở F5-02 để fetch và verify DevicePublicBundle riêng.",
        "Server trả đúng tập device active và list có thể xử lý ổn định.",
        "Thiếu device, có device sai, hoặc application coi list Server là trust proof => sai.",
    );

    step("F5-01", "Sync device list from Server");
    let devices = server.list_devices(BOB_USER);
    println!("[CHECK] Bob active devices from server = {devices:?}");
    if devices != vec![BOB_LAPTOP.to_owned(), BOB_DEVICE.to_owned()] {
        return Err(anyhow!("unexpected sorted device list: {devices:?}"));
    }
    pass("F5-01: device list is routing input only, not trust proof");

    explain_step(
        "F5-02",
        "devices từ F5-01 + canonical DevicePublicBundle bytes của từng Bob device.",
        "Mỗi device có identity/key riêng. Alice phải parse và verify theo ExpectedDeviceIdentity(BOB_USER, device_id).",
        "verified = Vec<DevicePublicBundle>.",
        "Danh sách bundle đã verify độc lập; sẽ dùng ở F5-03 và F5-04.",
        "Mỗi bundle parse được và verify_expected() trả Ok với đúng user/device.",
        "Wrong user/device, malformed bundle hoặc signature/PQ binding sai => Err.",
    );

    step(
        "F5-02",
        "Verify each DevicePublicBundle against expected user/device",
    );

    let mut verified = Vec::new();
    for device_id in &devices {
        let bytes = server.get_bundle(BOB_USER, device_id)?;
        let bundle = DevicePublicBundle::from_canonical_frame_bytes(&bytes)?;
        bundle.verify_expected(ExpectedDeviceIdentity::new(BOB_USER, device_id))?;
        println!("[CHECK] verified bundle for {device_id}");
        verified.push(bundle);
    }
    println!("[CHECK] verified bundle count={}", verified.len());
    pass("F5-02: phone and laptop bundles are independently identity-bound");

    explain_step(
        "F5-03",
        "verified bundles từ F5-02 + local TrustStore.",
        "Trust state được lưu theo cặp user_id + device_id; phone và laptop không chia sẻ một trust flag.",
        "Per-device trust records.",
        "Mỗi device có trạng thái trust riêng để các flow sau quyết định session/key eligibility.",
        "observe_unverified_expected_bundle() và verification_state_for() thành công cho từng device.",
        "Identity conflict, terminal negative state hoặc expected identity sai => Err/fail closed.",
    );

    step("F5-03", "Observe/pin trust per device");
    let owner = DemoOwner::new("flow5-trust");
    let mut trust = TrustStore::load(owner.as_str())?;
    for bundle in &verified {
        let expected = ExpectedDeviceIdentity::new(BOB_USER, &bundle.device_id);
        trust.observe_unverified_expected_bundle(expected, bundle)?;
        println!(
            "[CHECK] {} trust={:?}",
            bundle.device_id,
            trust.verification_state_for(expected)?
        );
    }
    pass("F5-03: trust state is per user+device, not one flag for the whole user");

    explain_step(
        "F5-04",
        "Alice account + verified phone/laptop bundles từ F5-02.",
        "Một user có nhiều device thì mỗi device cần Olm session và hybrid session riêng.",
        "phone_session, laptop_session, phone_hybrid, laptop_hybrid.",
        "Hai classical session và hai hybrid_session_id độc lập cho phone/laptop.",
        "Các session tạo được và identifiers của phone/laptop khác nhau.",
        "Nếu hai device chia sẻ session id/hybrid id hoặc dùng chung secret/state => sai isolation.",
    );

    step("F5-04", "Create independent sessions per device");
    let phone_bundle = verified
        .iter()
        .find(|bundle| bundle.device_id == BOB_DEVICE)
        .ok_or_else(|| anyhow!("verified Bob phone bundle missing"))?;
    let laptop_bundle = verified
        .iter()
        .find(|bundle| bundle.device_id == BOB_LAPTOP)
        .ok_or_else(|| anyhow!("verified Bob laptop bundle missing"))?;

    let phone_session = alice.account.create_outbound_session(
        SessionConfig::version_1(),
        phone_bundle.curve25519_key,
        phone_bundle.one_time_key,
    )?;
    let laptop_session = alice.account.create_outbound_session(
        SessionConfig::version_1(),
        laptop_bundle.curve25519_key,
        laptop_bundle.one_time_key,
    )?;

    let phone_hybrid = e2ee.create_outbound_olm_mlkem_setup(
        &phone_session.session_id(),
        ExpectedDeviceIdentity::new(ALICE_USER, ALICE_DEVICE),
        &alice.bundle,
        ExpectedDeviceIdentity::new(BOB_USER, BOB_DEVICE),
        phone_bundle,
    )?;
    let laptop_hybrid = e2ee.create_outbound_olm_mlkem_setup(
        &laptop_session.session_id(),
        ExpectedDeviceIdentity::new(ALICE_USER, ALICE_DEVICE),
        &alice.bundle,
        ExpectedDeviceIdentity::new(BOB_USER, BOB_LAPTOP),
        laptop_bundle,
    )?;

    println!("[CHECK] phone Olm   = {}", phone_session.session_id());
    println!("[CHECK] laptop Olm  = {}", laptop_session.session_id());
    println!("[CHECK] phone hybrid  = {}", phone_hybrid.hybrid_session_id);
    println!(
        "[CHECK] laptop hybrid = {}",
        laptop_hybrid.hybrid_session_id
    );

    if phone_session.session_id() == laptop_session.session_id()
        || phone_hybrid.hybrid_session_id == laptop_hybrid.hybrid_session_id
    {
        return Err(anyhow!(
            "per-device sessions unexpectedly share identifiers"
        ));
    }
    pass("F5-04: each Bob device gets an independent classical + hybrid session identity");

    explain_step(
        "F5-05",
        "Alice bundle + Bob phone bundle + Bob phone trust record.",
        "Safety Number cho phép Alice/Bob so sánh fingerprint qua kênh độc lập. Chỉ device được xác minh mới được promote.",
        "Bob phone trust state = Verified.",
        "Phone được Verified; laptop không tự động được promote theo.",
        "Safety number match và mark_verified_after_safety_number_match() thành công.",
        "Safety number mismatch, wrong bundle/identity hoặc policy không cho phép promote => Err.",
    );

    step("F5-05", "Safety number verification");
    let expected_phone = ExpectedDeviceIdentity::new(BOB_USER, BOB_DEVICE);
    let safety = TrustStore::expected_safety_number(&alice.bundle, phone_bundle);
    println!("[CHECK] safety number = {safety}");
    trust.mark_verified_after_safety_number_match(
        expected_phone,
        &safety,
        &alice.bundle,
        phone_bundle,
    )?;
    let phone_state = trust.verification_state_for(expected_phone)?;
    println!("[CHECK] Bob phone trust after safety verification = {phone_state:?}");
    if phone_state != VerificationState::Verified {
        return Err(anyhow!(
            "safety-number match did not promote phone to Verified"
        ));
    }
    pass("F5-05: matching human-ceremony value promoted only Bob phone to Verified");

    explain_step(
        "F5-06",
        "expected_phone + phone_bundle + IdentityVerificationRequirement + DemoCrossSigningVerifier.",
        "Cross-signing/Key Transparency là stronger evidence. Demo verifier chỉ đại diện HOST result đã kiểm tra ngoài Core.",
        "decision từ evaluate_device_identity_evidence().",
        "Decision cho biết subject/fingerprint có bind đúng và evidence có đạt assurance requirement hay không.",
        "can_promote_to_verified=true và evidence subject/fingerprint match.",
        "Wrong subject/fingerprint, verified=false hoặc assurance thấp hơn requirement => reject/not promotable.",
    );

    step(
        "F5-06",
        "Evaluate stronger cross-signing / transparency-style evidence contract",
    );
    info("Demo verifier below represents a HOST result already checked outside Core; it is NOT a real cross-signing backend.");
    let verifier = DemoCrossSigningVerifier;
    let decision = e2ee.evaluate_device_identity_evidence(
        expected_phone,
        phone_bundle,
        IdentityVerificationRequirement::RequireCrossSigningOrKeyTransparency,
        DeviceIdentityEvidence::none().with_cross_signing(&verifier),
    )?;
    println!("[CHECK] evidence decision={decision:?}");
    println!(
        "[CHECK] can_promote_to_verified={}",
        decision.can_promote_to_verified
    );
    if !decision.can_promote_to_verified {
        return Err(anyhow!("cross-signing evidence decision is not promotable"));
    }
    pass("F5-06: Core checked evidence subject/fingerprint binding and required assurance level");

    explain_step(
        "F5-07",
        "Bob laptop ExpectedDeviceIdentity + TrustStore + Server routing state.",
        "Revoke phải được enforce cả local trust lẫn Server routing. Device bị revoke không được nhận room key/session mới.",
        "Local trust reject laptop + Server active list loại laptop.",
        "ensure_expected_device_can_receive_room_key() fail và list_devices() không còn laptop.",
        "Cả local trust và Server đều loại laptop.",
        "Nếu revoke mà laptop vẫn nhận key/session mới hoặc vẫn nằm trong active routing => sai.",
    );

    step(
        "F5-07",
        "Revoke/remove a device and block future key/session use",
    );
    let expected_laptop = ExpectedDeviceIdentity::new(BOB_USER, BOB_LAPTOP);
    trust.revoke_expected_device(expected_laptop)?;
    let revoke_err = trust
        .ensure_expected_device_can_receive_room_key(expected_laptop)
        .expect_err("revoked laptop must not receive room key");
    expected_fail("revoked Bob laptop rejected", &revoke_err);
    server.revoke_device(BOB_USER, BOB_LAPTOP);
    let active_after_revoke = server.list_devices(BOB_USER);
    println!(
        "[CHECK] server active devices after revoke = {:?}",
        active_after_revoke
    );
    if active_after_revoke.iter().any(|d| d == BOB_LAPTOP) {
        return Err(anyhow!("revoked Bob laptop is still active on server"));
    }
    pass("F5-07: server routing and local trust both exclude the revoked device");

    explain_step(
        "F5-08",
        "Same ExpectedDeviceIdentity(Bob phone) + replacement DevicePublicBundle mới cho cùng user/device.",
        "Mô phỏng Server/attacker thay identity key của cùng bob-phone. TrustStore phải phát hiện fingerprint khác với key đã pin/Verified.",
        "verify_or_pin_expected_bundle() => Err; old trust state vẫn Verified.",
        "Replacement không được silent accept; trusted fingerprint/state cũ được giữ.",
        "Replacement bị reject và verification_state_for(expected_phone) vẫn Verified.",
        "Nếu Core overwrite identity cũ hoặc tự accept key mới => key replacement attack thành công.",
    );

    step("F5-08", "Detect key replacement for same user/device");
    let replacement = create_device(BOB_USER, BOB_DEVICE, 90_000, now)?;
    let replacement_err = trust
        .verify_or_pin_expected_bundle(expected_phone, &replacement.bundle)
        .expect_err("same device id with new identity must fail closed");
    expected_fail("unexpected identity replacement detected", &replacement_err);

    let old_state_after_replacement =
        trust.verification_state_for(expected_phone)?;

    println!(
        "[CHECK] Bob phone trust after rejected replacement = {old_state_after_replacement:?}"
    );

    if old_state_after_replacement != VerificationState::Verified {
        return Err(anyhow!(
            "old pinned trust state changed after replacement rejection"
        ));
    }
    pass("F5-08: old verified fingerprint remains; replacement is not silently accepted");

    // =====================================================================
    // F5-09 — Terminal trust states
    // =====================================================================

    explain_step(
        "F5-09",
        "A previously accepted Bob device placed into Blocked, Revoked or Removed trust state.",
        "These are terminal negative device states. Client code asks TrustStore to enforce policy rather than re-implementing it.",
        "ensure_expected_device_can_receive_room_key() must return Err for every terminal state.",
        "A terminal state remains fail-closed even when the stored bundle is cryptographically valid.",
        "Blocked/Revoked/Removed are all rejected.",
        "If any terminal state can receive a new sensitive key, device-lifecycle enforcement is bypassed.",
    );

    step("F5-09", "Blocked / Revoked / Removed states must all fail closed");
    for terminal_state in [
        VerificationState::Blocked,
        VerificationState::Revoked,
        VerificationState::Removed,
    ] {
        let terminal_owner = DemoOwner::new("flow5-terminal-state");
        let mut terminal_store = TrustStore::load(terminal_owner.as_str())?;
        terminal_store.verify_or_pin_expected_bundle(expected_phone, phone_bundle)?;
        terminal_store.mark_expected_device_verified(expected_phone)?;
        match terminal_state {
            VerificationState::Blocked => terminal_store.block_expected_device(expected_phone)?,
            VerificationState::Revoked => terminal_store.revoke_expected_device(expected_phone)?,
            VerificationState::Removed => terminal_store.remove_expected_device(expected_phone)?,
            _ => unreachable!(),
        }
        let terminal_err = terminal_store
            .ensure_expected_device_can_receive_room_key(expected_phone)
            .expect_err("terminal trust state must reject room-key eligibility");
        expected_fail(
            &format!("terminal trust state {terminal_state:?} rejected"),
            &terminal_err,
        );
    }
    pass("F5-09: Blocked/Revoked/Removed all block future sensitive key use");

    // =====================================================================
    // F5-10 — Unverified verified-only policy
    // =====================================================================

    explain_step(
        "F5-10",
        "A freshly observed Bob phone bundle that has not been promoted to Verified.",
        "TOFU observation and Verified are distinct. RequireVerified actions must remain unavailable until verification is explicitly promoted.",
        "Room-key eligibility check returns Err while state remains Unverified.",
        "The bundle can be known/pinned without receiving Verified privileges.",
        "Unverified device is rejected.",
        "If observe_unverified automatically grants verified-only access, trust escalation occurs silently.",
    );

    step("F5-10", "Unverified device remains ineligible for verified-only key use");
    let unverified_owner = DemoOwner::new("flow5-unverified");
    let mut unverified_store = TrustStore::load(unverified_owner.as_str())?;
    unverified_store.observe_unverified_expected_bundle(expected_phone, phone_bundle)?;
    println!(
        "[CHECK] unverified Bob phone state={:?}",
        unverified_store.verification_state_for(expected_phone)?
    );
    let unverified_err = unverified_store
        .ensure_expected_device_can_receive_room_key(expected_phone)
        .expect_err("unverified device must not pass verified-only room-key eligibility");
    expected_fail("unverified Bob phone rejected for verified-only key use", &unverified_err);

    println!();
    println!("======================================================================");
    println!("[FINAL FLOW 5 DATA / SECURITY CHECK]");
    println!("======================================================================");
    println!("F5-01  Server device list");
    println!("          ↓");
    println!("F5-02  Verify phone/laptop bundles independently");
    println!("          ↓");
    println!("F5-03  Trust state per user+device");
    println!("          ↓");
    println!("F5-04  Independent Olm + hybrid sessions");
    println!();
    println!("F5-05  Safety Number -> Bob phone Verified");
    println!("F5-06  Stronger evidence -> promotable decision");
    println!("F5-07  Revoke laptop -> local reject + Server remove");
    println!("F5-08  Replace phone identity -> EXPECTED Err");
    println!("F5-09  Blocked/Revoked/Removed -> EXPECTED Err");
    println!("F5-10  Unverified verified-only use -> EXPECTED Err");
    println!();
    println!("[PASS] FINAL: multi-device trust remains device-scoped");
    println!("[PASS] FINAL: phone/laptop session identifiers are independent");
    println!("[PASS] FINAL: Safety Number promoted only intended device");
    println!("[PASS] FINAL: revoked laptop is excluded");
    println!("[PASS] FINAL: unexpected phone identity replacement failed closed");
    println!("[PASS] FINAL: terminal and unverified trust states failed closed");

    finish(5);
    Ok(())
}
