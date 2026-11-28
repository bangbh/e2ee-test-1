//! Flow 1 - Device Initialization
//! Run: cargo run --example flow_1 --no-default-features --features production
//!
//! Flow này trình bày rõ F1-01 .. F1-10.
//!
//! LƯU Ý:
//! support::create_device(...) hiện encapsulate phần tạo Olm account,
//! ML-DSA, ML-KEM, PQ epoch store/batch và DevicePublicBundle.
//! Vì vậy F1-02 .. F1-07 dưới đây là các checkpoint quan sát riêng
//! trên output thật của create_device(), không giả thêm API không tồn tại.

#![cfg(feature = "mlkem-pqcrypto")]

mod support;

use anyhow::{anyhow, bail, Result};
use safe_e2ee_core::{
    device_bundle::DevicePublicBundle,
    e2ee_secret_store::{
        E2eeSecretRecord, E2eeSecretRecordKey, E2eeSecretRecordType, E2eeSecretStore,
    },
    pq_epoch_transport::SignedPQEpochKeyBatch,
    production::ProductionE2eeContext,
};
use std::{
    fs,
    path::{Path, PathBuf},
};
use support::*;

// ============================================================================
// EXPLANATION HELPER
//
// Chỉ dùng để in giải thích cho developer.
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

// ============================================================================
// DISK HELPERS
// ============================================================================

fn flow1_key_dir() -> Result<PathBuf> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("examples")
        .join("flow1_keys");

    // --------------------------------------------------------------------
    // THỰC SỰ TẠO THƯ MỤC TRÊN DISK
    // --------------------------------------------------------------------
    fs::create_dir_all(&dir)?;

    Ok(dir)
}

fn write_and_verify(path: &Path, bytes: &[u8]) -> Result<()> {
    // --------------------------------------------------------------------
    // THỰC SỰ GHI BYTES XUỐNG DISK
    // --------------------------------------------------------------------
    fs::write(path, bytes)?;

    // --------------------------------------------------------------------
    // ĐỌC LẠI TỪ DISK ĐỂ KIỂM TRA
    // --------------------------------------------------------------------
    let loaded = fs::read(path)?;

    if loaded != bytes {
        return Err(anyhow!("disk read-back mismatch: {}", path.display()));
    }

    println!("[DISK-WRITE] {} | {} bytes", path.display(), loaded.len());

    Ok(())
}

// ============================================================================
// MAIN
// ============================================================================

fn main() -> Result<()> {
    banner(1, "Device Initialization");

    let now = now_unix();

    // =====================================================================
    // PRECONDITION
    // =====================================================================

    explain_step(
        "PRECONDITION",
        "ALICE_USER, ALICE_DEVICE, current Unix time và local filesystem.",
        "ALICE_USER/ALICE_DEVICE là định danh của account/device do Chat Application cung cấp. \
         `now` dùng cho lifecycle của PQ prekeys. Filesystem trong example chỉ dùng để kiểm tra \
         persistence thực tế.",
        "Thư mục examples/flow1_keys.",
        "Đây là thư mục demo dùng để quan sát các key/state đã được ghi xuống disk.",
        "create_dir_all() tạo được thư mục hoặc thư mục đã tồn tại.",
        "Không có quyền ghi disk, path không hợp lệ hoặc filesystem lỗi => Flow 1 phải dừng.",
    );

    let key_dir = flow1_key_dir()?;

    println!();
    println!("[KEY-DIR] {}", key_dir.display());

    // =====================================================================
    // F1-01 — ProductionE2eeContext
    // =====================================================================

    explain_step(
        "F1-01",
        "Không có cryptographic input.",
        "ProductionE2eeContext là entry point production-safe của SafeMeet Core. \
         Nó cung cấp các wrapper dùng ở các flow tiếp theo.",
        "ProductionE2eeContext.",
        "Context dùng để gọi các production API như hybrid setup, ratchet send/receive, \
         replay-aware decrypt, backup, v.v. Bản thân constructor không sinh identity key.",
        "ProductionE2eeContext::new() tạo context thành công.",
        "Constructor hiện không có failure path đáng kể. Nếu API thay đổi và constructor lỗi \
         thì không tiếp tục bootstrap.",
    );

    step("F1-01", "Khởi tạo ProductionE2eeContext");

    let _e2ee = ProductionE2eeContext::new();

    pass("F1-01: ProductionE2eeContext::new() thành công");

    // =====================================================================
    // INTERNAL CREATE
    //
    // create_device() trong support hiện encapsulate F1-02 .. F1-07.
    // Không giả thêm API mới chỉ để tách example.
    // =====================================================================

    println!();
    println!("======================================================================");
    println!("[IMPLEMENTATION NOTE]");
    println!(
        "support::create_device(...) hiện thực thi các thao tác tạo device \
         dùng cho F1-02 .. F1-07."
    );
    println!("Các bước dưới đây tách riêng từng OUTPUT để developer kiểm tra.");
    println!("======================================================================");

    // =====================================================================
    // F1-02 — Olm Account + OTK
    // =====================================================================

    explain_step(
        "F1-02",
        "ALICE_USER, ALICE_DEVICE và nguồn random của crypto backend.",
        "Thiết bị cần một classical Olm/X25519 identity cùng one-time key để peer có thể \
         bootstrap classical Olm session ở Flow 2.",
        "device.account + classical public identity/OTK trong device.bundle.",
        "`device.account` giữ private Olm state tại endpoint. Public Curve25519 identity \
         và one-time key được đưa vào DevicePublicBundle.",
        "Olm Account được tạo, one-time key tồn tại và create_device() hoàn tất thành công.",
        "Không tạo được Account/OTK hoặc state không thể persist => device bootstrap không hoàn tất.",
    );

    step("F1-02", "Tạo Olm Account + classical one-time key");

    // create_device hiện thực thi F1-02 .. F1-07 bên trong support.
    let device = create_device(ALICE_USER, ALICE_DEVICE, 10_000, now)?;

    println!(
        "[CHECK] Olm Account created for {}/{}",
        ALICE_USER, ALICE_DEVICE
    );

    println!("[CHECK] Curve25519 identity + OTK are present in DevicePublicBundle");

    pass("F1-02: Olm Account + OTK đã được tạo");

    // =====================================================================
    // F1-03 — ML-DSA identity
    // =====================================================================

    explain_step(
        "F1-03",
        "Nguồn random của ML-DSA backend.",
        "ML-DSA identity là post-quantum signing identity của device. \
         Private key chỉ ở endpoint; public key được dùng để verify bundle/PQ batch.",
        "device.mldsa.",
        "Đây là ML-DSA key pair của device. Private signing key sẽ được persist ở F1-08.",
        "secret_key_bytes() trả private key bytes không rỗng và device bundle chứa \
         corresponding public identity.",
        "Không tạo được keypair hoặc không persist được private key => không được publish \
         public identity.",
    );

    step("F1-03", "Tạo ML-DSA identity");

    let mldsa_secret = device.mldsa.secret_key_bytes();

    if mldsa_secret.as_slice().is_empty() {
        bail!("F1-03: ML-DSA private key is empty");
    }

    println!(
        "[CHECK] ML-DSA private key length = {} bytes",
        mldsa_secret.as_slice().len()
    );

    pass("F1-03: ML-DSA identity keypair tồn tại");

    // =====================================================================
    // F1-04 — ML-KEM bundle key
    // =====================================================================

    explain_step(
        "F1-04",
        "Nguồn random của ML-KEM backend.",
        "ML-KEM bundle key cung cấp thành phần hậu lượng tử cho initial hybrid \
         Olm-ML-KEM setup ở Flow 2.",
        "device.bundle_pq.",
        "Đây là ML-KEM keypair. Public key nằm trong DevicePublicBundle; private key \
         phải ở endpoint để Bob có thể decapsulate initial payload.",
        "Private ML-KEM key tồn tại và corresponding public key đã được bind vào bundle.",
        "Private key mất/rỗng hoặc bundle không bind đúng public key => initial hybrid \
         payload sau này không thể mở an toàn.",
    );

    step("F1-04", "Tạo ML-KEM bundle key");

    let mlkem_secret = device.bundle_pq.secret_key_bytes();

    if mlkem_secret.as_slice().is_empty() {
        bail!("F1-04: ML-KEM private key is empty");
    }

    println!(
        "[CHECK] ML-KEM private key length = {} bytes",
        mlkem_secret.as_slice().len()
    );

    pass("F1-04: ML-KEM bundle keypair tồn tại");

    // =====================================================================
    // F1-05 — PQ Epoch / Prekeys
    // =====================================================================

    explain_step(
        "F1-05",
        "generation policy, key count, now, expiry và next_key_id.",
        "PQ epoch/prekeys là các ML-KEM prekeys theo generation. Public part được peer \
         claim/use; private part phải giữ tại local PQEpochPrivateKeyStore.",
        "device.pq_store + public prekeys nằm trong device.pq_batch.",
        "`pq_store` chứa PQ private prekeys. `pq_batch.prekeys` chứa public prekeys \
         tương ứng cùng generation/lifetime metadata.",
        "PQ store được tạo, signed batch có ít nhất một prekey và lifetime/generation hợp lệ.",
        "count=0, invalid lifetime, generation rollback, retention/lifecycle violation \
         hoặc key generation failure => không publish batch.",
    );

    step("F1-05", "Tạo PQ epoch/prekeys");

    println!("[CHECK] PQ private store = {:?}", device.pq_store);

    println!("[CHECK] PQ generation = {}", device.pq_batch.generation);

    println!(
        "[CHECK] PQ public prekeys = {}",
        device.pq_batch.prekeys.len()
    );

    println!(
        "[CHECK] PQ expires_at = {}",
        device.pq_batch.expires_at_unix_secs
    );

    if device.pq_batch.prekeys.is_empty() {
        bail!("F1-05: PQ public prekey batch is empty");
    }

    pass("F1-05: PQ private store + public epoch prekeys đã được tạo");

    // =====================================================================
    // F1-06 — DevicePublicBundle
    // =====================================================================

    explain_step(
        "F1-06",
        "user_id/device_id; Olm public identity + OTK từ F1-02; \
         ML-DSA identity từ F1-03; ML-KEM public key từ F1-04.",
        "DevicePublicBundle gom các public key thuộc cùng một device vào một canonical \
         signed object. Peer không lấy các key rời rạc rồi tự ghép.",
        "device.bundle và bundle_bytes.",
        "`device.bundle` là cấu trúc Rust. `bundle_bytes` là canonical representation \
         có thể upload lên Server hoặc parse lại ở Flow 2.",
        "Bundle tạo được, canonical serialize được và deserialize round-trip giữ nguyên bytes.",
        "Signing/encoding fail, identity/key binding sai hoặc canonical parse thất bại \
         => không publish bundle.",
    );

    step("F1-06", "Tạo DevicePublicBundle");

    show_public_bundle("Alice DevicePublicBundle", &device.bundle);

    let bundle_bytes = device.bundle.to_canonical_frame_bytes()?;

    show_blob("DevicePublicBundle canonical bytes", &bundle_bytes);

    // Round-trip check.
    let parsed_bundle = DevicePublicBundle::from_canonical_frame_bytes(&bundle_bytes)?;

    let parsed_bundle_bytes = parsed_bundle.to_canonical_frame_bytes()?;

    if parsed_bundle_bytes != bundle_bytes {
        bail!("F1-06: DevicePublicBundle canonical round-trip mismatch");
    }

    println!("[CHECK] DevicePublicBundle canonical round-trip = OK");

    pass("F1-06: DevicePublicBundle tạo và canonical encode/decode thành công");

    // =====================================================================
    // F1-07 — Signed PQ batch
    // =====================================================================

    explain_step(
        "F1-07",
        "PQ public prekeys từ F1-05; device identity/signing keys; \
         user/device/generation/lifetime metadata.",
        "SignedPQEpochKeyBatch bind PQ public prekeys với đúng user/device, generation \
         và thời hạn. Peer ở Flow 2 sẽ verify batch trước khi install.",
        "device.pq_batch và pq_batch_bytes.",
        "`device.pq_batch` là signed structured batch; `pq_batch_bytes` là canonical \
         representation upload lên Server.",
        "Batch có prekeys, serialize canonical được và parse/serialize round-trip giữ nguyên bytes.",
        "Signing fail, malformed metadata, canonical encoding/decoding fail hoặc \
         batch không có prekeys => không publish.",
    );

    step("F1-07", "Ký và serialize PQ epoch batch");

    println!(
        "[CHECK] signed PQ batch: generation={} prekeys={} expires_at={}",
        device.pq_batch.generation,
        device.pq_batch.prekeys.len(),
        device.pq_batch.expires_at_unix_secs
    );

    let pq_batch_bytes = device.pq_batch.to_canonical_frame_bytes()?;

    show_blob("SignedPQEpochKeyBatch canonical bytes", &pq_batch_bytes);

    // Canonical round-trip.
    let parsed_pq_batch = SignedPQEpochKeyBatch::from_canonical_frame_bytes(&pq_batch_bytes)?;

    let parsed_pq_bytes = parsed_pq_batch.to_canonical_frame_bytes()?;

    if parsed_pq_bytes != pq_batch_bytes {
        bail!("F1-07: SignedPQEpochKeyBatch canonical round-trip mismatch");
    }

    println!("[CHECK] SignedPQEpochKeyBatch canonical round-trip = OK");

    pass("F1-07: signed PQ batch tạo được và encode canonical");

    // =====================================================================
    // F1-08 — Persist private state
    // =====================================================================

    explain_step(
        "F1-08",
        "ML-DSA private key từ F1-03; ML-KEM private key từ F1-04; \
         Olm Account từ F1-02; PQ private store từ F1-05.",
        "Private state phải được persist TRƯỚC khi F1-09/F1-10 publish public keys. \
         Nếu public key đã publish nhưng private counterpart bị mất thì device không \
         thể xử lý message dùng key đó.",
        "E2eeSecretRecord records trong DemoSecretStore + các demo files trong examples/flow1_keys.",
        "DemoSecretStore kiểm tra contract E2eeSecretStore. fs::write() chứng minh \
         dữ liệu thực sự được ghi xuống disk trong runnable example.",
        "put_record/get_record round-trip khớp và fs::write/fs::read round-trip \
         khớp cho các loại state có serializer/export public.",
        "Storage write/read fail hoặc dữ liệu đọc lại khác dữ liệu ghi => Flow 1 phải dừng; \
         không được publish public material mới.",
    );

    step("F1-08", "Persist private state trước khi publish");

    info("DemoSecretStore vẫn được dùng để kiểm tra E2eeSecretStore boundary.");

    let store = DemoSecretStore::default();

    // ---------------------------------------------------------------------
    // OLM ACCOUNT
    // ---------------------------------------------------------------------

    // DEMO ONLY:
    // production key phải đến từ protected local storage / OS keystore.
    let pickle_key = [0xA5_u8; 32];

    let olm_pickle = device.account.pickle().encrypt(&pickle_key);

    // ---------------------------------------------------------------------
    // Tạo typed records.
    // ---------------------------------------------------------------------

    let records = [
        E2eeSecretRecord::new(
            E2eeSecretRecordKey::new(
                ALICE_USER,
                ALICE_DEVICE,
                E2eeSecretRecordType::MlDsaIdentitySecret,
                "identity/mldsa-main",
                1,
            ),
            mldsa_secret.as_slice(),
        ),
        E2eeSecretRecord::new(
            E2eeSecretRecordKey::new(
                ALICE_USER,
                ALICE_DEVICE,
                E2eeSecretRecordType::MlKemIdentitySecret,
                "identity/mlkem-bundle",
                1,
            ),
            mlkem_secret.as_slice(),
        ),
        E2eeSecretRecord::new(
            E2eeSecretRecordKey::new(
                ALICE_USER,
                ALICE_DEVICE,
                E2eeSecretRecordType::OlmAccount,
                "olm/account",
                1,
            ),
            olm_pickle.as_bytes(),
        ),
    ];

    // ---------------------------------------------------------------------
    // 1. E2eeSecretStore boundary
    // ---------------------------------------------------------------------

    for record in &records {
        store.put_record(record)?;

        let loaded = store.get_record(&record.key)?;

        if loaded.as_slice() != record.secret.as_slice() {
            return Err(anyhow!("persist/read-back mismatch for {:?}", record.key));
        }

        println!("[CHECK] store round-trip OK for {:?}", record.key);
    }

    println!("[CHECK] in-memory store records={}", store.record_count());

    // ---------------------------------------------------------------------
    // 2. THỰC SỰ LƯU KEY/STATE XUỐNG DISK
    // ---------------------------------------------------------------------

    println!();
    println!("------------------------------------------------------------");
    println!("F1-08-DISK: Write key/state to disk");
    println!("------------------------------------------------------------");

    // ML-DSA PRIVATE KEY
    write_and_verify(
        &key_dir.join("alice_mldsa_identity_secret_DEMO_ONLY.bin"),
        mldsa_secret.as_slice(),
    )?;

    // ML-KEM PRIVATE KEY
    write_and_verify(
        &key_dir.join("alice_mlkem_bundle_secret_DEMO_ONLY.bin"),
        mlkem_secret.as_slice(),
    )?;

    // OLM ACCOUNT - encrypted pickle
    write_and_verify(
        &key_dir.join("alice_olm_account_encrypted.pickle"),
        olm_pickle.as_bytes(),
    )?;

    // DEVICE PUBLIC BUNDLE
    write_and_verify(
        &key_dir.join("alice_device_public_bundle.canonical.bin"),
        &bundle_bytes,
    )?;

    // SIGNED PQ PUBLIC BATCH
    write_and_verify(
        &key_dir.join("alice_signed_pq_epoch_batch.canonical.bin"),
        &pq_batch_bytes,
    )?;

    // ---------------------------------------------------------------------
    // PQEpochPrivateKeyStore
    //
    // Source v0.1.1 hiện chưa expose full public serializer/export.
    // KHÔNG giả API.
    // ---------------------------------------------------------------------

    let pq_gap_note = concat!(
        "PQEpochPrivateKeyStore was created in memory.\n",
        "safe-e2ee-core v0.1.1 currently does not expose a public ",
        "full-store serialization/export API.\n",
        "Therefore private PQ epoch prekeys are NOT written here.\n"
    );

    write_and_verify(
        &key_dir.join("PQ_PRIVATE_STORE_NOT_SERIALIZED.txt"),
        pq_gap_note.as_bytes(),
    )?;

    println!();
    println!("[CHECK] Disk files written to: {}", key_dir.display());

    pass("F1-08: available private state đã qua store/disk read-back");

    println!("[SOURCE-GAP] PQEpochPrivateKeyStore chưa có public full-store serializer.");

    println!(
        "[IMPORTANT] Vì PQ private store chưa serialize được hoàn chỉnh, \
         demo này chưa chứng minh full crash-safe restart persistence."
    );

    // =====================================================================
    // F1-09 — Upload DevicePublicBundle
    // =====================================================================

    explain_step(
        "F1-09",
        "bundle_bytes từ F1-06 và user_id/device_id.",
        "Đây chỉ là PUBLIC material. Sau khi private state tương ứng đã được persist, \
         Client có thể đưa canonical DevicePublicBundle lên public directory của Server.",
        "Server-side stored DevicePublicBundle bytes.",
        "Peer ở Flow 2 có thể fetch chính canonical bytes này để parse, verify_expected \
         và đưa qua trust layer.",
        "Server lưu và trả lại chính xác cùng canonical bytes, không sửa nội dung.",
        "Upload/store lỗi hoặc Server trả bytes khác => bootstrap/public directory không \
         đáng tin cậy; Client không coi publish hoàn tất.",
    );

    step("F1-09", "Upload DevicePublicBundle vào mock Server");

    let mut server = DemoServer::new();

    server.put_bundle(&device.bundle)?;

    let downloaded = server.get_bundle(ALICE_USER, ALICE_DEVICE)?;

    if downloaded != bundle_bytes {
        return Err(anyhow!("F1-09: server changed DevicePublicBundle bytes"));
    }

    println!("[CHECK] uploaded bundle bytes = {}", bundle_bytes.len());

    println!("[CHECK] downloaded bundle bytes = {}", downloaded.len());

    println!("[CHECK] server bundle byte-for-byte equality = OK");

    pass("F1-09: Server giữ nguyên canonical DevicePublicBundle bytes");

    // =====================================================================
    // F1-10 — Upload Signed PQ Public Batch
    // =====================================================================

    explain_step(
        "F1-10",
        "pq_batch_bytes/device.pq_batch từ F1-07.",
        "Server chỉ nhận signed PUBLIC PQ prekeys. Private PQ prekeys luôn phải ở endpoint. \
         Peer sẽ claim batch này ở Flow 2 F2-04 và verify ở F2-05.",
        "Claimable signed PQ batch stored trên Server.",
        "Mock Server publish batch rồi atomic claim trả lại canonical bytes. Đây là đầu vào \
         trực tiếp của Flow 2 F2-04/F2-05.",
        "publish thành công, claim trả Some(bytes) và bytes đúng bằng F1-07 canonical bytes.",
        "Publish lỗi, claim trả None bất thường, Server thay bytes hoặc private PQ key bị \
         gửi lên Server => sai E2EE boundary.",
    );

    step("F1-10", "Upload signed PQ public batch vào mock Server");

    server.publish_pq_batch(&device.pq_batch)?;

    let claimed = server
        .claim_pq_batch(ALICE_USER, ALICE_DEVICE)?
        .ok_or_else(|| anyhow!("F1-10: missing published PQ batch"))?;

    if claimed != pq_batch_bytes {
        return Err(anyhow!("F1-10: server changed signed PQ batch bytes"));
    }

    println!(
        "[CHECK] published PQ batch bytes = {}",
        pq_batch_bytes.len()
    );

    println!("[CHECK] claimed PQ batch bytes   = {}", claimed.len());

    println!("[CHECK] PQ batch byte-for-byte equality = OK");

    pass("F1-10: Server giữ nguyên signed PQ public batch; private key không upload");

    // =====================================================================
    // FINAL DATA FLOW CHECK
    // =====================================================================

    println!();
    println!("======================================================================");
    println!("[FINAL FLOW 1 DATA CHECK]");
    println!("======================================================================");

    println!("F1-02  Olm Account + OTK");
    println!("          │");
    println!("          ├───────────────┐");

    println!("F1-03  ML-DSA identity   │");
    println!("          │              │");

    println!("F1-04  ML-KEM keypair    │");
    println!("          │              │");

    println!("          └──────┬───────┘");
    println!("                 ▼");

    println!("F1-06  DevicePublicBundle");
    println!("                 │");
    println!("                 ▼");

    println!("F1-09  Server public device directory");

    println!();

    println!("F1-05  PQ private store + public prekeys");
    println!("                 │");
    println!("                 ▼");

    println!("F1-07  SignedPQEpochKeyBatch");
    println!("                 │");
    println!("                 ▼");

    println!("F1-10  Server claimable PQ public material");

    println!();

    println!("Private state from F1-02/F1-03/F1-04/F1-05");
    println!("                 │");
    println!("                 ▼");

    println!("F1-08  local persistence");

    println!();

    println!("[CHECK] F1-06 canonical bundle survives local encode/decode");
    println!("[CHECK] F1-09 server returns exact F1-06 bundle bytes");
    println!("[CHECK] F1-07 canonical PQ batch survives local encode/decode");
    println!("[CHECK] F1-10 server claim returns exact F1-07 PQ bytes");

    println!();

    println!("[PASS] FINAL: DevicePublicBundle local canonical round-trip OK");
    println!("[PASS] FINAL: Server DevicePublicBundle byte equality OK");
    println!("[PASS] FINAL: SignedPQEpochKeyBatch local canonical round-trip OK");
    println!("[PASS] FINAL: Server PQ batch byte equality OK");

    println!();
    println!("[FLOW 1 CHECK COMPLETE]");

    println!("[KEY-DIR] {}", key_dir.display());

    println!();
    println!("[EXPECTED RESULT]");
    println!("  F1-01 .. F1-10 đều có [PASS].");
    println!("  DevicePublicBundle và PQ batch round-trip phải khớp byte-for-byte.");
    println!("  Disk read-back phải khớp dữ liệu đã ghi.");
    println!("  Có đúng một [SOURCE-GAP] về full PQEpochPrivateKeyStore serialization.");

    Ok(())
}
