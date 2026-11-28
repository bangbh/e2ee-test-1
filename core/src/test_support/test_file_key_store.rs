// FILE: src/test_file_key_store.rs

//! Test-support filesystem key store.
//!
//! This module is not part of the production E2EE core. It exists only for
//! integration tests that need deterministic local files. Production apps
//! must implement `E2eeSecretStore` and state transactions using platform
//! secure storage such as DPAPI, Keychain, Android Keystore, SQLCipher, or
//! another authenticated encrypted store.
//!
//! This module is intentionally not production-safe.
//! Production applications must provide an implementation of
//! `E2eeSecretStore` backed by encrypted/authenticated storage.
#![cfg(any(test, feature = "test-support"))]

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::fs::File;

use anyhow::{anyhow, bail, Context, Result};

use chacha20poly1305::{
    aead::{AeadCore, OsRng},
    XChaCha20Poly1305,
};

use pqcrypto_traits::kem::{PublicKey as PQPublicKeyTrait, SecretKey as PQSecretKeyTrait};

use vodozemac::olm::{Account, Session};

use crate::device_bundle::DevicePublicBundle;
use crate::general_sparse_pq::PQEpochPreKeyPublic;
use crate::pq::PQKeyPair;

const ROOT: &str = "test_key_material";
const LOCAL_PICKLE_KEY_FILENAME: &str = "local_pickle_key.v1.bin";
const LOCAL_PICKLE_KEY_LEN: usize = 32;

pub fn reset_test_key_material_dir() -> Result<()> {
    let root = Path::new(ROOT);

    if root.exists() {
        fs::remove_dir_all(root)?;
    }

    fs::create_dir_all(root)?;

    for owner in ["alice", "bob"] {
        fs::create_dir_all(local_private_dir(owner))?;
        fs::create_dir_all(local_private_dir(owner).join("olm_sessions"))?;

        fs::create_dir_all(local_private_pq_unused_dir(owner))?;
        fs::create_dir_all(local_private_pq_used_dir(owner))?;

        fs::create_dir_all(local_public_dir(owner))?;
        fs::create_dir_all(local_public_dir(owner).join("pq_epoch_prekeys"))?;

        fs::create_dir_all(local_claimed_peer_unused_root(owner))?;
        fs::create_dir_all(local_claimed_peer_used_root(owner))?;

        fs::create_dir_all(local_state_dir(owner))?;

        let _ = load_or_create_local_pickle_key(owner)?;
    }

    fs::create_dir_all(server_device_bundle_dir())?;
    fs::create_dir_all(server_pq_prekey_root())?;

    Ok(())
}

pub fn write_readme() -> Result<()> {
    let text = r#"test_key_material layout

alice_keys/private/
  Alice local private key material.
  Test-support behavior:
  - Olm account/session pickles are encrypted with a per-owner local pickle key.
  - The local pickle key is generated once per owner and stored in private/local_pickle_key.v1.bin.
  - Atomic write + fsync is used for key-state files in this test-support.
  Production: the local pickle key must be wrapped by OS keystore / user secret / hardware-backed key.

bob_keys/private/
  Bob local private key material.
  Same rules as Alice.

server_keys/
  Server-side public data only:
  - device bundles
  - PQ epoch public prekeys

Important:
  This test-support still writes raw PQ .sk files for visibility.
  Do not store raw private keys like this in production.

State rules:
  - Device private keys stay only in alice_keys/private or bob_keys/private.
  - Server never stores .sk files.
  - Server public PQ prekeys start in available/.
  - After claim, server moves them to claimed/.
  - Claimed peer public prekeys start in claimed_peer_pq_prekeys/unused/.
  - After sender uses one claimed peer key, it moves to claimed_peer_pq_prekeys/used/.
  - Receiver local private PQ prekey starts in private/pq_epoch_prekeys/unused/.
  - After receiver decapsulates it, it moves to private/pq_epoch_prekeys/used/.
  - Message secrets are not written to disk.
  - Test-support storage is not anti-rollback secure; production needs OS keystore / secure hardware / transactional storage.
"#;

    atomic_write_durable(&Path::new(ROOT).join("README.txt"), text.as_bytes())?;

    Ok(())
}

pub fn save_account_pickle(owner: &str, account: &Account) -> Result<()> {
    let path = local_private_dir(owner).join("olm_account.pickle.enc");
    let pickle_key = load_or_create_local_pickle_key(owner)?;

    let encrypted_pickle = account.pickle().encrypt(&pickle_key);

    atomic_write_durable(&path, encrypted_pickle.as_bytes())?;

    Ok(())
}

pub fn save_session_pickle(owner: &str, peer_label: &str, session: &Session) -> Result<()> {
    let filename = format!("{}.session.pickle.enc", safe_filename(peer_label));

    let path = local_private_dir(owner).join("olm_sessions").join(filename);
    let pickle_key = load_or_create_local_pickle_key(owner)?;

    let encrypted_pickle = session.pickle().encrypt(&pickle_key);

    atomic_write_durable(&path, encrypted_pickle.as_bytes())?;

    Ok(())
}

pub fn save_local_device_bundle_copy(owner: &str, bundle: &DevicePublicBundle) -> Result<()> {
    let path = local_public_dir(owner).join("device_bundle.bundle");

    atomic_write_durable(&path, &bundle.to_bytes()?)?;

    Ok(())
}

pub fn save_local_identity_public_info(owner: &str, account: &Account) -> Result<()> {
    let text = format!(
        "owner={}\ned25519={}\ncurve25519={}\n",
        owner,
        account.ed25519_key(),
        account.curve25519_key(),
    );

    atomic_write_durable(
        &local_public_dir(owner).join("identity_public.txt"),
        text.as_bytes(),
    )?;

    Ok(())
}

pub fn save_local_pq_private_prekeys(
    owner: &str,
    private_prekeys: &HashMap<u64, PQKeyPair>,
) -> Result<()> {
    let dir = local_private_pq_unused_dir(owner);

    fs::create_dir_all(&dir)?;

    for (key_id, keypair) in private_prekeys {
        let sk_path = dir.join(format!("{}.sk", key_id));
        let pk_path = dir.join(format!("{}.pk", key_id));

        atomic_write_durable(&sk_path, keypair.sk.as_bytes())?;
        atomic_write_durable(&pk_path, keypair.pk.as_bytes())?;
    }

    Ok(())
}

pub fn save_local_public_prekeys_copy(
    owner: &str,
    public_prekeys: &[PQEpochPreKeyPublic],
) -> Result<()> {
    let dir = local_public_dir(owner).join("pq_epoch_prekeys");

    fs::create_dir_all(&dir)?;

    for prekey in public_prekeys {
        let path = dir.join(format!("{}.pk", prekey.key_id));
        atomic_write_durable(&path, &prekey.public_key_bytes)?;
    }

    Ok(())
}

pub fn mark_local_pq_private_prekey_used(owner: &str, key_id: u64) -> Result<()> {
    let unused_dir = local_private_pq_unused_dir(owner);
    let used_dir = local_private_pq_used_dir(owner);

    fs::create_dir_all(&used_dir)?;

    let old_sk = unused_dir.join(format!("{}.sk", key_id));
    let old_pk = unused_dir.join(format!("{}.pk", key_id));

    let new_sk = used_dir.join(format!("{}.sk.used", key_id));
    let new_pk = used_dir.join(format!("{}.pk.used", key_id));

    move_file_if_exists(&old_sk, &new_sk)?;
    move_file_if_exists(&old_pk, &new_pk)?;

    let marker = used_dir.join(format!("{}.used.txt", key_id));
    atomic_write_durable(
        &marker,
        format!(
            "owner={}\nkey_id={}\nstatus=used_for_decapsulation\n",
            owner, key_id
        )
        .as_bytes(),
    )?;

    Ok(())
}

pub fn save_server_device_bundle(
    user_id: &str,
    device_id: &str,
    bundle: &DevicePublicBundle,
) -> Result<()> {
    let dir = server_device_bundle_dir();

    fs::create_dir_all(&dir)?;

    let filename = format!(
        "{}__{}.bundle",
        safe_filename(user_id),
        safe_filename(device_id),
    );

    atomic_write_durable(&dir.join(filename), &bundle.to_bytes()?)?;

    Ok(())
}

pub fn save_server_pq_public_prekeys(
    user_id: &str,
    device_id: &str,
    public_prekeys: &[PQEpochPreKeyPublic],
) -> Result<()> {
    let available_dir = server_available_pq_dir(user_id, device_id);

    fs::create_dir_all(&available_dir)?;

    for prekey in public_prekeys {
        let path = available_dir.join(format!("{}.pk", prekey.key_id));
        atomic_write_durable(&path, &prekey.public_key_bytes)?;
    }

    Ok(())
}

pub fn mark_server_pq_prekey_claimed(
    user_id: &str,
    device_id: &str,
    key_id: u64,
    claimer: &str,
) -> Result<()> {
    let available_dir = server_available_pq_dir(user_id, device_id);
    let claimed_dir = server_claimed_pq_dir(user_id, device_id);

    fs::create_dir_all(&claimed_dir)?;

    let old_pk = available_dir.join(format!("{}.pk", key_id));
    let new_pk = claimed_dir.join(format!("{}.pk.claimed", key_id));

    move_file_if_exists(&old_pk, &new_pk)?;

    let marker = claimed_dir.join(format!("{}.claimed.txt", key_id));
    atomic_write_durable(
        &marker,
        format!(
            "user_id={}\ndevice_id={}\nkey_id={}\nclaimed_by={}\nstatus=claimed\n",
            user_id, device_id, key_id, claimer
        )
        .as_bytes(),
    )?;

    Ok(())
}

pub fn save_claimed_prekeys(
    claimer: &str,
    target_user_id: &str,
    target_device_id: &str,
    claimed_prekeys: &[PQEpochPreKeyPublic],
) -> Result<()> {
    let dir = local_claimed_peer_unused_dir(claimer, target_user_id, target_device_id);

    fs::create_dir_all(&dir)?;

    for prekey in claimed_prekeys {
        let path = dir.join(format!("{}.pk", prekey.key_id));
        atomic_write_durable(&path, &prekey.public_key_bytes)?;
    }

    Ok(())
}

pub fn mark_claimed_peer_prekey_used(
    claimer: &str,
    target_user_id: &str,
    target_device_id: &str,
    key_id: u64,
) -> Result<()> {
    let unused_dir = local_claimed_peer_unused_dir(claimer, target_user_id, target_device_id);

    let used_dir = local_claimed_peer_used_dir(claimer, target_user_id, target_device_id);

    fs::create_dir_all(&used_dir)?;

    let old_pk = unused_dir.join(format!("{}.pk", key_id));
    let new_pk = used_dir.join(format!("{}.pk.used", key_id));

    move_file_if_exists(&old_pk, &new_pk)?;

    let marker = used_dir.join(format!("{}.used.txt", key_id));
    atomic_write_durable(
        &marker,
        format!(
            "claimer={}\ntarget_user_id={}\ntarget_device_id={}\nkey_id={}\nstatus=used_for_encapsulation\n",
            claimer, target_user_id, target_device_id, key_id
        )
        .as_bytes(),
    )?;

    Ok(())
}

pub fn save_runtime_state_note(owner: &str, name: &str, contents: &str) -> Result<()> {
    let path = local_state_dir(owner).join(format!("{}.txt", safe_filename(name)));

    atomic_write_durable(&path, contents.as_bytes())?;

    Ok(())
}

fn load_or_create_local_pickle_key(owner: &str) -> Result<[u8; LOCAL_PICKLE_KEY_LEN]> {
    let path = local_pickle_key_path(owner);

    if path.exists() {
        return read_local_pickle_key(&path);
    }

    let key = generate_local_pickle_key();

    atomic_write_durable(&path, &key)?;

    Ok(key)
}

fn read_local_pickle_key(path: &Path) -> Result<[u8; LOCAL_PICKLE_KEY_LEN]> {
    let bytes = fs::read(path)
        .with_context(|| format!("Unable to read local pickle key: {}", path.display()))?;

    if bytes.len() != LOCAL_PICKLE_KEY_LEN {
        bail!(
            "Invalid local pickle key length: path={}, expected={}, got={}",
            path.display(),
            LOCAL_PICKLE_KEY_LEN,
            bytes.len()
        );
    }

    let mut key = [0u8; LOCAL_PICKLE_KEY_LEN];
    key.copy_from_slice(&bytes);

    Ok(key)
}

fn generate_local_pickle_key() -> [u8; LOCAL_PICKLE_KEY_LEN] {
    let first = XChaCha20Poly1305::generate_nonce(&mut OsRng);
    let second = XChaCha20Poly1305::generate_nonce(&mut OsRng);

    let first_bytes: &[u8] = first.as_ref();
    let second_bytes: &[u8] = second.as_ref();

    let mut key = [0u8; LOCAL_PICKLE_KEY_LEN];
    key[..24].copy_from_slice(first_bytes);
    key[24..].copy_from_slice(&second_bytes[..8]);

    key
}

fn local_pickle_key_path(owner: &str) -> PathBuf {
    local_private_dir(owner).join(LOCAL_PICKLE_KEY_FILENAME)
}

fn move_file_if_exists(from: &Path, to: &Path) -> Result<()> {
    if from.exists() {
        if to.exists() {
            fs::remove_file(to)?;
        }

        fs::rename(from, to)?;
        sync_parent_directory(to)?;
    }

    Ok(())
}

fn atomic_write_durable(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| anyhow!("Path has no parent: {}", path.display()))?;

    fs::create_dir_all(parent)
        .with_context(|| format!("Unable to create parent directory: {}", parent.display()))?;

    let tmp_path = temporary_path_for(path);

    let result = (|| -> Result<()> {
        {
            let mut tmp_file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_path)
                .with_context(|| format!("Unable to create temp file: {}", tmp_path.display()))?;

            tmp_file
                .write_all(bytes)
                .with_context(|| format!("Unable to write temp file: {}", tmp_path.display()))?;

            tmp_file
                .sync_all()
                .with_context(|| format!("Unable to fsync temp file: {}", tmp_path.display()))?;
        }

        rename_replace(&tmp_path, path).with_context(|| {
            format!(
                "Unable to atomically rename {} -> {}",
                tmp_path.display(),
                path.display()
            )
        })?;

        sync_parent_directory(path)?;

        Ok(())
    })();

    if result.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }

    result
}

fn rename_replace(from: &Path, to: &Path) -> Result<()> {
    match fs::rename(from, to) {
        Ok(()) => Ok(()),
        Err(first_error) if to.exists() => {
            fs::remove_file(to).with_context(|| {
                format!(
                    "Unable to remove existing destination after rename failed: {}",
                    to.display()
                )
            })?;

            fs::rename(from, to).with_context(|| {
                format!(
                    "Unable to rename after removing existing destination: {}; first error was: {}",
                    to.display(),
                    first_error
                )
            })
        }
        Err(error) => Err(error)
            .with_context(|| format!("Unable to rename {} -> {}", from.display(), to.display())),
    }
}

fn temporary_path_for(path: &Path) -> PathBuf {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));

    let file_name = path
        .file_name()
        .and_then(|value| value.to_str())
        .unwrap_or("state");

    let pid = std::process::id();

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();

    parent.join(format!(".{}.tmp.{}.{}", file_name, pid, nanos))
}

fn sync_parent_directory(path: &Path) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| anyhow!("Path has no parent: {}", path.display()))?;

    sync_directory(parent)
}

#[cfg(unix)]
fn sync_directory(path: &Path) -> Result<()> {
    let dir = File::open(path)
        .with_context(|| format!("Unable to open directory for fsync: {}", path.display()))?;

    dir.sync_all()
        .with_context(|| format!("Unable to fsync directory: {}", path.display()))?;

    Ok(())
}

#[cfg(not(unix))]
fn sync_directory(_path: &Path) -> Result<()> {
    Ok(())
}

fn local_private_dir(owner: &str) -> PathBuf {
    Path::new(ROOT)
        .join(format!("{}_keys", safe_filename(owner)))
        .join("private")
}

fn local_public_dir(owner: &str) -> PathBuf {
    Path::new(ROOT)
        .join(format!("{}_keys", safe_filename(owner)))
        .join("public")
}

fn local_state_dir(owner: &str) -> PathBuf {
    Path::new(ROOT)
        .join(format!("{}_keys", safe_filename(owner)))
        .join("state")
}

fn local_private_pq_unused_dir(owner: &str) -> PathBuf {
    local_private_dir(owner)
        .join("pq_epoch_prekeys")
        .join("unused")
}

fn local_private_pq_used_dir(owner: &str) -> PathBuf {
    local_private_dir(owner)
        .join("pq_epoch_prekeys")
        .join("used")
}

fn local_claimed_peer_unused_root(owner: &str) -> PathBuf {
    Path::new(ROOT)
        .join(format!("{}_keys", safe_filename(owner)))
        .join("claimed_peer_pq_prekeys")
        .join("unused")
}

fn local_claimed_peer_used_root(owner: &str) -> PathBuf {
    Path::new(ROOT)
        .join(format!("{}_keys", safe_filename(owner)))
        .join("claimed_peer_pq_prekeys")
        .join("used")
}

fn local_claimed_peer_unused_dir(
    claimer: &str,
    target_user_id: &str,
    target_device_id: &str,
) -> PathBuf {
    local_claimed_peer_unused_root(claimer).join(format!(
        "{}__{}",
        safe_filename(target_user_id),
        safe_filename(target_device_id),
    ))
}

fn local_claimed_peer_used_dir(
    claimer: &str,
    target_user_id: &str,
    target_device_id: &str,
) -> PathBuf {
    local_claimed_peer_used_root(claimer).join(format!(
        "{}__{}",
        safe_filename(target_user_id),
        safe_filename(target_device_id),
    ))
}

fn server_device_bundle_dir() -> PathBuf {
    Path::new(ROOT).join("server_keys").join("device_bundles")
}

fn server_pq_prekey_root() -> PathBuf {
    Path::new(ROOT).join("server_keys").join("pq_epoch_prekeys")
}

fn server_available_pq_dir(user_id: &str, device_id: &str) -> PathBuf {
    server_pq_prekey_root()
        .join(format!(
            "{}__{}",
            safe_filename(user_id),
            safe_filename(device_id),
        ))
        .join("available")
}

fn server_claimed_pq_dir(user_id: &str, device_id: &str) -> PathBuf {
    server_pq_prekey_root()
        .join(format!(
            "{}__{}",
            safe_filename(user_id),
            safe_filename(device_id),
        ))
        .join("claimed")
}

fn safe_filename(input: &str) -> String {
    input
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
                ch
            } else {
                '_'
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unique_owner(prefix: &str) -> String {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();

        format!("{}-{}-{}", prefix, std::process::id(), nanos)
    }

    fn cleanup_owner(owner: &str) {
        let _ = fs::remove_dir_all(Path::new(ROOT).join(format!("{}_keys", safe_filename(owner))));
    }

    #[test]
    fn local_pickle_key_is_stable_for_same_owner() {
        let owner = unique_owner("local-key-stable");

        let first = load_or_create_local_pickle_key(&owner).unwrap();
        let second = load_or_create_local_pickle_key(&owner).unwrap();

        assert_eq!(first, second);
        assert_eq!(fs::read(local_pickle_key_path(&owner)).unwrap().len(), 32);

        cleanup_owner(&owner);
    }

    #[test]
    fn local_pickle_key_is_different_per_owner() {
        let owner_a = unique_owner("local-key-owner-a");
        let owner_b = unique_owner("local-key-owner-b");

        let key_a = load_or_create_local_pickle_key(&owner_a).unwrap();
        let key_b = load_or_create_local_pickle_key(&owner_b).unwrap();

        assert_ne!(key_a, key_b);

        cleanup_owner(&owner_a);
        cleanup_owner(&owner_b);
    }

    #[test]
    fn corrupt_local_pickle_key_is_rejected() {
        let owner = unique_owner("local-key-corrupt");
        let path = local_pickle_key_path(&owner);

        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, b"too-short").unwrap();

        let result = load_or_create_local_pickle_key(&owner);

        assert!(result.is_err());

        cleanup_owner(&owner);
    }
}
