use std::collections::{HashMap, HashSet};
use std::fmt;

#[cfg(any(test, feature = "test-support", feature = "legacy-migration"))]
use std::{fs, path::Path};

use anyhow::{anyhow, bail, Result};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

use crate::e2ee_secret_store::{
    e2ee_secret_aad, e2ee_secret_key, e2ee_secret_namespace, E2eeSecretRecordType, E2eeSecretStore,
};
use crate::hybrid_aead::{decrypt_payload, encrypt_payload};
use crate::kdf::{encode_info, hkdf_derive_32};
use crate::protocol_encoding::{
    append_bytes as enc_append_bytes, append_string, append_u32_le, append_u64_le, append_u8,
    Decoder, ProtocolEncodingError,
};
#[cfg(any(test, not(feature = "production")))]
use crate::protocol_frame::FRAME_MAGIC;
use crate::protocol_frame::{CipherSuite, Frame, FrameType, ProtocolVersion};

const ROOM_MESSAGE_KEY_DOMAIN: &[u8] = b"matrix-vodozemac-room-message-key-mlkem768-v1";
const ROOM_NEXT_CHAIN_KEY_DOMAIN: &[u8] = b"matrix-vodozemac-room-next-chain-key-mlkem768-v1";
const ROOM_MESSAGE_AAD_DOMAIN: &[u8] = b"matrix-vodozemac-room-message-aad-mlkem768-v1";

const ROOM_INBOUND_SESSION_MAGIC: &[u8] = b"matrix-vodozemac-room-inbound-session-store-mlkem768";
const ROOM_INBOUND_SESSION_VERSION: u8 = 1;

pub const DEFAULT_ROOM_MAX_SKIP: u64 = 1024;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RoomSessionKey {
    pub room_id: String,
    pub sender_user_id: String,
    pub sender_device_id: String,
    pub session_id: String,
}

#[derive(Clone)]
pub struct RoomOutboundSession {
    pub room_id: String,
    pub session_id: String,
    pub sender_user_id: String,
    pub sender_device_id: String,
    pub index: u64,
    pub chain_key: [u8; 32],
}

#[derive(Clone)]
pub struct RoomInboundSession {
    pub room_id: String,
    pub session_id: String,
    pub sender_user_id: String,
    pub sender_device_id: String,
    pub current_index: u64,
    pub chain_key: [u8; 32],

    skipped_message_keys: HashMap<u64, [u8; 32]>,
    seen_message_indexes: HashSet<u64>,
    max_skip: u64,
}

#[derive(Clone)]
pub struct RoomKeyPayload {
    pub room_id: String,
    pub session_id: String,
    pub sender_user_id: String,
    pub sender_device_id: String,
    pub index: u64,
    pub chain_key: [u8; 32],
}

#[derive(Debug, Clone)]
pub struct RoomMessageEnvelope {
    pub room_id: String,
    pub session_id: String,
    pub sender_user_id: String,
    pub sender_device_id: String,
    pub message_index: u64,
    pub aead_ciphertext: Vec<u8>,
}

/// Prepared outbound room-message encryption step.
///
/// Production callers can use this to stage the next outbound session state,
/// persist that staged state transactionally, and only then commit and release
/// the ciphertext to the network layer.
pub struct RoomOutboundEncryptStep {
    before_index: u64,
    before_chain_key: [u8; 32],
    staged_session: RoomOutboundSession,
    envelope: RoomMessageEnvelope,
}

/// Prepared inbound room-message decryption step.
///
/// The plaintext is intentionally private. Callers only obtain it by calling
/// `commit(...)`, which first verifies that the session has not changed since
/// the staged decrypt was prepared, then applies the staged state update.
pub struct RoomInboundDecryptStep {
    before_fingerprint: [u8; 32],
    staged_session: RoomInboundSession,
    plaintext: Vec<u8>,
}

#[derive(Default, Clone)]
pub struct RoomInboundSessionStore {
    sessions: HashMap<RoomSessionKey, RoomInboundSession>,
}

impl fmt::Debug for RoomOutboundSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RoomOutboundSession")
            .field("room_id", &self.room_id)
            .field("session_id", &self.session_id)
            .field("sender_user_id", &self.sender_user_id)
            .field("sender_device_id", &self.sender_device_id)
            .field("index", &self.index)
            .field("chain_key", &"<redacted>")
            .finish()
    }
}

impl Drop for RoomOutboundSession {
    fn drop(&mut self) {
        self.chain_key.zeroize();
    }
}

impl fmt::Debug for RoomInboundSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RoomInboundSession")
            .field("room_id", &self.room_id)
            .field("session_id", &self.session_id)
            .field("sender_user_id", &self.sender_user_id)
            .field("sender_device_id", &self.sender_device_id)
            .field("current_index", &self.current_index)
            .field("chain_key", &"<redacted>")
            .field(
                "skipped_message_keys",
                &format_args!("<{} redacted keys>", self.skipped_message_keys.len()),
            )
            .field("seen_message_indexes", &self.seen_message_indexes)
            .field("max_skip", &self.max_skip)
            .finish()
    }
}

impl Drop for RoomInboundSession {
    fn drop(&mut self) {
        self.chain_key.zeroize();

        for key in self.skipped_message_keys.values_mut() {
            key.zeroize();
        }
    }
}

impl fmt::Debug for RoomKeyPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RoomKeyPayload")
            .field("room_id", &self.room_id)
            .field("session_id", &self.session_id)
            .field("sender_user_id", &self.sender_user_id)
            .field("sender_device_id", &self.sender_device_id)
            .field("index", &self.index)
            .field("chain_key", &"<redacted>")
            .finish()
    }
}

impl Drop for RoomKeyPayload {
    fn drop(&mut self) {
        self.chain_key.zeroize();
    }
}

impl fmt::Debug for RoomInboundSessionStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RoomInboundSessionStore")
            .field(
                "sessions",
                &format_args!("<{} redacted sessions>", self.sessions.len()),
            )
            .finish()
    }
}

impl Drop for RoomOutboundEncryptStep {
    fn drop(&mut self) {
        self.before_chain_key.zeroize();
    }
}

impl Drop for RoomInboundDecryptStep {
    fn drop(&mut self) {
        self.plaintext.zeroize();
    }
}

impl RoomOutboundSession {
    pub fn new(room_id: &str, sender_user_id: &str, sender_device_id: &str) -> Self {
        let mut chain_key = [0u8; 32];
        OsRng.fill_bytes(&mut chain_key);

        let session_id = derive_session_id(room_id, sender_user_id, sender_device_id, &chain_key);
        let session_chain_key = chain_key;
        chain_key.zeroize();

        Self {
            room_id: room_id.to_owned(),
            session_id,
            sender_user_id: sender_user_id.to_owned(),
            sender_device_id: sender_device_id.to_owned(),
            index: 0,
            chain_key: session_chain_key,
        }
    }

    pub fn room_key_payload(&self) -> RoomKeyPayload {
        RoomKeyPayload {
            room_id: self.room_id.clone(),
            session_id: self.session_id.clone(),
            sender_user_id: self.sender_user_id.clone(),
            sender_device_id: self.sender_device_id.clone(),
            index: self.index,
            chain_key: self.chain_key,
        }
    }

    /// Compatibility helper: encrypt and commit the in-memory outbound state
    /// immediately.
    ///
    /// Production integrations that need crash safety should prefer
    /// `prepare_encrypt_next(...)`, persist the staged state through their own
    /// transaction boundary, and only then call `commit(...)` to release the
    /// ciphertext.
    pub fn encrypt_next(&mut self, plaintext: &[u8]) -> Result<RoomMessageEnvelope> {
        let step = self.prepare_encrypt_next(plaintext)?;
        step.commit(self)
    }

    /// Prepare the next outbound message without mutating this session.
    pub fn prepare_encrypt_next(&self, plaintext: &[u8]) -> Result<RoomOutboundEncryptStep> {
        let mut staged_session = self.clone();
        let message_index = staged_session.index;

        let mut message_key = derive_message_key(
            &staged_session.chain_key,
            &staged_session.room_id,
            &staged_session.session_id,
            message_index,
        );

        let mut next_chain_key = derive_next_chain_key(
            &staged_session.chain_key,
            &staged_session.room_id,
            &staged_session.session_id,
            message_index,
        );

        let aad = build_message_aad(
            &staged_session.room_id,
            &staged_session.session_id,
            &staged_session.sender_user_id,
            &staged_session.sender_device_id,
            message_index,
        );

        let encrypt_result = encrypt_payload(&message_key, &aad, plaintext);
        message_key.zeroize();
        let aead_ciphertext = encrypt_result?;

        staged_session.chain_key = next_chain_key;
        next_chain_key.zeroize();
        staged_session.index += 1;

        let envelope = RoomMessageEnvelope {
            room_id: staged_session.room_id.clone(),
            session_id: staged_session.session_id.clone(),
            sender_user_id: staged_session.sender_user_id.clone(),
            sender_device_id: staged_session.sender_device_id.clone(),
            message_index,
            aead_ciphertext,
        };

        Ok(RoomOutboundEncryptStep {
            before_index: self.index,
            before_chain_key: self.chain_key,
            staged_session,
            envelope,
        })
    }
}

impl RoomOutboundEncryptStep {
    /// Commit the staged outbound session state and return the ciphertext
    /// envelope. If the session changed after this step was prepared, commit
    /// fails instead of overwriting newer state.
    pub fn commit(mut self, session: &mut RoomOutboundSession) -> Result<RoomMessageEnvelope> {
        if session.index != self.before_index || session.chain_key != self.before_chain_key {
            bail!("stale outbound room session encrypt step");
        }

        let envelope = self.envelope.clone();
        *session = self.staged_session.clone();

        self.before_chain_key.zeroize();

        Ok(envelope)
    }

    pub fn message_index(&self) -> u64 {
        self.envelope.message_index
    }

    pub fn staged_session(&self) -> &RoomOutboundSession {
        &self.staged_session
    }
}

impl RoomInboundSession {
    pub fn from_room_key_payload(mut payload: RoomKeyPayload) -> Self {
        let chain_key = payload.chain_key;
        payload.chain_key.zeroize();

        Self {
            room_id: std::mem::take(&mut payload.room_id),
            session_id: std::mem::take(&mut payload.session_id),
            sender_user_id: std::mem::take(&mut payload.sender_user_id),
            sender_device_id: std::mem::take(&mut payload.sender_device_id),
            current_index: payload.index,
            chain_key,
            skipped_message_keys: HashMap::new(),
            seen_message_indexes: HashSet::new(),
            max_skip: DEFAULT_ROOM_MAX_SKIP,
        }
    }

    pub fn session_key(&self) -> RoomSessionKey {
        RoomSessionKey {
            room_id: self.room_id.clone(),
            sender_user_id: self.sender_user_id.clone(),
            sender_device_id: self.sender_device_id.clone(),
            session_id: self.session_id.clone(),
        }
    }

    pub fn set_max_skip(&mut self, max_skip: u64) {
        self.max_skip = max_skip;
    }

    /// Compatibility helper: decrypt and commit the in-memory inbound state
    /// immediately.
    ///
    /// Production integrations that must atomically persist room-session state
    /// should prefer `prepare_decrypt(...)`, persist `step.staged_session()`
    /// through their own transaction boundary, and only then call
    /// `step.commit(...)` to obtain plaintext.
    pub fn decrypt(&mut self, envelope: &RoomMessageEnvelope) -> Result<Vec<u8>> {
        let step = self.prepare_decrypt(envelope)?;
        step.commit(self)
    }

    /// Decrypt into a staged session state without mutating this session.
    ///
    /// The returned step keeps plaintext private until commit. This lets the
    /// caller order operations as:
    ///
    /// 1. prepare decrypt and authenticate AEAD,
    /// 2. persist the staged room-session state transactionally,
    /// 3. commit the staged state,
    /// 4. expose plaintext.
    pub fn prepare_decrypt(
        &self,
        envelope: &RoomMessageEnvelope,
    ) -> Result<RoomInboundDecryptStep> {
        let before_fingerprint = room_inbound_session_fingerprint(self);
        let mut staged_session = self.clone();
        let plaintext = staged_session.decrypt_internal(envelope)?;

        Ok(RoomInboundDecryptStep {
            before_fingerprint,
            staged_session,
            plaintext,
        })
    }

    fn decrypt_internal(&mut self, envelope: &RoomMessageEnvelope) -> Result<Vec<u8>> {
        self.reject_if_wrong_session(envelope)?;

        let message_index = envelope.message_index;

        if self.seen_message_indexes.contains(&message_index) {
            bail!("Replay detected for room message index {}", message_index);
        }

        let aad = build_message_aad(
            &envelope.room_id,
            &envelope.session_id,
            &envelope.sender_user_id,
            &envelope.sender_device_id,
            envelope.message_index,
        );

        if message_index < self.current_index {
            let mut message_key =
                *self
                    .skipped_message_keys
                    .get(&message_index)
                    .ok_or_else(|| {
                        anyhow!(
                            "Old room message index without stored skipped key: {}",
                            message_index
                        )
                    })?;

            let decrypt_result = decrypt_payload(&message_key, &aad, &envelope.aead_ciphertext);
            message_key.zeroize();
            let plaintext = decrypt_result?;

            self.skipped_message_keys.remove(&message_index);
            self.seen_message_indexes.insert(message_index);

            return Ok(plaintext);
        }

        let skipped_count = message_index - self.current_index;

        if skipped_count > self.max_skip {
            bail!(
                "Room message skip window exceeded: skipped_count={}, max_skip={}",
                skipped_count,
                self.max_skip
            );
        }

        if self.skipped_message_keys.len() + skipped_count as usize > self.max_skip as usize {
            bail!("Too many stored skipped room message keys");
        }

        let mut temp_chain_key = self.chain_key;
        let mut temp_index = self.current_index;
        let mut skipped_to_insert = Vec::new();

        while temp_index < message_index {
            let mut skipped_key =
                derive_message_key(&temp_chain_key, &self.room_id, &self.session_id, temp_index);

            let mut next_chain_key =
                derive_next_chain_key(&temp_chain_key, &self.room_id, &self.session_id, temp_index);

            skipped_to_insert.push((temp_index, skipped_key));
            skipped_key.zeroize();
            temp_chain_key.zeroize();
            temp_chain_key = next_chain_key;
            next_chain_key.zeroize();
            temp_index += 1;
        }

        let mut message_key = derive_message_key(
            &temp_chain_key,
            &self.room_id,
            &self.session_id,
            message_index,
        );

        let mut next_chain_key = derive_next_chain_key(
            &temp_chain_key,
            &self.room_id,
            &self.session_id,
            message_index,
        );

        let decrypt_result = decrypt_payload(&message_key, &aad, &envelope.aead_ciphertext);
        message_key.zeroize();
        temp_chain_key.zeroize();
        let plaintext = decrypt_result?;

        for (index, mut skipped_key) in skipped_to_insert {
            self.skipped_message_keys.insert(index, skipped_key);
            skipped_key.zeroize();
        }

        self.chain_key = next_chain_key;
        next_chain_key.zeroize();
        self.current_index = message_index + 1;
        self.seen_message_indexes.insert(message_index);

        Ok(plaintext)
    }

    fn reject_if_wrong_session(&self, envelope: &RoomMessageEnvelope) -> Result<()> {
        if envelope.room_id != self.room_id {
            bail!("Room id mismatch");
        }

        if envelope.session_id != self.session_id {
            bail!("Session id mismatch");
        }

        if envelope.sender_user_id != self.sender_user_id {
            bail!("Sender user id mismatch");
        }

        if envelope.sender_device_id != self.sender_device_id {
            bail!("Sender device id mismatch");
        }

        Ok(())
    }

    /// Legacy/current storage payload format.
    ///
    /// IMPORTANT:
    /// - `skipped_message_keys` is a HashMap, so iteration order is not stable.
    /// - `seen_message_indexes` is a HashSet, so iteration order is not stable.
    /// - Because this is storage serialization, entries must be sorted before encoding to bytes.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut out = Vec::new();

        enc_append_bytes(&mut out, ROOM_INBOUND_SESSION_MAGIC)
            .map_err(|err| encoding_err("Failed to encode room inbound session magic", err))?;

        append_u8(&mut out, ROOM_INBOUND_SESSION_VERSION);

        append_string(&mut out, &self.room_id)
            .map_err(|err| encoding_err("Failed to encode room_id", err))?;

        append_string(&mut out, &self.session_id)
            .map_err(|err| encoding_err("Failed to encode session_id", err))?;

        append_string(&mut out, &self.sender_user_id)
            .map_err(|err| encoding_err("Failed to encode sender_user_id", err))?;

        append_string(&mut out, &self.sender_device_id)
            .map_err(|err| encoding_err("Failed to encode sender_device_id", err))?;

        append_u64_le(&mut out, self.current_index);
        out.extend_from_slice(&self.chain_key);
        append_u64_le(&mut out, self.max_skip);

        let mut skipped_entries: Vec<(&u64, &[u8; 32])> =
            self.skipped_message_keys.iter().collect();

        skipped_entries.sort_by_key(|(index, _key)| **index);

        append_u32_le(&mut out, skipped_entries.len() as u32);

        for (index, key) in skipped_entries {
            append_u64_le(&mut out, *index);
            out.extend_from_slice(key);
        }

        let mut seen_indexes: Vec<u64> = self.seen_message_indexes.iter().copied().collect();

        seen_indexes.sort_unstable();

        append_u32_le(&mut out, seen_indexes.len() as u32);

        for index in seen_indexes {
            append_u64_le(&mut out, index);
        }

        Ok(out)
    }

    /// Compatibility parser.
    ///
    /// Accepts both:
    /// - the new canonical Frame beginning with "MPQFRAME"
    /// - the legacy/current storage payload
    pub fn from_bytes(input: &[u8]) -> Result<Self> {
        Self::from_canonical_frame_bytes(input)
    }

    /// Explicit legacy parser.
    ///
    /// Use only when the input is known to be a legacy storage payload without the global Frame.
    pub(crate) fn from_legacy_bytes(input: &[u8]) -> Result<Self> {
        let mut decoder = Decoder::new(input);

        let magic = decoder
            .read_bytes()
            .map_err(|err| encoding_err("Failed to read room inbound session magic", err))?;

        if magic.as_slice() != ROOM_INBOUND_SESSION_MAGIC {
            bail!("Invalid room inbound session magic");
        }

        let version = decoder
            .read_u8()
            .map_err(|err| encoding_err("Room inbound session missing version", err))?;

        if version != ROOM_INBOUND_SESSION_VERSION {
            bail!("Unsupported room inbound session version: {}", version);
        }

        let room_id = decoder
            .read_string()
            .map_err(|err| encoding_err("Failed to read room_id", err))?;

        let session_id = decoder
            .read_string()
            .map_err(|err| encoding_err("Failed to read session_id", err))?;

        let sender_user_id = decoder
            .read_string()
            .map_err(|err| encoding_err("Failed to read sender_user_id", err))?;

        let sender_device_id = decoder
            .read_string()
            .map_err(|err| encoding_err("Failed to read sender_device_id", err))?;

        let current_index = decoder
            .read_u64_le()
            .map_err(|err| encoding_err("Failed to read current_index", err))?;

        let chain_key = decoder
            .read_fixed::<32>()
            .map_err(|err| encoding_err("Failed to read chain_key", err))?;

        let max_skip = decoder
            .read_u64_le()
            .map_err(|err| encoding_err("Failed to read max_skip", err))?;

        let skipped_count = decoder
            .read_u32_le()
            .map_err(|err| encoding_err("Failed to read skipped_message_keys_count", err))?
            as usize;

        let mut skipped_message_keys = HashMap::new();

        for _ in 0..skipped_count {
            let index = decoder
                .read_u64_le()
                .map_err(|err| encoding_err("Failed to read skipped message index", err))?;

            let key = decoder
                .read_fixed::<32>()
                .map_err(|err| encoding_err("Failed to read skipped message key", err))?;

            skipped_message_keys.insert(index, key);
        }

        let seen_count = decoder
            .read_u32_le()
            .map_err(|err| encoding_err("Failed to read seen_message_indexes_count", err))?
            as usize;

        let mut seen_message_indexes = HashSet::new();

        for _ in 0..seen_count {
            let index = decoder
                .read_u64_le()
                .map_err(|err| encoding_err("Failed to read seen message index", err))?;

            seen_message_indexes.insert(index);
        }

        decoder
            .ensure_finished()
            .map_err(|err| encoding_err("Room inbound session length mismatch", err))?;

        Ok(Self {
            room_id,
            session_id,
            sender_user_id,
            sender_device_id,
            current_index,
            chain_key,
            skipped_message_keys,
            seen_message_indexes,
            max_skip,
        })
    }

    pub fn to_canonical_frame(&self) -> Result<Frame> {
        let payload = self.to_bytes()?;

        Ok(Frame::canonical(
            ProtocolVersion::V1,
            FrameType::RoomInboundSession,
            payload,
        ))
    }

    pub fn to_canonical_frame_bytes(&self) -> Result<Vec<u8>> {
        self.to_canonical_frame()?.to_bytes()
    }

    pub fn from_canonical_frame(frame: &Frame) -> Result<Self> {
        frame.expect_header(
            ProtocolVersion::V1,
            CipherSuite::MlKem768X25519XChaCha20Poly1305HkdfSha256Ed25519Mldsa44,
            FrameType::RoomInboundSession,
        )?;

        Self::from_legacy_bytes(&frame.payload)
    }

    pub fn from_canonical_frame_bytes(input: &[u8]) -> Result<Self> {
        let frame = Frame::from_bytes(input)?;

        Self::from_canonical_frame(&frame)
    }

    #[cfg(any(test, not(feature = "production")))]
    #[deprecated(note = "Phase 1: production must use from_canonical_frame_bytes")]
    pub fn from_canonical_or_legacy_bytes(input: &[u8]) -> Result<Self> {
        if input.starts_with(&FRAME_MAGIC) {
            Self::from_canonical_frame_bytes(input)
        } else {
            Self::from_legacy_bytes(input)
        }
    }
}

impl RoomInboundDecryptStep {
    /// Commit the staged inbound state and return plaintext. If the session was
    /// changed after this step was prepared, commit fails instead of
    /// overwriting newer ratchet/replay state.
    pub fn commit(mut self, session: &mut RoomInboundSession) -> Result<Vec<u8>> {
        if room_inbound_session_fingerprint(session) != self.before_fingerprint {
            bail!("stale inbound room session decrypt step");
        }

        *session = self.staged_session.clone();
        let plaintext = std::mem::take(&mut self.plaintext);

        Ok(plaintext)
    }

    pub fn staged_session(&self) -> &RoomInboundSession {
        &self.staged_session
    }
}

impl RoomMessageEnvelope {
    pub fn session_key(&self) -> RoomSessionKey {
        RoomSessionKey {
            room_id: self.room_id.clone(),
            sender_user_id: self.sender_user_id.clone(),
            sender_device_id: self.sender_device_id.clone(),
            session_id: self.session_id.clone(),
        }
    }

    /// Legacy payload format cho room message envelope.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut out = Vec::new();

        append_string(&mut out, &self.room_id)
            .map_err(|err| encoding_err("Failed to encode room_id", err))?;

        append_string(&mut out, &self.session_id)
            .map_err(|err| encoding_err("Failed to encode session_id", err))?;

        append_string(&mut out, &self.sender_user_id)
            .map_err(|err| encoding_err("Failed to encode sender_user_id", err))?;

        append_string(&mut out, &self.sender_device_id)
            .map_err(|err| encoding_err("Failed to encode sender_device_id", err))?;

        append_u64_le(&mut out, self.message_index);

        enc_append_bytes(&mut out, &self.aead_ciphertext)
            .map_err(|err| encoding_err("Failed to encode room message ciphertext", err))?;

        Ok(out)
    }

    /// Compatibility parser.
    ///
    /// Accepts both the new canonical Frame and the legacy payload.
    pub fn from_bytes(input: &[u8]) -> Result<Self> {
        Self::from_canonical_frame_bytes(input)
    }

    /// Explicit legacy parser.
    pub(crate) fn from_legacy_bytes(input: &[u8]) -> Result<Self> {
        let mut decoder = Decoder::new(input);

        let room_id = decoder
            .read_string()
            .map_err(|err| encoding_err("Failed to read room_id", err))?;

        let session_id = decoder
            .read_string()
            .map_err(|err| encoding_err("Failed to read session_id", err))?;

        let sender_user_id = decoder
            .read_string()
            .map_err(|err| encoding_err("Failed to read sender_user_id", err))?;

        let sender_device_id = decoder
            .read_string()
            .map_err(|err| encoding_err("Failed to read sender_device_id", err))?;

        let message_index = decoder
            .read_u64_le()
            .map_err(|err| encoding_err("Failed to read room message_index", err))?;

        let aead_ciphertext = decoder
            .read_bytes()
            .map_err(|err| encoding_err("Failed to read room message ciphertext", err))?;

        decoder
            .ensure_finished()
            .map_err(|err| encoding_err("RoomMessageEnvelope length mismatch", err))?;

        Ok(Self {
            room_id,
            session_id,
            sender_user_id,
            sender_device_id,
            message_index,
            aead_ciphertext,
        })
    }

    pub fn to_canonical_frame(&self) -> Result<Frame> {
        let payload = self.to_bytes()?;

        Ok(Frame::canonical(
            ProtocolVersion::V1,
            FrameType::RoomMessageEnvelope,
            payload,
        ))
    }

    pub fn to_canonical_frame_bytes(&self) -> Result<Vec<u8>> {
        self.to_canonical_frame()?.to_bytes()
    }

    pub fn from_canonical_frame(frame: &Frame) -> Result<Self> {
        frame.expect_header(
            ProtocolVersion::V1,
            CipherSuite::MlKem768X25519XChaCha20Poly1305HkdfSha256Ed25519Mldsa44,
            FrameType::RoomMessageEnvelope,
        )?;

        Self::from_legacy_bytes(&frame.payload)
    }

    pub fn from_canonical_frame_bytes(input: &[u8]) -> Result<Self> {
        let frame = Frame::from_bytes(input)?;

        Self::from_canonical_frame(&frame)
    }

    #[cfg(any(test, not(feature = "production")))]
    #[deprecated(note = "Phase 1: production must use from_canonical_frame_bytes")]
    pub fn from_canonical_or_legacy_bytes(input: &[u8]) -> Result<Self> {
        if input.starts_with(&FRAME_MAGIC) {
            Self::from_canonical_frame_bytes(input)
        } else {
            Self::from_legacy_bytes(input)
        }
    }
}

impl RoomInboundSessionStore {
    pub fn new() -> Self {
        Self {
            sessions: HashMap::new(),
        }
    }

    pub fn session_count(&self) -> usize {
        self.sessions.len()
    }

    pub fn insert(&mut self, session: RoomInboundSession) -> RoomSessionKey {
        let key = session.session_key();
        self.sessions.insert(key.clone(), session);
        key
    }

    pub fn contains_session_key(&self, key: &RoomSessionKey) -> bool {
        self.sessions.contains_key(key)
    }

    pub fn contains_session_for_envelope(&self, envelope: &RoomMessageEnvelope) -> bool {
        self.sessions.contains_key(&envelope.session_key())
    }

    pub fn decrypt(&mut self, envelope: &RoomMessageEnvelope) -> Result<Vec<u8>> {
        let step = self.prepare_decrypt(envelope)?;
        self.commit_decrypt_step(envelope, step)
    }

    pub fn prepare_decrypt(
        &self,
        envelope: &RoomMessageEnvelope,
    ) -> Result<RoomInboundDecryptStep> {
        let key = envelope.session_key();

        let session = self
            .sessions
            .get(&key)
            .ok_or_else(|| anyhow!("No inbound room session for message"))?;

        session.prepare_decrypt(envelope)
    }

    pub fn commit_decrypt_step(
        &mut self,
        envelope: &RoomMessageEnvelope,
        step: RoomInboundDecryptStep,
    ) -> Result<Vec<u8>> {
        let key = envelope.session_key();

        let session = self
            .sessions
            .get_mut(&key)
            .ok_or_else(|| anyhow!("No inbound room session for message"))?;

        step.commit(session)
    }

    /// Production storage boundary: save one inbound room session through the
    /// host application's encrypted/authenticated secret store.
    ///
    /// The E2EE crate must not write room session secrets directly to disk in
    /// production. The host chat application is responsible for implementing
    /// `E2eeSecretStore` with platform/database encryption and AAD integrity.
    pub fn save_session_to_secret_store<S: E2eeSecretStore>(
        &self,
        store: &S,
        owner_user_id: &str,
        owner_device_id: &str,
        key: &RoomSessionKey,
    ) -> Result<()> {
        let session = self
            .sessions
            .get(key)
            .ok_or_else(|| anyhow!("No inbound room session for key"))?;

        let namespace = e2ee_secret_namespace(owner_user_id, owner_device_id);
        let record_id = room_session_record_id(key);

        let storage_key = e2ee_secret_key(E2eeSecretRecordType::RoomSession, &record_id);

        let aad = e2ee_secret_aad(
            E2eeSecretRecordType::RoomSession,
            owner_user_id,
            owner_device_id,
            &record_id,
        );

        store.put_secret(
            &namespace,
            &storage_key,
            &session.to_canonical_frame_bytes()?,
            &aad,
        )
    }

    /// Production storage boundary: save all inbound room sessions through the
    /// host application's `E2eeSecretStore`.
    pub fn save_all_sessions_to_secret_store<S: E2eeSecretStore>(
        &self,
        store: &S,
        owner_user_id: &str,
        owner_device_id: &str,
    ) -> Result<()> {
        for key in self.sessions.keys() {
            self.save_session_to_secret_store(store, owner_user_id, owner_device_id, key)?;
        }

        Ok(())
    }

    /// Production storage boundary: load one inbound room session from the host
    /// application's encrypted/authenticated secret store.
    pub fn load_session_from_secret_store<S: E2eeSecretStore>(
        store: &S,
        owner_user_id: &str,
        owner_device_id: &str,
        key: &RoomSessionKey,
    ) -> Result<RoomInboundSession> {
        let namespace = e2ee_secret_namespace(owner_user_id, owner_device_id);
        let record_id = room_session_record_id(key);

        let storage_key = e2ee_secret_key(E2eeSecretRecordType::RoomSession, &record_id);

        let aad = e2ee_secret_aad(
            E2eeSecretRecordType::RoomSession,
            owner_user_id,
            owner_device_id,
            &record_id,
        );

        let encoded = store.get_secret(&namespace, &storage_key, &aad)?;

        RoomInboundSession::from_canonical_frame_bytes(encoded.as_slice())
    }

    /// Production storage boundary: load a session from the host store and
    /// insert it into this in-memory store.
    pub fn load_and_insert_session_from_secret_store<S: E2eeSecretStore>(
        &mut self,
        store: &S,
        owner_user_id: &str,
        owner_device_id: &str,
        key: &RoomSessionKey,
    ) -> Result<()> {
        let session =
            Self::load_session_from_secret_store(store, owner_user_id, owner_device_id, key)?;

        let loaded_key = session.session_key();

        if &loaded_key != key {
            bail!("Loaded room session key does not match requested key");
        }

        self.sessions.insert(loaded_key, session);

        Ok(())
    }

    /// Production storage boundary: delete one inbound room session from the
    /// host application's secret store.
    pub fn delete_session_from_secret_store<S: E2eeSecretStore>(
        store: &S,
        owner_user_id: &str,
        owner_device_id: &str,
        key: &RoomSessionKey,
    ) -> Result<()> {
        let namespace = e2ee_secret_namespace(owner_user_id, owner_device_id);
        let record_id = room_session_record_id(key);

        let storage_key = e2ee_secret_key(E2eeSecretRecordType::RoomSession, &record_id);

        store.delete_secret(&namespace, &storage_key)
    }

    /// TestSupport/test/migration only: save directly to a directory as canonical
    /// MPQFRAME files. Production code must use `E2eeSecretStore` instead.
    #[cfg(any(test, feature = "test-support", feature = "legacy-migration"))]
    pub fn save_to_dir<P: AsRef<Path>>(&self, dir: P) -> Result<()> {
        self.save_to_dir_canonical(dir)
    }

    /// TestSupport/test/migration only: save directly to a directory as canonical
    /// MPQFRAME files. Production code must use `E2eeSecretStore` instead.
    #[cfg(any(test, feature = "test-support", feature = "legacy-migration"))]
    pub fn save_to_dir_canonical<P: AsRef<Path>>(&self, dir: P) -> Result<()> {
        let dir = dir.as_ref();

        fs::create_dir_all(dir)?;

        for (key, session) in &self.sessions {
            let path = dir.join(file_name_for_session_key(key));
            fs::write(path, session.to_canonical_frame_bytes()?)?;
        }

        Ok(())
    }

    /// TestSupport/test/migration only: save using the legacy storage payload.
    #[cfg(any(test, feature = "test-support", feature = "legacy-migration"))]
    pub fn save_to_dir_legacy<P: AsRef<Path>>(&self, dir: P) -> Result<()> {
        let dir = dir.as_ref();

        fs::create_dir_all(dir)?;

        for (key, session) in &self.sessions {
            let path = dir.join(file_name_for_session_key(key));
            fs::write(path, session.to_bytes()?)?;
        }

        Ok(())
    }

    /// TestSupport/test/migration only: load canonical MPQFRAME session files directly
    /// from a directory. Production code must use `E2eeSecretStore` instead.
    #[cfg(any(test, feature = "test-support", feature = "legacy-migration"))]
    pub fn load_from_dir<P: AsRef<Path>>(dir: P) -> Result<Self> {
        let dir = dir.as_ref();

        let mut store = Self::new();

        if !dir.exists() {
            return Ok(store);
        }

        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();

            if !path.is_file() {
                continue;
            }

            let bytes = fs::read(&path)?;
            let session = RoomInboundSession::from_bytes(&bytes)?;
            store.insert(session);
        }

        Ok(store)
    }

    /// TestSupport/test/migration only: accepts canonical and legacy session files.
    #[cfg(any(test, feature = "test-support", feature = "legacy-migration"))]
    #[allow(deprecated)]
    pub fn load_from_dir_legacy_migration<P: AsRef<Path>>(dir: P) -> Result<Self> {
        let dir = dir.as_ref();

        let mut store = Self::new();

        if !dir.exists() {
            return Ok(store);
        }

        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();

            if !path.is_file() {
                continue;
            }

            let bytes = fs::read(&path)?;
            let session = RoomInboundSession::from_canonical_or_legacy_bytes(&bytes)?;
            store.insert(session);
        }

        Ok(store)
    }
}

impl RoomKeyPayload {
    /// Legacy payload format.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut out = Vec::new();

        append_string(&mut out, &self.room_id)
            .map_err(|err| encoding_err("Failed to encode room_id", err))?;

        append_string(&mut out, &self.session_id)
            .map_err(|err| encoding_err("Failed to encode session_id", err))?;

        append_string(&mut out, &self.sender_user_id)
            .map_err(|err| encoding_err("Failed to encode sender_user_id", err))?;

        append_string(&mut out, &self.sender_device_id)
            .map_err(|err| encoding_err("Failed to encode sender_device_id", err))?;

        append_u64_le(&mut out, self.index);
        out.extend_from_slice(&self.chain_key);

        Ok(out)
    }

    /// Compatibility parser.
    ///
    /// Accepts both the new canonical Frame and the legacy payload.
    pub fn from_bytes(input: &[u8]) -> Result<Self> {
        Self::from_canonical_frame_bytes(input)
    }

    /// Explicit legacy parser.
    pub(crate) fn from_legacy_bytes(input: &[u8]) -> Result<Self> {
        let mut decoder = Decoder::new(input);

        let room_id = decoder
            .read_string()
            .map_err(|err| encoding_err("Failed to read room_id", err))?;

        let session_id = decoder
            .read_string()
            .map_err(|err| encoding_err("Failed to read session_id", err))?;

        let sender_user_id = decoder
            .read_string()
            .map_err(|err| encoding_err("Failed to read sender_user_id", err))?;

        let sender_device_id = decoder
            .read_string()
            .map_err(|err| encoding_err("Failed to read sender_device_id", err))?;

        let index = decoder
            .read_u64_le()
            .map_err(|err| encoding_err("Failed to read room key index", err))?;

        let chain_key = decoder
            .read_fixed::<32>()
            .map_err(|err| encoding_err("Failed to read room chain_key", err))?;

        decoder
            .ensure_finished()
            .map_err(|err| encoding_err("RoomKeyPayload length mismatch", err))?;

        Ok(Self {
            room_id,
            session_id,
            sender_user_id,
            sender_device_id,
            index,
            chain_key,
        })
    }

    pub fn to_canonical_frame(&self) -> Result<Frame> {
        let payload = self.to_bytes()?;

        Ok(Frame::canonical(
            ProtocolVersion::V1,
            FrameType::RoomKeyPayload,
            payload,
        ))
    }

    pub fn to_canonical_frame_bytes(&self) -> Result<Vec<u8>> {
        self.to_canonical_frame()?.to_bytes()
    }

    pub fn from_canonical_frame(frame: &Frame) -> Result<Self> {
        frame.expect_header(
            ProtocolVersion::V1,
            CipherSuite::MlKem768X25519XChaCha20Poly1305HkdfSha256Ed25519Mldsa44,
            FrameType::RoomKeyPayload,
        )?;

        Self::from_legacy_bytes(&frame.payload)
    }

    pub fn from_canonical_frame_bytes(input: &[u8]) -> Result<Self> {
        let frame = Frame::from_bytes(input)?;

        Self::from_canonical_frame(&frame)
    }

    #[cfg(any(test, not(feature = "production")))]
    #[deprecated(note = "Phase 1: production must use from_canonical_frame_bytes")]
    pub fn from_canonical_or_legacy_bytes(input: &[u8]) -> Result<Self> {
        if input.starts_with(&FRAME_MAGIC) {
            Self::from_canonical_frame_bytes(input)
        } else {
            Self::from_legacy_bytes(input)
        }
    }
}

fn room_inbound_session_fingerprint(session: &RoomInboundSession) -> [u8; 32] {
    let mut hasher = Sha256::new();

    hasher.update(session.room_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(session.session_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(session.sender_user_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(session.sender_device_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(session.current_index.to_le_bytes());
    hasher.update(session.chain_key);
    hasher.update(session.max_skip.to_le_bytes());

    let mut skipped_entries: Vec<(&u64, &[u8; 32])> = session.skipped_message_keys.iter().collect();
    skipped_entries.sort_by_key(|(index, _key)| **index);

    for (index, key) in skipped_entries {
        hasher.update(index.to_le_bytes());
        hasher.update(key);
    }

    let mut seen_indexes: Vec<u64> = session.seen_message_indexes.iter().copied().collect();
    seen_indexes.sort_unstable();

    for index in seen_indexes {
        hasher.update(index.to_le_bytes());
    }

    hasher.finalize().into()
}

fn room_session_record_id(key: &RoomSessionKey) -> String {
    let mut hasher = Sha256::new();

    hasher.update(key.room_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(key.sender_user_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(key.sender_device_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(key.session_id.as_bytes());

    format!("room-session-{}", hex(&hasher.finalize()))
}

#[cfg(any(test, feature = "test-support", feature = "legacy-migration"))]
fn file_name_for_session_key(key: &RoomSessionKey) -> String {
    let mut hasher = Sha256::new();

    hasher.update(key.room_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(key.sender_user_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(key.sender_device_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(key.session_id.as_bytes());

    format!("{}.bin", hex(&hasher.finalize()))
}

fn derive_session_id(
    room_id: &str,
    sender_user_id: &str,
    sender_device_id: &str,
    chain_key: &[u8; 32],
) -> String {
    let mut hasher = Sha256::new();

    hasher.update(b"matrix-vodozemac-room-session-id-mlkem768-v1");
    hasher.update(room_id.as_bytes());
    hasher.update(sender_user_id.as_bytes());
    hasher.update(sender_device_id.as_bytes());
    hasher.update(chain_key);

    hex(&hasher.finalize())
}

fn derive_message_key(
    chain_key: &[u8; 32],
    room_id: &str,
    session_id: &str,
    message_index: u64,
) -> [u8; 32] {
    let salt = room_salt(room_id, session_id);

    let info = encode_info(&[ROOM_MESSAGE_KEY_DOMAIN, &message_index.to_le_bytes()]);

    hkdf_derive_32(&salt, chain_key, &info)
}

fn derive_next_chain_key(
    chain_key: &[u8; 32],
    room_id: &str,
    session_id: &str,
    message_index: u64,
) -> [u8; 32] {
    let salt = room_salt(room_id, session_id);

    let info = encode_info(&[ROOM_NEXT_CHAIN_KEY_DOMAIN, &message_index.to_le_bytes()]);

    hkdf_derive_32(&salt, chain_key, &info)
}

fn room_salt(room_id: &str, session_id: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();

    hasher.update(room_id.as_bytes());
    hasher.update(session_id.as_bytes());

    hasher.finalize().into()
}

fn build_message_aad(
    room_id: &str,
    session_id: &str,
    sender_user_id: &str,
    sender_device_id: &str,
    message_index: u64,
) -> Vec<u8> {
    let mut aad = Vec::new();

    aad.extend_from_slice(ROOM_MESSAGE_AAD_DOMAIN);

    enc_append_bytes(&mut aad, room_id.as_bytes()).expect("room_id length fits u32");
    enc_append_bytes(&mut aad, session_id.as_bytes()).expect("session_id length fits u32");
    enc_append_bytes(&mut aad, sender_user_id.as_bytes()).expect("sender_user_id length fits u32");
    enc_append_bytes(&mut aad, sender_device_id.as_bytes())
        .expect("sender_device_id length fits u32");

    append_u64_le(&mut aad, message_index);

    aad
}

fn encoding_err(context: &str, err: ProtocolEncodingError) -> anyhow::Error {
    anyhow!("{}: {:?}", context, err)
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);

    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }

    s
}

#[cfg(test)]
#[allow(deprecated)]
mod tests {
    use super::*;

    #[test]
    fn room_key_payload_canonical_frame_roundtrip() {
        let payload = RoomKeyPayload {
            room_id: "!room:example.org".to_owned(),
            session_id: "session".to_owned(),
            sender_user_id: "@alice:example.org".to_owned(),
            sender_device_id: "ALICE_DEVICE".to_owned(),
            index: 7,
            chain_key: [9u8; 32],
        };

        let encoded = payload.to_canonical_frame_bytes().unwrap();
        let decoded = RoomKeyPayload::from_canonical_frame_bytes(&encoded).unwrap();

        assert_eq!(decoded.room_id, payload.room_id);
        assert_eq!(decoded.session_id, payload.session_id);
        assert_eq!(decoded.sender_user_id, payload.sender_user_id);
        assert_eq!(decoded.sender_device_id, payload.sender_device_id);
        assert_eq!(decoded.index, payload.index);
        assert_eq!(decoded.chain_key, payload.chain_key);

        let decoded_via_from_bytes = RoomKeyPayload::from_bytes(&encoded).unwrap();

        assert_eq!(decoded_via_from_bytes.room_id, payload.room_id);
        assert_eq!(decoded_via_from_bytes.session_id, payload.session_id);
        assert_eq!(
            decoded_via_from_bytes.sender_user_id,
            payload.sender_user_id
        );
        assert_eq!(
            decoded_via_from_bytes.sender_device_id,
            payload.sender_device_id
        );
        assert_eq!(decoded_via_from_bytes.index, payload.index);
        assert_eq!(decoded_via_from_bytes.chain_key, payload.chain_key);
    }

    #[test]
    fn room_inbound_session_canonical_frame_roundtrip() {
        let payload = RoomKeyPayload {
            room_id: "!room:example.org".to_owned(),
            session_id: "session".to_owned(),
            sender_user_id: "@alice:example.org".to_owned(),
            sender_device_id: "ALICE_DEVICE".to_owned(),
            index: 0,
            chain_key: [7u8; 32],
        };

        let session = RoomInboundSession::from_room_key_payload(payload);

        let encoded = session.to_canonical_frame_bytes().unwrap();
        let decoded = RoomInboundSession::from_canonical_frame_bytes(&encoded).unwrap();

        assert_eq!(decoded.room_id, session.room_id);
        assert_eq!(decoded.session_id, session.session_id);
        assert_eq!(decoded.sender_user_id, session.sender_user_id);
        assert_eq!(decoded.sender_device_id, session.sender_device_id);
        assert_eq!(decoded.current_index, session.current_index);
        assert_eq!(decoded.chain_key, session.chain_key);

        let decoded_via_from_bytes = RoomInboundSession::from_bytes(&encoded).unwrap();

        assert_eq!(decoded_via_from_bytes.room_id, session.room_id);
        assert_eq!(decoded_via_from_bytes.session_id, session.session_id);
        assert_eq!(
            decoded_via_from_bytes.sender_user_id,
            session.sender_user_id
        );
        assert_eq!(
            decoded_via_from_bytes.sender_device_id,
            session.sender_device_id
        );
        assert_eq!(decoded_via_from_bytes.current_index, session.current_index);
        assert_eq!(decoded_via_from_bytes.chain_key, session.chain_key);
    }

    #[test]
    fn room_inbound_session_storage_serialization_is_deterministic() {
        let payload = RoomKeyPayload {
            room_id: "!room:example.org".to_owned(),
            session_id: "session".to_owned(),
            sender_user_id: "@alice:example.org".to_owned(),
            sender_device_id: "ALICE_DEVICE".to_owned(),
            index: 0,
            chain_key: [7u8; 32],
        };

        let mut session = RoomInboundSession::from_room_key_payload(payload);

        session.skipped_message_keys.insert(3, [3u8; 32]);
        session.skipped_message_keys.insert(1, [1u8; 32]);
        session.skipped_message_keys.insert(2, [2u8; 32]);

        session.seen_message_indexes.insert(9);
        session.seen_message_indexes.insert(7);
        session.seen_message_indexes.insert(8);

        let first = session.to_bytes().unwrap();
        let second = session.to_bytes().unwrap();
        let third = session.to_bytes().unwrap();

        assert_eq!(first, second);
        assert_eq!(second, third);

        let decoded = RoomInboundSession::from_legacy_bytes(&first).unwrap();

        assert_eq!(decoded.room_id, session.room_id);
        assert_eq!(decoded.session_id, session.session_id);
        assert_eq!(decoded.sender_user_id, session.sender_user_id);
        assert_eq!(decoded.sender_device_id, session.sender_device_id);
        assert_eq!(decoded.current_index, session.current_index);
        assert_eq!(decoded.chain_key, session.chain_key);
        assert_eq!(decoded.skipped_message_keys, session.skipped_message_keys);
        assert_eq!(decoded.seen_message_indexes, session.seen_message_indexes);
    }

    #[test]
    fn room_inbound_session_store_save_to_dir_writes_canonical_frames_and_loads_back() {
        let payload = RoomKeyPayload {
            room_id: "!room:example.org".to_owned(),
            session_id: "session".to_owned(),
            sender_user_id: "@alice:example.org".to_owned(),
            sender_device_id: "ALICE_DEVICE".to_owned(),
            index: 0,
            chain_key: [7u8; 32],
        };

        let session = RoomInboundSession::from_room_key_payload(payload);
        let session_key = session.session_key();

        let mut store = RoomInboundSessionStore::new();
        store.insert(session);

        let unique_dir_name = format!(
            "vodozemac-room-store-canonical-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );

        let dir = std::env::temp_dir().join(unique_dir_name);

        store.save_to_dir(&dir).unwrap();

        let stored_path = dir.join(file_name_for_session_key(&session_key));
        let stored_bytes = std::fs::read(&stored_path).unwrap();

        assert!(
            stored_bytes.starts_with(&FRAME_MAGIC),
            "save_to_dir() must write canonical MPQFRAME bytes by default"
        );

        let loaded = RoomInboundSessionStore::load_from_dir(&dir).unwrap();

        assert_eq!(loaded.session_count(), 1);
        assert!(loaded.contains_session_key(&session_key));

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn room_inbound_session_store_secret_store_roundtrip() {
        use crate::e2ee_secret_store::test_support::InMemoryTestSecretStore;

        let payload = RoomKeyPayload {
            room_id: "!room:example.org".to_owned(),
            session_id: "session".to_owned(),
            sender_user_id: "@alice:example.org".to_owned(),
            sender_device_id: "ALICE_DEVICE".to_owned(),
            index: 0,
            chain_key: [7u8; 32],
        };

        let session = RoomInboundSession::from_room_key_payload(payload);
        let session_key = session.session_key();

        let mut store = RoomInboundSessionStore::new();
        store.insert(session);

        let secret_store = InMemoryTestSecretStore::new();

        store
            .save_session_to_secret_store(
                &secret_store,
                "@owner:example.org",
                "OWNER_DEVICE",
                &session_key,
            )
            .unwrap();

        let loaded = RoomInboundSessionStore::load_session_from_secret_store(
            &secret_store,
            "@owner:example.org",
            "OWNER_DEVICE",
            &session_key,
        )
        .unwrap();

        assert_eq!(loaded.session_key(), session_key);
        assert_eq!(loaded.chain_key, [7u8; 32]);
    }

    #[test]
    fn room_message_envelope_canonical_frame_roundtrip() {
        let envelope = RoomMessageEnvelope {
            room_id: "!room:example.org".to_owned(),
            session_id: "session".to_owned(),
            sender_user_id: "@alice:example.org".to_owned(),
            sender_device_id: "ALICE_DEVICE".to_owned(),
            message_index: 42,
            aead_ciphertext: vec![1, 2, 3, 4, 5],
        };

        let encoded = envelope.to_canonical_frame_bytes().unwrap();
        let decoded = RoomMessageEnvelope::from_canonical_frame_bytes(&encoded).unwrap();

        assert_eq!(decoded.room_id, envelope.room_id);
        assert_eq!(decoded.session_id, envelope.session_id);
        assert_eq!(decoded.sender_user_id, envelope.sender_user_id);
        assert_eq!(decoded.sender_device_id, envelope.sender_device_id);
        assert_eq!(decoded.message_index, envelope.message_index);
        assert_eq!(decoded.aead_ciphertext, envelope.aead_ciphertext);

        let decoded_via_from_bytes = RoomMessageEnvelope::from_bytes(&encoded).unwrap();

        assert_eq!(decoded_via_from_bytes.room_id, envelope.room_id);
        assert_eq!(decoded_via_from_bytes.session_id, envelope.session_id);
        assert_eq!(
            decoded_via_from_bytes.sender_user_id,
            envelope.sender_user_id
        );
        assert_eq!(
            decoded_via_from_bytes.sender_device_id,
            envelope.sender_device_id
        );
        assert_eq!(decoded_via_from_bytes.message_index, envelope.message_index);
        assert_eq!(
            decoded_via_from_bytes.aead_ciphertext,
            envelope.aead_ciphertext
        );
    }

    #[test]
    fn explicit_legacy_parsers_reject_canonical_frames() {
        let payload = RoomKeyPayload {
            room_id: "!room:example.org".to_owned(),
            session_id: "session".to_owned(),
            sender_user_id: "@alice:example.org".to_owned(),
            sender_device_id: "ALICE_DEVICE".to_owned(),
            index: 7,
            chain_key: [9u8; 32],
        };

        let payload_frame = payload.to_canonical_frame_bytes().unwrap();
        assert!(RoomKeyPayload::from_legacy_bytes(&payload_frame).is_err());

        let inbound = RoomInboundSession::from_room_key_payload(payload.clone());
        let inbound_frame = inbound.to_canonical_frame_bytes().unwrap();
        assert!(RoomInboundSession::from_legacy_bytes(&inbound_frame).is_err());

        let envelope = RoomMessageEnvelope {
            room_id: payload.room_id.clone(),
            session_id: payload.session_id.clone(),
            sender_user_id: payload.sender_user_id.clone(),
            sender_device_id: payload.sender_device_id.clone(),
            message_index: 42,
            aead_ciphertext: vec![1, 2, 3, 4, 5],
        };

        let envelope_frame = envelope.to_canonical_frame_bytes().unwrap();
        assert!(RoomMessageEnvelope::from_legacy_bytes(&envelope_frame).is_err());
    }

    #[test]
    fn prepared_outbound_encrypt_does_not_mutate_until_commit() {
        let mut outbound =
            RoomOutboundSession::new("!room:example.org", "@alice:example.org", "ALICE_DEVICE");

        let original_index = outbound.index;
        let original_chain_key = outbound.chain_key;

        let step = outbound.prepare_encrypt_next(b"hello").unwrap();

        assert_eq!(outbound.index, original_index);
        assert_eq!(outbound.chain_key, original_chain_key);
        assert_eq!(step.message_index(), original_index);

        let envelope = step.commit(&mut outbound).unwrap();

        assert_eq!(envelope.message_index, original_index);
        assert_eq!(outbound.index, original_index + 1);
        assert_ne!(outbound.chain_key, original_chain_key);
    }

    #[test]
    fn stale_prepared_outbound_encrypt_step_is_rejected() {
        let mut outbound =
            RoomOutboundSession::new("!room:example.org", "@alice:example.org", "ALICE_DEVICE");

        let step = outbound.prepare_encrypt_next(b"hello").unwrap();

        outbound.encrypt_next(b"racing message").unwrap();

        let result = step.commit(&mut outbound);

        assert!(result.is_err());
    }

    #[test]
    fn prepared_inbound_decrypt_does_not_mutate_until_commit() {
        let mut outbound =
            RoomOutboundSession::new("!room:example.org", "@alice:example.org", "ALICE_DEVICE");

        let payload = outbound.room_key_payload();
        let mut inbound = RoomInboundSession::from_room_key_payload(payload);

        let envelope = outbound.encrypt_next(b"hello").unwrap();

        let original_index = inbound.current_index;
        let original_chain_key = inbound.chain_key;

        let step = inbound.prepare_decrypt(&envelope).unwrap();

        assert_eq!(inbound.current_index, original_index);
        assert_eq!(inbound.chain_key, original_chain_key);

        let plaintext = step.commit(&mut inbound).unwrap();

        assert_eq!(plaintext, b"hello");
        assert_eq!(inbound.current_index, original_index + 1);
        assert_ne!(inbound.chain_key, original_chain_key);
    }

    #[test]
    fn stale_prepared_inbound_decrypt_step_is_rejected() {
        let mut outbound =
            RoomOutboundSession::new("!room:example.org", "@alice:example.org", "ALICE_DEVICE");

        let payload = outbound.room_key_payload();
        let mut inbound = RoomInboundSession::from_room_key_payload(payload);

        let first = outbound.encrypt_next(b"first").unwrap();
        let second = outbound.encrypt_next(b"second").unwrap();

        let first_step = inbound.prepare_decrypt(&first).unwrap();

        inbound.decrypt(&first).unwrap();

        let stale_result = first_step.commit(&mut inbound);
        assert!(stale_result.is_err());

        let second_plaintext = inbound.decrypt(&second).unwrap();
        assert_eq!(second_plaintext, b"second");
    }

    #[test]
    fn room_outbound_inbound_encrypt_decrypt_still_works() {
        let mut outbound =
            RoomOutboundSession::new("!room:example.org", "@alice:example.org", "ALICE_DEVICE");

        let payload = outbound.room_key_payload();
        let mut inbound = RoomInboundSession::from_room_key_payload(payload);

        let envelope = outbound.encrypt_next(b"hello").unwrap();
        let plaintext = inbound.decrypt(&envelope).unwrap();

        assert_eq!(plaintext, b"hello");
    }
}
