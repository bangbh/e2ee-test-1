//! Redacted E2EE security/observability events.
//!
//! Production apps need operational visibility without logging plaintext,
//! room keys, ciphertext blobs, or raw signing payloads. This module defines a
//! small stable event vocabulary with redacted debug formatting suitable for
//! counters, audit streams, and security dashboards.

use core::fmt;
use sha2::{Digest, Sha256};

/// Stable non-secret event identifiers for production counters/logs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum E2eeSecurityEventKind {
    RoomKeyShareRejectedNonMember,
    RoomKeyShareRejectedStaleEpoch,
    RoomKeyReceiveRejectedStateHashMismatch,
    RoomKeyReceiveRejectedReplay,
    RoomMessageRejectedSenderNotMember,
    DeviceBundleRejectedIdentityMismatch,
    DeviceRejectedUnverified,
    RollbackMarkerMismatch,
    RollbackStoreStaleWriteRejected,
    VersionedStateEnvelopeContextMismatch,
    VersionedStateEnvelopePayloadHashMismatch,
    ForwardedRoomKeyRejectedUnsupported,
    RoomKeyRequestRejectedUnsupported,
}

impl E2eeSecurityEventKind {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RoomKeyShareRejectedNonMember => "room_key_share_rejected_non_member",
            Self::RoomKeyShareRejectedStaleEpoch => "room_key_share_rejected_stale_epoch",
            Self::RoomKeyReceiveRejectedStateHashMismatch => {
                "room_key_receive_rejected_state_hash_mismatch"
            }
            Self::RoomKeyReceiveRejectedReplay => "room_key_receive_rejected_replay",
            Self::RoomMessageRejectedSenderNotMember => "room_message_rejected_sender_not_member",
            Self::DeviceBundleRejectedIdentityMismatch => {
                "device_bundle_rejected_identity_mismatch"
            }
            Self::DeviceRejectedUnverified => "device_rejected_unverified",
            Self::RollbackMarkerMismatch => "rollback_marker_mismatch",
            Self::RollbackStoreStaleWriteRejected => "rollback_store_stale_write_rejected",
            Self::VersionedStateEnvelopeContextMismatch => {
                "versioned_state_envelope_context_mismatch"
            }
            Self::VersionedStateEnvelopePayloadHashMismatch => {
                "versioned_state_envelope_payload_hash_mismatch"
            }
            Self::ForwardedRoomKeyRejectedUnsupported => "forwarded_room_key_rejected_unsupported",
            Self::RoomKeyRequestRejectedUnsupported => "room_key_request_rejected_unsupported",
        }
    }
}

/// Redacted identifier suitable for logs/metrics.
///
/// It preserves a short hash prefix for correlation while avoiding direct
/// disclosure of full user IDs, room IDs, device IDs, or session IDs.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct RedactedIdentifier {
    label: &'static str,
    digest_prefix: String,
}

impl RedactedIdentifier {
    #[must_use]
    pub fn new(label: &'static str, value: &str) -> Self {
        let digest = Sha256::digest(value.as_bytes());
        Self {
            label,
            digest_prefix: hex_prefix(&digest, 8),
        }
    }

    #[must_use]
    pub fn label(&self) -> &'static str {
        self.label
    }

    #[must_use]
    pub fn digest_prefix(&self) -> &str {
        &self.digest_prefix
    }
}

impl fmt::Debug for RedactedIdentifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}#{}", self.label, self.digest_prefix)
    }
}

/// Production-safe security event.
#[derive(Clone, PartialEq, Eq)]
pub struct E2eeSecurityEvent {
    pub kind: E2eeSecurityEventKind,
    pub room: Option<RedactedIdentifier>,
    pub user: Option<RedactedIdentifier>,
    pub device: Option<RedactedIdentifier>,
    pub session: Option<RedactedIdentifier>,
    pub reason: &'static str,
}

impl E2eeSecurityEvent {
    #[must_use]
    pub fn new(kind: E2eeSecurityEventKind, reason: &'static str) -> Self {
        Self {
            kind,
            room: None,
            user: None,
            device: None,
            session: None,
            reason,
        }
    }

    #[must_use]
    pub fn with_room(mut self, room_id: &str) -> Self {
        self.room = Some(RedactedIdentifier::new("room", room_id));
        self
    }

    #[must_use]
    pub fn with_user(mut self, user_id: &str) -> Self {
        self.user = Some(RedactedIdentifier::new("user", user_id));
        self
    }

    #[must_use]
    pub fn with_device(mut self, device_id: &str) -> Self {
        self.device = Some(RedactedIdentifier::new("device", device_id));
        self
    }

    #[must_use]
    pub fn with_session(mut self, session_id: &str) -> Self {
        self.session = Some(RedactedIdentifier::new("session", session_id));
        self
    }

    /// Compact counter key for metrics systems.
    #[must_use]
    pub fn metric_key(&self) -> &'static str {
        self.kind.as_str()
    }
}

impl fmt::Debug for E2eeSecurityEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("E2eeSecurityEvent")
            .field("kind", &self.kind.as_str())
            .field("room", &self.room)
            .field("user", &self.user)
            .field("device", &self.device)
            .field("session", &self.session)
            .field("reason", &self.reason)
            .finish()
    }
}

fn hex_prefix(bytes: &[u8], max: usize) -> String {
    let mut out = String::new();
    for byte in bytes.iter().take(max) {
        use core::fmt::Write;
        let _ = write!(out, "{byte:02x}");
    }
    out
}
