#[cfg(any(feature = "post-quantum", feature = "mlkem-pqcrypto"))]
mod tests {
    use crate::ec_pq_epoch_envelope::{EcPqEpochEnvelope, EC_PQ_EPOCH_STRUCTURAL_VERSION};
    use crate::general_sparse_pq::PQEpochUpdate;
    use crate::hybrid_aead;
    use crate::hybrid_envelope::{HybridEnvelope, PQAlgorithm};
    use crate::kdf::encode_info;
    use crate::room_session::{RoomInboundSession, RoomKeyPayload};

    fn hex_to_bytes(hex: &str) -> Vec<u8> {
        assert!(
            hex.len().is_multiple_of(2),
            "hex string must have even length"
        );

        let mut out = Vec::with_capacity(hex.len() / 2);
        let bytes = hex.as_bytes();

        for i in (0..bytes.len()).step_by(2) {
            let hi = (bytes[i] as char).to_digit(16).expect("valid hex hi");
            let lo = (bytes[i + 1] as char).to_digit(16).expect("valid hex lo");
            out.push(((hi << 4) | lo) as u8);
        }

        out
    }

    fn bytes_to_hex(bytes: &[u8]) -> String {
        let mut out = String::with_capacity(bytes.len() * 2);

        for b in bytes {
            out.push_str(&format!("{:02x}", b));
        }

        out
    }

    const TRIPLE_WITHOUT_PQ_UPDATE_V1_HEX: &str =
        "012a0000000000000020000000000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f070000000000000003000000000000000004000000deadbeef";

    const TRIPLE_WITH_PQ_UPDATE_V1_HEX: &str =
        "012b0000000000000020000000202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f08000000000000000000000000000000010800000000000000d00700000000000005000000aabbccddee050000000102030405";

    fn ec_pq_epoch_update_flag_offset(encoded: &[u8]) -> usize {
        const VERSION_LEN: usize = 1;
        const MESSAGE_NUMBER_LEN: usize = 8;
        const LP_LENGTH_LEN: usize = 4;
        const EPOCH_ID_LEN: usize = 8;
        const EPOCH_MESSAGE_INDEX_LEN: usize = 8;

        let key_len_offset = VERSION_LEN + MESSAGE_NUMBER_LEN;
        let key_len_end = key_len_offset + LP_LENGTH_LEN;
        let key_len = u32::from_le_bytes(
            encoded[key_len_offset..key_len_end]
                .try_into()
                .expect("behavior vector contains a complete key length"),
        ) as usize;

        key_len_end + key_len + EPOCH_ID_LEN + EPOCH_MESSAGE_INDEX_LEN
    }

    #[test]
    fn vector_hybrid_envelope_v1_mlkem768_accepts_exact_bytes() {
        let encoded = hex_to_bytes("0101050000000102030405060000000a141e28323c");

        let env = HybridEnvelope::from_legacy_bytes(&encoded).unwrap();

        assert_eq!(env.version, 1);
        assert_eq!(env.pq_algorithm, PQAlgorithm::MlKem768);
        assert_eq!(env.pq_ciphertext, vec![1, 2, 3, 4, 5]);
        assert_eq!(env.aead_ciphertext, vec![10, 20, 30, 40, 50, 60]);
        assert_eq!(
            bytes_to_hex(&env.to_bytes().unwrap()),
            bytes_to_hex(&encoded)
        );
    }

    #[test]
    fn vector_hybrid_envelope_v1_unsupported_algorithm_id_rejects() {
        let unsupported_algorithm_encoded =
            hex_to_bytes("0102050000000102030405060000000a141e28323c");

        assert!(
            HybridEnvelope::from_legacy_bytes(&unsupported_algorithm_encoded).is_err(),
            "production parser must reject unsupported PQ algorithm ids"
        );
    }

    #[test]
    fn vector_hybrid_envelope_v1_negative_cases_reject() {
        for hex in [
            "6301050000000102030405060000000a141e28323c",
            "0163050000000102030405060000000a141e28323c",
            "0101050000000102030405060000000a141e28323c00",
            "0101060000000102030405060000000a141e28323c",
        ] {
            assert!(
                HybridEnvelope::from_legacy_bytes(&hex_to_bytes(hex)).is_err(),
                "{hex} should reject"
            );
        }
    }

    #[test]
    fn vector_ec_pq_epoch_envelope_without_pq_update() {
        let encoded = hex_to_bytes(TRIPLE_WITHOUT_PQ_UPDATE_V1_HEX);

        let env = EcPqEpochEnvelope::from_legacy_bytes(&encoded).unwrap();

        assert_eq!(env.version, EC_PQ_EPOCH_STRUCTURAL_VERSION);
        assert_eq!(env.message_number, 42);
        assert_eq!(env.sender_next_ec_public_key, (0u8..32).collect::<Vec<_>>());
        assert_eq!(env.epoch_id, 7);
        assert_eq!(env.epoch_message_index, 3);
        assert!(env.pq_update.is_none());
        assert_eq!(env.aead_ciphertext, hex_to_bytes("deadbeef"));
        assert_eq!(
            bytes_to_hex(&env.to_bytes().unwrap()),
            bytes_to_hex(&encoded)
        );
    }

    #[test]
    fn vector_ec_pq_epoch_envelope_with_pq_update() {
        let encoded = hex_to_bytes(TRIPLE_WITH_PQ_UPDATE_V1_HEX);

        let env = EcPqEpochEnvelope::from_legacy_bytes(&encoded).unwrap();

        assert_eq!(env.version, EC_PQ_EPOCH_STRUCTURAL_VERSION);
        assert_eq!(env.message_number, 43);
        assert_eq!(
            env.sender_next_ec_public_key,
            (0x20u8..0x40).collect::<Vec<_>>()
        );
        assert_eq!(env.epoch_id, 8);
        assert_eq!(env.epoch_message_index, 0);

        assert_eq!(
            env.pq_update,
            Some(PQEpochUpdate {
                epoch_id: 8,
                receiver_prekey_id: 2000,
                pq_ciphertext: hex_to_bytes("aabbccddee"),
            })
        );

        assert_eq!(env.aead_ciphertext, hex_to_bytes("0102030405"));
        assert_eq!(
            bytes_to_hex(&env.to_bytes().unwrap()),
            bytes_to_hex(&encoded)
        );
    }

    #[test]
    fn vector_ec_pq_epoch_envelope_negative_cases_reject() {
        let positive_with_pq = hex_to_bytes(TRIPLE_WITH_PQ_UPDATE_V1_HEX);
        let positive_without_pq = hex_to_bytes(TRIPLE_WITHOUT_PQ_UPDATE_V1_HEX);

        let mut unsupported_structural_version = positive_with_pq.clone();
        unsupported_structural_version[0] = EC_PQ_EPOCH_STRUCTURAL_VERSION + 1;

        let mut invalid_pq_update_flag = positive_with_pq.clone();
        let flag_offset = ec_pq_epoch_update_flag_offset(&invalid_pq_update_flag);
        assert_eq!(invalid_pq_update_flag[flag_offset], 1);
        invalid_pq_update_flag[flag_offset] = 3;

        let mut trailing_byte = positive_without_pq.clone();
        trailing_byte.push(0);

        let mut truncated_ciphertext = positive_without_pq.clone();
        truncated_ciphertext
            .pop()
            .expect("positive behavior vector is non-empty");

        for (case, encoded) in [
            (
                "unsupported structural payload version",
                unsupported_structural_version,
            ),
            ("invalid PQ-update flag", invalid_pq_update_flag),
            ("trailing byte", trailing_byte),
            ("truncated ciphertext", truncated_ciphertext),
        ] {
            assert_ne!(
                encoded, positive_with_pq,
                "negative case must not accidentally equal the valid PQ-update vector: {case}"
            );
            assert!(
                EcPqEpochEnvelope::from_legacy_bytes(&encoded).is_err(),
                "negative case should reject: {case}; bytes={}",
                bytes_to_hex(&encoded)
            );
        }
    }

    #[test]
    fn vector_room_key_payload_legacy_accepts_exact_bytes() {
        let encoded = hex_to_bytes(
            "1100000021726f6f6d3a6578616d706c652e6f72671200000073657373696f6e2d63757272656e742d76311200000040616c6963653a6578616d706c652e6f72670c000000414c4943455f4445564943450500000000000000000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
        );

        let payload = RoomKeyPayload::from_legacy_bytes(&encoded).unwrap();

        assert_eq!(payload.room_id, "!room:example.org");
        assert_eq!(payload.session_id, "session-current-v1");
        assert_eq!(payload.sender_user_id, "@alice:example.org");
        assert_eq!(payload.sender_device_id, "ALICE_DEVICE");
        assert_eq!(payload.index, 5);
        assert_eq!(payload.chain_key.to_vec(), (0u8..32).collect::<Vec<_>>());
        assert_eq!(
            bytes_to_hex(&payload.to_bytes().unwrap()),
            bytes_to_hex(&encoded)
        );
    }

    #[test]
    fn vector_room_key_payload_legacy_negative_cases_reject() {
        for hex in [
            "1100000021726f6f6d3a6578616d706c652e6f72671200000073657373696f6e2d63757272656e742d76311200000040616c6963653a6578616d706c652e6f72670c000000414c4943455f4445564943450500000000000000000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f00",
            "1100000021726f6f6d3a6578616d706c652e6f72671200000073657373696f6e2d63757272656e742d76311200000040616c6963653a6578616d706c652e6f72670c000000414c4943455f4445564943450500000000000000000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e",
            "01000000ff1200000073657373696f6e2d63757272656e742d76311200000040616c6963653a6578616d706c652e6f72670c000000414c4943455f4445564943450500000000000000000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        ] {
            assert!(
                RoomKeyPayload::from_legacy_bytes(&hex_to_bytes(hex)).is_err(),
                "{hex} should reject"
            );
        }
    }

    #[test]
    fn vector_room_inbound_session_store_empty_accepts_exact_bytes() {
        let encoded = hex_to_bytes(
            "340000006d61747269782d766f646f7a656d61632d726f6f6d2d696e626f756e642d73657373696f6e2d73746f72652d6d6c6b656d373638011100000021726f6f6d3a6578616d706c652e6f72671200000073657373696f6e2d63757272656e742d76311200000040616c6963653a6578616d706c652e6f72670c000000414c4943455f4445564943450500000000000000000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f00040000000000000000000000000000"
        );

        let session = RoomInboundSession::from_legacy_bytes(&encoded).unwrap();

        assert_eq!(session.room_id, "!room:example.org");
        assert_eq!(session.session_id, "session-current-v1");
        assert_eq!(session.sender_user_id, "@alice:example.org");
        assert_eq!(session.sender_device_id, "ALICE_DEVICE");
        assert_eq!(session.current_index, 5);
        assert_eq!(session.chain_key.to_vec(), (0u8..32).collect::<Vec<_>>());
        assert_eq!(
            bytes_to_hex(&session.to_bytes().unwrap()),
            bytes_to_hex(&encoded)
        );
    }

    #[test]
    fn vector_hybrid_aead_build_aad_current_raw_concat() {
        let aad = hybrid_aead::build_aad("safemeet-olm-mlkem768-v2:0123456789abcdef");

        assert_eq!(
            bytes_to_hex(&aad),
            "6d61747269782d766f646f7a656d61632d70712d6879627269642d616561642d7631736166656d6565742d6f6c6d2d6d6c6b656d3736382d76323a30313233343536373839616263646566"
        );
    }

    #[test]
    fn vector_kdf_encode_info_current_lp_fields() {
        let info = encode_info(&[b"alpha", b"", &[0, 1, 2]]);

        assert_eq!(
            bytes_to_hex(&info),
            "05000000616c7068610000000003000000000102"
        );
    }
}
