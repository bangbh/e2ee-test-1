# Crypto Boundary Map

## E2EE core responsibilities

This crate owns:

- canonical frame parsing and encoding;
- production policy enforcement;
- device bundle verification against expected identity;
- hybrid classical/PQ session setup;
- AEAD encryption/decryption helpers;
- ratchet and replay protection logic;
- transactional receive contract;
- E2EE secret-state record contract;
- trust-state and device eligibility checks;
- room-key distribution policy;
- Key Transparency/cross-signing verification interfaces;
- backup/export encryption envelope.

## System/app/backend responsibilities

This crate does not own:

- account login/authentication;
- real device registry backend;
- real prekey server and atomic claim;
- ciphertext relay/sync server;
- production secure storage;
- hardware-backed anti-rollback;
- cloud backup storage;
- Key Transparency log/auditor/monitor;
- safety-number UI and user verification ceremony;
- abuse prevention/rate limiting;
- deployment and incident response.

## Server role in an E2EE deployment

A compatible server should store and relay:

- public device bundles;
- public prekeys;
- ciphertext messages;
- encrypted room-key events;
- room membership metadata;
- delivery/sync state.

It must not store or generate:

- user private identity keys;
- PQ private keys;
- room keys;
- ratchet chain keys;
- plaintext messages;
- backup recovery keys.
