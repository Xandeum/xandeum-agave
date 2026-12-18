//! Bytes written to `ipc:///var/run/xandeum/todock.sock`.
//!
//! The dock (`Xandeum/dock`) parses each ZMQ frame with bincode 1.3, trying
//! `VersionedTransaction` first and then the prost-generated `Request`:
//!
//! ```text
//! if let Ok(tx) = bincode::deserialize::<VersionedTransaction>(&msg) { ... }
//! bincode::deserialize::<Request>(&msg)
//! ```
//!
//! That is the v4.1.2-upgrade payload, not a protobuf encoding. The dock
//! protobuf-encodes a `Request` only when it forwards onward to Atlas.
//!
//! Legacy and v0 `bincode::serialize(&VersionedTransaction)` matches the
//! wincode wire bytes clients submit. V1 does not: SIMD-0385 puts signatures
//! at the end of the wire encoding, while serde/bincode still writes the
//! signature vector first (`VersionedMessage`'s serde impl says the v1 serde
//! form is not the wire form). Non-poke frames are therefore re-encoded with
//! bincode so `bincode::deserialize` on the dock recovers the transaction.
//! Poke (instruction data `0x00 0x04`) is a bincode `Request` whose `data` is
//! the instruction tail plus the PDA account bytes. The current dock binary
//! is built on solana-sdk 2.2.1 and cannot decode a v1 `VersionedTransaction`;
//! a v1 poke still reaches it, because that frame is a `Request`.

use {
    solana_message::{
        AccountKeys, VersionedMessage, compiled_instruction::CompiledInstruction,
        v0::LoadedAddresses,
    },
    solana_pubkey::Pubkey,
    solana_transaction::versioned::VersionedTransaction,
    std::str::FromStr,
    xandeum_protos::types::{Opcode, Request},
};

/// Storage instructions start with this byte. The following byte is the opcode.
const STORAGE_DISCRIMINATOR: u8 = 0;
/// `Opcode::Poke` on the wire, after [`STORAGE_DISCRIMINATOR`].
const POKE_OPCODE: u8 = 4;
/// Third account of a poke instruction. v4.1.2 indexes `ix.accounts[2]`.
const POKE_PDA_ACCOUNT_POSITION: usize = 2;

fn shield_program_id() -> Pubkey {
    Pubkey::from_str(crate::rpc::XAND_SHIELD_PROGRAM_ID).expect("Invalid XAND_SHIELD_PROGRAM_ID")
}

fn is_poke(ix: &CompiledInstruction) -> bool {
    ix.data.first() == Some(&STORAGE_DISCRIMINATOR) && ix.data.get(1) == Some(&POKE_OPCODE)
}

/// Frames to `send()` on the todock socket, in order.
///
/// `loaded` is the v0 address-lookup result. Legacy and v1 have no lookup
/// tables; pass `None`. Account indexes that miss both the static keys and
/// `loaded` are skipped instead of panicking.
pub(crate) fn dock_payloads(
    tx: &VersionedTransaction,
    loaded: Option<&LoadedAddresses>,
    mut account_data: impl FnMut(&Pubkey) -> Option<Vec<u8>>,
) -> Vec<Vec<u8>> {
    let message = &tx.message;
    let static_keys = message.static_account_keys();
    let keys = AccountKeys::new(static_keys, loaded);
    let shield = shield_program_id();
    let Some(shield_index) = keys.iter().position(|key| key == &shield) else {
        return Vec::new();
    };
    let Ok(shield_index) = u8::try_from(shield_index) else {
        log::error!("Xandeum program account index {shield_index} does not fit in u8");
        return Vec::new();
    };

    let instructions: Vec<&CompiledInstruction> = message
        .instructions()
        .iter()
        .filter(|ix| ix.program_id_index == shield_index)
        .collect();
    if instructions.is_empty() {
        log::info!("No Xandeum tx detected");
        return Vec::new();
    }
    log::info!("Xandeum transaction detected");

    let num_signers = usize::from(message.header().num_required_signatures);
    let poke_instructions: Vec<_> = instructions
        .iter()
        .copied()
        .filter(|ix| is_poke(ix))
        .collect();
    if poke_instructions.is_empty() {
        log::debug!("Found X Instruction without Poke opcode");
        return match bincode::serialize(tx) {
            Ok(bytes) => vec![bytes],
            Err(err) => {
                log::error!("Failed to serialize transaction: {err:?}");
                Vec::new()
            }
        };
    }

    log::debug!("Found X Instruction with Poke opcode");
    let signature = tx
        .signatures
        .first()
        .map(|sig| sig.to_string())
        .unwrap_or_else(|| "no-signature".to_string());
    let mut payloads = Vec::with_capacity(poke_instructions.len());
    for ix in poke_instructions {
        let signers: Vec<&Pubkey> = ix
            .accounts
            .iter()
            .filter_map(|&index| {
                let index = usize::from(index);
                if index < num_signers {
                    keys.get(index)
                } else {
                    None
                }
            })
            .collect();
        if signers.len() != 1 {
            log::error!("Poke instruction must have exactly 1 signer, skipping");
            continue;
        }
        let Some(&pda_index) = ix.accounts.get(POKE_PDA_ACCOUNT_POSITION) else {
            log::error!("Poke instruction is missing the PDA account, skipping");
            continue;
        };
        let Some(pda) = keys.get(usize::from(pda_index)) else {
            log::error!("Poke PDA index {pda_index} out of range, skipping");
            continue;
        };
        let Some(pda_data) = account_data(pda) else {
            log::error!("PDA account {pda} not found, skipping");
            continue;
        };
        // `data[2..]` is safe: `is_poke` requires bytes 0 and 1.
        let mut data = ix.data[2..].to_vec();
        data.extend_from_slice(&pda_data);
        let request = Request {
            op: Opcode::Poke as i32,
            pubkey: signers[0].to_bytes().to_vec(),
            data,
            signature: signature.clone(),
        };
        log::info!("Sending request to docks : {request:?}");
        match bincode::serialize(&request) {
            Ok(bytes) => payloads.push(bytes),
            Err(err) => log::error!("Failed to serialize request: {err:?}"),
        }
    }
    payloads
}

/// Decode the `sendTransaction` wire bytes. Agave 4.5 receives wincode,
/// including v1 transactions whose signatures sit at the end of the packet.
pub(crate) fn decode_versioned_transaction(
    wire_transaction: &[u8],
) -> Option<VersionedTransaction> {
    wincode::deserialize(wire_transaction).ok()
}

/// Decode wire bytes and build dock frames. `None` means the bytes are not a
/// `VersionedTransaction`.
#[cfg(test)]
pub(crate) fn dock_payloads_from_wire(
    wire_transaction: &[u8],
    loaded: Option<&LoadedAddresses>,
    account_data: impl FnMut(&Pubkey) -> Option<Vec<u8>>,
) -> Option<Vec<Vec<u8>>> {
    let tx = decode_versioned_transaction(wire_transaction)?;
    Some(dock_payloads(&tx, loaded, account_data))
}

/// v0 transactions may place the PDA in an address lookup table. Legacy and
/// v1 cannot. Lookup failures leave `None` so static keys are still tried.
pub(crate) fn load_addresses_for_dock(
    message: &VersionedMessage,
    load: impl FnOnce(&[solana_message::v0::MessageAddressTableLookup]) -> Option<LoadedAddresses>,
) -> Option<LoadedAddresses> {
    let lookups = message.address_table_lookups()?;
    if lookups.is_empty() {
        None
    } else {
        load(lookups)
    }
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        prost::Message,
        solana_hash::Hash,
        solana_message::{
            MessageHeader, VersionedMessage,
            compiled_instruction::CompiledInstruction,
            v0,
            v1::{self, TransactionConfig},
        },
        solana_signature::Signature,
        solana_transaction::versioned::{
            VersionedTransaction, sanitized::SanitizedVersionedTransaction,
        },
    };

    fn header(signers: u8) -> MessageHeader {
        MessageHeader {
            num_required_signatures: signers,
            num_readonly_signed_accounts: 0,
            num_readonly_unsigned_accounts: 1,
        }
    }

    fn signature_byte(byte: u8) -> Signature {
        Signature::from([byte; 64])
    }

    fn shield_ix(accounts: Vec<u8>, data: Vec<u8>) -> CompiledInstruction {
        CompiledInstruction {
            program_id_index: 3,
            accounts,
            data,
        }
    }

    /// `[signer, other, pda, shield]`.
    fn static_keys() -> (Pubkey, Pubkey, Pubkey, Vec<Pubkey>) {
        let signer = Pubkey::new_unique();
        let other = Pubkey::new_unique();
        let pda = Pubkey::new_unique();
        let keys = vec![signer, other, pda, shield_program_id()];
        (signer, other, pda, keys)
    }

    fn tx_with(message: VersionedMessage, signature: Signature) -> VersionedTransaction {
        VersionedTransaction {
            signatures: vec![signature],
            message,
        }
    }

    fn legacy_tx(data: Vec<u8>, accounts: Vec<u8>) -> (VersionedTransaction, Pubkey) {
        let (signer, _other, _pda, keys) = static_keys();
        let message = VersionedMessage::Legacy(solana_message::Message {
            header: header(1),
            account_keys: keys,
            recent_blockhash: Hash::new_unique(),
            instructions: vec![shield_ix(accounts, data)],
        });
        (tx_with(message, signature_byte(0x11)), signer)
    }

    fn v0_tx(data: Vec<u8>, accounts: Vec<u8>) -> (VersionedTransaction, Pubkey) {
        let (signer, _other, _pda, keys) = static_keys();
        let message = VersionedMessage::V0(v0::Message {
            header: header(1),
            account_keys: keys,
            recent_blockhash: Hash::new_unique(),
            instructions: vec![shield_ix(accounts, data)],
            address_table_lookups: vec![],
        });
        (tx_with(message, signature_byte(0x22)), signer)
    }

    fn v1_tx(data: Vec<u8>, accounts: Vec<u8>) -> (VersionedTransaction, Pubkey) {
        let (signer, _other, _pda, keys) = static_keys();
        let message = VersionedMessage::V1(v1::Message::new(
            header(1),
            TransactionConfig::empty(),
            Hash::new_unique(),
            keys,
            vec![shield_ix(accounts, data)],
        ));
        (tx_with(message, signature_byte(0x33)), signer)
    }

    fn pda_bytes(pda: &Pubkey) -> Option<Vec<u8>> {
        Some(vec![0xAA, 0xBB, pda.to_bytes()[0]])
    }

    /// bincode 1.3 default: little-endian, fixed-width lengths. This is what
    /// `bincode::deserialize::<Request>` in the dock consumes.
    fn manual_bincode_request(request: &Request) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&request.op.to_le_bytes());
        for bytes in [&request.pubkey[..], &request.data[..]] {
            out.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
            out.extend_from_slice(bytes);
        }
        let signature = request.signature.as_bytes();
        out.extend_from_slice(&(signature.len() as u64).to_le_bytes());
        out.extend_from_slice(signature);
        out
    }

    fn assert_poke_frame(bytes: &[u8], signer: &Pubkey, ix_tail: &[u8], pda: &Pubkey) {
        let request: Request =
            bincode::deserialize(bytes).expect("dock reads poke as bincode Request");
        assert_eq!(request.op, Opcode::Poke as i32);
        assert_eq!(request.op, i32::from(POKE_OPCODE));
        assert_eq!(request.pubkey, signer.to_bytes());
        let mut expected = ix_tail.to_vec();
        expected.extend(pda_bytes(pda).unwrap());
        assert_eq!(request.data, expected);
        assert_eq!(bytes, manual_bincode_request(&request).as_slice());
        assert_eq!(bytes, bincode::serialize(&request).unwrap().as_slice());
        let mut prost_bytes = Vec::new();
        request.encode(&mut prost_bytes).unwrap();
        assert_ne!(
            bytes, prost_bytes,
            "todock carries bincode, not a protobuf Request"
        );
        match bincode::deserialize::<VersionedTransaction>(bytes) {
            Err(_) => {}
            Ok(decoded) => assert!(
                SanitizedVersionedTransaction::try_new(decoded).is_err(),
                "poke frame must not also be a valid transaction; the dock tries that first"
            ),
        }
    }

    #[test]
    fn poke_opcode_matches_proto() {
        assert_eq!(Opcode::Poke as i32, i32::from(POKE_OPCODE));
    }

    #[test]
    fn legacy_v0_and_v1_poke_frames_match_v4_1_2_bincode() {
        let tail = [0x09, 0x09, 0x09];
        let data = {
            let mut data = vec![STORAGE_DISCRIMINATOR, POKE_OPCODE];
            data.extend_from_slice(&tail);
            data
        };
        let accounts = vec![0, 1, 2];
        for (tx, _signer) in [
            legacy_tx(data.clone(), accounts.clone()),
            v0_tx(data.clone(), accounts.clone()),
            v1_tx(data.clone(), accounts.clone()),
        ] {
            let pda = tx.message.static_account_keys()[2];
            let signer = tx.message.static_account_keys()[0];
            let wire = wincode::serialize(&tx).unwrap();
            let payloads = dock_payloads_from_wire(&wire, None, |key| {
                assert_eq!(key, &pda);
                pda_bytes(key)
            })
            .expect("wincode wire decodes for every supported version");
            assert_eq!(payloads.len(), 1);
            assert_poke_frame(&payloads[0], &signer, &tail, &pda);
            // The struct path and the wire path agree.
            assert_eq!(payloads, dock_payloads(&tx, None, |key| pda_bytes(key)));
        }
    }

    #[test]
    fn non_poke_legacy_and_v0_payload_is_the_wire_transaction() {
        let data = vec![STORAGE_DISCRIMINATOR, 2, 0x07];
        let accounts = vec![0, 1, 2];
        for tx in [
            legacy_tx(data.clone(), accounts.clone()).0,
            v0_tx(data.clone(), accounts.clone()).0,
        ] {
            let wire = wincode::serialize(&tx).unwrap();
            let bincode_bytes = bincode::serialize(&tx).unwrap();
            assert_eq!(
                wire, bincode_bytes,
                "legacy/v0 wincode bytes are the bincode bytes v4.1.2 sent"
            );
            let payloads = dock_payloads_from_wire(wire.as_slice(), None, |_| None).unwrap();
            assert_eq!(payloads, vec![bincode_bytes]);
            let roundtrip: VersionedTransaction = bincode::deserialize(&payloads[0]).unwrap();
            assert_eq!(roundtrip, tx);
        }
    }

    #[test]
    fn non_poke_v1_payload_is_bincode_not_the_signature_at_end_wire() {
        let mut data = vec![STORAGE_DISCRIMINATOR, 1];
        data.extend(std::iter::repeat_n(0x5A, 2000));
        let (tx, _signer) = v1_tx(data, vec![0, 1, 2]);
        let wire = wincode::serialize(&tx).unwrap();
        assert!(
            wire.len() > 1232,
            "v1 fixture must exceed the legacy packet cap, got {}",
            wire.len()
        );
        assert_eq!(&wire[wire.len() - 64..], &[0x33; 64]);
        let bincode_bytes = bincode::serialize(&tx).unwrap();
        assert_ne!(
            wire, bincode_bytes,
            "v1 serde/bincode is not the wire encoding"
        );
        assert_ne!(&bincode_bytes[bincode_bytes.len() - 64..], &[0x33; 64]);

        let payloads = dock_payloads_from_wire(&wire, None, |_| None).unwrap();
        assert_eq!(payloads, vec![bincode_bytes]);
        let roundtrip: VersionedTransaction = bincode::deserialize(&payloads[0]).unwrap();
        assert_eq!(roundtrip.signatures, tx.signatures);
        assert_eq!(roundtrip.message, tx.message);
        // Feeding the dock the raw v1 wire would not survive its bincode decode.
        assert!(bincode::deserialize::<VersionedTransaction>(&wire).is_err());
    }

    #[test]
    fn v0_poke_resolves_pda_loaded_from_an_address_lookup_table() {
        let signer = Pubkey::new_unique();
        let other = Pubkey::new_unique();
        let pda = Pubkey::new_unique();
        let tx = VersionedTransaction {
            signatures: vec![signature_byte(0x44)],
            message: VersionedMessage::V0(v0::Message {
                header: header(1),
                account_keys: vec![signer, shield_program_id()],
                recent_blockhash: Hash::new_unique(),
                instructions: vec![CompiledInstruction {
                    program_id_index: 1,
                    // 0 = signer, 2 = loaded `other`, 3 = loaded `pda`.
                    accounts: vec![0, 2, 3],
                    data: vec![STORAGE_DISCRIMINATOR, POKE_OPCODE, 0x01],
                }],
                address_table_lookups: vec![v0::MessageAddressTableLookup {
                    account_key: Pubkey::new_unique(),
                    writable_indexes: vec![0, 1],
                    readonly_indexes: vec![],
                }],
            }),
        };
        let loaded = LoadedAddresses {
            writable: vec![other, pda],
            readonly: vec![],
        };
        let payloads = dock_payloads(&tx, Some(&loaded), |key| {
            assert_eq!(key, &pda);
            pda_bytes(key)
        });
        assert_eq!(payloads.len(), 1);
        assert_poke_frame(&payloads[0], &signer, &[0x01], &pda);
    }

    #[test]
    fn malformed_poke_does_not_panic_or_fall_back_to_the_raw_transaction() {
        // Missing PDA account position.
        let (tx, _) = legacy_tx(vec![STORAGE_DISCRIMINATOR, POKE_OPCODE], vec![0, 1]);
        assert!(dock_payloads(&tx, None, |_| Some(vec![1])).is_empty());

        // PDA index does not exist on a legacy, v0, or v1 message.
        for tx in [
            legacy_tx(vec![STORAGE_DISCRIMINATOR, POKE_OPCODE, 1], vec![0, 1, 50]).0,
            v0_tx(vec![STORAGE_DISCRIMINATOR, POKE_OPCODE, 1], vec![0, 1, 50]).0,
            v1_tx(vec![STORAGE_DISCRIMINATOR, POKE_OPCODE, 1], vec![0, 1, 50]).0,
        ] {
            assert!(dock_payloads(&tx, None, |_| Some(vec![1])).is_empty());
        }

        // Two signers are rejected. A poke instruction also suppresses the
        // non-poke transaction frame, matching v4.1.2-upgrade.
        let two_signers = {
            let (_signer, _other, _pda, mut keys) = static_keys();
            keys.insert(1, Pubkey::new_unique());
            let message = VersionedMessage::Legacy(solana_message::Message {
                header: header(2),
                account_keys: keys,
                recent_blockhash: Hash::default(),
                instructions: vec![CompiledInstruction {
                    program_id_index: 4,
                    accounts: vec![0, 1, 3],
                    data: vec![STORAGE_DISCRIMINATOR, POKE_OPCODE],
                }],
            });
            tx_with(message, signature_byte(0x55))
        };
        assert!(dock_payloads(&two_signers, None, |_| Some(vec![1])).is_empty());

        let (no_signer, _) = legacy_tx(vec![STORAGE_DISCRIMINATOR, POKE_OPCODE], vec![1, 2, 2]);
        assert!(dock_payloads(&no_signer, None, |_| Some(vec![1])).is_empty());

        // A missing PDA account is not a panic and does not send the transaction.
        let (tx, _) = v1_tx(vec![STORAGE_DISCRIMINATOR, POKE_OPCODE, 7], vec![0, 1, 2]);
        assert!(dock_payloads(&tx, None, |_| None).is_empty());
    }

    #[test]
    fn transactions_that_do_not_call_the_shield_program_are_not_forwarded() {
        let (mut tx, _) = legacy_tx(vec![0, 4, 1], vec![0, 1, 2]);
        if let VersionedMessage::Legacy(message) = &mut tx.message {
            message.instructions[0].program_id_index = 0;
        }
        assert!(dock_payloads(&tx, None, |_| Some(vec![1])).is_empty());

        let (mut tx, _) = v1_tx(vec![0, 4, 1], vec![0, 1, 2]);
        if let VersionedMessage::V1(message) = &mut tx.message {
            message.account_keys[3] = Pubkey::new_unique();
        }
        assert!(dock_payloads(&tx, None, |_| Some(vec![1])).is_empty());
    }

    #[test]
    fn wire_that_is_not_a_transaction_is_rejected() {
        assert!(dock_payloads_from_wire(&[0xFF; 8], None, |_| None).is_none());
    }

    #[test]
    fn only_v0_messages_ask_for_address_lookups() {
        let (legacy, _) = legacy_tx(vec![0, 2], vec![0]);
        let (v0, _) = v0_tx(vec![0, 2], vec![0]);
        let (v1, _) = v1_tx(vec![0, 2], vec![0]);
        assert!(
            load_addresses_for_dock(&legacy.message, |_| Some(LoadedAddresses::default()))
                .is_none()
        );
        assert!(
            load_addresses_for_dock(&v1.message, |_| Some(LoadedAddresses::default())).is_none()
        );
        assert!(
            load_addresses_for_dock(&v0.message, |_| Some(LoadedAddresses::default())).is_none()
        );

        if let VersionedMessage::V0(message) = &v0.message {
            let mut with_lookup = message.clone();
            with_lookup
                .address_table_lookups
                .push(v0::MessageAddressTableLookup {
                    account_key: Pubkey::new_unique(),
                    writable_indexes: vec![0],
                    readonly_indexes: vec![],
                });
            let versioned = VersionedMessage::V0(with_lookup);
            let loaded = load_addresses_for_dock(&versioned, |lookups| {
                assert_eq!(lookups.len(), 1);
                Some(LoadedAddresses {
                    writable: vec![Pubkey::new_unique()],
                    readonly: vec![],
                })
            });
            assert_eq!(loaded.unwrap().writable.len(), 1);
        }
    }
}
