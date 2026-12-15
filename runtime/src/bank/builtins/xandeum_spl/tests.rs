use {
    super::{ids, NATIVE_MINTS, SPL_PROGRAMS},
    crate::bank::{
        test_utils::goto_end_of_slot,
        tests::{create_genesis_config, new_bank_from_parent_with_bank_forks},
        Bank,
    },
    agave_feature_set::{self as feature_set, FeatureSet},
    solana_account::{AccountSharedData, ReadableAccount},
    solana_epoch_schedule::EpochSchedule,
    solana_feature_gate_interface::{self as feature, Feature},
    solana_instruction::{AccountMeta, Instruction},
    solana_keypair::Keypair,
    solana_loader_v3_interface::{get_program_data_address, state::UpgradeableLoaderState},
    solana_native_token::LAMPORTS_PER_SOL,
    solana_pubkey::Pubkey,
    solana_sdk_ids::{bpf_loader_upgradeable, system_program},
    solana_signer::Signer,
    solana_transaction::Transaction,
    std::sync::Arc,
};

const SLOTS_PER_EPOCH: u64 = 32;
const FEATURE: Pubkey = feature_set::xandeum_install_spl_programs::id();

/// Mirrors the Xandeum Community Devnet: everything active except Alpenglow.
fn devnet_feature_set() -> FeatureSet {
    let mut fs = FeatureSet::all_enabled();
    fs.deactivate(&feature_set::alpenglow::id());
    fs
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Bank in epoch 2 whose first slot activated the feature. `pre` runs on
/// the root bank before anything happens (to plant squatters etc.).
fn activated_bank(
    pre: impl FnOnce(&Bank),
) -> (
    Arc<Bank>,
    Keypair,
    u64,
    Arc<std::sync::RwLock<crate::bank_forks::BankForks>>,
) {
    let (mut genesis_config, mint_keypair) = create_genesis_config(1_000_000 * LAMPORTS_PER_SOL);
    genesis_config.epoch_schedule = EpochSchedule::custom(SLOTS_PER_EPOCH, SLOTS_PER_EPOCH, false);
    let mut root_bank = Bank::new_for_tests(&genesis_config);
    let mut fs = devnet_feature_set();
    fs.deactivate(&FEATURE);
    root_bank.feature_set = Arc::new(fs);
    pre(&root_bank);

    let (bank, bank_forks) = root_bank.wrap_with_bank_forks_for_tests();
    let mut slot = SLOTS_PER_EPOCH + 1;
    let bank = new_bank_from_parent_with_bank_forks(&bank_forks, bank, &Pubkey::default(), slot);
    assert!(!bank.feature_set.is_active(&FEATURE));
    assert!(
        !bank
            .get_account(&ids::SPL_TOKEN)
            .is_some_and(|a| a.executable()),
        "installed before activation"
    );

    bank.store_account_and_update_capitalization(
        &FEATURE,
        &feature::create_account(&Feature::default(), 42),
    );
    goto_end_of_slot(bank.clone());
    slot += SLOTS_PER_EPOCH;
    let bank = new_bank_from_parent_with_bank_forks(&bank_forks, bank, &Pubkey::default(), slot);
    assert!(bank.feature_set.is_active(&FEATURE));
    (bank, mint_keypair, slot, bank_forks)
}

fn assert_rent_exempt(bank: &Bank, a: &AccountSharedData) {
    assert!(a.lamports() >= bank.get_minimum_balance_for_rent_exemption(a.data().len()));
}

fn assert_installed(bank: &Bank, programdata_slot: Option<u64>) {
    for p in SPL_PROGRAMS.iter() {
        let a = bank
            .get_account(&p.program_id)
            .unwrap_or_else(|| panic!("{} missing", p.name));
        assert_eq!(a.owner(), &p.loader, "{}", p.name);
        assert!(a.executable(), "{}", p.name);
        assert_rent_exempt(bank, &a);
        if p.loader == bpf_loader_upgradeable::ID {
            let pd_addr = get_program_data_address(&p.program_id);
            let state: UpgradeableLoaderState = bincode::deserialize(a.data()).unwrap();
            assert_eq!(
                state,
                UpgradeableLoaderState::Program {
                    programdata_address: pd_addr
                }
            );
            let pd = bank.get_account(&pd_addr).unwrap();
            assert_eq!(pd.owner(), &bpf_loader_upgradeable::ID);
            assert!(!pd.executable());
            assert_rent_exempt(bank, &pd);
            let meta = UpgradeableLoaderState::size_of_programdata_metadata();
            match bincode::deserialize(&pd.data()[..meta]).unwrap() {
                UpgradeableLoaderState::ProgramData {
                    slot,
                    upgrade_authority_address,
                } => {
                    if let Some(s) = programdata_slot {
                        assert_eq!(slot, s);
                    }
                    assert_eq!(
                        upgrade_authority_address,
                        Some(ids::TOKEN_2022_UPGRADE_AUTHORITY)
                    );
                }
                other => panic!("unexpected programdata state {other:?}"),
            }
            assert_eq!(&pd.data()[meta..], p.elf);
        } else {
            assert_eq!(a.data(), p.elf, "{}", p.name);
        }
    }
    for (mint, owner) in NATIVE_MINTS.iter() {
        let a = bank.get_account(mint).unwrap();
        assert_eq!(a.owner(), owner);
        assert!(!a.executable());
        assert_rent_exempt(bank, &a);
        let m = spl_generic_token::generic_token::Mint::unpack(a.data(), owner)
            .expect("native mint must deserialize");
        assert_eq!(m.decimals, 9);
        assert_eq!(m.supply, 0);
    }
    assert_eq!(
        bank.capitalization(),
        bank.calculate_capitalization_for_tests()
    );
}

#[test]
fn test_feature_registered() {
    assert!(feature_set::FEATURE_NAMES.contains_key(&FEATURE));
}

#[test]
fn test_embedded_elf_hashes() {
    for p in SPL_PROGRAMS.iter() {
        let h = solana_sha256_hasher::hash(p.elf);
        assert_eq!(hex(h.as_ref()), p.sha256, "{}", p.name);
    }
}

#[test]
fn test_install_on_activation() {
    let (bank, _, slot, _forks) = activated_bank(|_| {});
    assert_installed(&bank, Some(slot));
}

fn create_mint_ixs(
    payer: &Pubkey,
    mint: &Pubkey,
    token_program: &Pubkey,
    bank: &Bank,
) -> Vec<Instruction> {
    let mut data = vec![20u8, 9]; // InitializeMint2, decimals
    data.extend_from_slice(payer.as_ref()); // mint authority
    data.push(0); // no freeze authority
    vec![
        solana_system_interface::instruction::create_account(
            payer,
            mint,
            bank.get_minimum_balance_for_rent_exemption(82),
            82,
            token_program,
        ),
        Instruction::new_with_bytes(*token_program, &data, vec![AccountMeta::new(*mint, false)]),
    ]
}

fn create_ata_ix(
    payer: &Pubkey,
    wallet: &Pubkey,
    mint: &Pubkey,
    token_program: &Pubkey,
) -> Instruction {
    let (ata, _) = Pubkey::find_program_address(
        &[wallet.as_ref(), token_program.as_ref(), mint.as_ref()],
        &ids::SPL_ASSOCIATED_TOKEN_ACCOUNT,
    );
    Instruction::new_with_bytes(
        ids::SPL_ASSOCIATED_TOKEN_ACCOUNT,
        &[1], // CreateIdempotent
        vec![
            AccountMeta::new(*payer, true),
            AccountMeta::new(ata, false),
            AccountMeta::new_readonly(*wallet, false),
            AccountMeta::new_readonly(*mint, false),
            AccountMeta::new_readonly(system_program::ID, false),
            AccountMeta::new_readonly(*token_program, false),
        ],
    )
}

#[test]
fn test_installed_programs_execute() {
    let (bank, payer, _, forks) = activated_bank(|_| {});
    goto_end_of_slot(bank.clone());
    let next = bank.slot() + 1;
    let bank = new_bank_from_parent_with_bank_forks(&forks, bank, &Pubkey::default(), next);

    let send = |ixs: Vec<Instruction>, extra: &[&Keypair]| {
        let mut signers: Vec<&Keypair> = vec![&payer];
        signers.extend_from_slice(extra);
        let tx = Transaction::new_signed_with_payer(
            &ixs,
            Some(&payer.pubkey()),
            &signers,
            bank.last_blockhash(),
        );
        bank.process_transaction(&tx)
    };

    send(
        vec![Instruction::new_with_bytes(
            ids::SPL_MEMO_V3,
            b"hello xandeum",
            vec![],
        )],
        &[],
    )
    .expect("memo v3");
    send(
        vec![Instruction::new_with_bytes(
            ids::SPL_MEMO_V1,
            b"hello xandeum",
            vec![],
        )],
        &[],
    )
    .expect("memo v1");

    let wallet = Pubkey::new_unique();
    for token_program in [ids::SPL_TOKEN, ids::SPL_TOKEN_2022] {
        let mint = Keypair::new();
        send(
            create_mint_ixs(&payer.pubkey(), &mint.pubkey(), &token_program, &bank),
            &[&mint],
        )
        .unwrap_or_else(|e| panic!("initialize mint on {token_program}: {e:?}"));
        send(
            vec![create_ata_ix(
                &payer.pubkey(),
                &wallet,
                &mint.pubkey(),
                &token_program,
            )],
            &[],
        )
        .unwrap_or_else(|e| panic!("create ATA on {token_program}: {e:?}"));
    }
    // ATAs for the native mints exercise the installed mint accounts.
    for (mint, token_program) in NATIVE_MINTS.iter() {
        send(
            vec![create_ata_ix(&payer.pubkey(), &wallet, mint, token_program)],
            &[],
        )
        .unwrap_or_else(|e| panic!("create native ATA for {mint}: {e:?}"));
    }
}

#[test]
fn test_conflict_aborts_without_writes() {
    let squatted = AccountSharedData::from(solana_account::Account {
        lamports: LAMPORTS_PER_SOL,
        data: vec![1, 2, 3],
        owner: Pubkey::new_unique(),
        executable: false,
        rent_epoch: 0,
    });
    let s2 = squatted.clone();
    let (bank, _, _, _forks) = activated_bank(move |b| {
        b.store_account_and_update_capitalization(&ids::SPL_MEMO_V3, &s2);
    });
    assert_eq!(bank.get_account(&ids::SPL_MEMO_V3).unwrap(), squatted);
    for p in SPL_PROGRAMS
        .iter()
        .filter(|p| p.program_id != ids::SPL_MEMO_V3)
    {
        assert!(
            bank.get_account(&p.program_id).is_none(),
            "{} written despite conflict",
            p.name
        );
    }
    assert!(bank.get_account(&ids::NATIVE_MINT_2022).is_none());
    assert_eq!(
        bank.capitalization(),
        bank.calculate_capitalization_for_tests()
    );
}

#[test]
fn test_lamport_squatters_absorbed() {
    let small = AccountSharedData::new(5, 0, &system_program::ID);
    let big = AccountSharedData::new(10 * LAMPORTS_PER_SOL, 0, &system_program::ID);
    let pd = get_program_data_address(&ids::SPL_TOKEN_2022);
    let (bank, _, slot, _forks) = activated_bank(|b| {
        b.store_account_and_update_capitalization(&ids::SPL_TOKEN, &small);
        b.store_account_and_update_capitalization(&pd, &small);
        b.store_account_and_update_capitalization(&ids::NATIVE_MINT_2022, &big);
    });
    assert_installed(&bank, Some(slot));
    let token = bank.get_account(&ids::SPL_TOKEN).unwrap();
    assert_eq!(
        token.lamports(),
        bank.get_minimum_balance_for_rent_exemption(token.data().len())
    );
    assert_eq!(
        bank.get_account(&ids::NATIVE_MINT_2022).unwrap().lamports(),
        10 * LAMPORTS_PER_SOL
    );
}

#[test]
fn test_install_is_idempotent() {
    let (genesis_config, _) = create_genesis_config(1_000_000 * LAMPORTS_PER_SOL);
    let mut bank = Bank::new_for_tests(&genesis_config);
    bank.feature_set = Arc::new(devnet_feature_set());
    bank.install_xandeum_spl_programs().unwrap();
    assert_installed(&bank, None);
    let before: Vec<_> = SPL_PROGRAMS
        .iter()
        .map(|p| p.program_id)
        .chain(std::iter::once(get_program_data_address(
            &ids::SPL_TOKEN_2022,
        )))
        .chain(NATIVE_MINTS.iter().map(|(m, _)| *m))
        .map(|k| (k, bank.get_account(&k)))
        .collect();
    let cap = bank.capitalization();
    bank.install_xandeum_spl_programs().unwrap();
    for (k, a) in before {
        assert_eq!(bank.get_account(&k), a, "{k} changed on second install");
    }
    assert_eq!(bank.capitalization(), cap);
}
