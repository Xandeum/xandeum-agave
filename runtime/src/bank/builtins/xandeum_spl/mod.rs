//! Xandeum: install the standard SPL programs and native mints at their
//! canonical addresses when the `xandeum_install_spl_programs` feature activates.
//!
//! The Xandeum Community Devnet was created without the SPL programs in its
//! genesis. Rather than restarting the cluster with a new genesis, this
//! feature writes the programs (and both native mints) into the running
//! chain at the epoch boundary where the feature activates.
//!
//! The ELF bytes are embedded in the validator binary so every node writes
//! identical accounts; nothing has to be staged on-chain first.
//!
//! Safety rules (all deterministic, identical on every node):
//! * Nothing is written unless *every* target address is either empty, a
//!   plain system account that only holds lamports (those lamports are kept),
//!   or already holds exactly what we would write (then it is left alone).
//! * If any target holds anything else, the whole install is aborted and no
//!   account is touched.
//! * All ELFs are loaded and verified with the current execution environment
//!   (the same checks the program cache applies to existing on-chain
//!   programs) before any account is written. The stricter deployment-time
//!   ELF rules are not applied: spl-memo 1.0.0 and spl-token-2022 8.0.0 are
//!   canonical mainnet artifacts that fail them but execute fine.
//!
//! Embedded ELFs (from the solana-program GitHub releases, as fetched by
//! `fetch-spl.sh`, url pattern
//! https://github.com/solana-program/<name>/releases/download/program@v<version>/<file>):
//!
//! | program                     | file                                  | sha256 |
//! |-----------------------------|---------------------------------------|--------|
//! | token 3.5.0                 | spl-token-3.5.0.so                    | 18264f491c7e0ad056dd36f42f8de6d1fedf9f044d1f521e714b4dc6b61594b6 |
//! | token-2022 8.0.0            | spl-token-2022-8.0.0.so               | d32c6364ed5d2a0ad68a8f4b04baff9b24d2b7e60df1bcdd1894071d07d69de6 |
//! | associated-token-acct 1.1.2 | spl-associated-token-account-1.1.2.so | 9ba8d4dfec9ca6ba8480f7f4edcc1a90184271db44e238ea0f09bba47ad2d8a9 |
//! | memo 3.0.0                  | spl-memo-3.0.0.so                     | f520eaf096361abbb9639ea4dc3e5388a87b9330e121f476607b87c46ef67954 |
//! | memo 1.0.0                  | spl-memo-1.0.0.so                     | 9b097bd59cc2b02b0d78e8d1cdb2b5f92292b9507a4fd3c1b436c61c1931c63b |

use {
    crate::bank::Bank,
    solana_account::{AccountSharedData, ReadableAccount, WritableAccount},
    solana_instruction::error::InstructionError,
    solana_loader_v3_interface::{get_program_data_address, state::UpgradeableLoaderState},
    solana_pubkey::Pubkey,
    solana_sdk_ids::{bpf_loader, bpf_loader_deprecated, bpf_loader_upgradeable, system_program},
    std::sync::atomic::Ordering::Relaxed,
    thiserror::Error,
};

pub mod ids {
    use solana_pubkey::Pubkey;

    pub const SPL_TOKEN: Pubkey =
        Pubkey::from_str_const("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA");
    pub const SPL_TOKEN_2022: Pubkey =
        Pubkey::from_str_const("TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb");
    pub const SPL_ASSOCIATED_TOKEN_ACCOUNT: Pubkey =
        Pubkey::from_str_const("ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL");
    pub const SPL_MEMO_V3: Pubkey =
        Pubkey::from_str_const("MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr");
    pub const SPL_MEMO_V1: Pubkey =
        Pubkey::from_str_const("Memo1UhkJRfHyvLMcVucJwxXeuD728EqVDDwQDxFMNo");
    /// Wrapped SOL mint for SPL Token.
    pub const NATIVE_MINT: Pubkey =
        Pubkey::from_str_const("So11111111111111111111111111111111111111112");
    /// Wrapped SOL mint for Token-2022.
    pub const NATIVE_MINT_2022: Pubkey =
        Pubkey::from_str_const("9pan9bMn5HatX4EJdBwg9VgCa7Uz5HL8N1m5D3NdXejP");
    /// Upgrade authority of Token-2022 on the Xandeum devnet (key held by
    /// Xandeum). Only the public key is in the source tree.
    pub const TOKEN_2022_UPGRADE_AUTHORITY: Pubkey =
        Pubkey::from_str_const("BH64UL9WYHpZ2z3qn66feZMVGYevLjJnUEDKmEFXP8qe");
}

/// One SPL program to install.
#[allow(dead_code)] // name and sha256 are read by tests
pub struct SplProgram {
    pub name: &'static str,
    pub program_id: Pubkey,
    /// Owning loader: deprecated (v1), v2, or upgradeable (v3).
    pub loader: Pubkey,
    pub elf: &'static [u8],
    /// Hex sha256 of `elf`, pinned by a unit test.
    pub sha256: &'static str,
}

pub static SPL_PROGRAMS: [SplProgram; 5] = [
    SplProgram {
        name: "spl-token 3.5.0",
        program_id: ids::SPL_TOKEN,
        loader: bpf_loader::ID,
        elf: include_bytes!("elf/spl-token-3.5.0.so"),
        sha256: "18264f491c7e0ad056dd36f42f8de6d1fedf9f044d1f521e714b4dc6b61594b6",
    },
    SplProgram {
        name: "spl-token-2022 8.0.0",
        program_id: ids::SPL_TOKEN_2022,
        loader: bpf_loader_upgradeable::ID,
        elf: include_bytes!("elf/spl-token-2022-8.0.0.so"),
        sha256: "d32c6364ed5d2a0ad68a8f4b04baff9b24d2b7e60df1bcdd1894071d07d69de6",
    },
    SplProgram {
        name: "spl-associated-token-account 1.1.2",
        program_id: ids::SPL_ASSOCIATED_TOKEN_ACCOUNT,
        loader: bpf_loader::ID,
        elf: include_bytes!("elf/spl-associated-token-account-1.1.2.so"),
        sha256: "9ba8d4dfec9ca6ba8480f7f4edcc1a90184271db44e238ea0f09bba47ad2d8a9",
    },
    SplProgram {
        name: "spl-memo 3.0.0",
        program_id: ids::SPL_MEMO_V3,
        loader: bpf_loader::ID,
        elf: include_bytes!("elf/spl-memo-3.0.0.so"),
        sha256: "f520eaf096361abbb9639ea4dc3e5388a87b9330e121f476607b87c46ef67954",
    },
    SplProgram {
        name: "spl-memo 1.0.0",
        program_id: ids::SPL_MEMO_V1,
        loader: bpf_loader_deprecated::ID,
        elf: include_bytes!("elf/spl-memo-1.0.0.so"),
        sha256: "9b097bd59cc2b02b0d78e8d1cdb2b5f92292b9507a4fd3c1b436c61c1931c63b",
    },
];

/// (mint address, owning token program). Both use the canonical native-mint
/// state: no mint authority, supply 0, 9 decimals, initialized, no freeze
/// authority (82 bytes, identical for Token and Token-2022).
pub static NATIVE_MINTS: [(Pubkey, Pubkey); 2] = [
    (ids::NATIVE_MINT, ids::SPL_TOKEN),
    (ids::NATIVE_MINT_2022, ids::SPL_TOKEN_2022),
];

#[derive(Debug, Error)]
pub enum XandeumSplInstallError {
    #[error("account {0} is in use (owner {1}, {2} data bytes); refusing to overwrite")]
    AddressInUse(Pubkey, Pubkey, usize),
    #[error("ELF verification failed for {0}: {1:?}")]
    InvalidElf(Pubkey, InstructionError),
    #[error("bincode error: {0}")]
    Bincode(#[from] bincode::Error),
    #[error("arithmetic overflow")]
    ArithmeticOverflow,
}

/// What to do with one target address.
enum Target {
    /// Write the account. `existing_lamports` are kept (absorbed).
    Write { existing_lamports: u64 },
    /// Already holds what we would write; leave it.
    AlreadyInstalled,
}

/// A planned write.
struct Write {
    address: Pubkey,
    account: AccountSharedData,
    /// Lamports already at the address (kept, not re-minted).
    existing_lamports: u64,
}

/// A planned program-cache deployment, run after the accounts are stored.
struct Deploy {
    program_id: Pubkey,
    loader: Pubkey,
    account_size: usize,
    elf: &'static [u8],
}

impl Bank {
    fn xandeum_spl_classify(
        &self,
        address: &Pubkey,
        matches_expected: impl Fn(&AccountSharedData) -> bool,
    ) -> Result<Target, XandeumSplInstallError> {
        match self.get_account(address) {
            None => Ok(Target::Write {
                existing_lamports: 0,
            }),
            Some(account) if account.lamports() == 0 => Ok(Target::Write {
                existing_lamports: 0,
            }),
            Some(account) if matches_expected(&account) => Ok(Target::AlreadyInstalled),
            Some(account)
                if account.owner() == &system_program::ID
                    && account.data().is_empty()
                    && !account.executable() =>
            {
                Ok(Target::Write {
                    existing_lamports: account.lamports(),
                })
            }
            Some(account) => Err(XandeumSplInstallError::AddressInUse(
                *address,
                *account.owner(),
                account.data().len(),
            )),
        }
    }

    fn xandeum_spl_plan_write(
        &self,
        writes: &mut Vec<Write>,
        address: Pubkey,
        mut account: AccountSharedData,
        matches_expected: impl Fn(&AccountSharedData) -> bool,
    ) -> Result<bool, XandeumSplInstallError> {
        match self.xandeum_spl_classify(&address, matches_expected)? {
            Target::AlreadyInstalled => Ok(false),
            Target::Write { existing_lamports } => {
                account.set_lamports(account.lamports().max(existing_lamports));
                writes.push(Write {
                    address,
                    account,
                    existing_lamports,
                });
                Ok(true)
            }
        }
    }

    /// Install the SPL programs and native mints. Called once, from
    /// `apply_feature_activations`, in the first bank of the epoch in which
    /// `xandeum_install_spl_programs` activates. Idempotent: running it
    /// again on a bank where everything is installed changes nothing.
    pub(crate) fn install_xandeum_spl_programs(&mut self) -> Result<(), XandeumSplInstallError> {
        let mut writes: Vec<Write> = Vec::new();
        let mut deploys: Vec<Deploy> = Vec::new();

        // 1. Plan every write; any conflict aborts before anything changes.
        for program in SPL_PROGRAMS.iter() {
            if program.loader == bpf_loader_upgradeable::ID {
                let programdata_address = get_program_data_address(&program.program_id);

                let program_state = UpgradeableLoaderState::Program {
                    programdata_address,
                };
                let mut program_account = AccountSharedData::new_data(
                    self.get_minimum_balance_for_rent_exemption(
                        UpgradeableLoaderState::size_of_program(),
                    ),
                    &program_state,
                    &bpf_loader_upgradeable::ID,
                )?;
                program_account.set_executable(true);
                let expected_program_data = program_account.data().to_vec();

                let metadata_size = UpgradeableLoaderState::size_of_programdata_metadata();
                let space = metadata_size.saturating_add(program.elf.len());
                let mut programdata_account = AccountSharedData::new_data_with_space(
                    self.get_minimum_balance_for_rent_exemption(space),
                    &UpgradeableLoaderState::ProgramData {
                        slot: self.slot,
                        upgrade_authority_address: Some(ids::TOKEN_2022_UPGRADE_AUTHORITY),
                    },
                    space,
                    &bpf_loader_upgradeable::ID,
                )?;
                programdata_account.data_as_mut_slice()[metadata_size..]
                    .copy_from_slice(program.elf);

                let program_new = self.xandeum_spl_plan_write(
                    &mut writes,
                    program.program_id,
                    program_account,
                    |a| {
                        a.owner() == &bpf_loader_upgradeable::ID
                            && a.executable()
                            && a.data() == expected_program_data.as_slice()
                    },
                )?;
                let elf = program.elf;
                let programdata_new = self.xandeum_spl_plan_write(
                    &mut writes,
                    programdata_address,
                    programdata_account,
                    |a| {
                        a.owner() == &bpf_loader_upgradeable::ID
                            && a.data().len() == space
                            && &a.data()[metadata_size..] == elf
                    },
                )?;
                if program_new || programdata_new {
                    deploys.push(Deploy {
                        program_id: program.program_id,
                        loader: bpf_loader_upgradeable::ID,
                        account_size: space,
                        elf: program.elf,
                    });
                }
            } else {
                let account = AccountSharedData::from(solana_account::Account {
                    lamports: self.get_minimum_balance_for_rent_exemption(program.elf.len()),
                    data: program.elf.to_vec(),
                    owner: program.loader,
                    executable: true,
                    rent_epoch: 0,
                });
                let (loader, elf) = (program.loader, program.elf);
                if self.xandeum_spl_plan_write(&mut writes, program.program_id, account, |a| {
                    a.owner() == &loader && a.executable() && a.data() == elf
                })? {
                    deploys.push(Deploy {
                        program_id: program.program_id,
                        loader: program.loader,
                        account_size: program.elf.len(),
                        elf: program.elf,
                    });
                }
            }
        }

        let mint_data = &spl_generic_token::token::native_mint::ACCOUNT_DATA;
        for (mint, owner) in NATIVE_MINTS.iter() {
            let account = AccountSharedData::from(solana_account::Account {
                lamports: self.get_minimum_balance_for_rent_exemption(mint_data.len()),
                data: mint_data.to_vec(),
                owner: *owner,
                executable: false,
                rent_epoch: 0,
            });
            self.xandeum_spl_plan_write(&mut writes, *mint, account, |a| {
                a.owner() == owner && a.data() == mint_data.as_slice()
            })?;
        }

        // 2. Verify every ELF against the current environment without
        //    touching the global program cache.
        for d in deploys.iter() {
            self.directly_invoke_loader_deploy(
                &d.program_id,
                &d.loader,
                d.account_size,
                d.elf,
                false,
                false,
            )
            .map_err(|e| XandeumSplInstallError::InvalidElf(d.program_id, e))?;
        }

        // 3. Store the accounts. Lamports beyond what was already at an
        //    address are newly created, so capitalization grows by that.
        let mut minted: u64 = 0;
        let mut new_data_size: usize = 0;
        for w in writes.iter() {
            minted = minted
                .checked_add(w.account.lamports().saturating_sub(w.existing_lamports))
                .ok_or(XandeumSplInstallError::ArithmeticOverflow)?;
            new_data_size = new_data_size
                .checked_add(w.account.data().len())
                .ok_or(XandeumSplInstallError::ArithmeticOverflow)?;
            self.store_account(&w.address, &w.account);
        }
        self.capitalization.fetch_add(minted, Relaxed);
        // Every written address was empty of data before.
        self.calculate_and_update_accounts_data_size_delta_off_chain(0, new_data_size);

        // 4. Make the new programs visible in the program cache.
        for d in deploys.iter() {
            self.directly_invoke_loader_deploy(
                &d.program_id,
                &d.loader,
                d.account_size,
                d.elf,
                true,
                false,
            )
            .map_err(|e| XandeumSplInstallError::InvalidElf(d.program_id, e))?;
        }

        datapoint_info!(
            "xandeum_install_spl_programs",
            ("slot", self.slot, i64),
            ("accounts_written", writes.len(), i64),
            ("lamports_minted", minted, i64),
        );
        log::info!(
            "xandeum_install_spl_programs: wrote {} accounts ({} lamports, {} bytes) at slot {}",
            writes.len(),
            minted,
            new_data_size,
            self.slot
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests;
