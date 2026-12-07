//! Qeys Vault — per-user vault on Solana.
//!
//! Money leaves a vault only with two signatures (owner wallet + Falcon-512 "Qey") or after a
//! recovery timelock that the owner can cancel. The admin tunes fees (hard cap 1%), TVL cap,
//! deposit pause and timelock within compiled bounds, and has no path to user funds.
//! Full spec: docs/PROGRAM.md.
#![cfg_attr(target_os = "solana", no_std)]

use pinocchio::{error::ProgramError, AccountView, Address, ProgramResult};

pub mod admin;
pub mod recovery;
pub mod state;
pub mod trade;
pub mod util;
pub mod vault;

#[cfg(target_os = "solana")]
mod entry {
    pinocchio::program_entrypoint!(super::process, 64);
    pinocchio::no_allocator!();
    pinocchio::nostd_panic_handler!();
}

/// Domain separator of every message a Qey signs; per cluster (same program id + vault PDA + nonce on both, SECURITY.md §9).
pub const DOMAIN: &[u8; 7] = if cfg!(feature = "devnet") { b"qeys:v1" } else { b"qeys:m1" };

/// Hard cap of the withdrawal fee: 1% (100 bps). Cannot be raised without a program upgrade.
pub const MAX_FEE_BPS: u16 = 100;
/// Default recovery timelock (48 h); the actual value lives in Config.
pub const DEFAULT_TIMELOCK_SECS: i64 = 48 * 3600;
/// Admin may move the timelock only inside these bounds.
#[cfg(not(feature = "devnet"))]
pub const MIN_TIMELOCK_SECS: i64 = 24 * 3600;
#[cfg(feature = "devnet")]
pub const MIN_TIMELOCK_SECS: i64 = 60;
pub const MAX_TIMELOCK_SECS: i64 = 14 * 24 * 3600;
/// Max token legs in one deposit instruction.
pub const MAX_DEPOSIT_TOKENS: usize = 8;

/// Ops inside the signed message.
pub mod op {
    pub const WITHDRAW_SOL: u8 = 1;
    pub const WITHDRAW_TOKEN: u8 = 2;
    pub const PROVE: u8 = 3;
    pub const ROTATE: u8 = 4;
    pub const CANCEL_RECOVERY: u8 = 5;
    pub const APPROVE_SWAP: u8 = 6;
    pub const TRADE_LIMITS: u8 = 7;
}

/// Instruction tags (first byte of instruction data).
pub mod ix {
    pub const INIT_CONFIG: u8 = 0;
    pub const UPDATE_CONFIG: u8 = 1;
    pub const SET_ADMIN: u8 = 2;
    pub const SET_ATTESTOR: u8 = 3;
    pub const INIT_VAULT: u8 = 10;
    pub const CONFIRM_QEY: u8 = 11;
    pub const DEPOSIT: u8 = 12;
    pub const WITHDRAW: u8 = 13;
    pub const STAGE_QEY: u8 = 20;
    pub const PROVE_QEY: u8 = 21;
    pub const ROTATE_QEY: u8 = 22;
    pub const CLOSE_PENDING: u8 = 23;
    pub const REQUEST_RECOVERY: u8 = 30;
    pub const CANCEL_RECOVERY: u8 = 31;
    pub const EXECUTE_RECOVERY: u8 = 32;
    pub const SWAP: u8 = 40;
    pub const APPROVE_SWAP: u8 = 41;
    pub const SET_TRADE_LIMITS: u8 = 42;
    pub const CLOSE_SWAP_APPROVAL: u8 = 43;
}

/// Custom error codes (`custom program error: 0x..`).
pub mod err {
    pub const BAD_QEY_SIG: u32 = 0x51;
    pub const PAUSED: u32 = 0x61;
    pub const TVL_CAP: u32 = 0x62;
    pub const FEE_TOO_HIGH: u32 = 0x63;
    pub const TIMELOCK_RANGE: u32 = 0x64;
    pub const NOT_ADMIN: u32 = 0x65;
    pub const VAULT_NOT_ACTIVE: u32 = 0x66;
    pub const VAULT_ACTIVE: u32 = 0x67;
    pub const RECOVERY_PENDING: u32 = 0x68;
    pub const NO_RECOVERY: u32 = 0x69;
    pub const TIMELOCK_NOT_EXPIRED: u32 = 0x6a;
    pub const POP_MISSING: u32 = 0x6b;
    pub const BAD_TOKEN_ACCOUNT: u32 = 0x6c;
    pub const BAD_FEE_ACCOUNT: u32 = 0x6d;
    pub const INSUFFICIENT: u32 = 0x6e;
    pub const WRONG_OWNER: u32 = 0x6f;
    pub const KEY_MISMATCH: u32 = 0x70;
    pub const BAD_CONFIG: u32 = 0x71;
    pub const NOT_UPGRADE_AUTHORITY: u32 = 0x72;
    pub const SWAP_SLIPPAGE: u32 = 0x52;
    pub const TRADE_OFF: u32 = 0x73;
    pub const TRADE_LIMIT: u32 = 0x74;
    pub const BAD_QUOTE: u32 = 0x75;
    pub const BAD_ROUTE: u32 = 0x76;
}

#[inline(always)]
pub fn e(code: u32) -> ProgramError {
    ProgramError::Custom(code)
}

pub fn process(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let (tag, rest) = data.split_first().ok_or(ProgramError::InvalidInstructionData)?;
    match *tag {
        ix::INIT_CONFIG => admin::init_config(program_id, accounts, rest),
        ix::UPDATE_CONFIG => admin::update_config(program_id, accounts, rest),
        ix::SET_ADMIN => admin::set_admin(program_id, accounts, rest),
        ix::SET_ATTESTOR => admin::set_attestor(program_id, accounts, rest),
        ix::INIT_VAULT => vault::init_vault(program_id, accounts, rest),
        ix::CONFIRM_QEY => vault::confirm_qey(program_id, accounts, rest),
        ix::DEPOSIT => vault::deposit(program_id, accounts, rest),
        ix::WITHDRAW => vault::withdraw(program_id, accounts, rest),
        ix::STAGE_QEY => recovery::stage_qey(program_id, accounts, rest),
        ix::PROVE_QEY => recovery::prove_qey(program_id, accounts, rest),
        ix::ROTATE_QEY => recovery::rotate_qey(program_id, accounts, rest),
        ix::CLOSE_PENDING => recovery::close_pending(program_id, accounts, rest),
        ix::REQUEST_RECOVERY => recovery::request_recovery(program_id, accounts, rest),
        ix::CANCEL_RECOVERY => recovery::cancel_recovery(program_id, accounts, rest),
        ix::EXECUTE_RECOVERY => recovery::execute_recovery(program_id, accounts, rest),
        ix::SWAP => trade::swap(program_id, accounts, rest),
        ix::APPROVE_SWAP => trade::approve_swap(program_id, accounts, rest),
        ix::SET_TRADE_LIMITS => trade::set_trade_limits(program_id, accounts, rest),
        ix::CLOSE_SWAP_APPROVAL => trade::close_swap_approval(program_id, accounts, rest),
        _ => Err(ProgramError::InvalidInstructionData),
    }
}
