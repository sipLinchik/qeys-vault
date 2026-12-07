//! Shared helpers: PDAs, account checks, Falcon verify, token CPI, fees, events.

use crate::{e, err, state::*, DOMAIN, MAX_FEE_BPS};
use pinocchio::{
    cpi::{invoke_signed, Seed, Signer},
    error::ProgramError,
    instruction::{InstructionAccount, InstructionView},
    sysvars::{clock::Clock, rent::Rent, Sysvar},
    AccountView, Address, ProgramResult,
};
use solana_falcon512::{Falcon512PreparedPubkey, Falcon512Signature, FALCON_512_SIGNATURE_LEN};

pub const SIG_LEN: usize = FALCON_512_SIGNATURE_LEN;

// TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA
pub const TOKEN_PROGRAM: [u8; 32] = [
    6, 221, 246, 225, 215, 101, 161, 147, 217, 203, 225, 70, 206, 235, 121, 172, 28, 180, 133, 237,
    95, 91, 55, 145, 58, 140, 245, 133, 126, 255, 0, 169,
];
// TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb
pub const TOKEN_2022_PROGRAM: [u8; 32] = [
    6, 221, 246, 225, 238, 117, 143, 222, 24, 66, 93, 188, 228, 108, 205, 218, 182, 26, 252, 77,
    131, 185, 13, 39, 254, 189, 249, 40, 216, 161, 139, 252,
];
// BPFLoaderUpgradeab1e11111111111111111111111
pub const LOADER_V3: [u8; 32] = [
    2, 168, 246, 145, 78, 136, 161, 176, 226, 16, 21, 62, 247, 99, 174, 43, 0, 194, 185, 61, 22,
    193, 36, 210, 192, 83, 122, 16, 4, 128, 0, 0,
];

pub const ZERO32: [u8; 32] = [0u8; 32];

// ---------------------------------------------------------------- syscalls

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    #[cfg(target_os = "solana")]
    unsafe {
        let slices: [&[u8]; 1] = [data];
        solana_define_syscall::definitions::sol_sha256(
            slices.as_ptr() as *const u8,
            1,
            out.as_mut_ptr(),
        );
    }
    #[cfg(not(target_os = "solana"))]
    {
        let _ = data;
    }
    out
}

/// Emits an event as `Program data: <base64>` (sol_log_data). Layout: docs/PROGRAM.md.
pub fn emit(ev: &[u8]) {
    #[cfg(target_os = "solana")]
    unsafe {
        let slices: [&[u8]; 1] = [ev];
        solana_define_syscall::definitions::sol_log_data(slices.as_ptr() as *const u8, 1);
    }
    #[cfg(not(target_os = "solana"))]
    {
        let _ = ev;
    }
}

/// Small fixed-capacity event builder.
pub struct Ev {
    buf: [u8; 192],
    len: usize,
}
impl Ev {
    pub fn new(tag: u8, subject: &Address) -> Self {
        let mut ev = Ev { buf: [0u8; 192], len: 0 };
        ev.u8(tag).b(subject.as_ref());
        ev
    }
    pub fn u8(&mut self, v: u8) -> &mut Self {
        self.buf[self.len] = v;
        self.len += 1;
        self
    }
    pub fn u64(&mut self, v: u64) -> &mut Self {
        self.b(&v.to_le_bytes())
    }
    pub fn i64(&mut self, v: i64) -> &mut Self {
        self.b(&v.to_le_bytes())
    }
    pub fn b(&mut self, v: &[u8]) -> &mut Self {
        self.buf[self.len..self.len + v.len()].copy_from_slice(v);
        self.len += v.len();
        self
    }
    pub fn emit(&self) {
        emit(&self.buf[..self.len]);
    }
}

pub mod ev {
    pub const VAULT_CREATED: u8 = 1;
    pub const QEY_REGISTERED: u8 = 2;
    pub const DEPOSIT: u8 = 3;
    pub const WITHDRAW: u8 = 4;
    pub const WITHDRAW_REJECTED: u8 = 5;
    pub const RECOVERY_REQUESTED: u8 = 6;
    pub const RECOVERY_CANCELLED: u8 = 7;
    pub const QEY_ROTATED: u8 = 8;
    pub const CONFIG_UPDATED: u8 = 9;
    pub const QEY_STAGED: u8 = 10;
    pub const ROTATE_REJECTED: u8 = 11;
    pub const SWAP: u8 = 12;
    pub const TRADE_LIMITS: u8 = 13;
    pub const SWAP_APPROVED: u8 = 14;
    pub const ATTESTOR_SET: u8 = 15;
}

pub fn now() -> Result<i64, ProgramError> {
    Ok(Clock::get()?.unix_timestamp)
}

// ---------------------------------------------------------------- accounts

pub fn require_signer(a: &AccountView) -> ProgramResult {
    if a.is_signer() {
        Ok(())
    } else {
        Err(ProgramError::MissingRequiredSignature)
    }
}

pub fn require_writable(a: &AccountView) -> ProgramResult {
    if a.is_writable() {
        Ok(())
    } else {
        Err(ProgramError::InvalidAccountData)
    }
}

/// Checks an account of our program by owner, exact length and tag.
pub fn check_typed(program_id: &Address, a: &AccountView, len: usize, tag: u8) -> ProgramResult {
    if !a.owned_by(program_id) || a.data_len() != len {
        return Err(ProgramError::InvalidAccountOwner);
    }
    if a.try_borrow()?[0] != tag {
        return Err(ProgramError::InvalidAccountData);
    }
    Ok(())
}

pub fn check_config(program_id: &Address, config: &AccountView) -> ProgramResult {
    check_typed(program_id, config, config::LEN, TAG_CONFIG)
}

/// Checks the vault belongs to `owner`. Returns (bump, key_state).
pub fn check_vault(program_id: &Address, v: &AccountView, owner: &Address) -> Result<(u8, u8), ProgramError> {
    check_typed(program_id, v, vault::LEN, TAG_VAULT)?;
    let d = v.try_borrow()?;
    if &d[vault::OWNER..vault::OWNER + 32] != owner.as_ref() {
        return Err(e(err::WRONG_OWNER));
    }
    Ok((d[vault::BUMP], d[vault::KEY_STATE]))
}

pub fn check_active_vault(program_id: &Address, v: &AccountView, owner: &Address) -> Result<u8, ProgramError> {
    let (bump, state) = check_vault(program_id, v, owner)?;
    if state != vault::KEY_ACTIVE {
        return Err(e(err::VAULT_NOT_ACTIVE));
    }
    Ok(bump)
}

/// Finds the canonical PDA and checks the passed account matches it.
pub fn expect_pda(a: &AccountView, seeds: &[&[u8]], program_id: &Address) -> Result<u8, ProgramError> {
    #[cfg(target_os = "solana")]
    {
        let (addr, bump) = Address::find_program_address(seeds, program_id);
        if a.address() != &addr {
            return Err(ProgramError::InvalidSeeds);
        }
        Ok(bump)
    }
    #[cfg(not(target_os = "solana"))]
    {
        let _ = (a, seeds, program_id);
        Err(ProgramError::InvalidSeeds)
    }
}

/// Creates a PDA owned by this program. Works even if someone pre-funded the address
/// (CreateAccount would fail on non-zero lamports — a cheap griefing vector).
pub fn create_pda(
    payer: &AccountView,
    target: &AccountView,
    space: usize,
    program_id: &Address,
    seeds: &[Seed],
) -> ProgramResult {
    let rent = Rent::get()?.try_minimum_balance(space)?;
    let signer = [Signer::from(seeds)];
    if target.lamports() == 0 {
        pinocchio_system::instructions::CreateAccount {
            from: payer,
            to: target,
            lamports: rent,
            space: space as u64,
            owner: program_id,
        }
        .invoke_signed(&signer)
    } else {
        if !target.is_data_empty() || !target.owned_by(&Address::new_from_array(ZERO32)) {
            return Err(ProgramError::AccountAlreadyInitialized);
        }
        let need = rent.saturating_sub(target.lamports());
        if need > 0 {
            pinocchio_system::instructions::Transfer { from: payer, to: target, lamports: need }.invoke()?;
        }
        pinocchio_system::instructions::Allocate { account: target, space: space as u64 }.invoke_signed(&signer)?;
        pinocchio_system::instructions::Assign { account: target, owner: program_id }.invoke_signed(&signer)
    }
}

/// Closes a program-owned account, sending its lamports to `dest`.
pub fn close_to(a: &mut AccountView, dest: &mut AccountView) -> ProgramResult {
    let l = dest.lamports().checked_add(a.lamports()).ok_or(ProgramError::ArithmeticOverflow)?;
    dest.set_lamports(l);
    a.set_lamports(0);
    a.close()
}

// ---------------------------------------------------------------- Falcon

/// Canonical 152 B message: DOMAIN ‖ program ‖ vault ‖ op ‖ subject(32) ‖ amount ‖ target(32) ‖ nonce.
/// subject = mint (zero for SOL) or new key hash; target = recipient wallet or vault.
pub fn message(
    program_id: &Address,
    vault: &Address,
    op: u8,
    subject: &[u8; 32],
    amount: u64,
    target: &[u8; 32],
    nonce: u64,
) -> [u8; 152] {
    let mut m = [0u8; 152];
    m[0..7].copy_from_slice(DOMAIN);
    m[7..39].copy_from_slice(program_id.as_ref());
    m[39..71].copy_from_slice(vault.as_ref());
    m[71] = op;
    m[72..104].copy_from_slice(subject);
    m[104..112].copy_from_slice(&amount.to_le_bytes());
    m[112..144].copy_from_slice(target);
    m[144..152].copy_from_slice(&nonce.to_le_bytes());
    m
}

/// False on malformed signature as well as on a failed check.
#[inline(never)]
pub fn falcon_ok(prepared_pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    if sig.len() != SIG_LEN {
        return false;
    }
    let Ok(sig) = Falcon512Signature::try_from_slice(sig) else { return false };
    let Ok(pk) = Falcon512PreparedPubkey::<false>::try_from_slice(prepared_pk) else { return false };
    sig.verify_with_prepared(msg, pk)
}

// ---------------------------------------------------------------- tokens

pub fn is_token_program(a: &Address) -> bool {
    a.as_ref() == &TOKEN_PROGRAM || a.as_ref() == &TOKEN_2022_PROGRAM
}

/// (mint, authority, amount) of an SPL Token / Token-2022 account.
pub fn token_info(a: &AccountView) -> Option<([u8; 32], [u8; 32], u64)> {
    if !is_token_program(a.owner()) || a.data_len() < 165 {
        return None;
    }
    let d = a.try_borrow().ok()?;
    if d[108] == 0 {
        return None; // uninitialized
    }
    Some((rd_32(&d, 0), rd_32(&d, 32), rd_u64(&d, 64)))
}

/// Token account with given mint whose authority is `authority`; returns its balance.
pub fn expect_token(a: &AccountView, mint: &Address, authority: &[u8; 32]) -> Result<u64, ProgramError> {
    match token_info(a) {
        Some((m, auth, amt)) if &m == mint.as_ref() && &auth == authority => Ok(amt),
        _ => Err(e(err::BAD_TOKEN_ACCOUNT)),
    }
}

#[allow(clippy::too_many_arguments)]
pub fn transfer_checked(
    token_program: &AccountView,
    from: &AccountView,
    mint: &AccountView,
    to: &AccountView,
    authority: &AccountView,
    amount: u64,
    decimals: u8,
    signer_seeds: &[Seed],
) -> ProgramResult {
    if !is_token_program(token_program.address()) || mint.owner() != token_program.address() {
        return Err(ProgramError::IncorrectProgramId);
    }
    let mut data = [0u8; 10];
    data[0] = 12; // TransferChecked (same in Token and Token-2022)
    data[1..9].copy_from_slice(&amount.to_le_bytes());
    data[9] = decimals;
    let metas = [
        InstructionAccount::writable(from.address()),
        InstructionAccount::readonly(mint.address()),
        InstructionAccount::writable(to.address()),
        InstructionAccount::readonly_signer(authority.address()),
    ];
    let ix = InstructionView { program_id: token_program.address(), data: &data, accounts: &metas };
    if signer_seeds.is_empty() {
        invoke_signed(&ix, &[from, mint, to, authority], &[])
    } else {
        invoke_signed(&ix, &[from, mint, to, authority], &[Signer::from(signer_seeds)])
    }
}

// ---------------------------------------------------------------- fees & tiers

/// Fee in bps for this withdrawal, never above MAX_FEE_BPS.
/// Tier: beta (no $Qeys mint set) -> default tier; otherwise by the raw $Qeys balance of
/// `tier_acct` (token account owned by the wallet or the vault). Missing/foreign -> Free.
pub fn fee_bps(cfg: &[u8], tier_acct: Option<&AccountView>, owner: &Address, vault: &Address) -> u16 {
    let qmint = rd_32(cfg, config::QEYS_MINT);
    let tier = if qmint == ZERO32 {
        cfg[config::DEFAULT_TIER].min(2)
    } else {
        let bal = tier_acct
            .and_then(token_info)
            .filter(|(m, auth, _)| m == &qmint && (auth == owner.as_ref() || auth == vault.as_ref()))
            .map(|(_, _, amt)| amt)
            .unwrap_or(0);
        if bal >= rd_u64(cfg, config::PRO_THRESHOLD) {
            2
        } else if bal >= rd_u64(cfg, config::HOLDER_THRESHOLD) {
            1
        } else {
            0
        }
    };
    rd_u16(cfg, config::FEE_BPS + 2 * tier as usize).min(MAX_FEE_BPS)
}

pub fn fee_of(amount: u64, bps: u16) -> u64 {
    ((amount as u128 * bps.min(MAX_FEE_BPS) as u128) / 10_000) as u64
}
