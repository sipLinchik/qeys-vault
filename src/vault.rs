//! Vault: create + bind Qey, prove it (Registry number), deposit, withdraw with wallet + Qey.

use crate::{e, err, op, state::*, util::*, MAX_DEPOSIT_TOKENS};
use pinocchio::{
    cpi::Seed,
    error::ProgramError,
    sysvars::{rent::Rent, Sysvar},
    AccountView, Address, ProgramResult,
};
use solana_falcon512::{Falcon512Pubkey, FALCON_512_PUBKEY_LEN};

/// Parses a 897 B wire key and returns its prepared (NTT) form + sha256.
pub fn prepare_key(data: &[u8]) -> Result<([u8; PREPARED_PK_LEN], [u8; 32]), ProgramError> {
    let pk: &[u8; FALCON_512_PUBKEY_LEN] = data.try_into().map_err(|_| ProgramError::InvalidInstructionData)?;
    let prepared = Falcon512Pubkey::<false>::from_ref(pk).try_prepare_pubkey()?;
    let mut out = [0u8; PREPARED_PK_LEN];
    out.copy_from_slice(prepared.as_bytes());
    Ok((out, sha256(pk)))
}

/// accounts: [owner (s,w), vault (w), system_program]   data: [wire pk 897]
/// Creates the vault with a staged key, or replaces a staged (not yet proven) key.
pub fn init_vault(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let [owner, mut v, _system, ..] = *accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    require_signer(&owner)?;
    let bump = expect_pda(&v, &[SEED_VAULT, owner.address().as_ref()], program_id)?;
    let (prepared, pk_hash) = prepare_key(data)?;
    if v.owned_by(program_id) {
        let (_, state) = check_vault(program_id, &v, owner.address())?;
        if state != vault::KEY_STAGED {
            return Err(e(err::VAULT_ACTIVE));
        }
    } else {
        let b = [bump];
        let seeds = [Seed::from(SEED_VAULT), Seed::from(owner.address().as_ref()), Seed::from(&b)];
        create_pda(&owner, &v, vault::LEN, program_id, &seeds)?;
    }
    let t = now()?;
    {
        let mut d = v.try_borrow_mut()?;
        d[vault::TAG] = TAG_VAULT;
        d[vault::BUMP] = bump;
        d[vault::KEY_STATE] = vault::KEY_STAGED;
        wr_32(&mut d, vault::OWNER, owner.address().as_ref());
        wr_i64(&mut d, vault::CREATED_AT, t);
        wr_32(&mut d, vault::PK_HASH, &pk_hash);
        d[vault::PK..vault::PK + PREPARED_PK_LEN].copy_from_slice(&prepared);
    }
    let _ = &mut v;
    Ev::new(ev::VAULT_CREATED, v.address()).b(owner.address().as_ref()).b(&pk_hash).emit();
    Ok(())
}

/// accounts: [owner (s), vault (w), config (w)]   data: [sig 666]
/// Proof of possession: the staged key signs PROVE(subject = pk hash, target = owner).
/// Activates the vault and assigns the Registry number.
pub fn confirm_qey(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let [owner, mut v, mut cfg, ..] = *accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    require_signer(&owner)?;
    let (_, state) = check_vault(program_id, &v, owner.address())?;
    if state != vault::KEY_STAGED {
        return Err(e(err::VAULT_ACTIVE));
    }
    check_config(program_id, &cfg)?;
    let va = *v.address();
    let mut d = v.try_borrow_mut()?;
    let pk_hash = rd_32(&d, vault::PK_HASH);
    let msg = message(program_id, &va, op::PROVE, &pk_hash, 0, &rd_32(owner.address().as_ref(), 0), rd_u64(&d, vault::NONCE));
    if !falcon_ok(&d[vault::PK..vault::PK + PREPARED_PK_LEN], &msg, data) {
        return Err(e(err::BAD_QEY_SIG));
    }
    let mut c = cfg.try_borrow_mut()?;
    let idx = rd_u64(&c, config::REGISTRY_COUNT).checked_add(1).ok_or(ProgramError::ArithmeticOverflow)?;
    wr_u64(&mut c, config::REGISTRY_COUNT, idx);
    wr_u64(&mut d, vault::REGISTRY_INDEX, idx);
    d[vault::KEY_STATE] = vault::KEY_ACTIVE;
    drop(c);
    drop(d);
    let _ = (&mut v, &mut cfg);
    Ev::new(ev::QEY_REGISTERED, v.address()).b(owner.address().as_ref()).u64(idx).b(&pk_hash).emit();
    Ok(())
}

/// accounts: [owner (s,w), vault (w), config (w), system_program,
///            then per token leg: owner_token (w), vault_token (w), mint, token_program]
/// data: [lamports u64][n u8][amount u64 × n]
/// Several assets in one instruction = one wallet signature.
pub fn deposit(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    if accounts.len() < 4 || data.len() < 9 {
        return Err(ProgramError::NotEnoughAccountKeys);
    }
    let (head, legs) = accounts.split_at(4);
    let [owner, v, mut cfg, _system] = *head else { unreachable!() };
    require_signer(&owner)?;
    check_active_vault(program_id, &v, owner.address())?;
    check_config(program_id, &cfg)?;
    let lamports = rd_u64(data, 0);
    let n = data[8] as usize;
    if n > MAX_DEPOSIT_TOKENS || data.len() != 9 + 8 * n || legs.len() < 4 * n || (lamports == 0 && n == 0) {
        return Err(ProgramError::InvalidInstructionData);
    }
    {
        let mut c = cfg.try_borrow_mut()?;
        if c[config::PAUSED] != 0 {
            return Err(e(err::PAUSED));
        }
        if lamports > 0 {
            let tvl = rd_u64(&c, config::SOL_TVL).checked_add(lamports).ok_or(ProgramError::ArithmeticOverflow)?;
            if tvl > rd_u64(&c, config::SOL_TVL_CAP) {
                return Err(e(err::TVL_CAP));
            }
            wr_u64(&mut c, config::SOL_TVL, tvl);
        }
    }
    let _ = &mut cfg;
    if lamports > 0 {
        pinocchio_system::instructions::Transfer { from: &owner, to: &v, lamports }.invoke()?;
        Ev::new(ev::DEPOSIT, v.address()).b(&ZERO32).u64(lamports).emit();
    }
    let vault_key = rd_32(v.address().as_ref(), 0);
    for i in 0..n {
        let [from, to, mint, tp] = [legs[4 * i], legs[4 * i + 1], legs[4 * i + 2], legs[4 * i + 3]];
        let amount = rd_u64(data, 9 + 8 * i);
        if amount == 0 {
            return Err(ProgramError::InvalidInstructionData);
        }
        let before = expect_token(&to, mint.address(), &vault_key)?;
        transfer_checked(&tp, &from, &mint, &to, &owner, amount, mint_decimals(&mint)?, &[])?;
        let received = expect_token(&to, mint.address(), &vault_key)?.saturating_sub(before);
        Ev::new(ev::DEPOSIT, v.address()).b(mint.address().as_ref()).u64(received).emit();
    }
    Ok(())
}

/// Pays `amount` lamports out of the vault: (amount - fee) to recipient, fee to fee wallet.
pub fn pay_out_sol(
    v: &mut AccountView,
    cfg: &mut AccountView,
    recipient: &mut AccountView,
    fee_wallet: &mut AccountView,
    amount: u64,
    bps: u16,
) -> Result<u64, ProgramError> {
    {
        let mut c = cfg.try_borrow_mut()?;
        if &c[config::FEE_WALLET..config::FEE_WALLET + 32] != fee_wallet.address().as_ref() {
            return Err(e(err::BAD_FEE_ACCOUNT));
        }
        let tvl = rd_u64(&c, config::SOL_TVL).saturating_sub(amount);
        wr_u64(&mut c, config::SOL_TVL, tvl);
    }
    let reserve = Rent::get()?.try_minimum_balance(vault::LEN)?;
    if amount == 0 || v.lamports().saturating_sub(reserve) < amount {
        return Err(e(err::INSUFFICIENT));
    }
    let fee = fee_of(amount, bps);
    v.set_lamports(v.lamports() - amount);
    recipient.set_lamports(recipient.lamports().checked_add(amount - fee).ok_or(ProgramError::ArithmeticOverflow)?);
    fee_wallet.set_lamports(fee_wallet.lamports().checked_add(fee).ok_or(ProgramError::ArithmeticOverflow)?);
    Ok(fee)
}

/// Token accounts used by a token payout.
pub struct TokenLegs {
    pub vault_ta: AccountView,
    pub recipient_ta: AccountView,
    pub mint: AccountView,
    pub token_program: AccountView,
    pub fee_ta: AccountView,
}

/// Pays tokens out of the vault's token account, signed by the vault PDA.
pub fn pay_out_token(
    v: &AccountView,
    owner: &Address,
    bump: u8,
    fee_wallet: &[u8; 32],
    t: &TokenLegs,
    amount: u64,
    bps: u16,
) -> Result<u64, ProgramError> {
    let vault_key = rd_32(v.address().as_ref(), 0);
    let bal = expect_token(&t.vault_ta, t.mint.address(), &vault_key)?;
    if amount == 0 || bal < amount {
        return Err(e(err::INSUFFICIENT));
    }
    let decimals = mint_decimals(&t.mint)?;
    let fee = fee_of(amount, bps);
    let b = [bump];
    let seeds = [Seed::from(SEED_VAULT), Seed::from(owner.as_ref()), Seed::from(&b)];
    transfer_checked(&t.token_program, &t.vault_ta, &t.mint, &t.recipient_ta, v, amount - fee, decimals, &seeds)?;
    if fee > 0 {
        if expect_token(&t.fee_ta, t.mint.address(), fee_wallet).is_err() {
            return Err(e(err::BAD_FEE_ACCOUNT));
        }
        transfer_checked(&t.token_program, &t.vault_ta, &t.mint, &t.fee_ta, v, fee, decimals, &seeds)?;
    }
    Ok(fee)
}

/// Decimals from the mint account (Token / Token-2022 base layout, offset 44).
pub fn mint_decimals(mint: &AccountView) -> Result<u8, ProgramError> {
    if !is_token_program(mint.owner()) || mint.data_len() < 82 {
        return Err(e(err::BAD_TOKEN_ACCOUNT));
    }
    Ok(mint.try_borrow()?[44])
}

pub fn emit_withdraw(v: &Address, mint: &[u8; 32], amount: u64, fee: u64, recipient: &[u8; 32], via: u8, nonce: u64) {
    Ev::new(ev::WITHDRAW, v).b(mint).u64(amount).u64(fee).b(recipient).u8(via).u64(nonce).emit();
}

/// accounts SOL:   [owner (s), vault (w), config (w), recipient (w), fee_wallet (w), tier?]
/// accounts token: [owner (s), vault (w), config (w), vault_token (w), recipient_token (w), mint,
///                  token_program, fee_token (w), tier?]
/// data: [op u8 (1 SOL | 2 token)][amount u64][sig 666]
/// Qey signs WITHDRAW_*(subject = mint or zero, amount, target = recipient wallet, nonce).
/// A bad Qey signature does NOT fail the tx: the attempt is recorded on-chain
/// (vault + global counters, WITHDRAW_REJECTED event) and no funds move.
pub fn withdraw(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    if data.len() != 9 + SIG_LEN {
        return Err(ProgramError::InvalidInstructionData);
    }
    let op = data[0];
    let amount = rd_u64(data, 1);
    let sig = &data[9..];
    let (need, tier_idx) = match op {
        op::WITHDRAW_SOL => (5, 5),
        op::WITHDRAW_TOKEN => (8, 8),
        _ => return Err(ProgramError::InvalidInstructionData),
    };
    if accounts.len() < need {
        return Err(ProgramError::NotEnoughAccountKeys);
    }
    let owner = accounts[0];
    let mut v = accounts[1];
    let mut cfg = accounts[2];
    require_signer(&owner)?;
    let bump = check_active_vault(program_id, &v, owner.address())?;
    check_config(program_id, &cfg)?;

    let (mint, recipient) = if op == op::WITHDRAW_SOL {
        (ZERO32, rd_32(accounts[3].address().as_ref(), 0))
    } else {
        let mint = accounts[5];
        match token_info(&accounts[4]) {
            Some((m, auth, _)) if &m == mint.address().as_ref() => (m, auth),
            _ => return Err(e(err::BAD_TOKEN_ACCOUNT)),
        }
    };

    let nonce = {
        let va = *v.address();
        let mut d = v.try_borrow_mut()?;
        let nonce = rd_u64(&d, vault::NONCE);
        let msg = message(program_id, &va, op, &mint, amount, &recipient, nonce);
        if !falcon_ok(&d[vault::PK..vault::PK + PREPARED_PK_LEN], &msg, sig) {
            let attempts = rd_u64(&d, vault::REJECTED).saturating_add(1);
            wr_u64(&mut d, vault::REJECTED, attempts);
            drop(d);
            let mut c = cfg.try_borrow_mut()?;
            let total = rd_u64(&c, config::DRAIN_BLOCKED).saturating_add(1);
            wr_u64(&mut c, config::DRAIN_BLOCKED, total);
            drop(c);
            Ev::new(ev::WITHDRAW_REJECTED, v.address()).u8(op).b(&mint).u64(amount).b(&recipient).u64(attempts).emit();
            return Ok(());
        }
        wr_u64(&mut d, vault::NONCE, nonce + 1);
        nonce
    };

    let bps = fee_bps(&cfg.try_borrow()?, accounts.get(tier_idx), owner.address(), v.address());
    let fee = if op == op::WITHDRAW_SOL {
        let mut recipient_acc = accounts[3];
        let mut fee_acc = accounts[4];
        pay_out_sol(&mut v, &mut cfg, &mut recipient_acc, &mut fee_acc, amount, bps)?
    } else {
        let fee_wallet = rd_32(&cfg.try_borrow()?, config::FEE_WALLET);
        let legs = TokenLegs {
            vault_ta: accounts[3],
            recipient_ta: accounts[4],
            mint: accounts[5],
            token_program: accounts[6],
            fee_ta: accounts[7],
        };
        pay_out_token(&v, owner.address(), bump, &fee_wallet, &legs, amount, bps)?
    };
    emit_withdraw(v.address(), &mint, amount, fee, &recipient, 0, nonce);
    Ok(())
}
