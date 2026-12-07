//! Qey rotation (old Qey or timelock) and timelocked recovery withdrawals, with cancel.

use crate::{
    e, err, op,
    state::*,
    util::*,
    vault::{emit_withdraw, pay_out_sol, pay_out_token, prepare_key, TokenLegs},
};
use pinocchio::{
    cpi::Seed,
    error::ProgramError,
    sysvars::{rent::Rent, Sysvar},
    AccountView, Address, ProgramResult,
};

fn check_pending(program_id: &Address, p: &AccountView, v: &Address) -> Result<(bool, [u8; 32]), ProgramError> {
    check_typed(program_id, p, pending::LEN, TAG_PENDING)?;
    let d = p.try_borrow()?;
    if &d[pending::VAULT..pending::VAULT + 32] != v.as_ref() {
        return Err(ProgramError::InvalidAccountData);
    }
    Ok((d[pending::PROVEN] == 1, rd_32(&d, pending::PK_HASH)))
}

fn check_recovery(program_id: &Address, r: &AccountView, v: &Address) -> ProgramResult {
    if !r.owned_by(program_id) {
        return Err(e(err::NO_RECOVERY));
    }
    check_typed(program_id, r, recovery::LEN, TAG_RECOVERY)?;
    if &r.try_borrow()?[recovery::VAULT..recovery::VAULT + 32] != v.as_ref() {
        return Err(e(err::NO_RECOVERY));
    }
    Ok(())
}

/// Moves the pending key into the vault, bumps nonce (old-key signatures die), closes pending.
fn install_pending(v: &mut AccountView, p: &mut AccountView, owner: &mut AccountView) -> Result<[u8; 32], ProgramError> {
    let hash;
    {
        let src = p.try_borrow()?;
        let mut d = v.try_borrow_mut()?;
        hash = rd_32(&src, pending::PK_HASH);
        d[vault::PK..vault::PK + PREPARED_PK_LEN].copy_from_slice(&src[pending::PK..pending::PK + PREPARED_PK_LEN]);
        wr_32(&mut d, vault::PK_HASH, &hash);
        let n = rd_u64(&d, vault::NONCE) + 1;
        wr_u64(&mut d, vault::NONCE, n);
    }
    close_to(p, owner)?;
    Ok(hash)
}

/// accounts: [owner (s,w), vault, pending (w), system_program]   data: [wire pk 897]
/// Stages a new Qey (wallet signature only). Needs proof (prove_qey) before rotation.
pub fn stage_qey(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let [owner, v, mut p, _system, ..] = *accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    require_signer(&owner)?;
    check_active_vault(program_id, &v, owner.address())?;
    let bump = expect_pda(&p, &[SEED_PENDING, v.address().as_ref()], program_id)?;
    let (prepared, pk_hash) = prepare_key(data)?;
    if p.owned_by(program_id) {
        check_pending(program_id, &p, v.address())?;
    } else {
        let b = [bump];
        let seeds = [Seed::from(SEED_PENDING), Seed::from(v.address().as_ref()), Seed::from(&b)];
        create_pda(&owner, &p, pending::LEN, program_id, &seeds)?;
    }
    {
        let mut d = p.try_borrow_mut()?;
        d[pending::TAG] = TAG_PENDING;
        d[pending::BUMP] = bump;
        d[pending::PROVEN] = 0;
        wr_32(&mut d, pending::VAULT, v.address().as_ref());
        wr_32(&mut d, pending::PK_HASH, &pk_hash);
        d[pending::PK..pending::PK + PREPARED_PK_LEN].copy_from_slice(&prepared);
    }
    let _ = &mut p;
    Ev::new(ev::QEY_STAGED, v.address()).b(&pk_hash).emit();
    Ok(())
}

/// accounts: [owner (s), vault, pending (w)]   data: [sig 666 by the NEW key]
/// Proof of possession of the staged key: PROVE(subject = new pk hash, target = owner, vault nonce).
pub fn prove_qey(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let [owner, v, mut p, ..] = *accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    require_signer(&owner)?;
    check_active_vault(program_id, &v, owner.address())?;
    let (_, pk_hash) = check_pending(program_id, &p, v.address())?;
    let nonce = rd_u64(&v.try_borrow()?, vault::NONCE);
    let msg = message(program_id, v.address(), op::PROVE, &pk_hash, 0, &rd_32(owner.address().as_ref(), 0), nonce);
    let mut d = p.try_borrow_mut()?;
    if !falcon_ok(&d[pending::PK..pending::PK + PREPARED_PK_LEN], &msg, data) {
        return Err(e(err::BAD_QEY_SIG));
    }
    d[pending::PROVEN] = 1;
    drop(d);
    let _ = &mut p;
    Ok(())
}

/// accounts: [owner (s,w), vault (w), pending (w), config (w)]   data: [sig 666 by the OLD key]
/// Instant rotation signed by the current Qey: ROTATE(subject = new pk hash, target = owner).
/// A bad signature is recorded like a rejected withdrawal (no state change otherwise).
pub fn rotate_qey(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let [mut owner, mut v, mut p, mut cfg, ..] = *accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    require_signer(&owner)?;
    check_active_vault(program_id, &v, owner.address())?;
    check_config(program_id, &cfg)?;
    let (proven, pk_hash) = check_pending(program_id, &p, v.address())?;
    if !proven {
        return Err(e(err::POP_MISSING));
    }
    {
        let va = *v.address();
        let mut d = v.try_borrow_mut()?;
        let nonce = rd_u64(&d, vault::NONCE);
        let owner_key = rd_32(owner.address().as_ref(), 0);
        let msg = message(program_id, &va, op::ROTATE, &pk_hash, 0, &owner_key, nonce);
        if !falcon_ok(&d[vault::PK..vault::PK + PREPARED_PK_LEN], &msg, data) {
            let attempts = rd_u64(&d, vault::REJECTED).saturating_add(1);
            wr_u64(&mut d, vault::REJECTED, attempts);
            drop(d);
            let mut c = cfg.try_borrow_mut()?;
            let total = rd_u64(&c, config::DRAIN_BLOCKED).saturating_add(1);
            wr_u64(&mut c, config::DRAIN_BLOCKED, total);
            drop(c);
            Ev::new(ev::ROTATE_REJECTED, v.address()).b(&pk_hash).u64(attempts).emit();
            return Ok(());
        }
    }
    let _ = &mut cfg;
    let hash = install_pending(&mut v, &mut p, &mut owner)?;
    Ev::new(ev::QEY_ROTATED, v.address()).b(&hash).u8(0).emit();
    Ok(())
}

/// accounts: [owner (s,w), vault, pending (w)] — drop a staged key, rent back to owner.
pub fn close_pending(program_id: &Address, accounts: &mut [AccountView], _data: &[u8]) -> ProgramResult {
    let [mut owner, v, mut p, ..] = *accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    require_signer(&owner)?;
    check_vault(program_id, &v, owner.address())?;
    check_pending(program_id, &p, v.address())?;
    close_to(&mut p, &mut owner)
}

/// accounts: [owner (s,w), vault, recovery (w), system_program, config, pending? (rotate only)]
/// data: [kind u8][mint 32][amount u64][recipient 32]
/// Wallet-only request; executable after config.timelock; cancellable by wallet or Qey.
/// amount = u64::MAX means "everything available at execution time".
pub fn request_recovery(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    if accounts.len() < 5 || data.len() != 1 + 32 + 8 + 32 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let [owner, v, mut r, _system, cfg] = [accounts[0], accounts[1], accounts[2], accounts[3], accounts[4]];
    require_signer(&owner)?;
    check_active_vault(program_id, &v, owner.address())?;
    check_config(program_id, &cfg)?;
    let kind = data[0];
    let mut mint = rd_32(data, 1);
    let mut amount = rd_u64(data, 33);
    let mut target = rd_32(data, 41);
    match kind {
        recovery::KIND_WITHDRAW_SOL if mint == ZERO32 && amount > 0 => {}
        recovery::KIND_WITHDRAW_TOKEN if mint != ZERO32 && amount > 0 => {}
        recovery::KIND_ROTATE => {
            let p = accounts.get(5).ok_or(ProgramError::NotEnoughAccountKeys)?;
            let (proven, pk_hash) = check_pending(program_id, p, v.address())?;
            if !proven {
                return Err(e(err::POP_MISSING));
            }
            mint = ZERO32;
            amount = 0;
            target = pk_hash;
        }
        _ => return Err(ProgramError::InvalidInstructionData),
    }
    if r.owned_by(program_id) {
        return Err(e(err::RECOVERY_PENDING));
    }
    let bump = expect_pda(&r, &[SEED_RECOVERY, v.address().as_ref()], program_id)?;
    let b = [bump];
    let seeds = [Seed::from(SEED_RECOVERY), Seed::from(v.address().as_ref()), Seed::from(&b)];
    create_pda(&owner, &r, recovery::LEN, program_id, &seeds)?;
    let t = now()?;
    let after = t.checked_add(rd_i64(&cfg.try_borrow()?, config::TIMELOCK)).ok_or(ProgramError::ArithmeticOverflow)?;
    {
        let mut d = r.try_borrow_mut()?;
        d[recovery::TAG] = TAG_RECOVERY;
        d[recovery::BUMP] = bump;
        d[recovery::KIND] = kind;
        wr_32(&mut d, recovery::VAULT, v.address().as_ref());
        wr_i64(&mut d, recovery::REQUESTED_AT, t);
        wr_i64(&mut d, recovery::EXECUTE_AFTER, after);
        wr_32(&mut d, recovery::MINT, &mint);
        wr_u64(&mut d, recovery::AMOUNT, amount);
        wr_32(&mut d, recovery::TARGET, &target);
    }
    let _ = &mut r;
    Ev::new(ev::RECOVERY_REQUESTED, v.address()).u8(kind).b(&mint).u64(amount).b(&target).i64(after).emit();
    Ok(())
}

/// accounts: [authority (s), vault (w), recovery (w), owner (w, rent destination)]
/// data: []          -> authority must be the vault owner (wallet cancel)
///       [sig 666]   -> Qey cancel: CANCEL_RECOVERY(subject = request target, amount, target = owner);
///                      any fee payer may submit it (works even if the wallet is compromised/empty).
pub fn cancel_recovery(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let [authority, mut v, mut r, mut owner, ..] = *accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    require_signer(&authority)?;
    check_vault(program_id, &v, owner.address())?;
    check_recovery(program_id, &r, v.address())?;
    let kind = r.try_borrow()?[recovery::KIND];
    let by = if data.is_empty() {
        if authority.address() != owner.address() {
            return Err(e(err::WRONG_OWNER));
        }
        0u8
    } else {
        let (subject, amount) = {
            let rd = r.try_borrow()?;
            (rd_32(&rd, recovery::TARGET), rd_u64(&rd, recovery::AMOUNT))
        };
        let va = *v.address();
        let mut d = v.try_borrow_mut()?;
        let nonce = rd_u64(&d, vault::NONCE);
        let owner_key = rd_32(owner.address().as_ref(), 0);
        let msg = message(program_id, &va, op::CANCEL_RECOVERY, &subject, amount, &owner_key, nonce);
        if !falcon_ok(&d[vault::PK..vault::PK + PREPARED_PK_LEN], &msg, data) {
            return Err(e(err::BAD_QEY_SIG));
        }
        wr_u64(&mut d, vault::NONCE, nonce + 1);
        1u8
    };
    let _ = &mut v;
    close_to(&mut r, &mut owner)?;
    Ev::new(ev::RECOVERY_CANCELLED, v.address()).u8(kind).u8(by).emit();
    Ok(())
}

/// accounts: [owner (s,w), vault (w), config (w), recovery (w), ...kind:
///   SOL:    recipient (w), fee_wallet (w), tier?
///   token:  vault_token (w), recipient_token (w), mint, token_program, fee_token (w), tier?
///   rotate: pending (w)]
pub fn execute_recovery(program_id: &Address, accounts: &mut [AccountView], _data: &[u8]) -> ProgramResult {
    if accounts.len() < 5 {
        return Err(ProgramError::NotEnoughAccountKeys);
    }
    let [mut owner, mut v, mut cfg, mut r] = [accounts[0], accounts[1], accounts[2], accounts[3]];
    require_signer(&owner)?;
    let bump = check_active_vault(program_id, &v, owner.address())?;
    check_config(program_id, &cfg)?;
    check_recovery(program_id, &r, v.address())?;
    let (kind, after, mint, mut amount, target) = {
        let d = r.try_borrow()?;
        (d[recovery::KIND], rd_i64(&d, recovery::EXECUTE_AFTER), rd_32(&d, recovery::MINT), rd_u64(&d, recovery::AMOUNT), rd_32(&d, recovery::TARGET))
    };
    if now()? < after {
        return Err(e(err::TIMELOCK_NOT_EXPIRED));
    }
    let nonce = rd_u64(&v.try_borrow()?, vault::NONCE);
    match kind {
        recovery::KIND_ROTATE => {
            let mut p = accounts[4];
            let (proven, pk_hash) = check_pending(program_id, &p, v.address())?;
            if !proven || pk_hash != target {
                return Err(e(err::KEY_MISMATCH));
            }
            let hash = install_pending(&mut v, &mut p, &mut owner)?;
            Ev::new(ev::QEY_ROTATED, v.address()).b(&hash).u8(1).emit();
        }
        recovery::KIND_WITHDRAW_SOL => {
            if accounts.len() < 6 {
                return Err(ProgramError::NotEnoughAccountKeys);
            }
            let [mut recipient, mut fee_acc] = [accounts[4], accounts[5]];
            if recipient.address().as_ref() != &target {
                return Err(ProgramError::InvalidArgument);
            }
            if amount == u64::MAX {
                let reserve = Rent::get()?.try_minimum_balance(vault::LEN)?;
                amount = v.lamports().saturating_sub(reserve);
            }
            let bps = fee_bps(&cfg.try_borrow()?, accounts.get(6), owner.address(), v.address());
            let fee = pay_out_sol(&mut v, &mut cfg, &mut recipient, &mut fee_acc, amount, bps)?;
            emit_withdraw(v.address(), &mint, amount, fee, &target, 1, nonce);
        }
        recovery::KIND_WITHDRAW_TOKEN => {
            if accounts.len() < 9 {
                return Err(ProgramError::NotEnoughAccountKeys);
            }
            let legs = TokenLegs {
                vault_ta: accounts[4],
                recipient_ta: accounts[5],
                mint: accounts[6],
                token_program: accounts[7],
                fee_ta: accounts[8],
            };
            if legs.mint.address().as_ref() != &mint {
                return Err(ProgramError::InvalidArgument);
            }
            match token_info(&legs.recipient_ta) {
                Some((m, auth, _)) if m == mint && auth == target => {}
                _ => return Err(e(err::BAD_TOKEN_ACCOUNT)),
            }
            if amount == u64::MAX {
                amount = expect_token(&legs.vault_ta, legs.mint.address(), &rd_32(v.address().as_ref(), 0))?;
            }
            let (bps, fee_wallet) = {
                let c = cfg.try_borrow()?;
                (fee_bps(&c, accounts.get(9), owner.address(), v.address()), rd_32(&c, config::FEE_WALLET))
            };
            let fee = pay_out_token(&v, owner.address(), bump, &fee_wallet, &legs, amount, bps)?;
            emit_withdraw(v.address(), &mint, amount, fee, &target, 1, nonce);
        }
        _ => return Err(ProgramError::InvalidAccountData),
    }
    close_to(&mut r, &mut owner)
}
