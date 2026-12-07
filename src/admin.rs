//! Admin: config init/update and admin handover. None of these touch vault funds.

use crate::{e, err, state::*, util::*, MAX_FEE_BPS, MAX_TIMELOCK_SECS, MIN_TIMELOCK_SECS};
use pinocchio::{cpi::Seed, error::ProgramError, AccountView, Address, ProgramResult};

/// Serialized config params (105 B), same for init and update.
pub const PARAMS_LEN: usize = 105;

fn write_params(d: &mut [u8], p: &[u8]) -> ProgramResult {
    if p.len() != PARAMS_LEN {
        return Err(ProgramError::InvalidInstructionData);
    }
    let fee_wallet = rd_32(p, 0);
    let qeys_mint = rd_32(p, 32);
    let holder = rd_u64(p, 64);
    let pro = rd_u64(p, 72);
    let fees = [rd_u16(p, 80), rd_u16(p, 82), rd_u16(p, 84)];
    let default_tier = p[86];
    let paused = p[87];
    let trade_mode = p[88];
    let timelock = rd_i64(p, 89);
    let cap = rd_u64(p, 97);

    if fees.iter().any(|f| *f > MAX_FEE_BPS) {
        return Err(e(err::FEE_TOO_HIGH));
    }
    if !(MIN_TIMELOCK_SECS..=MAX_TIMELOCK_SECS).contains(&timelock) {
        return Err(e(err::TIMELOCK_RANGE));
    }
    if fee_wallet == ZERO32 || default_tier > 2 || paused > 1 || trade_mode > 2 || pro < holder {
        return Err(e(err::BAD_CONFIG));
    }
    if qeys_mint != ZERO32 && holder == 0 {
        return Err(e(err::BAD_CONFIG));
    }
    d[config::PAUSED] = paused;
    d[config::DEFAULT_TIER] = default_tier;
    d[config::TRADE_MODE] = trade_mode;
    wr_32(d, config::FEE_WALLET, &fee_wallet);
    wr_32(d, config::QEYS_MINT, &qeys_mint);
    wr_u64(d, config::HOLDER_THRESHOLD, holder);
    wr_u64(d, config::PRO_THRESHOLD, pro);
    for (i, f) in fees.iter().enumerate() {
        d[config::FEE_BPS + 2 * i..config::FEE_BPS + 2 * i + 2].copy_from_slice(&f.to_le_bytes());
    }
    wr_i64(d, config::TIMELOCK, timelock);
    wr_u64(d, config::SOL_TVL_CAP, cap);
    Ok(())
}

fn emit_config(config: &AccountView, p: &[u8]) {
    let mut ev = Ev::new(ev::CONFIG_UPDATED, config.address());
    ev.b(p).emit();
}

/// accounts: [upgrade_authority (s,w), config (w), program_data, system_program]
/// data: [admin 32][params 105]
/// Only the program's upgrade authority can create the config (no front-running the admin seat).
pub fn init_config(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let [authority, mut cfg, program_data, _system, ..] = *accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    require_signer(&authority)?;
    if data.len() != 32 + PARAMS_LEN {
        return Err(ProgramError::InvalidInstructionData);
    }
    let loader = Address::new_from_array(LOADER_V3);
    expect_pda(&program_data, &[program_id.as_ref()], &loader)?;
    {
        if !program_data.owned_by(&loader) {
            return Err(e(err::NOT_UPGRADE_AUTHORITY));
        }
        let pd = program_data.try_borrow()?;
        // UpgradeableLoaderState::ProgramData { slot: u64, upgrade_authority: Option<Pubkey> }
        if pd.len() < 45 || pd[0..4] != [3, 0, 0, 0] || pd[12] != 1 || &pd[13..45] != authority.address().as_ref() {
            return Err(e(err::NOT_UPGRADE_AUTHORITY));
        }
    }
    let bump = expect_pda(&cfg, &[SEED_CONFIG], program_id)?;
    let b = [bump];
    create_pda(&authority, &cfg, config::LEN, program_id, &[Seed::from(SEED_CONFIG), Seed::from(&b)])?;
    {
        let mut d = cfg.try_borrow_mut()?;
        d[config::TAG] = TAG_CONFIG;
        d[config::BUMP] = bump;
        wr_32(&mut d, config::ADMIN, &data[0..32]);
        write_params(&mut d, &data[32..])?;
    }
    let _ = &mut cfg;
    emit_config(&cfg, &data[32..]);
    Ok(())
}

fn check_admin(program_id: &Address, admin: &AccountView, cfg: &AccountView) -> ProgramResult {
    require_signer(admin)?;
    check_config(program_id, cfg)?;
    if &cfg.try_borrow()?[config::ADMIN..config::ADMIN + 32] != admin.address().as_ref() {
        return Err(e(err::NOT_ADMIN));
    }
    Ok(())
}

/// accounts: [admin (s), config (w)]   data: [params 105]
pub fn update_config(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let [admin, mut cfg, ..] = *accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    check_admin(program_id, &admin, &cfg)?;
    write_params(&mut cfg.try_borrow_mut()?, data)?;
    emit_config(&cfg, data);
    Ok(())
}

/// accounts: [admin (s), new_admin (s), config (w)] — both must sign, so a typo can't brick admin.
pub fn set_admin(program_id: &Address, accounts: &mut [AccountView], _data: &[u8]) -> ProgramResult {
    let [admin, new_admin, mut cfg, ..] = *accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    check_admin(program_id, &admin, &cfg)?;
    require_signer(&new_admin)?;
    wr_32(&mut cfg.try_borrow_mut()?, config::ADMIN, new_admin.address().as_ref());
    Ok(())
}

/// accounts: [admin (s), config (w)]   data: [attestor 32] (zero = off: only Qey-approved swaps)
/// The attestor signs Trade price quotes; it cannot move funds (swap output always lands in the vault).
pub fn set_attestor(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let [admin, mut cfg, ..] = *accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    check_admin(program_id, &admin, &cfg)?;
    if data.len() != 32 {
        return Err(ProgramError::InvalidInstructionData);
    }
    wr_32(&mut cfg.try_borrow_mut()?, config::ATTESTOR, data);
    let _ = &mut cfg;
    Ev::new(ev::ATTESTOR_SET, cfg.address()).b(data).emit();
    Ok(())
}
