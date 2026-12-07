//! Qeys Trade (hidden update 1): swaps inside the vault through an aggregator CPI (Jupiter v6).
//!
//! The vault PDA signs the route as the token authority, and the program checks that the output
//! landed in a token account of this vault. So a swap needs only the wallet signature — the money
//! never leaves the vault. Against a stolen wallet key (bad-price swaps into a pool the thief
//! controls) a swap without the Qey must carry a fresh price quote signed by the Qeys attestor key
//! (Ed25519 precompile in the same tx): the program enforces the user's max slippage against it and
//! counts its USD value against the user's daily limit. Above the limit, or with no quote (backend
//! down), the user approves the exact swap with the Qey (`approve_swap`), then swaps.

use crate::{e, err, op, state::*, util::*};
use pinocchio::{
    cpi::{invoke_signed_with_bounds, Seed, Signer},
    error::ProgramError,
    instruction::{InstructionAccount, InstructionView},
    sysvars::{instructions::Instructions, rent::Rent, Sysvar},
    AccountView, Address, ProgramResult,
};

// JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4
pub const JUPITER_V6: [u8; 32] = [
    4, 121, 213, 91, 242, 49, 192, 110, 238, 116, 197, 110, 206, 104, 21, 7, 253, 177, 178, 222, 163,
    244, 142, 81, 2, 177, 205, 162, 86, 188, 19, 143,
];
// 7jmDBT74XTCdmZSQUcSzbk7RxbQUG4WDRivCwgXNynQ5 — test pool on devnet (program/mock-dex), devnet build only.
#[cfg(feature = "devnet")]
pub const MOCK_DEX: [u8; 32] = [
    100, 26, 129, 2, 205, 138, 227, 17, 223, 98, 178, 107, 165, 118, 254, 248, 118, 118, 26, 69, 1, 90,
    233, 92, 16, 235, 170, 26, 89, 67, 164, 30,
];
// So11111111111111111111111111111111111111112
pub const NATIVE_MINT: [u8; 32] = [
    6, 155, 136, 87, 254, 171, 129, 132, 251, 104, 127, 99, 70, 24, 192, 53, 218, 196, 57, 220, 26, 235,
    59, 85, 152, 160, 240, 0, 0, 0, 0, 1,
];
// Ed25519SigVerify111111111111111111111111111
pub const ED25519_PROGRAM: [u8; 32] = [
    3, 125, 70, 214, 124, 147, 251, 190, 18, 249, 66, 143, 131, 141, 64, 255, 5, 112, 116, 73, 39, 244,
    138, 100, 252, 202, 112, 68, 128, 0, 0, 0,
];

pub const QUOTE_DOMAIN: &[u8; 13] = if cfg!(feature = "devnet") { b"qeys:quote:v1" } else { b"qeys:quote:m1" };
pub const QUOTE_LEN: usize = 13 + 32 * 4 + 8 * 4; // 173
/// Highest max-slippage a user may set (50%).
pub const MAX_SLIP_BPS: u16 = 5000;
/// Route accounts passed to the aggregator.
const MAX_ROUTE: usize = 48;

pub mod flag {
    /// Move `amount_in` lamports from the vault into its wSOL account and sync (sell SOL).
    pub const WRAP_IN: u8 = 1;
    /// Close the vault's wSOL output account into the vault after the swap (buy SOL).
    pub const UNWRAP_OUT: u8 = 2;
    /// Close the vault's wSOL input account into the vault after the swap (dust back to SOL).
    pub const CLOSE_IN: u8 = 4;
}

fn aggregator_ok(a: &Address) -> bool {
    #[cfg(feature = "devnet")]
    if a.as_ref() == &MOCK_DEX {
        return true;
    }
    a.as_ref() == &JUPITER_V6
}

fn trade_on(cfg: &AccountView) -> ProgramResult {
    if cfg.try_borrow()?[config::TRADE_MODE] == 0 {
        return Err(e(err::TRADE_OFF));
    }
    Ok(())
}

/// Token account of this vault: (mint, amount). Rejects delegate / close authority set.
fn vault_token(a: &AccountView, vault_key: &[u8; 32]) -> Result<([u8; 32], u64), ProgramError> {
    if !is_token_program(a.owner()) || a.data_len() < 165 {
        return Err(e(err::BAD_TOKEN_ACCOUNT));
    }
    let d = a.try_borrow()?;
    // [mint 32][owner 32][amount 8][delegate COption 36][state 1][is_native 12][delegated 8][close_auth COption 36]
    if d[108] != 1 || &d[32..64] != vault_key || d[72..76] != [0; 4] || d[129..133] != [0; 4] {
        return Err(e(err::BAD_ROUTE));
    }
    Ok((rd_32(&d, 0), rd_u64(&d, 64)))
}

/// Signed quote = QUOTE_DOMAIN ‖ program ‖ vault ‖ mint_in ‖ amount_in ‖ mint_out ‖ expected_out ‖ value_usd ‖ expires ‖ attestor.
/// Checks that some Ed25519 precompile instruction in this tx verified exactly this message with the
/// configured attestor key (all offsets must point into that same instruction).
fn check_quote(ixs: &AccountView, attestor: &[u8; 32], msg: &[u8; QUOTE_LEN]) -> ProgramResult {
    let sysvar = Instructions::try_from(ixs)?;
    for i in 0..sysvar.num_instructions() {
        let ix = sysvar.load_instruction_at(i)?;
        if ix.get_program_id().as_ref() != &ED25519_PROGRAM {
            continue;
        }
        let d = ix.get_instruction_data();
        // [n u8][pad u8] then per signature: sig_off, sig_ix, pk_off, pk_ix, msg_off, msg_len, msg_ix (u16 each)
        if d.len() < 16 || d[0] != 1 {
            continue;
        }
        let u = |o: usize| u16::from_le_bytes([d[o], d[o + 1]]) as usize;
        let (sig_off, pk_off, msg_off, msg_len) = (u(2), u(6), u(10), u(12));
        if u(4) != 0xFFFF || u(8) != 0xFFFF || u(14) != 0xFFFF || msg_len != QUOTE_LEN {
            continue;
        }
        if sig_off + 64 > d.len() || pk_off + 32 > d.len() || msg_off + QUOTE_LEN > d.len() {
            continue;
        }
        if &d[pk_off..pk_off + 32] == attestor && &d[msg_off..msg_off + QUOTE_LEN] == msg {
            return Ok(());
        }
    }
    Err(e(err::BAD_QUOTE))
}

pub fn quote_message(
    program_id: &Address,
    vault: &Address,
    mint_in: &[u8; 32],
    amount_in: u64,
    mint_out: &[u8; 32],
    expected_out: u64,
    value_usd: u64,
    expires: i64,
) -> [u8; QUOTE_LEN] {
    let mut m = [0u8; QUOTE_LEN];
    m[0..13].copy_from_slice(QUOTE_DOMAIN);
    m[13..45].copy_from_slice(program_id.as_ref());
    m[45..77].copy_from_slice(vault.as_ref());
    m[77..109].copy_from_slice(mint_in);
    m[109..117].copy_from_slice(&amount_in.to_le_bytes());
    m[117..149].copy_from_slice(mint_out);
    m[149..157].copy_from_slice(&expected_out.to_le_bytes());
    m[157..165].copy_from_slice(&value_usd.to_le_bytes());
    m[165..173].copy_from_slice(&expires.to_le_bytes());
    m
}

/// sha256(mint_out ‖ min_out LE) — the `target` of an APPROVE_SWAP Qey message.
pub fn swap_target(mint_out: &[u8; 32], min_out: u64) -> [u8; 32] {
    let mut b = [0u8; 40];
    b[..32].copy_from_slice(mint_out);
    b[32..].copy_from_slice(&min_out.to_le_bytes());
    sha256(&b)
}

fn token_ix(tp: &AccountView, data: &[u8], metas: &[InstructionAccount], accs: &[&AccountView], seeds: &[Seed]) -> ProgramResult {
    if tp.address().as_ref() != &TOKEN_PROGRAM {
        return Err(ProgramError::IncorrectProgramId);
    }
    let ix = InstructionView { program_id: tp.address(), data, accounts: metas };
    invoke_signed_with_bounds::<3, _>(&ix, accs, &[Signer::from(seeds)])
}

/// accounts: [owner (s,w), vault (w), config (w), vault_in (w), vault_out (w), token_program (classic),
///            system_program, instructions_sysvar, approval (w; the ["swap", vault] PDA, or any other account = none),
///            aggregator program, ...route accounts (as the aggregator instruction expects)]
/// data: [flags u8][amount_in u64][min_out u64][expected_out u64][value_usd u64][expires i64][aggregator ix data..]
///
/// Path A (no Qey): a quote signed by config.attestor over (vault, mints, amount_in, expected_out,
///   value_usd, expires) must be verified by an Ed25519 precompile ix in this tx; received ≥
///   expected_out × (1 − vault max slippage); value_usd added to today's total must stay ≤ vault limit.
/// Path B (Qey): the approval PDA exists and matches (same mints, amount_in ≤ approved, min_out ≥
///   approved); it is consumed. No limit, no quote.
/// Both: spent ≤ amount_in, received ≥ min_out, output in a token account of this vault, no other
///   vault token account in the route, in/out accounts keep authority = vault and no delegate.
pub fn swap(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    const HEAD: usize = 10;
    if accounts.len() < HEAD + 1 || data.len() < 41 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let (head, route) = accounts.split_at_mut(HEAD);
    let [owner, mut v, mut cfg, vin, vout, tp, sys, ixs, mut approval, agg] = *head else { unreachable!() };
    require_signer(&owner)?;
    let bump = check_active_vault(program_id, &v, owner.address())?;
    check_config(program_id, &cfg)?;
    trade_on(&cfg)?;
    if !aggregator_ok(agg.address()) {
        return Err(e(err::BAD_ROUTE));
    }
    let flags = data[0];
    let amount_in = rd_u64(data, 1);
    let min_out = rd_u64(data, 9);
    let expected_out = rd_u64(data, 17);
    let value_usd = rd_u64(data, 25);
    let expires = rd_i64(data, 33);
    if amount_in == 0 || vin.address() == vout.address() {
        return Err(ProgramError::InvalidInstructionData);
    }
    let vault_key = rd_32(v.address().as_ref(), 0);
    let (mint_in, _) = vault_token(&vin, &vault_key)?;
    let (mint_out, out_before) = vault_token(&vout, &vault_key)?;
    let b = [bump];
    let seeds = [Seed::from(SEED_VAULT), Seed::from(owner.address().as_ref()), Seed::from(&b)];

    // SOL leg: the vault holds SOL as lamports; wrap exactly amount_in for the route.
    if flags & flag::WRAP_IN != 0 {
        if mint_in != NATIVE_MINT || tp.address().as_ref() != &TOKEN_PROGRAM || !vin.owned_by(tp.address()) {
            return Err(e(err::BAD_TOKEN_ACCOUNT));
        }
        let reserve = Rent::get()?.try_minimum_balance(vault::LEN)?;
        if v.lamports().saturating_sub(reserve) < amount_in {
            return Err(e(err::INSUFFICIENT));
        }
        let mut vin_m = vin;
        v.set_lamports(v.lamports() - amount_in);
        vin_m.set_lamports(vin_m.lamports().checked_add(amount_in).ok_or(ProgramError::ArithmeticOverflow)?);
        let mut c = cfg.try_borrow_mut()?;
        let tvl = rd_u64(&c, config::SOL_TVL).saturating_sub(amount_in);
        wr_u64(&mut c, config::SOL_TVL, tvl);
        drop(c);
        // The runtime must see both sides of the lamport move in one CPI before SyncNative (which takes
        // exactly one account): a 0-lamport System transfer owner -> vin with the vault riding along.
        if sys.address().as_ref() != &ZERO32 {
            return Err(ProgramError::IncorrectProgramId);
        }
        let metas = [
            InstructionAccount::writable_signer(owner.address()),
            InstructionAccount::writable(vin.address()),
            InstructionAccount::writable(v.address()),
        ];
        let ix = InstructionView { program_id: sys.address(), data: &[2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], accounts: &metas };
        invoke_signed_with_bounds::<3, _>(&ix, &[&owner, &vin, &v], &[])?;
        token_ix(&tp, &[17], &[InstructionAccount::writable(vin.address())], &[&vin], &seeds)?; // SyncNative
    }
    let (_, in_before) = vault_token(&vin, &vault_key)?;
    if in_before < amount_in {
        return Err(e(err::INSUFFICIENT));
    }

    // The vault signs the route: no other token account of this vault may be in it, and the vault
    // data account goes in read-only.
    for a in route.iter() {
        if a.address() == vin.address() || a.address() == vout.address() {
            continue;
        }
        if let Some((_, auth, _)) = token_info(a) {
            if auth == vault_key {
                return Err(e(err::BAD_ROUTE));
            }
        }
    }
    let lamports_before = v.lamports();
    cpi_route(&agg, &v, route, &data[41..], &seeds)?;
    if v.lamports() < lamports_before {
        return Err(e(err::BAD_ROUTE));
    }
    let (_, in_after) = vault_token(&vin, &vault_key)?;
    let (_, out_after) = vault_token(&vout, &vault_key)?;
    let spent = in_before.checked_sub(in_after).ok_or(e(err::BAD_ROUTE))?;
    let got = out_after.checked_sub(out_before).ok_or(e(err::BAD_ROUTE))?;
    if spent > amount_in || got < min_out {
        return Err(e(err::SWAP_SLIPPAGE));
    }

    // Authorisation: one-time Qey approval, or a signed quote within the daily limit.
    let va = *v.address();
    let approved = approval.owned_by(program_id) && expect_pda(&approval, &[SEED_SWAP, va.as_ref()], program_id).is_ok();
    let via = if approved {
        {
            let a = approval.try_borrow()?;
            if a.len() != swap_approval::LEN
                || a[0] != TAG_SWAP_APPROVAL
                || rd_32(&a, swap_approval::MINT_IN) != mint_in
                || rd_32(&a, swap_approval::MINT_OUT) != mint_out
                || spent > rd_u64(&a, swap_approval::AMOUNT_IN)
                || got < rd_u64(&a, swap_approval::MIN_OUT)
            {
                return Err(e(err::BAD_QUOTE));
            }
        }
        let mut o = owner;
        close_to(&mut approval, &mut o)?;
        1u8
    } else {
        let attestor = rd_32(&cfg.try_borrow()?, config::ATTESTOR);
        let t = now()?;
        if attestor == ZERO32 || t > expires {
            return Err(e(err::BAD_QUOTE));
        }
        let msg = quote_message(program_id, &va, &mint_in, amount_in, &mint_out, expected_out, value_usd, expires);
        check_quote(&ixs, &attestor, &msg)?;
        let mut d = v.try_borrow_mut()?;
        let slip = rd_u16(&d, vault::TRADE_SLIP_BPS).min(MAX_SLIP_BPS) as u128;
        let floor = (expected_out as u128 * (10_000 - slip) / 10_000) as u64;
        if got < floor {
            return Err(e(err::SWAP_SLIPPAGE));
        }
        let day = (t / 86_400) as u32;
        let used = if u32::from_le_bytes(d[vault::TRADE_DAY..vault::TRADE_DAY + 4].try_into().unwrap()) == day {
            rd_u64(&d, vault::TRADE_USED)
        } else {
            0
        };
        let used = used.checked_add(value_usd).ok_or(e(err::TRADE_LIMIT))?;
        if used > rd_u64(&d, vault::TRADE_LIMIT) {
            return Err(e(err::TRADE_LIMIT));
        }
        d[vault::TRADE_DAY..vault::TRADE_DAY + 4].copy_from_slice(&day.to_le_bytes());
        wr_u64(&mut d, vault::TRADE_USED, used);
        0u8
    };

    // SOL back to lamports in the vault.
    for (acct, f, mint) in [(vout, flag::UNWRAP_OUT, mint_out), (vin, flag::CLOSE_IN, mint_in)] {
        if flags & f == 0 {
            continue;
        }
        if mint != NATIVE_MINT || !acct.owned_by(tp.address()) {
            return Err(e(err::BAD_TOKEN_ACCOUNT));
        }
        let before = v.lamports();
        let metas = [
            InstructionAccount::writable(acct.address()),
            InstructionAccount::writable(v.address()),
            InstructionAccount::readonly_signer(v.address()),
        ];
        token_ix(&tp, &[9], &metas, &[&acct, &v, &v], &seeds)?; // CloseAccount -> vault
        let mut c = cfg.try_borrow_mut()?;
        let tvl = rd_u64(&c, config::SOL_TVL).saturating_add(v.lamports().saturating_sub(before));
        wr_u64(&mut c, config::SOL_TVL, tvl);
    }
    let _ = (&mut v, &mut cfg);
    Ev::new(ev::SWAP, &va).b(&mint_in).u64(spent).b(&mint_out).u64(got).u64(if via == 0 { value_usd } else { 0 }).u8(via).emit();
    Ok(())
}

#[inline(never)]
fn cpi_route(agg: &AccountView, v: &AccountView, route: &[AccountView], ix_data: &[u8], seeds: &[Seed]) -> ProgramResult {
    if route.len() > MAX_ROUTE {
        return Err(ProgramError::InvalidArgument);
    }
    let mut metas = [const { core::mem::MaybeUninit::<InstructionAccount>::uninit() }; MAX_ROUTE];
    for (i, a) in route.iter().enumerate() {
        let is_vault = a.address() == v.address();
        // The vault signs (token authority) but is never writable inside the route.
        metas[i].write(InstructionAccount::new(a.address(), a.is_writable() && !is_vault, is_vault || a.is_signer()));
    }
    // SAFETY: the first route.len() entries were written above.
    let metas = unsafe { core::slice::from_raw_parts(metas.as_ptr() as *const InstructionAccount, route.len()) };
    let ix = InstructionView { program_id: agg.address(), data: ix_data, accounts: metas };
    invoke_signed_with_bounds::<MAX_ROUTE, _>(&ix, route, &[Signer::from(seeds)])
}

/// accounts: [owner (s,w), vault (w), approval (w), system_program, config]
/// data: [mint_in 32][amount_in u64][mint_out 32][min_out u64][sig 666]
/// Qey signs APPROVE_SWAP(subject = mint_in, amount = amount_in, target = sha256(mint_out ‖ min_out), nonce).
/// Creates (or replaces) the one-time approval; the swap itself is a second tx (sizes).
pub fn approve_swap(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let [owner, mut v, mut approval, _system, cfg, ..] = *accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    require_signer(&owner)?;
    check_active_vault(program_id, &v, owner.address())?;
    check_config(program_id, &cfg)?;
    trade_on(&cfg)?;
    if data.len() != 80 + SIG_LEN {
        return Err(ProgramError::InvalidInstructionData);
    }
    let mint_in = rd_32(data, 0);
    let amount_in = rd_u64(data, 32);
    let mint_out = rd_32(data, 40);
    let min_out = rd_u64(data, 72);
    if amount_in == 0 || mint_in == mint_out {
        return Err(ProgramError::InvalidInstructionData);
    }
    let va = *v.address();
    let bump = expect_pda(&approval, &[SEED_SWAP, va.as_ref()], program_id)?;
    consume_qey(program_id, &mut v, op::APPROVE_SWAP, &mint_in, amount_in, &swap_target(&mint_out, min_out), &data[80..])?;
    if !approval.owned_by(program_id) {
        let b = [bump];
        create_pda(&owner, &approval, swap_approval::LEN, program_id, &[Seed::from(SEED_SWAP), Seed::from(va.as_ref()), Seed::from(&b)])?;
    } else if approval.data_len() != swap_approval::LEN {
        return Err(ProgramError::InvalidAccountData);
    }
    {
        let mut a = approval.try_borrow_mut()?;
        a[swap_approval::TAG] = TAG_SWAP_APPROVAL;
        a[swap_approval::BUMP] = bump;
        wr_32(&mut a, swap_approval::VAULT, va.as_ref());
        wr_32(&mut a, swap_approval::MINT_IN, &mint_in);
        wr_u64(&mut a, swap_approval::AMOUNT_IN, amount_in);
        wr_32(&mut a, swap_approval::MINT_OUT, &mint_out);
        wr_u64(&mut a, swap_approval::MIN_OUT, min_out);
    }
    let _ = &mut approval;
    Ev::new(ev::SWAP_APPROVED, &va).b(&mint_in).u64(amount_in).b(&mint_out).u64(min_out).emit();
    Ok(())
}

/// Verifies a Qey signature over (op, subject, amount, target = …, nonce) and bumps the nonce.
fn consume_qey(program_id: &Address, v: &mut AccountView, op: u8, subject: &[u8; 32], amount: u64, target: &[u8; 32], sig: &[u8]) -> ProgramResult {
    let va = *v.address();
    let mut d = v.try_borrow_mut()?;
    let nonce = rd_u64(&d, vault::NONCE);
    let msg = message(program_id, &va, op, subject, amount, target, nonce);
    if !falcon_ok(&d[vault::PK..vault::PK + PREPARED_PK_LEN], &msg, sig) {
        return Err(e(err::BAD_QEY_SIG));
    }
    wr_u64(&mut d, vault::NONCE, nonce + 1);
    Ok(())
}

/// accounts: [owner (s), vault (w)]   data: [max_slippage_bps u16][daily_limit_usd u64 (micro-USD)][sig 666]?
/// Lowering either value needs only the wallet. Raising needs the Qey:
/// TRADE_LIMITS(subject = slippage u16 LE then zeros, amount = daily limit, target = owner, nonce).
pub fn set_trade_limits(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let [owner, mut v, ..] = *accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    require_signer(&owner)?;
    check_active_vault(program_id, &v, owner.address())?;
    if data.len() != 10 && data.len() != 10 + SIG_LEN {
        return Err(ProgramError::InvalidInstructionData);
    }
    let slip = rd_u16(data, 0);
    let limit = rd_u64(data, 2);
    if slip > MAX_SLIP_BPS {
        return Err(ProgramError::InvalidInstructionData);
    }
    let (cur_slip, cur_limit) = {
        let d = v.try_borrow()?;
        (rd_u16(&d, vault::TRADE_SLIP_BPS), rd_u64(&d, vault::TRADE_LIMIT))
    };
    if slip > cur_slip || limit > cur_limit {
        let mut subject = ZERO32;
        subject[..2].copy_from_slice(&slip.to_le_bytes());
        let target = rd_32(owner.address().as_ref(), 0);
        consume_qey(program_id, &mut v, op::TRADE_LIMITS, &subject, limit, &target, &data[10..])?;
    }
    {
        let mut d = v.try_borrow_mut()?;
        d[vault::TRADE_SLIP_BPS..vault::TRADE_SLIP_BPS + 2].copy_from_slice(&slip.to_le_bytes());
        wr_u64(&mut d, vault::TRADE_LIMIT, limit);
    }
    Ev::new(ev::TRADE_LIMITS, v.address()).b(&slip.to_le_bytes()).u64(limit).emit();
    Ok(())
}

/// accounts: [owner (s,w), vault, approval (w)] — drops an unused swap approval (rent back to owner).
pub fn close_swap_approval(program_id: &Address, accounts: &mut [AccountView], _data: &[u8]) -> ProgramResult {
    let [mut owner, v, mut approval, ..] = *accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    require_signer(&owner)?;
    check_vault(program_id, &v, owner.address())?;
    check_typed(program_id, &approval, swap_approval::LEN, TAG_SWAP_APPROVAL)?;
    if &approval.try_borrow()?[swap_approval::VAULT..swap_approval::VAULT + 32] != v.address().as_ref() {
        return Err(e(err::WRONG_OWNER));
    }
    close_to(&mut approval, &mut owner)
}
