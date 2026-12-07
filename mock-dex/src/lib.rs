//! Test pool for Qeys Trade on devnet / LiteSVM (Jupiter is mainnet-only). NOT for real money:
//! the caller sets the rate. Pool tokens sit in accounts owned by the PDA ["pool"].
//!
//! accounts: [authority (s), user_in (w), user_out (w), pool_in (w), pool_out (w), pool_auth, token_program, evil (w)?]
//! data: [mode u8][amount_in u64][out_num u64][out_den u64]
//! modes (tests): 0 honest · 1 pay output to `evil` · 2 honest + approve `evil` as delegate on user_in
//!                · 3 take 2× amount_in · 4 honest + make `evil` the owner of user_out
#![cfg_attr(target_os = "solana", no_std)]
use pinocchio::{
    cpi::{invoke_signed_with_bounds, Seed, Signer},
    error::ProgramError,
    instruction::{InstructionAccount, InstructionView},
    AccountView, Address, ProgramResult,
};

#[cfg(target_os = "solana")]
mod entry {
    pinocchio::program_entrypoint!(super::process, 16);
    pinocchio::no_allocator!();
    pinocchio::nostd_panic_handler!();
}

fn rd(d: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(d[o..o + 8].try_into().unwrap())
}

fn token(tp: &AccountView, data: &[u8], metas: &[InstructionAccount], accs: &[&AccountView], seeds: &[Seed]) -> ProgramResult {
    let ix = InstructionView { program_id: tp.address(), data, accounts: metas };
    if seeds.is_empty() {
        invoke_signed_with_bounds::<3, _>(&ix, accs, &[])
    } else {
        invoke_signed_with_bounds::<3, _>(&ix, accs, &[Signer::from(seeds)])
    }
}

fn transfer(tp: &AccountView, from: &AccountView, to: &AccountView, auth: &AccountView, amount: u64, seeds: &[Seed]) -> ProgramResult {
    let mut d = [0u8; 9];
    d[0] = 3; // Transfer
    d[1..].copy_from_slice(&amount.to_le_bytes());
    let metas = [
        InstructionAccount::writable(from.address()),
        InstructionAccount::writable(to.address()),
        InstructionAccount::readonly_signer(auth.address()),
    ];
    token(tp, &d, &metas, &[from, to, auth], seeds)
}

pub fn process(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    if data.len() != 25 || accounts.len() < 7 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let [auth, uin, uout, pin, pout, pool, tp, ..] = *accounts else { unreachable!() };
    let evil = accounts.get(7).copied();
    let (mode, amount_in, num, den) = (data[0], rd(data, 1), rd(data, 9), rd(data, 17));
    let (pda, bump) = Address::find_program_address(&[b"pool"], program_id);
    if pool.address() != &pda || den == 0 {
        return Err(ProgramError::InvalidSeeds);
    }
    let out = ((amount_in as u128 * num as u128) / den as u128) as u64;
    let take = if mode == 3 { amount_in * 2 } else { amount_in };
    transfer(&tp, &uin, &pin, &auth, take, &[])?;
    let b = [bump];
    let seeds = [Seed::from(b"pool".as_slice()), Seed::from(&b)];
    let dest = if mode == 1 { evil.ok_or(ProgramError::NotEnoughAccountKeys)? } else { uout };
    transfer(&tp, &pout, &dest, &pool, out, &seeds)?;
    if mode == 2 || mode == 4 {
        let e = evil.ok_or(ProgramError::NotEnoughAccountKeys)?;
        if mode == 2 {
            let mut d = [0u8; 9];
            d[0] = 4; // Approve
            d[1..].copy_from_slice(&u64::MAX.to_le_bytes());
            let metas = [InstructionAccount::writable(uin.address()), InstructionAccount::readonly(e.address()), InstructionAccount::readonly_signer(auth.address())];
            token(&tp, &d, &metas, &[&uin, &e, &auth], &[])?;
        } else {
            let mut d = [0u8; 35];
            d[0] = 6; // SetAuthority
            d[1] = 2; // AccountOwner
            d[2] = 1;
            d[3..].copy_from_slice(e.address().as_ref());
            let metas = [InstructionAccount::writable(uout.address()), InstructionAccount::readonly_signer(auth.address())];
            let ix = InstructionView { program_id: tp.address(), data: &d, accounts: &metas };
            invoke_signed_with_bounds::<2, _>(&ix, &[&uout, &auth], &[])?;
        }
    }
    Ok(())
}
