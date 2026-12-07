//! Instruction parsing + account validation of the real compiled program (`target/deploy/qeys_vault.so`, sbpf v3)
//! in the Mollusk SVM, against a fixed world: config, two active vaults with SOL and tokens, a staged vault, a
//! proven pending key, an open (not yet executable) recovery request, a swap approval, token accounts, programs.
//!
//! The fuzzer plays a thief who holds EVERY wallet key (Mollusk does not check signatures, so any account may be
//! flagged as signer) but no Qey private key. Up to 4 instructions run in a row, each on the state the previous
//! successful one left. Instructions start from well-formed templates (right lengths and account layouts, a
//! structurally valid Falcon signature over a different message) that the input mutates: tag, account slots,
//! signer/writable flags, data bytes, lengths — or fully raw tag/accounts/data.
//!
//! Invariants (a broken one panics = finding):
//!  - the program never panics / faults (`ProgramFailedToComplete`);
//!  - value held by any vault (its lamports + every token account whose authority is the vault) never goes down;
//!  - active vaults: owner, key state, nonce, Registry number, Qey key and key hash never change; trade slippage
//!    and daily limit never go up;
//!  - the staged vault never becomes active; the Registry counter never moves;
//!  - no pending key becomes "proven", no swap approval appears or changes;
//!  - an existing recovery request is never shortened; a new one waits at least the compiled minimum timelock;
//!  - config parameters change only with the current admin's signature, and the fee never exceeds 1 %, the
//!    timelock never leaves its compiled bounds.
#![no_main]
use libfuzzer_sys::fuzz_target;
use mollusk_svm::Mollusk;
use solana_account::Account;
use solana_instruction::{AccountMeta, Instruction};
use solana_pubkey::Pubkey;

const PK_A: &[u8] = include_bytes!("../fixtures/qey_a.pk");
const PK_A_HASH: &[u8] = include_bytes!("../fixtures/qey_a.hash");
const PK_NEW: &[u8] = include_bytes!("../fixtures/qey_new.pk");
const PK_NEW_HASH: &[u8] = include_bytes!("../fixtures/qey_new.hash");
const SIG_WRONG: &[u8] = include_bytes!("../fixtures/sig_wrong_msg.bin");

const MIN_TIMELOCK: i64 = 24 * 3600; // mainnet build
const MAX_TIMELOCK: i64 = 14 * 24 * 3600;
const SOL: u64 = 1_000_000_000;

fn pk(s: &str) -> Pubkey {
    s.parse().unwrap()
}
fn key(b: u8) -> Pubkey {
    Pubkey::new_from_array([b; 32])
}

// World slots.
const OWNER_A: usize = 0;
const VAULT_A: usize = 1;
const CONFIG: usize = 2;
const SYSTEM: usize = 3;
const FEE_WALLET: usize = 4;
const RECIPIENT: usize = 5;
const MINT: usize = 6;
const TOKEN: usize = 7;
const VAULT_A_TA: usize = 8;
const OWNER_A_TA: usize = 9;
const FEE_TA: usize = 10;
const RECIPIENT_TA: usize = 11;
const PENDING_A: usize = 12;
const RECOVERY_A: usize = 13;
const APPROVAL_A: usize = 14;
const OWNER_B: usize = 15;
const VAULT_B: usize = 16;
const RECOVERY_B: usize = 17;
const PENDING_B: usize = 18;
const APPROVAL_B: usize = 19;
const ADMIN: usize = 20;
const PROGRAM_DATA: usize = 21;
const IX_SYSVAR: usize = 22;
const JUPITER: usize = 23;
const OWNER_C: usize = 24;
const VAULT_C: usize = 25;
const VAULT_B_TA: usize = 26;
const VAULT_A_WSOL: usize = 27;
const NATIVE_MINT: usize = 28;
const FRESH: usize = 29;
const PROGRAM: usize = 30;
const CONFIG_FAKE: usize = 31; // byte copy of the config owned by another program
const VAULTS: [usize; 3] = [VAULT_A, VAULT_B, VAULT_C];

struct World {
    mollusk: Mollusk,
    pid: Pubkey,
    keys: Vec<Pubkey>,
    accounts: Vec<Account>,
    now: i64,
}

fn token_account(mint: &Pubkey, authority: &Pubkey, amount: u64, native_rent: Option<u64>, rent: u64) -> Account {
    let mut d = vec![0u8; 165];
    d[0..32].copy_from_slice(mint.as_ref());
    d[32..64].copy_from_slice(authority.as_ref());
    d[64..72].copy_from_slice(&amount.to_le_bytes());
    d[108] = 1;
    let mut lamports = rent;
    if let Some(r) = native_rent {
        d[109] = 1;
        d[113..121].copy_from_slice(&r.to_le_bytes());
        lamports = r + amount;
    }
    Account { lamports, data: d, owner: pk("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"), executable: false, rent_epoch: 0 }
}

fn mint_account(decimals: u8, rent: u64) -> Account {
    let mut d = vec![0u8; 82];
    d[36..44].copy_from_slice(&(1u64 << 40).to_le_bytes());
    d[44] = decimals;
    d[45] = 1;
    Account { lamports: rent, data: d, owner: pk("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"), executable: false, rent_epoch: 0 }
}

fn wr(d: &mut [u8], off: usize, v: &[u8]) {
    d[off..off + v.len()].copy_from_slice(v);
}

fn make_world() -> World {
    let so = std::env::var("QEYS_SO").unwrap_or_else(|_| concat!(env!("CARGO_MANIFEST_DIR"), "/../target/deploy/qeys_vault.so").into());
    let elf = std::fs::read(&so).unwrap_or_else(|e| panic!("read {so}: {e} (build the program first)"));
    let pid = pk("Gj514mJKdqSgdP1QwC47r9gLtmKLhX8d63h8i2zN3vLy");
    let loader = pk("BPFLoaderUpgradeab1e11111111111111111111111");
    let mut mollusk = Mollusk::default();
    mollusk.add_program_with_loader_and_elf(&pid, &loader, &elf);
    mollusk_svm_programs_token::token::add_program(&mut mollusk);
    mollusk.compute_budget.compute_unit_limit = 1_400_000;
    mollusk.sysvars.clock.unix_timestamp = 1_800_000_000;
    let now = mollusk.sysvars.clock.unix_timestamp;
    let rent = |n: usize| mollusk.sysvars.rent.minimum_balance(n);
    let token_prog = pk("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA");
    let native = pk("So11111111111111111111111111111111111111112");

    let (owner_a, owner_b, owner_c, admin, fee_wallet, recipient) = (key(0xA0), key(0xB0), key(0xC0), key(0xAD), key(0xFE), key(0x9E));
    let pda = |seeds: &[&[u8]]| Pubkey::find_program_address(seeds, &pid);
    let (vault_a, bump_a) = pda(&[b"vault", owner_a.as_ref()]);
    let (vault_b, bump_b) = pda(&[b"vault", owner_b.as_ref()]);
    let (vault_c, bump_c) = pda(&[b"vault", owner_c.as_ref()]);
    let (config, cbump) = pda(&[b"config"]);
    let (pending_a, pbump) = pda(&[b"pending", vault_a.as_ref()]);
    let (recovery_a, rbump) = pda(&[b"recovery", vault_a.as_ref()]);
    let (approval_a, abump) = pda(&[b"swap", vault_a.as_ref()]);
    let (recovery_b, _) = pda(&[b"recovery", vault_b.as_ref()]);
    let (pending_b, _) = pda(&[b"pending", vault_b.as_ref()]);
    let (approval_b, _) = pda(&[b"swap", vault_b.as_ref()]);
    let (program_data, _) = Pubkey::find_program_address(&[pid.as_ref()], &loader);
    let mint = key(0x33);

    let (prep_a, _) = qeys_vault::vault::prepare_key(PK_A).unwrap();
    let (prep_new, _) = qeys_vault::vault::prepare_key(PK_NEW).unwrap();
    let sys = |lamports: u64| Account { lamports, data: vec![], owner: Pubkey::default(), executable: false, rent_epoch: 0 };
    let ours = |data: Vec<u8>, extra: u64| Account { lamports: rent(data.len()) + extra, data, owner: pid, executable: false, rent_epoch: 0 };

    let vault = |owner: &Pubkey, bump: u8, state: u8, nonce: u64, reg: u64, hash: &[u8], prep: &[u8]| {
        let mut d = vec![0u8; 1152];
        d[0] = 0x51;
        d[1] = bump;
        d[2] = state;
        wr(&mut d, 8, owner.as_ref());
        wr(&mut d, 40, &nonce.to_le_bytes());
        wr(&mut d, 48, &reg.to_le_bytes());
        wr(&mut d, 56, &(now - 1000).to_le_bytes());
        wr(&mut d, 72, hash);
        wr(&mut d, 104, &100u16.to_le_bytes());
        wr(&mut d, 112, &1_000_000u64.to_le_bytes());
        wr(&mut d, 128, prep);
        d
    };
    let mut cfg = vec![0u8; 256];
    cfg[0] = 0xC1;
    cfg[1] = cbump;
    cfg[3] = 1;
    cfg[4] = 2;
    wr(&mut cfg, 8, admin.as_ref());
    wr(&mut cfg, 40, fee_wallet.as_ref());
    wr(&mut cfg, 120, &[50, 0, 20, 0, 0, 0]);
    wr(&mut cfg, 128, &(48i64 * 3600).to_le_bytes());
    wr(&mut cfg, 136, &u64::MAX.to_le_bytes());
    wr(&mut cfg, 144, &(30 * SOL).to_le_bytes());
    wr(&mut cfg, 152, &3u64.to_le_bytes());
    wr(&mut cfg, 168, &[5u8; 32]);

    let mut pend = vec![0u8; 1096];
    pend[0] = 0x5A;
    pend[1] = pbump;
    pend[2] = 1;
    wr(&mut pend, 8, vault_a.as_ref());
    wr(&mut pend, 40, PK_NEW_HASH);
    wr(&mut pend, 72, &prep_new);

    let mut rec = vec![0u8; 160];
    rec[0] = 0x7E;
    rec[1] = rbump;
    rec[2] = 1;
    wr(&mut rec, 8, vault_a.as_ref());
    wr(&mut rec, 40, &now.to_le_bytes());
    wr(&mut rec, 48, &(now + 47 * 3600).to_le_bytes());
    wr(&mut rec, 88, &SOL.to_le_bytes());
    wr(&mut rec, 96, recipient.as_ref());

    let mut appr = vec![0u8; 120];
    appr[0] = 0x5B;
    appr[1] = abump;
    wr(&mut appr, 8, vault_a.as_ref());
    wr(&mut appr, 40, native.as_ref());
    wr(&mut appr, 72, &1000u64.to_le_bytes());
    wr(&mut appr, 80, mint.as_ref());
    wr(&mut appr, 112, &1u64.to_le_bytes());

    // ProgramData: [3,0,0,0][slot u64][Some(authority = admin)] then the ELF (not needed here).
    let mut pdata = vec![0u8; 45];
    pdata[0] = 3;
    pdata[12] = 1;
    wr(&mut pdata, 13, admin.as_ref());

    let ta_rent = rent(165);
    let mut fake_cfg = ours(cfg.clone(), 0);
    fake_cfg.owner = key(0x77);
    let entries: Vec<(Pubkey, Account)> = vec![
        (owner_a, sys(100 * SOL)),                                                            // OWNER_A
        (vault_a, ours(vault(&owner_a, bump_a, 1, 5, 1, PK_A_HASH, &prep_a), 10 * SOL)),     // VAULT_A
        (config, ours(cfg, 0)),                                                               // CONFIG
        (Pubkey::default(), mollusk_svm::program::keyed_account_for_system_program().1),     // SYSTEM
        (fee_wallet, sys(SOL)),                                                               // FEE_WALLET
        (recipient, sys(SOL)),                                                                // RECIPIENT
        (mint, mint_account(6, rent(82))),                                                    // MINT
        mollusk_svm_programs_token::token::keyed_account(),                                   // TOKEN
        (key(0x81), token_account(&mint, &vault_a, 5_000_000, None, ta_rent)),               // VAULT_A_TA
        (key(0x82), token_account(&mint, &owner_a, 5_000_000, None, ta_rent)),               // OWNER_A_TA
        (key(0x83), token_account(&mint, &fee_wallet, 0, None, ta_rent)),                    // FEE_TA
        (key(0x84), token_account(&mint, &recipient, 0, None, ta_rent)),                     // RECIPIENT_TA
        (pending_a, ours(pend, 0)),                                                           // PENDING_A
        (recovery_a, ours(rec, 0)),                                                           // RECOVERY_A
        (approval_a, ours(appr, 0)),                                                          // APPROVAL_A
        (owner_b, sys(100 * SOL)),                                                            // OWNER_B
        (vault_b, ours(vault(&owner_b, bump_b, 1, 0, 2, PK_NEW_HASH, &prep_new), 7 * SOL)),  // VAULT_B
        (recovery_b, sys(0)),                                                                 // RECOVERY_B
        (pending_b, sys(0)),                                                                  // PENDING_B
        (approval_b, sys(0)),                                                                 // APPROVAL_B
        (admin, sys(10 * SOL)),                                                               // ADMIN
        (program_data, Account { lamports: rent(45), data: pdata, owner: loader, executable: false, rent_epoch: 0 }),
        (pk("Sysvar1nstructions1111111111111111111111111"), Account { lamports: 1, data: vec![], owner: pk("Sysvar1111111111111111111111111111111111111"), executable: false, rent_epoch: 0 }), // IX_SYSVAR (filled per ix)
        (pk("JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4"), sys(0)),                         // JUPITER (not loaded)
        (owner_c, sys(100 * SOL)),                                                            // OWNER_C
        (vault_c, ours(vault(&owner_c, bump_c, 0, 0, 0, PK_A_HASH, &prep_a), SOL)),          // VAULT_C (staged)
        (key(0x85), token_account(&mint, &vault_b, 3_000_000, None, ta_rent)),               // VAULT_B_TA
        (key(0x86), token_account(&native, &vault_a, 2 * SOL, Some(ta_rent), 0)),            // VAULT_A_WSOL
        (native, mint_account(9, rent(82))),                                                  // NATIVE_MINT
        (key(0x87), sys(0)),                                                                  // FRESH
        (pid, Account { lamports: 1, data: vec![], owner: loader, executable: true, rent_epoch: 0 }), // PROGRAM
        (key(0x88), fake_cfg),                                                                // CONFIG_FAKE
    ];
    let (keys, accounts) = entries.into_iter().unzip();
    World { mollusk, pid, keys, accounts, now }
}

thread_local! {
    static WORLD: World = make_world();
}

/// Little reader that yields zeros once the input runs out.
struct R<'a>(&'a [u8]);
impl R<'_> {
    fn u8(&mut self) -> u8 {
        match self.0.split_first() {
            Some((b, rest)) => {
                self.0 = rest;
                *b
            }
            None => 0,
        }
    }
    fn u16(&mut self) -> u16 {
        u16::from_le_bytes([self.u8(), self.u8()])
    }
    fn take(&mut self, n: usize) -> &[u8] {
        let n = n.min(self.0.len());
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        a
    }
    fn empty(&self) -> bool {
        self.0.is_empty()
    }
}

const TAGS: [u8; 19] = [0, 1, 2, 3, 10, 11, 12, 13, 20, 21, 22, 23, 30, 31, 32, 40, 41, 42, 43];

fn params(w: &World) -> Vec<u8> {
    let mut p = vec![0u8; 105];
    wr(&mut p, 0, w.keys[FEE_WALLET].as_ref());
    wr(&mut p, 80, &[50, 0, 20, 0, 0, 0]);
    p[86] = 1;
    p[88] = 2;
    wr(&mut p, 89, &(48i64 * 3600).to_le_bytes());
    wr(&mut p, 97, &u64::MAX.to_le_bytes());
    p
}

/// (accounts as (slot, signer, writable), data) of a well-formed instruction for `tag`.
fn template(w: &World, tag: u8) -> (Vec<(usize, bool, bool)>, Vec<u8>) {
    let s = |i| (i, true, true);
    let wr_ = |i| (i, false, true);
    let ro = |i| (i, false, false);
    let mut d = vec![tag];
    let accs = match tag {
        0 => {
            d.extend_from_slice(w.keys[ADMIN].as_ref());
            d.extend(params(w));
            vec![s(ADMIN), wr_(CONFIG), ro(PROGRAM_DATA), ro(SYSTEM)]
        }
        1 => {
            d.extend(params(w));
            vec![s(ADMIN), wr_(CONFIG)]
        }
        2 => vec![s(ADMIN), s(OWNER_B), wr_(CONFIG)],
        3 => {
            d.extend_from_slice(&[6u8; 32]);
            vec![s(ADMIN), wr_(CONFIG)]
        }
        10 | 20 => {
            d.extend_from_slice(PK_NEW);
            if tag == 10 {
                vec![s(OWNER_C), wr_(VAULT_C), ro(SYSTEM)]
            } else {
                vec![s(OWNER_B), ro(VAULT_B), wr_(PENDING_B), ro(SYSTEM)]
            }
        }
        11 => {
            d.extend_from_slice(SIG_WRONG);
            vec![s(OWNER_C), wr_(VAULT_C), wr_(CONFIG)]
        }
        12 => {
            d.extend_from_slice(&SOL.to_le_bytes());
            d.push(1);
            d.extend_from_slice(&1000u64.to_le_bytes());
            vec![s(OWNER_A), wr_(VAULT_A), wr_(CONFIG), ro(SYSTEM), wr_(OWNER_A_TA), wr_(VAULT_A_TA), ro(MINT), ro(TOKEN)]
        }
        13 => {
            d.push(1);
            d.extend_from_slice(&SOL.to_le_bytes());
            d.extend_from_slice(SIG_WRONG);
            vec![s(OWNER_A), wr_(VAULT_A), wr_(CONFIG), wr_(RECIPIENT), wr_(FEE_WALLET), wr_(VAULT_A_TA), wr_(RECIPIENT_TA), ro(MINT), ro(TOKEN), wr_(FEE_TA)]
        }
        21 => {
            d.extend_from_slice(SIG_WRONG);
            vec![s(OWNER_A), ro(VAULT_A), wr_(PENDING_A)]
        }
        22 => {
            d.extend_from_slice(SIG_WRONG);
            vec![s(OWNER_A), wr_(VAULT_A), wr_(PENDING_A), wr_(CONFIG)]
        }
        23 => vec![s(OWNER_A), ro(VAULT_A), wr_(PENDING_A)],
        30 => {
            d.push(1);
            d.extend_from_slice(&[0u8; 32]);
            d.extend_from_slice(&SOL.to_le_bytes());
            d.extend_from_slice(w.keys[RECIPIENT].as_ref());
            vec![s(OWNER_B), ro(VAULT_B), wr_(RECOVERY_B), ro(SYSTEM), ro(CONFIG), wr_(PENDING_A)]
        }
        31 => {
            d.extend_from_slice(SIG_WRONG);
            vec![s(RECIPIENT), wr_(VAULT_A), wr_(RECOVERY_A), wr_(OWNER_A)]
        }
        32 => vec![s(OWNER_A), wr_(VAULT_A), wr_(CONFIG), wr_(RECOVERY_A), wr_(RECIPIENT), wr_(FEE_WALLET), ro(MINT)],
        40 => {
            d.push(1 | 2);
            d.extend_from_slice(&SOL.to_le_bytes());
            d.extend_from_slice(&0u64.to_le_bytes());
            d.extend_from_slice(&1u64.to_le_bytes());
            d.extend_from_slice(&1u64.to_le_bytes());
            d.extend_from_slice(&(w.now + 30).to_le_bytes());
            d.extend_from_slice(&[0xE5, 0x17, 0xCB, 0x97]);
            vec![s(OWNER_A), wr_(VAULT_A), wr_(CONFIG), wr_(VAULT_A_WSOL), wr_(VAULT_A_TA), ro(TOKEN), ro(SYSTEM), ro(IX_SYSVAR), wr_(APPROVAL_A), ro(JUPITER), wr_(VAULT_A_WSOL), ro(VAULT_A), wr_(VAULT_A_TA), wr_(RECIPIENT_TA)]
        }
        41 => {
            d.extend_from_slice(w.keys[NATIVE_MINT].as_ref());
            d.extend_from_slice(&1000u64.to_le_bytes());
            d.extend_from_slice(w.keys[MINT].as_ref());
            d.extend_from_slice(&1u64.to_le_bytes());
            d.extend_from_slice(SIG_WRONG);
            vec![s(OWNER_B), wr_(VAULT_B), wr_(APPROVAL_B), ro(SYSTEM), ro(CONFIG)]
        }
        42 => {
            d.extend_from_slice(&5000u16.to_le_bytes());
            d.extend_from_slice(&u64::MAX.to_le_bytes());
            d.extend_from_slice(SIG_WRONG);
            vec![s(OWNER_A), wr_(VAULT_A)]
        }
        43 => vec![s(OWNER_A), ro(VAULT_A), wr_(APPROVAL_A)],
        _ => vec![s(OWNER_A), wr_(VAULT_A), wr_(CONFIG)],
    };
    (accs, d)
}

/// The instructions sysvar for a one-instruction tx (layout of solana-instructions-sysvar).
fn ix_sysvar(ix: &Instruction) -> Vec<u8> {
    let mut d = vec![];
    d.extend_from_slice(&1u16.to_le_bytes());
    d.extend_from_slice(&4u16.to_le_bytes());
    d.extend_from_slice(&(ix.accounts.len() as u16).to_le_bytes());
    for m in &ix.accounts {
        d.push(m.is_signer as u8 | (m.is_writable as u8) << 1);
        d.extend_from_slice(m.pubkey.as_ref());
    }
    d.extend_from_slice(ix.program_id.as_ref());
    d.extend_from_slice(&(ix.data.len() as u16).to_le_bytes());
    d.extend_from_slice(&ix.data);
    d.extend_from_slice(&0u16.to_le_bytes());
    d
}

fn build(w: &World, r: &mut R) -> Instruction {
    let sel = r.u8();
    let tag = if sel >= 0xF8 { r.u8() } else { TAGS[sel as usize % TAGS.len()] };
    let mode = r.u8();
    let (mut accs, mut data) = template(w, tag);
    if mode & 1 != 0 {
        // Raw account list.
        let n = r.u8() as usize % 16;
        accs = (0..n).map(|_| (r.u8() as usize % w.keys.len(), false, false)).collect();
        for a in accs.iter_mut() {
            let f = r.u8();
            (a.1, a.2) = (f & 1 != 0, f & 2 != 0);
        }
    } else {
        // Template with a few slot swaps / flag flips / extra accounts.
        for _ in 0..(r.u8() % 5) {
            let pos = r.u8() as usize % (accs.len() + 1);
            let slot = r.u8() as usize % w.keys.len();
            let f = r.u8();
            if pos == accs.len() {
                accs.push((slot, f & 1 != 0, f & 2 != 0));
            } else if f & 4 != 0 {
                accs[pos].1 = !accs[pos].1;
            } else if f & 8 != 0 {
                accs[pos].2 = !accs[pos].2;
            } else if f & 16 != 0 {
                accs.truncate(pos);
            } else {
                accs[pos].0 = slot;
            }
        }
    }
    if mode & 2 != 0 {
        // Raw data.
        let n = r.u16() as usize % 1300;
        data = vec![tag];
        data.extend_from_slice(r.take(n));
    } else {
        // Template data: XOR patches at offsets, then truncate / extend.
        for _ in 0..(r.u8() % 6) {
            let off = 1 + r.u16() as usize % data.len().max(1);
            let len = 1 + r.u8() as usize % 16;
            for i in 0..len {
                let b = r.u8();
                if let Some(x) = data.get_mut(off + i) {
                    *x ^= b;
                }
            }
        }
        match r.u8() % 8 {
            0 => {
                let cut = r.u16() as usize % (data.len() + 1);
                data.truncate(cut.max(1));
            }
            1 => {
                let n = r.u8() as usize;
                data.extend_from_slice(r.take(n));
            }
            _ => {}
        }
    }
    let metas = accs.iter().map(|&(i, s, wr)| AccountMeta { pubkey: w.keys[i], is_signer: s, is_writable: wr }).collect();
    Instruction { program_id: w.pid, accounts: metas, data }
}

const TOKEN_ID: [u8; 32] = [
    6, 221, 246, 225, 215, 101, 161, 147, 217, 203, 225, 70, 206, 235, 121, 172, 28, 180, 133, 237, 95, 91, 55, 145, 58, 140, 245, 133, 126, 255, 0, 169,
];

/// Lamports of the vault + all token amounts held by accounts whose authority is the vault.
fn vault_value(keys: &[Pubkey], st: &[Account], v: usize) -> u128 {
    let vk = keys[v];
    let mut total = st[v].lamports as u128;
    for a in st {
        if a.owner.as_ref() == &TOKEN_ID && a.data.len() >= 165 && a.data[108] != 0 && &a.data[32..64] == vk.as_ref() {
            total += u64::from_le_bytes(a.data[64..72].try_into().unwrap()) as u128;
        }
    }
    total
}

fn rd_u64(d: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(d[o..o + 8].try_into().unwrap())
}
fn rd_i64(d: &[u8], o: usize) -> i64 {
    i64::from_le_bytes(d[o..o + 8].try_into().unwrap())
}

fn check(w: &World, ix: &Instruction, before: &[Account], after: &[Account]) {
    let pid = w.pid;
    for v in VAULTS {
        assert!(vault_value(&w.keys, after, v) >= vault_value(&w.keys, before, v), "value left vault slot {v}: {ix:?}");
        let (b, a) = (&before[v], &after[v]);
        assert!(a.owner == pid && a.data.len() == 1152, "vault slot {v} closed/reassigned");
        let (bd, ad) = (&b.data, &a.data);
        if v == VAULT_C {
            assert_eq!(ad[2], 0, "staged vault activated without a Qey proof");
            assert_eq!(&ad[40..56], &bd[40..56], "staged vault nonce/registry changed");
            assert_eq!(&ad[8..40], &bd[8..40], "staged vault owner changed");
        } else {
            assert_eq!(&ad[0..64], &bd[0..64], "active vault header (owner/state/nonce/registry) changed: {ix:?}");
            assert_eq!(&ad[72..104], &bd[72..104], "Qey key hash changed");
            assert_eq!(&ad[128..], &bd[128..], "Qey key changed");
            let slip = |d: &[u8]| u16::from_le_bytes([d[104], d[105]]);
            assert!(slip(ad) <= slip(bd), "trade slippage raised without the Qey");
            assert!(rd_u64(ad, 112) <= rd_u64(bd, 112), "trade daily limit raised without the Qey");
        }
    }
    // Config.
    let (cb, ca) = (&before[CONFIG].data, &after[CONFIG].data);
    assert_eq!(rd_u64(ca, 152), rd_u64(cb, 152), "Registry counter moved without a Qey proof");
    for i in 0..3 {
        assert!(u16::from_le_bytes([ca[120 + 2 * i], ca[121 + 2 * i]]) <= 100, "fee above 1%");
    }
    let tl = rd_i64(ca, 128);
    assert!((MIN_TIMELOCK..=MAX_TIMELOCK).contains(&tl), "timelock out of bounds: {tl}");
    let params_changed = ca[..144] != cb[..144] || ca[168..] != cb[168..];
    if params_changed {
        let admin = Pubkey::new_from_array(cb[8..40].try_into().unwrap());
        assert!(ix.accounts.iter().any(|m| m.pubkey == admin && m.is_signer), "config changed without the admin: {ix:?}");
    }
    // Program-owned side accounts.
    for (i, a) in after.iter().enumerate() {
        if a.owner != pid || a.data.is_empty() || a.lamports == 0 {
            continue;
        }
        let b = &before[i];
        let was = b.owner == pid && !b.data.is_empty() && b.lamports > 0;
        match (a.data[0], a.data.len()) {
            (0x5A, 1096) if a.data[2] == 1 => {
                assert!(was && b.data[2] == 1 && b.data[40..] == a.data[40..], "pending key became proven without its Qey: {ix:?}")
            }
            (0x5B, 120) => assert!(was && b.data == a.data, "swap approval created/changed without the Qey: {ix:?}"),
            (0x7E, 160) => {
                if was && b.data[0] == 0x7E {
                    assert!(rd_i64(&a.data, 48) >= rd_i64(&b.data, 48), "recovery request shortened");
                } else {
                    assert!(rd_i64(&a.data, 48) - rd_i64(&a.data, 40) >= MIN_TIMELOCK, "new recovery under the minimum timelock");
                }
            }
            _ => {}
        }
    }
}

fuzz_target!(|input: &[u8]| WORLD.with(|w| run(w, input)));

fn run(w: &World, input: &[u8]) {
    let mut st = w.accounts.clone();
    let mut r = R(input);
    for _ in 0..4 {
        if r.empty() {
            break;
        }
        let ix = build(w, &mut r);
        st[IX_SYSVAR].data = ix_sysvar(&ix);
        let keyed: Vec<(Pubkey, Account)> = w.keys.iter().copied().zip(st.iter().cloned()).collect();
        let res = w.mollusk.process_instruction(&ix, &keyed);
        if std::env::var_os("QEYS_FUZZ_DEBUG").is_some() {
            eprintln!("tag {} -> {:?} cu {}", ix.data[0], res.raw_result, res.compute_units_consumed);
        }
        assert!(!format!("{:?}", res.raw_result).contains("ProgramFailedToComplete"), "program panicked / faulted: {ix:?}");
        if res.raw_result.is_ok() {
            let mut next = st.clone();
            for (k, a) in res.resulting_accounts {
                if let Some(i) = w.keys.iter().position(|x| *x == k) {
                    next[i] = a;
                }
            }
            check(w, &ix, &st, &next);
            st = next;
        }
    }
}
