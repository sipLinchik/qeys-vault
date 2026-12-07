// Attack matrix (CMP-977): every instruction against substituted accounts (foreign vault / PDA / ATA / mint /
// config / program owner), the wrong signer, Falcon replay and cross-operation reuse, broken signatures and keys,
// amount overflows, TVL cap / pause, the 1 % fee cap, swaps whose output leaves the vault, and admin paths.
// Runs against the real compiled .so in LiteSVM (same harness as vault.test.mjs). Fuzzing: program/fuzz/.
import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { Keypair, PublicKey, LAMPORTS_PER_SOL, SystemProgram, TransactionInstruction } from '@solana/web3.js';
import { createSyncNativeInstruction, createAssociatedTokenAccountIdempotentInstruction, createApproveInstruction, NATIVE_MINT } from '@solana/spl-token';
import { falcon512 } from '@noble/post-quantum/falcon.js';
import { address } from '@solana/kit';
import { Env, q, TOKEN_PROGRAM_ID, TOKEN_2022_PROGRAM_ID } from './harness.mjs';

const ROOT = new URL('..', import.meta.url).pathname;
const MOCK_SO = process.env.QEYS_MOCK_SO ?? `${ROOT}mock-dex/target/deploy/qeys_mock_dex.so`;
const SOL = BigInt(LAMPORTS_PER_SOL);
const H48 = 48 * 3600;
const PID_ERR = (env, what) => `Program ${env.pid.toBase58()} failed: ${what}`;

// ------------------------------------------------------------------------------------- world
function setup(o = {}) {
  const env = new Env();
  const admin = env.newWallet();
  const feeWallet = env.newWallet(1);
  const params = {
    feeWallet: feeWallet.publicKey, holderThreshold: 0n, proThreshold: 0n, feeBps: [50, 20, 0], defaultTier: 1,
    paused: false, tradeMode: 0, timelockSecs: H48, solTvlCap: q.U64_MAX, ...o,
  };
  env.must(q.initConfig(env.pid, { authority: env.upgradeAuthority.publicKey, admin: admin.publicKey, params }), [env.upgradeAuthority]);
  return { env, admin, feeWallet, params };
}
function newVault(env, { qey = falcon512.keygen(), sol = 50, deposit = 10n * SOL } = {}) {
  const owner = env.newWallet(sol);
  const [vault] = q.vaultPda(env.pid, owner.publicKey);
  env.must(q.initVault(env.pid, { owner: owner.publicKey, publicKey: qey.publicKey }), [owner], { cu: 120_000 });
  env.must(q.confirmQey(env.pid, { owner: owner.publicKey, sig: q.signQey(qey.secretKey, q.msgs.prove(env.pid, vault, qey.publicKey, owner.publicKey, 0)) }), [owner]);
  if (deposit) env.must(q.deposit(env.pid, { owner: owner.publicKey, lamports: deposit }), [owner]);
  return { owner, qey, vault };
}
const vs = (env, v) => q.decodeVault(env.data(v.vault));
const cfg = (env) => q.decodeConfig(env.data(q.configPda(env.pid)[0]));
const nonce = (env, v) => vs(env, v).nonce;
const sign = (v, msg) => q.signQey(v.qey.secretKey, msg);

/** Copy of an account at a new address (optionally another owner / patched bytes). */
function forge(env, from, owner, patch = () => {}) {
  const a = env.account(from);
  const d = Buffer.from(a.data);
  patch(d);
  const at = Keypair.generate().publicKey;
  env.svm.setAccount({ address: address(at.toBase58()), lamports: a.lamports, data: new Uint8Array(d), programAddress: address(owner ? owner.toBase58() : a.programAddress), executable: false, space: BigInt(d.length) });
  return at;
}
/** Overwrites the data of an existing account (simulate state that cannot be reached otherwise). */
function patchAccount(env, at, patch) {
  const a = env.account(at);
  const d = Buffer.from(a.data);
  patch(d);
  env.svm.setAccount({ ...a, address: address(at.toBase58()), data: new Uint8Array(d) });
}

/** Vault lamports, nonce, every listed token balance: must be identical after `fn`. */
function nothingMoves(env, v, tokenAccounts, fn) {
  const before = { l: env.balance(v.vault), n: nonce(env, v), t: tokenAccounts.map((t) => env.tokenBalance(t)), k: Buffer.from(vs(env, v).pkHash) };
  const r = fn();
  assert.equal(env.balance(v.vault), before.l, 'vault lamports moved');
  assert.equal(nonce(env, v), before.n, 'nonce moved');
  assert.deepEqual(tokenAccounts.map((t) => env.tokenBalance(t)), before.t, 'vault tokens moved');
  assert.ok(Buffer.from(vs(env, v).pkHash).equals(before.k), 'key changed');
  return r;
}
const rejected = (r) => r.ok && r.events.length === 1 && r.events[0].type === 'WithdrawRejected';

/** Token world for one vault: mint, vault ATA with 10M, recipient + fee ATAs. */
function tokens(env, v, feeWallet, tp = TOKEN_PROGRAM_ID) {
  const o = v.owner;
  const mint = env.createMint(o, { tokenProgram: tp });
  const vTa = env.createAta(o, mint, v.vault, tp);
  env.mintTo(o, mint, vTa, 10_000_000n, tp);
  const oTa = env.createAta(o, mint, o.publicKey, tp);
  env.mintTo(o, mint, oTa, 10_000_000n, tp);
  const dest = Keypair.generate().publicKey;
  const dTa = env.createAta(o, mint, dest, tp);
  const fTa = env.createAta(o, mint, feeWallet.publicKey, tp);
  return { mint, vTa, oTa, dest, dTa, fTa, tp };
}

// =====================================================================================
describe('attack: deposit', () => {
  test('foreign vault, fake config, config of another type, vault not owned by the program', () => {
    const { env } = setup();
    const a = newVault(env);
    const b = newVault(env);
    // A signs, B's vault in the vault slot
    const ix = q.deposit(env.pid, { owner: a.owner.publicKey, lamports: SOL });
    ix.keys[1].pubkey = b.vault;
    assert.equal(env.send(ix, [a.owner]).err, 'WrongOwner');
    // config forged by someone else (same bytes, other program owner) / a vault passed as config
    const [c] = q.configPda(env.pid);
    for (const fake of [forge(env, c, Keypair.generate().publicKey), b.vault, forge(env, c, null, (d) => { d[0] = 0x51; })]) {
      const x = q.deposit(env.pid, { owner: a.owner.publicKey, lamports: SOL });
      x.keys[2].pubkey = fake;
      assert.equal(env.send(x, [a.owner]).ok, false);
    }
    // a byte copy of my vault owned by another program
    const x = q.deposit(env.pid, { owner: a.owner.publicKey, lamports: SOL });
    x.keys[1].pubkey = forge(env, a.vault, Keypair.generate().publicKey);
    assert.equal(env.send(x, [a.owner]).err, PID_ERR(env, 'Invalid account owner'));
    // owner flag cleared: no signature -> refused
    const y = q.deposit(env.pid, { owner: a.owner.publicKey, lamports: SOL });
    y.keys[0].isSigner = false;
    const payer = env.newWallet();
    assert.equal(env.send(y, [payer]).ok, false);
  });

  test('token legs: foreign ATA, ATA of another mint, mint swapped, fake token program, mint of the other token program, zero amount', () => {
    const { env, feeWallet } = setup();
    const a = newVault(env);
    const b = newVault(env);
    const t = tokens(env, a, feeWallet);
    const bTa = env.createAta(a.owner, t.mint, b.vault);
    const other = env.createMint(a.owner);
    const aOther = env.createAta(a.owner, other, a.vault);
    const leg = (o) => q.deposit(env.pid, { owner: a.owner.publicKey, tokens: [{ from: t.oTa, to: t.vTa, mint: t.mint, tokenProgram: TOKEN_PROGRAM_ID, amount: 1000n, ...o }] });
    assert.equal(env.send(leg({ to: bTa }), [a.owner]).err, 'BadTokenAccount', "another vault's ATA");
    assert.equal(env.send(leg({ to: t.oTa }), [a.owner]).err, 'BadTokenAccount', 'my wallet ATA as "vault" account');
    assert.equal(env.send(leg({ to: aOther }), [a.owner]).err, 'BadTokenAccount', 'vault ATA of another mint');
    assert.equal(env.send(leg({ mint: other, to: aOther }), [a.owner]).ok, false, 'mint swapped: token program rejects the transfer');
    assert.equal(env.send(leg({ tokenProgram: SystemProgram.programId }), [a.owner]).err, PID_ERR(env, 'incorrect program id for instruction'));
    assert.equal(env.send(leg({ tokenProgram: TOKEN_2022_PROGRAM_ID }), [a.owner]).err, PID_ERR(env, 'incorrect program id for instruction'));
    assert.equal(env.send(leg({ amount: 0n }), [a.owner]).ok, false);
    assert.equal(env.tokenBalance(t.vTa), 10_000_000n);
    assert.equal(env.tokenBalance(bTa), 0n);
  });

  test('instruction data: n > 8, n vs length mismatch, fewer legs than n, empty deposit, truncated', () => {
    const { env } = setup();
    const a = newVault(env);
    const base = q.deposit(env.pid, { owner: a.owner.publicKey, lamports: SOL });
    const bad = (data) => { const x = new TransactionInstruction({ programId: env.pid, keys: base.keys, data: Buffer.from(data) }); return env.send(x, [a.owner]); };
    const head = (lamports, n) => Buffer.concat([Buffer.from([q.IX.DEPOSIT]), q.u64(lamports), Buffer.from([n])]);
    assert.equal(bad(Buffer.concat([head(SOL, 9), Buffer.alloc(72)])).ok, false, 'n = 9 > MAX_DEPOSIT_TOKENS');
    assert.equal(bad(Buffer.concat([head(SOL, 1), Buffer.alloc(7)])).ok, false, 'amount truncated');
    assert.equal(bad(Buffer.concat([head(SOL, 1), Buffer.alloc(16)])).ok, false, 'trailing bytes');
    assert.equal(bad(Buffer.concat([head(SOL, 2), Buffer.alloc(16)])).ok, false, 'n = 2 but no legs');
    assert.equal(bad(head(0n, 0)).ok, false, 'nothing to deposit');
    assert.equal(bad(Buffer.from([q.IX.DEPOSIT, 1, 2, 3])).ok, false, 'truncated header');
    assert.equal(bad(Buffer.from([q.IX.DEPOSIT])).ok, false, 'tag only');
  });

  test('overflow: u64::MAX lamports, TVL counter near u64::MAX; TVL cap exact; pause blocks token-only deposits too', () => {
    const { env, admin, params, feeWallet } = setup({ solTvlCap: 20n * SOL });
    const a = newVault(env, { deposit: 0n });
    assert.equal(env.send(q.deposit(env.pid, { owner: a.owner.publicKey, lamports: q.U64_MAX }), [a.owner]).err, 'TvlCapReached');
    // counter at u64::MAX - 1 (unreachable in practice): +2 must overflow-fail, not wrap
    const [c] = q.configPda(env.pid);
    env.must(q.updateConfig(env.pid, { admin: admin.publicKey, params: { ...params, solTvlCap: q.U64_MAX } }), [admin]);
    patchAccount(env, c, (d) => d.writeBigUInt64LE(q.U64_MAX - 1n, 144));
    assert.equal(env.send(q.deposit(env.pid, { owner: a.owner.publicKey, lamports: 2n }), [a.owner]).ok, false);
    assert.equal(cfg(env).solTvl, q.U64_MAX - 1n);
    patchAccount(env, c, (d) => d.writeBigUInt64LE(0n, 144));
    env.must(q.updateConfig(env.pid, { admin: admin.publicKey, params: { ...params, solTvlCap: 5n * SOL } }), [admin]);
    env.must(q.deposit(env.pid, { owner: a.owner.publicKey, lamports: 5n * SOL }), [a.owner]);
    assert.equal(env.send(q.deposit(env.pid, { owner: a.owner.publicKey, lamports: 1n }), [a.owner]).err, 'TvlCapReached');
    env.must(q.updateConfig(env.pid, { admin: admin.publicKey, params: { ...params, paused: true } }), [admin]);
    const t = tokens(env, a, feeWallet);
    const leg = q.deposit(env.pid, { owner: a.owner.publicKey, tokens: [{ from: t.oTa, to: t.vTa, mint: t.mint, tokenProgram: TOKEN_PROGRAM_ID, amount: 1n }] });
    assert.equal(env.send(leg, [a.owner]).err, 'DepositsPaused');
  });
});

// =====================================================================================
describe('attack: withdraw with the Qey', () => {
  test('replay: same signature again, across vaults sharing one Qey, across program ids', () => {
    const { env, feeWallet } = setup();
    const shared = falcon512.keygen();
    const a = newVault(env, { qey: shared });
    const b = newVault(env, { qey: shared });
    const to = Keypair.generate().publicKey;
    const n = nonce(env, a);
    const sig = sign(a, q.msgs.withdrawSol(env.pid, a.vault, SOL, to, n));
    const ix = q.withdrawSol(env.pid, { owner: a.owner.publicKey, amount: SOL, recipient: to, feeWallet: feeWallet.publicKey, sig });
    // (two withdrawals do not fit in one 1232-byte transaction: 2 × 666 B signatures)
    assert.equal(env.must(ix, [a.owner]).events[0].type, 'Withdraw');
    assert.ok(nothingMoves(env, a, [], () => rejected(env.send(ix, [a.owner]))), 'second use of the same signature');
    assert.equal(env.balance(to), SOL - SOL * 20n / 10000n);
    // B has the same Qey and the same nonce, but the message names A's vault
    assert.equal(nonce(env, b), n);
    const forB = q.withdrawSol(env.pid, { owner: b.owner.publicKey, amount: SOL, recipient: to, feeWallet: feeWallet.publicKey, sig });
    assert.ok(nothingMoves(env, b, [], () => rejected(env.send(forB, [b.owner]))));
    const forB2 = sign(b, q.msgs.withdrawSol(Keypair.generate().publicKey, b.vault, SOL, to, n)); // other program id
    assert.ok(nothingMoves(env, b, [], () => rejected(env.send(q.withdrawSol(env.pid, { owner: b.owner.publicKey, amount: SOL, recipient: to, feeWallet: feeWallet.publicKey, sig: forB2 }), [b.owner]))));
  });

  test('every other Qey operation signed at the current nonce is not a withdrawal', () => {
    const { env, feeWallet } = setup();
    const v = newVault(env);
    const to = Keypair.generate().publicKey;
    const n = nonce(env, v);
    const k2 = falcon512.keygen();
    const mint = Keypair.generate().publicKey;
    const msgs = [
      q.message(env.pid, v.vault, q.OP.WITHDRAW_TOKEN, new Uint8Array(32), SOL, to, n), // token op, zero mint
      q.msgs.prove(env.pid, v.vault, k2.publicKey, to, n),
      q.msgs.rotate(env.pid, v.vault, k2.publicKey, to, n),
      q.message(env.pid, v.vault, q.OP.CANCEL_RECOVERY, new Uint8Array(32), SOL, to, n),
      q.message(env.pid, v.vault, q.OP.APPROVE_SWAP, new Uint8Array(32), SOL, to, n),
      q.message(env.pid, v.vault, q.OP.TRADE_LIMITS, new Uint8Array(32), SOL, to, n),
      q.message(env.pid, v.vault, 0, new Uint8Array(32), SOL, to, n),
      q.message(env.pid, v.vault, q.OP.WITHDRAW_SOL, mint, SOL, to, n), // SOL op with a mint as subject
      q.message(env.pid, v.vault, q.OP.WITHDRAW_SOL, new Uint8Array(32), SOL - 1n, to, n), // amount off by one
      q.message(env.pid, v.vault, q.OP.WITHDRAW_SOL, new Uint8Array(32), SOL, to, n + 1n), // future nonce
      Buffer.concat([Buffer.from('qeys:v2'), q.msgs.withdrawSol(env.pid, v.vault, SOL, to, n).subarray(7)]), // other domain
    ];
    for (const m of msgs) {
      const ix = q.withdrawSol(env.pid, { owner: v.owner.publicKey, amount: SOL, recipient: to, feeWallet: feeWallet.publicKey, sig: sign(v, m) });
      assert.ok(nothingMoves(env, v, [], () => rejected(env.send(ix, [v.owner]))), `accepted: op ${m[71]}`);
    }
    assert.equal(env.balance(to), 0n);
    assert.equal(vs(env, v).rejected, BigInt(msgs.length));
  });

  test('broken signatures: truncated, extended, zero, 0xFF, bit flips in salt / body / padding, another key', () => {
    const { env, feeWallet } = setup();
    const v = newVault(env);
    const to = Keypair.generate().publicKey;
    const good = sign(v, q.msgs.withdrawSol(env.pid, v.vault, SOL, to, nonce(env, v)));
    const raw = (sig) => new TransactionInstruction({
      programId: env.pid, keys: q.withdrawSol(env.pid, { owner: v.owner.publicKey, amount: SOL, recipient: to, feeWallet: feeWallet.publicKey, sig: good }).keys,
      data: Buffer.concat([Buffer.from([q.IX.WITHDRAW, q.OP.WITHDRAW_SOL]), q.u64(SOL), sig]),
    });
    let used = good.length; while (good[used - 1] === 0) used--;
    const flip = (i) => { const s = Buffer.from(good); s[i] ^= 1; return s; };
    for (const s of [good.subarray(0, 665), Buffer.alloc(0)]) assert.equal(env.send(raw(s), [v.owner]).ok, false, 'wrong length -> invalid data');
    assert.equal(env.send(raw(Buffer.concat([good, Buffer.from([0])])), [v.owner]).ok, false);
    const variants = [Buffer.alloc(666), Buffer.alloc(666, 0xff), flip(0), flip(1), flip(20), flip(41), flip(300), flip(used - 1), flip(665),
      sign({ qey: falcon512.keygen() }, q.msgs.withdrawSol(env.pid, v.vault, SOL, to, nonce(env, v)))];
    if (used < 666) variants.push(flip(used)); // non-zero byte in the zero padding
    for (const s of variants) assert.ok(nothingMoves(env, v, [], () => rejected(env.send(raw(s), [v.owner]))), 'mangled signature accepted');
    env.must(raw(good), [v.owner]);
  });

  test('accounts: recipient swapped after signing, fee wallet swapped, foreign vault, Qey alone, stranger as owner', () => {
    const { env, feeWallet } = setup();
    const a = newVault(env);
    const b = newVault(env);
    const to = Keypair.generate().publicKey;
    const thief = env.newWallet();
    const sig = sign(a, q.msgs.withdrawSol(env.pid, a.vault, SOL, to, nonce(env, a)));
    const mk = (o = {}) => q.withdrawSol(env.pid, { owner: a.owner.publicKey, amount: SOL, recipient: to, feeWallet: feeWallet.publicKey, sig, ...o });
    assert.ok(nothingMoves(env, a, [], () => rejected(env.send(mk({ recipient: thief.publicKey }), [a.owner]))));
    assert.equal(nothingMoves(env, a, [], () => env.send(mk({ feeWallet: thief.publicKey }), [a.owner])).err, 'BadFeeAccount');
    const foreign = mk(); foreign.keys[1].pubkey = b.vault;
    assert.equal(env.send(foreign, [a.owner]).err, 'WrongOwner');
    const stranger = q.withdrawSol(env.pid, { owner: thief.publicKey, amount: SOL, recipient: to, feeWallet: feeWallet.publicKey, sig });
    stranger.keys[1].pubkey = a.vault;
    assert.equal(env.send(stranger, [thief]).err, 'WrongOwner');
    const qeyOnly = mk(); qeyOnly.keys[0].isSigner = false;
    assert.equal(env.send(qeyOnly, [thief]).ok, false);
    env.must(mk(), [a.owner]);
  });

  test('amounts: u64::MAX, balance above the rent reserve + 1, zero; fee exactly 1 % at the cap, never more', () => {
    const { env, admin, params, feeWallet } = setup();
    const v = newVault(env);
    const to = env.newWallet(1).publicKey;
    const w = (amount) => q.withdrawSol(env.pid, { owner: v.owner.publicKey, amount, recipient: to, feeWallet: feeWallet.publicKey, sig: sign(v, q.msgs.withdrawSol(env.pid, v.vault, amount, to, nonce(env, v))) });
    const free = env.balance(v.vault) - env.rent(1152);
    for (const amount of [q.U64_MAX, free + 1n, 0n]) assert.equal(nothingMoves(env, v, [], () => env.send(w(amount), [v.owner])).err, 'InsufficientFunds');
    env.must(q.updateConfig(env.pid, { admin: admin.publicKey, params: { ...params, feeBps: [100, 100, 100], defaultTier: 0 } }), [admin]);
    const f0 = env.balance(feeWallet.publicKey), t0 = env.balance(to);
    env.must(w(free), [v.owner]);
    assert.equal(env.balance(feeWallet.publicKey) - f0, free / 100n);
    assert.equal(env.balance(to) - t0, free - free / 100n);
    assert.equal(env.balance(v.vault), env.rent(1152), 'rent reserve stays');
    // a config byte-patched to 255 % (unreachable through update_config) is still capped at 1 % when used
    const v2 = newVault(env);
    patchAccount(env, q.configPda(env.pid)[0], (d) => { d.writeUInt16LE(25_500, 120); d.writeUInt16LE(25_500, 122); d.writeUInt16LE(25_500, 124); });
    const f1 = env.balance(feeWallet.publicKey);
    env.must(q.withdrawSol(env.pid, { owner: v2.owner.publicKey, amount: SOL, recipient: to, feeWallet: feeWallet.publicKey, sig: sign(v2, q.msgs.withdrawSol(env.pid, v2.vault, SOL, to, nonce(env, v2))) }), [v2.owner]);
    assert.equal(env.balance(feeWallet.publicKey) - f1, SOL / 100n);
  });

  for (const [name, tp] of [['SPL Token', TOKEN_PROGRAM_ID], ['Token-2022', TOKEN_2022_PROGRAM_ID]]) {
    test(`tokens (${name}): vault ATA of another vault / mint, recipient ATA swapped, mint swapped, fee ATA foreign, fake token program`, () => {
      const { env, feeWallet } = setup();
      const a = newVault(env);
      const b = newVault(env);
      const t = tokens(env, a, feeWallet, tp);
      const bTa = env.createAta(a.owner, t.mint, b.vault, tp);
      env.mintTo(a.owner, t.mint, bTa, 5_000_000n, tp);
      const thief = env.newWallet();
      const thiefTa = env.createAta(thief, t.mint, thief.publicKey, tp);
      const other = env.createMint(a.owner, { tokenProgram: tp });
      const aOther = env.createAta(a.owner, other, a.vault, tp);
      env.mintTo(a.owner, other, aOther, 5_000_000n, tp);
      const otherDest = env.createAta(a.owner, other, t.dest, tp);
      const amount = 1_000_000n;
      const sig = () => sign(a, q.msgs.withdrawToken(env.pid, a.vault, t.mint, amount, t.dest, nonce(env, a)));
      const mk = (o = {}) => q.withdrawToken(env.pid, { owner: a.owner.publicKey, amount, vaultToken: t.vTa, recipientToken: t.dTa, mint: t.mint, tokenProgram: tp, feeToken: t.fTa, sig: sig(), ...o });
      const watch = [t.vTa, bTa, aOther];
      assert.equal(nothingMoves(env, a, watch, () => env.send(mk({ vaultToken: bTa }), [a.owner])).err, 'BadTokenAccount', "B's vault ATA");
      assert.ok(nothingMoves(env, a, watch, () => rejected(env.send(mk({ recipientToken: thiefTa }), [a.owner]))), 'recipient swapped');
      assert.ok(nothingMoves(env, a, watch, () => rejected(env.send(mk({ vaultToken: aOther, recipientToken: otherDest, mint: other }), [a.owner]))), 'mint swapped (signature names the other mint)');
      assert.equal(nothingMoves(env, a, watch, () => env.send(mk({ vaultToken: aOther }), [a.owner])).err, 'BadTokenAccount', 'vault ATA of another mint');
      assert.equal(nothingMoves(env, a, watch, () => env.send(mk({ feeToken: thiefTa }), [a.owner])).err, 'BadFeeAccount');
      assert.equal(nothingMoves(env, a, watch, () => env.send(mk({ tokenProgram: SystemProgram.programId }), [a.owner])).ok, false);
      assert.equal(nothingMoves(env, a, watch, () => env.send(mk({ tokenProgram: tp.equals(TOKEN_PROGRAM_ID) ? TOKEN_2022_PROGRAM_ID : TOKEN_PROGRAM_ID }), [a.owner])).ok, false);
      env.must(mk(), [a.owner]);
      assert.equal(env.tokenBalance(t.dTa), amount - amount * 20n / 10000n);
    });
  }

  test('pause and TVL cap never block a withdrawal', () => {
    const { env, admin, params, feeWallet } = setup();
    const v = newVault(env);
    env.must(q.updateConfig(env.pid, { admin: admin.publicKey, params: { ...params, paused: true, solTvlCap: 0n } }), [admin]);
    const to = Keypair.generate().publicKey;
    env.must(q.withdrawSol(env.pid, { owner: v.owner.publicKey, amount: SOL, recipient: to, feeWallet: feeWallet.publicKey, sig: sign(v, q.msgs.withdrawSol(env.pid, v.vault, SOL, to, nonce(env, v))) }), [v.owner]);
  });
});

// =====================================================================================
describe('attack: recovery (timelock) and cancel', () => {
  test('request: foreign vault, non-canonical recovery address, second request, bad kinds; deadline = config timelock', () => {
    const { env } = setup();
    const a = newVault(env);
    const b = newVault(env);
    const to = Keypair.generate().publicKey;
    const req = (o = {}) => q.requestRecovery(env.pid, { owner: a.owner.publicKey, kind: q.KIND.WITHDRAW_SOL, amount: SOL, recipient: to, ...o });
    const foreign = req(); foreign.keys[1].pubkey = b.vault;
    assert.equal(env.send(foreign, [a.owner]).err, 'WrongOwner');
    const notPda = req(); notPda.keys[2].pubkey = Keypair.generate().publicKey;
    assert.equal(env.send(notPda, [a.owner]).err, PID_ERR(env, 'Provided seeds do not result in a valid address'));
    const bPda = req(); bPda.keys[2].pubkey = q.recoveryPda(env.pid, b.vault)[0];
    assert.equal(env.send(bPda, [a.owner]).ok, false, "B's recovery PDA for A's vault");
    assert.equal(env.send(req({ kind: q.KIND.WITHDRAW_SOL, mint: Keypair.generate().publicKey }), [a.owner]).ok, false, 'SOL kind with a mint');
    assert.equal(env.send(req({ kind: q.KIND.WITHDRAW_TOKEN }), [a.owner]).ok, false, 'token kind without a mint');
    assert.equal(env.send(req({ amount: 0n }), [a.owner]).ok, false, 'zero amount');
    assert.equal(env.send(req({ kind: 9 }), [a.owner]).ok, false, 'unknown kind');
    const t0 = env.now();
    env.must(req(), [a.owner]);
    const r = q.decodeRecovery(env.data(q.recoveryPda(env.pid, a.vault)[0]));
    assert.equal(r.executeAfter - r.requestedAt, BigInt(H48));
    assert.ok(r.requestedAt >= t0);
    assert.equal(env.send(req({ amount: 2n }), [a.owner]).err, 'RecoveryPending');
  });

  test('execute: stranger, before the deadline (−1 s), other recipient, other mint / recipient ATA, recovery of another vault, too much', () => {
    const { env, feeWallet } = setup();
    const a = newVault(env);
    const b = newVault(env);
    const t = tokens(env, a, feeWallet);
    const thief = env.newWallet();
    env.must(q.requestRecovery(env.pid, { owner: a.owner.publicKey, kind: q.KIND.WITHDRAW_TOKEN, mint: t.mint, amount: 1000n, recipient: t.dest }), [a.owner]);
    env.must(q.requestRecovery(env.pid, { owner: b.owner.publicKey, kind: q.KIND.WITHDRAW_SOL, amount: SOL, recipient: thief.publicKey }), [b.owner]);
    const ex = (o = {}) => q.executeRecovery(env.pid, { owner: a.owner.publicKey, kind: q.KIND.WITHDRAW_TOKEN, vaultToken: t.vTa, recipientToken: t.dTa, mint: t.mint, tokenProgram: TOKEN_PROGRAM_ID, feeToken: t.fTa, ...o });
    const after = q.decodeRecovery(env.data(q.recoveryPda(env.pid, a.vault)[0])).executeAfter;
    env.warp(Number(after - env.now()) - 1);
    assert.equal(env.send(ex(), [a.owner]).err, 'TimelockNotExpired');
    env.warp(1);
    const byThief = ex(); byThief.keys[0].pubkey = thief.publicKey;
    assert.equal(env.send(byThief, [thief]).err, 'WrongOwner');
    const thiefTa = env.createAta(thief, t.mint, thief.publicKey);
    const watch = [t.vTa];
    assert.equal(nothingMoves(env, a, watch, () => env.send(ex({ recipientToken: thiefTa }), [a.owner])).err, 'BadTokenAccount');
    const other = env.createMint(a.owner);
    assert.equal(nothingMoves(env, a, watch, () => env.send(ex({ mint: other }), [a.owner])).ok, false);
    const bReq = ex(); bReq.keys[3].pubkey = q.recoveryPda(env.pid, b.vault)[0];
    assert.equal(nothingMoves(env, a, watch, () => env.send(bReq, [a.owner])).err, 'NoRecovery', "B's request against A's vault");
    // SOL request of B: recipient must be the requested one; executing with A's vault slot fails
    const exB = (o = {}) => q.executeRecovery(env.pid, { owner: b.owner.publicKey, kind: q.KIND.WITHDRAW_SOL, recipient: thief.publicKey, feeWallet: feeWallet.publicKey, ...o });
    assert.equal(env.send(exB({ recipient: a.owner.publicKey }), [b.owner]).ok, false, 'other recipient');
    const cross = exB(); cross.keys[1].pubkey = a.vault;
    assert.equal(env.send(cross, [b.owner]).err, 'WrongOwner');
    env.must(ex(), [a.owner]);
    assert.equal(env.tokenBalance(t.dTa), 1000n - 2n); // 0.2 % fee, floored
    // too much: request more than the vault holds -> refused, request stays, can be cancelled
    env.must(q.requestRecovery(env.pid, { owner: a.owner.publicKey, kind: q.KIND.WITHDRAW_SOL, amount: 1000n * SOL, recipient: t.dest }), [a.owner]);
    env.warp(H48);
    assert.equal(env.send(q.executeRecovery(env.pid, { owner: a.owner.publicKey, kind: q.KIND.WITHDRAW_SOL, recipient: t.dest, feeWallet: feeWallet.publicKey }), [a.owner]).err, 'InsufficientFunds');
    assert.ok(env.account(q.recoveryPda(env.pid, a.vault)[0]));
  });

  test('cancel: stranger without Qey, rent redirected, Qey signature for another request / amount / owner, replay after cancel', () => {
    const { env } = setup();
    const a = newVault(env);
    const to = Keypair.generate().publicKey;
    const thief = env.newWallet();
    env.must(q.requestRecovery(env.pid, { owner: a.owner.publicKey, kind: q.KIND.WITHDRAW_SOL, amount: SOL, recipient: to }), [a.owner]);
    const [rec] = q.recoveryPda(env.pid, a.vault);
    const r = q.decodeRecovery(env.data(rec));
    assert.equal(env.send(q.cancelRecovery(env.pid, { owner: a.owner.publicKey, authority: thief.publicKey }), [thief]).err, 'WrongOwner');
    const redirect = q.cancelRecovery(env.pid, { owner: a.owner.publicKey }); redirect.keys[3].pubkey = thief.publicKey;
    assert.equal(env.send(redirect, [a.owner]).err, 'WrongOwner', 'rent to someone else');
    const n = nonce(env, a);
    for (const m of [
      q.msgs.cancelRecovery(env.pid, a.vault, { target: r.target, amount: SOL + 1n }, a.owner.publicKey, n),
      q.msgs.cancelRecovery(env.pid, a.vault, { target: thief.publicKey.toBuffer(), amount: SOL }, a.owner.publicKey, n),
      q.msgs.cancelRecovery(env.pid, a.vault, r, thief.publicKey, n),
      q.msgs.withdrawSol(env.pid, a.vault, SOL, to, n),
    ]) {
      assert.equal(env.send(q.cancelRecovery(env.pid, { owner: a.owner.publicKey, authority: thief.publicKey, sig: sign(a, m) }), [thief]).err, 'BadQeySignature');
    }
    // Qey cancel with rent redirected to the helper -> refused (rent always goes to the owner)
    const good = sign(a, q.msgs.cancelRecovery(env.pid, a.vault, r, a.owner.publicKey, n));
    const toHelper = q.cancelRecovery(env.pid, { owner: a.owner.publicKey, authority: thief.publicKey, sig: good }); toHelper.keys[3].pubkey = thief.publicKey;
    assert.equal(env.send(toHelper, [thief]).err, 'WrongOwner');
    const o0 = env.balance(a.owner.publicKey);
    env.must(q.cancelRecovery(env.pid, { owner: a.owner.publicKey, authority: thief.publicKey, sig: good }), [thief]);
    assert.ok(env.balance(a.owner.publicKey) > o0, 'rent back to the owner');
    assert.equal(env.account(rec), null);
    assert.equal(env.send(q.cancelRecovery(env.pid, { owner: a.owner.publicKey, authority: thief.publicKey, sig: good }), [thief]).err, 'NoRecovery');
  });
});

// =====================================================================================
describe('attack: Qey replacement', () => {
  test('stage / prove / rotate / close on a foreign vault; pending of another vault; prove with the old key', () => {
    const { env } = setup();
    const a = newVault(env);
    const b = newVault(env);
    const k2 = falcon512.keygen();
    const st = q.stageQey(env.pid, { owner: b.owner.publicKey, publicKey: k2.publicKey }); st.keys[1].pubkey = a.vault; st.keys[2].pubkey = q.pendingPda(env.pid, a.vault)[0];
    assert.equal(env.send(st, [b.owner]).err, 'WrongOwner');
    env.must(q.stageQey(env.pid, { owner: b.owner.publicKey, publicKey: k2.publicKey }), [b.owner]);
    env.must(q.stageQey(env.pid, { owner: a.owner.publicKey, publicKey: falcon512.keygen().publicKey }), [a.owner]);
    // A's instructions with B's pending account
    const n = nonce(env, a);
    const pr = q.proveQey(env.pid, { owner: a.owner.publicKey, sig: q.signQey(k2.secretKey, q.msgs.prove(env.pid, a.vault, k2.publicKey, a.owner.publicKey, n)) });
    pr.keys[2].pubkey = q.pendingPda(env.pid, b.vault)[0];
    assert.equal(env.send(pr, [a.owner]).ok, false);
    const cl = q.closePending(env.pid, { owner: a.owner.publicKey }); cl.keys[2].pubkey = q.pendingPda(env.pid, b.vault)[0];
    assert.equal(env.send(cl, [a.owner]).ok, false);
    assert.ok(env.account(q.pendingPda(env.pid, b.vault)[0]), "B's staged key survives");
    // prove B's staged key with B's OLD key -> refused
    const old = q.proveQey(env.pid, { owner: b.owner.publicKey, sig: sign(b, q.msgs.prove(env.pid, b.vault, k2.publicKey, b.owner.publicKey, nonce(env, b))) });
    assert.equal(env.send(old, [b.owner]).err, 'BadQeySignature');
  });

  test('rotate: signature for another new key / owner / nonce is recorded as rejected; replay after rotation; old key dead', () => {
    const { env, feeWallet } = setup();
    const v = newVault(env);
    const k2 = falcon512.keygen();
    const k3 = falcon512.keygen();
    env.must(q.stageQey(env.pid, { owner: v.owner.publicKey, publicKey: k2.publicKey }), [v.owner]);
    const n = nonce(env, v);
    env.must(q.proveQey(env.pid, { owner: v.owner.publicKey, sig: q.signQey(k2.secretKey, q.msgs.prove(env.pid, v.vault, k2.publicKey, v.owner.publicKey, n)) }), [v.owner]);
    const thief = Keypair.generate().publicKey;
    for (const m of [q.msgs.rotate(env.pid, v.vault, k3.publicKey, v.owner.publicKey, n), q.msgs.rotate(env.pid, v.vault, k2.publicKey, thief, n),
      q.msgs.rotate(env.pid, v.vault, k2.publicKey, v.owner.publicKey, n + 1n), q.msgs.prove(env.pid, v.vault, k2.publicKey, v.owner.publicKey, n)]) {
      const r = nothingMoves(env, v, [], () => env.send(q.rotateQey(env.pid, { owner: v.owner.publicKey, sig: sign(v, m) }), [v.owner]));
      assert.equal(r.events[0].type, 'RotateRejected');
    }
    const good = sign(v, q.msgs.rotate(env.pid, v.vault, k2.publicKey, v.owner.publicKey, n));
    env.must(q.rotateQey(env.pid, { owner: v.owner.publicKey, sig: good }), [v.owner]);
    assert.ok(Buffer.from(vs(env, v).pkHash).equals(q.pkHash(k2.publicKey)));
    // stage k2 again and replay the same rotate signature: nonce moved -> rejected
    env.must(q.stageQey(env.pid, { owner: v.owner.publicKey, publicKey: k3.publicKey }), [v.owner]);
    env.must(q.proveQey(env.pid, { owner: v.owner.publicKey, sig: q.signQey(k3.secretKey, q.msgs.prove(env.pid, v.vault, k3.publicKey, v.owner.publicKey, nonce(env, v))) }), [v.owner]);
    assert.equal(env.send(q.rotateQey(env.pid, { owner: v.owner.publicKey, sig: good }), [v.owner]).events[0].type, 'RotateRejected');
    const to = Keypair.generate().publicKey;
    const oldKey = q.signQey(v.qey.secretKey, q.msgs.withdrawSol(env.pid, v.vault, SOL, to, nonce(env, v)));
    assert.ok(rejected(env.send(q.withdrawSol(env.pid, { owner: v.owner.publicKey, amount: SOL, recipient: to, feeWallet: feeWallet.publicKey, sig: oldKey }), [v.owner])));
  });

  test('broken public keys: wrong length, zero, header byte, coefficient >= q, all 0xFF', () => {
    const { env } = setup();
    const v = newVault(env);
    const good = Buffer.from(falcon512.keygen().publicKey);
    const hdr = Buffer.from(good); hdr[0] = 0x0a;
    const big = Buffer.from(good); big[1] = 0xff; big[2] = 0xff; // first 14-bit coefficient = 16383 >= 12289
    for (const pk of [good.subarray(0, 896), Buffer.concat([good, Buffer.from([0])]), Buffer.alloc(897), Buffer.alloc(897, 0xff), hdr, big]) {
      assert.equal(env.send(q.stageQey(env.pid, { owner: v.owner.publicKey, publicKey: pk }), [v.owner], { cu: 120_000 }).ok, false, `key accepted: ${pk.length} B`);
      const o = env.newWallet();
      assert.equal(env.send(q.initVault(env.pid, { owner: o.publicKey, publicKey: pk }), [o], { cu: 120_000 }).ok, false);
    }
  });

  test('timelocked rotation: wallet-only request cannot be executed early, by a stranger, or for a swapped key', () => {
    const { env } = setup();
    const v = newVault(env);
    const k2 = falcon512.keygen();
    env.must(q.stageQey(env.pid, { owner: v.owner.publicKey, publicKey: k2.publicKey }), [v.owner]);
    env.must(q.proveQey(env.pid, { owner: v.owner.publicKey, sig: q.signQey(k2.secretKey, q.msgs.prove(env.pid, v.vault, k2.publicKey, v.owner.publicKey, nonce(env, v))) }), [v.owner]);
    env.must(q.requestRecovery(env.pid, { owner: v.owner.publicKey, kind: q.KIND.ROTATE }), [v.owner]);
    const ex = () => q.executeRecovery(env.pid, { owner: v.owner.publicKey, kind: q.KIND.ROTATE });
    assert.equal(env.send(ex(), [v.owner]).err, 'TimelockNotExpired');
    env.warp(H48);
    const thief = env.newWallet();
    const st = ex(); st.keys[0].pubkey = thief.publicKey;
    assert.equal(env.send(st, [thief]).err, 'WrongOwner');
    env.must(ex(), [v.owner]);
    assert.ok(Buffer.from(vs(env, v).pkHash).equals(q.pkHash(k2.publicKey)));
  });
});

// =====================================================================================
describe('attack: Trade (swap / approve_swap / set_trade_limits)', () => {
  function tradeWorld() {
    const s = setup({ tradeMode: 2 });
    const { env, admin } = s;
    env.svm.addProgramFromFile(address(q.JUPITER_V6.toBase58()), MOCK_SO);
    if (!env.account(NATIVE_MINT)) {
      const d = Buffer.alloc(82); d[44] = 9; d[45] = 1;
      env.svm.setAccount({ address: address(NATIVE_MINT.toBase58()), lamports: 1_000_000_000n, data: new Uint8Array(d), programAddress: address(TOKEN_PROGRAM_ID.toBase58()), executable: false, space: 82n });
    }
    const att = Keypair.generate();
    env.must(q.setAttestor(env.pid, { admin: admin.publicKey, attestor: att.publicKey }), [admin]);
    const der = Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), Buffer.from(att.secretKey.subarray(0, 32))]);
    const key = crypto.createPrivateKey({ key: der, format: 'der', type: 'pkcs8' });
    const attSign = (msg) => crypto.sign(null, msg, key);
    const lp = env.newWallet(1000);
    const meme = env.createMint(lp);
    const [poolAuth] = PublicKey.findProgramAddressSync([Buffer.from('pool')], q.JUPITER_V6);
    const poolSol = env.createAta(lp, NATIVE_MINT, poolAuth);
    env.must([SystemProgram.transfer({ fromPubkey: lp.publicKey, toPubkey: poolSol, lamports: 500 * LAMPORTS_PER_SOL }), createSyncNativeInstruction(poolSol)], [lp]);
    const poolMeme = env.createAta(lp, meme, poolAuth);
    env.mintTo(lp, meme, poolMeme, 10n ** 15n);
    const v = newVault(env, { deposit: 20n * SOL });
    const vSol = env.ata(NATIVE_MINT, v.vault);
    const vMeme = env.ata(meme, v.vault);
    env.must([createAssociatedTokenAccountIdempotentInstruction(v.owner.publicKey, vSol, v.vault, NATIVE_MINT),
      createAssociatedTokenAccountIdempotentInstruction(v.owner.publicKey, vMeme, v.vault, meme)], [v.owner]);
    const thief = env.newWallet(5);
    const thiefMeme = env.createAta(thief, meme, thief.publicKey);
    return { ...s, att, attSign, meme, poolAuth, poolSol, poolMeme, v, vSol, vMeme, thief, thiefMeme };
  }
  /** SOL -> MEME through the mock pool (honest unless mode / accounts overridden). */
  function buy(w, { amountIn = SOL, rate = 1000n, mode = 0, minOut = 0n, quote, approval = false, vaultOut = w.vMeme, vaultIn = w.vSol, extraRoute = [], ed = {} } = {}) {
    const route = [
      { pubkey: w.v.vault }, { pubkey: vaultIn, isWritable: true }, { pubkey: vaultOut, isWritable: true },
      { pubkey: w.poolSol, isWritable: true }, { pubkey: w.poolMeme, isWritable: true }, { pubkey: w.poolAuth }, { pubkey: TOKEN_PROGRAM_ID },
      ...(mode ? [{ pubkey: mode === 1 ? w.thiefMeme : w.thief.publicKey, isWritable: true }] : []), ...extraRoute,
    ];
    const ixs = [];
    if (quote) {
      const msg = q.quoteMessage(w.env.pid, w.v.vault, { mintIn: NATIVE_MINT, amountIn, mintOut: w.meme, ...quote });
      const e = q.ed25519Ix(ed.pub ?? w.att.publicKey, (ed.sign ?? w.attSign)(msg), msg);
      if (ed.patch) ed.patch(e.data);
      ixs.push(e);
    }
    ixs.push(q.swap(w.env.pid, { owner: w.v.owner.publicKey, vaultIn, vaultOut, route, routeData: Buffer.concat([Buffer.from([mode]), q.u64(amountIn), q.u64(rate), q.u64(1n)]),
      amountIn, minOut, quote, approval, flags: q.SWAP_FLAG.WRAP_IN | q.SWAP_FLAG.CLOSE_IN }));
    return ixs;
  }
  const limits = (w, slippageBps, dailyLimit) => w.env.must(q.setTradeLimits(w.env.pid, { owner: w.v.owner.publicKey, slippageBps, dailyLimit,
    sig: sign(w.v, q.msgs.tradeLimits(w.env.pid, w.v.vault, { slippageBps, dailyLimit }, w.v.owner.publicKey, nonce(w.env, w.v))) }), [w.v.owner]);
  const quote = (w, o = {}) => ({ expectedOut: 1000n * SOL, valueUsd: 100_000_000n, expires: w.env.now() + 60n, ...o });

  test('output must land in a token account of this vault: thief ATA / other vault ATA / wallet ATA as vault_out', () => {
    const w = tradeWorld();
    limits(w, 100, 10_000_000_000n);
    const b = newVault(w.env);
    const bMeme = w.env.createAta(w.v.owner, w.meme, b.vault);
    const ownerMeme = w.env.createAta(w.v.owner, w.meme, w.v.owner.publicKey);
    for (const out of [w.thiefMeme, bMeme, ownerMeme]) {
      const r = nothingMoves(w.env, w.v, [w.vMeme], () => w.env.send(buy(w, { vaultOut: out, quote: quote(w) }), [w.v.owner], { cu: 1_000_000 }));
      assert.equal(r.err, 'BadRoute');
    }
    assert.equal(w.env.tokenBalance(w.thiefMeme), 0n);
    // and the honest swap with the same quote goes through
    w.env.must(buy(w, { quote: quote(w) }), [w.v.owner], { cu: 1_000_000 });
    assert.equal(w.env.tokenBalance(w.vMeme), 1000n * SOL);
  });

  test('vault_in / vault_out with a delegate set before the swap, same account in and out, non-Jupiter aggregator', () => {
    const w = tradeWorld();
    limits(w, 100, 10_000_000_000n);
    const send = (ixs) => w.env.send(ixs, [w.v.owner], { cu: 1_000_000 });
    // the wallet cannot put a delegate on a vault token account (the vault PDA is the authority)
    assert.equal(w.env.send(createApproveInstruction(w.vMeme, w.thief.publicKey, w.v.owner.publicKey, 1n), [w.v.owner]).ok, false);
    // a delegate / close authority present anyway (state forced) -> the account is not a vault account for Trade
    const withDelegate = (d) => { d.writeUInt32LE(1, 72); w.thief.publicKey.toBuffer().copy(d, 76); };
    const withCloser = (d) => { d.writeUInt32LE(1, 129); w.thief.publicKey.toBuffer().copy(d, 133); };
    for (const patch of [withDelegate, withCloser]) {
      const saved = Buffer.from(w.env.data(w.vMeme));
      patchAccount(w.env, w.vMeme, patch);
      assert.equal(send(buy(w, { quote: quote(w) })).err, 'BadRoute');
      patchAccount(w.env, w.vMeme, (d) => saved.copy(d));
    }
    assert.equal(send(buy(w, { vaultOut: w.vSol, quote: quote(w) })).ok, false, 'in = out');
    // aggregator that is not Jupiter (the devnet test pool id is not accepted by the mainnet build)
    const ixs = buy(w, { quote: quote(w) });
    ixs[ixs.length - 1].keys[9].pubkey = q.MOCK_DEX_DEVNET;
    assert.equal(send(ixs).err, 'BadRoute');
    w.env.must(buy(w, { quote: quote(w) }), [w.v.owner], { cu: 1_000_000 });
  });

  test('quotes: offsets into another instruction, two signatures in one precompile ix, attestor key swapped, quote for more output', () => {
    const w = tradeWorld();
    limits(w, 100, 10_000_000_000n);
    const send = (ixs) => w.env.send(ixs, [w.v.owner], { cu: 1_000_000 });
    // message offset pointing outside "this" instruction (instruction index 0 instead of 0xFFFF)
    assert.equal(send(buy(w, { quote: quote(w), ed: { patch: (d) => d.writeUInt16LE(0, 14) } })).ok, false);
    // two signatures declared
    assert.equal(send(buy(w, { quote: quote(w), ed: { patch: (d) => { d[0] = 2; } } })).ok, false);
    // signed by another key that claims to be the attestor
    const fake = Keypair.generate();
    const der = Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), Buffer.from(fake.secretKey.subarray(0, 32))]);
    const k = crypto.createPrivateKey({ key: der, format: 'der', type: 'pkcs8' });
    assert.equal(send(buy(w, { quote: quote(w), ed: { pub: fake.publicKey, sign: (m) => crypto.sign(null, m, k) } })).err, 'BadQuote');
    // quote says 2000/lamport but the pool pays 1000: below the slippage floor
    assert.equal(send(buy(w, { quote: quote(w, { expectedOut: 2000n * SOL }) })).err, 'SwapSlippage');
    // quote valid but expired one second ago
    assert.equal(send(buy(w, { quote: quote(w, { expires: w.env.now() - 1n }) })).err, 'BadQuote');
    assert.equal(w.env.tokenBalance(w.vMeme), 0n);
  });

  test('approve_swap: signature for other amounts / mints / min_out, replay, foreign approval PDA; trade off blocks it', () => {
    const w = tradeWorld();
    const { env, v } = w;
    const a = { mintIn: NATIVE_MINT, amountIn: SOL, mintOut: w.meme, minOut: 900n * SOL };
    const ap = (o, sigMsg) => q.approveSwap(env.pid, { owner: v.owner.publicKey, ...a, ...o, sig: sign(v, sigMsg) });
    const n = nonce(env, v);
    for (const [o, m] of [
      [{ amountIn: 2n * SOL }, q.msgs.approveSwap(env.pid, v.vault, a, n)],
      [{ minOut: 1n }, q.msgs.approveSwap(env.pid, v.vault, a, n)],
      [{ mintOut: Keypair.generate().publicKey }, q.msgs.approveSwap(env.pid, v.vault, a, n)],
      [{}, q.msgs.approveSwap(env.pid, v.vault, { ...a, minOut: 1n }, n)],
      [{}, q.msgs.withdrawSol(env.pid, v.vault, SOL, w.thief.publicKey, n)],
    ]) assert.equal(env.send(ap(o, m), [v.owner]).err, 'BadQeySignature');
    const good = q.approveSwap(env.pid, { owner: v.owner.publicKey, ...a, sig: sign(v, q.msgs.approveSwap(env.pid, v.vault, a, n)) });
    env.must(good, [v.owner]);
    assert.equal(env.send(good, [v.owner]).err, 'BadQeySignature', 'replay');
    const b = newVault(env);
    const foreign = q.approveSwap(env.pid, { owner: v.owner.publicKey, ...a, sig: sign(v, q.msgs.approveSwap(env.pid, v.vault, a, nonce(env, v))) });
    foreign.keys[2].pubkey = q.swapApprovalPda(env.pid, b.vault)[0];
    assert.equal(env.send(foreign, [v.owner]).err, PID_ERR(env, 'Provided seeds do not result in a valid address'));
    // the approval pays for exactly this swap: worse price than min_out -> refused, approval kept
    assert.equal(env.send(buy(w, { approval: true, rate: 899n }), [v.owner], { cu: 1_000_000 }).err, 'BadQuote');
    env.must(buy(w, { approval: true, rate: 900n }), [v.owner], { cu: 1_000_000 });
    assert.equal(env.account(q.swapApprovalPda(env.pid, v.vault)[0]), null, 'consumed');
    env.must(q.updateConfig(env.pid, { admin: w.admin.publicKey, params: { ...w.params, tradeMode: 0 } }), [w.admin]);
    const off = q.approveSwap(env.pid, { owner: v.owner.publicKey, ...a, sig: sign(v, q.msgs.approveSwap(env.pid, v.vault, a, nonce(env, v))) });
    assert.equal(env.send(off, [v.owner]).err, 'TradeOff');
    assert.equal(env.send(buy(w, { quote: quote(w) }), [v.owner], { cu: 1_000_000 }).err, 'TradeOff');
  });

  test('set_trade_limits: raise with a signature for other values / replay / other owner; slippage above 50 % even with the Qey', () => {
    const w = tradeWorld();
    const { env, v } = w;
    const mk = (slippageBps, dailyLimit, m) => q.setTradeLimits(env.pid, { owner: v.owner.publicKey, slippageBps, dailyLimit, sig: m && sign(v, m) });
    const n = nonce(env, v);
    assert.equal(env.send(mk(100, 1000n), [v.owner]).ok, false, 'raise without the Qey');
    assert.equal(env.send(mk(100, 1000n, q.msgs.tradeLimits(env.pid, v.vault, { slippageBps: 100, dailyLimit: 999n }, v.owner.publicKey, n)), [v.owner]).err, 'BadQeySignature');
    assert.equal(env.send(mk(100, 1000n, q.msgs.tradeLimits(env.pid, v.vault, { slippageBps: 99, dailyLimit: 1000n }, v.owner.publicKey, n)), [v.owner]).err, 'BadQeySignature');
    assert.equal(env.send(mk(100, 1000n, q.msgs.tradeLimits(env.pid, v.vault, { slippageBps: 100, dailyLimit: 1000n }, w.thief.publicKey, n)), [v.owner]).err, 'BadQeySignature');
    const okMsg = q.msgs.tradeLimits(env.pid, v.vault, { slippageBps: 100, dailyLimit: 1000n }, v.owner.publicKey, n);
    env.must(mk(100, 1000n, okMsg), [v.owner]);
    env.must(mk(0, 0n), [v.owner]); // lowering: wallet only
    assert.equal(env.send(mk(100, 1000n, okMsg), [v.owner]).err, 'BadQeySignature', 'replay');
    assert.equal(env.send(mk(5001, 0n, q.msgs.tradeLimits(env.pid, v.vault, { slippageBps: 5001, dailyLimit: 0n }, v.owner.publicKey, nonce(env, v))), [v.owner]).ok, false);
    const st = q.setTradeLimits(env.pid, { owner: w.thief.publicKey, slippageBps: 0, dailyLimit: 0n }); st.keys[1].pubkey = v.vault;
    assert.equal(env.send(st, [w.thief]).err, 'WrongOwner');
  });

  test('wSOL legs: WRAP_IN from a non-native vault_in, more than the vault holds above rent; UNWRAP_OUT of a non-native account', () => {
    const w = tradeWorld();
    limits(w, 100, 10_000_000_000n);
    const send = (ixs) => w.env.send(ixs, [w.v.owner], { cu: 1_000_000 });
    // vault_in = MEME account with the WRAP flag
    assert.equal(nothingMoves(w.env, w.v, [w.vMeme], () => send(buy(w, { vaultIn: w.vMeme, vaultOut: w.vSol, quote: quote(w) }))).ok, false);
    const free = w.env.balance(w.v.vault) - w.env.rent(1152);
    assert.equal(nothingMoves(w.env, w.v, [w.vMeme], () => send(buy(w, { amountIn: free + 1n, quote: quote(w) }))).err, 'InsufficientFunds');
    const ixs = buy(w, { quote: quote(w) });
    ixs[ixs.length - 1].data[1] = q.SWAP_FLAG.WRAP_IN | q.SWAP_FLAG.UNWRAP_OUT; // unwrap the MEME output
    assert.equal(nothingMoves(w.env, w.v, [w.vMeme], () => send(ixs)).err, 'BadTokenAccount');
  });
});

// =====================================================================================
describe('attack: admin instructions', () => {
  test('init_config: fake ProgramData (copy owned by another program / patched authority), wrong config address', () => {
    const env = new Env();
    const thief = env.newWallet();
    const params = { feeWallet: thief.publicKey, holderThreshold: 0n, proThreshold: 0n, feeBps: [0, 0, 0], defaultTier: 0, paused: false, tradeMode: 2, timelockSecs: 86400, solTvlCap: q.U64_MAX };
    const [pd] = q.programDataPda(env.pid);
    const fakePd = forge(env, pd, Keypair.generate().publicKey, (d) => thief.publicKey.toBuffer().copy(d, 13));
    const ix = q.initConfig(env.pid, { authority: thief.publicKey, admin: thief.publicKey, params });
    ix.keys[2].pubkey = fakePd;
    assert.equal(env.send(ix, [thief]).ok, false, 'fake ProgramData');
    const ix2 = q.initConfig(env.pid, { authority: thief.publicKey, admin: thief.publicKey, params });
    ix2.keys[1].pubkey = Keypair.generate().publicKey;
    assert.equal(env.send(ix2, [thief]).ok, false, 'non-canonical config');
    const ix3 = q.initConfig(env.pid, { authority: env.upgradeAuthority.publicKey, admin: thief.publicKey, params });
    ix3.keys[0].isSigner = false;
    assert.equal(env.send(ix3, [thief]).ok, false, 'upgrade authority not signing');
    assert.equal(env.account(q.configPda(env.pid)[0]), null);
  });

  test('update_config / set_attestor / set_admin: stranger, fake config, admin of a fake config; bounds; params length', () => {
    const { env, admin, params } = setup();
    const thief = env.newWallet();
    const [c] = q.configPda(env.pid);
    const fakeCfg = forge(env, c, Keypair.generate().publicKey, (d) => thief.publicKey.toBuffer().copy(d, 8)); // thief is "admin" there
    const u = q.updateConfig(env.pid, { admin: thief.publicKey, params: { ...params, feeWallet: thief.publicKey } });
    assert.equal(env.send(u, [thief]).err, 'NotAdmin');
    u.keys[1].pubkey = fakeCfg;
    assert.equal(env.send(u, [thief]).ok, false);
    const at = q.setAttestor(env.pid, { admin: thief.publicKey, attestor: thief.publicKey });
    assert.equal(env.send(at, [thief]).err, 'NotAdmin');
    const sa = q.setAdmin(env.pid, { admin: thief.publicKey, newAdmin: thief.publicKey });
    assert.equal(env.send(sa, [thief]).err, 'NotAdmin');
    const notSigned = q.updateConfig(env.pid, { admin: admin.publicKey, params }); notSigned.keys[0].isSigner = false;
    assert.equal(env.send(notSigned, [thief]).ok, false);
    const short = q.updateConfig(env.pid, { admin: admin.publicKey, params }); short.data = short.data.subarray(0, short.data.length - 1);
    assert.equal(env.send(short, [admin]).ok, false);
    for (const p of [{ feeBps: [101, 0, 0] }, { feeBps: [0, 0, 65535] }, { timelockSecs: 86399 }, { timelockSecs: 14 * 86400 + 1 }, { paused: 2 }]) {
      const x = q.updateConfig(env.pid, { admin: admin.publicKey, params: { ...params, ...p } });
      if (p.paused === 2) x.data[1 + 87] = 2;
      assert.equal(env.send(x, [admin]).ok, false, JSON.stringify(p));
    }
    const c1 = cfg(env);
    assert.ok(c1.admin.equals(admin.publicKey));
    assert.ok(c1.feeBps.every((f) => f <= 100));
  });
});
