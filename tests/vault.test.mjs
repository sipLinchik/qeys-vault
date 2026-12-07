// Qeys Vault on-chain program: every instruction, success + failures (TZ "Юнит-тесты → Ончейн-программа").
import { describe, test, before } from 'node:test';
import assert from 'node:assert/strict';
import { Keypair, PublicKey, LAMPORTS_PER_SOL } from '@solana/web3.js';
import { falcon512 } from '@noble/post-quantum/falcon.js';
import { address } from '@solana/kit';
import { Env, q, TOKEN_PROGRAM_ID, TOKEN_2022_PROGRAM_ID } from './harness.mjs';

const H48 = 48 * 3600;
const SOL = BigInt(LAMPORTS_PER_SOL);
const metrics = {};

const baseParams = (feeWallet, o = {}) => ({
  feeWallet, holderThreshold: 0n, proThreshold: 0n, feeBps: [50, 20, 0], defaultTier: 1,
  paused: false, tradeMode: 0, timelockSecs: H48, solTvlCap: q.U64_MAX, ...o,
});

/** Fresh SVM + config. Holder tier by default (beta): fee 0.2%. */
function setup(paramsOverride = {}) {
  const env = new Env();
  const admin = env.newWallet();
  const feeWallet = env.newWallet(1); // pre-funded so small fees stay rent-exempt
  const params = baseParams(feeWallet.publicKey, paramsOverride);
  env.must(q.initConfig(env.pid, { authority: env.upgradeAuthority.publicKey, admin: admin.publicKey, params }), [env.upgradeAuthority]);
  return { env, admin, feeWallet, params, pid: env.pid };
}
/** New owner wallet + Qey + active vault. */
function newVault(env, { sol = 20, qey = falcon512.keygen() } = {}) {
  const owner = env.newWallet(sol);
  const [vault] = q.vaultPda(env.pid, owner.publicKey);
  const r1 = env.must(q.initVault(env.pid, { owner: owner.publicKey, publicKey: qey.publicKey }), [owner], { cu: 120_000 });
  const sig = q.signQey(qey.secretKey, q.msgs.prove(env.pid, vault, qey.publicKey, owner.publicKey, 0));
  const r2 = env.must(q.confirmQey(env.pid, { owner: owner.publicKey, sig }), [owner]);
  return { owner, qey, vault, r1, r2 };
}
const vaultState = (env, vault) => q.decodeVault(env.data(vault));
const cfgState = (env) => q.decodeConfig(env.data(q.configPda(env.pid)[0]));

function withdrawSolIx(env, v, { amount, recipient, feeWallet, key = v.qey, nonce, sig, tierAccount }) {
  const n = nonce ?? vaultState(env, v.vault).nonce;
  const s = sig ?? q.signQey(key.secretKey, q.msgs.withdrawSol(env.pid, v.vault, amount, recipient, n));
  return q.withdrawSol(env.pid, { owner: v.owner.publicKey, amount, recipient, feeWallet, tierAccount, sig: s });
}

// =====================================================================================
describe('config / admin', () => {
  test('init_config only by upgrade authority, once', () => {
    const env = new Env();
    const admin = Keypair.generate().publicKey;
    const fw = Keypair.generate().publicKey;
    const stranger = env.newWallet();
    const bad = env.send(q.initConfig(env.pid, { authority: stranger.publicKey, admin, params: baseParams(fw) }), [stranger]);
    assert.equal(bad.err, 'NotUpgradeAuthority');
    const ok = env.must(q.initConfig(env.pid, { authority: env.upgradeAuthority.publicKey, admin, params: baseParams(fw) }), [env.upgradeAuthority]);
    assert.equal(ok.events[0].type, 'ConfigUpdated');
    const c = cfgState(env);
    assert.ok(c.admin.equals(admin));
    assert.deepEqual(c.feeBps, [50, 20, 0]);
    assert.equal(c.timelockSecs, BigInt(H48));
    assert.equal(c.paused, false);
    const again = env.send(q.initConfig(env.pid, { authority: env.upgradeAuthority.publicKey, admin, params: baseParams(fw) }), [env.upgradeAuthority]);
    assert.equal(again.ok, false);
  });

  test('init_config rejected when program is immutable (no upgrade authority)', () => {
    const env = new Env();
    env.setUpgradeAuthority(null);
    const r = env.send(q.initConfig(env.pid, { authority: env.upgradeAuthority.publicKey, admin: env.pid, params: baseParams(env.pid) }), [env.upgradeAuthority]);
    assert.equal(r.err, 'NotUpgradeAuthority');
  });

  test('update_config: admin only; fee hard cap 1%; timelock bounds; sanity', () => {
    const { env, admin, params } = setup();
    const stranger = env.newWallet();
    assert.equal(env.send(q.updateConfig(env.pid, { admin: stranger.publicKey, params }), [stranger]).err, 'NotAdmin');
    for (const feeBps of [[101, 0, 0], [0, 101, 0], [0, 0, 101], [10000, 10000, 10000]]) {
      assert.equal(env.send(q.updateConfig(env.pid, { admin: admin.publicKey, params: { ...params, feeBps } }), [admin]).err, 'FeeTooHigh');
    }
    env.must(q.updateConfig(env.pid, { admin: admin.publicKey, params: { ...params, feeBps: [100, 100, 100] } }), [admin]);
    assert.deepEqual(cfgState(env).feeBps, [100, 100, 100]);
    for (const timelockSecs of [0, 24 * 3600 - 1, 14 * 24 * 3600 + 1, -1]) {
      assert.equal(env.send(q.updateConfig(env.pid, { admin: admin.publicKey, params: { ...params, timelockSecs } }), [admin]).err, 'TimelockOutOfRange');
    }
    env.must(q.updateConfig(env.pid, { admin: admin.publicKey, params: { ...params, timelockSecs: 24 * 3600 } }), [admin]);
    env.must(q.updateConfig(env.pid, { admin: admin.publicKey, params: { ...params, timelockSecs: 14 * 24 * 3600 } }), [admin]);
    for (const bad of [{ feeWallet: new PublicKey(new Uint8Array(32)) }, { defaultTier: 3 }, { holderThreshold: 10n, proThreshold: 5n }, { tradeMode: 3 },
      { qeysMint: Keypair.generate().publicKey, holderThreshold: 0n }]) {
      assert.equal(env.send(q.updateConfig(env.pid, { admin: admin.publicKey, params: { ...params, ...bad } }), [admin]).err, 'BadConfig');
    }
  });

  test('set_admin needs both signatures; old admin loses rights', () => {
    const { env, admin, params } = setup();
    const next = env.newWallet();
    const ix = q.setAdmin(env.pid, { admin: admin.publicKey, newAdmin: next.publicKey });
    ix.keys[1].isSigner = false;
    assert.equal(env.send(ix, [admin]).ok, false);
    env.must(q.setAdmin(env.pid, { admin: admin.publicKey, newAdmin: next.publicKey }), [admin, next]);
    assert.ok(cfgState(env).admin.equals(next.publicKey));
    assert.equal(env.send(q.updateConfig(env.pid, { admin: admin.publicKey, params }), [admin]).err, 'NotAdmin');
    env.must(q.updateConfig(env.pid, { admin: next.publicKey, params: { ...params, paused: true } }), [next]);
  });
});

// =====================================================================================
describe('vault + Registry', () => {
  test('create vault + prove Qey -> active, Registry number, no deposit needed', () => {
    const { env } = setup();
    const a = newVault(env);
    const b = newVault(env);
    metrics.initVault = { cu: a.r1.cu, txBytes: a.r1.size };
    metrics.confirmQey = { cu: a.r2.cu, txBytes: a.r2.size };
    assert.equal(a.r1.events[0].type, 'VaultCreated');
    assert.deepEqual(a.r1.events[0].pkHash.toBuffer(), q.pkHash(a.qey.publicKey));
    assert.equal(a.r2.events[0].type, 'QeyRegistered');
    assert.equal(a.r2.events[0].registryIndex, 1n);
    assert.equal(b.r2.events[0].registryIndex, 2n);
    const s = vaultState(env, a.vault);
    assert.equal(s.active, true);
    assert.equal(s.registryIndex, 1n);
    assert.ok(s.owner.equals(a.owner.publicKey));
    assert.deepEqual(Buffer.from(s.pkHash), q.pkHash(a.qey.publicKey));
    assert.equal(cfgState(env).registryCount, 2n);
    metrics.vaultRentLamports = Number(env.balance(a.vault));
  });

  test('confirm with a different key fails; staged key can be replaced; active vault cannot be re-inited', () => {
    const { env } = setup();
    const owner = env.newWallet();
    const [vault] = q.vaultPda(env.pid, owner.publicKey);
    const k1 = falcon512.keygen();
    const k2 = falcon512.keygen();
    env.must(q.initVault(env.pid, { owner: owner.publicKey, publicKey: k1.publicKey }), [owner]);
    const wrong = q.signQey(k2.secretKey, q.msgs.prove(env.pid, vault, k1.publicKey, owner.publicKey, 0));
    assert.equal(env.send(q.confirmQey(env.pid, { owner: owner.publicKey, sig: wrong }), [owner]).err, 'BadQeySignature');
    assert.equal(vaultState(env, vault).active, false);
    // deposit into a not-yet-proven vault is refused
    assert.equal(env.send(q.deposit(env.pid, { owner: owner.publicKey, lamports: SOL }), [owner]).err, 'VaultNotActive');
    env.must(q.initVault(env.pid, { owner: owner.publicKey, publicKey: k2.publicKey }), [owner]);
    const good = q.signQey(k2.secretKey, q.msgs.prove(env.pid, vault, k2.publicKey, owner.publicKey, 0));
    env.must(q.confirmQey(env.pid, { owner: owner.publicKey, sig: good }), [owner]);
    assert.equal(env.send(q.initVault(env.pid, { owner: owner.publicKey, publicKey: k1.publicKey }), [owner]).err, 'VaultAlreadyActive');
    assert.equal(env.send(q.confirmQey(env.pid, { owner: owner.publicKey, sig: good }), [owner]).err, 'VaultAlreadyActive');
  });

  test('init_vault: wrong PDA, garbage key, no signature', () => {
    const { env } = setup();
    const owner = env.newWallet();
    const other = Keypair.generate().publicKey;
    const k = falcon512.keygen();
    const ix = q.initVault(env.pid, { owner: owner.publicKey, publicKey: k.publicKey });
    ix.keys[1].pubkey = q.vaultPda(env.pid, other)[0];
    assert.equal(env.send(ix, [owner]).ok, false);
    const garbage = Buffer.alloc(897, 0xff);
    assert.equal(env.send(q.initVault(env.pid, { owner: owner.publicKey, publicKey: garbage }), [owner]).ok, false);
    const short = q.initVault(env.pid, { owner: owner.publicKey, publicKey: k.publicKey.subarray(0, 800) });
    assert.equal(env.send(short, [owner]).ok, false);
    const payer = env.newWallet();
    const nosig = q.initVault(env.pid, { owner: owner.publicKey, publicKey: k.publicKey });
    nosig.keys[0].isSigner = false;
    assert.equal(env.send(nosig, [payer]).ok, false);
  });

  test('pre-funded vault address cannot block vault creation', () => {
    const { env } = setup();
    const owner = env.newWallet();
    const [vault] = q.vaultPda(env.pid, owner.publicKey);
    env.airdrop(vault, 0.001);
    const k = falcon512.keygen();
    env.must(q.initVault(env.pid, { owner: owner.publicKey, publicKey: k.publicKey }), [owner]);
    assert.equal(env.account(vault).programAddress, env.pid.toBase58());
  });

  test('confirm_qey by someone else on my vault -> WrongOwner', () => {
    const { env } = setup();
    const owner = env.newWallet();
    const [vault] = q.vaultPda(env.pid, owner.publicKey);
    const k = falcon512.keygen();
    env.must(q.initVault(env.pid, { owner: owner.publicKey, publicKey: k.publicKey }), [owner]);
    const thief = env.newWallet();
    const ix = q.confirmQey(env.pid, { owner: thief.publicKey, sig: q.signQey(k.secretKey, q.msgs.prove(env.pid, vault, k.publicKey, thief.publicKey, 0)) });
    ix.keys[1].pubkey = vault;
    assert.equal(env.send(ix, [thief]).err, 'WrongOwner');
  });
});

// =====================================================================================
describe('deposit', () => {
  test('SOL + SPL + Token-2022 in one instruction (one signature), events, TVL counter', () => {
    const { env } = setup();
    const v = newVault(env);
    const o = v.owner;
    const m1 = env.createMint(o, { decimals: 6 });
    const m2 = env.createMint(o, { decimals: 9, tokenProgram: TOKEN_2022_PROGRAM_ID });
    const o1 = env.createAta(o, m1, o.publicKey); env.mintTo(o, m1, o1, 5_000_000);
    const o2 = env.createAta(o, m2, o.publicKey, TOKEN_2022_PROGRAM_ID); env.mintTo(o, m2, o2, 7_000_000_000n, TOKEN_2022_PROGRAM_ID);
    const v1 = env.createAta(o, m1, v.vault);
    const v2 = env.createAta(o, m2, v.vault, TOKEN_2022_PROGRAM_ID);
    const before = env.balance(v.vault);
    const r = env.must(q.deposit(env.pid, { owner: o.publicKey, lamports: 2n * SOL, tokens: [
      { from: o1, to: v1, mint: m1, tokenProgram: TOKEN_PROGRAM_ID, amount: 1_500_000n },
      { from: o2, to: v2, mint: m2, tokenProgram: TOKEN_2022_PROGRAM_ID, amount: 3_000_000_000n },
    ] }), [o]);
    metrics.deposit3Assets = { cu: r.cu, txBytes: r.size };
    assert.equal(env.balance(v.vault) - before, 2n * SOL);
    assert.equal(env.tokenBalance(v1), 1_500_000n);
    assert.equal(env.tokenBalance(v2), 3_000_000_000n);
    assert.deepEqual(r.events.map((e) => [e.type, e.amount]), [['Deposit', 2n * SOL], ['Deposit', 1_500_000n], ['Deposit', 3_000_000_000n]]);
    assert.ok(r.events[1].mint.equals(m1));
    assert.equal(cfgState(env).solTvl, 2n * SOL);
  });

  test('token leg into an account the vault does not own -> BadTokenAccount', () => {
    const { env } = setup();
    const v = newVault(env);
    const o = v.owner;
    const m1 = env.createMint(o);
    const o1 = env.createAta(o, m1, o.publicKey); env.mintTo(o, m1, o1, 100);
    const elsewhere = env.createAta(o, m1, Keypair.generate().publicKey);
    const r = env.send(q.deposit(env.pid, { owner: o.publicKey, tokens: [{ from: o1, to: elsewhere, mint: m1, tokenProgram: TOKEN_PROGRAM_ID, amount: 10n }] }), [o]);
    assert.equal(r.err, 'BadTokenAccount');
    assert.equal(env.send(q.deposit(env.pid, { owner: o.publicKey }), [o]).ok, false); // nothing to deposit
  });

  test('pause blocks new deposits, never withdrawals', () => {
    const { env, admin, params, feeWallet } = setup();
    const v = newVault(env);
    env.must(q.deposit(env.pid, { owner: v.owner.publicKey, lamports: SOL }), [v.owner]);
    env.must(q.updateConfig(env.pid, { admin: admin.publicKey, params: { ...params, paused: true } }), [admin]);
    assert.equal(env.send(q.deposit(env.pid, { owner: v.owner.publicKey, lamports: SOL }), [v.owner]).err, 'DepositsPaused');
    const to = Keypair.generate().publicKey;
    env.must(withdrawSolIx(env, v, { amount: SOL / 2n, recipient: to, feeWallet: feeWallet.publicKey }), [v.owner]);
    assert.equal(env.balance(to), SOL / 2n - (SOL / 2n) * 20n / 10000n);
  });

  test('TVL cap: over cap refused, up to cap ok, withdrawals free capacity', () => {
    const { env, feeWallet } = setup({ solTvlCap: 3n * SOL });
    const v = newVault(env);
    assert.equal(env.send(q.deposit(env.pid, { owner: v.owner.publicKey, lamports: 3n * SOL + 1n }), [v.owner]).err, 'TvlCapReached');
    env.must(q.deposit(env.pid, { owner: v.owner.publicKey, lamports: 3n * SOL }), [v.owner]);
    assert.equal(env.send(q.deposit(env.pid, { owner: v.owner.publicKey, lamports: 1n }), [v.owner]).err, 'TvlCapReached');
    env.must(withdrawSolIx(env, v, { amount: SOL, recipient: v.owner.publicKey, feeWallet: feeWallet.publicKey }), [v.owner]);
    assert.equal(cfgState(env).solTvl, 2n * SOL);
    env.must(q.deposit(env.pid, { owner: v.owner.publicKey, lamports: SOL }), [v.owner]);
  });
});

// =====================================================================================
describe('withdraw (wallet + Qey)', () => {
  let env, feeWallet, v, to;
  before(() => {
    ({ env, feeWallet } = setup());
    v = newVault(env);
    env.must(q.deposit(env.pid, { owner: v.owner.publicKey, lamports: 5n * SOL }), [v.owner]);
    to = Keypair.generate().publicKey;
  });
  const rejected = (r, attemptsBefore) => {
    assert.equal(r.ok, true, 'rejected attempts are recorded, not reverted');
    assert.equal(r.events.length, 1);
    assert.equal(r.events[0].type, 'WithdrawRejected');
    assert.equal(vaultState(env, v.vault).rejected, attemptsBefore + 1n);
  };

  test('SOL: recipient gets amount - fee, fee wallet gets fee (Holder 0.2%), nonce++', () => {
    const fwBefore = env.balance(feeWallet.publicKey);
    const vBefore = env.balance(v.vault);
    const amount = SOL;
    const r = env.must(withdrawSolIx(env, v, { amount, recipient: to, feeWallet: feeWallet.publicKey }), [v.owner]);
    metrics.withdrawSol = { cu: r.cu, txBytes: r.size };
    const fee = amount * 20n / 10000n;
    assert.equal(env.balance(to), amount - fee);
    assert.equal(env.balance(feeWallet.publicKey) - fwBefore, fee);
    assert.equal(vBefore - env.balance(v.vault), amount);
    assert.equal(vaultState(env, v.vault).nonce, 1n);
    const e = r.events[0];
    assert.equal(e.type, 'Withdraw'); assert.equal(e.amount, amount); assert.equal(e.fee, fee); assert.equal(e.via, 'qey'); assert.equal(e.nonce, 0n);
    assert.ok(r.cu < 230_000, `withdraw CU ${r.cu}`);
  });

  test('without Qey (no/garbage signature) -> rejected, funds stay, counters + event', () => {
    const vBefore = env.balance(v.vault);
    const drainBefore = cfgState(env).drainBlocked;
    const att = vaultState(env, v.vault).rejected;
    rejected(env.send(withdrawSolIx(env, v, { amount: SOL, recipient: to, feeWallet: feeWallet.publicKey, sig: Buffer.alloc(666) }), [v.owner]), att);
    rejected(env.send(withdrawSolIx(env, v, { amount: SOL, recipient: to, feeWallet: feeWallet.publicKey, sig: Buffer.alloc(666, 7) }), [v.owner]), att + 1n);
    assert.equal(env.balance(v.vault), vBefore);
    assert.equal(cfgState(env).drainBlocked, drainBefore + 2n);
    // wrong signature length is malformed input, not an attempt
    const ix = withdrawSolIx(env, v, { amount: SOL, recipient: to, feeWallet: feeWallet.publicKey, sig: Buffer.alloc(10) });
    assert.equal(env.send(ix, [v.owner]).ok, false);
  });

  test('foreign Qey -> rejected', () => {
    const att = vaultState(env, v.vault).rejected;
    const r = env.send(withdrawSolIx(env, v, { amount: SOL, recipient: to, feeWallet: feeWallet.publicKey, key: falcon512.keygen() }), [v.owner]);
    rejected(r, att);
    assert.equal(r.events[0].amount, SOL);
    assert.ok(r.events[0].recipient.equals(to));
  });

  test('replay of an old signature -> rejected', () => {
    const n = vaultState(env, v.vault).nonce;
    const sig = q.signQey(v.qey.secretKey, q.msgs.withdrawSol(env.pid, v.vault, 1000n, to, n));
    const toBefore = env.balance(to);
    env.must(withdrawSolIx(env, v, { amount: 1000n, recipient: to, feeWallet: feeWallet.publicKey, sig }), [v.owner]);
    assert.equal(env.balance(to) - toBefore, 1000n - 2n); // fee floor(1000*0.002)=2
    const att = vaultState(env, v.vault).rejected;
    rejected(env.send(withdrawSolIx(env, v, { amount: 1000n, recipient: to, feeWallet: feeWallet.publicKey, sig }), [v.owner]), att);
  });

  test('signature for another amount / recipient / op -> rejected', () => {
    const n = vaultState(env, v.vault).nonce;
    const sig = q.signQey(v.qey.secretKey, q.msgs.withdrawSol(env.pid, v.vault, 1000n, to, n));
    const att = vaultState(env, v.vault).rejected;
    rejected(env.send(withdrawSolIx(env, v, { amount: 1001n, recipient: to, feeWallet: feeWallet.publicKey, sig }), [v.owner]), att);
    const thief = Keypair.generate().publicKey;
    rejected(env.send(withdrawSolIx(env, v, { amount: 1000n, recipient: thief, feeWallet: feeWallet.publicKey, sig }), [v.owner]), att + 1n);
    const proveSig = q.signQey(v.qey.secretKey, q.message(env.pid, v.vault, q.OP.PROVE, new Uint8Array(32), 1000n, to, n));
    rejected(env.send(withdrawSolIx(env, v, { amount: 1000n, recipient: to, feeWallet: feeWallet.publicKey, sig: proveSig }), [v.owner]), att + 2n);
    assert.equal(env.balance(thief), 0n);
    assert.equal(vaultState(env, v.vault).nonce, n, 'rejections do not burn the nonce');
  });

  test('Qey alone (no wallet signature) -> fails', () => {
    const payer = env.newWallet();
    const ix = withdrawSolIx(env, v, { amount: 1000n, recipient: to, feeWallet: feeWallet.publicKey });
    ix.keys[0].isSigner = false;
    assert.equal(env.send(ix, [payer]).ok, false);
  });

  test('another wallet cannot use my vault (WrongOwner), signed by its own wallet', () => {
    const thief = env.newWallet();
    const ix = withdrawSolIx(env, v, { amount: 1000n, recipient: thief.publicKey, feeWallet: feeWallet.publicKey });
    ix.keys[0].pubkey = thief.publicKey;
    assert.equal(env.send(ix, [thief]).err, 'WrongOwner');
  });

  test('insufficient funds / rent reserve -> InsufficientFunds, nonce not consumed', () => {
    const n = vaultState(env, v.vault).nonce;
    const all = env.balance(v.vault);
    assert.equal(env.send(withdrawSolIx(env, v, { amount: all, recipient: to, feeWallet: feeWallet.publicKey }), [v.owner]).err, 'InsufficientFunds');
    const free = all - env.rent(1152);
    assert.equal(env.send(withdrawSolIx(env, v, { amount: free + 1n, recipient: to, feeWallet: feeWallet.publicKey }), [v.owner]).err, 'InsufficientFunds');
    assert.equal(vaultState(env, v.vault).nonce, n);
    env.must(withdrawSolIx(env, v, { amount: free, recipient: to, feeWallet: feeWallet.publicKey }), [v.owner]);
    assert.equal(env.balance(v.vault), env.rent(1152));
  });

  test('fee must go to the configured fee wallet', () => {
    env.must(q.deposit(env.pid, { owner: v.owner.publicKey, lamports: SOL }), [v.owner]);
    const r = env.send(withdrawSolIx(env, v, { amount: 1000n, recipient: to, feeWallet: to }), [v.owner]);
    assert.equal(r.err, 'BadFeeAccount');
  });
});

// =====================================================================================
describe('withdraw tokens', () => {
  for (const [name, tp] of [['SPL Token', TOKEN_PROGRAM_ID], ['Token-2022', TOKEN_2022_PROGRAM_ID]]) {
    test(`${name}: wallet + Qey, fee to fee wallet token account, rejections`, () => {
      const { env, feeWallet } = setup();
      const v = newVault(env);
      const o = v.owner;
      const mint = env.createMint(o, { decimals: 6, tokenProgram: tp });
      const vTa = env.createAta(o, mint, v.vault, tp);
      env.mintTo(o, mint, vTa, 10_000_000n, tp);
      const dest = Keypair.generate().publicKey;
      const dTa = env.createAta(o, mint, dest, tp);
      const fTa = env.createAta(o, mint, feeWallet.publicKey, tp);
      const amount = 1_000_000n;
      const mk = (sig, extra = {}) => q.withdrawToken(env.pid, { owner: o.publicKey, amount, vaultToken: vTa, recipientToken: dTa, mint, tokenProgram: tp, feeToken: fTa, sig, ...extra });
      const n = vaultState(env, v.vault).nonce;
      const sig = q.signQey(v.qey.secretKey, q.msgs.withdrawToken(env.pid, v.vault, mint, amount, dest, n));
      // signature over the SOL op does not work for tokens
      const solSig = q.signQey(v.qey.secretKey, q.msgs.withdrawSol(env.pid, v.vault, amount, dest, n));
      assert.equal(env.send(mk(solSig), [o]).events[0].type, 'WithdrawRejected');
      // signature for another mint does not work
      const other = env.createMint(o, { tokenProgram: tp });
      const otherSig = q.signQey(v.qey.secretKey, q.msgs.withdrawToken(env.pid, v.vault, other, amount, dest, n));
      assert.equal(env.send(mk(otherSig), [o]).events[0].type, 'WithdrawRejected');
      const r = env.must(mk(sig), [o]);
      metrics[`withdraw_${name}`] = { cu: r.cu, txBytes: r.size };
      const fee = amount * 20n / 10000n;
      assert.equal(env.tokenBalance(dTa), amount - fee);
      assert.equal(env.tokenBalance(fTa), fee);
      assert.equal(env.tokenBalance(vTa), 10_000_000n - amount);
      assert.equal(r.events[0].type, 'Withdraw');
      assert.ok(r.events[0].recipient.equals(dest));
      assert.ok(r.cu < 230_000, `CU ${r.cu}`);
      // replay
      assert.equal(env.send(mk(sig), [o]).events[0].type, 'WithdrawRejected');
      // fee token account of someone else
      const n2 = vaultState(env, v.vault).nonce;
      const sig2 = q.signQey(v.qey.secretKey, q.msgs.withdrawToken(env.pid, v.vault, mint, amount, dest, n2));
      assert.equal(env.send(mk(sig2, { feeToken: dTa }), [o]).err, 'BadFeeAccount');
      // more than the vault holds
      const big = 100_000_000n;
      const sig3 = q.signQey(v.qey.secretKey, q.msgs.withdrawToken(env.pid, v.vault, mint, big, dest, n2));
      assert.equal(env.send(mk(sig3, { amount: big }), [o]).err, 'InsufficientFunds');
    });
  }
});

// =====================================================================================
describe('fee tiers (fee never above 1%)', () => {
  test('beta default tier, then $Qeys mint: Free / Holder / Pro by balance; foreign tier account -> Free', () => {
    const { env, admin, params, feeWallet } = setup();
    const v = newVault(env);
    env.must(q.deposit(env.pid, { owner: v.owner.publicKey, lamports: 5n * SOL }), [v.owner]);
    const to = Keypair.generate().publicKey;
    const fee = () => { const r = env.must(withdrawSolIx(env, v, { amount: SOL / 10n, recipient: to, feeWallet: feeWallet.publicKey, tierAccount: tierTa }), [v.owner]); return r.events[0].fee; };
    let tierTa;
    for (const [tier, bps] of [[0, 50n], [1, 20n], [2, 0n]]) {
      env.must(q.updateConfig(env.pid, { admin: admin.publicKey, params: { ...params, defaultTier: tier } }), [admin]);
      assert.equal(fee(), (SOL / 10n) * bps / 10000n, `beta tier ${tier}`);
    }
    // token live: thresholds in raw units
    const issuer = env.newWallet();
    const qeys = env.createMint(issuer, { decimals: 6 });
    env.must(q.updateConfig(env.pid, { admin: admin.publicKey, params: { ...params, qeysMint: qeys, holderThreshold: 200n, proThreshold: 1000n } }), [admin]);
    tierTa = env.createAta(issuer, qeys, v.owner.publicKey);
    assert.equal(fee(), (SOL / 10n) * 50n / 10000n, 'Free (0 balance)');
    env.mintTo(issuer, qeys, tierTa, 200);
    assert.equal(fee(), (SOL / 10n) * 20n / 10000n, 'Holder');
    env.mintTo(issuer, qeys, tierTa, 800);
    assert.equal(fee(), 0n, 'Pro');
    // $Qeys held inside the vault also counts
    tierTa = env.createAta(issuer, qeys, v.vault);
    env.mintTo(issuer, qeys, tierTa, 1000);
    assert.equal(fee(), 0n, 'Pro via vault-held $Qeys');
    // someone else's $Qeys account -> Free
    tierTa = env.createAta(issuer, qeys, issuer.publicKey);
    env.mintTo(issuer, qeys, tierTa, 1_000_000);
    assert.equal(fee(), (SOL / 10n) * 50n / 10000n, 'foreign tier account');
    tierTa = undefined;
    assert.equal(fee(), (SOL / 10n) * 50n / 10000n, 'no tier account');
    // max admin setting: exactly 1%
    env.must(q.updateConfig(env.pid, { admin: admin.publicKey, params: { ...params, feeBps: [100, 100, 100], defaultTier: 0 } }), [admin]);
    assert.equal(fee(), (SOL / 10n) / 100n, '1% hard cap');
  });
});

// =====================================================================================
describe('admin cannot take user funds', () => {
  test('admin as signer against a user vault: withdraw, recovery, execute all refused', () => {
    const { env, admin, feeWallet, params } = setup();
    const v = newVault(env);
    env.must(q.deposit(env.pid, { owner: v.owner.publicKey, lamports: 3n * SOL }), [v.owner]);
    const vBefore = env.balance(v.vault);
    const ix = withdrawSolIx(env, v, { amount: SOL, recipient: admin.publicKey, feeWallet: feeWallet.publicKey });
    ix.keys[0].pubkey = admin.publicKey;
    assert.equal(env.send(ix, [admin]).err, 'WrongOwner');
    const req = q.requestRecovery(env.pid, { owner: v.owner.publicKey, kind: q.KIND.WITHDRAW_SOL, amount: SOL, recipient: admin.publicKey });
    req.keys[0].pubkey = admin.publicKey;
    assert.equal(env.send(req, [admin]).err, 'WrongOwner');
    // max fee the admin can set is 1%
    assert.equal(env.send(q.updateConfig(env.pid, { admin: admin.publicKey, params: { ...params, feeBps: [10000, 10000, 10000] } }), [admin]).err, 'FeeTooHigh');
    // admin cannot shorten the timelock below the compiled floor
    assert.equal(env.send(q.updateConfig(env.pid, { admin: admin.publicKey, params: { ...params, timelockSecs: 60 } }), [admin]).err, 'TimelockOutOfRange');
    // admin cannot cancel the owner's recovery or rotate the key
    assert.equal(env.send(q.cancelRecovery(env.pid, { owner: v.owner.publicKey, authority: admin.publicKey }), [admin]).ok, false);
    assert.equal(env.balance(v.vault), vBefore);
  });
});

// =====================================================================================
describe('recovery by timelock', () => {
  test('SOL: before 48h refused, after 48h paid (with fee); one request at a time', () => {
    const { env, feeWallet } = setup();
    const v = newVault(env);
    env.must(q.deposit(env.pid, { owner: v.owner.publicKey, lamports: 3n * SOL }), [v.owner]);
    const to = Keypair.generate().publicKey;
    const t0 = env.now();
    const r = env.must(q.requestRecovery(env.pid, { owner: v.owner.publicKey, kind: q.KIND.WITHDRAW_SOL, amount: SOL, recipient: to }), [v.owner]);
    metrics.requestRecovery = { cu: r.cu, txBytes: r.size };
    assert.equal(r.events[0].type, 'RecoveryRequested');
    assert.equal(r.events[0].executeAfter, t0 + BigInt(H48));
    const [rec] = q.recoveryPda(env.pid, v.vault);
    const rs = q.decodeRecovery(env.data(rec));
    assert.equal(rs.kind, q.KIND.WITHDRAW_SOL);
    assert.equal(env.send(q.requestRecovery(env.pid, { owner: v.owner.publicKey, kind: q.KIND.WITHDRAW_SOL, amount: 1n, recipient: to }), [v.owner]).err, 'RecoveryPending');
    const exec = () => q.executeRecovery(env.pid, { owner: v.owner.publicKey, kind: q.KIND.WITHDRAW_SOL, recipient: to, feeWallet: feeWallet.publicKey });
    assert.equal(env.send(exec(), [v.owner]).err, 'TimelockNotExpired');
    env.warp(H48 - 10);
    assert.equal(env.send(exec(), [v.owner]).err, 'TimelockNotExpired');
    env.warp(10);
    // wrong recipient is refused even after the timelock
    const wrong = q.executeRecovery(env.pid, { owner: v.owner.publicKey, kind: q.KIND.WITHDRAW_SOL, recipient: Keypair.generate().publicKey, feeWallet: feeWallet.publicKey });
    assert.equal(env.send(wrong, [v.owner]).ok, false);
    const ok = env.must(exec(), [v.owner]);
    metrics.executeRecoverySol = { cu: ok.cu, txBytes: ok.size };
    assert.equal(env.balance(to), SOL - SOL * 20n / 10000n);
    assert.equal(ok.events[0].type, 'Withdraw');
    assert.equal(ok.events[0].via, 'timelock');
    assert.equal(env.account(rec), null, 'request closed, rent back');
    assert.equal(env.send(exec(), [v.owner]).err, 'NoRecovery');
  });

  test('token, amount = everything; pause does not block it', () => {
    const { env, admin, params, feeWallet } = setup();
    const v = newVault(env);
    const o = v.owner;
    const mint = env.createMint(o, { tokenProgram: TOKEN_2022_PROGRAM_ID });
    const vTa = env.createAta(o, mint, v.vault, TOKEN_2022_PROGRAM_ID);
    env.mintTo(o, mint, vTa, 777_777n, TOKEN_2022_PROGRAM_ID);
    const dTa = env.createAta(o, mint, o.publicKey, TOKEN_2022_PROGRAM_ID);
    const fTa = env.createAta(o, mint, feeWallet.publicKey, TOKEN_2022_PROGRAM_ID);
    env.must(q.requestRecovery(env.pid, { owner: o.publicKey, kind: q.KIND.WITHDRAW_TOKEN, mint, amount: q.U64_MAX, recipient: o.publicKey }), [o]);
    env.must(q.updateConfig(env.pid, { admin: admin.publicKey, params: { ...params, paused: true } }), [admin]);
    env.warp(H48);
    const r = env.must(q.executeRecovery(env.pid, { owner: o.publicKey, kind: q.KIND.WITHDRAW_TOKEN, vaultToken: vTa, recipientToken: dTa, mint, tokenProgram: TOKEN_2022_PROGRAM_ID, feeToken: fTa }), [o]);
    assert.equal(env.tokenBalance(vTa), 0n);
    assert.equal(env.tokenBalance(dTa) + env.tokenBalance(fTa), 777_777n);
    assert.equal(r.events[0].amount, 777_777n);
  });

  test('cancel: by wallet, by Qey (any fee payer), not by bad Qey sig or a stranger', () => {
    const { env } = setup();
    const v = newVault(env);
    const to = Keypair.generate().publicKey;
    const req = () => env.must(q.requestRecovery(env.pid, { owner: v.owner.publicKey, kind: q.KIND.WITHDRAW_SOL, amount: q.U64_MAX, recipient: to }), [v.owner]);
    const [rec] = q.recoveryPda(env.pid, v.vault);
    // wallet cancel
    req();
    const ownerBefore = env.balance(v.owner.publicKey);
    const c1 = env.must(q.cancelRecovery(env.pid, { owner: v.owner.publicKey }), [v.owner]);
    assert.equal(c1.events[0].type, 'RecoveryCancelled'); assert.equal(c1.events[0].by, 'wallet');
    assert.equal(env.account(rec), null);
    assert.ok(env.balance(v.owner.publicKey) > ownerBefore, 'rent refunded');
    // Qey cancel submitted by a helper wallet (owner wallet may be compromised/empty)
    req();
    const helper = env.newWallet();
    const stranger = env.newWallet();
    assert.equal(env.send(q.cancelRecovery(env.pid, { owner: v.owner.publicKey, authority: stranger.publicKey }), [stranger]).err, 'WrongOwner');
    const rs = q.decodeRecovery(env.data(rec));
    const n = vaultState(env, v.vault).nonce;
    const bad = q.signQey(falcon512.keygen().secretKey, q.msgs.cancelRecovery(env.pid, v.vault, rs, v.owner.publicKey, n));
    assert.equal(env.send(q.cancelRecovery(env.pid, { owner: v.owner.publicKey, authority: helper.publicKey, sig: bad }), [helper]).err, 'BadQeySignature');
    const good = q.signQey(v.qey.secretKey, q.msgs.cancelRecovery(env.pid, v.vault, rs, v.owner.publicKey, n));
    const c2 = env.must(q.cancelRecovery(env.pid, { owner: v.owner.publicKey, authority: helper.publicKey, sig: good }), [helper]);
    assert.equal(c2.events[0].by, 'qey');
    assert.equal(vaultState(env, v.vault).nonce, n + 1n);
    // rent must go to the vault owner, not the helper
    req();
    const rs2 = q.decodeRecovery(env.data(rec));
    const sig2 = q.signQey(v.qey.secretKey, q.msgs.cancelRecovery(env.pid, v.vault, rs2, v.owner.publicKey, n + 1n));
    const steal = q.cancelRecovery(env.pid, { owner: v.owner.publicKey, authority: helper.publicKey, sig: sig2 });
    steal.keys[3].pubkey = helper.publicKey;
    assert.equal(env.send(steal, [helper]).ok, false);
    // after cancel, the request cannot be executed even after the timelock
    env.must(q.cancelRecovery(env.pid, { owner: v.owner.publicKey }), [v.owner]);
    env.warp(H48 + 1);
    assert.equal(env.send(q.executeRecovery(env.pid, { owner: v.owner.publicKey, kind: q.KIND.WITHDRAW_SOL, recipient: to, feeWallet: to }), [v.owner]).err, 'NoRecovery');
  });

  test('timelock change by admin applies to new requests only', () => {
    const { env, admin, params, feeWallet } = setup();
    const v = newVault(env);
    env.must(q.deposit(env.pid, { owner: v.owner.publicKey, lamports: SOL }), [v.owner]);
    env.must(q.requestRecovery(env.pid, { owner: v.owner.publicKey, kind: q.KIND.WITHDRAW_SOL, amount: 1000n, recipient: v.owner.publicKey }), [v.owner]);
    env.must(q.updateConfig(env.pid, { admin: admin.publicKey, params: { ...params, timelockSecs: 7 * 24 * 3600 } }), [admin]);
    env.warp(H48);
    env.must(q.executeRecovery(env.pid, { owner: v.owner.publicKey, kind: q.KIND.WITHDRAW_SOL, recipient: v.owner.publicKey, feeWallet: feeWallet.publicKey }), [v.owner]);
    const r = env.must(q.requestRecovery(env.pid, { owner: v.owner.publicKey, kind: q.KIND.WITHDRAW_SOL, amount: 1000n, recipient: v.owner.publicKey }), [v.owner]);
    assert.equal(r.events[0].executeAfter - env.now(), BigInt(7 * 24 * 3600));
  });

  test('bad request data refused', () => {
    const { env } = setup();
    const v = newVault(env);
    const o = v.owner.publicKey;
    assert.equal(env.send(q.requestRecovery(env.pid, { owner: o, kind: q.KIND.WITHDRAW_SOL, amount: 0n, recipient: o }), [v.owner]).ok, false);
    assert.equal(env.send(q.requestRecovery(env.pid, { owner: o, kind: q.KIND.WITHDRAW_SOL, mint: Keypair.generate().publicKey, amount: 1n, recipient: o }), [v.owner]).ok, false);
    assert.equal(env.send(q.requestRecovery(env.pid, { owner: o, kind: q.KIND.WITHDRAW_TOKEN, amount: 1n, recipient: o }), [v.owner]).ok, false);
    assert.equal(env.send(q.requestRecovery(env.pid, { owner: o, kind: 9, amount: 1n, recipient: o }), [v.owner]).ok, false);
    assert.equal(env.send(q.requestRecovery(env.pid, { owner: o, kind: q.KIND.ROTATE }), [v.owner]).ok, false, 'rotate needs a staged+proven key');
  });
});

// =====================================================================================
describe('Qey rotation', () => {
  const stageAndProve = (env, v, k) => {
    env.must(q.stageQey(env.pid, { owner: v.owner.publicKey, publicKey: k.publicKey }), [v.owner]);
    const n = vaultState(env, v.vault).nonce;
    const pop = q.signQey(k.secretKey, q.msgs.prove(env.pid, v.vault, k.publicKey, v.owner.publicKey, n));
    return env.must(q.proveQey(env.pid, { owner: v.owner.publicKey, sig: pop }), [v.owner]);
  };

  test('with the old Qey: instant; new key works, old key dead, Registry number kept', () => {
    const { env, feeWallet } = setup();
    const v = newVault(env);
    env.must(q.deposit(env.pid, { owner: v.owner.publicKey, lamports: 2n * SOL }), [v.owner]);
    const k2 = falcon512.keygen();
    const [pend] = q.pendingPda(env.pid, v.vault);
    env.must(q.stageQey(env.pid, { owner: v.owner.publicKey, publicKey: k2.publicKey }), [v.owner]);
    const n = vaultState(env, v.vault).nonce;
    const rotSig = q.signQey(v.qey.secretKey, q.msgs.rotate(env.pid, v.vault, k2.publicKey, v.owner.publicKey, n));
    assert.equal(env.send(q.rotateQey(env.pid, { owner: v.owner.publicKey, sig: rotSig }), [v.owner]).err, 'ProofOfPossessionMissing');
    const wrongPop = q.signQey(v.qey.secretKey, q.msgs.prove(env.pid, v.vault, k2.publicKey, v.owner.publicKey, n));
    assert.equal(env.send(q.proveQey(env.pid, { owner: v.owner.publicKey, sig: wrongPop }), [v.owner]).err, 'BadQeySignature');
    const pop = q.signQey(k2.secretKey, q.msgs.prove(env.pid, v.vault, k2.publicKey, v.owner.publicKey, n));
    env.must(q.proveQey(env.pid, { owner: v.owner.publicKey, sig: pop }), [v.owner]);
    assert.equal(q.decodePending(env.data(pend)).proven, true);
    // rotate signed by the wrong key -> recorded attempt
    const att = vaultState(env, v.vault).rejected;
    const badRot = q.signQey(falcon512.keygen().secretKey, q.msgs.rotate(env.pid, v.vault, k2.publicKey, v.owner.publicKey, n));
    const rr = env.send(q.rotateQey(env.pid, { owner: v.owner.publicKey, sig: badRot }), [v.owner]);
    assert.equal(rr.ok, true); assert.equal(rr.events[0].type, 'RotateRejected');
    assert.equal(vaultState(env, v.vault).rejected, att + 1n);
    const r = env.must(q.rotateQey(env.pid, { owner: v.owner.publicKey, sig: rotSig }), [v.owner]);
    metrics.rotateQey = { cu: r.cu, txBytes: r.size };
    assert.equal(r.events[0].type, 'QeyRotated'); assert.equal(r.events[0].via, 'qey');
    const s = vaultState(env, v.vault);
    assert.deepEqual(Buffer.from(s.pkHash), q.pkHash(k2.publicKey));
    assert.equal(s.registryIndex, 1n);
    assert.equal(s.nonce, n + 1n);
    assert.equal(env.account(pend), null);
    const to = Keypair.generate().publicKey;
    const old = env.send(withdrawSolIx(env, v, { amount: SOL, recipient: to, feeWallet: feeWallet.publicKey }), [v.owner]);
    assert.equal(old.events[0].type, 'WithdrawRejected');
    env.must(withdrawSolIx(env, v, { amount: SOL, recipient: to, feeWallet: feeWallet.publicKey, key: k2 }), [v.owner]);
  });

  test('by timelock (lost phone): request -> 48h -> new key; cancellable by old Qey; key swap detected', () => {
    const { env, feeWallet } = setup();
    const v = newVault(env);
    env.must(q.deposit(env.pid, { owner: v.owner.publicKey, lamports: SOL }), [v.owner]);
    const k2 = falcon512.keygen();
    stageAndProve(env, v, k2);
    const req = () => env.must(q.requestRecovery(env.pid, { owner: v.owner.publicKey, kind: q.KIND.ROTATE }), [v.owner]);
    const exec = () => q.executeRecovery(env.pid, { owner: v.owner.publicKey, kind: q.KIND.ROTATE });
    // attacker-with-seed scenario: owner still has the phone and cancels with the old Qey
    const r0 = req();
    assert.deepEqual(r0.events[0].target.toBuffer(), q.pkHash(k2.publicKey));
    const [rec] = q.recoveryPda(env.pid, v.vault);
    const rs = q.decodeRecovery(env.data(rec));
    const n = vaultState(env, v.vault).nonce;
    env.must(q.cancelRecovery(env.pid, { owner: v.owner.publicKey, sig: q.signQey(v.qey.secretKey, q.msgs.cancelRecovery(env.pid, v.vault, rs, v.owner.publicKey, n)) }), [v.owner]);
    // lost phone: request again and wait
    req();
    assert.equal(env.send(exec(), [v.owner]).err, 'TimelockNotExpired');
    // staging a different key after the request invalidates it
    const k3 = falcon512.keygen();
    stageAndProve(env, v, k3);
    env.warp(H48);
    assert.equal(env.send(exec(), [v.owner]).err, 'KeyMismatch');
    env.must(q.cancelRecovery(env.pid, { owner: v.owner.publicKey }), [v.owner]);
    stageAndProve(env, v, k2);
    req();
    env.warp(H48);
    const r = env.must(exec(), [v.owner]);
    assert.equal(r.events[0].type, 'QeyRotated'); assert.equal(r.events[0].via, 'timelock');
    assert.deepEqual(Buffer.from(vaultState(env, v.vault).pkHash), q.pkHash(k2.publicKey));
    const to = Keypair.generate().publicKey;
    env.must(withdrawSolIx(env, v, { amount: SOL / 2n, recipient: to, feeWallet: feeWallet.publicKey, key: k2 }), [v.owner]);
  });

  test('close_pending refunds rent; staging needs an active vault and the owner', () => {
    const { env } = setup();
    const v = newVault(env);
    const k2 = falcon512.keygen();
    const [pend] = q.pendingPda(env.pid, v.vault);
    const before = env.balance(v.owner.publicKey);
    const st = env.must(q.stageQey(env.pid, { owner: v.owner.publicKey, publicKey: k2.publicKey }), [v.owner]);
    metrics.stageQey = { cu: st.cu, txBytes: st.size };
    env.must(q.closePending(env.pid, { owner: v.owner.publicKey }), [v.owner]);
    assert.equal(env.account(pend), null);
    assert.ok(before - env.balance(v.owner.publicKey) < 20_000n, 'only tx fees spent');
    const thief = env.newWallet();
    const ix = q.stageQey(env.pid, { owner: thief.publicKey, publicKey: k2.publicKey });
    ix.keys[1].pubkey = v.vault;
    assert.equal(env.send(ix, [thief]).ok, false);
  });
});

// =====================================================================================
describe('client Qey (phone) matches the program', () => {
  test('24 words -> same key every time; fixed vector; mnemonic key works on-chain', () => {
    const phrase = 'abandon '.repeat(23) + 'art';
    const a = q.qeyFromMnemonic(phrase);
    const b = q.qeyFromMnemonic(phrase);
    assert.deepEqual(Buffer.from(a.publicKey), Buffer.from(b.publicKey));
    assert.equal(q.pkHash(a.publicKey).toString('hex').slice(0, 8), '8741d1f3');
    assert.equal(q.pkHash(a.publicKey).toString('hex').slice(-8), '4efe7864');
    assert.throws(() => q.qeyFromMnemonic('abandon '.repeat(24).trim()));
    const { env, feeWallet } = setup();
    const v = newVault(env, { qey: a });
    env.must(q.deposit(env.pid, { owner: v.owner.publicKey, lamports: SOL }), [v.owner]);
    // "restore on a new phone": derive again from the phrase and sign
    const restored = q.qeyFromMnemonic(phrase);
    assert.deepEqual(Buffer.from(vaultState(env, v.vault).pkHash), q.pkHash(restored.publicKey));
    const to = Keypair.generate().publicKey;
    env.must(withdrawSolIx(env, v, { amount: SOL / 2n, recipient: to, feeWallet: feeWallet.publicKey, key: restored }), [v.owner]);
    assert.ok(env.balance(to) > 0n);
  });
});

// =====================================================================================
describe('pre-mainnet pass 2026-12-06 (adversarial)', () => {
  /** Copy of a real program account at a new address, owned by `owner` (fake / type confusion). */
  const forge = (env, from, owner, patch = () => {}) => {
    const a = env.account(from);
    const d = Buffer.from(a.data);
    patch(d);
    const at = Keypair.generate().publicKey;
    env.svm.setAccount({ address: address(at.toBase58()), lamports: a.lamports, data: new Uint8Array(d), programAddress: address(owner.toBase58()), executable: false, space: BigInt(d.length) });
    return at;
  };

  test('fake config (same bytes, fee wallet = thief, fee 0) or a fake vault not owned by the program -> refused', () => {
    const { env, feeWallet } = setup();
    const v = newVault(env);
    env.must(q.deposit(env.pid, { owner: v.owner.publicKey, lamports: 2n * SOL }), [v.owner]);
    const thief = env.newWallet(1);
    const [cfg] = q.configPda(env.pid);
    const fakeCfg = forge(env, cfg, thief.publicKey, (d) => { thief.publicKey.toBuffer().copy(d, 40); d.fill(0, 120, 126); });
    const to = Keypair.generate().publicKey;
    const ix1 = withdrawSolIx(env, v, { amount: SOL, recipient: to, feeWallet: thief.publicKey });
    ix1.keys[2].pubkey = fakeCfg;
    assert.equal(env.send(ix1, [v.owner]).err, 'Program ' + env.pid.toBase58() + ' failed: Invalid account owner');
    // a forged vault (copy of mine, owned by another program) cannot stand in for the real one
    const fakeVault = forge(env, v.vault, thief.publicKey);
    const ix2 = withdrawSolIx(env, v, { amount: SOL, recipient: to, feeWallet: feeWallet.publicKey });
    ix2.keys[1].pubkey = fakeVault;
    assert.equal(env.send(ix2, [v.owner]).err, 'Program ' + env.pid.toBase58() + ' failed: Invalid account owner');
    // a recovery request account forged by someone else is not a request
    const ex = q.executeRecovery(env.pid, { owner: v.owner.publicKey, kind: q.KIND.WITHDRAW_SOL, recipient: to, feeWallet: feeWallet.publicKey });
    ex.keys[3].pubkey = forge(env, cfg, thief.publicKey);
    assert.equal(env.send(ex, [v.owner]).err, 'NoRecovery');
    assert.equal(env.balance(to), 0n);
  });

  test('withdraw token: recipient account of another mint, or a mismatched token program -> refused, nothing moves', () => {
    const { env, feeWallet } = setup();
    const v = newVault(env);
    const o = v.owner;
    const mint = env.createMint(o);
    const other = env.createMint(o);
    const vTa = env.createAta(o, mint, v.vault);
    env.mintTo(o, mint, vTa, 1000n);
    const dOther = env.createAta(o, other, o.publicKey);
    const fTa = env.createAta(o, mint, feeWallet.publicKey);
    const n = vaultState(env, v.vault).nonce;
    const sig = q.signQey(v.qey.secretKey, q.msgs.withdrawToken(env.pid, v.vault, mint, 100n, o.publicKey, n));
    const wrongMint = q.withdrawToken(env.pid, { owner: o.publicKey, amount: 100n, vaultToken: vTa, recipientToken: dOther, mint, tokenProgram: TOKEN_PROGRAM_ID, feeToken: fTa, sig });
    assert.equal(env.send(wrongMint, [o]).err, 'BadTokenAccount');
    const dTa = env.createAta(o, mint, o.publicKey);
    const wrongTp = q.withdrawToken(env.pid, { owner: o.publicKey, amount: 100n, vaultToken: vTa, recipientToken: dTa, mint, tokenProgram: TOKEN_2022_PROGRAM_ID, feeToken: fTa, sig });
    assert.equal(env.send(wrongTp, [o]).ok, false);
    assert.equal(env.tokenBalance(vTa), 1000n);
    assert.equal(vaultState(env, v.vault).nonce, n, 'failed tx burns no nonce');
  });

  test('a Qey cancel signature cannot be replayed against the next identical request', () => {
    const { env } = setup();
    const v = newVault(env);
    const to = Keypair.generate().publicKey;
    const req = () => env.must(q.requestRecovery(env.pid, { owner: v.owner.publicKey, kind: q.KIND.WITHDRAW_SOL, amount: SOL, recipient: to }), [v.owner]);
    const [rec] = q.recoveryPda(env.pid, v.vault);
    req();
    const rs = q.decodeRecovery(env.data(rec));
    const sig = q.signQey(v.qey.secretKey, q.msgs.cancelRecovery(env.pid, v.vault, rs, v.owner.publicKey, vaultState(env, v.vault).nonce));
    const helper = env.newWallet();
    env.must(q.cancelRecovery(env.pid, { owner: v.owner.publicKey, authority: helper.publicKey, sig }), [helper]);
    req();
    assert.equal(env.send(q.cancelRecovery(env.pid, { owner: v.owner.publicKey, authority: helper.publicKey, sig }), [helper]).err, 'BadQeySignature');
    assert.ok(env.account(rec), 'request still open');
  });

  test('re-staging a key drops its proof: rotation and timelock rotation both need a fresh proof', () => {
    const { env } = setup();
    const v = newVault(env);
    const k2 = falcon512.keygen();
    env.must(q.stageQey(env.pid, { owner: v.owner.publicKey, publicKey: k2.publicKey }), [v.owner]);
    const n = vaultState(env, v.vault).nonce;
    env.must(q.proveQey(env.pid, { owner: v.owner.publicKey, sig: q.signQey(k2.secretKey, q.msgs.prove(env.pid, v.vault, k2.publicKey, v.owner.publicKey, n)) }), [v.owner]);
    // thief with the wallet swaps the staged key for his own, unproven
    const k3 = falcon512.keygen();
    env.must(q.stageQey(env.pid, { owner: v.owner.publicKey, publicKey: k3.publicKey }), [v.owner]);
    const rot = q.signQey(v.qey.secretKey, q.msgs.rotate(env.pid, v.vault, k3.publicKey, v.owner.publicKey, n));
    assert.equal(env.send(q.rotateQey(env.pid, { owner: v.owner.publicKey, sig: rot }), [v.owner]).err, 'ProofOfPossessionMissing');
    assert.equal(env.send(q.requestRecovery(env.pid, { owner: v.owner.publicKey, kind: q.KIND.ROTATE }), [v.owner]).err, 'ProofOfPossessionMissing');
    // a proof made for k2 does not prove k3
    const oldPop = q.signQey(k2.secretKey, q.msgs.prove(env.pid, v.vault, k2.publicKey, v.owner.publicKey, n));
    assert.equal(env.send(q.proveQey(env.pid, { owner: v.owner.publicKey, sig: oldPop }), [v.owner]).err, 'BadQeySignature');
  });

  test('withdraw to the vault itself / fee wallet as recipient creates no money (aliasing)', () => {
    const { env, feeWallet } = setup();
    const v = newVault(env);
    env.must(q.deposit(env.pid, { owner: v.owner.publicKey, lamports: 2n * SOL }), [v.owner]);
    const vBefore = env.balance(v.vault);
    const fBefore = env.balance(feeWallet.publicKey);
    env.must(withdrawSolIx(env, v, { amount: SOL, recipient: v.vault, feeWallet: feeWallet.publicKey }), [v.owner]);
    const fee = SOL * 20n / 10000n;
    assert.equal(env.balance(v.vault), vBefore - fee);
    assert.equal(env.balance(feeWallet.publicKey), fBefore + fee);
  });
});

describe('metrics', () => {
  test('print CU and tx sizes', () => {
    console.log('QEYS_METRICS ' + JSON.stringify(metrics));
    for (const [k, m] of Object.entries(metrics)) if (m.txBytes) assert.ok(m.txBytes <= 1232, `${k} tx ${m.txBytes} B`);
  });
});
