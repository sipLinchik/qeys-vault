// Qeys Trade (hidden update 1): swap inside the vault. The mock pool (mock-dex/) is loaded at the
// Jupiter v6 address, so the mainnet build is tested as is. Evil pool modes prove the guards.
import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { Keypair, PublicKey, LAMPORTS_PER_SOL, SystemProgram } from '@solana/web3.js';
import { createSyncNativeInstruction, createAssociatedTokenAccountIdempotentInstruction, NATIVE_MINT } from '@solana/spl-token';
import { falcon512 } from '@noble/post-quantum/falcon.js';
import { address } from '@solana/kit';
import { Env, q, TOKEN_PROGRAM_ID } from './harness.mjs';

const ROOT = new URL('..', import.meta.url).pathname;
const MOCK_SO = process.env.QEYS_MOCK_SO ?? `${ROOT}mock-dex/target/deploy/qeys_mock_dex.so`;
const SOL = BigInt(LAMPORTS_PER_SOL);
const USD = 1_000_000n; // micro-USD
const metrics = {};

/** Ed25519 signer from a web3 Keypair (node:crypto, PKCS8 wrap of the 32 B seed). */
function signer(kp) {
  const der = Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), Buffer.from(kp.secretKey.subarray(0, 32))]);
  const key = crypto.createPrivateKey({ key: der, format: 'der', type: 'pkcs8' });
  return (msg) => crypto.sign(null, msg, key);
}

function setup({ tradeMode = 1, attestor = true } = {}) {
  const env = new Env();
  env.svm.addProgramFromFile(address(q.JUPITER_V6.toBase58()), MOCK_SO);
  if (!env.account(NATIVE_MINT)) { // LiteSVM has no native mint account: write one (82 B, 9 decimals, initialized)
    const d = Buffer.alloc(82); d[44] = 9; d[45] = 1;
    env.svm.setAccount({ address: address(NATIVE_MINT.toBase58()), lamports: 1_000_000_000n, data: new Uint8Array(d), programAddress: address(TOKEN_PROGRAM_ID.toBase58()), executable: false, space: 82n });
  }
  const admin = env.newWallet();
  const feeWallet = env.newWallet(1);
  const params = { feeWallet: feeWallet.publicKey, holderThreshold: 0n, proThreshold: 0n, feeBps: [50, 20, 0], defaultTier: 1, paused: false, tradeMode, timelockSecs: 48 * 3600, solTvlCap: q.U64_MAX };
  env.must(q.initConfig(env.pid, { authority: env.upgradeAuthority.publicKey, admin: admin.publicKey, params }), [env.upgradeAuthority]);
  const att = Keypair.generate();
  if (attestor) env.must(q.setAttestor(env.pid, { admin: admin.publicKey, attestor: att.publicKey }), [admin]);
  // pool: wSOL <-> MEME (6 decimals), plus a vault
  const lp = env.newWallet(1000);
  const meme = env.createMint(lp);
  const [poolAuth] = PublicKey.findProgramAddressSync([Buffer.from('pool')], q.JUPITER_V6);
  const poolSol = env.createAta(lp, NATIVE_MINT, poolAuth);
  env.must([SystemProgram.transfer({ fromPubkey: lp.publicKey, toPubkey: poolSol, lamports: 500 * LAMPORTS_PER_SOL }), createSyncNativeInstruction(poolSol)], [lp]);
  const poolMeme = env.createAta(lp, meme, poolAuth);
  env.mintTo(lp, meme, poolMeme, 10n ** 15n);

  const owner = env.newWallet(50);
  const qey = falcon512.keygen();
  const [vault] = q.vaultPda(env.pid, owner.publicKey);
  env.must(q.initVault(env.pid, { owner: owner.publicKey, publicKey: qey.publicKey }), [owner], { cu: 120_000 });
  env.must(q.confirmQey(env.pid, { owner: owner.publicKey, sig: q.signQey(qey.secretKey, q.msgs.prove(env.pid, vault, qey.publicKey, owner.publicKey, 0)) }), [owner]);
  env.must(q.deposit(env.pid, { owner: owner.publicKey, lamports: 20n * SOL }), [owner]);
  const vSol = env.ata(NATIVE_MINT, vault);
  const vMeme = env.ata(meme, vault);
  const evil = env.newWallet(1);
  const evilMeme = env.createAta(evil, meme, evil.publicKey);
  return { env, admin, att, sign: signer(att), lp, meme, poolAuth, poolSol, poolMeme, owner, qey, vault, vSol, vMeme, evil, evilMeme };
}

const vstate = (s) => q.decodeVault(s.env.data(s.vault));

/** Limits: raising needs the Qey. */
function setLimits(s, slippageBps, dailyLimit, { withQey = true } = {}) {
  const sig = withQey ? q.signQey(s.qey.secretKey, q.msgs.tradeLimits(s.env.pid, s.vault, { slippageBps, dailyLimit }, s.owner.publicKey, vstate(s).nonce)) : undefined;
  return s.env.send(q.setTradeLimits(s.env.pid, { owner: s.owner.publicKey, slippageBps, dailyLimit, sig }), [s.owner]);
}

/**
 * Builds [ATA create, (ed25519 quote), swap] for SOL -> MEME (buy) or MEME -> SOL (sell) through the mock pool.
 * rate: MEME raw per lamport as [num, den]; mode: pool behaviour.
 */
function swapIxs(s, { side = 'buy', amountIn, rate = [1000n, 1n], mode = 0, minOut = 0n, quote, flags, approval = false, extraRoute = [], vin, vout, attSign = s.sign, attPub = s.att.publicKey, quoteCluster }) {
  const buy = side === 'buy';
  const [num, den] = buy ? rate : [rate[1], rate[0]];
  const vaultIn = vin ?? (buy ? s.vSol : s.vMeme);
  const vaultOut = vout ?? (buy ? s.vMeme : s.vSol);
  const route = [
    { pubkey: s.vault, isWritable: false },
    { pubkey: vaultIn, isWritable: true },
    { pubkey: vaultOut, isWritable: true },
    { pubkey: buy ? s.poolSol : s.poolMeme, isWritable: true },
    { pubkey: buy ? s.poolMeme : s.poolSol, isWritable: true },
    { pubkey: s.poolAuth, isWritable: false },
    { pubkey: TOKEN_PROGRAM_ID, isWritable: false },
    ...(mode ? [{ pubkey: mode === 1 ? s.evilMeme : s.evil.publicKey, isWritable: true }] : []),
    ...extraRoute,
  ];
  const routeData = Buffer.concat([Buffer.from([mode]), q.u64(amountIn), q.u64(num), q.u64(den)]);
  const ixs = [
    createAssociatedTokenAccountIdempotentInstruction(s.owner.publicKey, s.vSol, s.vault, NATIVE_MINT),
    createAssociatedTokenAccountIdempotentInstruction(s.owner.publicKey, s.vMeme, s.vault, s.meme),
  ];
  if (quote) {
    const msg = q.quoteMessage(s.env.pid, s.vault, { mintIn: buy ? NATIVE_MINT : s.meme, amountIn, mintOut: buy ? s.meme : NATIVE_MINT, ...quote }, quoteCluster);
    ixs.push(q.ed25519Ix(attPub, attSign(msg), msg));
  }
  ixs.push(q.swap(s.env.pid, {
    owner: s.owner.publicKey, vaultIn, vaultOut, route, routeData, amountIn, minOut, quote, approval,
    flags: flags ?? (buy ? q.SWAP_FLAG.WRAP_IN | q.SWAP_FLAG.CLOSE_IN : q.SWAP_FLAG.UNWRAP_OUT),
  }));
  return ixs;
}
const fresh = (s, o = {}) => ({ expires: s.env.now() + 60n, ...o });

describe('Qeys Trade', () => {
  test('buy with a signed quote: SOL leaves as lamports, MEME lands in the vault, limit counted, wSOL dust closed', () => {
    const s = setup();
    assert.ok(setLimits(s, 100, 500n * USD).ok);
    const solBefore = s.env.balance(s.vault);
    const r = s.env.send(swapIxs(s, { amountIn: SOL, minOut: 990n * 10n ** 9n, quote: fresh(s, { expectedOut: 1000n * 10n ** 9n, valueUsd: 150n * USD }) }), [s.owner]);
    assert.ok(r.ok, r.logs?.join('\n'));
    metrics.swapBuyQuote = { cu: r.cu, txBytes: r.size };
    assert.equal(s.env.tokenBalance(s.vMeme), 1000n * 10n ** 9n);
    assert.equal(s.env.account(s.vSol), null, 'wSOL account closed back into the vault');
    // vault paid exactly 1 SOL, plus received the wSOL ATA rent the owner paid
    assert.equal(solBefore - s.env.balance(s.vault), SOL - s.env.rent(165));
    const ev = r.events.find((e) => e.type === 'Swap');
    assert.equal(ev.spent, SOL); assert.equal(ev.got, 1000n * 10n ** 9n); assert.equal(ev.valueUsd, 150n * USD); assert.equal(ev.via, 'limit');
    assert.equal(vstate(s).trade.usedToday, 150n * USD);
  });

  test('a quote signed for the other cluster is refused (BadQuote), nothing moves (CMP-991)', () => {
    const s = setup();
    assert.ok(setLimits(s, 100, 500n * USD).ok);
    const other = q.getCluster() === 'devnet' ? 'mainnet-beta' : 'devnet';
    const before = s.env.balance(s.vault);
    const r = s.env.send(swapIxs(s, { amountIn: SOL, quote: fresh(s, { expectedOut: 1000n * 10n ** 9n, valueUsd: 150n * USD }), quoteCluster: other }), [s.owner]);
    assert.equal(r.err, 'BadQuote');
    assert.equal(s.env.balance(s.vault), before);
  });

  test('sell back to SOL (unwrap into the vault)', () => {
    const s = setup();
    setLimits(s, 100, 1000n * USD);
    s.env.must(swapIxs(s, { amountIn: SOL, quote: fresh(s, { expectedOut: 1000n * 10n ** 9n, valueUsd: 150n * USD }) }), [s.owner]);
    const before = s.env.balance(s.vault);
    const r = s.env.send(swapIxs(s, { side: 'sell', amountIn: 500n * 10n ** 9n, quote: fresh(s, { expectedOut: SOL / 2n, valueUsd: 75n * USD }) }), [s.owner]);
    assert.ok(r.ok, r.logs?.join('\n'));
    metrics.swapSellQuote = { cu: r.cu, txBytes: r.size };
    assert.equal(s.env.tokenBalance(s.vMeme), 500n * 10n ** 9n);
    assert.equal(s.env.account(s.vSol), null);
    assert.equal(s.env.balance(s.vault) - before, SOL / 2n + s.env.rent(165));
    assert.equal(vstate(s).trade.usedToday, 225n * USD);
  });

  test('daily limit: over the limit refused; resets next day', () => {
    const s = setup();
    setLimits(s, 100, 200n * USD);
    const q1 = () => fresh(s, { expectedOut: 1000n * 10n ** 9n, valueUsd: 150n * USD });
    assert.ok(s.env.send(swapIxs(s, { amountIn: SOL, quote: q1() }), [s.owner]).ok);
    assert.equal(s.env.send(swapIxs(s, { amountIn: SOL, quote: q1() }), [s.owner]).err, 'TradeLimit');
    s.env.warp(86_400);
    assert.ok(s.env.send(swapIxs(s, { amountIn: SOL, quote: q1() }), [s.owner]).ok);
    assert.equal(vstate(s).trade.usedToday, 150n * USD);
  });

  test('limit not set up (0) = every swap needs the Qey', () => {
    const s = setup();
    assert.equal(s.env.send(swapIxs(s, { amountIn: SOL, quote: fresh(s, { expectedOut: 1000n * 10n ** 9n, valueUsd: 1n }) }), [s.owner]).err, 'TradeLimit');
  });

  test('slippage vs the signed quote: thief-made bad price refused even with min_out = 0', () => {
    const s = setup();
    setLimits(s, 100, 10_000n * USD); // 1%
    // pool pays 2% less than quoted
    const r = s.env.send(swapIxs(s, { amountIn: SOL, rate: [980n, 1n], quote: fresh(s, { expectedOut: 1000n * 10n ** 9n, valueUsd: 150n * USD }) }), [s.owner]);
    assert.equal(r.err, 'SwapSlippage');
    // within 1%: ok
    assert.ok(s.env.send(swapIxs(s, { amountIn: SOL, rate: [995n, 1n], quote: fresh(s, { expectedOut: 1000n * 10n ** 9n, valueUsd: 150n * USD }) }), [s.owner]).ok);
    // min_out is checked too
    assert.equal(s.env.send(swapIxs(s, { amountIn: SOL, minOut: 2000n * 10n ** 9n, quote: fresh(s, { expectedOut: 1000n * 10n ** 9n, valueUsd: 1n }) }), [s.owner]).err, 'SwapSlippage');
  });

  test('quote: missing, wrong key, expired, tampered amount, other vault -> BadQuote', () => {
    const s = setup();
    setLimits(s, 100, 10_000n * USD);
    const good = () => fresh(s, { expectedOut: 1000n * 10n ** 9n, valueUsd: 150n * USD });
    // no ed25519 ix at all
    const noQuote = swapIxs(s, { amountIn: SOL, quote: good() }).filter((i) => !i.programId.equals(q.ED25519_PROGRAM));
    assert.equal(s.env.send(noQuote, [s.owner]).err, 'BadQuote');
    // signed by someone else
    const otherKp = Keypair.generate();
    assert.equal(s.env.send(swapIxs(s, { amountIn: SOL, quote: good(), attSign: signer(otherKp), attPub: otherKp.publicKey }), [s.owner]).err, 'BadQuote');
    // a forged signature under the attestor key fails in the precompile itself
    assert.ok(!s.env.send(swapIxs(s, { amountIn: SOL, quote: good(), attSign: signer(otherKp) }), [s.owner]).ok);
    // expired
    assert.equal(s.env.send(swapIxs(s, { amountIn: SOL, quote: fresh(s, { expires: s.env.now() - 1n, expectedOut: 1000n * 10n ** 9n, valueUsd: 1n }) }), [s.owner]).err, 'BadQuote');
    // quote for 1 SOL, swap for 2 SOL (value under-reported)
    const ixs = swapIxs(s, { amountIn: SOL, quote: good() });
    const sw = ixs[ixs.length - 1];
    sw.data.writeBigUInt64LE(2n * SOL, 2);
    assert.equal(s.env.send(ixs, [s.owner]).err, 'BadQuote');
    // no attestor configured -> only Qey-approved swaps
    const s2 = setup({ attestor: false });
    setLimits(s2, 100, 10_000n * USD);
    assert.equal(s2.env.send(swapIxs(s2, { amountIn: SOL, quote: fresh(s2, { expectedOut: 1000n * 10n ** 9n, valueUsd: 1n }) }), [s2.owner]).err, 'BadQuote');
  });

  test('evil pool: output elsewhere / delegate / take more / steal ATA ownership -> refused, nothing moves', () => {
    const s = setup();
    setLimits(s, 5000, 10_000n * USD);
    const quote = () => fresh(s, { expectedOut: 1000n * 10n ** 9n, valueUsd: 1n });
    const before = s.env.balance(s.vault);
    for (const [mode, err] of [[1, 'SwapSlippage'], [2, 'BadRoute'], [4, 'BadRoute']]) {
      const r = s.env.send(swapIxs(s, { amountIn: SOL, mode, quote: quote() }), [s.owner]);
      assert.equal(r.err, err, `mode ${mode}: ${r.err}`);
    }
    // mode 3 takes 2x: the vault's wSOL account only holds amount_in (token error) — and with extra wSOL it trips spent > amount_in
    const r3 = s.env.send(swapIxs(s, { amountIn: SOL, mode: 3, quote: quote() }), [s.owner]);
    assert.ok(!r3.ok);
    assert.equal(s.env.balance(s.vault), before, 'vault SOL unchanged');
    assert.equal(s.env.tokenBalance(s.evilMeme), 0n);
  });

  test('route may not contain another token account of the vault; only Jupiter as aggregator', () => {
    const s = setup();
    setLimits(s, 100, 10_000n * USD);
    const other = s.env.createMint(s.lp);
    const vOther = s.env.createAta(s.owner, other, s.vault);
    const r = s.env.send(swapIxs(s, { amountIn: SOL, quote: fresh(s, { expectedOut: 1000n * 10n ** 9n, valueUsd: 1n }), extraRoute: [{ pubkey: vOther, isWritable: true }] }), [s.owner]);
    assert.equal(r.err, 'BadRoute');
    // vault_out not owned by the vault (owner's own ATA)
    const mine = s.env.createAta(s.owner, s.meme, s.owner.publicKey);
    const r2 = s.env.send(swapIxs(s, { amountIn: SOL, vout: mine, quote: fresh(s, { expectedOut: 1000n * 10n ** 9n, valueUsd: 1n }) }), [s.owner]);
    assert.equal(r2.err, 'BadRoute');
  });

  test('stranger cannot swap someone else\'s vault; trade_mode 0 = off', () => {
    const s = setup();
    setLimits(s, 100, 10_000n * USD);
    const thief = s.env.newWallet();
    const ixs = swapIxs(s, { amountIn: SOL, quote: fresh(s, { expectedOut: 1000n * 10n ** 9n, valueUsd: 1n }) });
    const sw = ixs[ixs.length - 1];
    sw.keys[0].pubkey = thief.publicKey;
    assert.equal(s.env.send(sw, [thief]).err, 'WrongOwner');
    const off = setup({ tradeMode: 0 });
    assert.equal(off.env.send(swapIxs(off, { amountIn: SOL, quote: fresh(off, { expectedOut: 1n, valueUsd: 1n }) }), [off.owner]).err, 'TradeOff');
  });

  test('limits: raising needs the Qey, lowering does not; bounds', () => {
    const s = setup();
    assert.equal(setLimits(s, 100, 500n * USD, { withQey: false }).err, 'BadQeySignature');
    const r = setLimits(s, 100, 500n * USD);
    assert.ok(r.ok);
    metrics.setTradeLimitsQey = { cu: r.cu, txBytes: r.size };
    assert.equal(r.events[0].type, 'TradeLimits');
    assert.deepEqual([vstate(s).trade.slippageBps, vstate(s).trade.dailyLimit], [100, 500n * USD]);
    assert.ok(setLimits(s, 50, 100n * USD, { withQey: false }).ok, 'lowering with the wallet only');
    assert.equal(setLimits(s, 60, 100n * USD, { withQey: false }).err, 'BadQeySignature', 'raising slippage alone needs the Qey');
    assert.ok(!setLimits(s, 5001, 0n).ok, 'max slippage 50%');
    // replay of an old limits signature
    const n = vstate(s).nonce;
    const sig = q.signQey(s.qey.secretKey, q.msgs.tradeLimits(s.env.pid, s.vault, { slippageBps: 300, dailyLimit: 900n * USD }, s.owner.publicKey, n));
    assert.ok(s.env.send(q.setTradeLimits(s.env.pid, { owner: s.owner.publicKey, slippageBps: 300, dailyLimit: 900n * USD, sig }), [s.owner]).ok);
    s.env.must(q.setTradeLimits(s.env.pid, { owner: s.owner.publicKey, slippageBps: 0, dailyLimit: 0n }), [s.owner]);
    assert.equal(s.env.send(q.setTradeLimits(s.env.pid, { owner: s.owner.publicKey, slippageBps: 300, dailyLimit: 900n * USD, sig }), [s.owner]).err, 'BadQeySignature');
  });

  test('Qey-approved swap: above the limit, no quote needed; one-time; must match', () => {
    const s = setup({ attestor: false });
    const p = { mintIn: NATIVE_MINT, amountIn: SOL, mintOut: s.meme, minOut: 990n * 10n ** 9n };
    const approve = (pp = p) => q.approveSwap(s.env.pid, { owner: s.owner.publicKey, ...pp, sig: q.signQey(s.qey.secretKey, q.msgs.approveSwap(s.env.pid, s.vault, pp, vstate(s).nonce)) });
    // wrong Qey signature
    const bad = q.approveSwap(s.env.pid, { owner: s.owner.publicKey, ...p, sig: q.signQey(falcon512.keygen().secretKey, q.msgs.approveSwap(s.env.pid, s.vault, p, vstate(s).nonce)) });
    assert.equal(s.env.send(bad, [s.owner]).err, 'BadQeySignature');
    const ra = s.env.send(approve(), [s.owner]);
    assert.ok(ra.ok, ra.logs?.join('\n'));
    metrics.approveSwap = { cu: ra.cu, txBytes: ra.size };
    assert.equal(ra.events[0].type, 'SwapApproved');
    // more than approved
    assert.equal(s.env.send(swapIxs(s, { amountIn: 2n * SOL, approval: true }), [s.owner]).err, 'BadQuote');
    // worse price than approved min_out (pool pays 980/lamport... -> 980e9 < 990e9)
    assert.equal(s.env.send(swapIxs(s, { amountIn: SOL, rate: [980n, 1n], approval: true }), [s.owner]).err, 'BadQuote');
    const r = s.env.send(swapIxs(s, { amountIn: SOL, approval: true }), [s.owner]);
    assert.ok(r.ok, r.logs?.join('\n'));
    metrics.swapApproved = { cu: r.cu, txBytes: r.size };
    assert.equal(r.events.find((e) => e.type === 'Swap').via, 'qey');
    assert.equal(s.env.account(q.swapApprovalPda(s.env.pid, s.vault)[0]), null, 'approval consumed');
    assert.equal(s.env.send(swapIxs(s, { amountIn: SOL, approval: true }), [s.owner]).err, 'BadQuote', 'one-time');
    // close an unused approval
    s.env.must(approve(), [s.owner]);
    s.env.must(q.closeSwapApproval(s.env.pid, { owner: s.owner.publicKey }), [s.owner]);
    assert.equal(s.env.account(q.swapApprovalPda(s.env.pid, s.vault)[0]), null);
  });

  test('withdraw still needs the Qey after trading (trade does not open a path out)', () => {
    const s = setup();
    setLimits(s, 100, 10_000n * USD);
    s.env.must(swapIxs(s, { amountIn: SOL, quote: fresh(s, { expectedOut: 1000n * 10n ** 9n, valueUsd: 1n }) }), [s.owner]);
    const dest = s.env.createAta(s.owner, s.meme, s.owner.publicKey);
    const r = s.env.send(q.withdrawToken(s.env.pid, { owner: s.owner.publicKey, amount: 10n, vaultToken: s.vMeme, recipientToken: dest, mint: s.meme, tokenProgram: TOKEN_PROGRAM_ID, feeToken: dest, sig: Buffer.alloc(666) }), [s.owner]);
    assert.ok(r.ok);
    assert.equal(r.events[0].type, 'WithdrawRejected');
    assert.equal(s.env.tokenBalance(dest), 0n);
  });

  // ---------------------------------------------------------------- pre-mainnet pass 2026-12-06
  test('pre-mainnet: one Qey approval cannot pay for two swaps in one tx (second swap has no quote -> whole tx fails)', () => {
    const s = setup({ attestor: false });
    const p = { mintIn: NATIVE_MINT, amountIn: SOL, mintOut: s.meme, minOut: 990n * 10n ** 9n };
    s.env.must(q.approveSwap(s.env.pid, { owner: s.owner.publicKey, ...p, sig: q.signQey(s.qey.secretKey, q.msgs.approveSwap(s.env.pid, s.vault, p, vstate(s).nonce)) }), [s.owner]);
    const before = s.env.balance(s.vault);
    const one = swapIxs(s, { amountIn: SOL, approval: true, flags: q.SWAP_FLAG.WRAP_IN });
    const two = swapIxs(s, { amountIn: SOL, approval: true, flags: q.SWAP_FLAG.WRAP_IN }).slice(-1);
    assert.equal(s.env.send([...one, ...two], [s.owner]).err, 'BadQuote');
    assert.equal(s.env.balance(s.vault), before, 'nothing moved');
    assert.ok(s.env.account(q.swapApprovalPda(s.env.pid, s.vault)[0]), 'approval still there (tx rolled back)');
    // the approve signature cannot be replayed once used
    const sig = q.signQey(s.qey.secretKey, q.msgs.approveSwap(s.env.pid, s.vault, p, vstate(s).nonce - 1n));
    assert.equal(s.env.send(q.approveSwap(s.env.pid, { owner: s.owner.publicKey, ...p, sig }), [s.owner]).err, 'BadQeySignature');
  });

  test('pre-mainnet: a quote reused inside its TTL counts against the daily limit every time', () => {
    const s = setup();
    setLimits(s, 100, 250n * USD);
    const quote = fresh(s, { expectedOut: 1000n * 10n ** 9n, valueUsd: 150n * USD });
    const first = swapIxs(s, { amountIn: SOL, quote, flags: q.SWAP_FLAG.WRAP_IN });
    const again = first.slice(-1); // same Ed25519 quote ix serves both swaps
    assert.equal(s.env.send([...first, ...again], [s.owner]).err, 'TradeLimit');
    assert.ok(s.env.send(first, [s.owner]).ok);
    assert.equal(s.env.send(swapIxs(s, { amountIn: SOL, quote, flags: q.SWAP_FLAG.WRAP_IN }), [s.owner]).err, 'TradeLimit', 'replay in a later tx too');
    assert.equal(vstate(s).trade.usedToday, 150n * USD);
  });

  test('pre-mainnet: approval of another vault, or a forged approval account (not ours), is not an approval', () => {
    const s = setup({ attestor: false });
    // another user approves a swap in their own vault
    const other = s.env.newWallet(10);
    const k = falcon512.keygen();
    const [ov] = q.vaultPda(s.env.pid, other.publicKey);
    s.env.must(q.initVault(s.env.pid, { owner: other.publicKey, publicKey: k.publicKey }), [other], { cu: 120_000 });
    s.env.must(q.confirmQey(s.env.pid, { owner: other.publicKey, sig: q.signQey(k.secretKey, q.msgs.prove(s.env.pid, ov, k.publicKey, other.publicKey, 0)) }), [other]);
    const p = { mintIn: NATIVE_MINT, amountIn: SOL, mintOut: s.meme, minOut: 0n };
    s.env.must(q.approveSwap(s.env.pid, { owner: other.publicKey, ...p, sig: q.signQey(k.secretKey, q.msgs.approveSwap(s.env.pid, ov, p, 0n)) }), [other]);
    const ixs = swapIxs(s, { amountIn: SOL, approval: true });
    ixs[ixs.length - 1].keys[8].pubkey = q.swapApprovalPda(s.env.pid, ov)[0];
    assert.equal(s.env.send(ixs, [s.owner]).err, 'BadQuote');
    // forged account at my approval address with valid-looking data but not owned by the program
    const [mine] = q.swapApprovalPda(s.env.pid, s.vault);
    const d = Buffer.alloc(120);
    d[0] = 0x5b; s.vault.toBuffer().copy(d, 8); NATIVE_MINT.toBuffer().copy(d, 40); d.writeBigUInt64LE(q.U64_MAX, 72); s.meme.toBuffer().copy(d, 80);
    s.env.svm.setAccount({ address: address(mine.toBase58()), lamports: 10_000_000n, data: new Uint8Array(d), programAddress: address(SystemProgram.programId.toBase58()), executable: false, space: 120n });
    assert.equal(s.env.send(swapIxs(s, { amountIn: SOL, approval: true }), [s.owner]).err, 'BadQuote');
  });

  test('metrics', () => { console.log('QEYS_TRADE_METRICS ' + JSON.stringify(metrics)); });
});
