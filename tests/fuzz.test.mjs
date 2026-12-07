// Adversarial fuzz before mainnet (CMP-991), against the real compiled .so in LiteSVM:
//  1. account substitution: every instruction × every account slot × every account of the world (foreign vault /
//     PDA / ATA / mint, programs, sysvars, the same account in two slots, a missing account), writable / signer
//     flags flipped, plus seeded random multi-slot and instruction-data mutations;
//  2. Falcon signature properties: seeded random mutations (bit flips, bytes, truncation, extension, zero / random,
//     header byte, salt, non-canonical encodings: "-0" coefficients and non-zero trailing bits), other message,
//     other key; every one is refused, nothing moves and it fits the client's CU budget;
//  3. replay across clusters (the domain separator names the cluster: SECURITY.md §9);
//  4. timelock boundaries and races (deadline exact, admin changes the timelock, cancel / re-request / execute in
//     one transaction, double execute, rotation request vs re-staged key).
// Iterations: QEYS_FUZZ_ITER (default 300 random cases per instruction and per signature class),
// seed: QEYS_FUZZ_SEED (default "cmp-991"). Every case starts from the same state: the accounts of the world are
// snapshotted and written back after each transaction, so thousands of cases run in seconds.
import { describe, test, after } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { Keypair, PublicKey, LAMPORTS_PER_SOL, SystemProgram, TransactionInstruction } from '@solana/web3.js';
import { ASSOCIATED_TOKEN_PROGRAM_ID } from '@solana/spl-token';
import { falcon512 } from '@noble/post-quantum/falcon.js';
import { address } from '@solana/kit';
import { Env, q, TOKEN_PROGRAM_ID, TOKEN_2022_PROGRAM_ID } from './harness.mjs';

const ROOT = new URL('..', import.meta.url).pathname;
const DEVNET_SO = `${ROOT}target/deploy-devnet/qeys_vault.so`;
const SOL = BigInt(LAMPORTS_PER_SOL);
const H48 = 48 * 3600;
const ITER = Number(process.env.QEYS_FUZZ_ITER ?? 300);
const SEED = process.env.QEYS_FUZZ_SEED ?? 'cmp-991';
const FALCON_CU = 230_000; // what the site and withdraw-direct.mjs request for a Qey instruction
const MAIN = q.getCluster(); // the cluster of the loaded build (harness)
const stats = { cases: 0, refused: 0, sameAsHonest: 0, harmless: 0, ownChoice: 0, findings: 0, maxRejectCu: 0, maxOkCu: 0 };

// ------------------------------------------------------------------------------------- determinism
const kp = (label) => Keypair.fromSeed(crypto.createHash('sha256').update(`qeys-fuzz:${label}`).digest());
const fseed = (b) => new Uint8Array(48).fill(b);
const QA = falcon512.keygen(fseed(0xa1)); // owner's Qey
const QB = falcon512.keygen(fseed(0xb2)); // owner's new Qey (rotation)
const QT = falcon512.keygen(fseed(0xc3)); // thief's Qey
const QN = falcon512.keygen(fseed(0xd4)); // newbie's Qey
function rng(label) { // sha256 counter PRNG: same seed -> same cases
  let ctr = 0; let buf = Buffer.alloc(0);
  const bytes = (n) => {
    while (buf.length < n) buf = Buffer.concat([buf, crypto.createHash('sha256').update(`${SEED}:${label}:${ctr++}`).digest()]);
    const out = buf.subarray(0, n); buf = buf.subarray(n); return out;
  };
  const int = (n) => bytes(4).readUInt32LE() % n;
  return { bytes, int, pick: (a) => a[int(a.length)] };
}

// ------------------------------------------------------------------------------------- world
const SIGNERS = ['owner', 'thief', 'admin', 'payer', 'newbie'];
function world({ so } = {}) {
  const env = new Env(so ? { so } : {});
  const K = Object.fromEntries([...SIGNERS, 'fee', 'dest'].map((n) => [n, kp(n)]));
  for (const [n, sol] of [['owner', 100], ['thief', 100], ['admin', 10], ['payer', 10], ['newbie', 10], ['fee', 1], ['dest', 1]]) env.airdrop(K[n].publicKey, sol);
  const params = { feeWallet: K.fee.publicKey, holderThreshold: 0n, proThreshold: 0n, feeBps: [50, 20, 0], defaultTier: 1, paused: false, tradeMode: 2, timelockSecs: H48, solTvlCap: q.U64_MAX };
  env.must(q.initConfig(env.pid, { authority: env.upgradeAuthority.publicKey, admin: K.admin.publicKey, params }), [env.upgradeAuthority]);
  const reg = (o, qey, sol) => {
    const [v] = q.vaultPda(env.pid, o.publicKey);
    env.must(q.initVault(env.pid, { owner: o.publicKey, publicKey: qey.publicKey }), [o], { cu: 120_000 });
    env.must(q.confirmQey(env.pid, { owner: o.publicKey, sig: q.signQey(qey.secretKey, q.msgs.prove(env.pid, v, qey.publicKey, o.publicKey, 0)) }), [o]);
    env.must(q.deposit(env.pid, { owner: o.publicKey, lamports: sol }), [o]);
    return v;
  };
  const vault = reg(K.owner, QA, 20n * SOL);
  const thiefVault = reg(K.thief, QT, 5n * SOL);
  const mint = env.createMint(K.owner, { mint: kp('mint') });
  const mint2 = env.createMint(K.owner, { mint: kp('mint2') });
  const ta = (m, who) => env.createAta(K.owner, m, who);
  const R = {
    owner: K.owner.publicKey, thief: K.thief.publicKey, admin: K.admin.publicKey, payer: K.payer.publicKey, newbie: K.newbie.publicKey,
    fee: K.fee.publicKey, dest: K.dest.publicKey, vault, thiefVault, newbieVault: q.vaultPda(env.pid, K.newbie.publicKey)[0],
    config: q.configPda(env.pid)[0], recovery: q.recoveryPda(env.pid, vault)[0], pending: q.pendingPda(env.pid, vault)[0],
    approval: q.swapApprovalPda(env.pid, vault)[0], thiefRecovery: q.recoveryPda(env.pid, thiefVault)[0], thiefPending: q.pendingPda(env.pid, thiefVault)[0],
    mint, mint2, vTa: ta(mint, vault), vTa2: ta(mint2, vault), tvTa: ta(mint, thiefVault), oTa: ta(mint, K.owner.publicKey),
    dTa: ta(mint, K.dest.publicKey), fTa: ta(mint, K.fee.publicKey), thiefTa: ta(mint, K.thief.publicKey), fTa2: ta(mint2, K.fee.publicKey),
    system: SystemProgram.programId, token: TOKEN_PROGRAM_ID, token22: TOKEN_2022_PROGRAM_ID, ataProgram: ASSOCIATED_TOKEN_PROGRAM_ID,
    self: env.pid, ixSysvar: q.SYSVAR_INSTRUCTIONS, programData: q.programDataPda(env.pid)[0], missing: kp('missing').publicKey,
  };
  for (const [t, m] of [['vTa', mint], ['vTa2', mint2], ['tvTa', mint], ['oTa', mint]]) env.mintTo(K.owner, m, R[t], 10_000_000n);
  return { env, K, R };
}

// ------------------------------------------------------------------------------------- snapshot / restore
const ACC = (env, k) => env.svm.getAccount(address(k.toBase58()));
function snapshot(w) {
  const s = new Map();
  for (const [role, k] of Object.entries(w.R)) {
    const a = ACC(w.env, k);
    if (a.exists && a.executable) continue; // programs never change
    s.set(role, a.exists ? { lamports: BigInt(a.lamports), owner: String(a.programAddress), data: Buffer.from(a.data) } : null);
  }
  return s;
}
function restore(w, snap) {
  for (const [role, st] of snap) {
    const at = address(w.R[role].toBase58());
    if (st) w.env.svm.setAccount({ address: at, lamports: st.lamports, data: new Uint8Array(st.data), programAddress: address(st.owner), executable: false, space: BigInt(st.data.length) });
    else w.env.svm.setAccount({ address: at, lamports: 0n, data: new Uint8Array(0), programAddress: address(SystemProgram.programId.toBase58()), executable: false, space: 0n });
  }
}
/** Roles whose state differs; the fee payer's lamports are compared net of the tx fee (5000 per signature). */
function diff(a, b, feePayerRole, feeA = 0n, feeB = 0n) {
  const out = [];
  for (const [role, x] of a) {
    const y = b.get(role);
    if (!x || !y) { if (x !== y && !(x === null && y === null)) { if (!((x?.lamports ?? 0n) === 0n && (y?.lamports ?? 0n) === 0n)) out.push(role); } continue; }
    const lx = role === feePayerRole ? x.lamports + feeA : x.lamports;
    const ly = role === feePayerRole ? y.lamports + feeB : y.lamports;
    if (lx !== ly || x.owner !== y.owner || !x.data.equals(y.data)) out.push(role);
  }
  return out;
}

/** Only the `rejected` counter of a vault changed (a refused Qey attempt is recorded, nothing else). */
function onlyCounters(pre, post, changed) {
  return changed.every((role) => {
    const x = pre.get(role), y = post.get(role);
    if (!x || !y || x.lamports !== y.lamports || x.data.length !== y.data.length) return false;
    const a = Buffer.from(x.data), b = Buffer.from(y.data);
    if (a.length === 1152 && a[0] === 0x51) { a.fill(0, 64, 72); b.fill(0, 64, 72); } // vault.rejected
    else if (a.length === 256 && a[0] === 0xc1) { a.fill(0, 160, 168); b.fill(0, 160, 168); } // config.drain_blocked
    else return false;
    return a.equals(b);
  });
}

// ------------------------------------------------------------------------------------- scenarios
// Each: prep (state the honest instruction needs), build -> { ix, signers, payer } with a valid Qey signature.
const sg = (qey, msg) => q.signQey(qey.secretKey, msg);
const nonceOf = (w, v = w.R.vault) => q.decodeVault(w.env.data(v)).nonce;
const reqSol = (w) => w.env.must(q.requestRecovery(w.env.pid, { owner: w.R.owner, kind: q.KIND.WITHDRAW_SOL, amount: SOL, recipient: w.R.dest }), [w.K.owner]);
const reqTok = (w) => w.env.must(q.requestRecovery(w.env.pid, { owner: w.R.owner, kind: q.KIND.WITHDRAW_TOKEN, mint: w.R.mint, amount: 1000n, recipient: w.R.dest }), [w.K.owner]);
const stage = (w) => w.env.must(q.stageQey(w.env.pid, { owner: w.R.owner, publicKey: QB.publicKey }), [w.K.owner]);
const prove = (w) => w.env.must(q.proveQey(w.env.pid, { owner: w.R.owner, sig: sg(QB, q.msgs.prove(w.env.pid, w.R.vault, QB.publicKey, w.R.owner, nonceOf(w))) }), [w.K.owner]);
const recTarget = (w) => Buffer.from(q.decodeRecovery(w.env.data(w.R.recovery)).target);

const SCENARIOS = {
  deposit: { build: (w) => ({ ix: q.deposit(w.env.pid, { owner: w.R.owner, lamports: SOL, tokens: [{ from: w.R.oTa, to: w.R.vTa, mint: w.R.mint, tokenProgram: TOKEN_PROGRAM_ID, amount: 1000n }] }), signers: [w.K.owner] }) },
  withdraw_sol: { build: (w) => ({ ix: q.withdrawSol(w.env.pid, { owner: w.R.owner, amount: SOL, recipient: w.R.dest, feeWallet: w.R.fee, sig: sg(QA, q.msgs.withdrawSol(w.env.pid, w.R.vault, SOL, w.R.dest, nonceOf(w))) }), signers: [w.K.owner] }) },
  withdraw_token: { build: (w) => ({ ix: q.withdrawToken(w.env.pid, { owner: w.R.owner, amount: 100_000n, vaultToken: w.R.vTa, recipientToken: w.R.dTa, mint: w.R.mint, tokenProgram: TOKEN_PROGRAM_ID, feeToken: w.R.fTa, sig: sg(QA, q.msgs.withdrawToken(w.env.pid, w.R.vault, w.R.mint, 100_000n, w.R.dest, nonceOf(w))) }), signers: [w.K.owner] }) },
  request_recovery: { build: (w) => ({ ix: q.requestRecovery(w.env.pid, { owner: w.R.owner, kind: q.KIND.WITHDRAW_SOL, amount: SOL, recipient: w.R.dest }), signers: [w.K.owner] }) },
  request_rotation: { prep: (w) => { stage(w); prove(w); }, build: (w) => ({ ix: q.requestRecovery(w.env.pid, { owner: w.R.owner, kind: q.KIND.ROTATE }), signers: [w.K.owner] }) },
  execute_recovery_sol: { prep: (w) => { reqSol(w); w.env.warp(H48 + 1); }, build: (w) => ({ ix: q.executeRecovery(w.env.pid, { owner: w.R.owner, kind: q.KIND.WITHDRAW_SOL, recipient: w.R.dest, feeWallet: w.R.fee }), signers: [w.K.owner] }) },
  execute_recovery_token: { prep: (w) => { reqTok(w); w.env.warp(H48 + 1); }, build: (w) => ({ ix: q.executeRecovery(w.env.pid, { owner: w.R.owner, kind: q.KIND.WITHDRAW_TOKEN, vaultToken: w.R.vTa, recipientToken: w.R.dTa, mint: w.R.mint, tokenProgram: TOKEN_PROGRAM_ID, feeToken: w.R.fTa }), signers: [w.K.owner] }) },
  execute_rotation: {
    prep: (w) => { stage(w); prove(w); w.env.must(q.requestRecovery(w.env.pid, { owner: w.R.owner, kind: q.KIND.ROTATE }), [w.K.owner]); w.env.warp(H48 + 1); },
    build: (w) => ({ ix: q.executeRecovery(w.env.pid, { owner: w.R.owner, kind: q.KIND.ROTATE }), signers: [w.K.owner] }),
  },
  cancel_recovery_wallet: { prep: reqSol, build: (w) => ({ ix: q.cancelRecovery(w.env.pid, { owner: w.R.owner }), signers: [w.K.owner] }) },
  cancel_recovery_qey: {
    prep: reqSol,
    build: (w) => ({ ix: q.cancelRecovery(w.env.pid, { owner: w.R.owner, authority: w.R.payer, sig: sg(QA, q.msgs.cancelRecovery(w.env.pid, w.R.vault, { target: recTarget(w), amount: SOL }, w.R.owner, nonceOf(w))) }), signers: [w.K.payer] }),
  },
  stage_qey: { build: (w) => ({ ix: q.stageQey(w.env.pid, { owner: w.R.owner, publicKey: QB.publicKey }), signers: [w.K.owner] }) },
  prove_qey: { prep: stage, build: (w) => ({ ix: q.proveQey(w.env.pid, { owner: w.R.owner, sig: sg(QB, q.msgs.prove(w.env.pid, w.R.vault, QB.publicKey, w.R.owner, nonceOf(w))) }), signers: [w.K.owner] }) },
  rotate_qey: { prep: (w) => { stage(w); prove(w); }, build: (w) => ({ ix: q.rotateQey(w.env.pid, { owner: w.R.owner, sig: sg(QA, q.msgs.rotate(w.env.pid, w.R.vault, QB.publicKey, w.R.owner, nonceOf(w))) }), signers: [w.K.owner] }) },
  close_pending: { prep: stage, build: (w) => ({ ix: q.closePending(w.env.pid, { owner: w.R.owner }), signers: [w.K.owner] }) },
  set_trade_limits: { build: (w) => ({ ix: q.setTradeLimits(w.env.pid, { owner: w.R.owner, slippageBps: 300, dailyLimit: 10n ** 12n, sig: sg(QA, q.msgs.tradeLimits(w.env.pid, w.R.vault, { slippageBps: 300, dailyLimit: 10n ** 12n }, w.R.owner, nonceOf(w))) }), signers: [w.K.owner] }) },
  approve_swap: {
    build: (w) => {
      const a = { mintIn: q.NATIVE_MINT, amountIn: SOL, mintOut: w.R.mint, minOut: 5n };
      return { ix: q.approveSwap(w.env.pid, { owner: w.R.owner, ...a, sig: sg(QA, q.msgs.approveSwap(w.env.pid, w.R.vault, a, nonceOf(w))) }), signers: [w.K.owner] };
    },
  },
  close_swap_approval: {
    prep: (w) => { const a = { mintIn: q.NATIVE_MINT, amountIn: SOL, mintOut: w.R.mint, minOut: 5n }; w.env.must(q.approveSwap(w.env.pid, { owner: w.R.owner, ...a, sig: sg(QA, q.msgs.approveSwap(w.env.pid, w.R.vault, a, nonceOf(w))) }), [w.K.owner]); },
    build: (w) => ({ ix: q.closeSwapApproval(w.env.pid, { owner: w.R.owner }), signers: [w.K.owner] }),
  },
  init_vault: { build: (w) => ({ ix: q.initVault(w.env.pid, { owner: w.R.newbie, publicKey: QN.publicKey }), signers: [w.K.newbie] }) },
  confirm_qey: {
    prep: (w) => w.env.must(q.initVault(w.env.pid, { owner: w.R.newbie, publicKey: QN.publicKey }), [w.K.newbie], { cu: 120_000 }),
    build: (w) => ({ ix: q.confirmQey(w.env.pid, { owner: w.R.newbie, sig: sg(QN, q.msgs.prove(w.env.pid, w.R.newbieVault, QN.publicKey, w.R.newbie, 0)) }), signers: [w.K.newbie] }),
  },
  update_config: {
    build: (w) => ({ ix: q.updateConfig(w.env.pid, { admin: w.R.admin, params: { feeWallet: w.R.fee, holderThreshold: 0n, proThreshold: 0n, feeBps: [100, 20, 0], defaultTier: 1, paused: false, tradeMode: 2, timelockSecs: 72 * 3600, solTvlCap: q.U64_MAX } }), signers: [w.K.admin] }),
  },
};

const SIGNED = ['withdraw_sol', 'withdraw_token', 'cancel_recovery_qey', 'prove_qey', 'rotate_qey', 'set_trade_limits', 'approve_swap', 'confirm_qey'];

// ------------------------------------------------------------------------------------- the runner
/**
 * Sends a mutated instruction from the honest pre-state and classifies the outcome:
 * refused (tx failed) | sameAsHonest (exact honest post-state) | harmless (nothing moved: only refusal counters of a
 * vault changed). Anything else is a finding.
 */
/**
 * For instructions without a Qey signature the signer chooses the data, so another amount / key / parameter is not
 * an attack. Their data mutations must still keep every vault safe: no vault lamports or vault tokens leave, no
 * vault key or nonce changes, the config stays inside the hard limits (fee <= 1 %, timelock bounds).
 */
function valueSafe(pre, post) {
  const u64 = (st, o) => (st ? st.data.readBigUInt64LE(o) : 0n);
  for (const role of ['vault', 'thiefVault']) {
    const x = pre.get(role), y = post.get(role);
    if (y.lamports < x.lamports || !x.data.subarray(40, 48).equals(y.data.subarray(40, 48)) || !x.data.subarray(72, 104).equals(y.data.subarray(72, 104))) return false;
  }
  for (const role of ['vTa', 'vTa2', 'tvTa']) if (u64(post.get(role), 64) < u64(pre.get(role), 64)) return false;
  const c = q.decodeConfig(post.get('config').data);
  return c.feeBps.every((b) => b <= q.MAX_FEE_BPS) && c.timelockSecs >= 24n * 3600n && c.timelockSecs <= 14n * 24n * 3600n;
}

function runCase(w, ctx, keys, data, label) {
  const ix = new TransactionInstruction({ programId: w.env.pid, keys, data });
  const signers = new Map(ctx.signers.map((s) => [s.publicKey.toBase58(), s]));
  for (const k of keys) if (k.isSigner && !signers.has(k.pubkey.toBase58())) {
    const role = SIGNERS.find((r) => w.R[r].equals(k.pubkey));
    if (role) signers.set(k.pubkey.toBase58(), w.K[role]); else k.isSigner = false;
  }
  const list = [...signers.values()];
  stats.cases++;
  let r;
  try { r = w.env.send([ix], list, { cu: 1_400_000 }); } catch { r = { ok: false }; }
  let verdict = 'refused';
  if (r.ok) {
    const post = snapshot(w);
    const fee = (n) => 5000n * BigInt(n);
    if (diff(post, ctx.honest, ctx.payerRole, fee(list.length), fee(ctx.signers.length)).length === 0) verdict = 'sameAsHonest';
    else {
      const changed = diff(ctx.pre, post, ctx.payerRole, 0n, fee(list.length));
      verdict = onlyCounters(ctx.pre, post, changed) ? 'harmless' : !ctx.qey && !data.equals(ctx.data) && valueSafe(ctx.pre, post) ? 'ownChoice' : 'FINDING';
      if (verdict === 'FINDING') ctx.findings.push(`${ctx.name} ${label}: changed ${changed.join(', ')}`);
    }
  }
  stats[verdict === 'FINDING' ? 'findings' : verdict]++;
  restore(w, ctx.pre);
  return verdict;
}

function prepare(name, so) {
  const w = world(so ? { so } : {});
  const sc = SCENARIOS[name];
  sc.prep?.(w);
  const { ix, signers } = sc.build(w);
  const payerRole = Object.keys(w.R).find((r) => w.R[r].equals(signers[0].publicKey));
  const pre = snapshot(w);
  const res = w.env.send([ix], signers, { cu: 1_400_000 });
  assert.ok(res.ok, `honest ${name} must pass:\n${res.logs?.join('\n')}`);
  assert.ok(!res.events.some((e) => /Rejected$/.test(e.type)), `honest ${name} was rejected`);
  const honest = snapshot(w);
  restore(w, pre);
  const qey = ix.data.length >= q.SIG_LEN && SIGNED.includes(name);
  return { w, ix, ctx: { name, signers, payerRole, pre, honest, findings: [], qey, data: Buffer.from(ix.data) } };
}

const cloneKeys = (keys) => keys.map((k) => ({ ...k }));

describe('fuzz: account substitution in every instruction', () => {
  test('oracle self-check: a withdrawal to another recipient / of another amount, validly re-signed, is reported', () => {
    const { w, ix, ctx } = prepare('withdraw_sol');
    const other = q.withdrawSol(w.env.pid, { owner: w.R.owner, amount: SOL / 2n, recipient: w.R.thief, feeWallet: w.R.fee, sig: sg(QA, q.msgs.withdrawSol(w.env.pid, w.R.vault, SOL / 2n, w.R.thief, 0n)) });
    assert.equal(runCase(w, ctx, other.keys, other.data, 'self-check'), 'FINDING');
    assert.equal(runCase(w, ctx, cloneKeys(ix.keys), ix.data, 'honest'), 'sameAsHonest');
    stats.findings--; ctx.findings.length = 0;
  });

  for (const name of Object.keys(SCENARIOS)) {
    test(name, () => {
      const { w, ix, ctx } = prepare(name);
      const roles = Object.keys(w.R);
      let n = 0;
      // every slot × every account of the world (covers "the same account in two slots")
      for (let j = 0; j < ix.keys.length; j++) {
        for (const role of roles) {
          if (w.R[role].equals(ix.keys[j].pubkey)) continue;
          const keys = cloneKeys(ix.keys); keys[j] = { ...keys[j], pubkey: w.R[role] };
          runCase(w, ctx, keys, ix.data, `slot ${j} := ${role}`); n++;
        }
        // flags: writable flipped, signer dropped
        const k1 = cloneKeys(ix.keys); k1[j].isWritable = !k1[j].isWritable; runCase(w, ctx, k1, ix.data, `slot ${j} writable flipped`); n++;
        if (ix.keys[j].isSigner) { const k2 = cloneKeys(ix.keys); k2[j].isSigner = false; runCase(w, ctx, k2, ix.data, `slot ${j} not signer`); n++; }
      }
      // missing / extra accounts
      for (let len = 0; len < ix.keys.length; len++) { runCase(w, ctx, cloneKeys(ix.keys).slice(0, len), ix.data, `only ${len} accounts`); n++; }
      runCase(w, ctx, [...cloneKeys(ix.keys), { pubkey: w.R.thiefTa, isSigner: false, isWritable: true }], ix.data, 'extra account'); n++;
      // seeded random: 2-4 slots substituted at once, or 1-3 bytes of the instruction data changed
      const R = rng(name);
      for (let i = 0; i < ITER; i++) {
        const keys = cloneKeys(ix.keys);
        let data = Buffer.from(ix.data);
        if (i % 2 === 0) {
          for (let m = 0; m < 2 + R.int(3); m++) { const j = R.int(keys.length); keys[j] = { ...keys[j], pubkey: w.R[R.pick(roles)], isWritable: R.int(4) ? keys[j].isWritable : !keys[j].isWritable }; }
        } else {
          for (let m = 0; m < 1 + R.int(3); m++) { const at = R.int(Math.min(data.length, 1 + R.int(2) * data.length + 80)); data[at] ^= 1 + R.int(255); }
          if (R.int(8) === 0) data = R.int(2) ? data.subarray(0, R.int(data.length)) : Buffer.concat([data, R.bytes(1 + R.int(16))]);
        }
        runCase(w, ctx, keys, data, `random #${i}`); n++;
      }
      assert.deepEqual(ctx.findings, [], `${ctx.findings.length} of ${n} mutated ${name} cases changed state in a way the honest one does not`);
    });
  }
});

// ------------------------------------------------------------------------------------- Falcon properties
/** Bit positions of the compressed s2 (after header + 40 B salt): coefficient starts and the end of the last one. */
function parseCompressed(sig) {
  let bit = 41 * 8; const zeroSigns = [];
  const get = (b) => (sig[b >> 3] >> (7 - (b & 7))) & 1;
  for (let i = 0; i < 512; i++) {
    const sbit = bit; let low = 0;
    bit++; for (let k = 0; k < 7; k++) low = (low << 1) | get(bit++);
    let high = 0; while (get(bit++) === 0) high++;
    if (low === 0 && high === 0) zeroSigns.push(sbit);
  }
  return { zeroSigns, end: bit };
}

describe('fuzz: Falcon-512 signature properties (withdraw, real program)', () => {
  test(`seeded mutations of a valid signature are all refused, nothing moves, within ${FALCON_CU} CU`, () => {
    const { w, ix: ix0, ctx } = prepare('withdraw_sol');
    const SIG_AT = 1 + 1 + 8; // ix data: tag, op, amount, sig
    // Falcon signing is randomised (salt): take a signature with at least one zero coefficient, for the "-0" class
    let good = Buffer.from(ix0.data.subarray(SIG_AT));
    for (let i = 0; i < 50 && parseCompressed(good).zeroSigns.length === 0; i++) good = sg(QA, q.msgs.withdrawSol(w.env.pid, w.R.vault, SOL, w.R.dest, 0n));
    const ix = new TransactionInstruction({ programId: ix0.programId, keys: ix0.keys, data: Buffer.concat([ix0.data.subarray(0, SIG_AT), good]) });
    const raw = (() => { let e = good.length; while (e > 0 && good[e - 1] === 0) e--; return e; })();
    const R = rng('falcon');
    const { zeroSigns, end } = parseCompressed(good);
    const classes = {
      bitflip: () => { const s = Buffer.from(good); for (let m = 0; m < 1 + R.int(8); m++) { const b = R.int(raw * 8); s[b >> 3] ^= 1 << (b & 7); } return s; },
      byte: () => { const s = Buffer.from(good); s[R.int(good.length)] ^= 1 + R.int(255); return s; },
      salt: () => { const s = Buffer.from(good); s[1 + R.int(40)] ^= 1 + R.int(255); return s; },
      header: () => { const s = Buffer.from(good); s[0] = (0x39 + 1 + R.int(255)) & 0xff; return s; },
      padding: () => { const s = Buffer.from(good); s[raw + R.int(good.length - raw)] = 1 + R.int(255); return s; },
      truncate: () => good.subarray(0, R.int(good.length)),
      extend: () => Buffer.concat([good, R.bytes(1 + R.int(64))]),
      random: () => R.bytes(good.length),
      zero_or_ff: () => Buffer.alloc(good.length, R.int(2) ? 0 : 0xff),
      neg_zero: () => { const s = Buffer.from(good); const b = R.pick(zeroSigns); s[b >> 3] |= 1 << (7 - (b & 7)); return s; }, // non-canonical "-0"
      trailing_bits: () => { const s = Buffer.from(good); if (end & 7) s[(end - 1) >> 3] |= (1 << (8 - (end & 7))) - 1; else s[end >> 3] = 0x80; return s; },
      other_message: () => q.signQey(QA.secretKey, q.msgs.withdrawSol(w.env.pid, w.R.vault, SOL - 1n - BigInt(R.int(1000)), w.R.dest, nonceOf(w) + BigInt(R.int(2)))),
      other_key: () => q.signQey(QT.secretKey, q.msgs.withdrawSol(w.env.pid, w.R.vault, SOL, w.R.dest, nonceOf(w))),
      other_cluster: () => q.signQey(QA.secretKey, q.message(w.env.pid, w.R.vault, q.OP.WITHDRAW_SOL, null, SOL, w.R.dest, nonceOf(w), MAIN === 'devnet' ? 'mainnet-beta' : 'devnet')),
    };
    assert.ok(zeroSigns.length > 0 && end <= raw * 8);
    const perClass = Math.max(20, Math.ceil(ITER / 3));
    const vaultBefore = w.env.balance(w.R.vault);
    for (const [cls, make] of Object.entries(classes)) {
      for (let i = 0; i < perClass; i++) {
        const sig = make();
        if (sig.length === good.length && sig.equals(good)) continue;
        const data = Buffer.concat([ix.data.subarray(0, SIG_AT), sig]);
        const tx = new TransactionInstruction({ programId: ix.programId, keys: ix.keys, data });
        stats.cases++;
        const r = w.env.send([tx], ctx.signers, { cu: FALCON_CU });
        assert.ok(!r.ok || (r.events.length === 1 && r.events[0].type === 'WithdrawRejected'), `${cls} #${i}: ${r.ok ? 'accepted' : r.err}`);
        assert.ok(!/exceeded CUs|ProgramFailedToComplete|panicked/.test((r.logs ?? []).join('\n')), `${cls} #${i}: ${r.err}`);
        if (r.ok) stats.maxRejectCu = Math.max(stats.maxRejectCu, r.cu);
        stats[r.ok ? 'harmless' : 'refused']++;
        assert.equal(w.env.balance(w.R.vault), vaultBefore);
        assert.equal(nonceOf(w), 0n);
        restore(w, ctx.pre);
      }
    }
    const ok = w.env.send([ix], ctx.signers, { cu: FALCON_CU });
    assert.ok(ok.ok && ok.events.some((e) => e.type === 'Withdraw'), 'the original signature still works within the CU budget');
    stats.maxOkCu = Math.max(stats.maxOkCu, ok.cu);
  });

  test('worst-case CU of every Qey instruction (valid signature) fits the client budget', () => {
    for (const name of ['withdraw_sol', 'withdraw_token', 'cancel_recovery_qey', 'prove_qey', 'rotate_qey', 'set_trade_limits', 'approve_swap', 'confirm_qey']) {
      const { w, ix, ctx } = prepare(name);
      const r = w.env.send([ix], ctx.signers, { cu: FALCON_CU });
      assert.ok(r.ok && !r.events.some((e) => /Rejected$/.test(e.type)), `${name}: ${r.err} (${r.cu} CU)`);
      stats.maxOkCu = Math.max(stats.maxOkCu, r.cu);
    }
  });
});

// ------------------------------------------------------------------------------------- clusters
describe('replay across clusters (same program id, vault PDA and nonce on devnet and mainnet)', () => {
  const other = MAIN === 'devnet' ? 'mainnet-beta' : 'devnet';
  test(`every Qey operation signed for ${other} is refused by the ${MAIN} build`, () => {
    const msgFor = (name, w, c) => {
      const n = nonceOf(w);
      switch (name) {
        case 'withdraw_sol': return q.message(w.env.pid, w.R.vault, q.OP.WITHDRAW_SOL, null, SOL, w.R.dest, n, c);
        case 'withdraw_token': return q.message(w.env.pid, w.R.vault, q.OP.WITHDRAW_TOKEN, w.R.mint, 100_000n, w.R.dest, n, c);
        case 'set_trade_limits': return q.message(w.env.pid, w.R.vault, q.OP.TRADE_LIMITS, Buffer.concat([q.u64(300).subarray(0, 2), Buffer.alloc(30)]), 10n ** 12n, w.R.owner, n, c);
        case 'rotate_qey': return q.message(w.env.pid, w.R.vault, q.OP.ROTATE, q.pkHash(QB.publicKey), 0n, w.R.owner, n, c);
        case 'prove_qey': return q.message(w.env.pid, w.R.vault, q.OP.PROVE, q.pkHash(QB.publicKey), 0n, w.R.owner, n, c);
        case 'cancel_recovery_qey': return q.message(w.env.pid, w.R.vault, q.OP.CANCEL_RECOVERY, recTarget(w), SOL, w.R.owner, n, c);
        case 'confirm_qey': return q.message(w.env.pid, w.R.newbieVault, q.OP.PROVE, q.pkHash(QN.publicKey), 0n, w.R.newbie, 0n, c);
      }
    };
    for (const name of ['withdraw_sol', 'withdraw_token', 'set_trade_limits', 'rotate_qey', 'prove_qey', 'cancel_recovery_qey', 'confirm_qey']) {
      const { w, ix, ctx } = prepare(name);
      const qey = name === 'prove_qey' ? QB : name === 'confirm_qey' ? QN : QA;
      const same = q.signQey(qey.secretKey, msgFor(name, w, MAIN));
      const sigAt = ix.data.length - q.SIG_LEN;
      const send = (sig) => w.env.send([new TransactionInstruction({ programId: ix.programId, keys: ix.keys, data: Buffer.concat([ix.data.subarray(0, sigAt), sig]) })], ctx.signers);
      const r = send(q.signQey(qey.secretKey, msgFor(name, w, other)));
      assert.ok(!r.ok || r.events.every((e) => /Rejected$/.test(e.type)), `${name}: a ${other} signature was accepted`);
      const post = snapshot(w);
      if (r.ok) assert.ok(onlyCounters(ctx.pre, post, diff(ctx.pre, post, ctx.payerRole, 0n, 5000n)), `${name}: state changed`);
      restore(w, ctx.pre);
      const ok = send(same);
      assert.ok(ok.ok && !ok.events.some((e) => /Rejected$/.test(e.type)), `${name}: the ${MAIN} signature must work: ${ok.err}`);
    }
  });

  test('the devnet build accepts only the devnet domain (staging keeps working, mainnet signatures useless there)', { skip: MAIN === 'devnet' ? 'already the devnet build' : false }, () => {
    q.setCluster('devnet'); // the world's registrations are signed for the devnet build
    let p; try { p = prepare('withdraw_sol', DEVNET_SO); } finally { q.setCluster(MAIN); }
    const { w, ix, ctx } = p;
    const sigAt = ix.data.length - q.SIG_LEN;
    const send = (c) => w.env.send([new TransactionInstruction({ programId: ix.programId, keys: ix.keys, data: Buffer.concat([ix.data.subarray(0, sigAt), q.signQey(QA.secretKey, q.message(w.env.pid, w.R.vault, q.OP.WITHDRAW_SOL, null, SOL, w.R.dest, 0n, c))]) })], ctx.signers);
    const bad = send('mainnet-beta');
    assert.ok(bad.ok && bad.events[0].type === 'WithdrawRejected');
    restore(w, ctx.pre);
    assert.ok(send('devnet').events.some((e) => e.type === 'Withdraw'));
  });
});

// ------------------------------------------------------------------------------------- timelock
describe('timelock: boundaries and races', () => {
  const exec = (w) => q.executeRecovery(w.env.pid, { owner: w.R.owner, kind: q.KIND.WITHDRAW_SOL, recipient: w.R.dest, feeWallet: w.R.fee });
  const req = (w, amount = SOL) => q.requestRecovery(w.env.pid, { owner: w.R.owner, kind: q.KIND.WITHDRAW_SOL, amount, recipient: w.R.dest });
  const cancel = (w) => q.cancelRecovery(w.env.pid, { owner: w.R.owner });
  const after = (w) => q.decodeRecovery(w.env.data(w.R.recovery)).executeAfter;
  const setNow = (w, t) => { const c = w.env.svm.getClock(); c.unixTimestamp = BigInt(t); c.slot += 1n; w.env.svm.setClock(c); };

  test('deadline: 1 s before refused, exactly at the deadline paid once; a second execute (same tx or later) fails', () => {
    const w = world();
    w.env.must(req(w), [w.K.owner]);
    const t = after(w);
    assert.equal(t - w.env.now(), BigInt(H48));
    setNow(w, t - 1n);
    assert.equal(w.env.send(exec(w), [w.K.owner]).err, 'TimelockNotExpired');
    setNow(w, t);
    const before = w.env.balance(w.R.dest);
    assert.equal(w.env.send([exec(w), exec(w)], [w.K.owner]).ok, false, 'double execute in one tx');
    assert.equal(w.env.balance(w.R.dest), before);
    w.env.must(exec(w), [w.K.owner]);
    assert.ok(w.env.balance(w.R.dest) > before);
    const paid = w.env.balance(w.R.dest);
    assert.equal(w.env.send(exec(w), [w.K.owner]).ok, false, 'executed twice');
    assert.equal(w.env.balance(w.R.dest), paid);
    assert.equal(w.env.account(w.R.recovery), null, 'request closed');
  });

  test('admin lowers the timelock after a request: the stored deadline still holds; raising does not lock the owner out', () => {
    const w = world();
    w.env.must(req(w), [w.K.owner]);
    const t = after(w);
    const p = (secs) => ({ feeWallet: w.R.fee, holderThreshold: 0n, proThreshold: 0n, feeBps: [50, 20, 0], defaultTier: 1, paused: true, tradeMode: 2, timelockSecs: secs, solTvlCap: 0n });
    w.env.must(q.updateConfig(w.env.pid, { admin: w.R.admin, params: p(24 * 3600) }), [w.K.admin]);
    w.env.warp(24 * 3600 + 1);
    assert.equal(w.env.send(exec(w), [w.K.owner]).err, 'TimelockNotExpired');
    w.env.must(q.updateConfig(w.env.pid, { admin: w.R.admin, params: p(14 * 24 * 3600) }), [w.K.admin]);
    setNow(w, t);
    w.env.must(exec(w), [w.K.owner]); // paused + TVL cap 0 + longer timelock: still paid at the stored deadline
  });

  test('races in one transaction: cancel + execute, execute + cancel, cancel + re-request + execute, request + execute', () => {
    const w = world();
    w.env.must(req(w), [w.K.owner]);
    w.env.warp(H48 + 1);
    const snap = snapshot(w);
    const dest = w.env.balance(w.R.dest);
    assert.equal(w.env.send([cancel(w), exec(w)], [w.K.owner]).ok, false);
    assert.equal(w.env.send([cancel(w), req(w, 2n * SOL), exec(w)], [w.K.owner]).err, 'TimelockNotExpired', 'a re-request starts a fresh timelock');
    assert.deepEqual(diff(snap, snapshot(w), 'owner', 0n, 10_000n), []);
    // execute then cancel: the request is gone after execute, so cancel fails and the whole tx rolls back
    assert.equal(w.env.send([exec(w), cancel(w)], [w.K.owner]).ok, false);
    assert.equal(w.env.balance(w.R.dest), dest);
    // after cancel, a new request is not executable before its own deadline
    w.env.must(cancel(w), [w.K.owner]);
    w.env.must(req(w), [w.K.owner]);
    assert.equal(w.env.send(exec(w), [w.K.owner]).err, 'TimelockNotExpired');
    const w2 = world();
    assert.equal(w2.env.send([req(w2), exec(w2)], [w2.K.owner]).err, 'TimelockNotExpired');
  });

  test('withdraw everything by timelock vs a Qey withdrawal racing it: the vault never pays twice', () => {
    const w = world();
    w.env.must(q.requestRecovery(w.env.pid, { owner: w.R.owner, kind: q.KIND.WITHDRAW_SOL, amount: q.U64_MAX, recipient: w.R.dest }), [w.K.owner]);
    w.env.warp(H48 + 1);
    const free = w.env.balance(w.R.vault) - w.env.rent(1152);
    // the owner withdraws most of it with the Qey first; the timelock request then pays only what is left
    const amt = free - SOL;
    w.env.must(q.withdrawSol(w.env.pid, { owner: w.R.owner, amount: amt, recipient: w.R.owner, feeWallet: w.R.fee, sig: sg(QA, q.msgs.withdrawSol(w.env.pid, w.R.vault, amt, w.R.owner, 0n)) }), [w.K.owner]);
    const d0 = w.env.balance(w.R.dest);
    w.env.must(exec(w), [w.K.owner]);
    assert.ok(w.env.balance(w.R.dest) - d0 <= SOL);
    assert.equal(w.env.balance(w.R.vault), w.env.rent(1152), 'vault keeps exactly its rent reserve');
    assert.equal(w.env.send(exec(w), [w.K.owner]).ok, false);
  });

  test('timelocked rotation: re-staging another key after the request -> KeyMismatch; cancel + rotate by Qey still works', () => {
    const w = world();
    stage(w); prove(w);
    w.env.must(q.requestRecovery(w.env.pid, { owner: w.R.owner, kind: q.KIND.ROTATE }), [w.K.owner]);
    w.env.warp(H48 + 1);
    w.env.must(q.closePending(w.env.pid, { owner: w.R.owner }), [w.K.owner]);
    w.env.must(q.stageQey(w.env.pid, { owner: w.R.owner, publicKey: QT.publicKey }), [w.K.owner]);
    w.env.must(q.proveQey(w.env.pid, { owner: w.R.owner, sig: sg(QT, q.msgs.prove(w.env.pid, w.R.vault, QT.publicKey, w.R.owner, nonceOf(w))) }), [w.K.owner]);
    assert.equal(w.env.send(q.executeRecovery(w.env.pid, { owner: w.R.owner, kind: q.KIND.ROTATE }), [w.K.owner]).err, 'KeyMismatch');
    assert.ok(Buffer.from(q.decodeVault(w.env.data(w.R.vault)).pkHash).equals(q.pkHash(QA.publicKey)));
  });
});

after(() => {
  console.log(`# fuzz (seed "${SEED}", QEYS_FUZZ_ITER=${ITER}, ${MAIN} build): ${stats.cases} mutated transactions; ` +
    `refused ${stats.refused}, same result as the honest instruction ${stats.sameAsHonest}, harmless (only a refusal counted) ${stats.harmless}, ` +
    `signer's own choice of data with every vault intact ${stats.ownChoice}, findings ${stats.findings}; ` +
    `max CU: rejected signature ${stats.maxRejectCu}, valid Qey instruction ${stats.maxOkCu} (budget ${FALCON_CU})`);
});
