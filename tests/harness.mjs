// LiteSVM harness: web3.js v1 transactions executed in-process against the real .so (sbpf v3).
import { LiteSVM } from 'litesvm';
import { address, getTransactionDecoder } from '@solana/kit';
import { ComputeBudgetProgram, Keypair, LAMPORTS_PER_SOL, PublicKey, Transaction } from '@solana/web3.js';
import {
  ASSOCIATED_TOKEN_PROGRAM_ID, MINT_SIZE, TOKEN_2022_PROGRAM_ID, TOKEN_PROGRAM_ID,
  createAssociatedTokenAccountIdempotentInstruction, createInitializeMint2Instruction, createMintToInstruction,
  getAssociatedTokenAddressSync,
} from '@solana/spl-token';
import { SystemProgram } from '@solana/web3.js';
import fs from 'node:fs';
import * as q from '../sdk/qeys-vault.mjs';

const ROOT = new URL('..', import.meta.url).pathname;
export const SO = process.env.QEYS_SO ?? `${ROOT}target/deploy/qeys_vault.so`;
// the devnet build signs with the devnet domain (SECURITY.md §9); the default build is mainnet
q.setCluster(/deploy-devnet/.test(SO) ? 'devnet' : 'mainnet-beta');
const KEYPAIR = `${ROOT}target/deploy/qeys_vault-keypair.json`;
const decoder = getTransactionDecoder();
const A = (k) => address(k.toBase58());

export class Env {
  /** so: another build of the program (e.g. the devnet one) at the same program id. */
  constructor({ so = SO } = {}) {
    this.svm = new LiteSVM();
    this.pid = Keypair.fromSecretKey(Uint8Array.from(JSON.parse(fs.readFileSync(KEYPAIR, 'utf8')))).publicKey;
    this.svm.addProgramFromFile(A(this.pid), so);
    this.upgradeAuthority = Keypair.generate();
    this.airdrop(this.upgradeAuthority.publicKey, 10);
    this.setUpgradeAuthority(this.upgradeAuthority.publicKey);
  }

  /** LiteSVM creates ProgramData with authority = None; write ours in (layout: tag 3, slot, Some(auth)). */
  setUpgradeAuthority(auth) {
    const [pd] = q.programDataPda(this.pid);
    const acc = this.svm.getAccount(A(pd));
    const data = Buffer.from(acc.data);
    data[12] = auth ? 1 : 0;
    (auth ? auth.toBuffer() : Buffer.alloc(32)).copy(data, 13);
    this.svm.setAccount({ ...acc, data: new Uint8Array(data) });
  }

  airdrop(pubkey, sol) { this.svm.airdrop(A(pubkey), BigInt(Math.round(sol * LAMPORTS_PER_SOL))); }
  newWallet(sol = 10) { const k = Keypair.generate(); this.airdrop(k.publicKey, sol); return k; }
  balance(pubkey) { return this.svm.getBalance(A(pubkey)) ?? 0n; }
  account(pubkey) { const a = this.svm.getAccount(A(pubkey)); return a.exists ? a : null; }
  data(pubkey) { const a = this.account(pubkey); return a ? Buffer.from(a.data) : null; }
  rent(len) { return this.svm.minimumBalanceForRentExemption(BigInt(len)); }
  now() { return this.svm.getClock().unixTimestamp; }
  warp(seconds) { const c = this.svm.getClock(); c.unixTimestamp += BigInt(seconds); c.slot += 1n; this.svm.setClock(c); }

  /** Sends ixs; returns { ok, err, logs, cu, size, events }. Never throws on program errors. */
  send(ixs, signers, { cu = 400_000, feePayer } = {}) {
    const tx = new Transaction();
    tx.recentBlockhash = this.svm.latestBlockhash();
    tx.feePayer = (feePayer ?? signers[0]).publicKey;
    tx.add(ComputeBudgetProgram.setComputeUnitLimit({ units: cu }), ...[].concat(ixs));
    tx.sign(...signers);
    const raw = tx.serialize();
    const res = this.svm.sendTransaction(decoder.decode(raw));
    this.svm.expireBlockhash();
    const failed = typeof res.err === 'function';
    const meta = failed ? res.meta() : res;
    const logs = meta.logs();
    const errLine = failed ? (logs.find((l) => /failed:/.test(l)) ?? String(res.err())) : null;
    return {
      ok: !failed, err: errLine ? (q.errorName(errLine) ?? errLine) : null, logs,
      cu: Number(meta.computeUnitsConsumed()), size: raw.length, events: q.parseEvents(logs, this.pid),
    };
  }
  must(ixs, signers, opts) {
    const r = this.send(ixs, signers, opts);
    if (!r.ok) throw new Error(`tx failed: ${r.err}\n${r.logs.join('\n')}`);
    return r;
  }

  // ---------------------------------------------------------------- tokens
  createMint(payer, { decimals = 6, tokenProgram = TOKEN_PROGRAM_ID, mint = Keypair.generate() } = {}) {
    const lamports = Number(this.rent(MINT_SIZE));
    this.must([
      SystemProgram.createAccount({ fromPubkey: payer.publicKey, newAccountPubkey: mint.publicKey, lamports, space: MINT_SIZE, programId: tokenProgram }),
      createInitializeMint2Instruction(mint.publicKey, decimals, payer.publicKey, null, tokenProgram),
    ], [payer, mint]);
    return mint.publicKey;
  }
  ata(mint, owner, tokenProgram = TOKEN_PROGRAM_ID) {
    return getAssociatedTokenAddressSync(mint, owner, true, tokenProgram, ASSOCIATED_TOKEN_PROGRAM_ID);
  }
  createAta(payer, mint, owner, tokenProgram = TOKEN_PROGRAM_ID) {
    const a = this.ata(mint, owner, tokenProgram);
    this.must(createAssociatedTokenAccountIdempotentInstruction(payer.publicKey, a, owner, mint, tokenProgram), [payer]);
    return a;
  }
  mintTo(authority, mint, dest, amount, tokenProgram = TOKEN_PROGRAM_ID) {
    this.must(createMintToInstruction(mint, dest, authority.publicKey, BigInt(amount), [], tokenProgram), [authority]);
  }
  tokenBalance(ta) { const d = this.data(ta); return d ? d.readBigUInt64LE(64) : 0n; }
}

export { q, TOKEN_PROGRAM_ID, TOKEN_2022_PROGRAM_ID };
