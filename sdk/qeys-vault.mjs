// Qeys Vault client SDK (web3.js v1). Instruction builders, PDAs, the message a Qey signs,
// Qey derivation from a 24-word phrase, account and event decoders. Spec: docs/PROGRAM.md.
import { PublicKey, SystemProgram, TransactionInstruction } from '@solana/web3.js';
import { falcon512 } from '@noble/post-quantum/falcon.js';
import { shake256 } from '@noble/hashes/sha3.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { mnemonicToSeedSync, validateMnemonic } from '@scure/bip39';
import { wordlist } from '@scure/bip39/wordlists/english.js';

/** Domain separators per cluster. The program id, vault PDAs and nonces are identical on devnet and mainnet, so the
 * cluster must be in the signed bytes: a public devnet signature is then useless on mainnet (SECURITY.md §9). */
export const DOMAINS = { devnet: 'qeys:v1', 'mainnet-beta': 'qeys:m1' };
export const QUOTE_DOMAINS = { devnet: 'qeys:quote:v1', 'mainnet-beta': 'qeys:quote:m1' };
let cluster = 'mainnet-beta';
/** Cluster used by `message` / `msgs` / `quoteMessage` when none is passed (default mainnet = the default build). */
export function setCluster(c) { if (!DOMAINS[c]) throw new Error(`unknown cluster ${c}`); cluster = c; }
export const getCluster = () => cluster;
const domainOf = (c = cluster) => { const d = DOMAINS[c]; if (!d) throw new Error(`unknown cluster ${c}`); return d; };
export const SIG_LEN = 666;
export const PK_LEN = 897;
export const MAX_FEE_BPS = 100;
export const DEFAULT_TIMELOCK_SECS = 48 * 3600;
export const U64_MAX = (1n << 64n) - 1n;
export const LOADER_V3 = new PublicKey('BPFLoaderUpgradeab1e11111111111111111111111');

export const IX = {
  INIT_CONFIG: 0, UPDATE_CONFIG: 1, SET_ADMIN: 2,
  INIT_VAULT: 10, CONFIRM_QEY: 11, DEPOSIT: 12, WITHDRAW: 13,
  STAGE_QEY: 20, PROVE_QEY: 21, ROTATE_QEY: 22, CLOSE_PENDING: 23,
  REQUEST_RECOVERY: 30, CANCEL_RECOVERY: 31, EXECUTE_RECOVERY: 32,
  SET_ATTESTOR: 3, SWAP: 40, APPROVE_SWAP: 41, SET_TRADE_LIMITS: 42, CLOSE_SWAP_APPROVAL: 43,
};
export const OP = { WITHDRAW_SOL: 1, WITHDRAW_TOKEN: 2, PROVE: 3, ROTATE: 4, CANCEL_RECOVERY: 5, APPROVE_SWAP: 6, TRADE_LIMITS: 7 };
export const KIND = { WITHDRAW_SOL: 1, WITHDRAW_TOKEN: 2, ROTATE: 3 };
export const ERR = {
  0x51: 'BadQeySignature', 0x61: 'DepositsPaused', 0x62: 'TvlCapReached', 0x63: 'FeeTooHigh',
  0x64: 'TimelockOutOfRange', 0x65: 'NotAdmin', 0x66: 'VaultNotActive', 0x67: 'VaultAlreadyActive',
  0x68: 'RecoveryPending', 0x69: 'NoRecovery', 0x6a: 'TimelockNotExpired', 0x6b: 'ProofOfPossessionMissing',
  0x6c: 'BadTokenAccount', 0x6d: 'BadFeeAccount', 0x6e: 'InsufficientFunds', 0x6f: 'WrongOwner',
  0x70: 'KeyMismatch', 0x71: 'BadConfig', 0x72: 'NotUpgradeAuthority',
  0x52: 'SwapSlippage', 0x73: 'TradeOff', 0x74: 'TradeLimit', 0x75: 'BadQuote', 0x76: 'BadRoute',
};
export const EV = {
  1: 'VaultCreated', 2: 'QeyRegistered', 3: 'Deposit', 4: 'Withdraw', 5: 'WithdrawRejected',
  6: 'RecoveryRequested', 7: 'RecoveryCancelled', 8: 'QeyRotated', 9: 'ConfigUpdated', 10: 'QeyStaged',
  11: 'RotateRejected', 12: 'Swap', 13: 'TradeLimits', 14: 'SwapApproved', 15: 'AttestorSet',
};
const ZERO32 = new Uint8Array(32);

// ------------------------------------------------------------------ bytes
const u8 = (n) => Buffer.from([n]);
export function u64(n) { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt(n)); return b; }
function i64(n) { const b = Buffer.alloc(8); b.writeBigInt64LE(BigInt(n)); return b; }
function u16(n) { const b = Buffer.alloc(2); b.writeUInt16LE(n); return b; }
// duck-typed: callers may hold a PublicKey from another copy of web3.js
const bytes32 = (k) => (k && typeof k.toBuffer === 'function' ? k.toBuffer() : k ? Buffer.from(k) : Buffer.alloc(32));
const m = (pubkey, isSigner, isWritable) => ({ pubkey, isSigner, isWritable });

// ------------------------------------------------------------------ PDAs
export const configPda = (pid) => PublicKey.findProgramAddressSync([Buffer.from('config')], pid);
export const vaultPda = (pid, owner) => PublicKey.findProgramAddressSync([Buffer.from('vault'), owner.toBuffer()], pid);
export const pendingPda = (pid, vault) => PublicKey.findProgramAddressSync([Buffer.from('pending'), vault.toBuffer()], pid);
export const recoveryPda = (pid, vault) => PublicKey.findProgramAddressSync([Buffer.from('recovery'), vault.toBuffer()], pid);
export const swapApprovalPda = (pid, vault) => PublicKey.findProgramAddressSync([Buffer.from('swap'), vault.toBuffer()], pid);
export const programDataPda = (pid) => PublicKey.findProgramAddressSync([pid.toBuffer()], LOADER_V3);

// ------------------------------------------------------------------ Qey (Falcon-512)
/** 24 words -> BIP39 seed -> SHAKE256("qeys:falcon512:v1" ‖ seed, 48) -> falcon512.keygen. Pinned noble 0.7.1. */
export function qeyFromMnemonic(mnemonic) {
  if (!validateMnemonic(mnemonic, wordlist)) throw new Error('bad mnemonic');
  const seed = mnemonicToSeedSync(mnemonic);
  const falconSeed = shake256.create({ dkLen: 48 }).update(new TextEncoder().encode('qeys:falcon512:v1')).update(seed).digest();
  return falcon512.keygen(falconSeed);
}
export const pkHash = (publicKey) => Buffer.from(sha256(publicKey));

/** The 152 B message: domain ("qeys:m1" mainnet / "qeys:v1" devnet) ‖ program ‖ vault ‖ op ‖ subject ‖ amount ‖ target ‖ nonce. */
export function message(pid, vault, op, subject, amount, target, nonce, c) {
  return Buffer.concat([Buffer.from(domainOf(c)), pid.toBuffer(), vault.toBuffer(), u8(op), bytes32(subject), u64(amount), bytes32(target), u64(nonce)]);
}
export function signQey(secretKey, msg) {
  const sig = falcon512.sign(msg, secretKey);
  if (sig.length > SIG_LEN) throw new Error('signature too long');
  const out = Buffer.alloc(SIG_LEN); out.set(sig); return out;
}
/** What each op signs (subject / target), so phone and program agree. */
export const msgs = {
  withdrawSol: (pid, vault, amount, recipient, nonce) => message(pid, vault, OP.WITHDRAW_SOL, ZERO32, amount, recipient, nonce),
  withdrawToken: (pid, vault, mint, amount, recipientWallet, nonce) => message(pid, vault, OP.WITHDRAW_TOKEN, mint, amount, recipientWallet, nonce),
  prove: (pid, vault, publicKey, owner, nonce) => message(pid, vault, OP.PROVE, pkHash(publicKey), 0, owner, nonce),
  rotate: (pid, vault, newPublicKey, owner, nonce) => message(pid, vault, OP.ROTATE, pkHash(newPublicKey), 0, owner, nonce),
  cancelRecovery: (pid, vault, req, owner, nonce) => message(pid, vault, OP.CANCEL_RECOVERY, req.target, req.amount, owner, nonce),
  /** Qeys Trade: one-time approval of an exact swap (above the daily limit, or no signed quote). */
  approveSwap: (pid, vault, { mintIn, amountIn, mintOut, minOut }, nonce) => message(pid, vault, OP.APPROVE_SWAP, mintIn, amountIn, swapTarget(mintOut, minOut), nonce),
  /** Qeys Trade: raise max slippage (bps) / daily limit without the Qey (micro-USD). */
  tradeLimits: (pid, vault, { slippageBps, dailyLimit }, owner, nonce) => message(pid, vault, OP.TRADE_LIMITS, Buffer.concat([u16(slippageBps), Buffer.alloc(30)]), dailyLimit, owner, nonce),
};
export const swapTarget = (mintOut, minOut) => Buffer.from(sha256(Buffer.concat([bytes32(mintOut), u64(minOut)])));

// ------------------------------------------------------------------ Qeys Trade
export const JUPITER_V6 = new PublicKey('JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4');
export const MOCK_DEX_DEVNET = new PublicKey('7jmDBT74XTCdmZSQUcSzbk7RxbQUG4WDRivCwgXNynQ5');
export const NATIVE_MINT = new PublicKey('So11111111111111111111111111111111111111112');
export const ED25519_PROGRAM = new PublicKey('Ed25519SigVerify111111111111111111111111111');
export const SYSVAR_INSTRUCTIONS = new PublicKey('Sysvar1nstructions1111111111111111111111111');
const TOKEN_PROGRAM = new PublicKey('TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA');
export const SWAP_FLAG = { WRAP_IN: 1, UNWRAP_OUT: 2, CLOSE_IN: 4 };
export const MAX_SLIP_BPS = 5000;
/** 173 B quote the attestor signs: quote domain ("qeys:quote:m1" / "qeys:quote:v1") ‖ program ‖ vault ‖ mint_in ‖ amount_in ‖ mint_out ‖ expected_out ‖ value_usd(micro) ‖ expires. */
export function quoteMessage(pid, vault, { mintIn, amountIn, mintOut, expectedOut, valueUsd, expires }, c = cluster) {
  if (!QUOTE_DOMAINS[c]) throw new Error(`unknown cluster ${c}`);
  return Buffer.concat([Buffer.from(QUOTE_DOMAINS[c]), pid.toBuffer(), vault.toBuffer(), bytes32(mintIn), u64(amountIn), bytes32(mintOut), u64(expectedOut), u64(valueUsd), i64(expires)]);
}
/** Ed25519 precompile ix with all offsets pointing into itself (what the program accepts). */
export function ed25519Ix(publicKey, signature, msg) {
  const off = 16, pkOff = off, sigOff = pkOff + 32, msgOff = sigOff + 64;
  const h = Buffer.alloc(16);
  h[0] = 1; h.writeUInt16LE(sigOff, 2); h.writeUInt16LE(0xffff, 4); h.writeUInt16LE(pkOff, 6); h.writeUInt16LE(0xffff, 8);
  h.writeUInt16LE(msgOff, 10); h.writeUInt16LE(msg.length, 12); h.writeUInt16LE(0xffff, 14);
  return new TransactionInstruction({ programId: ED25519_PROGRAM, keys: [], data: Buffer.concat([h, bytes32(publicKey), Buffer.from(signature), Buffer.from(msg)]) });
}
/**
 * swap: { owner, vaultIn, vaultOut, aggregator, route: [{pubkey,isWritable,isSigner}], routeData,
 *         amountIn, minOut, quote?: {expectedOut, valueUsd, expires}, flags, approval?: bool }
 * Route accounts are passed as the aggregator expects (vault PDA = token authority, signed by the program).
 */
export function swap(pid, { owner, vaultIn, vaultOut, aggregator = JUPITER_V6, route, routeData, amountIn, minOut, quote, flags = 0, approval = false }) {
  const vault = vaultPda(pid, owner)[0];
  const appr = approval ? swapApprovalPda(pid, vault)[0] : pid; // program id = "no approval"
  const keys = [m(owner, true, true), m(vault, false, true), m(configPda(pid)[0], false, true), m(vaultIn, false, true), m(vaultOut, false, true),
    m(TOKEN_PROGRAM, false, false), m(SystemProgram.programId, false, false), m(SYSVAR_INSTRUCTIONS, false, false), m(appr, false, approval), m(aggregator, false, false),
    ...route.map((a) => m(a.pubkey, false, !!a.isWritable))];
  return ix(pid, keys, Buffer.concat([u8(IX.SWAP), u8(flags), u64(amountIn), u64(minOut), u64(quote?.expectedOut ?? 0), u64(quote?.valueUsd ?? 0), i64(quote?.expires ?? 0), Buffer.from(routeData)]));
}
export function approveSwap(pid, { owner, mintIn, amountIn, mintOut, minOut, sig }) {
  const vault = vaultPda(pid, owner)[0];
  return ix(pid, [m(owner, true, true), m(vault, false, true), m(swapApprovalPda(pid, vault)[0], false, true), m(SystemProgram.programId, false, false), m(configPda(pid)[0], false, false)],
    Buffer.concat([u8(IX.APPROVE_SWAP), bytes32(mintIn), u64(amountIn), bytes32(mintOut), u64(minOut), sig]));
}
/** Lowering: no sig. Raising either value: sig over msgs.tradeLimits. */
export function setTradeLimits(pid, { owner, slippageBps, dailyLimit, sig }) {
  return ix(pid, [m(owner, true, false), m(vaultPda(pid, owner)[0], false, true)],
    Buffer.concat([u8(IX.SET_TRADE_LIMITS), u16(slippageBps), u64(dailyLimit), sig ?? Buffer.alloc(0)]));
}
export function closeSwapApproval(pid, { owner }) {
  const vault = vaultPda(pid, owner)[0];
  return ix(pid, [m(owner, true, true), m(vault, false, false), m(swapApprovalPda(pid, vault)[0], false, true)], u8(IX.CLOSE_SWAP_APPROVAL));
}
export function setAttestor(pid, { admin, attestor }) {
  return ix(pid, [m(admin, true, false), m(configPda(pid)[0], false, true)], Buffer.concat([u8(IX.SET_ATTESTOR), bytes32(attestor)]));
}

// ------------------------------------------------------------------ instructions
/** params: { feeWallet, qeysMint?, holderThreshold, proThreshold, feeBps:[free,holder,pro], defaultTier, paused, tradeMode, timelockSecs, solTvlCap } */
export function encodeParams(p) {
  return Buffer.concat([
    bytes32(p.feeWallet), bytes32(p.qeysMint), u64(p.holderThreshold ?? 0), u64(p.proThreshold ?? 0),
    u16(p.feeBps[0]), u16(p.feeBps[1]), u16(p.feeBps[2]), u8(p.defaultTier ?? 1), u8(p.paused ? 1 : 0),
    u8(p.tradeMode ?? 0), i64(p.timelockSecs ?? DEFAULT_TIMELOCK_SECS), u64(p.solTvlCap ?? U64_MAX),
  ]);
}
const ix = (pid, keys, data) => new TransactionInstruction({ programId: pid, keys, data: Buffer.from(data) });

export function initConfig(pid, { authority, admin, params }) {
  return ix(pid, [m(authority, true, true), m(configPda(pid)[0], false, true), m(programDataPda(pid)[0], false, false), m(SystemProgram.programId, false, false)],
    Buffer.concat([u8(IX.INIT_CONFIG), bytes32(admin), encodeParams(params)]));
}
export function updateConfig(pid, { admin, params }) {
  return ix(pid, [m(admin, true, false), m(configPda(pid)[0], false, true)], Buffer.concat([u8(IX.UPDATE_CONFIG), encodeParams(params)]));
}
export function setAdmin(pid, { admin, newAdmin }) {
  return ix(pid, [m(admin, true, false), m(newAdmin, true, false), m(configPda(pid)[0], false, true)], u8(IX.SET_ADMIN));
}
export function initVault(pid, { owner, publicKey }) {
  return ix(pid, [m(owner, true, true), m(vaultPda(pid, owner)[0], false, true), m(SystemProgram.programId, false, false)],
    Buffer.concat([u8(IX.INIT_VAULT), Buffer.from(publicKey)]));
}
export function confirmQey(pid, { owner, sig }) {
  return ix(pid, [m(owner, true, false), m(vaultPda(pid, owner)[0], false, true), m(configPda(pid)[0], false, true)],
    Buffer.concat([u8(IX.CONFIRM_QEY), sig]));
}
/** tokens: [{ from, to, mint, tokenProgram, amount }] — `to` must be a token account owned by the vault. */
export function deposit(pid, { owner, lamports = 0n, tokens = [] }) {
  const keys = [m(owner, true, true), m(vaultPda(pid, owner)[0], false, true), m(configPda(pid)[0], false, true), m(SystemProgram.programId, false, false)];
  for (const t of tokens) keys.push(m(t.from, false, true), m(t.to, false, true), m(t.mint, false, false), m(t.tokenProgram, false, false));
  return ix(pid, keys, Buffer.concat([u8(IX.DEPOSIT), u64(lamports), u8(tokens.length), ...tokens.map((t) => u64(t.amount))]));
}
export function withdrawSol(pid, { owner, amount, recipient, feeWallet, tierAccount, sig }) {
  const keys = [m(owner, true, false), m(vaultPda(pid, owner)[0], false, true), m(configPda(pid)[0], false, true), m(recipient, false, true), m(feeWallet, false, true)];
  if (tierAccount) keys.push(m(tierAccount, false, false));
  return ix(pid, keys, Buffer.concat([u8(IX.WITHDRAW), u8(OP.WITHDRAW_SOL), u64(amount), sig]));
}
export function withdrawToken(pid, { owner, amount, vaultToken, recipientToken, mint, tokenProgram, feeToken, tierAccount, sig }) {
  const keys = [m(owner, true, false), m(vaultPda(pid, owner)[0], false, true), m(configPda(pid)[0], false, true), m(vaultToken, false, true),
    m(recipientToken, false, true), m(mint, false, false), m(tokenProgram, false, false), m(feeToken, false, true)];
  if (tierAccount) keys.push(m(tierAccount, false, false));
  return ix(pid, keys, Buffer.concat([u8(IX.WITHDRAW), u8(OP.WITHDRAW_TOKEN), u64(amount), sig]));
}
export function stageQey(pid, { owner, publicKey }) {
  const vault = vaultPda(pid, owner)[0];
  return ix(pid, [m(owner, true, true), m(vault, false, false), m(pendingPda(pid, vault)[0], false, true), m(SystemProgram.programId, false, false)],
    Buffer.concat([u8(IX.STAGE_QEY), Buffer.from(publicKey)]));
}
export function proveQey(pid, { owner, sig }) {
  const vault = vaultPda(pid, owner)[0];
  return ix(pid, [m(owner, true, false), m(vault, false, false), m(pendingPda(pid, vault)[0], false, true)], Buffer.concat([u8(IX.PROVE_QEY), sig]));
}
export function rotateQey(pid, { owner, sig }) {
  const vault = vaultPda(pid, owner)[0];
  return ix(pid, [m(owner, true, true), m(vault, false, true), m(pendingPda(pid, vault)[0], false, true), m(configPda(pid)[0], false, true)],
    Buffer.concat([u8(IX.ROTATE_QEY), sig]));
}
export function closePending(pid, { owner }) {
  const vault = vaultPda(pid, owner)[0];
  return ix(pid, [m(owner, true, true), m(vault, false, false), m(pendingPda(pid, vault)[0], false, true)], u8(IX.CLOSE_PENDING));
}
/** kind: KIND.*; for tokens `recipient` is the recipient wallet; amount U64_MAX = everything. */
export function requestRecovery(pid, { owner, kind, mint, amount = 0n, recipient }) {
  const vault = vaultPda(pid, owner)[0];
  const keys = [m(owner, true, true), m(vault, false, false), m(recoveryPda(pid, vault)[0], false, true), m(SystemProgram.programId, false, false), m(configPda(pid)[0], false, false)];
  if (kind === KIND.ROTATE) keys.push(m(pendingPda(pid, vault)[0], false, false));
  return ix(pid, keys, Buffer.concat([u8(IX.REQUEST_RECOVERY), u8(kind), bytes32(mint), u64(amount), bytes32(recipient)]));
}
/** Wallet cancel: authority = owner, no sig. Qey cancel: any fee payer as authority + sig. */
export function cancelRecovery(pid, { owner, authority = owner, sig }) {
  const vault = vaultPda(pid, owner)[0];
  return ix(pid, [m(authority, true, false), m(vault, false, true), m(recoveryPda(pid, vault)[0], false, true), m(owner, false, true)],
    Buffer.concat([u8(IX.CANCEL_RECOVERY), sig ?? Buffer.alloc(0)]));
}
/** extra: SOL {recipient, feeWallet, tierAccount?} | token {vaultToken, recipientToken, mint, tokenProgram, feeToken, tierAccount?} | rotate {} */
export function executeRecovery(pid, { owner, kind, ...x }) {
  const vault = vaultPda(pid, owner)[0];
  const keys = [m(owner, true, true), m(vault, false, true), m(configPda(pid)[0], false, true), m(recoveryPda(pid, vault)[0], false, true)];
  if (kind === KIND.ROTATE) keys.push(m(pendingPda(pid, vault)[0], false, true));
  else if (kind === KIND.WITHDRAW_SOL) keys.push(m(x.recipient, false, true), m(x.feeWallet, false, true));
  else keys.push(m(x.vaultToken, false, true), m(x.recipientToken, false, true), m(x.mint, false, false), m(x.tokenProgram, false, false), m(x.feeToken, false, true));
  if (kind !== KIND.ROTATE && x.tierAccount) keys.push(m(x.tierAccount, false, false));
  return ix(pid, keys, u8(IX.EXECUTE_RECOVERY));
}

// ------------------------------------------------------------------ decoders
const pk = (d, o) => new PublicKey(d.subarray(o, o + 32));
const rdU64 = (d, o) => Buffer.from(d).readBigUInt64LE(o);
const rdI64 = (d, o) => Buffer.from(d).readBigInt64LE(o);
export function decodeConfig(data) {
  const d = Buffer.from(data);
  if (d.length !== 256 || d[0] !== 0xc1) throw new Error('not a config account');
  return {
    paused: d[2] === 1, defaultTier: d[3], tradeMode: d[4], admin: pk(d, 8), feeWallet: pk(d, 40), qeysMint: pk(d, 72),
    holderThreshold: rdU64(d, 104), proThreshold: rdU64(d, 112), feeBps: [d.readUInt16LE(120), d.readUInt16LE(122), d.readUInt16LE(124)],
    timelockSecs: rdI64(d, 128), solTvlCap: rdU64(d, 136), solTvl: rdU64(d, 144), registryCount: rdU64(d, 152), drainBlocked: rdU64(d, 160),
    attestor: pk(d, 168),
  };
}
export function decodeVault(data) {
  const d = Buffer.from(data);
  if (d.length !== 1152 || d[0] !== 0x51) throw new Error('not a vault account');
  return {
    active: d[2] === 1, owner: pk(d, 8), nonce: rdU64(d, 40), registryIndex: rdU64(d, 48), createdAt: rdI64(d, 56), rejected: rdU64(d, 64), pkHash: d.subarray(72, 104),
    trade: { slippageBps: d.readUInt16LE(104), day: d.readUInt32LE(108), dailyLimit: rdU64(d, 112), usedToday: rdU64(d, 120) },
  };
}
export function decodeSwapApproval(data) {
  const d = Buffer.from(data);
  if (d.length !== 120 || d[0] !== 0x5b) throw new Error('not a swap approval');
  return { vault: pk(d, 8), mintIn: pk(d, 40), amountIn: rdU64(d, 72), mintOut: pk(d, 80), minOut: rdU64(d, 112) };
}
export function decodePending(data) {
  const d = Buffer.from(data);
  if (d.length !== 1096 || d[0] !== 0x5a) throw new Error('not a pending-key account');
  return { proven: d[2] === 1, vault: pk(d, 8), pkHash: d.subarray(40, 72) };
}
export function decodeRecovery(data) {
  const d = Buffer.from(data);
  if (d.length !== 160 || d[0] !== 0x7e) throw new Error('not a recovery account');
  return { kind: d[2], vault: pk(d, 8), requestedAt: rdI64(d, 40), executeAfter: rdI64(d, 48), mint: pk(d, 56), amount: rdU64(d, 88), target: d.subarray(96, 128) };
}

/** Decodes one event payload (the bytes behind "Program data: <base64>"). */
export function decodeEvent(raw) {
  const d = Buffer.from(raw);
  const tag = d[0];
  const e = { type: EV[tag] ?? `Unknown${tag}`, subject: pk(d, 1) };
  let o = 33;
  const key = () => { const v = pk(d, o); o += 32; return v; };
  const n64 = () => { const v = rdU64(d, o); o += 8; return v; };
  const b = () => d[o++];
  switch (tag) {
    case 1: return { ...e, vault: e.subject, owner: key(), pkHash: key() };
    case 2: return { ...e, vault: e.subject, owner: key(), registryIndex: n64(), pkHash: key() };
    case 3: return { ...e, vault: e.subject, mint: key(), amount: n64() };
    case 4: return { ...e, vault: e.subject, mint: key(), amount: n64(), fee: n64(), recipient: key(), via: b() === 0 ? 'qey' : 'timelock', nonce: n64() };
    case 5: return { ...e, vault: e.subject, op: b(), mint: key(), amount: n64(), recipient: key(), attempts: n64() };
    case 6: { const r = { ...e, vault: e.subject, kind: b(), mint: key(), amount: n64(), target: key() }; r.executeAfter = rdI64(d, o); return r; }
    case 7: return { ...e, vault: e.subject, kind: b(), by: b() === 0 ? 'wallet' : 'qey' };
    case 8: return { ...e, vault: e.subject, pkHash: key(), via: b() === 0 ? 'qey' : 'timelock' };
    case 9: return { ...e, config: e.subject, params: d.subarray(33) };
    case 10: return { ...e, vault: e.subject, pkHash: key() };
    case 11: return { ...e, vault: e.subject, pkHash: key(), attempts: n64() };
    case 12: return { ...e, vault: e.subject, mintIn: key(), spent: n64(), mintOut: key(), got: n64(), valueUsd: n64(), via: b() === 0 ? 'limit' : 'qey' };
    case 13: { const slippageBps = d.readUInt16LE(o); o += 2; return { ...e, vault: e.subject, slippageBps, dailyLimit: n64() }; }
    case 14: return { ...e, vault: e.subject, mintIn: key(), amountIn: n64(), mintOut: key(), minOut: n64() };
    case 15: return { ...e, config: e.subject, attestor: key() };
    default: return { ...e, raw: d };
  }
}

/** Events emitted by `pid` in a transaction's log (tracks the invoke stack, ignores CPI'd programs). */
export function parseEvents(logs, pid) {
  const id = pid.toBase58();
  const stack = [];
  const out = [];
  for (const line of logs ?? []) {
    let mm;
    if ((mm = line.match(/^Program (\w+) invoke \[\d+\]$/))) stack.push(mm[1]);
    else if (/^Program \w+ (success|failed)/.test(line)) stack.pop();
    else if ((mm = line.match(/^Program data: (.+)$/)) && stack[stack.length - 1] === id) out.push(decodeEvent(Buffer.from(mm[1].split(' ')[0], 'base64')));
  }
  return out;
}

/** "custom program error: 0x6a" -> "TimelockNotExpired". */
export function errorName(text) {
  const mm = String(text).match(/custom program error: 0x([0-9a-f]+)|Custom\((\d+)\)/i);
  if (!mm) return null;
  const code = mm[1] ? parseInt(mm[1], 16) : Number(mm[2]);
  return ERR[code] ?? `Custom(0x${code.toString(16)})`;
}
