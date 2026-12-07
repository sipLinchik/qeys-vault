// Types for qeys-vault.mjs (hand-written; keep in sync).
import type { PublicKey, TransactionInstruction } from '@solana/web3.js';

type Key = PublicKey;
type Bytes = Uint8Array;
type Num = bigint | number;

export type Cluster = 'devnet' | 'mainnet-beta';
export const DOMAINS: Record<Cluster, string>;
export const QUOTE_DOMAINS: Record<Cluster, string>;
export function setCluster(c: Cluster): void;
export function getCluster(): Cluster;
export const SIG_LEN: number;
export const PK_LEN: number;
export const MAX_FEE_BPS: number;
export const DEFAULT_TIMELOCK_SECS: number;
export const U64_MAX: bigint;
export const LOADER_V3: PublicKey;
export const IX: Record<string, number>;
export const OP: { WITHDRAW_SOL: 1; WITHDRAW_TOKEN: 2; PROVE: 3; ROTATE: 4; CANCEL_RECOVERY: 5; APPROVE_SWAP: 6; TRADE_LIMITS: 7 };
export const KIND: { WITHDRAW_SOL: 1; WITHDRAW_TOKEN: 2; ROTATE: 3 };
export const ERR: Record<number, string>;
export const EV: Record<number, string>;

export function u64(n: Num): Buffer;
export function configPda(pid: Key): [PublicKey, number];
export function vaultPda(pid: Key, owner: Key): [PublicKey, number];
export function pendingPda(pid: Key, vault: Key): [PublicKey, number];
export function recoveryPda(pid: Key, vault: Key): [PublicKey, number];
export function programDataPda(pid: Key): [PublicKey, number];
export function swapApprovalPda(pid: Key, vault: Key): [PublicKey, number];

export function qeyFromMnemonic(mnemonic: string): { publicKey: Bytes; secretKey: Bytes };
export function pkHash(publicKey: Bytes): Buffer;
export function message(pid: Key, vault: Key, op: number, subject: Key | Bytes | null, amount: Num, target: Key | Bytes | null, nonce: Num, cluster?: Cluster): Buffer;
export function signQey(secretKey: Bytes, msg: Bytes): Buffer;
export const msgs: {
  withdrawSol(pid: Key, vault: Key, amount: Num, recipient: Key, nonce: Num): Buffer;
  withdrawToken(pid: Key, vault: Key, mint: Key, amount: Num, recipientWallet: Key, nonce: Num): Buffer;
  prove(pid: Key, vault: Key, publicKey: Bytes, owner: Key, nonce: Num): Buffer;
  rotate(pid: Key, vault: Key, newPublicKey: Bytes, owner: Key, nonce: Num): Buffer;
  cancelRecovery(pid: Key, vault: Key, req: { target: Bytes; amount: Num }, owner: Key, nonce: Num): Buffer;
  approveSwap(pid: Key, vault: Key, p: { mintIn: Key; amountIn: Num; mintOut: Key; minOut: Num }, nonce: Num): Buffer;
  tradeLimits(pid: Key, vault: Key, p: { slippageBps: number; dailyLimit: Num }, owner: Key, nonce: Num): Buffer;
};
export function swapTarget(mintOut: Key, minOut: Num): Buffer;

// Qeys Trade
export const JUPITER_V6: PublicKey;
export const MOCK_DEX_DEVNET: PublicKey;
export const NATIVE_MINT: PublicKey;
export const ED25519_PROGRAM: PublicKey;
export const SYSVAR_INSTRUCTIONS: PublicKey;
export const SWAP_FLAG: { WRAP_IN: 1; UNWRAP_OUT: 2; CLOSE_IN: 4 };
export const MAX_SLIP_BPS: number;
export interface QuoteFields { mintIn: Key; amountIn: Num; mintOut: Key; expectedOut: Num; valueUsd: Num; expires: Num }
export function quoteMessage(pid: Key, vault: Key, q: QuoteFields, cluster?: Cluster): Buffer;
export function ed25519Ix(publicKey: Key | Bytes, signature: Bytes, msg: Bytes): TransactionInstruction;
export function swap(
  pid: Key,
  a: {
    owner: Key; vaultIn: Key; vaultOut: Key; aggregator?: Key; route: { pubkey: Key; isWritable?: boolean; isSigner?: boolean }[];
    routeData: Bytes; amountIn: Num; minOut: Num; quote?: { expectedOut: Num; valueUsd: Num; expires: Num } | null; flags?: number; approval?: boolean;
  },
): TransactionInstruction;
export function approveSwap(pid: Key, a: { owner: Key; mintIn: Key; amountIn: Num; mintOut: Key; minOut: Num; sig: Bytes }): TransactionInstruction;
export function setTradeLimits(pid: Key, a: { owner: Key; slippageBps: number; dailyLimit: Num; sig?: Bytes }): TransactionInstruction;
export function closeSwapApproval(pid: Key, a: { owner: Key }): TransactionInstruction;
export function setAttestor(pid: Key, a: { admin: Key; attestor: Key }): TransactionInstruction;
export interface SwapApprovalAccount { vault: PublicKey; mintIn: PublicKey; amountIn: bigint; mintOut: PublicKey; minOut: bigint }
export function decodeSwapApproval(data: Bytes): SwapApprovalAccount;

export interface Params {
  feeWallet: Key;
  qeysMint?: Key | null;
  holderThreshold?: Num;
  proThreshold?: Num;
  feeBps: [number, number, number];
  defaultTier?: number;
  paused?: boolean;
  tradeMode?: number;
  timelockSecs?: Num;
  solTvlCap?: Num;
}
export function encodeParams(p: Params): Buffer;
export function initConfig(pid: Key, a: { authority: Key; admin: Key; params: Params }): TransactionInstruction;
export function updateConfig(pid: Key, a: { admin: Key; params: Params }): TransactionInstruction;
export function setAdmin(pid: Key, a: { admin: Key; newAdmin: Key }): TransactionInstruction;
export function initVault(pid: Key, a: { owner: Key; publicKey: Bytes }): TransactionInstruction;
export function confirmQey(pid: Key, a: { owner: Key; sig: Bytes }): TransactionInstruction;
export function deposit(
  pid: Key,
  a: { owner: Key; lamports?: Num; tokens?: { from: Key; to: Key; mint: Key; tokenProgram: Key; amount: Num }[] },
): TransactionInstruction;
export function withdrawSol(
  pid: Key,
  a: { owner: Key; amount: Num; recipient: Key; feeWallet: Key; tierAccount?: Key | null; sig: Bytes },
): TransactionInstruction;
export function withdrawToken(
  pid: Key,
  a: { owner: Key; amount: Num; vaultToken: Key; recipientToken: Key; mint: Key; tokenProgram: Key; feeToken: Key; tierAccount?: Key | null; sig: Bytes },
): TransactionInstruction;
export function stageQey(pid: Key, a: { owner: Key; publicKey: Bytes }): TransactionInstruction;
export function proveQey(pid: Key, a: { owner: Key; sig: Bytes }): TransactionInstruction;
export function rotateQey(pid: Key, a: { owner: Key; sig: Bytes }): TransactionInstruction;
export function closePending(pid: Key, a: { owner: Key }): TransactionInstruction;
export function requestRecovery(
  pid: Key,
  a: { owner: Key; kind: number; mint?: Key | null; amount?: Num; recipient: Key },
): TransactionInstruction;
export function cancelRecovery(pid: Key, a: { owner: Key; authority?: Key; sig?: Bytes }): TransactionInstruction;
export function executeRecovery(pid: Key, a: { owner: Key; kind: number; [k: string]: unknown }): TransactionInstruction;

export interface ConfigAccount {
  paused: boolean; defaultTier: number; tradeMode: number; admin: PublicKey; feeWallet: PublicKey; qeysMint: PublicKey;
  holderThreshold: bigint; proThreshold: bigint; feeBps: [number, number, number]; timelockSecs: bigint;
  solTvlCap: bigint; solTvl: bigint; registryCount: bigint; drainBlocked: bigint; attestor: PublicKey;
}
export interface VaultAccount {
  active: boolean; owner: PublicKey; nonce: bigint; registryIndex: bigint; createdAt: bigint; rejected: bigint; pkHash: Buffer;
  trade: { slippageBps: number; day: number; dailyLimit: bigint; usedToday: bigint };
}
export interface PendingAccount { proven: boolean; vault: PublicKey; pkHash: Buffer }
export interface RecoveryAccount {
  kind: number; vault: PublicKey; requestedAt: bigint; executeAfter: bigint; mint: PublicKey; amount: bigint; target: Buffer;
}
export function decodeConfig(data: Bytes): ConfigAccount;
export function decodeVault(data: Bytes): VaultAccount;
export function decodePending(data: Bytes): PendingAccount;
export function decodeRecovery(data: Bytes): RecoveryAccount;

export interface VaultEvent {
  type: string;
  subject: PublicKey;
  vault?: PublicKey;
  [k: string]: unknown;
}
export function decodeEvent(raw: Bytes): VaultEvent;
export function parseEvents(logs: readonly string[] | null | undefined, pid: Key): VaultEvent[];
export function errorName(text: unknown): string | null;
