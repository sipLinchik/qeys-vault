//! Account layouts (fixed byte offsets, little-endian). Each type has a unique tag and length,
//! so one account type can never be passed off as another.

pub const TAG_CONFIG: u8 = 0xC1;
pub const TAG_VAULT: u8 = 0x51;
pub const TAG_PENDING: u8 = 0x5A;
pub const TAG_RECOVERY: u8 = 0x7E;
pub const TAG_SWAP_APPROVAL: u8 = 0x5B;

pub const SEED_CONFIG: &[u8] = b"config";
pub const SEED_VAULT: &[u8] = b"vault";
pub const SEED_PENDING: &[u8] = b"pending";
pub const SEED_RECOVERY: &[u8] = b"recovery";
pub const SEED_SWAP: &[u8] = b"swap";

pub const PREPARED_PK_LEN: usize = 1024;

/// Config PDA ["config"] — 256 B.
pub mod config {
    pub const TAG: usize = 0;
    pub const BUMP: usize = 1;
    pub const PAUSED: usize = 2; // u8: 1 = new deposits paused (withdrawals never paused)
    pub const DEFAULT_TIER: usize = 3; // u8: tier used while qeys_mint is unset (beta)
    pub const TRADE_MODE: usize = 4; // u8: 0 off, 1 admin only, 2 on (hidden update 1, reserved)
    pub const ADMIN: usize = 8; // 32
    pub const FEE_WALLET: usize = 40; // 32
    pub const QEYS_MINT: usize = 72; // 32, zero = beta (no token yet)
    pub const HOLDER_THRESHOLD: usize = 104; // u64 raw token units
    pub const PRO_THRESHOLD: usize = 112; // u64 raw token units
    pub const FEE_BPS: usize = 120; // [u16; 3] free / holder / pro
    pub const TIMELOCK: usize = 128; // i64 seconds
    pub const SOL_TVL_CAP: usize = 136; // u64 lamports
    pub const SOL_TVL: usize = 144; // u64 lamports deposited via `deposit` minus withdrawn
    pub const REGISTRY_COUNT: usize = 152; // u64 registered Qeys (= next registry number - 1)
    pub const DRAIN_BLOCKED: usize = 160; // u64 rejected withdrawal attempts, all vaults
    pub const ATTESTOR: usize = 168; // 32: key that signs Trade price quotes (zero = only Qey-approved swaps)
    pub const LEN: usize = 256; // 200..256 reserved
}

/// Vault PDA ["vault", owner] — 1152 B.
pub mod vault {
    pub const TAG: usize = 0;
    pub const BUMP: usize = 1;
    pub const KEY_STATE: usize = 2; // 0 = key staged, not proven; 1 = active
    pub const OWNER: usize = 8; // 32
    pub const NONCE: usize = 40; // u64, bumps on every accepted Qey signature
    pub const REGISTRY_INDEX: usize = 48; // u64, 0 until the Qey is proven
    pub const CREATED_AT: usize = 56; // i64
    pub const REJECTED: usize = 64; // u64 rejected withdrawal attempts on this vault
    pub const PK_HASH: usize = 72; // sha256 of the 897 B wire public key
    // Qeys Trade (hidden update 1). Zero on vaults created before it — "not set up".
    pub const TRADE_SLIP_BPS: usize = 104; // u16 max slippage vs the signed quote
    pub const TRADE_DAY: usize = 108; // u32 unix day of TRADE_USED
    pub const TRADE_LIMIT: usize = 112; // u64 micro-USD per day without the Qey (0 = every swap needs the Qey)
    pub const TRADE_USED: usize = 120; // u64 micro-USD swapped without the Qey on TRADE_DAY
    pub const PK: usize = 128; // prepared (NTT) public key, 1024 B
    pub const LEN: usize = PK + super::PREPARED_PK_LEN;

    pub const KEY_STAGED: u8 = 0;
    pub const KEY_ACTIVE: u8 = 1;
}

/// Pending key PDA ["pending", vault] — 1096 B. New Qey waiting for rotation.
pub mod pending {
    pub const TAG: usize = 0;
    pub const BUMP: usize = 1;
    pub const PROVEN: usize = 2; // u8: 1 after proof-of-possession by the new key
    pub const VAULT: usize = 8; // 32
    pub const PK_HASH: usize = 40; // 32
    pub const PK: usize = 72; // 1024
    pub const LEN: usize = PK + super::PREPARED_PK_LEN;
}

/// Recovery request PDA ["recovery", vault] — 160 B. One open request per vault.
pub mod recovery {
    pub const TAG: usize = 0;
    pub const BUMP: usize = 1;
    pub const KIND: usize = 2;
    pub const VAULT: usize = 8; // 32
    pub const REQUESTED_AT: usize = 40; // i64
    pub const EXECUTE_AFTER: usize = 48; // i64
    pub const MINT: usize = 56; // 32 (zero for SOL / rotate)
    pub const AMOUNT: usize = 88; // u64 (u64::MAX = everything available)
    pub const TARGET: usize = 96; // 32: recipient wallet, or new key hash for rotate
    pub const LEN: usize = 160;

    pub const KIND_WITHDRAW_SOL: u8 = 1;
    pub const KIND_WITHDRAW_TOKEN: u8 = 2;
    pub const KIND_ROTATE: u8 = 3;
}

/// One-time swap approval PDA ["swap", vault] — 120 B. Created by `approve_swap` (Qey), consumed by `swap`.
pub mod swap_approval {
    pub const TAG: usize = 0;
    pub const BUMP: usize = 1;
    pub const VAULT: usize = 8; // 32
    pub const MINT_IN: usize = 40; // 32
    pub const AMOUNT_IN: usize = 72; // u64 max spent
    pub const MINT_OUT: usize = 80; // 32
    pub const MIN_OUT: usize = 112; // u64 min received
    pub const LEN: usize = 120;
}

#[inline(always)]
pub fn rd_u64(d: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(d[off..off + 8].try_into().unwrap())
}
#[inline(always)]
pub fn rd_i64(d: &[u8], off: usize) -> i64 {
    i64::from_le_bytes(d[off..off + 8].try_into().unwrap())
}
#[inline(always)]
pub fn rd_u16(d: &[u8], off: usize) -> u16 {
    u16::from_le_bytes(d[off..off + 2].try_into().unwrap())
}
#[inline(always)]
pub fn rd_32(d: &[u8], off: usize) -> [u8; 32] {
    d[off..off + 32].try_into().unwrap()
}
#[inline(always)]
pub fn wr_u64(d: &mut [u8], off: usize, v: u64) {
    d[off..off + 8].copy_from_slice(&v.to_le_bytes());
}
#[inline(always)]
pub fn wr_i64(d: &mut [u8], off: usize, v: i64) {
    d[off..off + 8].copy_from_slice(&v.to_le_bytes());
}
#[inline(always)]
pub fn wr_32(d: &mut [u8], off: usize, v: &[u8]) {
    d[off..off + 32].copy_from_slice(&v[..32]);
}
