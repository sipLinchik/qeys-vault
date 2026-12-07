# Qeys Vault — on-chain program

| | |
|---|---|
| Program ID (devnet) | **`Gj514mJKdqSgdP1QwC47r9gLtmKLhX8d63h8i2zN3vLy`** |
| ProgramData (devnet) | `GLhao7FASjHrDZYn2d42CnvQXbXJJW1wk2VfvbXeeMi`, `--max-len 109050` (devnet, still fits the 100.6 KB build) |
| Upgrade authority (devnet) | `5fs3yhFfu1XFMd2n3dRvHF9qNaVMwnvD8AwPztggPbZi` (devnet deploy key, not the test wallet) |
| Config admin (devnet) | `FWtoLjWJF5EEmTyzaMqZJC9SZeYpY4qvmh6r4ty2rCmd` (backend admin key, set_admin 06.12); fee wallet = deploy key; timelock **120 s** (devnet build floor 60 s) |
| Mainnet | not deployed yet (needs the deploy wallet from the owner) |
| Code | `program/` — Rust, Pinocchio 0.11, sbpf v3, Falcon-512 via `solana-falcon512 =0.2.1` |
| .so | **100 528 B** (mainnet build), 100 624 B (devnet build; 7/9 Trade added, our crate at `opt-level="s"`) |

The program keypair lives outside the repo: `~/.config/qeys/qeys-vault-program-keypair.json` (same ID will be used on mainnet).

## Build, test, deploy

```bash
cd program
npm ci
npm run build                 # cargo build-sbf --arch v3 -> target/deploy/qeys_vault.so (mainnet bounds)
npm test                      # 36 LiteSVM tests against the real .so (clock warp for timelocks)
cargo build-sbf --arch v3 --features devnet --sbf-out-dir target/deploy-devnet   # devnet: timelock floor 60 s
QEYS_RPC=<devnet rpc> node scripts/devnet-live.mjs   # live end-to-end run on devnet, writes program/devnet-run.json
```

Deploy (always exact `--max-len`, buffers closed):
```bash
solana program deploy <so> --program-id ~/.config/qeys/qeys-vault-program-keypair.json \
  --max-len 125660 --keypair <deploy key> --upgrade-authority <deploy key> --with-compute-unit-price 10000
solana program show --buffers --keypair <deploy key>     # must be empty; else: solana program close --buffers
```
`init_config` can only be signed by the program's upgrade authority (checked against ProgramData), so nobody can front-run the admin seat between deploy and init.

## Model

- **Vault** PDA `["vault", owner]` — one per wallet. Holds SOL directly and SPL/Token-2022 in token accounts whose authority is the vault PDA (normally the vault's ATAs).
- **Qey** — Falcon-512 public key (897 B on the wire). Stored in the vault in prepared (NTT) form, 1024 B, plus `sha256(pk)` so a client restoring from the phrase can compare.
- Money leaves only via (a) `withdraw` = owner wallet signature + Qey signature verified in the program, or (b) a timelocked recovery request (default 48 h) that the owner can cancel.
- Registry = vaults whose Qey has been proven (proof-of-possession). The number in the queue is `registry_index`, the total is `config.registry_count`. Registration does not need a deposit.

### Message a Qey signs (152 B)
`domain(7) ‖ program_id ‖ vault ‖ op u8 ‖ subject[32] ‖ amount u64 LE ‖ target[32] ‖ nonce u64 LE`

domain = `"qeys:m1"` in the mainnet build, `"qeys:v1"` in the devnet build (`--features devnet`). The program id, the
vault PDA and the nonce are the same on both clusters, so the cluster must be signed too (SECURITY.md §9).

| op | subject | amount | target | nonce |
|---|---|---|---|---|
| 1 withdraw SOL | zeros | lamports (gross, fee included) | recipient wallet | vault nonce |
| 2 withdraw token | mint | raw units (gross) | recipient **wallet** (authority of the recipient token account) | vault nonce |
| 3 prove (PoP) | sha256(new pk) | 0 | owner | vault nonce (0 at registration) |
| 4 rotate | sha256(new pk) | 0 | owner | vault nonce |
| 5 cancel recovery | request target | request amount | owner | vault nonce |
| 6 approve swap (Trade) | mint in | max amount in | sha256(mint out ‖ min out LE) | vault nonce |
| 7 trade limits (Trade) | max slippage u16 LE ‖ zeros | daily limit (micro-USD, u64 max = none) | owner | vault nonce |

The phone shows amount, token and recipient wallet; signing over the wallet (not the ATA) keeps that display honest. Nonce +1 on every accepted Qey signature (withdraw, rotate, Qey-cancel, timelock rotation), so a signature works once.

## Instructions

Tag = first byte of instruction data. `s` signer, `w` writable.

| Tag | Instruction | Accounts | Data |
|---|---|---|---|
| 0 | `init_config` | upgrade_authority (s,w), config (w), program_data, system | admin 32, params 105 |
| 1 | `update_config` | admin (s), config (w) | params 105 |
| 2 | `set_admin` | admin (s), new_admin (s), config (w) | — |
| 10 | `init_vault` | owner (s,w), vault (w), system | pk 897 |
| 11 | `confirm_qey` | owner (s), vault (w), config (w) | sig 666 (op 3) |
| 12 | `deposit` | owner (s,w), vault (w), config (w), system, then per token: owner_ta (w), vault_ta (w), mint, token_program | lamports u64, n u8, amount u64 × n (n ≤ 8) |
| 13 | `withdraw` | SOL: owner (s), vault (w), config (w), recipient (w), fee_wallet (w), [tier]  ·  token: owner (s), vault (w), config (w), vault_ta (w), recipient_ta (w), mint, token_program, fee_ta (w), [tier] | op u8, amount u64, sig 666 |
| 20 | `stage_qey` | owner (s,w), vault, pending (w), system | pk 897 |
| 21 | `prove_qey` | owner (s), vault, pending (w) | sig 666 by the new key (op 3) |
| 22 | `rotate_qey` | owner (s,w), vault (w), pending (w), config (w) | sig 666 by the old key (op 4) |
| 23 | `close_pending` | owner (s,w), vault, pending (w) | — |
| 30 | `request_recovery` | owner (s,w), vault, recovery (w), system, config, [pending for rotate] | kind u8, mint 32, amount u64, recipient 32 |
| 31 | `cancel_recovery` | authority (s), vault (w), recovery (w), owner (w) | empty (authority = owner) or sig 666 (op 5, any fee payer) |
| 3 | `set_attestor` | admin (s), config (w) | attestor 32 (zero = quotes off) |
| 40 | `swap` (Trade) | owner (s,w), vault (w), config (w), vault_in (w), vault_out (w), token_program, system, instructions sysvar, approval (w; `["swap", vault]` or any account = none), aggregator, ...route | flags u8, amount_in u64, min_out u64, expected_out u64, value_usd u64, expires i64, aggregator ix data |
| 41 | `approve_swap` | owner (s,w), vault (w), approval (w), system, config | mint_in 32, amount_in u64, mint_out 32, min_out u64, sig 666 (op 6) |
| 42 | `set_trade_limits` | owner (s), vault (w) | slippage_bps u16, daily_limit u64, [sig 666 (op 7) when raising] |
| 43 | `close_swap_approval` | owner (s,w), vault, approval (w) | — |
| 32 | `execute_recovery` | owner (s,w), vault (w), config (w), recovery (w) + SOL: recipient (w), fee_wallet (w), [tier] · token: vault_ta (w), recipient_ta (w), mint, token_program, fee_ta (w), [tier] · rotate: pending (w) | — |

Params (105 B): `fee_wallet 32 ‖ qeys_mint 32 (zero = beta) ‖ holder_threshold u64 ‖ pro_threshold u64 ‖ fee_bps[3] u16 (free, holder, pro) ‖ default_tier u8 ‖ paused u8 ‖ trade_mode u8 ‖ timelock_secs i64 ‖ sol_tvl_cap u64`.

Registration = 2 tx signed together by the wallet (`signAllTransactions`): `init_vault` (key does not fit next to a signature in one tx) and `confirm_qey` (proof the phone really holds the key). Rotation = `stage_qey` + `prove_qey` + `rotate_qey` (old Qey) or + `request_recovery(kind=3)` → 48 h → `execute_recovery`.

Recovery kinds: 1 withdraw SOL, 2 withdraw token, 3 rotate Qey. `amount = u64::MAX` means "everything available at execution". One open request per vault. The practical lost-phone path is **rotate by timelock** (one 48 h wait, then normal withdrawals of every asset with the new Qey); per-asset timelock withdrawals exist for the case the user has no new phone.

### Qeys Trade (hidden update 1, `config.trade_mode != 0`)
- `swap` CPIs the aggregator (Jupiter v6 `JUP6…TaV4`; devnet build also the test pool `7jmD…ynQ5`) with the vault PDA as signer (token authority). Checks: in/out token accounts belong to the vault, no other vault token account in the route, vault data passed read-only, after the CPI spent ≤ amount_in, received ≥ min_out, in/out still owned by the vault with no delegate / close authority, vault lamports not lower.
- **Path A (wallet only):** an Ed25519 precompile ix in the same tx must verify quote domain (`"qeys:quote:m1"` mainnet / `"qeys:quote:v1"` devnet) ‖ program ‖ vault ‖ mint_in ‖ amount_in ‖ mint_out ‖ expected_out ‖ value_usd ‖ expires` (173 B) by `config.attestor`, not expired; received ≥ expected_out × (1 − vault slippage); `value_usd` added to today's total ≤ vault daily limit (UTC day).
- **Path B (Qey):** `approve_swap` stores a one-time approval (exact mints, max in, min out); the next `swap` consumes it. No quote, no limit.
- Flags: 1 wrap (move amount_in lamports vault → its wSOL account + SyncNative), 2 unwrap out, 4 close in (wSOL back to lamports).
- Limits live in the vault (bytes 104..128): raising either needs the Qey, lowering only the wallet. Default 0 = every swap needs the Qey.
- Why the quote: without a price the program cannot stop a stolen wallet key from selling a token into a pool the thief controls (the limit would only see the SOL received). The attestor key cannot move funds (output always lands in the vault); both the wallet key **and** the server key are needed to trade at a bad price within the limit.
- CPI depth: vault → Jupiter → AMM → Token = stack height 4; mainnet allows 5 (top level + 4 nested, SIMD-0268 not active), so one more level fits (seen on a mainnet fork: Meteora DAMM v1 routes reach 5). Deeper routes fail cleanly. Venues that refuse the nested call: docs/MAINNET.md "Mainnet-fork run".

### Fees and tiers
- `fee = floor(amount × bps / 10000)`, `bps = min(config.fee_bps[tier], 100)` — the 1% cap is enforced on `update_config` and again at use.
- Tier: while `qeys_mint` is zero (beta) everyone gets `default_tier`. Once the CA is set, the tier comes from the raw $Qeys balance of the optional `tier` account (token account of `qeys_mint` owned by the wallet or the vault): `≥ pro_threshold` → Pro, `≥ holder_threshold` → Holder, else Free. Missing/foreign account → Free. The backend converts USD thresholds to raw units and pushes `update_config` when the price moves.
- Fee is paid inside the same withdraw: SOL to `fee_wallet` (must be an existing rent-exempt account), tokens to a token account of the mint owned by `fee_wallet` (client creates the ATA idempotently if missing).
- Timelock withdrawals pay the same fee.

### TVL cap and pause
- `paused` blocks only `deposit`. `withdraw`, recovery, rotation never check it (tested).
- `sol_tvl_cap` is enforced on the SOL leg of `deposit` (counter `sol_tvl`, decremented on withdrawals). The program cannot price SPL tokens without an oracle, so the USD-wide cap and per-tier vault limits ($1k / $25k) are enforced by the backend/UI before building the deposit. Direct transfers to a vault address bypass the program (and its counters) — that is the user's own money, not a risk to others.

## Events (indexer)

`sol_log_data` → `Program data: <base64>` lines in the tx log; decode with `program/sdk/qeys-vault.mjs` (`parseEvents`, `decodeEvent`). Layout: `tag u8 ‖ vault (or config) 32 ‖ payload`.

| Tag | Event | Payload |
|---|---|---|
| 1 | VaultCreated | owner 32, pk_hash 32 |
| 2 | QeyRegistered | owner 32, registry_index u64, pk_hash 32 |
| 3 | Deposit | mint 32 (zero = SOL), amount u64 (actually received) |
| 4 | Withdraw | mint 32, amount u64 (gross), fee u64, recipient 32, via u8 (0 Qey, 1 timelock), nonce u64 |
| 5 | **WithdrawRejected** | op u8, mint 32, amount u64, recipient 32, attempts u64 (this vault) |
| 6 | RecoveryRequested | kind u8, mint 32, amount u64, target 32, execute_after i64 |
| 7 | RecoveryCancelled | kind u8, by u8 (0 wallet, 1 Qey) |
| 8 | QeyRotated | pk_hash 32, via u8 (0 old Qey, 1 timelock) |
| 9 | ConfigUpdated | params 105 |
| 10 | QeyStaged | pk_hash 32 |
| 11 | RotateRejected | pk_hash 32, attempts u64 |
| 12 | Swap | mint_in 32, spent u64, mint_out 32, got u64, value_usd u64 (0 for Qey path), via u8 (0 limit, 1 Qey) |
| 13 | TradeLimits | slippage_bps u16, daily_limit u64 |
| 14 | SwapApproved | mint_in 32, amount_in u64, mint_out 32, min_out u64 |
| 15 | AttestorSet | attestor 32 (subject = config) |

**Rejected attempts are durable.** A `withdraw` (or `rotate_qey`) signed by the owner wallet but with a missing/wrong/replayed Qey signature does **not** fail the transaction: the program records it — `vault.rejected += 1`, `config.drain_blocked += 1`, event 5/11 — and moves nothing. So "Drain attempts blocked" = `config.drain_blocked` (one account read, cannot be faked by the backend), and the per-vault alert ("Someone tried to open your vault") comes from the event or `vault.rejected`. Malformed input (wrong signature length, wrong accounts) is an ordinary error, not an attempt. Clients must check events, not just tx success.

Other on-chain counters: `config.registry_count` (Qeys registered), `config.sol_tvl`. Wallets protected / TVL in USD are computed by the indexer from vault accounts and their token accounts (`getProgramAccounts` on 1152-byte accounts).

## Errors (`custom program error: 0x..`)

0x51 BadQeySignature · 0x52 SwapSlippage · 0x73 TradeOff · 0x74 TradeLimit · 0x75 BadQuote · 0x76 BadRoute · 0x61 DepositsPaused · 0x62 TvlCapReached · 0x63 FeeTooHigh · 0x64 TimelockOutOfRange · 0x65 NotAdmin · 0x66 VaultNotActive · 0x67 VaultAlreadyActive · 0x68 RecoveryPending · 0x69 NoRecovery · 0x6a TimelockNotExpired · 0x6b ProofOfPossessionMissing · 0x6c BadTokenAccount · 0x6d BadFeeAccount · 0x6e InsufficientFunds · 0x6f WrongOwner · 0x70 KeyMismatch · 0x71 BadConfig · 0x72 NotUpgradeAuthority

## Accounts

| Account | Seeds | Size | Rent (mainnet, 06.12.2026) |
|---|---|---|---|
| Config | `["config"]` | 256 B | 0.0020 SOL (project, once) |
| Vault | `["vault", owner]` | 1152 B | 0.0065 SOL (user, once) |
| Pending key | `["pending", vault]` | 1096 B | refunded on rotate/close |
| Recovery request | `["recovery", vault]` | 160 B | refunded on execute/cancel |
| Swap approval | `["swap", vault]` | 120 B | refunded when used or closed |

Byte layouts: `program/src/state.rs`; decoders in the SDK.

## Measured (LiteSVM, same .so; devnet numbers in `program/devnet-run.json`)

| Operation | CU | Tx size |
|---|---|---|
| init_vault (pk 897 B) | 50 317 | 1175 B |
| confirm_qey (Falcon verify) | 183 395 | 944 B |
| deposit SOL + SPL + Token-2022, one ix | 7 821 | 599 B |
| withdraw SOL | 195 109 | 1019 B |
| withdraw SPL / Token-2022 | 187 012 / 201 625 | 1118 B |
| rotate_qey | 194 472 | 977 B |
| stage_qey | 50 196 | 1208 B |
| request / execute recovery (SOL) | 3 875 / 1 392 | 416 / 376 B |
| swap with signed quote (test pool, buy / sell) | 41 286 / 32 382 | 1082 B |
| approve_swap / swap after approval | 191 225 / 40 804 | 1090 / 793 B |
| set_trade_limits with Qey | ~198 000 | 921 B |

After 7/9 (our crate `opt-level="s"`, crypto crates still `opt-level=3`): Falcon ops +~5k CU (withdraw SOL 199 659, max 206 273 for Token-2022) — still under the 230k client limit. Saves 9.5 KB of rent.

Sizes include a SetComputeUnitLimit ix. Adding a priority-fee ix (+12 B) and the optional tier account (+32 B) still fits 1232 B everywhere. Client CU limit for Falcon ops: **230 000**. Falcon verify varies ±10k CU per signature (rejection sampling in hash-to-point).

## Mainnet deploy cost (rent 5080 lamports/byte, `solana rent`, 06.12.2026)

| Item | SOL |
|---|---|
| ProgramData, `--max-len 125660` (= ceil(1.25 × 100 528)) | 0.6386 (non-refundable while the program lives) |
| Program account | 0.00083 |
| Write-buffer tx fees (~95 tx) + priority | ~0.001–0.005 |
| Config account | 0.00204 |
| **Total non-refundable** | **≈ 0.64 SOL** (budget 1 SOL) |

Deploy wallet must hold **~1.15 SOL** at deploy time: the buffer temporarily holds another ~0.555 SOL that comes back right after the deploy. Upgrades within `max-len` cost only fees (buffer rent comes back). Recheck `solana rent` on deploy day. With `opt-level="s"` the .so is 80 736 B (−0.04 SOL) at +5–15k CU per op; kept `opt-level=3` for user CU.

## Internal security review

Trade (7/9) threats: stolen wallet key → only swaps that land in the vault, at the signed quote's price within the user's own limit, or nothing (tests: `program/tests/trade.test.mjs`, evil pool modes: output elsewhere, delegate, owner change, taking more, extra vault account in the route, forged/expired/tampered quote, other attestor, stranger, trade off). Withdrawals still need the Qey.

Threats considered and how they are closed (each has a test in `program/tests/vault.test.mjs` unless noted):

1. **Stolen wallet key / drainer signature** — withdraw needs a Falcon signature over (program, vault, op, mint, amount, recipient, nonce) checked by the program. Wallet-only tx → recorded rejection, no funds move.
2. **Qey without wallet** — owner must be a signer on withdraw/recovery/rotation.
3. **Replay** — nonce in the message, +1 on every accepted Qey op; rejections don't burn it. Domain separator + program id + vault in every message (no cross-vault / cross-program / cross-op reuse; a SOL signature is not a token signature).
4. **Signature substitution** — amount, recipient wallet, mint, op are all signed; wrong any → rejected.
5. **Foreign vault** — vault must be owned by the program, exact length + tag, `vault.owner == signer`; PDA canonical (`find_program_address`) at creation.
6. **Account type confusion** — each account type has a unique tag and length; token accounts are checked by owner program (Token / Token-2022), mint and authority.
7. **Fake token program / mint** — CPI only to the two token program IDs and the mint must be owned by that program; `TransferChecked` with decimals read from the mint.
8. **Admin abuse** — admin can only: set fee ≤ 1% (hard cap, also re-checked at use), fee wallet, tiers, pause deposits, TVL cap, timelock in [24 h, 14 d] (devnet build: [60 s, 14 d]), hand over admin (both signatures). No admin path touches vault lamports or vault token accounts; admin cannot cancel a user's recovery or rotate keys.
9. **Config front-running** — `init_config` only by the program upgrade authority (read from ProgramData).
10. **Pause used as a lock** — pause is checked only in `deposit`.
11. **Stolen wallet + timelock recovery** — attacker requests recovery/rotation → event 6 (alert) → owner cancels with the Qey; the Qey cancel can be paid by any wallet (works if the owner's wallet is drained of SOL). Owner can also simply withdraw everything with wallet + Qey before the timelock ends.
12. **Key swap during timelock rotation** — the request stores `sha256(new pk)`; executing with a different staged key → KeyMismatch. Rotation also requires proof-of-possession of the new key (no lock-out with a broken key).
13. **Rent griefing** — pre-funding a PDA address doesn't block creation (transfer + allocate + assign path).
14. **Rent drain** — SOL withdrawals cannot go below the vault's rent-exempt reserve.
15. **Closed-account reuse** — pending/recovery accounts are closed with lamports to the owner (checked against `vault.owner`), data length/owner zeroed.
16. **Arithmetic** — `overflow-checks = true` for our crate; fee math in u128.
17. **CPI depth / reentrancy** — only System and Token CPIs, no callbacks. Token-2022 mints with transfer hooks are not supported (CPI fails, funds stay).

Known limits / trust assumptions:
- **Upgrade authority can replace the program** — the main trust assumption in beta. Plan (BRIEF #11): separate project key at mainnet launch, then Squads multisig before dropping "beta".
- Lost phone **and** stolen seed at the same time: the attacker can run the timelock path and the owner can only cancel with the wallet (attacker can re-request) — inherent to "wallet + second factor or timelock".
- TVL cap is SOL-only on-chain (see above); USD caps and tier vault limits are off-chain.
- `config` is writable in deposit/withdraw (TVL counter, drain counter): all vaults serialize on it. Fine at MVP scale (~60 Falcon withdrawals per block); can be sharded later.
- No `close_vault` yet (vault rent 0.0065 SOL stays) — candidate for a later upgrade.
