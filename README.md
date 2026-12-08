<p align="center">
  <a href="https://getqeys.com"><img src="docs/assets/banner.png" alt="Qeys Vault: wallet + Qey, two keys for every withdrawal" width="100%"></a>
</p>

<p align="center">
  <a href="https://solscan.io/account/Gj514mJKdqSgdP1QwC47r9gLtmKLhX8d63h8i2zN3vLy"><img alt="Solana mainnet" src="https://img.shields.io/badge/Solana-mainnet--beta-1a3380?logo=solana&logoColor=white&labelColor=0b1850"></a>
  <a href="https://verify.osec.io/status/Gj514mJKdqSgdP1QwC47r9gLtmKLhX8d63h8i2zN3vLy"><img alt="OtterSec verified build" src="https://img.shields.io/badge/OtterSec-verified%20build-5384e2?logo=checkmarx&logoColor=white&labelColor=0b1850"></a>
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-1a3380?labelColor=0b1850"></a>
  <img alt="Rust" src="https://img.shields.io/badge/Rust-sbpf%20v3-1a3380?logo=rust&logoColor=white&labelColor=0b1850">
  <a href="https://github.com/anza-xyz/pinocchio"><img alt="Pinocchio 0.11" src="https://img.shields.io/badge/pinocchio-0.11-1a3380?labelColor=0b1850"></a>
  <a href="tests/"><img alt="Tests: 115 passing (LiteSVM)" src="https://img.shields.io/badge/tests-115%20passing%20(LiteSVM)-5384e2?labelColor=0b1850"></a>
  <img alt="Status: beta" src="https://img.shields.io/badge/status-beta-9db8f2?labelColor=0b1850">
</p>

# Qeys Vault

A Solana vault program where **every withdrawal needs two keys**: your normal wallet **and** a Qey, a
**Falcon-512 (post-quantum)** key that lives on your phone. The program checks the Falcon signature itself, on-chain.
A stolen wallet key alone cannot move funds out.

If the Qey is lost, the owner can still withdraw through a **timelock** (48 h on mainnet), and anyone holding the Qey
can cancel a timelocked request that was not theirs. So a thief with only the wallet waits 48 hours and gets cancelled.

<p align="center"><img src="docs/assets/how-it-works.png" alt="How it works: wallet signs, Qey signs, program verifies both; alternative: timelock the owner can cancel" width="100%"></p>

```mermaid
%%{init: {'theme':'base','themeVariables':{'fontFamily':'Inter, sans-serif','primaryColor':'#dce6fb','primaryTextColor':'#0b1850','primaryBorderColor':'#5384e2','lineColor':'#1a3380','secondaryColor':'#f4f7fe','tertiaryColor':'#ffffff','actorBkg':'#dce6fb','actorBorder':'#5384e2','actorTextColor':'#0b1850','actorLineColor':'#9db8f2','signalColor':'#1a3380','signalTextColor':'#0b1850','noteBkgColor':'#f4f7fe','noteBorderColor':'#9db8f2','noteTextColor':'#0b1850','sequenceNumberColor':'#ffffff'}}}%%
sequenceDiagram
    actor U as Owner (wallet)
    participant P as Qey (phone, Falcon-512)
    participant V as Qeys Vault program
    U->>P: withdraw 1 SOL to X (vault nonce n)
    P-->>U: Falcon-512 signature over the 152 B message
    U->>V: withdraw(op, amount, sig) signed by the wallet
    V->>V: check wallet signer + Falcon signature + nonce, domain, program, vault
    V-->>U: funds released, nonce n+1
    Note over U,V: No Qey? request_recovery → 48 h timelock → execute_recovery<br/>(a Qey signature cancels it in the meantime)
```

## Program ID

| Cluster | Program ID | Explorer |
| --- | --- | --- |
| mainnet-beta | `Gj514mJKdqSgdP1QwC47r9gLtmKLhX8d63h8i2zN3vLy` | [Solscan](https://solscan.io/account/Gj514mJKdqSgdP1QwC47r9gLtmKLhX8d63h8i2zN3vLy) · [Explorer](https://explorer.solana.com/address/Gj514mJKdqSgdP1QwC47r9gLtmKLhX8d63h8i2zN3vLy) · [OtterSec](https://verify.osec.io/status/Gj514mJKdqSgdP1QwC47r9gLtmKLhX8d63h8i2zN3vLy) |
| devnet | `Gj514mJKdqSgdP1QwC47r9gLtmKLhX8d63h8i2zN3vLy` | [Solscan](https://solscan.io/account/Gj514mJKdqSgdP1QwC47r9gLtmKLhX8d63h8i2zN3vLy?cluster=devnet) · [Explorer](https://explorer.solana.com/address/Gj514mJKdqSgdP1QwC47r9gLtmKLhX8d63h8i2zN3vLy?cluster=devnet) · [OtterSec](https://verify-devnet.osec.io/status/Gj514mJKdqSgdP1QwC47r9gLtmKLhX8d63h8i2zN3vLy) |

The same id on both clusters; the signed message carries a cluster domain (`qeys:m1` mainnet, `qeys:v1` devnet), so a
devnet signature never works on mainnet.

## Verify it yourself

The mainnet program is built reproducibly with [solana-verify](https://github.com/Ellipsis-Labs/solana-verifiable-build)
from commit [`c1b7f0c2`](https://github.com/sipLinchik/qeys-vault/tree/c1b7f0c2e5e26bdfb9281a3650c59a90a9ad1673) (tag `v1.0.0`). Executable hash:

```
9694b0f0bbe4b1c57146b88c9872c683af16a60d6c85cab9c4cd55a01f535eba
```

One step (builds in docker from this repo and compares with the chain):

```bash
solana-verify verify-from-repo -u https://api.mainnet-beta.solana.com \
  --program-id Gj514mJKdqSgdP1QwC47r9gLtmKLhX8d63h8i2zN3vLy https://github.com/sipLinchik/qeys-vault \
  --commit-hash c1b7f0c2e5e26bdfb9281a3650c59a90a9ad1673 \
  --library-name qeys_vault --arch v3 --base-image solanafoundation/solana-verifiable-build:4.3.0 \
  --cargo-build-sbf-args="--tools-version v1.57"
```

Or by hand:

```bash
git checkout c1b7f0c2e5e26bdfb9281a3650c59a90a9ad1673
solana-verify build --arch v3 --library-name qeys_vault \
  --base-image solanafoundation/solana-verifiable-build:4.3.0 --cargo-build-sbf-args="--tools-version v1.57"
solana-verify get-executable-hash target/deploy/qeys_vault.so
solana-verify get-program-hash -u https://api.mainnet-beta.solana.com Gj514mJKdqSgdP1QwC47r9gLtmKLhX8d63h8i2zN3vLy
```

The two hashes must be equal. The devnet program is the same source built with `--features devnet`.

## Repository

```
src/            Rust program: Pinocchio 0.11, sbpf v3, Falcon-512 verify on-chain
vendor/         solana-shake: rolled-keccak patch (smaller .so)
sdk/            client SDK (web3.js v1): PDAs, instruction builders, signed messages, decoders (+ .d.ts)
tests/          LiteSVM tests against the built .so: every instruction, success and failure cases, adversarial pass
fuzz/           cargo-fuzz targets (falcon_verify, ix_process, qey_pubkey) + corpus
mock-dex/       tiny swap program the Qeys Trade tests route through
docs/PROGRAM.md spec: model, signed message, instructions, events, errors, accounts, internal security review
```

## Build and test

```bash
cargo build-sbf --arch v3 --tools-version v1.57   # Solana CLI >= 4.4
npm ci && npm test                                # LiteSVM, runs the .so from target/deploy
```

## SDK

```js
import { Connection, PublicKey, Transaction } from '@solana/web3.js';
import * as qv from 'qeys-vault/sdk'; // sdk/qeys-vault.mjs

const PID = new PublicKey('Gj514mJKdqSgdP1QwC47r9gLtmKLhX8d63h8i2zN3vLy');
qv.setCluster('mainnet-beta');

const [vault] = qv.vaultPda(PID, owner.publicKey);
const { nonce } = qv.decodeVault((await connection.getAccountInfo(vault)).data);
const { feeWallet } = qv.decodeConfig((await connection.getAccountInfo(qv.configPda(PID)[0])).data);

// on the phone: the Qey signs exactly what will happen
const qey = qv.qeyFromMnemonic(words);                       // 24 words -> Falcon-512 key pair
const msg = qv.msgs.withdrawSol(PID, vault, 1_000_000_000n, recipient, nonce);
const sig = qv.signQey(qey.secretKey, msg);

// in the wallet: one instruction, signed by the owner
const ix = qv.withdrawSol(PID, { owner: owner.publicKey, amount: 1_000_000_000n, recipient, feeWallet, sig });
await connection.sendTransaction(new Transaction().add(ix), [owner]);
```

Full instruction list, accounts and errors: [`docs/PROGRAM.md`](docs/PROGRAM.md).

## Security

- **Verified build** by OtterSec: [verify.osec.io](https://verify.osec.io/status/Gj514mJKdqSgdP1QwC47r9gLtmKLhX8d63h8i2zN3vLy).
- **Internal security review:** [`docs/PROGRAM.md`](docs/PROGRAM.md#internal-security-review).
- **Report vulnerabilities** privately: [`SECURITY.md`](SECURITY.md).
- **Who can update the program:** the upgrade authority is the Qeys project key
  `3TfMpv8iAZmWHWM1NRVtstWhXyatjDmK8gciucriMQFK` ([Solscan](https://solscan.io/account/Gj514mJKdqSgdP1QwC47r9gLtmKLhX8d63h8i2zN3vLy)).

## Links

[getqeys.com](https://getqeys.com) · [docs.getqeys.com](https://docs.getqeys.com) · X: [@getqeys](https://x.com/getqeys) · mirror: [git.getqeys.com/qeys-vault](https://git.getqeys.com/qeys-vault)

## License

[MIT](LICENSE)
