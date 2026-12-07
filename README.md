# Qeys Vault (Solana program)

On-chain vault: a withdrawal needs the owner wallet **plus** a Falcon-512 (post-quantum) Qey signature, checked
in the program, or a timelock the owner can cancel. Beta, not externally audited. Spec, events, accounts and the
internal security review: [`docs/PROGRAM.md`](docs/PROGRAM.md).

- Program ID (mainnet-beta and devnet): `Gj514mJKdqSgdP1QwC47r9gLtmKLhX8d63h8i2zN3vLy`
- `src/`: Rust, Pinocchio 0.11, sbpf v3. `vendor/solana-shake`: rolled-keccak patch (smaller `.so`).
- `sdk/qeys-vault.mjs`: client SDK (web3.js v1): PDAs, instruction builders, signed messages, decoders.
- `tests/`: LiteSVM tests against the built `.so` (every instruction, success and failure cases).

## Build and test

```bash
cargo build-sbf --arch v3 --tools-version v1.57   # Solana CLI >= 4.4
npm ci && npm test
```

## Verify the deployed program

The mainnet program is built reproducibly with [solana-verify](https://github.com/Ellipsis-Labs/solana-verifiable-build):

```bash
solana-verify build --arch v3 --library-name qeys_vault \
  --base-image solanafoundation/solana-verifiable-build:4.3.0 --cargo-build-sbf-args="--tools-version v1.57"
solana-verify get-executable-hash target/deploy/qeys_vault.so
solana-verify get-program-hash -u https://api.mainnet-beta.solana.com Gj514mJKdqSgdP1QwC47r9gLtmKLhX8d63h8i2zN3vLy
```

The two hashes must be equal. Or in one step:

```bash
solana-verify verify-from-repo -u https://api.mainnet-beta.solana.com \
  --program-id Gj514mJKdqSgdP1QwC47r9gLtmKLhX8d63h8i2zN3vLy https://git.getqeys.com/qeys-vault \
  --library-name qeys_vault --arch v3 --base-image solanafoundation/solana-verifiable-build:4.3.0 \
  --cargo-build-sbf-args="--tools-version v1.57"
```

## Who can upgrade it

During the beta the upgrade authority is a separate Qeys project key. Before "beta" is dropped it moves to a Squads
multisig (at least 2 of 3 signers) with a time lock on upgrades. Current holder: Solscan, or the Honest note on
https://getqeys.com/honest.

## License

MIT
