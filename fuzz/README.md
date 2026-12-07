# program/fuzz — fuzzing the Qeys Vault program

cargo-fuzz (libFuzzer) targets. Results and the last runs: `docs/SECURITY.md` §8 and §9 (Qeys monorepo). The LiteSVM-side adversarial fuzz (account substitution, signature mutations, cross-cluster replay, timelock races) is `tests/fuzz.test.mjs`.

| Target | What runs | Invariants (a broken one = panic = finding) |
|---|---|---|
| `falcon_verify` | `util::falcon_ok` + `vault::prepare_key`, the program's own source built for x86 (`host/`) | no panic; only the one known-good (key, message, signature) verifies: mutated / truncated / extended / zero-padding-patched signatures, signatures over another message, mutated messages never do |
| `qey_pubkey` | `vault::prepare_key` on raw and mutated 897 B wire keys; corrupted 1024 B prepared keys from account data | no panic; no other key verifies the fixture signature |
| `ix_process` | the compiled `target/deploy/qeys_vault.so` (sbpf v3, mainnet build) in the Mollusk SVM against a fixed world (config, 2 active vaults with SOL + tokens, a staged vault, a proven pending key, an open recovery request, a swap approval, token accounts, ProgramData, instructions sysvar); 1–4 instructions in a row, each from a well-formed template that the input mutates (tag, account slots, signer / writable flags, data bytes, length) or fully raw | the fuzzer holds **every wallet key** (Mollusk does not check signatures) but no Qey key: the program never panics or faults; vault value (lamports + token accounts with the vault as authority) never decreases; active vaults keep owner, key state, nonce, Registry number, Qey key; trade slippage / daily limit never go up; the staged vault never activates; Registry counter never moves; no pending key becomes proven; no swap approval appears or changes; recovery requests are never shortened and new ones wait ≥ the compiled minimum timelock; config changes only with the admin's signature, fee ≤ 1 %, timelock inside its bounds |

Fixtures (`fixtures/`) come from `node fuzz/gen-fixtures.mjs` (Qey keys from fixed seeds, a valid signature, a valid
signature over another message). `corpus/<target>/` is committed (minimised with `cargo fuzz cmin`).

## Run

```bash
rustup toolchain install nightly --profile minimal && cargo install cargo-fuzz
cd program && cargo build-sbf --arch v3          # ix_process needs target/deploy/qeys_vault.so
cd fuzz
./run.sh falcon_verify 1800                      # 30 min, exits 1 if artifacts/<target>/ has a finding
JOBS=6 ./run.sh ix_process 1800                  # parallel workers (libFuzzer -fork)
cargo +nightly fuzz run -O -s none ix_process artifacts/ix_process/<crash-file>   # replay a finding
QEYS_FUZZ_DEBUG=1 ./target/x86_64-unknown-linux-gnu/release/ix_process corpus/ix_process/seed_tag07   # see each ix result
```

Long runs: start them detached with a persistent `TMPDIR` (libFuzzer `-fork` keeps its work dir there; a cleaned temp dir kills the run).

`-s none`: no sanitizer (the code under test is safe Rust / an SBF VM; ASan adds nothing but slowness). Any C/C++
compiler works for libFuzzer itself; on the agent box it is zig (`~/.local/zigcc/env.sh` sets CC/CXX/AR).
`QEYS_SO=<path>` fuzzes another build (e.g. the verified-build `.so`).
