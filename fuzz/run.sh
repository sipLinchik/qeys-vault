#!/usr/bin/env bash
# Runs one fuzz target for N seconds (default 1800 = 30 min) on its committed corpus, then minimises the corpus.
#   ./run.sh falcon_verify 1800        targets: falcon_verify | qey_pubkey | ix_process
#   JOBS=4 ./run.sh ix_process 1800     parallel workers (libFuzzer -fork)
# Needs: nightly Rust + cargo-fuzz (`cargo install cargo-fuzz`), a C/C++ compiler; ix_process also needs the
# built program (`cargo build-sbf --arch v3` in program/ -> target/deploy/qeys_vault.so).
# Findings (a crash or a broken invariant = panic) land in artifacts/<target>/ and make this script exit non-zero.
set -euo pipefail
cd "$(dirname "$0")"
t=${1:?target}; secs=${2:-1800}; jobs=${JOBS:-1}
mkdir -p "corpus/$t" "artifacts/$t" logs
fork=(); [ "$jobs" -gt 1 ] && fork=(-fork="$jobs" -ignore_crashes=0)
start=$(date +%s)
set +e
cargo +nightly fuzz run -O -s none "$t" "corpus/$t" -- -max_total_time="$secs" -max_len=4096 -timeout=10 \
  -print_final_stats=1 "${fork[@]}" > "logs/$t.log" 2>&1
status=$?
set -e
elapsed=$(( $(date +%s) - start ))
grep -E "stat::number_of_executed_units|Done [0-9]+ runs|DONE|panicked|crash-" "logs/$t.log" | tail -3 || true
ls "artifacts/$t" | grep -q . && { echo "FINDINGS in artifacts/$t"; exit 1; }
cargo +nightly fuzz cmin -O -s none "$t" "corpus/$t" >/dev/null 2>&1 || true
[ "$status" -eq 0 ] && [ "$elapsed" -ge "$secs" ] || { echo "$t: ABORTED after ${elapsed}s (exit $status), see logs/$t.log"; exit 1; }
echo "$t: ${elapsed}s, exit $status, corpus $(ls "corpus/$t" | wc -l) files, no findings"
exit "$status"
