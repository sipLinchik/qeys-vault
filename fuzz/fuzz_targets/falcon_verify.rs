//! Falcon-512 verify exactly as the program calls it (`util::falcon_ok`, prepared key from `vault::prepare_key`).
//! Input: [mode u8][bytes..]. Invariants: never panics; never accepts anything except the one known-good
//! (key, message, signature) triple — a mutated signature, a mutated message, a truncated / padded signature.
#![no_main]
use libfuzzer_sys::fuzz_target;
use qeys_vault::{util::falcon_ok, vault::prepare_key};
use std::sync::LazyLock;

const PK: &[u8] = include_bytes!("../fixtures/qey_a.pk");
const MSG: &[u8] = include_bytes!("../fixtures/falcon_msg.bin");
const SIG: &[u8] = include_bytes!("../fixtures/falcon_sig.bin");
const SIG_WRONG: &[u8] = include_bytes!("../fixtures/sig_wrong_msg.bin");

static PREPARED: LazyLock<[u8; 1024]> = LazyLock::new(|| {
    let (p, _) = prepare_key(PK).expect("fixture key");
    assert!(falcon_ok(&p, MSG, SIG), "fixture signature must verify");
    assert!(!falcon_ok(&p, MSG, SIG_WRONG), "wrong-message signature must not verify");
    p
});

fn xor(dst: &mut [u8], src: &[u8]) {
    let n = dst.len();
    for (i, b) in src.iter().enumerate() {
        dst[i % n] ^= b;
    }
}

fuzz_target!(|data: &[u8]| {
    let pk = &*PREPARED;
    let Some((&mode, rest)) = data.split_first() else { return };
    match mode % 5 {
        // Raw signature bytes of any length (the program passes the instruction tail as is).
        0 => assert!(!falcon_ok(pk, MSG, rest) || rest == SIG, "accepted a foreign signature"),
        // Known-good signature XOR-patched by the input (bit flips anywhere, incl. salt and padding).
        1 => {
            let mut s = SIG.to_vec();
            xor(s.as_mut_slice(), rest);
            assert!(!falcon_ok(pk, MSG, &s) || s == SIG, "accepted a mutated signature");
        }
        // Valid signature over another message, patched: still never verifies for MSG.
        2 => {
            let mut s = SIG_WRONG.to_vec();
            xor(s.as_mut_slice(), rest);
            assert!(!falcon_ok(pk, MSG, &s), "accepted a signature over another message");
        }
        // Message mutated (any length): the good signature only covers MSG.
        3 => {
            let mut m = MSG.to_vec();
            xor(m.as_mut_slice(), rest);
            if rest.len() > MSG.len() {
                m.extend_from_slice(&rest[MSG.len()..]);
            }
            assert!(!falcon_ok(pk, &m, SIG) || m == MSG, "signature accepted for another message");
        }
        // Truncated / extended signature.
        _ => {
            let n = rest.first().copied().unwrap_or(0) as usize * 3;
            let mut s = SIG[..SIG.len().saturating_sub(n % SIG.len())].to_vec();
            s.extend_from_slice(rest.get(1..).unwrap_or(&[]));
            assert!(!falcon_ok(pk, MSG, &s) || s == SIG, "accepted a truncated/extended signature");
        }
    }
});
