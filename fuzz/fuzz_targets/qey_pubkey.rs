//! Qey public keys as the program parses them: `vault::prepare_key` (init_vault / stage_qey data) and the
//! prepared (NTT) form read back from account data (`Falcon512PreparedPubkey::try_from_slice` inside falcon_ok).
//! Invariants: never panics; a key other than the fixture key never verifies the fixture signature.
#![no_main]
use libfuzzer_sys::fuzz_target;
use qeys_vault::{util::falcon_ok, vault::prepare_key};

const PK: &[u8] = include_bytes!("../fixtures/qey_a.pk");
const MSG: &[u8] = include_bytes!("../fixtures/falcon_msg.bin");
const SIG: &[u8] = include_bytes!("../fixtures/falcon_sig.bin");

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else { return };
    match mode % 3 {
        // Raw wire key of any length.
        0 => {
            if let Ok((p, _)) = prepare_key(rest) {
                assert!(!falcon_ok(&p, MSG, SIG) || rest == PK, "foreign key verified the signature");
            }
        }
        // Fixture key XOR-patched (header byte, coefficients, trailing bits).
        1 => {
            let mut k = PK.to_vec();
            let n = k.len();
            for (i, b) in rest.iter().enumerate() {
                k[i % n] ^= b;
            }
            if let Ok((p, _)) = prepare_key(&k) {
                assert!(!falcon_ok(&p, MSG, SIG) || k == PK, "mutated key verified the signature");
            }
        }
        // Prepared key bytes straight from (corrupted) account data.
        _ => {
            let mut p = [0u8; 1024];
            for (i, b) in rest.iter().take(1024).enumerate() {
                p[i] = *b;
            }
            let ok = falcon_ok(&p, MSG, SIG);
            if ok {
                let (good, _) = prepare_key(PK).unwrap();
                assert_eq!(p, good, "corrupted prepared key verified the signature");
            }
        }
    }
});
