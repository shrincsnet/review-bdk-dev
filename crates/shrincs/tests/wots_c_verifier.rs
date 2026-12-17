//! Verifier-only checks for WOTS+C: a signature whose grinding counter does not give the
//! constant sum must be rejected, even though the chain nodes are otherwise untouched.

use bdk_shrincs::internals::*;

#[test]
fn verifier_rejects_counters_without_the_constant_sum() {
    let pk_seed = [7u8; 16];
    let sk_seed = [3u8; 16];
    let h = Hasher::new(&pk_seed);
    let mut wrong_counters_tested = 0;
    let mut cases = 0;
    for tag in 0..5u8 {
        let digest = [tag.wrapping_mul(37).wrapping_add(1); 32];
        let (height, index) = (200u8.wrapping_add(tag), u64::from(tag));
        let mut sig = Vec::new();
        wots_c_sign(&h, &digest, &sk_seed, height, index, false, 0, &mut sig).unwrap();
        assert_eq!(sig.len(), WOTS_C_SIGNATURE_SIZE);
        let pk = wots_c_pubkey_gen(&h, &sk_seed, height, index, false, 0);
        assert_eq!(
            wots_c_pubkey_from_sig(&h, &sig, &digest, height, index),
            Some(pk)
        );
        // Signing uses the lowest valid counter, so every smaller counter has a sum other
        // than the constant one.
        let valid = u16::from_be_bytes([sig[0], sig[1]]);
        for counter in 0..valid.min(64) {
            let mut bad = sig.clone();
            bad[..2].copy_from_slice(&counter.to_be_bytes());
            assert_eq!(
                wots_c_pubkey_from_sig(&h, &bad, &digest, height, index),
                None,
                "counter {counter} (valid counter {valid}) accepted"
            );
            wrong_counters_tested += 1;
        }
        cases += 1;
    }
    assert_eq!(cases, 5);
    assert!(wrong_counters_tested > 0);
}
