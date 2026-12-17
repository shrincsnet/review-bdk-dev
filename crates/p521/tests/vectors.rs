//! The test vectors of the node (`src/test/data/p521_schnorr_vectors.json` of
//! <https://github.com/shrincsnet/bitcoin-dev>, branch `26-12-08-p2mr-shrincs-p521`), which its
//! independent Python implementation generated.

use std::collections::HashSet;

use bdk_p521::{verify, PublicKey, SecretKey, SIGNATURE_SIZE};
use sha2::{Digest as _, Sha512};

// The challenge hash of the scheme: SHA512(SHA512(tag) || SHA512(tag) || r || P || m).
fn challenge(r: &[u8], pubkey: &[u8], msg: &[u8]) -> [u8; 64] {
    let tag = Sha512::digest(b"P521Schnorr/challenge");
    let mut engine = Sha512::new();
    engine.update(tag);
    engine.update(tag);
    engine.update(r);
    engine.update(pubkey);
    engine.update(msg);
    engine.finalize().into()
}

// The 66 big-endian bytes of n - k for the curve order n and k in 1..=8.
fn n_minus(k: u8) -> Vec<u8> {
    hex(&format!(
        "01{}fa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e913864{:02x}",
        "ff".repeat(32),
        9 - k
    ))
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn node_vectors() {
    let vectors: serde_json::Value =
        serde_json::from_str(include_str!("vectors.json")).expect("valid JSON");
    let vectors = vectors.as_array().unwrap();
    assert_eq!(vectors.len(), 64);
    let mut valid = 0;
    let mut seen = HashSet::new();
    for vector in vectors {
        let pubkey = hex(vector["pubkey"].as_str().unwrap());
        let msg = hex(vector["msg"].as_str().unwrap());
        let sig = hex(vector["sig"].as_str().unwrap());
        assert!(
            seen.insert((pubkey.clone(), msg.clone(), sig.clone())),
            "duplicate vector: {}",
            vector["comment"]
        );
        let expected = vector["valid"].as_bool().unwrap();
        assert_eq!(
            verify(&pubkey, &sig, &msg),
            expected,
            "{}",
            vector["comment"]
        );
        valid += expected as usize;
    }
    assert!(valid > 0 && valid < vectors.len());
}

#[test]
fn sign_matches_the_reference_signer() {
    // These vectors are signatures of the reference signer, with auxiliary randomness of 32 zero
    // bytes. Rows 4 and 5 use secret keys n-1 and n-2, whose points have an odd Y coordinate, so
    // signing negates the key before it is hashed.
    let vectors: serde_json::Value = serde_json::from_str(include_str!("vectors.json")).unwrap();
    let mut one = [0u8; 66];
    one[65] = 1;
    let cases = [
        (0usize, "secret key 1, 32-byte message", one.to_vec()),
        (4, "secret key n-1, 32-byte message", n_minus(1)),
        (5, "secret key n-2, 32-byte message", n_minus(2)),
    ];
    for (row, comment, seckey) in cases {
        let vector = &vectors[row];
        assert_eq!(vector["comment"], comment);
        let seckey = SecretKey::from_slice(&seckey).unwrap();
        assert_eq!(
            seckey.public_key().to_string(),
            vector["pubkey"].as_str().unwrap()
        );
        let sig = seckey.sign(&hex(vector["msg"].as_str().unwrap()), &[0; 32]);
        assert_eq!(sig.to_vec(), hex(vector["sig"].as_str().unwrap()), "{comment}");
    }
    // A key and its negation have the same x-only public key and sign identically.
    let key_one = SecretKey::from_slice(&one).unwrap();
    let key_n_minus_one = SecretKey::from_slice(&n_minus(1)).unwrap();
    assert_eq!(key_one.public_key(), key_n_minus_one.public_key());
    let msg = b"negated key";
    assert_eq!(key_one.sign(msg, &[0; 32]), key_n_minus_one.sign(msg, &[0; 32]));
}

#[test]
fn rejects_infinity_nonce_point() {
    // With r = 0 and s = e under the generator key, R = s*G - e*P is the point at infinity.
    let mut one = [0u8; 66];
    one[65] = 1;
    let pubkey = SecretKey::from_slice(&one).unwrap().public_key();
    let r = [0u8; 66];
    let msgs: [Vec<u8>; 3] = [vec![], b"abc".to_vec(), vec![0x42; 200]];
    for msg in &msgs {
        let e = challenge(&r, pubkey.as_bytes(), msg);
        let mut sig = [0u8; SIGNATURE_SIZE];
        sig[66 + 2..].copy_from_slice(&e);
        assert!(!pubkey.verify(msg, &sig));
        assert!(!verify(pubkey.as_bytes(), &sig, msg));
    }
}

#[test]
fn sign_and_verify() {
    for i in 0..20u8 {
        let seckey = SecretKey::from_seed(&[i; 32]);
        let pubkey = seckey.public_key();
        assert_eq!(PublicKey::from_slice(pubkey.as_bytes()).unwrap(), pubkey);
        assert_eq!(
            SecretKey::from_slice(&seckey.to_bytes())
                .unwrap()
                .public_key(),
            pubkey
        );
        for len in [0usize, 1, 32, 164, 1000] {
            let msg = vec![i ^ 0x5a; len];
            let sig = seckey.sign(&msg, &[i; 32]);
            assert_eq!(sig.len(), SIGNATURE_SIZE);
            assert!(pubkey.verify(&msg, &sig));
            // Another message, key or signature does not verify.
            let mut other = msg.clone();
            other.push(0);
            assert!(!pubkey.verify(&other, &sig));
            assert!(!SecretKey::from_seed(&[i + 100; 32])
                .public_key()
                .verify(&msg, &sig));
            for pos in [0, 65, 66, 131] {
                let mut bad = sig;
                bad[pos] ^= 1;
                assert!(!pubkey.verify(&msg, &bad));
            }
            assert!(!pubkey.verify(&msg, &sig[..131]));
        }
        // Auxiliary randomness changes the signature, not its validity.
        assert_ne!(seckey.sign(b"m", &[0; 32]), seckey.sign(b"m", &[1; 32]));
    }
}

#[test]
fn invalid_keys() {
    assert!(SecretKey::from_slice(&[0; 66]).is_err());
    assert!(SecretKey::from_slice(&[0xff; 66]).is_err());
    assert!(SecretKey::from_slice(&[1; 65]).is_err());
    assert!(PublicKey::from_slice(&[0xff; 66]).is_err());
    assert!(PublicKey::from_slice(&[1; 65]).is_err());
    // The field prime p = 2^521 - 1 must not be reduced to X = 0.
    let mut p = [0xffu8; 66];
    p[0] = 1;
    assert!(PublicKey::from_slice(&p).is_err());
    // About half of all X coordinates are on the curve.
    let on_curve = (0..200u8)
        .filter(|i| {
            let mut x = [0u8; 66];
            x[65] = *i;
            x[10] = i.wrapping_mul(7);
            PublicKey::from_slice(&x).is_ok()
        })
        .count();
    assert!((60..140).contains(&on_curve), "{on_curve}");
}
