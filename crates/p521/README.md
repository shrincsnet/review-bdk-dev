# bdk_p521

BIP 340 style Schnorr signatures over the NIST curve **P-521** (secp521r1).

This is the signature scheme of the ECC leaf version, and of the P-521 half of hybrid keys, of
the Pay-to-Merkle-Root prototype of
[shrincsnet/bitcoin-dev](https://github.com/shrincsnet/bitcoin-dev/blob/26-12-08-p2mr-shrincs-p521/doc/p2mr-pqc.md).
It is BIP 340 with these changes:

* a public key is the 66-byte big-endian X coordinate of a point with an even Y coordinate;
* tagged hashes use SHA-512: `hash_tag(x) = SHA512(SHA512(tag) || SHA512(tag) || x)`;
* the challenge is `int(hash_"P521Schnorr/challenge"(r || P || m))`, which needs no reduction
  because the order of the curve is above `2^512`;
* a signature is `r || s`, 132 bytes, and messages can have any length;
* when signing, the XOR of the secret key with the auxiliary hash is dropped, since a 66-byte key
  and a 64-byte hash cannot be combined bytewise. Instead
  `t = hash_"P521Schnorr/aux"(d || aux)` hashes the key and the auxiliary randomness together, and
  two more hashes, `hash_"P521Schnorr/nonce"(0x00 || t || P || m)` and the same with `0x01`, give
  1024 bits that are reduced modulo the curve order to form the nonce. The test
  `sign_matches_the_reference_signer` in `tests/vectors.rs` (the first vector of `vectors.json`)
  allows an exact comparison.

```rust
use bdk_p521::SecretKey;

let secret_key = SecretKey::from_seed(&[7u8; 32]);
let public_key = secret_key.public_key();
// 32 fresh random bytes harden the signature; zeros make it deterministic.
let signature = secret_key.sign(b"message", &[0u8; 32]);
assert!(public_key.verify(b"message", &signature));
```

Verification is checked against the 64 test vectors of the node, which its independent Python
implementation generated, and signing gives the same bytes as that implementation.

**Experimental.** No standard defines this scheme and nobody has reviewed this crate. The curve
arithmetic is that of the [`p521`](https://crates.io/crates/p521) crate. Secret keys are not
zeroized. Do not use it for anything of value.
