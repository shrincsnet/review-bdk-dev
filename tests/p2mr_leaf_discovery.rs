//! Tests that the P2MR signers only act on inputs which spend a P2MR output committing to a leaf
//! of the signer, and do not spend state otherwise.

use bdk_wallet::bitcoin::psbt::raw::ProprietaryKey;
use bdk_wallet::bitcoin::{Amount, FeeRate, Psbt, ScriptBuf, Witness};
use bdk_wallet::p2mr::{self, p521};
use bdk_wallet::shrincs::{self, MemoryStateStore, ShrincsSigner, StateStore, Structure};
use bdk_wallet::test_utils::*;
use bdk_wallet::Wallet;

fn seed(tag: u8) -> [u8; 48] {
    core::array::from_fn(|i| (i as u8).wrapping_mul(17) ^ tag)
}

fn recipient() -> ScriptBuf {
    ScriptBuf::from_hex("0014c692ecf13534982a9a2834565cbd37add8027140").unwrap()
}

fn shrincs_signer(tag: u8) -> ShrincsSigner {
    ShrincsSigner::generate(
        &seed(tag),
        Structure::unbalanced(8),
        MemoryStateStore::new(),
    )
    .unwrap()
}

fn build(wallet: &mut Wallet) -> Psbt {
    let mut builder = wallet.build_tx();
    builder
        .add_recipient(recipient(), Amount::from_sat(20_000))
        .fee_rate(FeeRate::from_sat_per_vb(5).unwrap());
    builder.finish().unwrap()
}

fn assert_unused(signer: &ShrincsSigner) {
    assert_eq!(
        signer
            .store()
            .unwrap()
            .state(&signer.public_key())
            .unwrap(),
        Some(shrincs::KeyState::Next(0))
    );
}

fn is_leaf_entry(key: &ProprietaryKey) -> bool {
    key.prefix == p2mr::PSBT_P2MR_PREFIX && key.subtype == p2mr::PSBT_P2MR_LEAF_SCRIPT_SUBTYPE
}

#[test]
fn forged_marker_on_a_non_p2mr_input_is_ignored() {
    let mut signer = shrincs_signer(40);
    let p521_key = p521::SecretKey::from_seed(b"forged marker");
    let descriptor = p2mr::pqc_and_ecc_descriptor(&signer.public_key(), &p521_key.public_key());
    let (mut wallet, _) = get_funded_wallet_single(&descriptor);
    let psbt = build(&mut wallet);

    // The leaf entries stay, but the input has no previous output to check them against.
    let mut missing = psbt.clone();
    missing.inputs[0].witness_utxo = None;
    missing.inputs[0].non_witness_utxo = None;
    assert!(p2mr::sign_p521(&mut missing, &p521_key, None, &[0; 32])
        .unwrap()
        .is_empty());
    assert!(p2mr::sign_pqc(&mut missing, &mut signer, None, None)
        .unwrap()
        .is_empty());

    // The leaf entries stay, but the input spends an output which is not P2MR.
    let mut other = psbt.clone();
    other.inputs[0].non_witness_utxo = None;
    other.inputs[0].witness_utxo.as_mut().unwrap().script_pubkey = recipient();
    assert!(p2mr::sign_p521(&mut other, &p521_key, None, &[0; 32])
        .unwrap()
        .is_empty());
    assert!(p2mr::sign_pqc(&mut other, &mut signer, None, None)
        .unwrap()
        .is_empty());
    assert_unused(&signer);
}

#[test]
fn leaf_entry_which_commits_to_nothing_is_ignored() {
    let mut signer = shrincs_signer(41);
    let p521_key = p521::SecretKey::from_seed(b"uncommitted leaf");
    let descriptor = p2mr::pqc_and_ecc_descriptor(&signer.public_key(), &p521_key.public_key());
    let (mut wallet, _) = get_funded_wallet_single(&descriptor);
    let mut psbt = build(&mut wallet);

    // Keep only forged copies of the leaf entries: the control block no longer proves the leaf.
    let forged: Vec<_> = psbt.inputs[0]
        .proprietary
        .iter()
        .filter(|(key, _)| is_leaf_entry(key))
        .map(|(key, script)| {
            let mut key = key.clone();
            *key.key.last_mut().unwrap() ^= 1;
            (key, script.clone())
        })
        .collect();
    assert!(!forged.is_empty());
    psbt.inputs[0].proprietary.clear();
    psbt.inputs[0].proprietary.extend(forged);
    let before = psbt.clone();

    assert!(p2mr::sign_pqc(&mut psbt, &mut signer, None, None)
        .unwrap()
        .is_empty());
    assert!(p2mr::sign_p521(&mut psbt, &p521_key, None, &[0; 32])
        .unwrap()
        .is_empty());
    assert_eq!(psbt, before);
    assert_unused(&signer);
}

#[test]
fn finalized_input_with_leftover_leaves_is_not_signed() {
    let mut signer = shrincs_signer(42);
    let p521_key = p521::SecretKey::from_seed(b"finalized leftovers");
    let descriptor = p2mr::pqc_and_ecc_descriptor(&signer.public_key(), &p521_key.public_key());
    let (mut wallet, _) = get_funded_wallet_single(&descriptor);
    let mut psbt = build(&mut wallet);
    psbt.inputs[0].final_script_witness = Some(Witness::from_slice(&[vec![1u8]]));
    let before = psbt.clone();

    assert!(p2mr::sign_pqc(&mut psbt, &mut signer, None, None)
        .unwrap()
        .is_empty());
    assert!(p2mr::sign_p521(&mut psbt, &p521_key, None, &[0; 32])
        .unwrap()
        .is_empty());
    assert_eq!(psbt, before);
    assert_unused(&signer);
}
