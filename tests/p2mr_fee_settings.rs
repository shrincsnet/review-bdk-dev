//! Fee tests for the two P2MR fee settings of the transaction builder: the ECC-leaf hint and the
//! assumed SHRINCS signature size.

use bdk_wallet::bitcoin::absolute::LockTime;
use bdk_wallet::bitcoin::hashes::Hash as _;
use bdk_wallet::bitcoin::transaction::Version;
use bdk_wallet::bitcoin::{
    Amount, FeeRate, Network, OutPoint, ScriptBuf, Transaction, TxIn, TxOut, Txid,
};
use bdk_wallet::p2mr::{self, p521};
use bdk_wallet::shrincs::{MemoryStateStore, ShrincsSigner, Structure};
use bdk_wallet::test_utils::*;
use bdk_wallet::{KeychainKind, Wallet};

type TxBuilder<'a> =
    bdk_wallet::TxBuilder<'a, bdk_wallet::coin_selection::DefaultCoinSelectionAlgorithm>;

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

/// Pay 50_000 sat to the next address of a keychain, and return the new output.
fn fund(wallet: &mut Wallet, keychain: KeychainKind, tag: u8) -> OutPoint {
    let script_pubkey = wallet.reveal_next_address(keychain).script_pubkey();
    let tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::new(Txid::from_byte_array([tag; 32]), 0),
            ..Default::default()
        }],
        output: vec![TxOut {
            value: Amount::from_sat(50_000),
            script_pubkey,
        }],
    };
    let txid = tx.compute_txid();
    wallet.apply_unconfirmed_txs([(tx, 100)]);
    OutPoint::new(txid, 0)
}

/// The fee of a transaction that spends exactly `outpoints` into a single output. `before` runs
/// on the builder before the coins are added, and `after` once they are added.
fn fee_of(
    wallet: &mut Wallet,
    outpoints: &[OutPoint],
    before: impl FnOnce(&mut TxBuilder),
    after: impl FnOnce(&mut TxBuilder),
) -> Amount {
    let mut builder = wallet.build_tx();
    builder
        .drain_to(recipient())
        .fee_rate(FeeRate::from_sat_per_vb(5).unwrap())
        .manually_selected_only();
    before(&mut builder);
    for outpoint in outpoints {
        builder.add_utxo(*outpoint).unwrap();
    }
    after(&mut builder);
    builder.finish().unwrap().fee().unwrap()
}

#[test]
fn ecc_hint_gives_the_same_fee_before_and_after_add_utxo() {
    let signer = shrincs_signer(40);
    let p521_key = p521::SecretKey::from_seed(b"fee hint order");
    let descriptor = p2mr::pqc_and_ecc_descriptor(&signer.public_key(), &p521_key.public_key());
    let (mut wallet, _) = get_funded_wallet_single(&descriptor);
    let outpoint = wallet.list_unspent().next().unwrap().outpoint;

    let hint_first = fee_of(
        &mut wallet,
        &[outpoint],
        |builder| {
            builder.p2mr_ecc_spend();
        },
        |_| {},
    );
    let hint_last = fee_of(
        &mut wallet,
        &[outpoint],
        |_| {},
        |builder| {
            builder.p2mr_ecc_spend();
        },
    );
    let no_hint = fee_of(&mut wallet, &[outpoint], |_| {}, |_| {});

    assert_eq!(hint_first, hint_last);
    assert!(hint_first < no_hint, "{hint_first} vs {no_hint}");
    assert!(hint_last < no_hint, "{hint_last} vs {no_hint}");
}

#[test]
fn both_fee_settings_apply_on_one_builder() {
    let mut signer_a = shrincs_signer(41);
    let p521_key = p521::SecretKey::from_seed(b"fee settings both");
    let external = p2mr::pqc_and_ecc_descriptor(&signer_a.public_key(), &p521_key.public_key());
    // The internal keychain has no ECC leaf.
    let internal = format!(
        "mr({{pk_mr(shrincs({})),pk_mr(shrincs({}))}})",
        shrincs_signer(42).public_key(),
        shrincs_signer(43).public_key()
    );
    let mut wallet = Wallet::create(external, internal)
        .network(Network::Regtest)
        .create_wallet_no_persist()
        .unwrap();
    let outpoints = [
        fund(&mut wallet, KeychainKind::External, 1),
        fund(&mut wallet, KeychainKind::Internal, 2),
    ];
    let size = signer_a.max_next_signature_size(1).unwrap();

    let none = fee_of(&mut wallet, &outpoints, |_| {}, |_| {});
    let ecc_only = fee_of(
        &mut wallet,
        &outpoints,
        |_| {},
        |builder| {
            builder.p2mr_ecc_spend();
        },
    );
    let size_only = fee_of(
        &mut wallet,
        &outpoints,
        |_| {},
        |builder| {
            builder.shrincs_signature_size(size);
        },
    );
    let ecc_then_size = fee_of(
        &mut wallet,
        &outpoints,
        |_| {},
        |builder| {
            builder.p2mr_ecc_spend();
            builder.shrincs_signature_size(size);
        },
    );
    let size_then_ecc = fee_of(
        &mut wallet,
        &outpoints,
        |_| {},
        |builder| {
            builder.shrincs_signature_size(size);
            builder.p2mr_ecc_spend();
        },
    );
    let both_before_coins = fee_of(
        &mut wallet,
        &outpoints,
        |builder| {
            builder.p2mr_ecc_spend();
            builder.shrincs_signature_size(size);
        },
        |_| {},
    );

    // Each setting alone lowers the fee.
    assert!(ecc_only < none, "{ecc_only} vs {none}");
    assert!(size_only < none, "{size_only} vs {none}");
    // The order of the two settings does not matter, nor does setting them before the coins.
    assert_eq!(ecc_then_size, size_then_ecc);
    assert_eq!(ecc_then_size, both_before_coins);
    // Neither setting is lost when both are set.
    assert!(ecc_then_size < ecc_only, "{ecc_then_size} vs {ecc_only}");
    assert_ne!(ecc_then_size, size_only);
}
