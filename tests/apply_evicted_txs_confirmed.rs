use bdk_wallet::test_utils::*;
use bdk_wallet::KeychainKind;
use bitcoin::{
    absolute, transaction, Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness,
};

#[test]
fn apply_evicted_txs_ignores_confirmed_txs() {
    let (mut wallet, confirmed_txid) = get_funded_wallet_wpkh();

    // Add an unconfirmed transaction paying to the wallet.
    let spk = wallet
        .peek_address(KeychainKind::External, 0)
        .address
        .script_pubkey();
    let unconfirmed_tx = Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::new(confirmed_txid, 5),
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(1_000),
            script_pubkey: spk,
        }],
    };
    let unconfirmed_txid = unconfirmed_tx.compute_txid();
    wallet.apply_unconfirmed_txs([(unconfirmed_tx, 100)]);

    // Discard anything staged so far.
    let _ = wallet.take_staged();

    wallet.apply_evicted_txs([(confirmed_txid, 200), (unconfirmed_txid, 200)]);

    let staged = wallet.take_staged().expect("eviction of unconfirmed tx must be staged");
    assert_eq!(
        staged.tx_graph.last_evicted.get(&unconfirmed_txid),
        Some(&200)
    );
    assert!(!staged.tx_graph.last_evicted.contains_key(&confirmed_txid));
}
