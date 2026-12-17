use core::str::FromStr;

use bdk_wallet::{KeychainKind, Wallet};
use bitcoin::{
    Amount, Network, OutPoint, ScriptBuf, TxOut, Txid, Weight, psbt, script::Builder,
};

const DESC: &str = "wpkh(tprv8ZgxMBicQKsPdy6LMhUtFHAgpocR8GC6QmwMSFpZs7h6Eziw3SpThFfczTDh5rW2krkqffa11UpX3XkeTTB2FvzZKWXqPY54Y6Rq4AQ5R8L/84'/1'/0'/0/*)";

/// Build a P2MR (witness version 2, 32-byte program) script pubkey.
fn p2mr_script() -> ScriptBuf {
    let mut bytes = alloc_vec();
    bytes.push(0x52);
    bytes.push(0x20);
    bytes.extend_from_slice(&[0x07; 32]);
    ScriptBuf::from_bytes(bytes)
}

fn alloc_vec() -> Vec<u8> {
    let _ = Builder::new();
    Vec::new()
}

#[test]
fn foreign_p2mr_utxo_without_non_witness_utxo_is_accepted() {
    let mut wallet = Wallet::create_single(DESC)
        .network(Network::Testnet)
        .create_wallet_no_persist()
        .expect("wallet");
    let recipient = wallet.peek_address(KeychainKind::External, 0).script_pubkey();

    let outpoint = OutPoint::new(
        Txid::from_str(&"11".repeat(32)).expect("valid txid"),
        0,
    );
    let psbt_input = psbt::Input {
        witness_utxo: Some(TxOut {
            value: Amount::from_sat(100_000),
            script_pubkey: p2mr_script(),
        }),
        ..Default::default()
    };

    let mut builder = wallet.build_tx();
    builder
        .add_foreign_utxo(outpoint, psbt_input, Weight::from_wu(300))
        .expect("foreign utxo added")
        .manually_selected_only()
        .add_recipient(recipient, Amount::from_sat(50_000));
    let psbt = builder
        .finish()
        .expect("foreign P2MR utxo should not require non_witness_utxo");

    assert!(psbt.unsigned_tx.input.iter().any(|i| i.previous_output == outpoint));
}
