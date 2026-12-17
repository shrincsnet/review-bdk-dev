use bdk_wallet::bitcoin::Network;
use bdk_wallet::{KeychainKind, Wallet};

const DESC: &str = "wpkh(tprv8ZgxMBicQKsPdy6LMhUtFHAgpocR8GC6QmwMSFpZs7h6Eziw3SpThFfczTDh5rW2krkqffa11UpX3XkeTTB2FvzZKWXqPY54Y6Rq4AQ5R8L/84'/1'/0'/0/*)";

fn single_wallet() -> Wallet {
    Wallet::create_single(DESC)
        .network(Network::Regtest)
        .create_wallet_no_persist()
        .expect("must create wallet")
}

#[test]
fn derivation_index_maps_internal_on_single_descriptor_wallet() {
    let mut wallet = single_wallet();
    assert_eq!(wallet.derivation_index(KeychainKind::Internal), None);
    wallet.reveal_next_address(KeychainKind::External);
    assert_eq!(wallet.derivation_index(KeychainKind::External), Some(0));
    assert_eq!(wallet.derivation_index(KeychainKind::Internal), Some(0));
}

#[test]
fn list_unused_addresses_reports_mapped_keychain() {
    let mut wallet = single_wallet();
    wallet.reveal_next_address(KeychainKind::External);
    let unused: Vec<_> = wallet.list_unused_addresses(KeychainKind::Internal).collect();
    assert_eq!(unused.len(), 1);
    assert!(unused.iter().all(|a| a.keychain == KeychainKind::External));
}
