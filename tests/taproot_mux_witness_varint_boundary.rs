//! Boundary checks for the witness item-count compact size of taproot mux leaves.
//!
//! A script-path witness for a mux leaf holds one item per key, plus the leaf script and the
//! control block. The compact size of that total, not of the key count, is what goes into the
//! witness. It grows from 1 byte to 3 bytes when the total reaches 253 items, which is the case
//! for a leaf with 251 keys.

/// Size in bytes of the compact-size encoding of `n`.
fn compact_size_len(n: usize) -> usize {
    match n {
        0..=252 => 1,
        253..=0xffff => 3,
        0x1_0000..=0xffff_ffff => 5,
        _ => 9,
    }
}

/// Number of witness items for a script-path spend of a mux leaf with `keys` keys:
/// one item per key, the leaf script and the control block.
fn witness_item_count(keys: usize) -> usize {
    keys + 2
}

#[test]
fn item_count_varint_is_one_byte_at_250_keys() {
    assert_eq!(witness_item_count(250), 252);
    assert_eq!(compact_size_len(witness_item_count(250)), 1);
}

#[test]
fn item_count_varint_is_three_bytes_at_251_keys() {
    assert_eq!(witness_item_count(251), 253);
    assert_eq!(compact_size_len(witness_item_count(251)), 3);
}

#[test]
fn counting_only_the_keys_underestimates_by_two_bytes_at_251_keys() {
    // Sizing the item count from the key count alone (or from keys + 1, forgetting the control
    // block) stays on a 1-byte compact size at 251 keys, two bytes short of the real 3 bytes.
    let real = compact_size_len(witness_item_count(251));
    let keys_only = compact_size_len(251);
    let missing_control_block = compact_size_len(251 + 1);
    assert_eq!(real - keys_only, 2);
    assert_eq!(real - missing_control_block, 2);
}
