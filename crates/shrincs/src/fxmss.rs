#![allow(missing_docs)]
//! FXMSS: the flexible (balanced or unbalanced) XMSS tree of WOTS+C leaves used by the stateful
//! path.

use alloc::vec::Vec;

use crate::hash::{Adrs, Hasher, Node, N};
use crate::wots::{self, WOTS_C_SIGNATURE_SIZE};
use crate::FXMSS_HEIGHT;

/// `x >> s`, yielding zero when `s` reaches the integer width (as an unbounded integer would).
fn shr(x: u64, s: u32) -> u64 {
    x.checked_shr(s).unwrap_or(0)
}

/// `fxmss_node`: the node at (`node_index`, `node_height`), computed from scratch.
///
/// # Panics
///
/// Panics, in every build profile, if the requested node is not part of the tree: if
/// `node_index >= 2**(FXMSS_HEIGHT - node_height)`, or if the node lies deeper than `tree_depth`.
pub fn fxmss_node(
    h: &Hasher,
    sk_seed: &Node,
    node_index: u64,
    node_height: u8,
    tree_balanced: bool,
    tree_depth: u8,
) -> Node {
    let node_depth = FXMSS_HEIGHT - node_height;
    assert!(
        shr(node_index, node_depth as u32) == 0,
        "fxmss_node: node_index is out of range for node_height"
    );
    // Also guarantees `node_height >= 1` whenever we recurse below.
    assert!(
        node_depth <= tree_depth,
        "fxmss_node: node is deeper than the tree"
    );
    // Leaves are at the bottom layer or right children on the unbalanced spine.
    if node_depth == tree_depth || (!tree_balanced && node_index == 1) {
        return wots::wots_c_pubkey_gen(
            h,
            sk_seed,
            node_height,
            node_index,
            tree_balanced,
            tree_depth,
        );
    }
    let lchild_index = node_index << 1;
    let child_height = node_height - 1;
    let lchild = fxmss_node(
        h,
        sk_seed,
        lchild_index,
        child_height,
        tree_balanced,
        tree_depth,
    );
    let rchild = fxmss_node(
        h,
        sk_seed,
        lchild_index + 1,
        child_height,
        tree_balanced,
        tree_depth,
    );
    h.h2(&Adrs::fxmss_tree(node_height, node_index), &lchild, &rchild)
}

/// `fxmss_sign`. Appends the WOTS+C signature and authentication path to `out`. Returns `None` if
/// WOTS+C grinding was exhausted.
#[allow(clippy::too_many_arguments)]
pub fn fxmss_sign(
    h: &Hasher,
    message_digest: &[u8; 32],
    sk_seed: &Node,
    leaf_index: u64,
    leaf_height: u8,
    tree_balanced: bool,
    tree_depth: u8,
    out: &mut Vec<u8>,
) -> Option<()> {
    let leaf_depth = FXMSS_HEIGHT - leaf_height;
    debug_assert!(if tree_balanced {
        leaf_depth == tree_depth
    } else {
        leaf_index == 1 || leaf_depth == tree_depth
    });
    wots::wots_c_sign(
        h,
        message_digest,
        sk_seed,
        leaf_height,
        leaf_index,
        tree_balanced,
        tree_depth,
        out,
    )?;
    for level in 0..leaf_depth {
        let sibling_index = shr(leaf_index, level as u32) ^ 1;
        let sibling_height = leaf_height + level;
        let node = fxmss_node(
            h,
            sk_seed,
            sibling_index,
            sibling_height,
            tree_balanced,
            tree_depth,
        );
        out.extend_from_slice(&node);
    }
    Some(())
}

/// `fxmss_pubkey_from_sig`. The caller must have checked that `signature` holds a WOTS+C signature
/// followed by exactly `FXMSS_HEIGHT - leaf_height` nodes, and that `leaf_index` is in range.
pub fn fxmss_pubkey_from_sig(
    h: &Hasher,
    leaf_index: u64,
    leaf_height: u8,
    signature: &[u8],
    message_digest: &[u8; 32],
) -> Option<Node> {
    let leaf_depth = FXMSS_HEIGHT - leaf_height;
    let (wots_sig, auth) = signature.split_at(WOTS_C_SIGNATURE_SIZE);
    debug_assert_eq!(auth.len(), leaf_depth as usize * N);
    let mut node =
        wots::wots_c_pubkey_from_sig(h, wots_sig, message_digest, leaf_height, leaf_index)?;
    for level in 0..leaf_depth {
        let ancestor_index = shr(leaf_index, level as u32);
        let parent = Adrs::fxmss_tree(leaf_height + level + 1, ancestor_index >> 1);
        let mut sibling = [0u8; N];
        sibling.copy_from_slice(&auth[level as usize * N..(level as usize + 1) * N]);
        node = if ancestor_index % 2 == 0 {
            h.h2(&parent, &node, &sibling)
        } else {
            h.h2(&parent, &sibling, &node)
        };
    }
    Some(node)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hasher() -> Hasher {
        Hasher::new(&[7u8; N])
    }

    #[test]
    fn depth_zero_root_is_the_leaf() {
        let h = hasher();
        let seed = [1u8; N];
        let root = fxmss_node(&h, &seed, 0, FXMSS_HEIGHT, false, 0);
        assert_eq!(root, wots::wots_c_pubkey_gen(&h, &seed, FXMSS_HEIGHT, 0, false, 0));
    }

    #[test]
    #[should_panic(expected = "out of range")]
    fn root_height_with_index_one_balanced_panics() {
        fxmss_node(&hasher(), &[1u8; N], 1, FXMSS_HEIGHT, true, 3);
    }

    #[test]
    #[should_panic(expected = "out of range")]
    fn root_height_with_index_one_unbalanced_panics() {
        fxmss_node(&hasher(), &[1u8; N], 1, FXMSS_HEIGHT, false, 3);
    }

    #[test]
    #[should_panic(expected = "deeper than the tree")]
    fn height_zero_below_tree_panics() {
        fxmss_node(&hasher(), &[1u8; N], 0, 0, true, 3);
    }
}
