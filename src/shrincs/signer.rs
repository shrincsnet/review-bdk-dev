//! PSBT signers for tapscript leaves of version `0xc2`.

use alloc::vec::Vec;
use core::fmt;

use bdk_shrincs::{PublicKey, SecretKey, SignatureKind, Structure};
use bitcoin::key::Keypair;
use bitcoin::psbt::{GetKey, KeyRequest};
use bitcoin::secp256k1::{Message, Secp256k1, Signing, Verification};
use bitcoin::sighash::Prevouts;
use bitcoin::taproot::{ControlBlock, TapLeafHash};
use bitcoin::{Psbt, ScriptBuf, TapSighashType, TxOut, XOnlyPublicKey, taproot};
use miniscript::descriptor::mux::{MUX_FLAG_BIP340, MUX_FLAG_SHRINCS, TAPROOT_LEAF_MUX};
use miniscript::descriptor::{MuxKey, MuxLeaf, ShrincsPk};

use super::sighash::{SighashError, mux_sighash, psbt_prevouts, psbt_sighash_type};
use super::state::{KeyState, MemoryStateStore, StateStore};
use super::{TAPSCRIPT_CONTEXT, split_sighash_type};

/// A leaf of version `0xc2` of a PSBT input, which is committed to by the spent output.
pub(crate) struct InputMuxLeaf {
    pub leaf: MuxLeaf<XOnlyPublicKey>,
    pub leaf_hash: TapLeafHash,
}

/// The leaves of version `0xc2` of a PSBT input which follow a known template and are committed to
/// by the output the input spends. Anything else is ignored, so that a signer is never led to
/// sign, and to spend state, for a leaf which cannot be used.
pub(crate) fn input_mux_leaves<C: Verification>(
    secp: &Secp256k1<C>,
    psbt: &Psbt,
    input_index: usize,
    prevout: &TxOut,
) -> Vec<InputMuxLeaf> {
    let Some(input) = psbt.inputs.get(input_index) else {
        return Vec::new();
    };
    let Some(output_key) = p2tr_output_key(&prevout.script_pubkey) else {
        return Vec::new();
    };
    input
        .tap_scripts
        .iter()
        .filter(|(_, (_, version))| version.to_consensus() == TAPROOT_LEAF_MUX)
        .filter(|(control_block, (script, _))| {
            control_block.verify_taproot_commitment(secp, output_key, script)
        })
        .filter_map(|(_, (script, version)): (&ControlBlock, &(ScriptBuf, _))| {
            Some(InputMuxLeaf {
                leaf: MuxLeaf::parse_script(script)?,
                leaf_hash: TapLeafHash::from_script(script, *version),
            })
        })
        .collect()
}

pub(crate) fn p2tr_output_key(script_pubkey: &bitcoin::Script) -> Option<XOnlyPublicKey> {
    if !script_pubkey.is_p2tr() {
        return None;
    }
    XOnlyPublicKey::from_slice(&script_pubkey.as_bytes()[2..]).ok()
}

/// The error returned by [`ShrincsSigner`].
#[derive(Debug)]
pub enum SignError<E> {
    /// The signature message could not be computed.
    Sighash(SighashError),
    /// The state store failed. No signature was made for the input being signed, but a counter
    /// may have been consumed.
    State(E),
    /// SHRINCS signing failed.
    Shrincs(bdk_shrincs::Error),
}

impl<E: fmt::Display> fmt::Display for SignError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sighash(e) => write!(f, "cannot compute the signature message: {e}"),
            Self::State(e) => write!(f, "SHRINCS state store error: {e}"),
            Self::Shrincs(e) => write!(f, "SHRINCS signing error: {e}"),
        }
    }
}

impl<E: fmt::Debug + fmt::Display> core::error::Error for SignError<E> {}

impl<E> From<SighashError> for SignError<E> {
    fn from(e: SighashError) -> Self {
        Self::Sighash(e)
    }
}

/// A signature added to a PSBT by [`ShrincsSigner`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShrincsSigned {
    /// The index of the signed input.
    pub input_index: usize,
    /// The hash of the leaf the signature is for.
    pub leaf_hash: TapLeafHash,
    /// Which signing path was used, and with which one-time key.
    pub kind: SignatureKind,
    /// The size of the signature as it will appear in the witness.
    pub size: usize,
}

/// Signs PSBT inputs with a SHRINCS key.
///
/// The signer looks, in each input, for taproot leaves of version `0xc2` which contain its public
/// key, and adds its signature to the input as a PSBT proprietary field which
/// [`Wallet::finalize_psbt`](crate::Wallet::finalize_psbt) picks up.
///
/// # State
///
/// With a [`StateStore`] which holds state for the key, the signer uses the compact stateful
/// signing path, reserving one counter per signature _before_ signing. Without a store, with a
/// store that does not know the key, or once the key's stateful capacity is exhausted, it signs on
/// the stateless path, which produces 5777-byte signatures.
///
/// A signer never signs the same message twice: an input which already carries a valid signature
/// by this key for the current transaction is skipped, so re-running the signer on a PSBT does not
/// consume state. Signing a *modified* transaction (for example a fee bump) does consume a new
/// counter, as it must.
#[derive(Debug)]
pub struct ShrincsSigner<S = MemoryStateStore> {
    secret_key: SecretKey,
    public_key: PublicKey,
    store: Option<S>,
    max_leaves: u64,
}

impl ShrincsSigner<MemoryStateStore> {
    /// A signer which only ever signs on the stateless path.
    ///
    /// This is the right signer for a key whose state is unknown, such as a key restored from a
    /// seed backup.
    pub fn stateless(secret_key: SecretKey) -> Self {
        Self {
            public_key: secret_key.public_key(),
            secret_key,
            store: None,
            max_leaves: bdk_shrincs::DEFAULT_MAX_LEAVES,
        }
    }
}

impl<S: StateStore> ShrincsSigner<S> {
    /// A signer which takes its state from `store`.
    ///
    /// If `store` holds no state for the key, the signer signs statelessly. To use the stateful
    /// path of a **newly generated** key, create the signer with [`ShrincsSigner::generate`], or
    /// [register](StateStore::register) the key yourself right after generating it. Never
    /// register a key which may have signed before.
    pub fn new(secret_key: SecretKey, store: S) -> Self {
        Self {
            public_key: secret_key.public_key(),
            secret_key,
            store: Some(store),
            max_leaves: bdk_shrincs::DEFAULT_MAX_LEAVES,
        }
    }

    /// Generates a new key from `seed`, which must be 48 fresh random bytes that have never been
    /// used to generate a key before, and registers it in `store` with no signatures issued.
    ///
    /// Fails if the store already holds state for the key, which means the seed is not fresh.
    pub fn generate(
        seed: &[u8; bdk_shrincs::SEED_SIZE],
        structure: Structure,
        mut store: S,
    ) -> Result<Self, SignError<S::Error>> {
        let (secret_key, public_key) =
            bdk_shrincs::keygen(seed, structure).map_err(SignError::Shrincs)?;
        store.register(&public_key).map_err(SignError::State)?;
        Ok(Self::new(secret_key, store))
    }

    /// Sets the bound on the number of leaves of the stateful tree the signer is willing to
    /// compute per signature. See [`bdk_shrincs::sign_with_limit`].
    pub fn with_max_leaves(mut self, max_leaves: u64) -> Self {
        self.max_leaves = max_leaves;
        self
    }

    /// The public key of the signer.
    pub fn public_key(&self) -> PublicKey {
        self.public_key
    }

    /// The structure of the key's stateful tree.
    pub fn structure(&self) -> Structure {
        self.secret_key.structure()
    }

    /// The state store.
    pub fn store(&self) -> Option<&S> {
        self.store.as_ref()
    }

    /// The sizes of the next `n` signatures this signer would produce, in order, without the
    /// sighash type byte. Does not consume state.
    ///
    /// Use the largest of them with
    /// [`TxBuilder::shrincs_signature_size`](crate::TxBuilder::shrincs_signature_size) so that
    /// the wallet estimates fees for the signatures it will actually get.
    pub fn next_signature_sizes(&self, n: usize) -> Result<Vec<usize>, S::Error> {
        let structure = self.structure();
        let mut state = match &self.store {
            Some(store) => store.state(&self.public_key)?,
            None => None,
        };
        Ok((0..n)
            .map(|_| {
                let counter = state.and_then(|state| state.usable_counter(structure));
                // Once a counter is unusable, every later one is too.
                state = counter.map(|counter| {
                    counter
                        .checked_add(1)
                        .map_or(KeyState::Exhausted, KeyState::Next)
                });
                structure.signature_size(counter)
            })
            .collect())
    }

    /// The largest size among the next `n` signatures, including one byte for a sighash type.
    pub fn max_next_signature_size(&self, n: usize) -> Result<usize, S::Error> {
        Ok(self
            .next_signature_sizes(n.max(1))?
            .into_iter()
            .max()
            .unwrap_or(bdk_shrincs::MAX_SIGNATURE_SIZE)
            + 1)
    }

    /// Signs `message` with the empty context string, on the stateful path if the store has a
    /// usable counter for the key and on the stateless path otherwise.
    ///
    /// Store, then sign: the counter is durably consumed before the key is used. A tree too
    /// large to sign with is refused without reserving anything, and is never reserved for, so
    /// that no counter is spent on a signature which cannot be made, even if the key is
    /// registered concurrently.
    pub(crate) fn sign_message(&mut self, message: &[u8]) -> Result<Vec<u8>, SignError<S::Error>> {
        let structure = self.secret_key.structure();
        let counter = match &mut self.store {
            Some(store) => {
                if structure.leaf_count().is_none_or(|n| n > self.max_leaves) {
                    // A stateful signature cannot be made with this tree, so a counter must never
                    // be reserved for it: not reserving, rather than checking and then
                    // reserving, leaves no window for a concurrent registration to be burned.
                    if store
                        .state(&self.public_key)
                        .map_err(SignError::State)?
                        .is_some_and(|state| state.usable_counter(structure).is_some())
                    {
                        return Err(SignError::Shrincs(bdk_shrincs::Error::TreeTooLarge));
                    }
                    None
                } else {
                    store
                        .reserve(&self.public_key, structure)
                        .map_err(SignError::State)?
                }
            }
            None => None,
        };
        bdk_shrincs::sign_with_limit(
            message,
            TAPSCRIPT_CONTEXT,
            &self.secret_key,
            counter,
            None,
            self.max_leaves,
        )
        .map_err(SignError::Shrincs)
    }

    /// Signs every input of `psbt` which has a leaf of version `0xc2` containing this signer's key.
    ///
    /// Returns the signatures added. Inputs are signed in order; if an error occurs, the
    /// signatures added so far remain in the PSBT.
    pub fn sign_psbt<C: Verification>(
        &mut self,
        psbt: &mut Psbt,
        secp: &Secp256k1<C>,
    ) -> Result<Vec<ShrincsSigned>, SignError<S::Error>> {
        let mut signed = Vec::new();
        for input_index in 0..psbt.inputs.len() {
            signed.extend(self.sign_psbt_input(psbt, input_index, secp)?);
        }
        Ok(signed)
    }

    /// Signs one input of `psbt`, if it has a leaf of version `0xc2` containing this signer's key.
    pub fn sign_psbt_input<C: Verification>(
        &mut self,
        psbt: &mut Psbt,
        input_index: usize,
        secp: &Secp256k1<C>,
    ) -> Result<Vec<ShrincsSigned>, SignError<S::Error>> {
        if input_index >= psbt.inputs.len() || input_index >= psbt.unsigned_tx.input.len() {
            return Err(SighashError::InputIndexOutOfRange(input_index).into());
        }
        let input = &psbt.inputs[input_index];
        // Nothing to do for finalized inputs, or for inputs already signed through the key path:
        // a signature here would only burn a counter, as finalization uses the key-path one.
        if input.final_script_witness.is_some()
            || input.final_script_sig.is_some()
            || input.tap_key_sig.is_some()
        {
            return Ok(Vec::new());
        }
        let our_key = ShrincsPk::from_bytes(self.public_key.to_bytes());
        // Cheap pre-check before requiring every previous output.
        if !input
            .tap_scripts
            .values()
            .any(|(_, v)| v.to_consensus() == TAPROOT_LEAF_MUX)
        {
            return Ok(Vec::new());
        }

        let prevouts = psbt_prevouts(psbt)?;
        let sighash_type = psbt_sighash_type(psbt, input_index)?;
        let leaves: Vec<_> = input_mux_leaves(secp, psbt, input_index, &prevouts[input_index])
            .into_iter()
            .filter(|l| l.leaf.iter_shrincs().any(|pk| *pk == our_key))
            .collect();

        let mut signed = Vec::new();
        for InputMuxLeaf { leaf_hash, .. } in leaves {
            let message = mux_sighash(
                &psbt.unsigned_tx,
                input_index,
                &Prevouts::All(&prevouts),
                leaf_hash,
                MUX_FLAG_SHRINCS,
                sighash_type,
            )?;
            let psbt_key = our_key.psbt_sig_key(&leaf_hash);

            // Never sign the same message twice: keep a signature which is already valid.
            if let Some(existing) = psbt.inputs[input_index].proprietary.get(&psbt_key) {
                if let Some((sig, ty)) = split_sighash_type(existing) {
                    if ty == sighash_type
                        && bdk_shrincs::verify(
                            message.as_ref(),
                            sig,
                            TAPSCRIPT_CONTEXT,
                            &self.public_key,
                        )
                    {
                        continue;
                    }
                }
            }

            let mut signature = self.sign_message(message.as_ref())?;
            let kind = bdk_shrincs::signature_kind(&signature).expect("freshly made signature");
            if sighash_type != TapSighashType::Default {
                signature.push(sighash_type as u8);
            }
            signed.push(ShrincsSigned {
                input_index,
                leaf_hash,
                kind,
                size: signature.len(),
            });
            psbt.inputs[input_index]
                .proprietary
                .insert(psbt_key, signature);
        }
        Ok(signed)
    }
}

/// The error returned by [`sign_mux_schnorr`].
#[derive(Debug)]
pub enum MuxSchnorrSignError<E> {
    /// The signature message could not be computed.
    Sighash(SighashError),
    /// The key provider failed.
    GetKey(E),
}

impl<E: fmt::Debug> fmt::Display for MuxSchnorrSignError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sighash(e) => write!(f, "cannot compute the signature message: {e}"),
            Self::GetKey(e) => write!(f, "key provider error: {e:?}"),
        }
    }
}

impl<E: fmt::Debug> core::error::Error for MuxSchnorrSignError<E> {}

/// Signs, with BIP 340 keys provided by `keys`, the taproot leaves of version `0xc2` of every
/// input of `psbt`.
///
/// [`Psbt::sign`] must not be used for these leaves: a signature for a BIP 340 key in a leaf of
/// version `0xc2` commits to `key_version = 0x02`, which `Psbt::sign` does not know about. For the
/// same reason the PSBT updater does not list such leaves in `tap_key_origins`, so `Psbt::sign`
/// leaves them alone and the two signers can be used on the same PSBT in any order.
///
/// Keys are looked up by the BIP 32 origin recorded in the input's `tap_key_origins` or, for keys
/// without an origin, by x-only public key. Returns the `(input index, key)` pairs signed for.
pub fn sign_mux_schnorr<K, C>(
    psbt: &mut Psbt,
    keys: &K,
    secp: &Secp256k1<C>,
) -> Result<Vec<(usize, XOnlyPublicKey)>, MuxSchnorrSignError<K::Error>>
where
    K: GetKey,
    C: Signing + Verification,
{
    let mut signed = Vec::new();
    let mut prevouts = None;
    for input_index in 0..psbt.inputs.len().min(psbt.unsigned_tx.input.len()) {
        let input = &psbt.inputs[input_index];
        if input.final_script_witness.is_some()
            || input.final_script_sig.is_some()
            || !input
                .tap_scripts
                .values()
                .any(|(_, v)| v.to_consensus() == TAPROOT_LEAF_MUX)
        {
            continue;
        }
        if prevouts.is_none() {
            prevouts = Some(psbt_prevouts(psbt).map_err(MuxSchnorrSignError::Sighash)?);
        }
        let prevouts = prevouts.as_ref().expect("just set");
        let sighash_type =
            psbt_sighash_type(psbt, input_index).map_err(MuxSchnorrSignError::Sighash)?;

        for InputMuxLeaf { leaf, leaf_hash } in
            input_mux_leaves(secp, psbt, input_index, &prevouts[input_index])
        {
            for key in leaf.keys() {
                let MuxKey::Schnorr(xonly) = key else {
                    continue;
                };
                let input = &psbt.inputs[input_index];
                if input.tap_script_sigs.contains_key(&(*xonly, leaf_hash)) {
                    continue;
                }
                let request = match input.tap_key_origins.get(xonly) {
                    Some((_, source)) => KeyRequest::Bip32(source.clone()),
                    None => KeyRequest::XOnlyPubkey(*xonly),
                };
                let Some(private_key) = keys
                    .get_key(request, secp)
                    .map_err(MuxSchnorrSignError::GetKey)?
                else {
                    continue;
                };
                let keypair = Keypair::from_secret_key(secp, &private_key.inner);
                if keypair.x_only_public_key().0 != *xonly {
                    continue;
                }
                let sighash = mux_sighash(
                    &psbt.unsigned_tx,
                    input_index,
                    &Prevouts::All(prevouts),
                    leaf_hash,
                    MUX_FLAG_BIP340,
                    sighash_type,
                )
                .map_err(MuxSchnorrSignError::Sighash)?;
                let signature = secp.sign_schnorr_no_aux_rand(&Message::from(sighash), &keypair);
                psbt.inputs[input_index].tap_script_sigs.insert(
                    (*xonly, leaf_hash),
                    taproot::Signature {
                        signature,
                        sighash_type,
                    },
                );
                signed.push((input_index, *xonly));
            }
        }
    }
    Ok(signed)
}

#[cfg(test)]
mod test {
    use super::*;
    use bitcoin::taproot::LeafVersion;
    use bitcoin::{Transaction, TxIn};

    /// A store whose reads are stale: `state` never sees what was registered, as if another
    /// process registered the key right after the signer looked.
    struct StaleReads(MemoryStateStore);

    impl StateStore for StaleReads {
        type Error = <MemoryStateStore as StateStore>::Error;

        fn register(&mut self, key: &PublicKey) -> Result<(), Self::Error> {
            self.0.register(key)
        }

        fn state(&self, _key: &PublicKey) -> Result<Option<KeyState>, Self::Error> {
            Ok(None)
        }

        fn reserve(
            &mut self,
            key: &PublicKey,
            structure: Structure,
        ) -> Result<Option<u64>, Self::Error> {
            self.0.reserve(key, structure)
        }

        fn mark_exhausted(&mut self, key: &PublicKey) -> Result<(), Self::Error> {
            self.0.mark_exhausted(key)
        }
    }

    fn registered_signer(structure: Structure) -> ShrincsSigner<MemoryStateStore> {
        let seed = [7u8; bdk_shrincs::SEED_SIZE];
        let (secret_key, public_key) = bdk_shrincs::keygen(&seed, structure).unwrap();
        let mut store = MemoryStateStore::new();
        store.register(&public_key).unwrap();
        ShrincsSigner::new(secret_key, store)
    }

    #[test]
    fn key_path_signed_input_does_not_spend_a_counter() {
        let mut signer = registered_signer(Structure::unbalanced(2));
        let public_key = signer.public_key();

        let tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: Vec::from([TxIn::default()]),
            output: Vec::new(),
        };
        let mut psbt = Psbt::from_unsigned_tx(tx).unwrap();
        // The generator's x coordinate, a valid x-only key.
        let mut control = [0u8; 33];
        control[0] = 0xc2;
        control[1..].copy_from_slice(&[
            0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87,
            0x0b, 0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b,
            0x16, 0xf8, 0x17, 0x98,
        ]);
        psbt.inputs[0].tap_scripts.insert(
            ControlBlock::decode(&control).unwrap(),
            (ScriptBuf::new(), LeafVersion::from_consensus(0xc2).unwrap()),
        );
        psbt.inputs[0].tap_key_sig = Some(taproot::Signature {
            signature: bitcoin::secp256k1::schnorr::Signature::from_slice(&[1u8; 64]).unwrap(),
            sighash_type: TapSighashType::Default,
        });

        let secp = Secp256k1::verification_only();
        let signed = signer.sign_psbt_input(&mut psbt, 0, &secp).unwrap();
        assert!(signed.is_empty());
        assert!(psbt.inputs[0].proprietary.is_empty());
        assert_eq!(
            signer.store().unwrap().state(&public_key).unwrap(),
            Some(KeyState::Next(0))
        );
    }

    #[test]
    fn too_large_tree_with_a_concurrent_register_keeps_counter_zero() {
        let seed = [7u8; bdk_shrincs::SEED_SIZE];
        let (secret_key, public_key) =
            bdk_shrincs::keygen(&seed, Structure::unbalanced(2)).unwrap();
        let mut store = MemoryStateStore::new();
        store.register(&public_key).unwrap();
        let mut signer = ShrincsSigner::new(secret_key, StaleReads(store)).with_max_leaves(1);

        // The read sees no state, so the signer signs statelessly, and must not reserve.
        let signature = signer.sign_message(b"message").unwrap();
        assert_eq!(signature.len(), bdk_shrincs::STATELESS_SIGNATURE_SIZE);
        assert_eq!(
            signer.store().unwrap().0.state(&public_key).unwrap(),
            Some(KeyState::Next(0))
        );
    }

    #[test]
    fn refused_tree_leaves_counter_zero_unspent() {
        let mut signer = registered_signer(Structure::unbalanced(2)).with_max_leaves(1);
        let public_key = signer.public_key();
        let err = signer.sign_message(b"message").unwrap_err();
        assert!(matches!(
            err,
            SignError::Shrincs(bdk_shrincs::Error::TreeTooLarge)
        ));
        assert_eq!(
            signer.store().unwrap().state(&public_key).unwrap(),
            Some(KeyState::Next(0))
        );
    }
}
