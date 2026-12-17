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
    /// large to sign with is refused first, so that no counter is spent on a signature which
    /// cannot be made.
    pub(crate) fn sign_message(&mut self, message: &[u8]) -> Result<Vec<u8>, SignError<S::Error>> {
        let structure = self.secret_key.structure();
        let counter = match &mut self.store {
            Some(store) => {
                if structure.leaf_count().is_none_or(|n| n > self.max_leaves)
                    && store
                        .state(&self.public_key)
                        .map_err(SignError::State)?
                        .is_some_and(|state| state.usable_counter(structure).is_some())
                {
                    return Err(SignError::Shrincs(bdk_shrincs::Error::TreeTooLarge));
                }
                store
                    .reserve(&self.public_key, structure)
                    .map_err(SignError::State)?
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
        // Nothing to do for finalized inputs.
        if input.final_script_witness.is_some() || input.final_script_sig.is_some() {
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
    /// A freshly made signature did not verify, so it was discarded. This points to a fault
    /// while signing. Nothing was added to the PSBT for that key.
    InvalidSignature,
}

impl<E: fmt::Debug> fmt::Display for MuxSchnorrSignError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sighash(e) => write!(f, "cannot compute the signature message: {e}"),
            Self::GetKey(e) => write!(f, "key provider error: {e:?}"),
            Self::InvalidSignature => write!(f, "generated signature failed verification"),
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
                let message = Message::from(sighash);
                // Fresh auxiliary randomness keeps the nonce from repeating when the same
                // message is signed twice (BIP 340 recommends this against fault attacks).
                let signature = secp.sign_schnorr_with_rng(
                    &message,
                    &keypair,
                    &mut bitcoin::secp256k1::rand::thread_rng(),
                );
                // Check the signature before it is stored, so a faulty run leaves nothing behind.
                secp.verify_schnorr(&signature, &message, xonly)
                    .map_err(|_| MuxSchnorrSignError::InvalidSignature)?;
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
mod mux_schnorr_tests {
    use super::*;

    use bitcoin::opcodes::all::OP_CHECKSIG;
    use bitcoin::secp256k1::SecretKey;
    use bitcoin::taproot::{LeafVersion, TaprootBuilder};
    use bitcoin::{Amount, Network, PrivateKey, Transaction, TxIn, absolute, transaction};

    struct SingleKey(PrivateKey);

    impl GetKey for SingleKey {
        type Error = core::convert::Infallible;

        fn get_key<C: Signing>(
            &self,
            _key_request: KeyRequest,
            _secp: &Secp256k1<C>,
        ) -> Result<Option<PrivateKey>, Self::Error> {
            Ok(Some(self.0))
        }
    }

    struct Fixture {
        psbt: Psbt,
        keys: SingleKey,
        xonly: XOnlyPublicKey,
        leaf_hash: TapLeafHash,
        prevout: TxOut,
    }

    fn fixture(secp: &Secp256k1<bitcoin::secp256k1::All>) -> Fixture {
        let secret = SecretKey::from_slice(&[1u8; 32]).unwrap();
        let keys = SingleKey(PrivateKey::new(secret, Network::Regtest));
        let (xonly, _) = Keypair::from_secret_key(secp, &secret).x_only_public_key();

        let mut key_bytes = [0u8; 33];
        key_bytes[0] = 0x02;
        key_bytes[1..].copy_from_slice(&xonly.serialize());
        let script = bitcoin::script::Builder::new()
            .push_slice(key_bytes)
            .push_opcode(OP_CHECKSIG)
            .into_script();
        let version = LeafVersion::from_consensus(TAPROOT_LEAF_MUX).unwrap();
        let spend_info = TaprootBuilder::new()
            .add_leaf_with_ver(0, script.clone(), version)
            .unwrap()
            .finalize(secp, xonly)
            .unwrap();
        let control_block = spend_info
            .control_block(&(script.clone(), version))
            .unwrap();
        let prevout = TxOut {
            value: Amount::from_sat(10_000),
            script_pubkey: ScriptBuf::new_p2tr_tweaked(spend_info.output_key()),
        };
        let tx = Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn::default()],
            output: vec![TxOut {
                value: Amount::from_sat(9_000),
                script_pubkey: ScriptBuf::new(),
            }],
        };
        let mut psbt = Psbt::from_unsigned_tx(tx).unwrap();
        psbt.inputs[0].witness_utxo = Some(prevout.clone());
        psbt.inputs[0]
            .tap_scripts
            .insert(control_block, (script.clone(), version));
        Fixture {
            psbt,
            keys,
            xonly,
            leaf_hash: TapLeafHash::from_script(&script, version),
            prevout,
        }
    }

    fn assert_verifies(
        secp: &Secp256k1<bitcoin::secp256k1::All>,
        f: &Fixture,
        signed: &Psbt,
    ) -> bitcoin::secp256k1::schnorr::Signature {
        let sighash = mux_sighash(
            &signed.unsigned_tx,
            0,
            &Prevouts::All(core::slice::from_ref(&f.prevout)),
            f.leaf_hash,
            MUX_FLAG_BIP340,
            TapSighashType::Default,
        )
        .unwrap();
        let stored = signed.inputs[0]
            .tap_script_sigs
            .get(&(f.xonly, f.leaf_hash))
            .expect("signature stored");
        secp.verify_schnorr(&stored.signature, &Message::from(sighash), &f.xonly)
            .expect("stored signature verifies");
        stored.signature
    }

    #[test]
    fn stored_signature_verifies() {
        let secp = Secp256k1::new();
        let mut f = fixture(&secp);
        let signed = sign_mux_schnorr(&mut f.psbt, &f.keys, &secp).unwrap();
        assert_eq!(signed, vec![(0, f.xonly)]);
        assert_verifies(&secp, &f, &f.psbt);
    }

    #[test]
    fn repeated_signing_uses_fresh_nonces() {
        let secp = Secp256k1::new();
        let mut f = fixture(&secp);
        let mut copy = f.psbt.clone();
        sign_mux_schnorr(&mut f.psbt, &f.keys, &secp).unwrap();
        sign_mux_schnorr(&mut copy, &f.keys, &secp).unwrap();
        let first = assert_verifies(&secp, &f, &f.psbt);
        let second = assert_verifies(&secp, &f, &copy);
        assert_ne!(first, second);
    }
}
