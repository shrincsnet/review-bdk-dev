//! Receive to, and spend from, a Pay-to-Merkle-Root output on a signet that enforces P2MR with
//! SHRINCS and P-521 (see the `p2mr` module), through an Electrum server.
//!
//! ```sh
//! export ELECTRUM_URL=tcp://host:50001
//! cargo run --release --example p2mr_signet -- --dir ./p2mr-signet init
//! # ... pay the printed address ...
//! cargo run --release --example p2mr_signet -- --dir ./p2mr-signet status
//! cargo run --release --example p2mr_signet -- --dir ./p2mr-signet spend --leaf ecc <ADDRESS> <SATS>
//! cargo run --release --example p2mr_signet -- --dir ./p2mr-signet spend --leaf pqc <ADDRESS> <SATS>
//! ```
//!
//! `init` makes a SHRINCS key and a P-521 key and prints the one address of the wallet. By
//! default the address has two leaves, `pk_mr(shrincs(S))` and `pk_mr(p521(P))`; with `--hybrid`
//! the first one is `pk_mr(hybrid(S,P))`, which takes a signature of each key.
//!
//! With `--secp256k1`, `init` makes a secp256k1 key too, and every leaf with a P-521 key gets it
//! as well: the ECC leaf is `pk_mr(p521(P,X))`, a hybrid key of the ECC leaf version which takes
//! a BIP 340 signature and a P-521 signature, and with `--hybrid` the PQC leaf is
//! `pk_mr(hybrid(S,P,X))`, which takes a signature of each of the three keys.
//!
//! `spend --leaf ecc` signs through the leaf of the ECC leaf version, with the P-521 key (and the
//! secp256k1 key, if there is one). `spend --leaf pqc` signs through the leaf of the PQC leaf
//! version: with the SHRINCS key, and with the other keys too if the wallet is a hybrid one. The
//! change returns to the same address.
//!
//! `<dir>` holds the seeds of the keys and the SHRINCS signing state. Never copy or restore it.

#![allow(clippy::print_stdout)]

use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use anyhow::{Context, bail, ensure};
use bdk_electrum::{BdkElectrumClient, electrum_client};
use bdk_wallet::bitcoin::consensus::encode::serialize_hex;
use bdk_wallet::bitcoin::secp256k1::rand::{RngCore, thread_rng};
use bdk_wallet::bitcoin::secp256k1::{Keypair, Secp256k1};
use bdk_wallet::bitcoin::{Address, Amount, FeeRate, Network};
use bdk_wallet::p2mr::{self, MrLeafVersion, p521};
use bdk_wallet::shrincs::{self, FileStateStore, ShrincsSigner, Structure};
use bdk_wallet::{KeychainKind, Wallet};
use clap::{Parser, Subcommand, ValueEnum};

/// The number of compact (stateful) signatures of the key is one more than this depth.
const TREE_DEPTH: u8 = 16;

#[derive(Parser)]
struct Args {
    /// Directory holding the seeds of the keys and the SHRINCS signing state.
    #[clap(long, env = "P2MR_DIR")]
    dir: PathBuf,
    /// Bitcoin network.
    #[clap(long, env = "BITCOIN_NETWORK", default_value = "signet")]
    network: Network,
    /// Electrum server URL.
    #[clap(long, env = "ELECTRUM_URL")]
    electrum: String,
    #[clap(subcommand)]
    command: Command,
}

#[derive(Clone, Copy, ValueEnum)]
enum Leaf {
    /// The leaf of the ECC leaf version: a P-521 signature, or a P-521 and secp256k1 one.
    Ecc,
    /// The leaf of the PQC leaf version: a SHRINCS signature, or a hybrid one.
    Pqc,
}

#[derive(Subcommand)]
enum Command {
    /// Generate the keys, and print the receive address.
    Init {
        /// Make the PQC leaf a hybrid one, which takes a SHRINCS and a P-521 signature.
        #[clap(long)]
        hybrid: bool,
        /// Add a secp256k1 key to every key with a P-521 key: the ECC leaf takes a BIP 340
        /// signature too, and so does the PQC leaf if it is a hybrid one.
        #[clap(long)]
        secp256k1: bool,
    },
    /// Sync, and print the address, balance and coins.
    Status,
    /// Send SATS to ADDRESS, signing through the chosen leaf, and broadcast.
    Spend {
        #[clap(long, value_enum)]
        leaf: Leaf,
        address: String,
        sats: u64,
        /// Fee rate in sat/vB.
        #[clap(long, default_value = "2")]
        fee_rate: u64,
    },
}

/// What `init` writes to `<dir>/wallet`.
struct Stored {
    shrincs_seed: [u8; 48],
    p521_seed: [u8; 32],
    hybrid: bool,
    /// The secret key of the secp256k1 key, if the wallet has one.
    secp256k1_secret: Option<[u8; 32]>,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex<const N: usize>(s: &str) -> anyhow::Result<[u8; N]> {
    // Only ASCII hex digits: this keeps the slicing below on character boundaries and rejects
    // signs such as `+`, which `from_str_radix` would otherwise accept.
    ensure!(
        s.len() == 2 * N && s.bytes().all(|b| b.is_ascii_hexdigit()),
        "wrong length or non-hex character in wallet file"
    );
    let mut out = [0u8; N];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&s[2 * i..2 * i + 2], 16)?;
    }
    Ok(out)
}

/// CRC-32 (IEEE), used to detect a damaged wallet file.
fn crc32(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xEDB8_8320 & 0u32.wrapping_sub(crc & 1));
        }
    }
    !crc
}

/// Appends the checksum line to the lines of a wallet file.
fn seal(mut body: String) -> String {
    let checksum = hex(&crc32(body.as_bytes()).to_be_bytes());
    body.push_str(&checksum);
    body.push('\n');
    body
}

/// Makes the entries of a directory durable.
fn sync_dir(dir: &Path) -> anyhow::Result<()> {
    #[cfg(unix)]
    fs::File::open(dir)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

impl Stored {
    fn path(dir: &Path) -> PathBuf {
        dir.join("wallet")
    }

    fn load(dir: &Path) -> anyhow::Result<Self> {
        let text = fs::read_to_string(Self::path(dir))
            .context("no wallet in this directory: run `init` first")?;
        Self::parse(&text)
    }

    /// Parses the content of a wallet file: the two seeds, the mode (`hybrid` or `plain`), the
    /// secret of the secp256k1 key if the wallet has one, and a checksum of the lines before it.
    fn parse(text: &str) -> anyhow::Result<Self> {
        ensure!(text.is_ascii(), "wallet file is not ASCII");
        ensure!(text.ends_with('\n'), "truncated wallet file");
        let lines: Vec<&str> = text.lines().collect();
        ensure!(
            matches!(lines.len(), 4 | 5),
            "wallet file has the wrong number of lines"
        );
        let (checksum, body) = lines.split_last().expect("length checked above");
        let body_text: String = body.iter().map(|line| format!("{line}\n")).collect();
        ensure!(
            unhex::<4>(checksum)? == crc32(body_text.as_bytes()).to_be_bytes(),
            "wallet file is damaged: checksum mismatch"
        );
        ensure!(
            body[2] == "hybrid" || body[2] == "plain",
            "wallet file has an unknown mode"
        );
        Ok(Self {
            shrincs_seed: unhex(body[0])?,
            p521_seed: unhex(body[1])?,
            hybrid: body[2] == "hybrid",
            // Absent from the files of wallets without a secp256k1 key.
            secp256k1_secret: body.get(3).map(|line| unhex(line)).transpose()?,
        })
    }

    fn encode(&self) -> String {
        let mut body = format!(
            "{}\n{}\n{}\n",
            hex(&self.shrincs_seed),
            hex(&self.p521_seed),
            if self.hybrid { "hybrid" } else { "plain" }
        );
        if let Some(secret) = &self.secp256k1_secret {
            body.push_str(&hex(secret));
            body.push('\n');
        }
        seal(body)
    }

    /// Writes the wallet file through a temporary file, so that the file is either absent or
    /// complete, and makes it durable before returning.
    fn save(&self, dir: &Path) -> anyhow::Result<()> {
        use std::io::Write as _;
        let path = Self::path(dir);
        ensure!(!path.exists(), "this directory already holds a wallet");
        let tmp = dir.join("wallet.tmp");
        // A leftover of an `init` which crashed before the rename.
        let _ = fs::remove_file(&tmp);
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut file = options.open(&tmp)?;
        file.write_all(self.encode().as_bytes())?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, &path)?;
        sync_dir(dir)
    }

    fn p521_key(&self) -> p521::SecretKey {
        p521::SecretKey::from_seed(&self.p521_seed)
    }

    fn secp256k1_key(&self) -> anyhow::Result<Option<Keypair>> {
        self.secp256k1_secret
            .map(|secret| Ok(Keypair::from_seckey_slice(&Secp256k1::new(), &secret)?))
            .transpose()
    }

    fn descriptor(&self, shrincs: &shrincs::PublicKey) -> anyhow::Result<String> {
        let p521 = self.p521_key().public_key();
        let secp256k1 = self.secp256k1_key()?.map(|key| key.x_only_public_key().0);
        Ok(match (self.hybrid, secp256k1) {
            (false, None) => p2mr::pqc_and_ecc_descriptor(shrincs, &p521),
            (true, None) => p2mr::hybrid_and_ecc_descriptor(shrincs, &p521),
            (false, Some(secp256k1)) => {
                p2mr::pqc_and_ecc_secp256k1_descriptor(shrincs, &p521, &secp256k1)
            }
            (true, Some(secp256k1)) => {
                p2mr::hybrid_secp256k1_and_ecc_descriptor(shrincs, &p521, &secp256k1)
            }
        })
    }
}

fn open_wallet(
    stored: &Stored,
    shrincs: &shrincs::PublicKey,
    network: Network,
) -> anyhow::Result<Wallet> {
    Ok(Wallet::create_single(stored.descriptor(shrincs)?)
        .network(network)
        .create_wallet_no_persist()?)
}

fn print_status(wallet: &Wallet) {
    println!(
        "descriptor: {}",
        wallet.public_descriptor(KeychainKind::External)
    );
    println!(
        "address:    {}",
        wallet.peek_address(KeychainKind::External, 0).address
    );
    let balance = wallet.balance();
    println!(
        "balance:    {} confirmed, {} pending",
        balance.confirmed,
        balance.trusted_pending + balance.untrusted_pending
    );
    for utxo in wallet.list_unspent() {
        println!("  {} {}", utxo.outpoint, utxo.txout.value);
    }
}

fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    let state_dir = args.dir.join("shrincs-state");

    if let Command::Init { hybrid, secp256k1 } = args.command {
        fs::create_dir_all(&args.dir)?;
        ensure!(
            !Stored::path(&args.dir).exists(),
            "this directory already holds a wallet"
        );
        let mut stored = Stored {
            shrincs_seed: [0; 48],
            p521_seed: [0; 32],
            hybrid,
            secp256k1_secret: None,
        };
        thread_rng().fill_bytes(&mut stored.shrincs_seed);
        thread_rng().fill_bytes(&mut stored.p521_seed);
        if secp256k1 {
            let (secret, _) = Secp256k1::new().generate_keypair(&mut thread_rng());
            stored.secp256k1_secret = Some(secret.secret_bytes());
        }
        stored.save(&args.dir)?;
        // Registering the key is what entitles it to compact, stateful signatures. It happens
        // exactly once, here, when the key is generated.
        let signer = ShrincsSigner::generate(
            &stored.shrincs_seed,
            Structure::unbalanced(TREE_DEPTH),
            FileStateStore::open(&state_dir)?,
        )?;
        // Make the entry of the state directory durable before the address is shown.
        sync_dir(&args.dir)?;
        print_status(&open_wallet(&stored, &signer.public_key(), args.network)?);
        return Ok(());
    }

    let stored = Stored::load(&args.dir)?;
    let (secret_key, shrincs_key) =
        shrincs::scheme::keygen(&stored.shrincs_seed, Structure::unbalanced(TREE_DEPTH))?;
    let mut wallet = open_wallet(&stored, &shrincs_key, args.network)?;

    let client = BdkElectrumClient::new(electrum_client::Client::new(&args.electrum)?);
    let update = client.full_scan(wallet.start_full_scan(), 1, 1, false)?;
    wallet.apply_update(update)?;

    match args.command {
        Command::Init { .. } => unreachable!("handled above"),
        Command::Status => print_status(&wallet),
        Command::Spend {
            leaf,
            address,
            sats,
            fee_rate,
        } => {
            let address = Address::from_str(&address)?.require_network(args.network)?;
            let fee_rate = FeeRate::from_sat_per_vb(fee_rate).context("fee rate too high")?;
            let mut signer = ShrincsSigner::new(secret_key, FileStateStore::open(&state_dir)?);
            let p521_key = stored.p521_key();
            let secp256k1_key = stored.secp256k1_key()?;

            let inputs = wallet_inputs_upper_bound(&wallet);
            let mut builder = wallet.build_tx();
            builder
                .add_recipient(address.script_pubkey(), Amount::from_sat(sats))
                .fee_rate(fee_rate);
            match leaf {
                // Tell the wallet which witness to budget the fee for.
                Leaf::Ecc => builder.p2mr_ecc_spend(),
                Leaf::Pqc => {
                    builder.shrincs_signature_size(signer.max_next_signature_size(inputs)?)
                }
            };
            let mut psbt = builder.finish()?;

            let signed = match leaf {
                Leaf::Ecc => {
                    p2mr::sign_p521(&mut psbt, &p521_key, secp256k1_key.as_ref(), &random_aux())?
                }
                Leaf::Pqc => p2mr::sign_pqc(
                    &mut psbt,
                    &mut signer,
                    stored.hybrid.then_some(&p521_key),
                    secp256k1_key.as_ref().filter(|_| stored.hybrid),
                )?,
            };
            ensure!(!signed.is_empty(), "no leaf of the inputs has these keys");
            for signature in &signed {
                println!(
                    "input {}: signed for {} ({} bytes{})",
                    signature.input_index,
                    signature.key,
                    signature.size,
                    match signature.shrincs {
                        Some(kind) => format!(", SHRINCS {kind:?}"),
                        None => String::new(),
                    }
                );
            }
            if !wallet.finalize_psbt(&mut psbt)? {
                bail!("the transaction could not be finalized");
            }
            // Check the spend against the rules of the node before it leaves.
            for index in 0..psbt.inputs.len() {
                let spend = p2mr::verify_finalized_psbt_input(&psbt, index)?;
                let expected = match leaf {
                    Leaf::Ecc => MrLeafVersion::Ecc,
                    Leaf::Pqc => MrLeafVersion::Pqc,
                };
                ensure!(
                    spend.leaf.leaf_version() == expected,
                    "spent through the wrong leaf"
                );
            }
            let fee = psbt.fee()?;
            let tx = psbt.extract_tx()?;
            println!(
                "{} vbytes, fee {} ({:.2} sat/vB)",
                tx.vsize(),
                fee,
                fee.to_sat() as f64 / tx.vsize() as f64
            );
            fs::write(args.dir.join("last-spend.hex"), serialize_hex(&tx))?;
            let txid = client.transaction_broadcast(&tx)?;
            println!("broadcast {txid}");
        }
    }
    Ok(())
}

/// An upper bound on the number of inputs the next transaction can have: every coin.
fn wallet_inputs_upper_bound(wallet: &Wallet) -> usize {
    wallet.list_unspent().count().max(1)
}

fn random_aux() -> [u8; 32] {
    let mut aux = [0u8; 32];
    thread_rng().fill_bytes(&mut aux);
    aux
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(secp256k1: bool) -> Stored {
        Stored {
            shrincs_seed: [0x11; 48],
            p521_seed: [0x22; 32],
            hybrid: true,
            secp256k1_secret: secp256k1.then_some([0x33; 32]),
        }
    }

    /// Edits the lines before the checksum and seals the file again with a valid checksum.
    fn edit_and_reseal(text: &str, edit: impl FnOnce(&mut Vec<String>)) -> String {
        let mut lines: Vec<String> = text.lines().map(String::from).collect();
        lines.pop();
        edit(&mut lines);
        seal(lines.iter().map(|line| format!("{line}\n")).collect())
    }

    #[test]
    fn round_trip() {
        for secp256k1 in [false, true] {
            let stored = sample(secp256k1);
            let loaded = Stored::parse(&stored.encode()).unwrap();
            assert_eq!(loaded.shrincs_seed, stored.shrincs_seed);
            assert_eq!(loaded.p521_seed, stored.p521_seed);
            assert_eq!(loaded.hybrid, stored.hybrid);
            assert_eq!(loaded.secp256k1_secret, stored.secp256k1_secret);
        }
    }

    #[test]
    fn truncated_files_are_rejected() {
        let text = sample(true).encode();
        let lines: Vec<&str> = text.lines().collect();
        for keep in 0..lines.len() {
            let cut: String = lines[..keep].iter().map(|l| format!("{l}\n")).collect();
            assert!(Stored::parse(&cut).is_err(), "{keep} lines loaded");
        }
        // Cut in the middle of the last line.
        assert!(Stored::parse(&text[..text.len() - 3]).is_err());
        // A secp256k1 wallet cut after its mode line must not load as a plain one.
        let without_secret = edit_and_reseal(&text, |lines| {
            lines.remove(3);
        });
        assert!(!Stored::parse(&without_secret).unwrap().secp256k1_secret.is_some());
        assert!(Stored::parse(&text.replace(&hex(&[0x33; 32]), "")).is_err());
    }

    #[test]
    fn damaged_mode_line_is_rejected() {
        let text = sample(false).encode();
        // Damaged, with the checksum still matching the damaged content.
        let resealed = edit_and_reseal(&text, |lines| lines[2] = "hybri".into());
        assert!(Stored::parse(&resealed).is_err());
        // Damaged without a matching checksum.
        assert!(Stored::parse(&text.replace("hybrid", "hybri")).is_err());
    }

    #[test]
    fn non_ascii_input_is_an_error() {
        // Four bytes long, with a three-byte character at the start.
        assert!(unhex::<2>("\u{20ac}a").is_err());
        let text = sample(false).encode().replacen('1', "\u{20ac}", 1);
        assert!(Stored::parse(&text).is_err());
    }

    #[test]
    fn flipped_seed_digit_is_rejected() {
        let text = sample(false).encode();
        assert!(Stored::parse(&text.replacen('1', "2", 1)).is_err());
        // A sign is not a hex digit, even with a matching checksum.
        let resealed = edit_and_reseal(&text, |lines| lines[0].replace_range(0..1, "+"));
        assert!(Stored::parse(&resealed).is_err());
    }

    #[test]
    fn save_and_load() {
        let dir = std::env::temp_dir().join(format!("p2mr-signet-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let stored = sample(true);
        stored.save(&dir).unwrap();
        assert!(!dir.join("wallet.tmp").exists());
        let loaded = Stored::load(&dir).unwrap();
        assert_eq!(loaded.shrincs_seed, stored.shrincs_seed);
        // A wallet is never overwritten.
        assert!(stored.save(&dir).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }
}
