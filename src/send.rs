//! Real transactions: lock coins (`fund`), unlock them (`spend`), and send what others signed
//! (`broadcast`).
//!
//! Rules that keep coins safe, in the order they apply:
//! - the node or server must be on the network that was asked for;
//! - test keys never leave regtest (`Spec::lock_for`);
//! - a [`Checked`] transaction can only be made by [`Chain::check`], and [`Chain::send`] takes
//!   nothing else;
//! - the descriptor is on disk before the coins move.

use crate::{
    engine,
    backend::{Backend, Sent},
    spec::{self, bare, network_name, secp, test_key, test_preimage, Lock, Spec, Spend},
    wallet,
};
use bitcoin::{
    absolute::LockTime,
    consensus::encode::{deserialize, deserialize_hex},
    hashes::{hash160, ripemd160, sha256, sha256d, Hash},
    psbt::{raw::ProprietaryKey, GetKey, KeyRequest},
    secp256k1::{Message, Parity, Secp256k1, Signing},
    sighash::{Prevouts, SighashCache},
    taproot::{ControlBlock, LeafVersion},
    transaction::Version,
    Address, Amount, Network, OutPoint, PrivateKey, Psbt, PublicKey, Script, ScriptBuf, Sequence, TapLeafHash, Transaction,
    TxIn, TxOut, Txid, XOnlyPublicKey,
};
use miniscript::{psbt::PsbtExt, ToPublicKey};
use serde::{Deserialize, Serialize};
use std::{
    io::Write,
    path::{Path, PathBuf},
};

/// Everything to one address, except the fee.
fn minus_fee(coins: Amount, to: &Address, vsize: u64, rate: f64) -> Result<TxOut, String> {
    let fee = Amount::from_sat((vsize as f64 * rate).ceil() as u64);
    let value = coins.checked_sub(fee).filter(|v| *v > Amount::ZERO).ok_or("the fee eats all the coins")?;
    Ok(TxOut { value, script_pubkey: to.script_pubkey() })
}

/// A known network, and what tells us about it.
pub struct Chain {
    pub network: Network,
    pub backend: Backend,
    /// Highest fee that may be paid.
    pub max_fee: Amount,
    /// Sending on mainnet has to be allowed explicitly.
    pub allow_mainnet: bool,
    /// Directory for [`Record`]s.
    pub records: PathBuf,
}

/// A signed transaction that passed consensus, relay and fee checks.
#[derive(Debug)]
pub struct Checked(Paid);

/// A transaction, signed or not, with what is known about its money.
#[derive(Debug)]
struct Paid {
    tx: Transaction,
    prevouts: Vec<TxOut>,
    fee: Amount,
    /// The node has an unconfirmed transaction that spends the same coins.
    replaces: bool,
}

/// What is needed to find and spend locked coins again. Losing a Taproot descriptor loses the coins.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Record {
    pub network: String,
    pub address: String,
    pub descriptor: String,
    /// The file this came from, and its text at that time.
    pub file: String,
    pub spec: String,
    pub outpoints: Vec<OutPoint>,
}

/// Who signs.
pub enum Signer {
    /// The node's wallet.
    Node,
    /// We do, with these keys.
    Keys(Vec<PrivateKey>),
    /// Someone else, later.
    Others,
}

/// What `fund` and `spend` hand back.
pub enum Prepared {
    /// Signed (or a lock with test keys) and ready to send.
    Ready(Checked),
    /// Needs signatures from elsewhere. Comes with a summary to show.
    Unsigned(Box<Psbt>, String),
}

/// What to know about a lock before coins go there.
pub struct Review {
    /// Reasons not to, unless they are intended.
    pub warnings: Vec<String>,
    pub notes: Vec<String>,
}

impl Chain {
    pub fn verify_network(&self) -> Result<(), String> { self.backend.verify_network(self.network) }

    /// The output at `outpoint`, confirmed or not, and whether an unconfirmed transaction already
    /// spends it, so that another one would replace that.
    fn unspent(&self, outpoint: OutPoint) -> Result<(TxOut, bool), String> {
        self.backend.unspent(outpoint)?.ok_or_else(|| format!("{outpoint} does not exist or is already spent"))
    }

    /// Fee rate in sat/vB: the given one, or the node's estimate for 6 blocks.
    fn fee_rate(&self, given: Option<f64>) -> Result<f64, String> {
        if let Some(rate) = given {
            return Ok(rate);
        }
        if self.network == Network::Regtest {
            return Ok(2.0);
        }
        self.backend.fee_rate()
    }

    /// What `tx` spends and pays. Its fee must be within the limit.
    fn paid(&self, tx: Transaction) -> Result<Paid, String> {
        let coins = tx.input.iter().map(|i| self.unspent(i.previous_output)).collect::<Result<Vec<_>, _>>()?;
        let replaces = coins.iter().any(|(_, replaces)| *replaces);
        let prevouts: Vec<_> = coins.into_iter().map(|(output, _)| output).collect();
        let sum = |outs: &[TxOut]| outs.iter().map(|o| o.value).sum::<Amount>();
        let fee = sum(&prevouts).checked_sub(sum(&tx.output)).ok_or("the outputs are worth more than the inputs")?;
        if fee > self.max_fee {
            return Err(format!("the fee of {} sats is above the limit of {} (--max-fee)", fee.to_sat(), self.max_fee.to_sat()));
        }
        Ok(Paid { tx, prevouts, fee, replaces })
    }

    /// Check a signed transaction against everything we know: fee, consensus, then the node's mempool.
    pub fn check(&self, tx: Transaction) -> Result<Checked, String> {
        let paid = self.paid(tx)?;
        for index in 0..paid.tx.input.len() {
            if let Some(error) = engine::verify(&paid.tx, index, &paid.prevouts, engine::flags::ALL).error {
                return Err(format!("input {index} is invalid: {error}"));
            }
        }
        match self.backend.mempool_accept(&paid.tx)?.as_str() {
            "ok" => Ok(Checked(paid)),
            why => Err(format!("valid by consensus, but the node would not accept it now: {why}")),
        }
    }

    /// Send a checked transaction. On mainnet `confirm` is shown the summary and must return true.
    pub fn send(&self, checked: &Checked, confirm: impl FnOnce(&str) -> bool) -> Result<Txid, String> {
        self.verify_network()?;
        if self.network == Network::Bitcoin {
            if !self.allow_mainnet {
                return Err("sending on mainnet is off, because it has only been tested on regtest and a private \
                            signet so far. Nothing was sent. Add --allow-mainnet to do it anyway"
                    .into());
            }
            if !confirm(&checked.summary(self.network)) {
                return Err("not confirmed; nothing was sent".into());
            }
        }
        self.note_outputs(&checked.0.tx)?;
        let txid = checked.0.tx.compute_txid();
        match self.backend.submit(&checked.0.tx) {
            Sent::Yes => Ok(txid),
            Sent::Refused(e) => Err(e),
            Sent::Unknown(e) => Err(format!("{e}\nThe transaction MAY HAVE BEEN SENT. Before trying again, look for {txid}")),
        }
    }

    // ---- records --------------------------------------------------------------------------------

    fn record_path(&self, address: &str) -> PathBuf { self.records.join(format!("{address}.json")) }

    pub fn record(&self, address: &str) -> Result<Option<Record>, String> {
        let path = self.record_path(address);
        match std::fs::read(&path) {
            Ok(text) => serde_json::from_slice(&text).map(Some).map_err(|e| format!("{}: {e}", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!("{}: {e}", path.display())),
        }
    }

    /// Write a record so that a crash leaves either the old or the new one, never half of it.
    fn save(&self, record: &Record) -> Result<PathBuf, String> {
        let path = self.record_path(&record.address);
        let write = || -> std::io::Result<()> {
            std::fs::create_dir_all(&self.records)?;
            let temp = path.with_extension("tmp");
            let mut file = std::fs::File::create(&temp)?;
            file.write_all(serde_json::to_string_pretty(record)?.as_bytes())?;
            file.sync_all()?;
            std::fs::rename(&temp, &path)?;
            std::fs::File::open(&self.records)?.sync_all()
        };
        write().map_err(|e| format!("cannot save {}: {e}; nothing was sent", path.display()))?;
        Ok(path)
    }

    /// Add the outpoints of `tx` to the records of the addresses it pays to.
    fn note_outputs(&self, tx: &Transaction) -> Result<(), String> {
        for (vout, output) in tx.output.iter().enumerate() {
            let Ok(address) = Address::from_script(&output.script_pubkey, self.network) else { continue };
            let Some(mut record) = self.record(&address.to_string())? else { continue };
            let outpoint = OutPoint::new(tx.compute_txid(), vout as u32);
            if !record.outpoints.contains(&outpoint) {
                record.outpoints.push(outpoint);
                self.save(&record)?;
            }
        }
        Ok(())
    }

    /// Save how to spend `lock` again. Call this before any coins are sent to it.
    pub fn remember(&self, lock: &Lock, file: &str, text: String) -> Result<PathBuf, String> {
        let address = address(lock, self.network)?.to_string();
        let outpoints = self.record(&address)?.map(|r| r.outpoints).unwrap_or_default();
        let descriptor = lock.descriptor.as_ref().map(ToString::to_string);
        self.save(&Record {
            network: network_name(self.network).into(),
            address,
            descriptor: descriptor.unwrap_or_else(|| format!("raw({})", crate::asm::to_hex(lock.script.as_bytes()))),
            file: file.into(),
            spec: text,
            outpoints,
        })
    }

    // ---- fund -----------------------------------------------------------------------------------

    /// Prepare a payment from the node's wallet, or from the address of our key.
    pub fn pay(&self, to: &Address, amount: Amount, fee_rate: Option<f64>, signer: &Signer) -> Result<Prepared, String> {
        let rate = self.fee_rate(fee_rate)?;
        if let Signer::Keys(keys) = signer {
            let [key] = &keys[..] else { return Err("pay from one account at a time".into()) };
            return self.sign(self.choose_coins(key, to, amount, rate)?, signer);
        }
        let outputs = serde_json::json!([{ to.to_string(): amount.to_string_in(bitcoin::Denomination::Bitcoin) }]);
        let options = serde_json::json!({ "fee_rate": rate });
        let created =
            self.backend.wallet()?.json(&["walletcreatefundedpsbt", "[]", &outputs.to_string(), "0", &options.to_string()])?;
        let psbt = created["psbt"].as_str().ok_or("walletcreatefundedpsbt: no psbt")?;
        let psbt: Psbt = psbt.parse().map_err(|e| format!("walletcreatefundedpsbt: {e}"))?;
        let ours = TxOut { value: amount, script_pubkey: to.script_pubkey() };
        if psbt.unsigned_tx.output.iter().filter(|o| **o == ours).count() != 1 {
            return Err("the wallet did not create the requested output".into());
        }
        self.sign(psbt, signer)
    }

    /// An unsigned payment from the address of `key`. The change goes back there.
    // ponytail: largest coins first; no care for privacy or for the lowest fee.
    fn choose_coins(&self, key: &PrivateKey, to: &Address, amount: Amount, rate: f64) -> Result<Psbt, String> {
        let public = key.public_key(secp());
        let own = wallet::address(&public, self.network);
        let mut coins = self.backend.coins(&own)?;
        coins.retain(|c| c.mature && c.height.is_some());
        coins.sort_by_key(|c| std::cmp::Reverse(c.output.value));

        let output = TxOut { value: amount, script_pubkey: to.script_pubkey() };
        let mut tx = Transaction { version: Version::TWO, lock_time: LockTime::ZERO, input: vec![], output: vec![output] };
        // A signature and a public key add 108 weight units to each input, and SegWit adds 2.
        let needed = |tx: &Transaction| {
            let vsize = (tx.weight().to_wu() + 2 + 108 * tx.input.len() as u64).div_ceil(4);
            amount.checked_add(Amount::from_sat((vsize as f64 * rate).ceil() as u64)).ok_or("the fee is too high")
        };
        let (mut total, mut prevouts) = (Amount::ZERO, vec![]);
        for coin in coins {
            let Some((output, false)) = self.backend.unspent(coin.outpoint)? else {
                continue; // already on its way elsewhere
            };
            if output != coin.output {
                return Err(format!("contradictory answers about the coins at {}", coin.outpoint));
            }
            total += output.value;
            prevouts.push(output);
            tx.input.push(TxIn { previous_output: coin.outpoint, sequence: Sequence::ENABLE_RBF_NO_LOCKTIME, ..Default::default() });
            if total >= needed(&tx)? {
                break;
            }
        }
        if prevouts.is_empty() || total < needed(&tx)? {
            return Err(format!(
                "{own} has {total} to spend, and this needs {} with the fee. Coins only count once they are confirmed{}",
                needed(&tx)?,
                if self.network == Network::Regtest { "; `satkiln mine` makes a block" } else { "" },
            ));
        }
        tx.output.push(TxOut { value: Amount::ZERO, script_pubkey: own.script_pubkey() });
        match total.checked_sub(needed(&tx)?).filter(|change| *change >= own.script_pubkey().minimal_non_dust()) {
            Some(change) => tx.output[1].value = change,
            None => drop(tx.output.pop()), // too little to be worth an output: more fee
        }

        let descriptor = spec::parse_descriptor(&format!("wpkh({public})"))?;
        let mut psbt = Psbt::from_unsigned_tx(tx).map_err(|e| e.to_string())?;
        for (index, prevout) in prevouts.into_iter().enumerate() {
            psbt.inputs[index].witness_utxo = Some(prevout);
            psbt.update_input_with_descriptor(index, &descriptor).map_err(|e| e.to_string())?;
        }
        Ok(psbt)
    }

    /// Get it signed, then finalize and check.
    fn sign(&self, mut psbt: Psbt, signer: &Signer) -> Result<Prepared, String> {
        let tx = match signer {
            Signer::Others => {
                let summary = self.paid(psbt.unsigned_tx.clone())?.summary(self.network);
                return Ok(Prepared::Unsigned(Box::new(psbt), summary));
            }
            Signer::Node => finalize(self.wallet_sign(&psbt)?).map_err(|e| {
                format!(
                    "the node's wallet cannot sign this alone ({e}). Sign with --account, or write an unsigned PSBT with \
                     --psbt, sign it elsewhere, and send it with `satkiln broadcast`"
                )
            })?,
            Signer::Keys(keys) => {
                psbt.sign(&Keys(keys), secp()).map_err(|(_, e)| format!("signing: {e:?}"))?;
                finalize(psbt).map_err(|e| format!("these keys cannot sign this alone: {e}"))?
            }
        };
        self.check(tx).map(Prepared::Ready)
    }

    fn wallet_sign(&self, psbt: &Psbt) -> Result<Psbt, String> {
        let answer = self.backend.wallet()?.json(&["walletprocesspsbt", &psbt.to_string(), "true", "DEFAULT", "true", "false"])?;
        let signed: Psbt = answer["psbt"].as_str().and_then(|p| p.parse().ok()).ok_or("walletprocesspsbt: no psbt")?;
        if signed.unsigned_tx != psbt.unsigned_tx {
            return Err("the wallet changed the transaction".into());
        }
        Ok(signed)
    }

    /// Look for reasons not to send coins to `lock`, the one of `spec` on this network. `ours` are keys
    /// that we have.
    pub fn review(&self, spec: &Spec, lock: &Lock, ours: &[PublicKey]) -> Result<Review, String> {
        let mut warnings: Vec<_> =
            lock.warnings.iter().map(|w| format!("Miniscript does not consider this lock safe: {w}")).collect();
        for n in lock.absolute_timelocks() {
            let (height, time) = self.backend.tip()?;
            let (now, unit) = if n < 500_000_000 { (height, "height") } else { (time, "time") };
            if now >= u64::from(n) {
                warnings.push(format!("after({n}) has already passed: the chain is at {unit} {now}"));
            }
        }
        let mut notes = vec![];
        if !spec.uses_test_keys(self.network) {
            for name in lock.hashes.values() {
                notes.push(format!("`{name}` must have a preimage of exactly 32 bytes; coins locked to the hash of anything else are lost"));
            }
            let signs = self.signers(lock);
            for (name, key) in lock.keys.values().filter(|(n, _)| !signs.contains(&n)) {
                if !ours.iter().any(|k| k.inner == key.inner) {
                    notes.push(format!("nobody has shown that `{name}` can sign: this wallet cannot. Try it with a small amount first"));
                }
            }
        }
        Ok(Review { warnings, notes })
    }

    /// The keys that the node's wallet can sign for, found by signing for coins that do not exist.
    pub fn signers<'a>(&self, lock: &'a Lock) -> Vec<&'a String> {
        let all: Vec<_> = lock.key_names().cloned().collect();
        let spend = |leaf| {
            let coins = TxOut { value: Amount::ONE_BTC, script_pubkey: lock.spk.clone() };
            let psbt = template(lock, &all, leaf, spec::plain(made_up(), coins.clone()), coins).ok()?;
            self.wallet_sign(&psbt).ok()
        };
        let signed: Vec<_> = [None].into_iter().chain((0..lock.leaves.len()).map(Some)).filter_map(spend).collect();
        let signs = |name: &String| {
            let ours = |key: &XOnlyPublicKey| lock.is_named(key, std::slice::from_ref(name));
            signed.iter().map(|p| &p.inputs[0]).any(|i| {
                i.partial_sigs.keys().any(|k| ours(&k.inner.x_only_public_key().0))
                    || i.tap_script_sigs.keys().any(|(k, _)| ours(k))
                    || i.tap_key_sig.is_some() && i.tap_internal_key.as_ref().is_some_and(ours)
            })
        };
        lock.key_names().filter(|name| signs(name)).collect()
    }

    // ---- spend ----------------------------------------------------------------------------------

    /// The coins to spend: the given ones, or the only recorded ones that are still there.
    pub fn locate(&self, lock: &Lock, given: Option<OutPoint>) -> Result<(OutPoint, TxOut), String> {
        if let Some(outpoint) = given {
            let (output, _) = self.unspent(outpoint)?;
            if output.script_pubkey != lock.spk {
                return Err(format!("{outpoint} is not locked by this script"));
            }
            return Ok((outpoint, output));
        }
        let address = address(lock, self.network)?;
        let live = |outpoints: Vec<OutPoint>| -> Result<Vec<_>, String> {
            let coins = outpoints.into_iter().map(|o| Ok(self.backend.unspent(o)?.map(|coins| (o, coins))));
            coins.filter_map(Result::transpose).collect()
        };
        let recorded = self.record(&address.to_string())?.map(|r| r.outpoints).unwrap_or_default();
        let mut live = match live(recorded)? {
            // Sent by someone else, or with a fee that was bumped.
            none if none.is_empty() => live(self.backend.coins(&address)?.into_iter().map(|c| c.outpoint).collect())?,
            some => some,
        };
        match live.len() {
            0 => Err(format!("no unspent coins at {address}")),
            1 => Ok((live[0].0, live.remove(0).1 .0)),
            _ => {
                let pending = |p: bool| if p { "  (an unconfirmed transaction spends it)" } else { "" };
                let list: Vec<_> = live.iter().map(|(o, (t, p))| format!("\n  {o}  {}{}", t.value, pending(*p))).collect();
                Err(format!("several coins at {address}; pick one with --outpoint:{}", list.concat()))
            }
        }
    }

    /// Spend coins without anyone's keys: with test keys, or with a witness that is given.
    pub fn claim(&self, lock: &Lock, spend: &Spend, (outpoint, coins): (OutPoint, TxOut), to: &Address, fee_rate: Option<f64>)
        -> Result<Checked, String> {
        let rate = self.fee_rate(fee_rate)?;
        let build = |vsize| spec::build(lock, spend, outpoint, coins.value, minus_fee(coins.value, to, vsize, rate)?);
        let vsize = build(0)?.tx.vsize() as u64;
        self.check(build(vsize)?.tx)
    }

    /// Prepare the transaction described by `spend`, paying everything but the fee to `to`.
    #[allow(clippy::too_many_arguments)] // each is one command line option
    pub fn spend(
        &self,
        spec: &Spec,
        spend: &Spend,
        (outpoint, coins): (OutPoint, TxOut),
        to: &Address,
        fee_rate: Option<f64>,
        preimages: &[Vec<u8>],
        signer: &Signer,
    ) -> Result<Prepared, String> {
        let lock = &spec.lock_for(self.network)?;
        let test_keys = spec.uses_test_keys(self.network);
        if let Signer::Keys(keys) = signer {
            if test_keys {
                return Err("this lock has test keys, which need no account. For your own keys, add the table that `satkiln wallet keys` prints".into());
            }
            let ours: Vec<_> = keys.iter().map(|k| k.public_key(secp()).inner.x_only_public_key().0).collect();
            let missing = lock.keys.iter().find(|(key, _)| lock.is_named(key, &spend.sign) && !ours.contains(key));
            if let Some((_, (name, _))) = missing {
                return Err(format!("`{name}` has to sign too, and none of the given accounts has its key"));
            }
        }
        if (test_keys || spec.script.is_some()) && !matches!(signer, Signer::Others) {
            return self.claim(lock, spend, (outpoint, coins), to, fee_rate).map(Prepared::Ready);
        }
        let rate = self.fee_rate(fee_rate)?;

        let (rehearsed, leaf) = rehearse(spec, spend, to.script_pubkey())?;
        // Signatures of other wallets can be a byte longer than ours.
        let vsize = (rehearsed.vsize() + spend.sign.len()) as u64;
        let tx = spec::unsigned(spend, outpoint, minus_fee(coins.value, to, vsize, rate)?);
        let mut psbt = template(lock, &spend.sign, leaf, tx, coins)?;
        // Hardware wallets want it for SegWit v0; nothing else needs it.
        psbt.inputs[0].non_witness_utxo = self.backend.transaction(outpoint.txid);
        for preimage in preimages {
            add_preimage(&mut psbt, lock, preimage)?;
        }
        if test_keys {
            for name in &spend.preimages {
                add_preimage(&mut psbt, lock, &test_preimage(bare(name)))?;
            }
        }
        self.sign(psbt, signer)
    }
}

fn made_up() -> OutPoint { OutPoint::new(Txid::hash(b"satkiln"), 0) }

// ---- PSBTs --------------------------------------------------------------------------------------

/// Where a PSBT says which way of unlocking it is for: the hash of the Taproot leaf, or 32 zeros, then
/// the x-only keys that may be used.
fn route_key() -> ProprietaryKey { ProprietaryKey { prefix: b"satkiln".to_vec(), subtype: 0, key: vec![] } }

/// A PSBT that spends `coins` with signatures by `sign`, through the leaf with that index or the only
/// other way. A wallet may hold keys for other ways too; those must not be used just because they
/// would work, so they are left out, and `finalize` ignores their signatures.
fn template(lock: &Lock, sign: &[String], leaf: Option<usize>, tx: Transaction, coins: TxOut) -> Result<Psbt, String> {
    let desc = lock.descriptor.as_ref().ok_or("only descriptors can be spent with real keys")?;
    if matches!(lock.wrap, spec::Wrap::Bare | spec::Wrap::Sh) {
        return Err("only SegWit and Taproot are supported here; use wsh() or tr()".into());
    }
    let mut psbt = Psbt::from_unsigned_tx(tx).map_err(|e| e.to_string())?;
    psbt.inputs[0].witness_utxo = Some(coins);
    psbt.update_input_with_descriptor(0, desc).map_err(|e| e.to_string())?;
    let input = &mut psbt.inputs[0];
    let script = leaf.map_or(&lock.script, |l| &lock.leaves[l].script);
    // pkh() only has a hash in the script. A wallet needs the key to make sense of it, even one that
    // does not sign, but it does not need to know whose it is.
    let hashed = |key: &[u8]| !script.as_bytes().windows(key.len()).any(|w| w == key);
    input.bip32_derivation.retain(|key, source| {
        let named = lock.is_named(&key.x_only_public_key().0, sign);
        if !named {
            *source = Default::default();
        }
        named || hashed(&key.serialize())
    });
    let used_leaf = leaf.map(|l| TapLeafHash::from_script(&lock.leaves[l].script, LeafVersion::TapScript));
    input.tap_key_origins.retain(|key, (leaves, source)| {
        let named = lock.is_named(key, sign);
        if !named {
            *source = Default::default();
        }
        let known = !leaves.is_empty();
        leaves.retain(|l| Some(*l) == used_leaf);
        named || known && !leaves.is_empty() && hashed(&key.serialize())
    });
    input.tap_scripts.retain(|_, (script, _)| leaf.is_some_and(|l| lock.leaves[l].script == *script));
    if leaf.is_some() {
        input.tap_internal_key = None;
    }
    let mut route = used_leaf.map_or([0; 32], |l| l.to_byte_array()).to_vec();
    for key in desc.iter_pk().map(|k| k.to_x_only_pubkey()).filter(|k| lock.is_named(k, sign)) {
        route.extend(key.serialize());
    }
    input.proprietary.insert(route_key(), route);
    Ok(psbt)
}

/// Make sure that input `index` is unlocked the way the PSBT was made for, if it says so. Signatures
/// for other ways are dropped. A signer that already finalized chose alone, so its choice is checked.
fn follow_route(psbt: &mut Psbt, index: usize) -> Result<(), String> {
    let Some(route) = psbt.inputs[index].proprietary.get(&route_key()) else { return Ok(()) };
    let damaged = || "the satkiln entry of this PSBT is damaged".to_string();
    let mut parts = route.chunks(32);
    let leaf = TapLeafHash::from_slice(parts.next().ok_or_else(damaged)?).map_err(|_| damaged())?;
    let leaf = Some(leaf).filter(|l| *l != TapLeafHash::all_zeros());
    let keys = parts.map(XOnlyPublicKey::from_slice).collect::<Result<Vec<_>, _>>().map_err(|_| damaged())?;

    if let Some(witness) = &psbt.inputs[index].final_script_witness {
        return if used_route(psbt, index, &witness.to_vec(), leaf, &keys)? {
            Ok(())
        } else {
            Err("the signer unlocked it in another way than the one that was asked for".into())
        };
    }
    let input = &mut psbt.inputs[index];
    input.partial_sigs.retain(|key, _| keys.contains(&key.inner.x_only_public_key().0));
    input.tap_script_sigs.retain(|(key, _), _| keys.contains(key));
    if leaf.is_some() {
        input.tap_key_sig = None;
    }
    Ok(())
}

/// Does a finished witness use this leaf (or the key path), and only signatures by these keys?
fn used_route(
    psbt: &Psbt,
    index: usize,
    witness: &[Vec<u8>],
    leaf: Option<TapLeafHash>,
    keys: &[XOnlyPublicKey],
) -> Result<bool, String> {
    let coins: Option<Vec<_>> = psbt.inputs.iter().map(|i| i.witness_utxo.clone()).collect();
    let coins = coins.ok_or("the signer removed the coins being spent from the PSBT")?;
    let spk = &coins[index].script_pubkey;
    let mut cache = SighashCache::new(&psbt.unsigned_tx);
    if spk.is_p2tr() {
        let (Some(leaf), [items @ .., script, control]) = (leaf, witness) else {
            return Ok(leaf.is_none() && witness.len() == 1);
        };
        let version = ControlBlock::decode(control).map_err(|e| e.to_string())?.leaf_version;
        if TapLeafHash::from_script(Script::from_bytes(script), version) != leaf {
            return Ok(false);
        }
        for sig in items.iter().filter_map(|i| bitcoin::taproot::Signature::from_slice(i).ok()) {
            let hash = cache
                .taproot_script_spend_signature_hash(index, &Prevouts::All(&coins), leaf, sig.sighash_type)
                .map_err(|e| e.to_string())?;
            if !keys.iter().any(|k| secp().verify_schnorr(&sig.signature, &Message::from(hash), k).is_ok()) {
                return Ok(false);
            }
        }
        return Ok(true);
    }
    let Some((script, items)) = witness.split_last() else { return Ok(false) };
    let script = Script::from_bytes(script);
    if *spk != script.to_p2wsh() && *spk != script.to_p2wsh().to_p2sh() {
        return Ok(true); // a key hash can only be unlocked in one way
    }
    for sig in items.iter().filter_map(|i| bitcoin::ecdsa::Signature::from_slice(i).ok()) {
        let hash =
            cache.p2wsh_signature_hash(index, script, coins[index].value, sig.sighash_type).map_err(|e| e.to_string())?;
        let by = |k: &XOnlyPublicKey| {
            // The x coordinate leaves two possible keys.
            [Parity::Even, Parity::Odd]
                .into_iter()
                .any(|p| secp().verify_ecdsa(&Message::from(hash), &sig.signature, &k.public_key(p)).is_ok())
        };
        if !keys.iter().any(by) {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Go through the whole PSBT route with test keys, to find out before it matters whether it works.
/// Returns the transaction, which has the size of the real one, and the index of the leaf it uses.
fn rehearse(spec: &Spec, spend: &Spend, to: ScriptBuf) -> Result<(Transaction, Option<usize>), String> {
    if spend.witness.is_some() {
        return Err(format!("\"{}\" has an explicit witness, which only works with test keys; describe it with `sign`", spend.name));
    }
    let lock = spec.lock()?;
    let coins = TxOut { value: Amount::from_sat(spec.amount), script_pubkey: lock.spk.clone() };
    let outcome = spec::run(&lock, spend, coins.value)?;
    let witness = outcome.built.tx.input[0].witness.to_vec();
    let used = witness.len().checked_sub(2).map(|i| witness[i].as_slice());
    let leaf = lock.leaves.iter().position(|l| Some(l.script.as_bytes()) == used);

    let tx = spec::unsigned(spend, made_up(), TxOut { value: coins.value, script_pubkey: to });
    let mut psbt = template(&lock, &spend.sign, leaf, tx, coins.clone())?;
    for name in &spend.preimages {
        add_preimage(&mut psbt, &lock, &test_preimage(bare(name)))?;
    }
    psbt.sign(&Keys(&test_keys(&spend.sign)), secp()).map_err(|(_, e)| format!("signing: {e:?}"))?;
    let tx = finalize(psbt)?;
    match engine::verify(&tx, 0, &[coins], engine::flags::ALL).error {
        None => Ok((tx, leaf)),
        Some(e) => Err(format!("the result is invalid: {e}")),
    }
}

fn test_keys(names: &[String]) -> Vec<PrivateKey> {
    names.iter().map(|n| PrivateKey::new(test_key(bare(n)).secret_key(), Network::Regtest)).collect()
}

/// Lets a PSBT find these keys.
struct Keys<'a>(&'a [PrivateKey]);

impl GetKey for Keys<'_> {
    type Error = std::convert::Infallible;
    fn get_key<C: Signing>(&self, request: KeyRequest, _: &Secp256k1<C>) -> Result<Option<PrivateKey>, Self::Error> {
        let wanted = match request {
            KeyRequest::Pubkey(key) => key.inner.x_only_public_key().0,
            KeyRequest::XOnlyPubkey(key) => key,
            _ => return Ok(None),
        };
        Ok(self.0.iter().find(|k| k.inner.x_only_public_key(secp()).0 == wanted).copied())
    }
}

impl Checked {
    pub fn tx(&self) -> &Transaction { &self.0.tx }
    pub fn fee(&self) -> Amount { self.0.fee }

    pub fn summary(&self, network: Network) -> String {
        let rate = self.0.fee.to_sat() as f64 / self.0.tx.vsize() as f64;
        format!("{} ({rate:.1} sat/vB)", self.0.summary(network))
    }
}

impl Paid {
    fn summary(&self, network: Network) -> String {
        let mut text = format!("network  {}\ntxid     {}\n", network_name(network), self.tx.compute_txid());
        if self.replaces {
            text += "note     replaces an unconfirmed transaction that spends the same coins\n";
        }
        for (input, prevout) in self.tx.input.iter().zip(&self.prevouts) {
            text += &format!("from     {}  {}\n", input.previous_output, prevout.value);
        }
        for output in &self.tx.output {
            let to = Address::from_script(&output.script_pubkey, network)
                .map_or_else(|_| format!("script {}", output.script_pubkey.to_hex_string()), |a| a.to_string());
            text += &format!("to       {to}  {}\n", output.value);
        }
        text + &format!("fee      {} sats", self.fee.to_sat())
    }
}

pub fn address(lock: &Lock, network: Network) -> Result<Address, String> {
    Address::from_script(&lock.spk, network).map_err(|_| "this output type has no address".into())
}

/// Give a PSBT the preimage of one of the lock's hashes.
/// The hash of the fragment `sha256`, `hash256`, `ripemd160` or `hash160`.
pub fn hash(fragment: &str, preimage: &[u8]) -> Vec<u8> {
    match fragment {
        "sha256" => sha256::Hash::hash(preimage).to_byte_array().into(),
        "hash256" => sha256d::Hash::hash(preimage).to_byte_array().into(),
        "ripemd160" => ripemd160::Hash::hash(preimage).to_byte_array().into(),
        _ => hash160::Hash::hash(preimage).to_byte_array().into(),
    }
}

pub fn is_preimage(preimage: &[u8], fragment: &str, digest: &[u8]) -> bool { hash(fragment, preimage) == digest }

fn add_preimage(psbt: &mut Psbt, lock: &Lock, preimage: &[u8]) -> Result<(), String> {
    if preimage.len() != 32 {
        return Err(format!("a --preimage has {} bytes, but Miniscript locks only accept 32", preimage.len()));
    }
    let input = &mut psbt.inputs[0];
    let mut used = false;
    for (fragment, hash) in lock.hashes.keys() {
        if !is_preimage(preimage, fragment, hash) {
            continue;
        }
        used = true;
        let value = preimage.to_vec();
        match *fragment {
            "sha256" => drop(input.sha256_preimages.insert(sha256::Hash::hash(preimage), value)),
            "hash256" => drop(input.hash256_preimages.insert(sha256d::Hash::hash(preimage), value)),
            "ripemd160" => drop(input.ripemd160_preimages.insert(ripemd160::Hash::hash(preimage), value)),
            _ => drop(input.hash160_preimages.insert(hash160::Hash::hash(preimage), value)),
        }
    }
    if used { Ok(()) } else { Err("a --preimage matches no hash in the script".into()) }
}

/// Turn a signed PSBT into a transaction.
fn finalize(mut psbt: Psbt) -> Result<Transaction, String> {
    (0..psbt.inputs.len()).try_for_each(|i| follow_route(&mut psbt, i))?;
    let mut last_resort = psbt.clone();
    if let Err(errors) = psbt.finalize_mut(secp()) {
        // Like the tests: a malleable witness is better than none. Such locks were warned about.
        if last_resort.finalize_mall_mut(secp()).is_err() {
            return Err(errors.iter().map(ToString::to_string).collect::<Vec<_>>().join("; "));
        }
        psbt = last_resort;
    }
    // The fee is checked by `Chain::check`, against the node's view of the inputs.
    Ok(psbt.extract_tx_unchecked_fee_rate())
}

/// Read a signed transaction: a file or literal text, as a PSBT (binary or base64) or as hex.
pub fn read_signed(source: &str) -> Result<Transaction, String> {
    match parse_transaction(source)? {
        Parsed::Tx(tx) => Ok(tx),
        Parsed::Psbt(psbt) => finalize(*psbt).map_err(|e| format!("this PSBT is not fully signed, or not as asked: {e}")),
    }
}

pub enum Parsed { Tx(Transaction), Psbt(Box<Psbt>) }

pub fn parse_transaction(source: &str) -> Result<Parsed, String> {
    let bytes = if Path::new(source).is_file() {
        std::fs::read(source).map_err(|e| format!("{source}: {e}"))?
    } else {
        source.as_bytes().to_vec()
    };
    if let Ok(psbt) = Psbt::deserialize(&bytes) {
        return Ok(Parsed::Psbt(Box::new(psbt)));
    }
    if let Ok(text) = std::str::from_utf8(&bytes) {
        if let Ok(psbt) = text.trim().parse::<Psbt>() {
            return Ok(Parsed::Psbt(Box::new(psbt)));
        }
        if let Ok(tx) = deserialize_hex(text.trim()) {
            return Ok(Parsed::Tx(tx));
        }
    }
    deserialize(&bytes).map(Parsed::Tx).map_err(|_| "neither a PSBT nor a transaction, nor a file with one".into())
}

/// Witnesses to try for each `[[never]]`: a few seconds at most.
pub const SEARCH_LIMIT: usize = 100_000;

/// Every consensus test in the file must pass before real coins are locked by it. With real keys, the
/// valid spends must also work the way real ones are made, through a PSBT. At least one has to: a lock
/// that nobody was shown to open may keep its coins forever. Returns the names of the valid spends
/// that only work with test keys.
pub fn self_test(spec: &Spec, network: Network) -> Result<Vec<String>, String> {
    let lock = spec.lock()?;
    let (mut opened, mut only_tests) = (false, vec![]);
    for spend in &spec.spend {
        let outcome = spec::run(&lock, spend, Amount::from_sat(spec.amount))?;
        if outcome.result() != spend.expect {
            return Err(format!("its own test fails: \"{}\" gives {}, not {}", spend.name, outcome.result(), spend.expect));
        }
        if spend.expect != "ok" {
            continue;
        }
        if !spec.uses_test_keys(network) {
            if spend.witness.is_some() && (spec.script.is_none() || spend.has_test_values()) {
                only_tests.push(spend.name.clone());
                continue;
            }
            if spec.script.is_none() {
                rehearse(spec, spend, lock.spk.clone())
                    .map_err(|e| format!("\"{}\" passes its test, but would not work with real keys: {e}", spend.name))?;
            }
        }
        opened = true;
    }
    if !opened {
        let kind = if spec.script.is_some() { "no <sig:...> or <preimage:...>" } else { "without `witness`" };
        return Err(format!("no [[spend]] shows that this lock can be opened (one with expect = \"ok\" and {kind})"));
    }
    for never in &spec.never {
        if !crate::search::never(spec, &lock, never, SEARCH_LIMIT)?.is_safe(&lock) {
            return Err(format!("its own test fails: \"{}\" is possible or could not be ruled out", never.name));
        }
    }
    Ok(only_tests)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn spec(descriptor: &str, spend: &str) -> Spec {
        format!("descriptor='{descriptor}'\n[[spend]]\nname='x'\nexpect='ok'\n{spend}").parse().unwrap()
    }

    /// Sign for every way of unlocking, as a wallet that ignores what it was told would. Only the
    /// way that the spend describes may be used.
    #[test]
    fn signatures_for_other_ways_are_ignored() {
        for lock in [
            "wsh(or_d(pk(@cold),and_v(v:pk(@hot),older(2))))",
            "wsh(or_d(pkh(@cold),and_v(v:pk(@hot),older(2))))",
            "sh(wsh(or_d(pk(@cold),and_v(v:pk(@hot),older(2)))))",
            "tr(@cold,{pk(@cold),and_v(v:pk(@hot),older(2))})",
        ] {
            let spec = spec(lock, "sign=['hot']\nsequence=2");
            let (lock, spend) = (spec.lock().unwrap(), &spec.spend[0]);
            let coins = TxOut { value: Amount::ONE_BTC, script_pubkey: lock.spk.clone() };
            let (rehearsed, leaf) = rehearse(&spec, spend, lock.spk.clone()).unwrap();
            let tx = spec::unsigned(spend, made_up(), coins.clone());
            let everyone = ["hot".to_string(), "cold".to_string()];

            // What the wallet is offered: only the key named by the spend.
            let mut ours = template(&lock, &spend.sign, leaf, tx.clone(), coins.clone()).unwrap();
            let input = &ours.inputs[0];
            let offered = input.bip32_derivation.values().chain(input.tap_key_origins.values().map(|(_, s)| s));
            assert_eq!(offered.filter(|s| **s != Default::default()).count(), 1);
            assert!(input.tap_scripts.len() <= 1 && input.tap_internal_key.is_none());
            ours.sign(&Keys(&test_keys(&spend.sign)), secp()).unwrap();
            assert_eq!(finalize(ours.clone()).unwrap().vsize(), rehearsed.vsize());

            // A signer may finalize by itself, which is fine if it did what was asked.
            let mut finished = ours.clone();
            finished.finalize_mut(secp()).unwrap();
            assert_eq!(finalize(finished).unwrap().vsize(), rehearsed.vsize());

            // What it could sign anyway.
            for index in [None].into_iter().chain((0..lock.leaves.len()).map(Some)) {
                let mut other = template(&lock, &everyone, index, tx.clone(), coins.clone()).unwrap();
                other.sign(&Keys(&test_keys(&everyone)), secp()).unwrap();
                let mut finished = ours.clone();
                let mut all = other.clone();
                all.finalize_mut(secp()).unwrap();
                finished.inputs[0].final_script_witness = all.inputs[0].final_script_witness.clone();
                // Leaf 1 is the one that was asked for, everything else is not.
                let asked = index.is_some() && lock.leaves[index.unwrap()].script.as_bytes().ends_with(&[0xb2]);
                assert_eq!(finalize(finished).is_ok(), asked, "{index:?}");
                let (to, from) = (&mut ours.inputs[0], &other.inputs[0]);
                to.partial_sigs.extend(from.partial_sigs.clone());
                to.tap_script_sigs.extend(from.tap_script_sigs.clone());
                to.tap_scripts.extend(from.tap_scripts.clone());
                to.tap_key_sig = to.tap_key_sig.or(from.tap_key_sig);
            }
            let signatures = ours.inputs[0].partial_sigs.len() + ours.inputs[0].tap_script_sigs.len();
            assert!(signatures >= 2, "this test needs signatures by both keys");
            // A PSBT that comes back from elsewhere is text.
            let back: Psbt = ours.to_string().parse().unwrap();
            let tx = finalize(back).unwrap();
            assert_eq!(tx.vsize(), rehearsed.vsize(), "another way was used");
            assert!(engine::verify(&tx, 0, &[coins], engine::flags::ALL).is_ok());
        }
    }

    #[test]
    fn the_rehearsal_covers_what_tests_allow() {
        let ok = |lock: &str, spend: &str| rehearse(&spec(lock, spend), &spec(lock, spend).spend[0], ScriptBuf::new()).map(|_| ());
        // Only a malleable witness opens this one.
        ok("wsh(and_v(v:pk(@a),or_d(sha256(@s),older(2))))", "sign=['a']\nsequence=2").unwrap();
        ok("wpkh(@a)", "sign=['a']").unwrap();
        ok("sh(wpkh(@a))", "sign=['a']").unwrap();
        ok("sh(wsh(multi(2,@a,@b,@c)))", "sign=['a','c']").unwrap();
        ok("wsh(sortedmulti(2,@a,@b,@c))", "sign=['b','c']").unwrap();
        ok("tr(@a)", "sign=['a']").unwrap();
        ok("tr(@a,{pk(@a),and_v(v:pk(@b),older(2))})", "sign=['a']").unwrap();
        ok("tr(@a,{pk(@a),and_v(v:pk(@b),older(2))})", "sign=['a']\nleaf='pk(@a)'").unwrap();
        ok("tr(@nums,or_d(pkh(@b),and_v(v:pkh(@a),older(2))))", "sign=['a']\nsequence=2").unwrap();
        ok("tr(@nums,{pk(@a),multi_a(2,@a,@b,@c)})", "sign=['a','c']\nleaf='multi_a(2,@a,@b,@c)'").unwrap();
        ok("wsh(andor(pk(@bob),sha256(@s),and_v(v:pkh(@alice),after(9))))", "sign=['alice']\nlocktime=9").unwrap();
        ok("wsh(and_v(v:pk(@a),hash160(@s)))", "sign=['a']\npreimages=['s']").unwrap();
        assert!(ok("wsh(pk(@a))", "witness=['<sig:a>']").unwrap_err().contains("explicit witness"));
        for old in ["sh(multi(1,@a,@b))", "pkh(@a)"] {
            assert!(ok(old, "sign=['a']").unwrap_err().contains("only SegWit and Taproot"));
        }
    }

    /// Without a signature, only the leaf itself tells which way was used.
    #[test]
    fn a_leaf_without_signatures_is_another_way() {
        let spec = spec("tr(@nums,{pk(@a),sha256(@s)})", "sign=['a']");
        let (lock, spend) = (spec.lock().unwrap(), &spec.spend[0]);
        let coins = TxOut { value: Amount::ONE_BTC, script_pubkey: lock.spk.clone() };
        let mut psbt = template(&lock, &spend.sign, Some(0), spec::plain(made_up(), coins.clone()), coins).unwrap();
        let leaf = &lock.leaves[1];
        let witness = [test_preimage("s").to_vec(), leaf.script.to_bytes(), leaf.control.serialize()];
        psbt.inputs[0].final_script_witness = Some(bitcoin::Witness::from_slice(&witness));
        assert!(finalize(psbt).unwrap_err().contains("another way"));
    }

    #[test]
    fn a_lock_must_be_shown_to_open() {
        let test = |text: &str| self_test(&text.parse().unwrap(), Network::Signet);
        let stuck = "descriptor='tr(@nums,multi_a(2,@a,@nums))'\n[[spend]]\nname='x'\nleaf='multi_a(2,@a,@nums)'\n\
                     witness=['<>','<sig:a>']\nexpect='EVAL_FALSE'";
        assert!(test(stuck).unwrap_err().contains("no [[spend]] shows"));
        let explicit = "descriptor='wsh(pk(@a))'\n[[spend]]\nname='x'\nwitness=['<sig:a>']\nexpect='ok'";
        assert!(test(explicit).unwrap_err().contains("no [[spend]] shows"));
        let both = format!("{explicit}\n[[spend]]\nname='y'\nsign=['a']\nexpect='ok'");
        assert_eq!(test(&both).unwrap(), ["x"]);
        // Passes its test, but only the rehearsal shows that `spend` could not take the coins out again.
        let old = "descriptor='sh(multi(1,@a,@b))'\n[[spend]]\nname='x'\nsign=['a']\nexpect='ok'";
        assert!(test(old).unwrap_err().contains("would not work with real keys"));
    }

    #[test]
    fn preimages_have_32_bytes() {
        let spec = spec("wsh(and_v(v:pk(@a),sha256(@s)))", "sign=['a']\npreimages=['s']");
        let mut lock = spec.lock().unwrap();
        let short = b"correct horse battery staple";
        lock.hashes = BTreeMap::from([(("sha256", sha256::Hash::hash(short).to_byte_array().to_vec()), "s".to_string())]);
        let coins = TxOut { value: Amount::ONE_BTC, script_pubkey: lock.spk.clone() };
        let mut psbt = template(&lock, &[], None, spec::plain(made_up(), coins.clone()), coins).unwrap();
        assert!(add_preimage(&mut psbt, &lock, short).unwrap_err().contains("28 bytes"));
        assert!(add_preimage(&mut psbt, &lock, &[1; 32]).unwrap_err().contains("matches no hash"));
    }
}
