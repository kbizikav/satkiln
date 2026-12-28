//! `*.kiln.toml` files: a lock (descriptor or raw script) and the spends that must or must not work.

use crate::{
    asm::{self, from_hex, to_hex},
    engine::{self, flags, SigVersion, Verdict, ERRORS},
};
use bitcoin::{
    absolute,
    hashes::{hash160, ripemd160, sha256, Hash},
    key::TapTweak,
    opcodes::{all::{OP_CLTV, OP_CODESEPARATOR, OP_CSV, OP_PUSHNUM_NEG1}, Opcode},
    script::{read_scriptint, Builder, Instruction, PushBytesBuf},
    secp256k1::{All, Keypair, Message, Secp256k1, SecretKey},
    sighash::{Prevouts, SighashCache},
    taproot::{ControlBlock, LeafVersion, TaprootBuilder},
    transaction, Amount, EcdsaSighashType, Network, OutPoint, PrivateKey, PublicKey, ScriptBuf, Sequence, TapLeafHash, TapNodeHash,
    TapSighashType, Transaction, TxIn, TxOut, Txid, Witness, XOnlyPublicKey,
};
use miniscript::{
    descriptor::{ShInner, SinglePubKey, Wsh, WshInner},
    expression::{FromTree, Tree},
    hash256,
    miniscript::analyzable::ExtParams,
    DefiniteDescriptorKey, Descriptor, DescriptorPublicKey, ForEachKey, FromStrKey, Miniscript, MiniscriptKey, Satisfier, ScriptContext,
    Tap, ToPublicKey, TranslateErr, Translator,
};
use serde::Deserialize;
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    path::Path,
    str::FromStr,
    sync::OnceLock,
};

/// BIP341's "nothing up my sleeve" point: nobody knows its private key. Written `@nums`.
pub const NUMS: &str = "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0";

pub fn secp() -> &'static Secp256k1<All> {
    static S: OnceLock<Secp256k1<All>> = OnceLock::new();
    S.get_or_init(Secp256k1::new)
}

/// The key behind `@name` in tests. Anyone can derive it: never use it outside regtest.
pub fn test_key(name: &str) -> Keypair {
    let secret = sha256::Hash::hash(format!("satkiln-test-key:{name}").as_bytes());
    Keypair::from_secret_key(secp(), &SecretKey::from_slice(secret.as_byte_array()).expect("a hash is a valid key"))
}

/// The preimage behind `sha256(@name)` and the other hash fragments in tests.
pub fn test_preimage(name: &str) -> [u8; 32] {
    sha256::Hash::hash(format!("satkiln-test-preimage:{name}").as_bytes()).to_byte_array()
}

// ---- file format --------------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Spec {
    /// Output descriptor with `@name` for keys and hashes.
    pub descriptor: Option<String>,
    /// Raw script assembly, for scripts that are not Miniscript.
    pub script: Option<String>,
    /// How `script` is wrapped into an output.
    pub wrap: Option<Wrap>,
    /// Value of the output being spent, in sats.
    #[serde(default = "default_amount")]
    pub amount: u64,
    /// `[keys.signet]` and so on: the real key or hash behind each `@name` on that network.
    #[serde(default)]
    pub keys: BTreeMap<String, BTreeMap<String, String>>,
    #[serde(default)]
    pub spend: Vec<Spend>,
    #[serde(default)]
    pub never: Vec<Never>,
    /// The file itself, to recognize test keys that go by other names.
    #[serde(skip)]
    pub text: String,
}

/// Something that must be impossible: whoever holds only these keys and preimages can never spend.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Never {
    pub name: String,
    #[serde(default)]
    pub keys: Vec<String>,
    #[serde(default)]
    pub preimages: Vec<String>,
    /// `older(n)` and `after(n)`, as in Miniscript: it must hold until these are reached. A limit of
    /// one kind says nothing about the other, so an `after` limit alone allows coins of any age.
    #[serde(default)]
    pub before: Vec<String>,
}

/// Where `@names` come from.
#[derive(Clone, Copy)]
pub enum Keys<'a> {
    Test,
    /// `public` holds keys and hashes that everyone knows the secret of.
    Real { network: Network, table: &'a BTreeMap<String, String>, public: &'a BTreeSet<Vec<u8>> },
}

/// The name of a network in files and on the command line.
pub fn network_name(network: Network) -> &'static str {
    if network == Network::Bitcoin { "mainnet" } else { network.to_core_arg() }
}

fn network_by_name(name: &str) -> Option<Network> {
    [Network::Bitcoin, Network::Signet, Network::Testnet4, Network::Regtest].into_iter().find(|n| network_name(*n) == name)
}

fn default_amount() -> u64 { 100_000_000 }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Wrap {
    Bare,
    Sh,
    Wsh,
    ShWsh,
    Tr,
    #[serde(skip)]
    Wpkh,
    #[serde(skip)]
    ShWpkh,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Spend {
    pub name: String,
    /// Keys that sign.
    #[serde(default)]
    pub sign: Vec<String>,
    /// Keys whose signature is attempted with the wrong private key.
    #[serde(default)]
    pub forge: Vec<String>,
    /// Hash preimages that are known.
    #[serde(default)]
    pub preimages: Vec<String>,
    /// Exact witness items, instead of letting Miniscript build them. The script itself is implied.
    #[serde(default, deserialize_with = "witness")]
    pub witness: Option<Vec<String>>,
    /// Taproot leaf to spend, written as in the descriptor.
    pub leaf: Option<String>,
    #[serde(default = "default_sequence")]
    pub sequence: u32,
    #[serde(default)]
    pub locktime: u32,
    /// `ok`, or the reason the spend must fail.
    pub expect: String,
    /// What a node must answer with `--policy`: `ok` (the default) or part of its reject reason.
    pub policy: Option<String>,
    /// Age of the output with `--policy`. By default just enough for `sequence`.
    pub confirmations: Option<u32>,
}

fn default_sequence() -> u32 { Sequence::ENABLE_RBF_NO_LOCKTIME.0 }

/// Text written like a script, or a list of items in hex.
fn witness<'de, D: serde::Deserializer<'de>>(from: D) -> Result<Option<Vec<String>>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Form {
        Text(String),
        Items(Vec<String>),
    }
    match Form::deserialize(from)? {
        Form::Text(text) => asm::witness_items(&text).map(Some).map_err(serde::de::Error::custom),
        Form::Items(items) => Ok(Some(items)),
    }
}

impl Spend {
    /// Does the explicit witness have test signatures, keys or preimages, such as `<sig:hot>`?
    pub fn has_test_values(&self) -> bool { self.witness.iter().flatten().any(|item| item.contains(':')) }

    /// One that must work with this witness, written like a script.
    pub fn with_witness(text: &str) -> Result<Spend, String> {
        Ok(Spend {
            name: "--witness".into(),
            sign: vec![],
            forge: vec![],
            preimages: vec![],
            witness: Some(asm::witness_items(text)?),
            leaf: None,
            sequence: default_sequence(),
            locktime: 0,
            expect: "ok".into(),
            policy: None,
            confirmations: None,
        })
    }
}

impl Spec {
    /// The names of keys and of hashes in a descriptor.
    pub fn names_in(descriptor: &str) -> Result<(Vec<String>, Vec<String>), String> {
        let lock = Lock::from_descriptor(descriptor, Keys::Test)?;
        let sorted = |names: BTreeSet<&String>| names.into_iter().cloned().collect();
        Ok((sorted(lock.key_names().collect()), sorted(lock.hashes.values().collect())))
    }

    /// The file that someone would write for this descriptor. `table` has the real keys and hashes, and is
    /// empty for test keys. The only [[spend]] is by `sign` with `preimages`, the way that waits least.
    pub fn of_descriptor(descriptor: &str, network: Network, table: &BTreeMap<String, String>, sign: &[String], preimages: &[String])
        -> Result<Spec, String> {
        let lock = Lock::from_descriptor(descriptor, Keys::Test)?;
        let sorted = |op, none| std::iter::once(none).chain(lock.timelocks(op).into_iter().collect::<BTreeSet<_>>()).collect::<Vec<_>>();
        let (older, after) = (sorted(OP_CSV, default_sequence()), sorted(OP_CLTV, 0));
        let mut spend = Spend { witness: None, sign: sign.into(), preimages: preimages.into(), ..Spend::with_witness("")? };
        let works = older.iter().flat_map(|o| after.iter().map(move |a| (*o, *a))).find(|(sequence, locktime)| {
            (spend.sequence, spend.locktime) = (*sequence, *locktime);
            run(&lock, &spend, Amount::from_sat(default_amount())).is_ok_and(|outcome| outcome.verdict.is_ok())
        });
        let Some((sequence, locktime)) = works else {
            let who = sign.iter().chain(preimages).map(|n| format!("`{n}`")).collect::<Vec<_>>().join(", ");
            let why = if who.is_empty() { "there is no signature to unlock this descriptor with".into() } else {
                format!("{who} cannot unlock this descriptor, however long they wait")
            };
            let text: String = descriptor.split_whitespace().collect();
            let unnamed = parse_descriptor(&text)?.for_any_key(|k: &String| !k.starts_with('@') && k != NUMS);
            let hint = if unnamed { "\n(a key without a name cannot sign: write @NAME in the descriptor, and give the key with --key NAME=02...)" } else { "" };
            return Err(why + hint);
        };
        let mut text = format!("descriptor = {descriptor:?}\n\n[[spend]]\nname = \"--descriptor\"\nsign = {sign:?}\npreimages = {preimages:?}\n\
                                sequence = {sequence}\nlocktime = {locktime}\nexpect = \"ok\"\n");
        if !table.is_empty() {
            text += &format!("\n[keys.{}]\n", network_name(network));
            table.iter().for_each(|(name, value)| text += &format!("{name:?} = {value:?}\n"));
        }
        text.parse()
    }

    pub fn load(path: &Path) -> Result<Spec, String> {
        let text = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
        text.parse()
    }

    fn validate(&self) -> Result<(), String> {
        let lock = self.lock()?;
        for (network, table) in &self.keys {
            let Some(on) = network_by_name(network) else {
                return Err(format!("[keys.{network}]: the networks are mainnet, signet, testnet4 and regtest"));
            };
            let known = |n: &String| lock.keys.values().any(|(k, _)| k == n) || lock.hashes.values().any(|h| h == n);
            if let Some(name) = table.keys().find(|n| !known(n)) {
                return Err(format!("[keys.{network}]: `{name}` is not in the script"));
            }
            for name in lock.key_names() {
                if let Some(value) = table.get(name) {
                    real_key(name, value, on).map_err(|e| format!("[keys.{network}]: {e}"))?;
                }
            }
        }
        if self.spend.is_empty() {
            return Err("no [[spend]] in this file, so nothing would be tested".into());
        }
        for n in &self.never {
            let fail = |e: String| Err(format!("never \"{}\": {e}", n.name));
            if let Some(key) = n.keys.iter().find(|k| !lock.keys.values().any(|(n, _)| n == bare(k))) {
                return fail(format!("key `{key}` is not in the script"));
            }
            if let Some(p) = n.preimages.iter().find(|p| !lock.hashes.values().any(|n| n == bare(p))) {
                return fail(format!("no hash of `{p}` is in the script"));
            }
            if let Err(e) = crate::search::Limits::parse(&n.before) {
                return fail(e);
            }
        }
        for (i, s) in self.spend.iter().enumerate() {
            let fail = |e: String| Err(format!("spend \"{}\": {e}", s.name));
            if self.spend[..i].iter().any(|o| o.name == s.name) {
                return fail("another spend has the same name".into());
            }
            if s.expect != "ok" && !ERRORS[1..].contains(&s.expect.as_str()) {
                return fail(format!(
                    "expect = \"{}\" is neither \"ok\" nor a failure reason. A failing spend must name its reason, \
                     so that it cannot pass for the wrong one. Common reasons: EVAL_FALSE, UNSATISFIED_LOCKTIME, \
                     SCHNORR_SIG, EQUALVERIFY, INVALID_STACK_OPERATION, WITNESS_PROGRAM_MISMATCH",
                    s.expect
                ));
            }
            if s.expect != "ok" && (s.policy.is_some() || s.confirmations.is_some()) {
                return fail("`policy` and `confirmations` only apply to spends that consensus accepts".into());
            }
            for key in s.sign.iter().chain(&s.forge) {
                if !lock.keys.values().any(|(n, _)| n == bare(key)) {
                    return fail(format!("key `{key}` is not in the script"));
                }
            }
            for p in &s.preimages {
                if !lock.hashes.values().any(|n| n == bare(p)) {
                    return fail(format!("no hash of `{p}` is in the script"));
                }
            }
            if s.witness.is_some() && !(s.sign.is_empty() && s.forge.is_empty() && s.preimages.is_empty()) {
                return fail("`witness` is exact; use <sig:key> in it instead of sign, forge or preimages".into());
            }
            if s.witness.is_none() && self.script.is_some() {
                return fail("a raw `script` needs an explicit `witness`".into());
            }
            if let Err(e) = lock.leaf(s.leaf.as_deref()) {
                return fail(e);
            }
        }
        Ok(())
    }

    /// The lock with test keys.
    pub fn lock(&self) -> Result<Lock, String> {
        match (&self.descriptor, &self.script, self.wrap) {
            (Some(d), None, None) => Lock::from_descriptor(d, Keys::Test),
            (None, Some(s), Some(w)) => Lock::from_script(s, w),
            (None, Some(_), None) => Err("`script` needs `wrap`: bare, sh, wsh, sh-wsh or tr".into()),
            (Some(_), None, Some(_)) => Err("`wrap` only applies to `script`".into()),
            _ => Err("write either `descriptor` or `script`".into()),
        }
    }

    /// Regtest uses test keys, unless the file has a table with others.
    pub fn uses_test_keys(&self, network: Network) -> bool {
        network == Network::Regtest && !self.keys.contains_key(network_name(network))
    }

    /// The lock for a network: test keys on regtest, only real keys anywhere else.
    pub fn lock_for(&self, network: Network) -> Result<Lock, String> {
        if self.uses_test_keys(network) {
            return self.lock();
        }
        let Some(descriptor) = &self.descriptor else {
            return self.lock()?.without_test_values(network);
        };
        let none = BTreeMap::new();
        let table = self.keys.get(network_name(network)).unwrap_or(&none);
        let keys = Keys::Real { network, table, public: &self.public_values()? };
        let lock = Lock::from_descriptor(descriptor, keys).map_err(|e| hide_keys(&e))?;
        if matches!(lock.wrap, Wrap::Bare | Wrap::Sh) {
            return Err("only SegWit and Taproot descriptors are supported with real keys".into());
        }
        Ok(lock)
    }

    /// Test keys, and hashes of test preimages, for every word that could be their name. A test key
    /// cannot be told from a real one without its name, so this catches mistakes, not intent.
    fn public_values(&self) -> Result<BTreeSet<Vec<u8>>, String> {
        const USUAL: &str = "a b c d e alice bob carol charlie dave eve hot cold backup recovery key owner user \
                             secret preimage hash watcher server client savings";
        let lock = self.lock()?;
        let split = |t: &'static str| t.split_whitespace();
        let words = self.text.split(|c: char| !c.is_alphanumeric() && c != '_' && c != '-').filter(|w| !w.is_empty());
        let names = lock.key_names().chain(lock.hashes.values()).map(String::as_str);
        let mut out = BTreeSet::new();
        for name in words.chain(names).chain(split(USUAL)).collect::<BTreeSet<_>>() {
            let preimage = test_preimage(name);
            out.insert(test_key(name).x_only_public_key().0.serialize().to_vec());
            out.insert(sha256::Hash::hash(&preimage).to_byte_array().to_vec());
            out.insert(hash256::Hash::hash(&preimage).to_byte_array().to_vec());
            out.insert(ripemd160::Hash::hash(&preimage).to_byte_array().to_vec());
            out.insert(hash160::Hash::hash(&preimage).to_byte_array().to_vec());
        }
        Ok(out)
    }
}

impl FromStr for Spec {
    type Err = String;
    fn from_str(text: &str) -> Result<Spec, String> {
        // Files are copied into the records of `fund`, and shared.
        let private = |w: &str| PrivateKey::from_wif(w).is_ok() || w.len() > 100 && w.get(1..4) == Some("prv");
        if text.split(|c: char| !c.is_ascii_alphanumeric()).any(private) {
            return Err("there is a private key in this file. Remove it, and move its coins if anyone else has seen the file".into());
        }
        let mut spec: Spec = toml::from_str(text).map_err(|e| hide_keys(&e.to_string()))?;
        spec.text = text.into();
        spec.validate().map_err(|e| hide_keys(&e))?;
        Ok(spec)
    }
}

/// Errors quote the file, and a private key may be in it by mistake: shorten everything that long.
fn hide_keys(text: &str) -> String {
    let words = text.split_inclusive(|c: char| !c.is_ascii_alphanumeric());
    words.map(|w| if w.len() > 50 { format!("{}[...]{}", &w[..4], w.trim_start_matches(|c: char| c.is_ascii_alphanumeric())) } else { w.into() }).collect()
}

pub(crate) fn bare(name: &str) -> &str { name.strip_prefix('@').unwrap_or(name) }

// ---- lock ---------------------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct Leaf {
    /// The leaf as written in the file.
    pub name: String,
    pub script: ScriptBuf,
    pub control: ControlBlock,
}

/// Spending conditions with every name resolved.
#[derive(Debug, Clone)]
pub struct Lock {
    pub wrap: Wrap,
    pub spk: ScriptBuf,
    /// Redeem or witness script, or the script code for key hashes. Empty for Taproot.
    pub script: ScriptBuf,
    pub leaves: Vec<Leaf>,
    pub descriptor: Option<Descriptor<DefiniteDescriptorKey>>,
    /// Everything that Miniscript does not like about this.
    pub warnings: Vec<String>,
    merkle_root: Option<TapNodeHash>,
    internal: Option<String>,
    pub(crate) keys: BTreeMap<XOnlyPublicKey, (String, PublicKey)>,
    /// (fragment, hash) -> name
    pub hashes: BTreeMap<(&'static str, Vec<u8>), String>,
}

/// `Descriptor::from_str` refuses unsafe locks, but only for `tr()`. Here all of them can be tested, and
/// `warnings` says what is wrong.
pub fn parse_descriptor<Pk: FromStrKey>(text: &str) -> Result<Descriptor<Pk>, String> {
    let tree = Tree::from_str(text).map_err(|e| format!("descriptor: {e}"))?;
    Descriptor::from_tree(tree.root()).map_err(|e| format!("descriptor: {e}"))
}

/// All of Miniscript's objections; its own check stops at the first.
pub fn warnings<Pk: MiniscriptKey>(desc: &Descriptor<Pk>) -> Vec<String> {
    fn check<Pk: MiniscriptKey, Ctx: ScriptContext>(ms: &Miniscript<Pk, Ctx>) -> Vec<String> {
        let all = ExtParams::allow_all;
        let rules = [
            ExtParams { top_unsafe: false, ..all() },
            ExtParams { malleability: false, ..all() },
            ExtParams { timelock_mixing: false, ..all() },
            ExtParams { repeated_pk: false, ..all() },
            ExtParams { resource_limitations: false, ..all() },
        ];
        rules.iter().filter_map(|rule| ms.ext_check(rule).err()).map(|e| e.to_string()).collect()
    }
    let wsh = |w: &Wsh<Pk>| match w.as_inner() {
        WshInner::Ms(ms) => check(ms),
        WshInner::SortedMulti(_) => vec![],
    };
    let mut out = match desc {
        Descriptor::Bare(b) => check(b.as_inner()),
        Descriptor::Wsh(w) => wsh(w),
        Descriptor::Sh(s) => match s.as_inner() {
            ShInner::Wsh(w) => wsh(w),
            ShInner::Ms(ms) => check(ms),
            _ => vec![],
        },
        _ => desc.tap_tree_iter().flat_map(|leaf| check(leaf.miniscript())).collect(),
    };
    if let (true, Err(e)) = (out.is_empty(), desc.sanity_check()) {
        out.push(e.to_string());
    }
    out.dedup();
    out
}

struct Names<'a> {
    source: Keys<'a>,
    keys: BTreeMap<XOnlyPublicKey, (String, PublicKey)>,
    hashes: BTreeMap<(&'static str, Vec<u8>), String>,
}

impl Names<'_> {
    fn new(source: Keys) -> Names { Names { source, keys: BTreeMap::new(), hashes: BTreeMap::new() } }

    fn name(s: &str) -> Result<Option<&str>, String> {
        match s.strip_prefix('@') {
            Some(name) if name.len() > 40 => {
                Err("a name after @ is too long; if it is a public key, write it under [keys.NETWORK]".into())
            }
            name => Ok(name),
        }
    }

    /// The entry for `@name` in the network's table.
    fn real(network: Network, table: &BTreeMap<String, String>, name: &str) -> Result<String, String> {
        let network = network_name(network);
        table.get(name).cloned().ok_or_else(|| {
            format!("`@{name}` has no value for {network}; add it under [keys.{network}] (test keys are public, so they are only used on regtest)")
        })
    }

    fn hash<H: FromStr + Hash + PartialEq>(&mut self, fragment: &'static str, s: &str, f: fn(&[u8]) -> H) -> Result<H, String>
    where H::Bytes: AsRef<[u8]> {
        let name = Names::name(s)?;
        let hash: H = match (name, self.source) {
            (Some(name), Keys::Test) => f(&test_preimage(name)),
            (Some(name), Keys::Real { network, table, .. }) => {
                let text = Names::real(network, table, name)?;
                text.parse().map_err(|_| format!("[keys.{}] {name}: not a {fragment} hash", network_name(network)))?
            }
            (None, _) => s.parse().map_err(|_| format!("`{s}` is not a hash; write @{s} for a named preimage"))?,
        };
        if matches!(self.source, Keys::Real { public, .. } if public.contains(hash.to_byte_array().as_ref())) {
            return Err(format!("`{s}` is the hash of a public test preimage"));
        }
        let Some(name) = name else { return Ok(hash) };
        if let Keys::Real { .. } = self.source {
            // With test keys both would be hashes of one preimage. The table has only one value.
            if self.hashes.iter().any(|((f, _), n)| n == name && *f != fragment) {
                return Err(format!("`@{name}` is used by two kinds of hashes; give each its own name"));
            }
        }
        if let Some(other) = self.hashes.insert((fragment, hash.to_byte_array().as_ref().to_vec()), name.into()) {
            if other != name {
                return Err(format!("`@{other}` and `@{name}` have the same hash"));
            }
        }
        Ok(hash)
    }
}

/// The key that `s` stands for. Its value is not shown in errors: it may be a private key.
fn any_key(s: &str, value: &str) -> Result<DescriptorPublicKey, String> {
    let key: DescriptorPublicKey = value.parse().map_err(|_| match s {
        _ if s != value => format!("the value of `{s}` is not a public key"),
        _ if s.len() > 40 => "the descriptor contains something that is not a public key".to_string(),
        _ => format!("`{s}` is not a key; write @{s} for a named key"),
    })?;
    if key.has_wildcard() || key.is_multipath() {
        return Err(format!("`{s}` stands for many keys; give one, such as .../0/5"));
    }
    Ok(key)
}

/// The same, refusing what is probably a mistake when real coins depend on it.
fn real_key(s: &str, value: &str, network: Network) -> Result<DescriptorPublicKey, String> {
    let key = any_key(s, value)?;
    if key.xkey_network().is_some_and(|kind| kind != network.into()) {
        return Err(format!("`{s}` is an extended key for another network"));
    }
    match &key {
        DescriptorPublicKey::Single(k) if matches!(k.key, SinglePubKey::XOnly(_)) => Err(format!(
            "`{s}` is 64 hex digits. That could be a private key, and an x-only public key is ambiguous outside \
             Taproot. Write the full public key, which starts with 02 or 03. For an x-only key in a Taproot \
             descriptor, put 02 in front"
        )),
        DescriptorPublicKey::XPub(k) if k.derivation_path.is_empty() => {
            Err(format!("`{s}` is a whole account; add the path of one key, such as /0/5"))
        }
        _ => Ok(key),
    }
}

impl Translator<String> for Names<'_> {
    type TargetPk = DefiniteDescriptorKey;
    type Error = String;

    fn pk(&mut self, s: &String) -> Result<DefiniteDescriptorKey, String> {
        let expr = match Names::name(s)? {
            Some("nums") => NUMS.to_string(),
            Some(name) => match self.source {
                Keys::Test => test_key(name).public_key().to_string(),
                Keys::Real { network, table, .. } => Names::real(network, table, name)?,
            },
            None => s.clone(),
        };
        let key = match self.source {
            Keys::Real { network, .. } if expr != NUMS => real_key(s, &expr, network)?,
            _ => any_key(s, &expr)?,
        };
        let key = key.at_derivation_index(0).map_err(|e| format!("`{s}`: {e}"))?;
        let public = key.to_public_key();
        let known = |k: XOnlyPublicKey| matches!(self.source, Keys::Real { public, .. } if public.contains(&k.serialize()[..]));
        if known(public.to_x_only_pubkey()) {
            return Err(format!("`{s}` is a public test key: anyone could spend these coins"));
        }
        if let Some(name) = s.strip_prefix('@').filter(|n| *n != "nums") {
            if let Some((other, _)) = self.keys.insert(public.to_x_only_pubkey(), (name.into(), public)) {
                if other != name {
                    return Err(format!("`@{other}` and `@{name}` are the same key"));
                }
            }
        }
        Ok(key)
    }
    fn sha256(&mut self, s: &String) -> Result<sha256::Hash, String> { self.hash("sha256", s, sha256::Hash::hash) }
    fn hash256(&mut self, s: &String) -> Result<hash256::Hash, String> { self.hash("hash256", s, hash256::Hash::hash) }
    fn ripemd160(&mut self, s: &String) -> Result<ripemd160::Hash, String> {
        self.hash("ripemd160", s, ripemd160::Hash::hash)
    }
    fn hash160(&mut self, s: &String) -> Result<hash160::Hash, String> { self.hash("hash160", s, hash160::Hash::hash) }
}

impl Lock {
    fn from_descriptor(text: &str, source: Keys) -> Result<Lock, String> {
        let text: String = text.split_whitespace().collect();
        let named: Descriptor<String> = parse_descriptor(&text)?;
        let mut names = Names::new(source);
        let desc = named.translate_pk(&mut names).map_err(|e| match e {
            TranslateErr::TranslatorErr(e) => e,
            TranslateErr::OuterError(e) => format!("descriptor: {e}"),
        })?;
        use miniscript::descriptor::DescriptorType as T;
        let wrap = match desc.desc_type() {
            T::Bare | T::Pkh => Wrap::Bare,
            T::Sh | T::ShSortedMulti => Wrap::Sh,
            T::Wsh | T::WshSortedMulti => Wrap::Wsh,
            T::ShWsh | T::ShWshSortedMulti => Wrap::ShWsh,
            T::Wpkh => Wrap::Wpkh,
            T::ShWpkh => Wrap::ShWpkh,
            T::Tr => Wrap::Tr,
        };
        let mut leaves = vec![];
        let mut merkle_root = None;
        if let Descriptor::Tr(tr) = &desc {
            let info = tr.spend_info();
            merkle_root = info.merkle_root();
            for (named, leaf) in named.tap_tree_iter().zip(desc.tap_tree_iter()) {
                let script = leaf.compute_script();
                let found = info.leaves().find(|l| *l.script() == *script).expect("same tree");
                leaves.push(Leaf { name: named.miniscript().to_string(), script, control: found.control_block().clone() });
            }
        }
        Ok(Lock {
            wrap,
            spk: desc.script_pubkey(),
            script: desc.script_code().unwrap_or_default(),
            leaves,
            merkle_root,
            internal: named.internal_key().map(|k| bare(k).to_string()),
            warnings: warnings(&desc),
            descriptor: Some(desc),
            keys: names.keys,
            hashes: names.hashes,
        })
    }

    /// In a raw script, names always stand for test keys and preimages, which anyone can make.
    pub fn without_test_values(self, network: Network) -> Result<Lock, String> {
        let name = self.keys.values().map(|(name, _)| name).chain(self.hashes.values()).next();
        match name {
            Some(name) if network != Network::Regtest => {
                Err(format!("`{name}` is a public test key or preimage here; write the real key or hash as <hex>"))
            }
            _ => Ok(self),
        }
    }

    /// The lock of an address, which only shows a hash, from its script.
    pub fn of_address(address: &bitcoin::Address, network: Network, script: &str) -> Result<Lock, String> {
        let wsh = Lock::from_script(script, Wrap::Wsh)?;
        let expected = bitcoin::Address::p2wsh(&wsh.script, network);
        let others = [Wrap::Sh, Wrap::ShWsh, Wrap::Tr].into_iter().filter_map(|wrap| Lock::from_script(script, wrap).ok());
        std::iter::once(wsh).chain(others).find(|l| l.spk == address.script_pubkey())
            .ok_or_else(|| format!("this script does not belong to {address}; its own address is {expected}"))
    }

    pub fn from_script(text: &str, wrap: Wrap) -> Result<Lock, String> {
        let names = RefCell::new(Names::new(Keys::Test));
        let script = asm::parse(text, |token| {
            let mut names = names.borrow_mut();
            if let Some((fragment, name)) = token[1..].split_once(':') {
                let name = format!("@{name}");
                return Ok(match fragment {
                    "sha256" => names.sha256(&name)?.to_byte_array().to_vec(),
                    "hash256" => names.hash256(&name)?.to_byte_array().to_vec(),
                    "ripemd160" => names.ripemd160(&name)?.to_byte_array().to_vec(),
                    "hash160" => names.hash160(&name)?.to_byte_array().to_vec(),
                    _ => return Err(format!("unknown hash in `{token}`")),
                });
            }
            let key = names.pk(&token.to_string())?.to_public_key();
            Ok(if wrap == Wrap::Tr { key.to_x_only_pubkey().serialize().to_vec() } else { key.to_bytes() })
        })?;
        // A signature would have to commit to the last separator that ran. Without that, honest spends
        // fail and attacks are missed.
        if script.instructions().flatten().any(|i| i == Instruction::Op(OP_CODESEPARATOR)) {
            return Err("CODESEPARATOR is not supported: signatures would not match".into());
        }
        let (mut leaves, mut merkle_root) = (vec![], None);
        let spk = match wrap {
            Wrap::Bare => script.clone(),
            Wrap::Sh => script.to_p2sh(),
            Wrap::Wsh => script.to_p2wsh(),
            Wrap::ShWsh => script.to_p2wsh().to_p2sh(),
            Wrap::Tr => {
                let nums = NUMS.parse().expect("valid point");
                let info = TaprootBuilder::new().add_leaf(0, script.clone()).expect("one leaf");
                let info = info.finalize(secp(), nums).expect("complete tree");
                let control = info.control_block(&(script.clone(), LeafVersion::TapScript)).expect("same leaf");
                leaves.push(Leaf { name: text.into(), script: script.clone(), control });
                merkle_root = info.merkle_root();
                ScriptBuf::new_p2tr_tweaked(info.output_key())
            }
            Wrap::Wpkh | Wrap::ShWpkh => unreachable!("not deserializable"),
        };
        let Names { keys, hashes, .. } = names.into_inner();
        Ok(Lock { wrap, spk, script, leaves, merkle_root, internal: None, warnings: vec![], descriptor: None, keys, hashes })
    }

    /// The leaf written as `text`. Without text: the only leaf of a raw script, else `None` (key path).
    fn leaf(&self, text: Option<&str>) -> Result<Option<&Leaf>, String> {
        let Some(text) = text else {
            return Ok(if self.descriptor.is_none() { self.leaves.first() } else { None });
        };
        let wanted = Miniscript::<String, Tap>::from_str_insane(&text.split_whitespace().collect::<String>())
            .map_err(|e| format!("leaf: {e}"))?
            .to_string();
        let found = self.leaves.iter().find(|l| l.name == wanted);
        found.map(Some).ok_or_else(|| {
            let known: Vec<_> = self.leaves.iter().map(|l| format!("\n  {}", l.name)).collect();
            format!("no leaf `{wanted}`; leaves are:{}", known.concat())
        })
    }

    /// Is `key` one of `names`, as in `sign = [...]`?
    pub fn is_named(&self, key: &XOnlyPublicKey, names: &[String]) -> bool {
        self.keys.get(key).is_some_and(|(name, _)| names.iter().any(|n| bare(n) == name))
    }

    /// The names of those of our keys that are in here.
    pub fn names_of(&self, ours: &[PublicKey]) -> Vec<String> {
        self.keys.values().filter(|(_, key)| ours.iter().any(|k| k.inner == key.inner)).map(|(name, _)| name.clone()).collect()
    }

    /// Readable names for the byte strings that appear in this script.
    fn labels(&self) -> BTreeMap<Vec<u8>, String> {
        let mut out = BTreeMap::new();
        for (key, (name, public)) in &self.keys {
            out.insert(key.serialize().to_vec(), format!("@{name}"));
            out.insert(public.to_bytes(), format!("@{name}"));
            for bytes in [public.to_bytes(), key.serialize().to_vec()] {
                out.insert(hash160::Hash::hash(&bytes).to_byte_array().to_vec(), format!("hash160(@{name})"));
            }
        }
        for ((fragment, hash), name) in &self.hashes {
            out.insert(hash.clone(), format!("{fragment}(@{name})"));
            out.insert(test_preimage(name).to_vec(), format!("preimage:{name}"));
        }
        out.insert(from_hex(NUMS).expect("constant"), "@nums".into());
        out
    }
}

// ---- building a spend ---------------------------------------------------------------------------

/// What a signature commits to besides the transaction.
#[derive(Clone, Copy)]
enum Place { Script, TapKey, TapLeaf(TapLeafHash) }

struct Signer<'a> {
    lock: &'a Lock,
    spend: &'a Spend,
    tx: &'a Transaction,
    index: usize,
    /// The outputs spent by all inputs of `tx`.
    prevouts: &'a [TxOut],
    /// Use the keys in `forge` too.
    forge: bool,
    /// Claim every timelock is satisfied, so that Core gets to reject the ones that are not.
    forced: bool,
    labels: RefCell<BTreeMap<Vec<u8>, String>>,
}

impl Signer<'_> {
    fn sign(&self, key: &Keypair, label: String, place: Place) -> Vec<u8> {
        let mut cache = SighashCache::new(self.tx);
        let schnorr = |hash: bitcoin::TapSighash, key: &Keypair| {
            secp().sign_schnorr_no_aux_rand(&Message::from(hash), key).serialize().to_vec()
        };
        let (index, prevouts) = (self.index, Prevouts::All(self.prevouts));
        let sig = match place {
            Place::TapKey => {
                let hash = cache.taproot_key_spend_signature_hash(index, &prevouts, TapSighashType::Default);
                let tweaked = key.tap_tweak(secp(), self.lock.merkle_root).to_keypair();
                schnorr(hash.expect("the input exists"), &tweaked)
            }
            Place::TapLeaf(leaf) => {
                let hash = cache.taproot_script_spend_signature_hash(index, &prevouts, leaf, TapSighashType::Default);
                schnorr(hash.expect("the input exists"), key)
            }
            Place::Script => {
                let (script, value) = (&self.lock.script, self.prevouts[index].value);
                let message = if matches!(self.lock.wrap, Wrap::Bare | Wrap::Sh) {
                    Message::from(cache.legacy_signature_hash(index, script, EcdsaSighashType::All.to_u32()).expect("the input exists"))
                } else {
                    // For key hashes `script` is already the P2PKH script code, so this covers P2WPKH too.
                    Message::from(cache.p2wsh_signature_hash(index, script, value, EcdsaSighashType::All).expect("the input exists"))
                };
                let sig = secp().sign_ecdsa_low_r(&message, &key.secret_key());
                bitcoin::ecdsa::Signature::sighash_all(sig).to_vec()
            }
        };
        self.labels.borrow_mut().insert(sig.clone(), label);
        sig
    }

    /// Signature for a key in the script, if `sign` or `forge` covers it.
    fn lookup(&self, pk: &DefiniteDescriptorKey, place: Place) -> Option<Vec<u8>> {
        let (name, _) = self.lock.keys.get(&pk.to_public_key().to_x_only_pubkey())?;
        let has = |list: &[String]| list.iter().any(|k| bare(k) == name);
        if has(&self.spend.sign) {
            Some(self.sign(&test_key(name), format!("sig:{name}"), place))
        } else if self.forge && has(&self.spend.forge) {
            Some(self.sign(&test_key(&format!("forged:{name}")), format!("forged-sig:{name}"), place))
        } else {
            None
        }
    }

    fn preimage(&self, fragment: &'static str, hash: &[u8]) -> Option<[u8; 32]> {
        let name = self.lock.hashes.get(&(fragment, hash.to_vec()))?;
        self.spend.preimages.iter().any(|p| bare(p) == name).then(|| test_preimage(name))
    }

    /// One item of an explicit `witness`.
    fn item(&self, text: &str, place: Place) -> Result<Vec<u8>, String> {
        let Some(tag) = text.strip_prefix('<').and_then(|t| t.strip_suffix('>')) else {
            return from_hex(text);
        };
        let Some((kind, name)) = tag.split_once(':') else {
            return if tag.is_empty() { Ok(vec![]) } else { from_hex(tag) };
        };
        let name = bare(name);
        let tapscript = matches!(self.lock.wrap, Wrap::Tr);
        Ok(match kind {
            "sig" => self.sign(&test_key(name), format!("sig:{name}"), place),
            "pk" if tapscript => test_key(name).x_only_public_key().0.serialize().to_vec(),
            "pk" => test_key(name).public_key().serialize().to_vec(),
            "preimage" => test_preimage(name).to_vec(),
            _ => return Err(format!("`{text}`: use <sig:key>, <pk:key>, <preimage:name>, hex, or <> for empty")),
        })
    }
}

impl Satisfier<DefiniteDescriptorKey> for Signer<'_> {
    fn lookup_ecdsa_sig(&self, pk: &DefiniteDescriptorKey) -> Option<bitcoin::ecdsa::Signature> {
        bitcoin::ecdsa::Signature::from_slice(&self.lookup(pk, Place::Script)?).ok()
    }
    fn lookup_tap_key_spend_sig(&self, pk: &DefiniteDescriptorKey) -> Option<bitcoin::taproot::Signature> {
        bitcoin::taproot::Signature::from_slice(&self.lookup(pk, Place::TapKey)?).ok()
    }
    fn lookup_tap_leaf_script_sig(
        &self,
        pk: &DefiniteDescriptorKey,
        leaf: &TapLeafHash,
    ) -> Option<bitcoin::taproot::Signature> {
        bitcoin::taproot::Signature::from_slice(&self.lookup(pk, Place::TapLeaf(*leaf))?).ok()
    }
    fn lookup_sha256(&self, h: &sha256::Hash) -> Option<[u8; 32]> { self.preimage("sha256", h.as_ref()) }
    fn lookup_hash256(&self, h: &hash256::Hash) -> Option<[u8; 32]> { self.preimage("hash256", h.as_ref()) }
    fn lookup_ripemd160(&self, h: &ripemd160::Hash) -> Option<[u8; 32]> { self.preimage("ripemd160", h.as_ref()) }
    fn lookup_hash160(&self, h: &hash160::Hash) -> Option<[u8; 32]> { self.preimage("hash160", h.as_ref()) }
    fn check_older(&self, n: bitcoin::relative::LockTime) -> bool {
        let sequence = self.tx.input[self.index].sequence;
        let on = self.tx.version.0 as u32 >= 2;
        self.forced || on && <Sequence as Satisfier<DefiniteDescriptorKey>>::check_older(&sequence, n)
    }
    fn check_after(&self, n: absolute::LockTime) -> bool {
        let on = self.tx.input[self.index].sequence.enables_absolute_lock_time();
        self.forced || on && <absolute::LockTime as Satisfier<DefiniteDescriptorKey>>::check_after(&self.tx.lock_time, n)
    }
}

/// A complete transaction spending the lock.
#[derive(Debug, Clone)]
pub struct Built {
    pub tx: Transaction,
    /// The input that spends the lock.
    pub index: usize,
    /// The outputs spent by all inputs, in order.
    pub prevouts: Vec<TxOut>,
    /// Which way the lock was opened, e.g. `key path` or the leaf.
    pub path: String,
    pub labels: BTreeMap<Vec<u8>, String>,
}

impl Built {
    /// Verify the input against consensus rules.
    pub fn check(self) -> Outcome {
        let verdict = engine::verify(&self.tx, self.index, &self.prevouts, flags::ALL);
        Outcome { built: self, verdict }
    }
}

/// The unsigned transaction described by `spend`, from `outpoint` to `output`.
pub fn unsigned(spend: &Spend, outpoint: OutPoint, output: TxOut) -> Transaction {
    let mut tx = plain(outpoint, output);
    tx.lock_time = absolute::LockTime::from_consensus(spend.locktime);
    tx.input[0].sequence = Sequence(spend.sequence);
    tx
}

/// An unsigned transaction without timelocks.
pub(crate) fn plain(outpoint: OutPoint, output: TxOut) -> Transaction {
    let sequence = Sequence::ENABLE_RBF_NO_LOCKTIME;
    Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn { previous_output: outpoint, sequence, ..Default::default() }],
        output: vec![output],
    }
}

/// Build and sign (with test keys) the transaction described by `spend`. `amount` is the value of
/// `outpoint`.
pub fn build(
    lock: &Lock,
    spend: &Spend,
    outpoint: OutPoint,
    amount: Amount,
    output: TxOut,
) -> Result<Built, String> {
    let prevout = TxOut { value: amount, script_pubkey: lock.spk.clone() };
    sign(lock, spend, unsigned(spend, outpoint, output), 0, vec![prevout])
}

/// Sign input `index` of any transaction with test keys, the way `spend` says. `prevouts` are the
/// outputs spent by all inputs. The timelocks are those of `tx`; `spend.sequence` and
/// `spend.locktime` are ignored.
pub fn sign(
    lock: &Lock,
    spend: &Spend,
    mut tx: Transaction,
    index: usize,
    prevouts: Vec<TxOut>,
) -> Result<Built, String> {
    if tx.input.len() != prevouts.len() || prevouts.get(index).is_none_or(|p| p.script_pubkey != lock.spk) {
        return Err(format!("input {index} does not spend this lock, or `prevouts` does not match the inputs"));
    }
    let signer = |forge, forced| {
        let labels = lock.labels().into();
        Signer { lock, spend, tx: &tx, index, prevouts: &prevouts, forge, forced, labels }
    };
    let leaf = lock.leaf(spend.leaf.as_deref())?;

    let (mut witness, script_sig, labels);
    if let Some(items) = &spend.witness {
        let s = signer(false, false);
        let items = items.iter().map(|i| s.item(i, lock.place(leaf))).collect::<Result<Vec<_>, _>>()?;
        (witness, script_sig) = lock.wrap_items(items, leaf);
        labels = s.labels.into_inner();
    } else {
        let desc = lock.descriptor.as_ref().ok_or("a raw `script` needs an explicit `witness`")?;
        // Malleable witnesses are a last resort: they only exist for locks that already got a warning.
        let satisfy = |s: &Signer| match (desc, leaf) {
            (Descriptor::Tr(tr), Some(l)) => {
                let info = tr.spend_info();
                let ms = info.leaves().find(|i| *i.script() == *l.script).expect("same tree").miniscript().clone();
                let items = ms.satisfy(s).or_else(|_| ms.satisfy_malleable(s));
                items.map(|items| lock.wrap_items(items, leaf))
            }
            _ => desc.get_satisfaction(s).or_else(|_| desc.get_satisfaction_mall(s)),
        };
        // What works honestly comes first: a test that expects a failure must not pass because a
        // forged signature or a missed timelock was tried where neither was needed.
        let attempts = [(false, false), (true, false), (true, true)];
        let found = attempts.into_iter().find_map(|(forge, forced)| {
            let s = signer(forge, forced);
            satisfy(&s).ok().map(|w| (w, s.labels.into_inner()))
        });
        ((witness, script_sig), labels) = found.ok_or_else(|| lock.missing(spend))?;
    }
    let path = match (lock.wrap, witness.len()) {
        (Wrap::Tr, 0 | 1) => "key path".to_string(),
        (Wrap::Tr, n) => {
            let used = lock.leaves.iter().find(|l| l.script.as_bytes() == witness[n - 2]);
            used.map_or("script path".into(), |l| l.name.clone())
        }
        _ => String::new(),
    };
    tx.input[index].witness = Witness::from_slice(&std::mem::take(&mut witness));
    tx.input[index].script_sig = script_sig;
    Ok(Built { tx, index, prevouts, path, labels })
}

/// The bytes of explicit witness items such as `<sig:hot>`, for input 0 of `tx`. They stay valid
/// whatever the witness is, since no signature commits to it.
pub(crate) fn items(lock: &Lock, spend: &Spend, tx: &Transaction, prevout: &TxOut, leaf: Option<&Leaf>, texts: &[String])
    -> Result<Vec<Vec<u8>>, String> {
    let prevouts = std::slice::from_ref(prevout);
    let s = Signer { lock, spend, tx, index: 0, prevouts, forge: false, forced: false, labels: Default::default() };
    texts.iter().map(|t| s.item(t, lock.place(leaf))).collect()
}

/// Where test spends pay to: a standard Taproot output that nobody can spend.
pub fn test_output(amount: Amount) -> TxOut {
    let fee = Amount::from_sat(10_000).min(amount / 2);
    TxOut { value: amount - fee, script_pubkey: ScriptBuf::new_p2tr(secp(), NUMS.parse().expect("valid point"), None) }
}

impl Lock {
    fn place(&self, leaf: Option<&Leaf>) -> Place {
        match (self.wrap, leaf) {
            (Wrap::Tr, None) => Place::TapKey,
            (Wrap::Tr, Some(l)) => Place::TapLeaf(TapLeafHash::from_script(&l.script, LeafVersion::TapScript)),
            _ => Place::Script,
        }
    }

    /// Values of the absolute timelocks in the script.
    pub fn absolute_timelocks(&self) -> Vec<u32> { self.timelocks(OP_CLTV) }

    /// The numbers in front of this opcode.
    fn timelocks(&self, kind: Opcode) -> Vec<u32> {
        let mut out = vec![];
        for script in self.leaves.iter().map(|l| &l.script).chain([&self.script]) {
            let mut last = None;
            for instruction in script.instructions().flatten() {
                last = match instruction {
                    Instruction::PushBytes(b) => read_scriptint(b.as_bytes()).ok(),
                    Instruction::Op(op) if (0x51..=0x60).contains(&op.to_u8()) => Some(i64::from(op.to_u8() - 0x50)),
                    Instruction::Op(op) if op == kind => {
                        out.extend(last.and_then(|n| u32::try_from(n).ok()));
                        None
                    }
                    Instruction::Op(_) => None,
                };
            }
        }
        out
    }

    /// Names of the keys in the script.
    pub fn key_names(&self) -> impl Iterator<Item = &String> { self.keys.values().map(|(name, _)| name) }

    /// Put witness items where this output type wants them, adding the script itself.
    pub(crate) fn wrap_items(&self, mut items: Vec<Vec<u8>>, leaf: Option<&Leaf>) -> (Vec<Vec<u8>>, ScriptBuf) {
        let pushes = |items: &[Vec<u8>]| items.iter().fold(Builder::new(), |b, i| push_minimal(b, i)).into_script();
        let program = |spk: ScriptBuf| push_minimal(Builder::new(), spk.as_bytes()).into_script();
        match self.wrap {
            Wrap::Bare => (vec![], pushes(&items)),
            Wrap::Sh => {
                items.push(self.script.to_bytes());
                (vec![], pushes(&items))
            }
            Wrap::Wpkh => (items, ScriptBuf::new()),
            Wrap::ShWpkh => {
                let desc = self.descriptor.as_ref().expect("only from descriptors");
                (items, desc.unsigned_script_sig())
            }
            Wrap::Wsh | Wrap::ShWsh => {
                items.push(self.script.to_bytes());
                let sig = if self.wrap == Wrap::Wsh { ScriptBuf::new() } else { program(self.script.to_p2wsh()) };
                (items, sig)
            }
            Wrap::Tr => {
                if let Some(leaf) = leaf {
                    items.push(leaf.script.to_bytes());
                    items.push(leaf.control.serialize());
                }
                (items, ScriptBuf::new())
            }
        }
    }

    fn missing(&self, spend: &Spend) -> String {
        let covered = |n: &String| spend.sign.iter().chain(&spend.forge).any(|k| bare(k) == n);
        let list = |names: Vec<&String>| names.iter().map(|n| format!("`{n}`")).collect::<Vec<_>>().join(", ");
        let mut keys: Vec<_> = self.keys.values().map(|(n, _)| n).filter(|n| !covered(n)).collect();
        keys.retain(|n| Some(*n) != self.internal.as_ref() || spend.leaf.is_none());
        let mut hashes: Vec<_> =
            self.hashes.values().filter(|n| !spend.preimages.iter().any(|p| bare(p) == *n)).collect();
        hashes.dedup();
        let mut hint = String::from("no witness can be built, so there is nothing for Bitcoin to reject.");
        if !keys.is_empty() {
            hint += &format!(" No signature for {}: to test an attacker without a key, add it to `forge`.", list(keys));
        }
        if !hashes.is_empty() {
            hint += &format!(" No preimage for {}: to test a wrong one, write the `witness` yourself.", list(hashes));
        }
        hint
    }
}

fn push_minimal(b: Builder, item: &[u8]) -> Builder {
    match item {
        [] => b.push_int(0),
        [n @ 1..=16] => b.push_int(i64::from(*n)),
        [0x81] => b.push_opcode(OP_PUSHNUM_NEG1),
        _ => b.push_slice(PushBytesBuf::try_from(item.to_vec()).expect("witness items are small")),
    }
}

// ---- running ------------------------------------------------------------------------------------

pub struct Outcome {
    pub built: Built,
    pub verdict: Verdict,
}

impl Outcome {
    /// `ok` or the failure reason, comparable with `expect`.
    pub fn result(&self) -> &'static str { self.verdict.error.unwrap_or("ok") }

    /// Trace of the script that decided the spend, one line per opcode.
    pub fn trace(&self) -> Vec<String> {
        let Some(eval) = self.verdict.main_eval() else { return vec![] };
        if eval.version == SigVersion::Base && !self.built.tx.input[self.built.index].witness.is_empty() {
            return vec![format!("{} without running a script", self.result())];
        }
        let ops = asm::disassemble(&eval.script, |b| self.built.labels.get(b).cloned());
        let stack = |s: &[Vec<u8>]| s.iter().map(|i| self.label(i)).collect::<Vec<_>>().join(" ");
        let mut out = vec![];
        for step in &eval.steps {
            let op = ops.get(step.pos).map_or("?", String::as_str);
            let op = if step.exec { op.to_string() } else { format!("({op})") };
            out.push(format!("{:>3}  {op:<24} [{}]", step.pos, stack(&step.stack)));
        }
        out.push(format!("     {:<24} [{}]", self.result(), stack(&eval.final_stack)));
        out
    }

    pub fn label(&self, item: &[u8]) -> String {
        match self.built.labels.get(item) {
            Some(label) => format!("<{label}>"),
            None if item.is_empty() => "<>".into(),
            None if item.len() <= 8 => to_hex(item),
            None => format!("{}..{}B", to_hex(&item[..4]), item.len()),
        }
    }
}

/// Run a spend against consensus rules, spending a made-up outpoint.
pub fn run(lock: &Lock, spend: &Spend, amount: Amount) -> Result<Outcome, String> {
    let outpoint = OutPoint::new(Txid::hash(b"satkiln"), 0);
    Ok(build(lock, spend, outpoint, amount, test_output(amount))?.check())
}
