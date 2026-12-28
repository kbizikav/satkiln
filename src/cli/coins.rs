//! Commands that lock, unlock and move coins, or say where a lock is.

use super::{
    args::{FundArgs, Inline, LockArgs, SendArgs, Sending, Signing, SpendArgs},
    check::named,
    keys::{destination, warn_on_mainnet},
    chain::wait_for_block,
};
use bitcoin::{address::NetworkUnchecked, consensus::encode::serialize_hex, Address, Amount, Network};
use satkiln::{
    send::{self, Chain, Checked, Prepared, Signer},
    spec::{self, Lock, Spec, Spend},
    wallet,
};
use std::{
    collections::BTreeMap,
    io::{BufRead, IsTerminal, Write},
    path::Path,
};

/// Print for people. With --raw this goes to stderr, because stdout is only the transaction then.
macro_rules! say {
    ($signing:expr, $($text:tt)*) => { if $signing.raw { eprintln!($($text)*) } else { println!($($text)*) } };
}

/// Shown where coins may have value: Satkiln cannot sign for raw scripts, so its witnesses can be copied.
const COPIED: &str = "whoever sees a witness without a signature before it is in a block can take the coins with it";

// ---- locks --------------------------------------------------------------------------------------

/// A descriptor with what its names stand for. An empty table means test keys.
struct Described<'a> {
    text: &'a str,
    network: Network,
    table: BTreeMap<String, String>,
    keys: Vec<String>,
    hashes: Vec<String>,
}

impl<'a> Described<'a> {
    /// Names are values from --key, else accounts, else test keys if none of them is an account.
    fn new(text: &'a str, given: &[(String, String)], network: Network) -> Result<Described<'a>, String> {
        let (keys, hashes) = Spec::names_in(text)?;
        let mut table: BTreeMap<_, _> = given.iter().cloned().collect();
        if let Some(name) = table.keys().find(|n| !keys.contains(n) && !hashes.contains(n)) {
            return Err(format!("there is no `@{name}` in the descriptor"));
        }
        for name in &keys {
            if !table.contains_key(name) && wallet::exists(name).unwrap_or(false) {
                warn_on_mainnet(network);
                table.insert(name.clone(), wallet::load(name)?.public_key.to_string());
            }
        }
        if table.is_empty() && network == Network::Regtest {
            eprintln!("note: none of the names is an account, so they stand for test keys, which anyone can make");
        } else if let Some(name) = keys.iter().find(|n| !table.contains_key(*n)) {
            return Err(format!("`@{name}` is not an account; make it with `satkiln wallet new {name}`, or give a public key with --key {name}=02..."));
        } else if let Some(name) = hashes.iter().find(|n| !table.contains_key(*n)) {
            return Err(format!("`@{name}` needs a value: the hash of your secret of 32 bytes, in hex, with --key {name}=..."));
        }
        Ok(Described { text, network, table, keys, hashes })
    }

    /// The file that someone would write for it, with one [[spend]]: by `sign`, who know `preimages`.
    fn spec(&self, sign: &[String], preimages: &[String]) -> Result<Spec, String> {
        Spec::of_descriptor(self.text, self.network, &self.table, sign, preimages)
    }
}

/// The lock of a file or descriptor, with its spec and its name for errors.
fn read_lock(args: &LockArgs, network: Network) -> Result<(Spec, String, Lock), String> {
    let (spec, name) = if let Some(text) = &args.inline.descriptor {
        let described = Described::new(text, &args.inline.keys, network)?;
        (described.spec(&described.keys, &described.hashes)?, "--descriptor".to_string())
    } else {
        let file = args.file.as_deref().expect("required without --descriptor and --script");
        (Spec::load(file).map_err(|e| format!("{}: {e}", file.display()))?, file.display().to_string())
    };
    let lock = spec.lock_for(network).map_err(|e| format!("{name}: {e}"))?;
    Ok((spec, name, lock))
}

fn script_lock(script: &str, network: Network) -> Result<Lock, String> {
    Lock::from_script(script, spec::Wrap::Wsh)?.without_test_values(network)
}

pub fn address(args: &LockArgs, network: Network) -> Result<bool, String> {
    let lock = match &args.inline.script {
        Some(script) => script_lock(script, network)?,
        None => read_lock(args, network)?.2,
    };
    if network != Network::Regtest {
        eprintln!("note: `satkiln fund` also checks that the coins can be unlocked again; this does not");
    }
    println!("{}", send::address(&lock, network)?);
    Ok(true)
}

// ---- paying -------------------------------------------------------------------------------------

impl Signing {
    /// Will there be something that can be sent, by us or by others?
    fn leaves_a_transaction(&self) -> bool { self.broadcast || self.raw || self.psbt.is_some() }

    fn pay(&self, chain: &Chain, to: &Address, amount: Amount) -> Result<Prepared, String> {
        let least = to.script_pubkey().minimal_non_dust();
        if amount < least {
            return Err(format!("{amount} is too little: nodes do not relay less than {least} to this address, and taking coins out of it costs a fee too"));
        }
        chain.pay(to, amount, self.fee_rate, &self.signer(chain.network)?)
    }
}

pub fn send(args: &SendArgs) -> Result<bool, String> {
    let chain = args.sending.chain()?;
    let to = destination(&args.to, chain.network)?;
    let prepared = args.signing.pay(&chain, &to, args.amount)?;
    finish(&chain, prepared, &args.signing)
}

pub fn fund(args: &FundArgs) -> Result<bool, String> {
    if let Some(script) = &args.lock.inline.script {
        return fund_script(script, args);
    }
    let (chain, signing) = (args.sending.chain()?, &args.signing);
    let (spec, name, lock) = read_lock(&args.lock, chain.network)?;
    let only_tests = send::self_test(&spec, chain.network).map_err(|e| format!("{name}: {e}"))?;
    let ours: Vec<_> = wallet::list().unwrap_or_default().into_iter().map(|(_, account)| account.public_key).collect();
    let review = chain.review(&spec, &lock, &ours)?;
    if !review.warnings.is_empty() && !args.allow_unsafe {
        return Err(format!("{}. Add --allow-unsafe if that is intended", review.warnings.join("\n  ")));
    }
    review.warnings.iter().for_each(|w| say!(signing, "warning: {w}"));
    if spec.script.is_some() && chain.network != Network::Regtest {
        say!(signing, "warning: {COPIED}");
    }
    review.notes.iter().for_each(|n| say!(signing, "note: {n}"));
    for test in only_tests {
        say!(signing, "note: \"{test}\" has an explicit `witness`, so `satkiln spend` cannot use it with real keys");
    }
    let Inline { descriptor, keys, .. } = &args.lock.inline;
    let unlock = descriptor.as_ref().map(|text| {
        let keys: String = keys.iter().map(|(name, value)| format!(" --key \"{name}={value}\"")).collect();
        format!("--descriptor \"{text}\"{keys} --account NAME")
    });
    lock_coins(&chain, &lock, ("descriptor", &name, spec.text), unlock, args)
}

fn fund_script(script: &str, args: &FundArgs) -> Result<bool, String> {
    let network = args.sending.net.network();
    let lock = script_lock(script, network)?;
    if let Some(witness) = &args.witness {
        let spend = Spend::with_witness(witness)?;
        if network != Network::Regtest && spend.has_test_values() {
            return Err("<sig:...>, <pk:...> and <preimage:...> are public test values; write real ones as <hex>".into());
        }
        let outcome = spec::run(&lock, &spend, args.amount)?;
        if outcome.result() != "ok" {
            return Err(format!("this witness does not unlock the script: {}", outcome.result()));
        }
    } else if network != Network::Regtest && !args.allow_unsafe {
        return Err("nothing shows that this script can be unlocked, and Satkiln cannot sign for it. Add a --witness that \
                    does, or --allow-unsafe to lock the coins anyway".into());
    }
    let chain = args.sending.chain()?;
    if network != Network::Regtest {
        say!(args.signing, "warning: {COPIED}");
    }
    let unlock = format!("--script \"{script}\" --witness \"{}\"", args.witness.as_deref().unwrap_or("..."));
    lock_coins(&chain, &lock, ("script", "--script", format!("script = {script:?}\nwrap = \"wsh\"\n")), Some(unlock), args)
}

/// Pay to `lock`. How to unlock it is saved first: what it is, where it comes from, and its text.
fn lock_coins(chain: &Chain, lock: &Lock, saved: (&str, &str, String), unlock: Option<String>, args: &FundArgs) -> Result<bool, String> {
    let (signing, (kind, origin, text)) = (&args.signing, saved);
    let address = send::address(lock, chain.network)?;
    say!(signing, "locking coins at {address}");
    let prepared = signing.pay(chain, &address, args.amount)?;
    if signing.leaves_a_transaction() {
        let path = chain.remember(lock, origin, text)?;
        say!(signing, "{kind} saved in {}; keep it, the coins cannot be spent without it", path.display());
    }
    if let Some(unlock) = unlock {
        say!(signing, "to unlock: satkiln spend {unlock} --to ADDRESS_OR_ACCOUNT{}", args.sending.net.again());
    }
    finish(chain, prepared, signing)
}

// ---- unlocking ----------------------------------------------------------------------------------

pub fn spend(args: &SpendArgs) -> Result<bool, String> {
    let (Inline { descriptor, script, .. }, signing) = (&args.inline, &args.signing);
    let address = args.target.as_deref().and_then(|t| t.parse::<Address<NetworkUnchecked>>().ok());
    if address.is_some() && script.is_none() && descriptor.is_none() {
        return Err("an address does not show its script; add --descriptor, or --script and --witness, or give the file".into());
    }
    if script.is_some() && args.witness.is_none() {
        return Err("Satkiln cannot sign for a raw script; add the --witness that unlocks it".into());
    }
    let chain = args.sending.chain()?;
    let preimages: Vec<_> = args.preimages.iter().map(|p| p.0.clone()).collect();
    if let Some(witness) = &args.witness {
        let (lock, spend) = (lock_of(args, address, chain.network)?, Spend::with_witness(witness)?);
        let to = destination(&args.to, chain.network)?;
        let checked = chain.claim(&lock, &spend, chain.locate(&lock, args.outpoint)?, &to, signing.fee_rate)?;
        if chain.network != Network::Regtest {
            say!(signing, "warning: {COPIED}");
        }
        return finish(&chain, Prepared::Ready(checked), signing);
    }
    if let Some(text) = descriptor {
        return spend_descriptor(&chain, text, address, &preimages, args);
    }
    let file = Path::new(args.target.as_deref().expect("required without --descriptor and --script"));
    let name = args.name.as_deref().expect("required without --descriptor and --witness");
    let show = |e| format!("{}: {e}", file.display());
    let spec = Spec::load(file).map_err(show)?;
    let lock = spec.lock_for(chain.network).map_err(show)?;
    let spend = named(&spec, file, name)?;
    if spend.expect != "ok" {
        return Err(format!("\"{name}\" is expected to fail with {}", spend.expect));
    }
    let to = destination(&args.to, chain.network)?;
    let coins = chain.locate(&lock, args.outpoint)?;
    let prepared = chain.spend(&spec, spend, coins, &to, signing.fee_rate, &preimages, &signing.signer(chain.network)?)?;
    if spec.script.is_some() && chain.network != Network::Regtest {
        say!(signing, "warning: {COPIED}");
    }
    finish(&chain, prepared, signing)
}

/// The lock for a witness that is given.
fn lock_of(args: &SpendArgs, address: Option<Address<NetworkUnchecked>>, network: Network) -> Result<Lock, String> {
    let target = args.target.as_deref().unwrap_or_default();
    if let Some(script) = &args.inline.script {
        let Some(address) = address else {
            if !target.is_empty() {
                return Err(format!("--script goes with an address, and `{target}` is not a valid one"));
            }
            return Lock::from_script(script, spec::Wrap::Wsh);
        };
        let address = address.require_network(network).map_err(|_| format!("{target} is an address of another network"))?;
        return Lock::of_address(&address, network, script);
    }
    let show = |e| format!("{target}: {e}");
    let spec = Spec::load(Path::new(target)).map_err(show)?;
    // Test values in a raw script are only a reason not to lock coins.
    if spec.script.is_some() { spec.lock() } else { spec.lock_for(network) }.map_err(show)
}

fn spend_descriptor(chain: &Chain, text: &str, address: Option<Address<NetworkUnchecked>>, preimages: &[Vec<u8>], args: &SpendArgs)
    -> Result<bool, String> {
    let (network, signing) = (chain.network, &args.signing);
    let described = Described::new(text, &args.inline.keys, network)?;
    let lock = described.spec(&described.keys, &described.hashes)?.lock_for(network)?;
    let own = send::address(&lock, network)?;
    if let Some(target) = &args.target {
        if address.as_ref() != Some(own.as_unchecked()) {
            return Err(format!("with these keys, the address of this descriptor is {own}, not {target}"));
        }
    }
    let to = destination(&args.to, network)?;
    let coins = chain.locate(&lock, args.outpoint)?;
    let signer = signing.signer(network)?;
    let (tests, opens) = (described.table.is_empty(), |(kind, hash): &(&str, Vec<u8>)| preimages.iter().any(|p| send::is_preimage(p, kind, hash)));
    let sign = match &signer {
        _ if !args.sign.is_empty() => args.sign.clone(),
        _ if tests => described.keys.clone(),
        Signer::Keys(keys) => lock.names_of(&keys.iter().map(|k| k.public_key(spec::secp())).collect::<Vec<_>>()),
        Signer::Node => chain.signers(&lock).into_iter().cloned().collect(),
        Signer::Others => return Err("say whose signatures the PSBT is for, with --sign NAME".into()),
    };
    let known: Vec<_> = lock.hashes.iter().filter(|(hash, _)| tests || opens(hash)).map(|(_, name)| name.clone()).collect();
    let spec = described.spec(&sign, &known)?;
    let spend = &spec.spend[0];
    let mut how = format!("unlocking with {}", [sign, known].concat().join(", "));
    if spend.sequence < 0xffff_fffd {
        how += &format!(", older({})", spend.sequence);
    }
    if spend.locktime > 0 {
        how += &format!(", after({})", spend.locktime);
    }
    say!(signing, "{how}");
    let prepared = chain.spend(&spec, spend, coins, &to, signing.fee_rate, preimages, &signer)?;
    finish(chain, prepared, signing)
}

// ---- sending ------------------------------------------------------------------------------------

/// Print, and with `--broadcast` send, a prepared transaction.
fn finish(chain: &Chain, prepared: Prepared, signing: &Signing) -> Result<bool, String> {
    let checked = match prepared {
        Prepared::Ready(checked) => checked,
        Prepared::Unsigned(psbt, summary) => {
            println!("{summary}\n");
            let path = signing.psbt.as_ref().expect("only made for --psbt");
            std::fs::write(path, psbt.to_string()).map_err(|e| format!("{}: {e}", path.display()))?;
            println!("unsigned PSBT written to {}", path.display());
            println!("sign it with your wallet, then: satkiln broadcast SIGNED_FILE --network {}", spec::network_name(chain.network));
            return Ok(true);
        }
    };
    say!(signing, "{}", checked.summary(chain.network));
    if signing.broadcast {
        return transmit(chain, &checked);
    }
    if signing.raw {
        eprintln!("\nnothing was sent; `satkiln broadcast` can send this:");
        println!("{}", serialize_hex(checked.tx()));
    } else {
        println!("\nchecked: fee limit, consensus, node's mempool. Nothing was sent; add --broadcast to send it");
    }
    Ok(true)
}

fn transmit(chain: &Chain, checked: &Checked) -> Result<bool, String> {
    let txid = chain.send(checked, confirm)?;
    println!("\nsent {txid}");
    wait_for_block(chain, txid);
    Ok(true)
}

pub fn broadcast(source: &str, sending: &Sending) -> Result<bool, String> {
    let chain = sending.chain()?;
    let checked = chain.check(send::read_signed(source)?)?;
    println!("{}", checked.summary(chain.network));
    transmit(&chain, &checked)
}

/// Mainnet only: show what is about to happen and wait for the word.
fn confirm(summary: &str) -> bool {
    if !std::io::stdin().is_terminal() {
        eprintln!("sending on mainnet needs someone at a terminal to confirm it");
        return false;
    }
    print!("\n{summary}\n\nThis moves real money and cannot be undone. Type `send` to continue: ");
    let _ = std::io::stdout().flush();
    let mut answer = String::new();
    std::io::stdin().lock().read_line(&mut answer).is_ok() && answer.trim() == "send"
}
