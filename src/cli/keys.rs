//! `satkiln wallet`, `satkiln hash`, and who signs.

use super::args::{Derived, HashArg, Signing, WalletCommand};
use bitcoin::{address::NetworkUnchecked, Address, Network, PrivateKey, PublicKey};
use clap::ValueEnum;
use satkiln::{
    asm::{from_hex, to_hex},
    send::{self, Signer},
    spec::{self, Spec},
    wallet,
};
use std::path::Path;

impl Derived {
    fn print(&self, words: &str) -> Result<(), String> {
        let network = self.network.get();
        warn_on_mainnet(network);
        for index in 0..self.accounts {
            let key = wallet::from_words(words, network, index)?.public_key(spec::secp());
            println!("{}  {}  {key}", wallet::derivation(network, index), wallet::address(&key, network));
        }
        Ok(())
    }
}

// ---- keys ---------------------------------------------------------------------------------------

/// The password from a file, or typed without showing it; a new one twice.
pub fn secret(prompt: &str) -> Result<String, String> {
    rpassword::prompt_password(prompt).map_err(|e| format!("cannot ask without a terminal: {e}"))
}

pub fn password(file: Option<&Path>, prompt: &str, new: bool) -> Result<String, String> {
    if let Some(file) = file {
        let text = std::fs::read_to_string(file).map_err(|e| format!("{}: {e}", file.display()))?;
        return Ok(text.trim_end_matches(['\r', '\n']).into());
    }
    let ask = |prompt: &str| {
        rpassword::prompt_password(prompt).map_err(|e| format!("cannot ask for a password ({e}); use --password-file"))
    };
    let password = ask(prompt)?;
    if new && password.is_empty() {
        return Err("the password is empty".into());
    }
    if new && ask("Again: ")? != password {
        return Err("the passwords differ".into());
    }
    Ok(password)
}

pub fn wallet(command: WalletCommand) -> Result<bool, String> {
    let show = |key: &PublicKey| {
        println!("address     {}  (signet, testnet4)", wallet::address(key, Network::Signet));
        println!("            {}  (regtest)", wallet::address(key, Network::Regtest));
        println!("public key  {key}");
    };
    // Before anything is asked for.
    let free = |name: &str| if wallet::exists(name)? { Err(format!("there is already an account `{name}`")) } else { Ok(()) };
    let keep = |name: &str, key: PrivateKey, password_file: Option<&Path>| {
        let password = password(password_file, &format!("New password for `{name}`: "), true)?;
        let path = wallet::save(name, &key, &password)?;
        println!("account     {name}");
        show(&key.public_key(spec::secp()));
        println!("\nencrypted in {}; without this file and the password, its coins are lost", path.display());
        Ok(true)
    };
    match command {
        WalletCommand::New { name: Some(name), password_file } => {
            free(&name)?;
            keep(&name, wallet::generate()?, password_file.as_deref())
        }
        WalletCommand::New { name: None, .. } => {
            let key = wallet::generate()?;
            show(&key.public_key(spec::secp()));
            println!("private key {}", key.to_wif());
            println!("\nnot saved anywhere; whoever sees the private key can take the coins");
            Ok(true)
        }
        WalletCommand::NewMnemonic { name, words, derived, password_file } => {
            name.as_deref().map_or(Ok(()), free)?;
            let words = wallet::new_words(words.parse().expect("12 or 24"))?;
            if let Some(name) = name {
                keep(&name, wallet::from_words(&words, derived.network.get(), 0)?, password_file.as_deref())?;
                println!();
            }
            println!("{words}\n");
            derived.print(&words)?;
            println!("\nwrite the words down, they are not saved anywhere; whoever sees them can take the coins");
            Ok(true)
        }
        WalletCommand::Derive { mnemonic, derived } => {
            derived.print(&mnemonic.map_or_else(|| secret("Words: "), Ok)?)?;
            Ok(true)
        }
        WalletCommand::ChangePassword { name, password_file, new_password_file } => {
            let old = password(password_file.as_deref(), &format!("Password for `{name}`: "), false)?;
            wallet::load(&name)?.unlock(&old)?;
            let new = password(new_password_file.as_deref(), &format!("New password for `{name}`: "), true)?;
            wallet::change_password(&name, &old, &new)?;
            println!("changed the password of `{name}`");
            Ok(true)
        }
        WalletCommand::Remove { name, password_file } => {
            let address = wallet::address(&wallet::load(&name)?.public_key, Network::Signet);
            eprintln!("this deletes the key of {address} for good; without another copy of the key or its words, its coins are lost");
            wallet::remove(&name, &password(password_file.as_deref(), &format!("Password for `{name}`: "), false)?)?;
            println!("removed `{name}`");
            Ok(true)
        }
        WalletCommand::Import { name, mnemonic: Some(words), mnemonic_index, network, password_file, .. } => {
            free(&name)?;
            let words = if words.is_empty() { secret("Words: ")? } else { words };
            warn_on_mainnet(network.get());
            println!("path        {}", wallet::derivation(network.get(), mnemonic_index));
            keep(&name, wallet::from_words(&words, network.get(), mnemonic_index)?, password_file.as_deref())
        }
        WalletCommand::Import { name, private_key, password_file, .. } => {
            free(&name)?;
            let wif = match private_key {
                Some(wif) => wif,
                None => secret("Private key: ")?,
            };
            keep(&name, wallet::parse(&wif)?, password_file.as_deref())
        }
        WalletCommand::List => {
            let accounts = wallet::list()?;
            for (name, account) in &accounts {
                println!("{name}  {}  {}", account.public_key, wallet::address(&account.public_key, Network::Signet));
            }
            if accounts.is_empty() {
                println!("no accounts; make one with `satkiln wallet new NAME`");
            }
            Ok(true)
        }
        WalletCommand::Address { name, network } => {
            let account = wallet::load(&name)?;
            warn_on_mainnet(network.get());
            println!("{}", wallet::address(&account.public_key, network.get()));
            Ok(true)
        }
        WalletCommand::Keys { file, network } => keys_table(&file, network.get()),
        WalletCommand::DecryptKeystore { name, network, password_file } => {
            let account = wallet::load(&name)?;
            let key = account.unlock(&password(password_file.as_deref(), &format!("Password for `{name}`: "), false)?)?;
            println!("{}", PrivateKey::new(key.inner, network.get()).to_wif());
            Ok(true)
        }
    }
}

/// Once, and on stderr, because the output may go into a file.
pub fn warn_on_mainnet(network: Network) {
    static ONCE: std::sync::Once = std::sync::Once::new();
    if network == Network::Bitcoin {
        ONCE.call_once(|| eprintln!("WARNING: {}", wallet::MAINNET_WARNING));
    }
}

/// Print what to add to `file`, so that its keys are our accounts of the same names.
pub fn keys_table(file: &Path, network: Network) -> Result<bool, String> {
    let spec = Spec::load(file).map_err(|e| format!("{}: {e}", file.display()))?;
    warn_on_mainnet(network);
    let (lock, network) = (spec.lock()?, spec::network_name(network));
    if spec.keys.contains_key(network) {
        return Err(format!("{} already has [keys.{network}]", file.display()));
    }
    let mut table = format!("\n[keys.{network}]\n");
    for name in lock.key_names() {
        table += &format!("{name} = \"{}\"\n", wallet::load(name)?.public_key);
    }
    let hashes: std::collections::BTreeSet<_> = lock.hashes.iter().map(|((kind, _), name)| (name, kind)).collect();
    for (name, kind) in hashes {
        table += &format!("{name} = \"\" # the {kind} hash, in hex, of a secret with 32 bytes\n");
    }
    print!("{table}");
    Ok(true)
}

impl Signing {
    /// Who signs. Asks for passwords, so call this when everything else is known to be fine.
    pub fn signer(&self, network: Network) -> Result<Signer, String> {
        if self.psbt.is_some() {
            return Ok(Signer::Others);
        }
        if self.accounts.is_empty() && self.private_keys.is_empty() {
            return Ok(Signer::Node);
        }
        warn_on_mainnet(network);
        let mut keys = self.private_keys.iter().map(|k| wallet::parse(k)).collect::<Result<Vec<_>, _>>()?;
        for name in &self.accounts {
            let account = wallet::load(name)?;
            let password = password(self.password_file.as_deref(), &format!("Password for `{name}`: "), false)?;
            keys.push(account.unlock(&password).map_err(|e| format!("account `{name}`: {e}"))?);
        }
        Ok(Signer::Keys(keys))
    }
}

/// An address, or the address of an account.
pub fn destination(text: &str, network: Network) -> Result<Address, String> {
    if let Ok(address) = text.parse::<Address<NetworkUnchecked>>() {
        return address.require_network(network).map_err(|_| format!("{text} is an address of another network"));
    }
    if !wallet::exists(text).unwrap_or(false) {
        return Err(format!("`{text}` is neither an address nor an account"));
    }
    let account = wallet::load(text)?;
    warn_on_mainnet(network);
    Ok(wallet::address(&account.public_key, network))
}

pub fn hash(kind: HashArg, value: Option<String>, text: bool) -> Result<bool, String> {
    let kind = kind.to_possible_value().expect("none is hidden").get_name().to_string();
    let Some(value) = value else {
        let secret = wallet::random::<32>()?;
        eprintln!("keep the secret: without it, the coins are lost. Whoever sees it knows it too");
        println!("secret  {}\nhash    {}", to_hex(&secret), to_hex(&send::hash(&kind, &secret)));
        return Ok(true);
    };
    let secret = if text { value.into_bytes() } else { from_hex(&value).map_err(|e| format!("{e}; add --text to hash it as text"))? };
    if secret.len() != 32 {
        eprintln!("note: descriptors only accept secrets of 32 bytes, and this one has {}", secret.len());
    }
    println!("{}", to_hex(&send::hash(&kind, &secret)));
    Ok(true)
}
