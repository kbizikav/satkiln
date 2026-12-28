//! Keys of our own, so that trying things out does not need another wallet. Kept in
//! `~/.satkiln/keystores`, one file each, encrypted with a password as BIP38 describes.
//!
// ponytail: an experiment. Secrets are not wiped from memory, and nobody has audited this; mainnet
// gets a warning. Real money belongs in the node's wallet or a hardware wallet (`--wallet`, `--psbt`).

use crate::spec::secp;
use aes::{
    cipher::{Block, BlockCipherDecrypt, BlockCipherEncrypt, KeyInit},
    Aes256,
};
use bitcoin::{
    base58,
    bip32::{DerivationPath, Xpriv},
    hashes::{sha256d, Hash},
    secp256k1::SecretKey,
    Address, CompressedPublicKey, Network, NetworkKind, PrivateKey, PublicKey,
};
use serde::{Deserialize, Serialize};
use std::{
    io::{ErrorKind, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::PathBuf,
};

pub const MAINNET_WARNING: &str = "accounts are an experiment, and nobody has audited the code that keeps and uses their \
    keys. On mainnet, only use them for amounts that you can afford to lose";

/// A key in the store. Only the public part is readable without the password.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Account {
    pub public_key: PublicKey,
    /// The private key, encrypted. Other wallets can read this too.
    bip38: String,
}

/// Bytes that nobody can guess.
pub fn random<const N: usize>() -> Result<[u8; N], String> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(|e| format!("no random numbers: {e}"))?;
    Ok(bytes)
}

pub fn generate() -> Result<PrivateKey, String> {
    let secret = SecretKey::from_slice(&random::<32>()?).map_err(|e| e.to_string())?; // fails once in 2^128
    Ok(PrivateKey::new(secret, NetworkKind::Test))
}

/// Read a private key in the usual format (WIF). Errors do not repeat it.
pub fn parse(wif: &str) -> Result<PrivateKey, String> {
    let key = PrivateKey::from_wif(wif.trim()).map_err(|_| "that is not a private key in WIF format")?;
    if !key.compressed {
        return Err("that private key is for an uncompressed public key, which SegWit does not allow".into());
    }
    Ok(key)
}

/// New words to write down, 12 or 24 of them.
pub fn new_words(count: usize) -> Result<String, String> {
    let entropy = random::<32>()?;
    let entropy = &entropy[..if count == 24 { 32 } else { 16 }];
    Ok(bip39::Mnemonic::from_entropy(entropy).map_err(|e| e.to_string())?.to_string())
}

/// Where other wallets look for the native SegWit addresses of an account (BIP84).
pub fn derivation(network: Network, index: u32) -> String {
    format!("m/84'/{}'/0'/0/{index}", u8::from(network != Network::Bitcoin))
}

/// The key that the words (BIP39, English, no passphrase) give at that path. Errors do not repeat the words.
pub fn from_words(words: &str, network: Network, index: u32) -> Result<PrivateKey, String> {
    let words = words.split_whitespace().collect::<Vec<_>>().join(" ").to_lowercase();
    let words = bip39::Mnemonic::parse_in_normalized(bip39::Language::English, &words).map_err(|e| format!("the words are not right: {e}"))?;
    let path: DerivationPath = derivation(network, index).parse().map_err(|e| format!("no key number {index}: {e}"))?;
    let master = Xpriv::new_master(NetworkKind::Test, &words.to_seed_normalized("")).map_err(|e| e.to_string())?;
    let key = master.derive_priv(secp(), &path).map_err(|e| e.to_string())?;
    Ok(PrivateKey::new(key.private_key, NetworkKind::Test))
}

/// Where the coins of a single key are: its P2WPKH address.
pub fn address(key: &PublicKey, network: Network) -> Address {
    Address::p2wpkh(&CompressedPublicKey(key.inner), network)
}

// ---- BIP38 --------------------------------------------------------------------------------------

/// Two AES blocks, and the pad for them, from the password and the salt.
fn derive(password: &str, salt: &[u8]) -> Result<([u8; 32], Aes256), String> {
    // BIP38 wants other characters normalized, or the same password may not work elsewhere.
    if !password.bytes().all(|b| (b' '..=b'~').contains(&b)) {
        return Err("only use ASCII characters in the password".into());
    }
    let mut out = [0; 64];
    let params = scrypt::Params::new(14, 8, 8).map_err(|e| e.to_string())?;
    scrypt::scrypt(password.as_bytes(), salt, &params, &mut out).map_err(|e| e.to_string())?;
    let (pad, key) = out.split_at(32);
    Ok((pad.try_into().expect("32 bytes"), Aes256::new_from_slice(key).expect("32 bytes")))
}

/// BIP38's check that the password was right, and the salt.
fn address_hash(key: &PrivateKey) -> [u8; 4] {
    let address = Address::p2pkh(key.public_key(secp()), Network::Bitcoin).to_string();
    sha256d::Hash::hash(address.as_bytes())[..4].try_into().expect("4 bytes")
}

pub fn encrypt(key: &PrivateKey, password: &str) -> Result<String, String> {
    let salt = address_hash(key);
    let (pad, aes) = derive(password, &salt)?;
    let mut data: Vec<u8> = key.inner.secret_bytes().iter().zip(pad).map(|(a, b)| a ^ b).collect();
    for block in data.chunks_mut(16) {
        aes.encrypt_block(<&mut Block<Aes256>>::try_from(block).expect("16 bytes"));
    }
    Ok(base58::encode_check(&[&[0x01, 0x42, 0xe0], &salt[..], &data].concat()))
}

pub fn decrypt(text: &str, password: &str) -> Result<PrivateKey, String> {
    let data = base58::decode_check(text).map_err(|e| format!("not a BIP38 key: {e}"))?;
    let ([0x01, 0x42, 0xe0, rest @ ..], 39) = (&data[..], data.len()) else {
        return Err("not a BIP38 key of the kind that satkiln writes".into());
    };
    let (salt, data) = rest.split_at(4);
    let (pad, aes) = derive(password, salt)?;
    let mut data = data.to_vec();
    for block in data.chunks_mut(16) {
        aes.decrypt_block(<&mut Block<Aes256>>::try_from(block).expect("16 bytes"));
    }
    let secret: Vec<u8> = data.iter().zip(pad).map(|(a, b)| a ^ b).collect();
    let key = SecretKey::from_slice(&secret).ok().map(|s| PrivateKey::new(s, NetworkKind::Test));
    key.filter(|k| address_hash(k) == salt).ok_or_else(|| "wrong password".into())
}

// ---- the store ----------------------------------------------------------------------------------

fn path(name: &str) -> Result<PathBuf, String> {
    // The same names work as `@name` in a file.
    if name.is_empty() || name.len() > 40 || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-') {
        return Err("an account name has up to 40 letters, digits, `_` or `-`".into());
    }
    Ok(directory()?.join(format!("{name}.json")))
}

fn directory() -> Result<PathBuf, String> {
    let home = std::env::home_dir().filter(|h| h.is_absolute()).ok_or("there is no home directory for the accounts")?;
    Ok(home.join(".satkiln/keystores"))
}

fn contents(key: &PrivateKey, password: &str) -> Result<String, String> {
    let account = Account { public_key: key.public_key(secp()), bip38: encrypt(key, password)? };
    serde_json::to_string_pretty(&account).map_err(|e| e.to_string())
}

/// Keep `key` as `name`. Never replaces an account: its coins would be lost.
pub fn save(name: &str, key: &PrivateKey, password: &str) -> Result<PathBuf, String> {
    let path = path(name)?;
    let text = contents(key, password)?;
    let write = || -> std::io::Result<()> {
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(path.parent().expect("in the store"))?;
        let mut file = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path)?;
        file.write_all(text.as_bytes())?;
        file.sync_all()
    };
    match write() {
        Ok(()) => Ok(path),
        Err(e) if e.kind() == ErrorKind::AlreadyExists => Err(format!("there is already an account `{name}`")),
        Err(e) => Err(format!("cannot save {}: {e}", path.display())),
    }
}

/// The old file stays until the new one is complete, so that the key cannot get lost in between.
pub fn change_password(name: &str, old: &str, new: &str) -> Result<(), String> {
    let (path, key) = (path(name)?, load(name)?.unlock(old)?);
    let (text, next) = (contents(&key, new)?, path.with_extension("new"));
    let write = || -> std::io::Result<()> {
        let mut file = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&next)?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        std::fs::rename(&next, &path)
    };
    write().map_err(|e| format!("cannot save {}: {e}; the old password still works", path.display()))
}

/// Delete the key for good. The password shows that this is meant.
pub fn remove(name: &str, password: &str) -> Result<(), String> {
    load(name)?.unlock(password)?;
    let path = path(name)?;
    std::fs::remove_file(&path).map_err(|e| format!("{}: {e}", path.display()))
}

pub fn exists(name: &str) -> Result<bool, String> { Ok(path(name)?.exists()) }

pub fn load(name: &str) -> Result<Account, String> {
    let path = path(name)?;
    let text = std::fs::read_to_string(&path).map_err(|e| match e.kind() {
        ErrorKind::NotFound => format!("there is no account `{name}`; make one with `satkiln wallet new {name}`"),
        _ => format!("{}: {e}", path.display()),
    })?;
    serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))
}

/// All accounts by name.
pub fn list() -> Result<Vec<(String, Account)>, String> {
    let directory = directory()?;
    let entries = match std::fs::read_dir(&directory) {
        Ok(entries) => entries,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(vec![]),
        Err(e) => return Err(format!("{}: {e}", directory.display())),
    };
    let mut names: Vec<_> = entries
        .filter_map(|e| e.ok()?.file_name().to_str()?.strip_suffix(".json").map(String::from))
        .filter(|name| path(name).is_ok())
        .collect();
    names.sort();
    names.into_iter().map(|name| load(&name).map(|account| (name, account))).collect()
}

impl Account {
    pub fn unlock(&self, password: &str) -> Result<PrivateKey, String> {
        let key = decrypt(&self.bip38, password)?;
        if key.public_key(secp()) != self.public_key {
            return Err("the public key in the file is not the one of its private key".into());
        }
        Ok(key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The test vectors of BIP38 for compressed keys without EC multiplication.
    #[test]
    fn bip38_vectors() {
        for (password, encrypted, wif) in [
            ("TestingOneTwoThree", "6PYNKZ1EAgYgmQfmNVamxyXVWHzK5s6DGhwP4J5o44cvXdoY7sRzhtpUeo", "L44B5gGEpqEDRS9vVPz7QT35jcBG2r3CZwSwQ4fCewXAhAhqGVpP"),
            ("Satoshi", "6PYLtMnXvfG3oJde97zRyLYFZCYizPU5T3LwgdYJz1fRhh16bU7u6PPmY7", "KwYgW8gcxj1JWJXhPSu4Fqwzfhp5Yfi42mdYmMa4XqK7NJxXUSK7"),
        ] {
            let key = PrivateKey::from_wif(wif).unwrap();
            assert_eq!(encrypt(&key, password).unwrap(), encrypted);
            assert_eq!(decrypt(encrypted, password).unwrap().inner, key.inner);
            assert_eq!(decrypt(encrypted, "satoshi").unwrap_err(), "wrong password");
        }
        assert!(encrypt(&generate().unwrap(), "\u{e9}").unwrap_err().contains("ASCII"));
        assert_ne!(generate().unwrap(), generate().unwrap());
    }

    /// The test vector of BIP84, and the same words on a test network. Other wallets show these addresses.
    #[test]
    fn words_give_the_keys_of_other_wallets() {
        let words = format!("{}about", "abandon ".repeat(11));
        let at = |network, index| from_words(&words, network, index).map(|k| address(&k.public_key(secp()), network).to_string());
        assert_eq!(at(Network::Bitcoin, 0).unwrap(), "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu");
        assert_eq!(at(Network::Bitcoin, 1).unwrap(), "bc1qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9g");
        assert_eq!(at(Network::Signet, 0).unwrap(), "tb1q6rz28mcfaxtmd6v789l9rrlrusdprr9pqcpvkl");
        assert!(at(Network::Signet, 1 << 31).unwrap_err().contains("no key number"));

        let first = from_words(&words, Network::Signet, 0).unwrap();
        assert_eq!(from_words(&format!("  {} ", words.replace(' ', "\n ").to_uppercase()), Network::Signet, 0).unwrap(), first);
        for wrong in [words.replace("about", "abandon"), words.replace("about", "secretword"), "abandon".into(), String::new()] {
            let error = from_words(&wrong, Network::Signet, 0).unwrap_err();
            assert!(error.contains("the words are not right") && !error.contains("secretword") && !error.contains("abandon"), "{error}");
        }
        for count in [12, 24] {
            let words = new_words(count).unwrap();
            assert_eq!(words.split(' ').count(), count);
            assert_ne!(words, new_words(count).unwrap());
            from_words(&words, Network::Signet, 0).unwrap();
        }
    }

    #[test]
    fn an_account_is_never_replaced() {
        let home = std::env::temp_dir().join(format!("satkiln-wallet-{}", std::process::id()));
        std::env::set_var("HOME", &home); // no other test in here looks at it
        let (first, second) = (generate().unwrap(), generate().unwrap());
        save("a", &first, "one").unwrap();
        assert!(save("a", &second, "two").unwrap_err().contains("already an account"));
        assert_eq!(load("a").unwrap().unlock("one").unwrap(), first);

        assert_eq!(change_password("a", "two", "three").unwrap_err(), "wrong password");
        assert!(change_password("a", "one", "\u{e9}").unwrap_err().contains("ASCII"));
        assert_eq!(load("a").unwrap().unlock("one").unwrap(), first);
        // What an interrupted change left behind is no account, and does not get in the way.
        std::fs::write(path("a").unwrap().with_extension("new"), "x".repeat(5000)).unwrap();
        assert_eq!(list().unwrap().len(), 1);
        change_password("a", "one", "three").unwrap();
        assert_eq!(load("a").unwrap().unlock("one").unwrap_err(), "wrong password");
        assert_eq!(load("a").unwrap().unlock("three").unwrap(), first);
        assert_eq!(std::fs::read_dir(directory().unwrap()).unwrap().count(), 1);

        assert_eq!(remove("a", "one").unwrap_err(), "wrong password");
        assert!(exists("a").unwrap());
        remove("a", "three").unwrap();
        assert!(!exists("a").unwrap() && remove("a", "three").is_err());
        std::fs::remove_dir_all(home).unwrap();
    }
}
