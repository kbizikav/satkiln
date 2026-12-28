//! Coins only move when every safety rule holds. Needs `bitcoind` and `bitcoin-cli` in PATH.
//!
//! The signet here is private: its challenge is OP_TRUE, and its first 101 blocks (paying to the
//! test key "signet-miner") are in tests/data, so everything but the block signature is real signet.
use bitcoin::{
    consensus::encode::serialize_hex, hashes::{sha256, Hash}, Amount, Network, OutPoint, PrivateKey, Psbt, Transaction, Txid,
};
use satkiln::{backend::{Backend, Esplora}, node::Rpc, send::{address, Chain, Prepared, Signer}, spec::{build, test_key, test_output, test_preimage, Lock, Spec}};
use std::{
    io::{BufRead, BufReader, Read, Write}, os::unix::fs::PermissionsExt, path::{Path, PathBuf},
    process::{Child, Command, Stdio}, time::{Duration, Instant},
};

const BIN: &str = env!("CARGO_BIN_EXE_satkiln");

/// The network of whoever runs the tests must not matter.
fn bin() -> Command { let mut c = Command::new(BIN); c.env_remove("SATKILN_NETWORK"); c }
const VAULT: &str = include_str!("../examples/vault.kiln.toml");

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Dir {
        let dir = std::env::temp_dir().join(format!("satkiln-send-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Dir(dir.canonicalize().unwrap())
    }
    fn write(&self, name: &str, text: &str) { std::fs::write(self.0.join(name), text).unwrap() }
    /// Run satkiln here. Returns the exit code and everything it printed.
    fn kiln(&self, args: &[&str]) -> (i32, String) {
        let out = bin().args(args).current_dir(&self.0).env("HOME", &self.0).stdin(Stdio::null()).output().unwrap();
        (out.status.code().unwrap(), String::from_utf8_lossy(&[out.stdout, out.stderr].concat()).into_owned())
    }
}

impl Drop for Dir {
    fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); }
}

struct Kill(Child);

impl Drop for Kill {
    fn drop(&mut self) { let _ = self.0.kill(); let _ = self.0.wait(); }
}

struct Signet { dir: Dir, _node: Kill, rpc: Rpc }

impl Signet {
    fn start(name: &str) -> Signet {
        // Something else may take the port before bitcoind does.
        let (dir, node, rpc) = Signet::node(name).or_else(|_| Signet::node(name)).unwrap();
        let s = Signet { dir, _node: node, rpc };
        s.rpc.call(&["createwallet", "miner"]).unwrap();
        let wif = PrivateKey::new(test_key("signet-miner").secret_key(), Network::Signet).to_wif();
        let desc = format!("wpkh({wif})");
        let sum = s.rpc.json(&["getdescriptorinfo", &desc]).unwrap()["checksum"].as_str().unwrap().to_string();
        let import = serde_json::json!([{ "desc": format!("{desc}#{sum}"), "timestamp": "now" }]);
        assert!(s.wallet("miner", &["importdescriptors", &import.to_string()]).contains("true"));
        for block in include_str!("data/signet-op-true-blocks.txt").lines() {
            assert_eq!(s.rpc.call(&["submitblock", block]).unwrap(), "");
        }
        s
    }
    fn node(name: &str) -> Result<(Dir, Kill, Rpc), String> {
        let dir = Dir::new(name);
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        std::fs::create_dir(dir.0.join("node")).unwrap();
        // `signet=1` in the file, as most people have it, although satkiln also passes -chain=signet.
        // Without `rpcbind`, bitcoind would go on with only IPv6 if the port is taken.
        dir.write("node/bitcoin.conf", &format!(
            "signet=1\nlisten=0\nprinttoconsole=0\nfallbackfee=0.0001\n[signet]\nsignetchallenge=51\nconnect=0\nrpcport={port}\n\
             rpcbind=127.0.0.1\nrpcallowip=127.0.0.1\n"
        ));
        let data = format!("-datadir={}", dir.0.join("node").display());
        let mut node = Kill(Command::new("bitcoind").arg(&data).stdin(Stdio::null()).spawn().unwrap());
        let rpc = Rpc { cli: "bitcoin-cli".into(), args: vec![data] };
        let deadline = Instant::now() + Duration::from_secs(30);
        while let Err(e) = rpc.call(&["getblockcount"]) {
            if node.0.try_wait().unwrap().is_some() || Instant::now() > deadline {
                return Err(e);
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        Ok((dir, node, rpc))
    }
    fn wallet(&self, name: &str, args: &[&str]) -> String {
        let mut rpc = self.rpc.clone();
        rpc.args.push(format!("-rpcwallet={name}"));
        rpc.call(args).unwrap()
    }
    /// Create a wallet and return the key expression of its first address, as a user would look it up.
    fn wallet_key(&self, name: &str) -> String {
        self.rpc.call(&["createwallet", name]).unwrap();
        let address = self.wallet(name, &["getnewaddress"]);
        let info: serde_json::Value = serde_json::from_str(&self.wallet(name, &["getaddressinfo", &address])).unwrap();
        let desc = info["desc"].as_str().unwrap();
        desc[desc.find('(').unwrap() + 1..desc.find(')').unwrap()].to_string()
    }
    fn mine(&self, blocks: u32) {
        let address = self.wallet("miner", &["getnewaddress"]);
        self.rpc.call(&["-rpcclienttimeout=0", "generatetoaddress", &blocks.to_string(), &address, "2000000000"]).unwrap();
    }
    fn mempool(&self) -> usize { self.rpc.json(&["getrawmempool"]).unwrap().as_array().unwrap().len() }
    fn kiln(&self, wallet: &str, args: &[&str]) -> (i32, String) {
        let data = format!("--cli-arg={}", self.rpc.args[0]);
        self.dir.kiln(&[args, &["--network", "signet", "--wallet", wallet, &data]].concat())
    }
    fn ok(&self, wallet: &str, args: &[&str]) -> String {
        let (code, text) = self.kiln(wallet, args);
        assert_eq!(code, 0, "{args:?}\n{text}");
        text
    }
    /// The command must fail with `reason` and leave the mempool alone.
    fn refused(&self, wallet: &str, args: &[&str], reason: &str) {
        let before = self.mempool();
        let (code, text) = self.kiln(wallet, args);
        assert!(code == 2 && text.contains(reason), "wanted `{reason}`, exit {code}: {args:?}\n{text}");
        assert_eq!(self.mempool(), before, "something was sent: {args:?}\n{text}");
    }
}

fn sent<'a>(args: &[&'a str]) -> Vec<&'a str> { [args, &["--broadcast"]].concat() }

fn with_keys(spec: &str, table: &str) -> String {
    let (head, spends) = spec.split_once("[[spend]]").unwrap();
    format!("{head}\n[keys.signet]\n{table}\n\n[[spend]]{spends}")
}

#[test]
fn signet_vault_from_fund_to_spend() {
    let s = Signet::start("vault");
    let (hot, cold) = (s.wallet_key("hot"), s.wallet_key("cold"));
    let vault = VAULT.replace("144", "2").replace("143", "1");
    s.dir.write("vault.kiln.toml", &with_keys(&vault, &format!("hot = \"{hot}\"\ncold = \"{cold}\"")));
    let to = s.wallet("miner", &["getnewaddress"]);
    let fund = ["fund", "vault.kiln.toml", "--amount", "0.5", "--fee-rate", "2"];

    // Dry run by default: no transaction, no record.
    assert!(s.ok("miner", &fund).contains("Nothing was sent"));
    assert_eq!(s.mempool(), 0);
    assert!(!s.dir.0.join("deployments").exists());

    s.refused("miner", &[&sent(&fund)[..], &["--max-fee", "100"]].concat(), "above the limit");
    s.refused("hot", &sent(&fund), "nsufficient funds");
    // If the descriptor cannot be saved, the coins must not move.
    s.dir.write("deployments", "a file where the directory should be");
    s.refused("miner", &sent(&fund), "Not a directory");
    std::fs::remove_file(s.dir.0.join("deployments")).unwrap();
    // Something in the way, not permissions: those do not stop root, which containers run as.
    let address = s.ok("miner", &fund).split("locking coins at ").nth(1).unwrap().lines().next().unwrap().to_string();
    let in_the_way = s.dir.0.join(format!("deployments/signet/{address}.tmp"));
    std::fs::create_dir_all(&in_the_way).unwrap();
    s.refused("miner", &sent(&fund), "cannot save");
    std::fs::remove_dir(&in_the_way).unwrap();

    let text = s.ok("miner", &sent(&fund));
    assert_eq!(s.mempool(), 1, "{text}");
    let records: Vec<_> = std::fs::read_dir(s.dir.0.join("deployments/signet")).unwrap().map(|e| e.unwrap().path()).collect();
    assert_eq!(records.len(), 1);
    let record: serde_json::Value = serde_json::from_slice(&std::fs::read(&records[0]).unwrap()).unwrap();
    assert_eq!(record["outpoints"].as_array().unwrap().len(), 1);
    // Core must agree that the saved descriptor leads to the funded address.
    let derived = s.rpc.json(&["deriveaddresses", record["descriptor"].as_str().unwrap()]).unwrap();
    assert_eq!(derived[0], record["address"]);

    // The hot key has to wait two blocks.
    let hot_spend = ["spend", "vault.kiln.toml", "hot can spend after 2 blocks", "--to", &to, "--fee-rate", "2"];
    s.mine(1);
    s.refused("hot", &sent(&hot_spend), "non-BIP68-final");
    s.mine(1);
    s.refused("cold", &sent(&hot_spend), "cannot sign this alone");
    s.refused("hot", &[&sent(&hot_spend)[..], &["--max-fee", "10"]].concat(), "above the limit");
    s.refused("hot", &["spend", "vault.kiln.toml", "nobody can use the key path", "--to", &to, "--broadcast"], "expected to fail");
    s.refused("hot", &["spend", "vault.kiln.toml", "hot can spend after 2 blocks", "--to",
        "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", "--broadcast"], "another network");
    assert!(s.ok("hot", &hot_spend).contains("Nothing was sent"));
    assert_eq!(s.mempool(), 0);
    assert!(s.ok("hot", &["utxo", "vault.kiln.toml"]).contains("total 0.50000000 BTC") || s.ok("hot", &["utxo", "vault.kiln.toml"]).contains("total 0.5 BTC"));
    s.ok("hot", &sent(&hot_spend));
    assert_eq!(s.mempool(), 1);
    // A pending spend and other coins: which one is meant is not for us to guess.
    s.ok("miner", &["fund", "vault.kiln.toml", "--amount", "0.2", "--fee-rate", "2", "--broadcast"]);
    s.refused("hot", &hot_spend, "(an unconfirmed transaction spends it)");
    s.mine(1);
    assert_eq!(s.mempool(), 0);
    s.mine(2);
    s.ok("hot", &sent(&hot_spend));
    assert_eq!(s.mempool(), 1);
    // Stuck? The same command with a higher fee replaces it.
    s.refused("hot", &sent(&hot_spend), "txn-already-in-mempool");
    let mut faster = hot_spend;
    *faster.last_mut().unwrap() = "20";
    assert!(s.ok("hot", &sent(&faster)).contains("replaces an unconfirmed transaction"));
    assert_eq!(s.mempool(), 1);
    s.mine(1);
    s.refused("hot", &sent(&hot_spend), "no unspent coins at");

    // The cold key signs somewhere else.
    s.ok("miner", &sent(&fund));
    s.mine(1);
    s.ok("miner", &["spend", "vault.kiln.toml", "cold can spend at any time", "--to", &to, "--fee-rate", "2", "--psbt", "cold.psbt"]);
    s.refused("miner", &["broadcast", "cold.psbt"], "not fully signed");
    let unsigned = std::fs::read_to_string(s.dir.0.join("cold.psbt")).unwrap();
    let sign = |wallet: &str| -> String {
        let answer = s.wallet(wallet, &["walletprocesspsbt", &unsigned, "true", "DEFAULT", "true", "false"]);
        serde_json::from_str::<serde_json::Value>(&answer).unwrap()["psbt"].as_str().unwrap().into()
    };
    s.refused("miner", &["broadcast", &sign("hot")], "not fully signed");
    s.dir.write("signed.psbt", &sign("cold"));
    s.ok("miner", &["broadcast", "signed.psbt"]);
    assert_eq!(s.mempool(), 1);
    s.mine(1);
    assert_eq!(s.mempool(), 0, "the spend was mined");
}

#[test]
fn signet_htlc_with_a_preimage() {
    let s = Signet::start("htlc");
    let (alice, bob) = (s.wallet_key("alice"), s.wallet_key("bob"));
    let secret = "11".repeat(32);
    let hash = <bitcoin::hashes::sha256::Hash as bitcoin::hashes::Hash>::hash(&[0x11; 32]);
    let htlc = include_str!("../examples/htlc.kiln.toml");
    s.dir.write("htlc.kiln.toml", &with_keys(htlc, &format!("alice = \"{alice}\"\nbob = \"{bob}\"\nsecret = \"{hash}\"")));
    let to = s.wallet("miner", &["getnewaddress"]);
    s.ok("miner", &["fund", "htlc.kiln.toml", "--amount", "0.1", "--fee-rate", "2", "--broadcast"]);
    let claim = ["spend", "htlc.kiln.toml", "bob claims with the preimage", "--to", &to, "--fee-rate", "2", "--broadcast"];
    s.refused("bob", &claim, "cannot sign this alone");
    s.refused("bob", &[&claim[..], &["--preimage", &"22".repeat(32)]].concat(), "matches no hash");
    s.refused("alice", &["spend", "htlc.kiln.toml", "alice gets the refund at the timeout", "--to", &to, "--fee-rate", "2", "--broadcast"], "non-final");
    s.ok("bob", &[&claim[..], &["--preimage", &secret]].concat());
    assert_eq!(s.mempool(), 2);
}

#[test]
fn keys_that_must_not_be_used() {
    let s = Signet::start("keys");
    let good = s.wallet_key("hot");
    let public = |name: &str| test_key(name).public_key().to_string();
    let fund = |s: &Signet, spec: &str, reason: &str| {
        s.dir.write("x.kiln.toml", spec);
        s.refused("miner", &["fund", "x.kiln.toml", "--amount", "0.5", "--fee-rate", "2", "--broadcast"], reason);
    };
    fund(&s, VAULT, "`@cold` has no value for signet");
    fund(&s, &with_keys(VAULT, &format!("hot = \"{good}\"")), "`@cold` has no value for signet");
    fund(&s, &with_keys(VAULT, &format!("hot = \"{good}\"\ncold = \"{}\"", public("cold"))), "public test key");
    fund(&s, &with_keys(VAULT, &format!("hot = \"{good}\"\ncold = \"{}\"", public("hot"))), "public test key");
    fund(&s, &with_keys(VAULT, &format!("hot = \"{good}\"\ncold = \"{good}\"")), "same key");
    // Test keys and hashes under other names, or without any.
    fund(&s, &with_keys(VAULT, &format!("hot = \"{good}\"\ncold = \"{}\"", public("savings"))), "public test key");
    let literal = format!("descriptor = 'tr(@nums,pk({}))'\n[[spend]]\nname = 'x'\nwitness = ['<sig:mine>']\nleaf = 'pk({})'\nexpect = 'ok'",
        public("mine"), public("mine"));
    fund(&s, &literal, "public test key");
    // A private key pasted by mistake is refused and not repeated on the screen.
    let wif = PrivateKey::new(test_key("mine").secret_key(), Network::Signet).to_wif();
    s.dir.write("x.kiln.toml", &with_keys(VAULT, &format!("hot = \"{good}\"\ncold = \"{wif}\"")));
    let (code, text) = s.kiln("miner", &["fund", "x.kiln.toml", "--amount", "0.5", "--broadcast"]);
    assert!(code == 2 && text.contains("a private key in this file") && !text.contains(&wif), "{text}");
    fund(&s, &with_keys(VAULT, &format!("hot = \"{good}\"\ncold = \"nonsense\"")), "not a public key");
    // The records hold a copy of the file, so its other parts must be clean too.
    let elsewhere = with_keys(VAULT, &format!("hot = \"{good}\"\ncold = \"{}\"", s.wallet_key("cold")));
    fund(&s, &format!("# {wif}\n{elsewhere}"), "a private key in this file");
    fund(&s, &format!("{elsewhere}\n[keys.mainnet]\ncold = \"{wif}\""), "a private key in this file");
    fund(&s, &format!("{elsewhere}\n[keys.mainnet]\ncold = \"{}\"", "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"), "could be a private key");
    let xpub = "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8/0/1";
    fund(&s, &with_keys(VAULT, &format!("hot = \"{good}\"\ncold = \"{xpub}\"")), "another network");

    let one = |lock: &str, table: &str, spend: &str| format!("{lock}\n[keys.signet]\n{table}\n[[spend]]\nname='x'\n{spend}");
    let a = format!("a = \"{good}\"");
    fund(&s, &one("descriptor='wsh(pk(@a))'", &a, "sign=['a']\nexpect='EVAL_FALSE'"), "its own test fails");
    fund(&s, &one("descriptor='wsh(pk(@a))'", &a, "sign=['a']\nexpect='ok'\n[[never]]\nname='n'\nkeys=['a']"), "is possible");
    fund(&s, &one("descriptor='wsh(or_i(pk(@a),older(9)))'", &a, "sign=['a']\nexpect='ok'"), "does not consider this lock safe");
    fund(&s, &one("descriptor='tr(@a,older(9))'", &a, "sign=['a']\nexpect='ok'"), "does not consider this lock safe");
    let hash = <sha256::Hash as Hash>::hash(&test_preimage("secret"));
    let (secret, wrong) = (format!("descriptor='wsh(and_v(v:pk(@a),sha256({hash})))'"), "0".repeat(64));
    fund(&s, &one(&secret, &a, &format!("witness=['{wrong}', '<sig:a>']\nexpect='EVAL_FALSE'")), "public test preimage");

    // Keys that the owner could not sign for, or that may be private.
    let point = good.rsplit(']').next().unwrap();
    let origin = good.strip_suffix(point).unwrap();
    let x_only = &point[2..];
    let secret_hex = "5e".repeat(32);
    for lock in ["wsh(pkh(@a))", "tr(@a)"] {
        for key in [x_only.to_string(), format!("{origin}{x_only}")] {
            let table = format!("a = \"{key}\"");
            fund(&s, &one(&format!("descriptor='{lock}'"), &table, "sign=['a']\nexpect='ok'"), "could be a private key");
        }
    }
    let tpub = "tpubD6NzVbkrYhZ4WaWSyoBvQwbpLkojyoTZPRsgXELWz3Popb3qkjcJyJUGLnL4qHHoQvao8ESaAstxYSnhyswJ76uZPStJRJCTKvosUCJZL5B";
    fund(&s, &one("descriptor='wsh(pk(@a))'", &format!("a = \"{tpub}\""), "sign=['a']\nexpect='ok'"), "whole account");
    // The same without quotes, with a missing quote, and as a name: never on the screen.
    for line in [format!("a = {wif}"), format!("a = \"{wif}"), format!("{wif} = 'x'"), format!("a = \"{x_only}\"\nb = \"{wif}\"")] {
        let line = line.replace(&wif, &secret_hex); // a WIF is refused before anything else is read
        s.dir.write("x.kiln.toml", &one("descriptor='wsh(pk(@a))'", &line, "sign=['a']\nexpect='ok'"));
        let (code, text) = s.kiln("miner", &["fund", "x.kiln.toml", "--amount", "0.5", "--broadcast"]);
        assert!(code == 2 && !text.contains(&secret_hex), "{line}: {text}");
    }
    s.dir.write("x.kiln.toml", &format!("descriptor='wsh(pk(@{wif}))'\n[[spend]]\nname='x'\nsign=['{wif}']\nexpect='ok'"));
    let (code, text) = s.dir.kiln(&["test", "x.kiln.toml"]);
    assert!(code == 2 && text.contains("a private key in this file") && !text.contains(&wif), "{text}");
    s.dir.write("x.kiln.toml", &format!("descriptor='wsh(pk(@{secret_hex}))'\n[[spend]]\nname='x'\nsign=['{secret_hex}']\nexpect='ok'"));
    let (code, text) = s.dir.kiln(&["test", "x.kiln.toml"]);
    assert!(code == 2 && text.contains("too long") && !text.contains(&secret_hex), "{text}");

    // Everything that is wrong is said, not only the first thing.
    fund(&s, &one("descriptor='wsh(or_i(pk(@a),and_v(v:older(9),older(4194305))))'", &a, "sign=['a']\nexpect='ok'"), "timelock");
    // The chain is at height 101.
    fund(&s, &one("descriptor='wsh(and_v(v:pk(@a),after(80)))'", &a, "sign=['a']\nlocktime=80\nexpect='ok'"), "after(80) has already passed");
    fund(&s, &one("descriptor='tr(@nums,and_v(v:pk(@a),after(1500000000)))'", &a, "sign=['a']\nlocktime=1500000000\nexpect='ok'"), "already passed");
    fund(&s, &one("descriptor='sh(pk(@a))'", &a, "sign=['a']\nexpect='ok'"), "only SegWit and Taproot");
    // In a raw script, nothing may depend on what anyone can make.
    let raw = |script: &str, witness: &str| format!("script='{script}'\nwrap='wsh'\n[[spend]]\nname='x'\nwitness='{witness}'\nexpect='ok'");
    let hot = format!("<{}> CHECKSIG", public("hot"));
    fund(&s, &raw("@hot CHECKSIG", "<sig:hot>"), "public test key");
    fund(&s, &raw("SHA256 @sha256:s EQUAL", "<preimage:s>"), "public test key or preimage");
    fund(&s, &raw(&hot, "<sig:hot>"), "no <sig:...>");
    let argument = |script: &str, more: &[&str], reason: &str| {
        s.refused("miner", &[&["fund", "--script", script, "--amount", "0.5", "--fee-rate", "2", "--broadcast"][..], more].concat(), reason);
    };
    argument("@hot CHECKSIG", &["--witness", "<sig:hot>", "--allow-unsafe"], "public test key");
    argument(&hot, &["--witness", "<sig:hot>", "--allow-unsafe"], "public test values");
    argument(&hot, &[], "nothing shows that this script can be unlocked");
    argument("ADD 5 NUMEQUAL", &["--witness", "2 2", "--allow-unsafe"], "does not unlock the script: EVAL_FALSE");

    // A node on another network.
    s.dir.write("x.kiln.toml", VAULT);
    let data = format!("--cli-arg={}", s.rpc.args[0]);
    for network in ["mainnet", "testnet4", "regtest"] {
        let (code, text) = s.dir.kiln(&["fund", "x.kiln.toml", "--amount", "0.5", "--broadcast", "--network", network, &data]);
        assert!(code == 2 && text.contains("the node is on `signet`"), "{network}: {text}");
    }
    assert_eq!(s.mempool(), 0);
}

/// A stand-in for bitcoin-cli that gives prepared answers and logs the commands it got.
struct Fake { dir: Dir, chain: Chain }

impl Fake {
    fn new(name: &str, network: Network) -> Fake {
        let dir = Dir::new(name);
        let cli = dir.0.join("bitcoin-cli");
        let at = dir.0.display();
        dir.write("bitcoin-cli", &format!(
            "#!/bin/sh\nfor a in \"$@\"; do\n  if [ -f \"{at}/$a.ok\" ]; then echo \"$a\" >> {at}/log; cat \"{at}/$a.ok\"; exit 0; fi\n  \
             if [ -f \"{at}/$a.err\" ]; then echo \"$a\" >> {at}/log; cat \"{at}/$a.err\" >&2; exit 1; fi\ndone\necho \"no answer for $*\" >&2; exit 1\n"
        ));
        std::fs::set_permissions(&cli, std::fs::Permissions::from_mode(0o755)).unwrap();
        dir.write("getblockchaininfo.ok", &format!("{{\"chain\":\"{}\"}}", network.to_core_arg()));
        dir.write("testmempoolaccept.ok", "[{\"allowed\":true}]");
        dir.write("sendrawtransaction.ok", "whatever");
        let chain = Chain {
            network, backend: Backend::Node(Rpc { cli, args: vec![] }), max_fee: Amount::from_sat(50_000),
            allow_mainnet: false, records: dir.0.join("deployments"),
        };
        Fake { dir, chain }
    }
    /// Every outpoint holds these coins.
    fn coins(&self, lock: &Lock, amount: Amount) {
        self.dir.write("gettxout.ok", &format!(
            "{{\"value\":{:.8},\"scriptPubKey\":{{\"hex\":\"{}\"}}}}", amount.to_btc(), lock.spk.to_hex_string()));
    }
    fn called(&self, command: &str) -> bool {
        std::fs::read_to_string(self.dir.0.join("log")).unwrap_or_default().lines().any(|l| l == command)
    }
}

/// A lock with test keys and a transaction that spends 100,000 sats from it for a fee of 10,000.
fn signed() -> (Lock, Amount, Transaction) {
    let spec: Spec = "descriptor='wsh(pk(@a))'\n[[spend]]\nname='x'\nsign=['a']\nexpect='ok'".parse().unwrap();
    let (lock, coins) = (spec.lock().unwrap(), Amount::from_sat(100_000));
    let outpoint = OutPoint::new(Txid::all_zeros(), 1);
    let tx = build(&lock, &spec.spend[0], outpoint, coins, test_output(coins)).unwrap().tx;
    (lock, coins, tx)
}

#[test]
fn mainnet_needs_permission_and_confirmation() {
    let mut fake = Fake::new("mainnet", Network::Bitcoin);
    let (lock, coins, tx) = signed();
    fake.coins(&lock, coins);
    let checked = fake.chain.check(tx.clone()).unwrap();
    assert!(fake.chain.send(&checked, |_| true).unwrap_err().contains("--allow-mainnet"));
    fake.chain.allow_mainnet = true;
    assert!(fake.chain.send(&checked, |_| false).unwrap_err().contains("not confirmed"));

    // The command line refuses when nobody can type the confirmation.
    let path = format!("{}:{}", fake.dir.0.display(), std::env::var("PATH").unwrap());
    let out = bin().args(["broadcast", &serialize_hex(&tx), "--network", "mainnet", "--allow-mainnet"])
        .env("PATH", path).current_dir(&fake.dir.0).stdin(Stdio::null()).output().unwrap();
    assert!(!out.status.success() && String::from_utf8_lossy(&out.stderr).contains("at a terminal"));
    assert!(!fake.called("sendrawtransaction"));

    let shown = std::cell::RefCell::new(String::new());
    fake.chain.send(&checked, |s| { *shown.borrow_mut() = s.into(); true }).unwrap();
    assert!(fake.called("sendrawtransaction"));
    for part in ["mainnet", "bc1p", "0.00090000 BTC", "10000 sats"] {
        assert!(shown.borrow().contains(part), "{part}: {}", shown.borrow());
    }
}

#[test]
fn only_checked_transactions_can_be_sent() {
    let mut fake = Fake::new("checks", Network::Signet);
    let (lock, coins, tx) = signed();
    fake.coins(&lock, coins);
    fake.chain.check(tx.clone()).unwrap();
    let mut forged = tx.clone();
    forged.output[0].value -= Amount::ONE_SAT;
    assert!(fake.chain.check(forged).unwrap_err().contains("input 0 is invalid: EVAL_FALSE"));
    fake.dir.write("testmempoolaccept.ok", "[{\"allowed\":false,\"reject-reason\":\"dust\"}]");
    assert!(fake.chain.check(tx.clone()).unwrap_err().contains("would not accept it now: dust"));
    fake.dir.write("testmempoolaccept.ok", "[{\"allowed\":true}]");
    fake.chain.max_fee = Amount::from_sat(9_999);
    assert!(fake.chain.check(tx).unwrap_err().contains("above the limit"));
}

#[test]
fn a_lost_answer_is_not_a_failure() {
    let fake = Fake::new("lost", Network::Signet);
    let (lock, coins, tx) = signed();
    fake.coins(&lock, coins);
    let checked = fake.chain.check(tx.clone()).unwrap();
    std::fs::remove_file(fake.dir.0.join("sendrawtransaction.ok")).unwrap();
    fake.dir.write("sendrawtransaction.err", "error: timeout on transient error: Could not connect to the server");
    let error = fake.chain.send(&checked, |_| true).unwrap_err();
    assert!(error.contains("MAY HAVE BEEN SENT") && error.contains(&tx.compute_txid().to_string()), "{error}");
    fake.dir.write("getmempoolentry.ok", "{}");
    assert_eq!(fake.chain.send(&checked, |_| true).unwrap(), tx.compute_txid());
    std::fs::remove_file(fake.dir.0.join("getmempoolentry.ok")).unwrap();
    fake.dir.write("sendrawtransaction.err", "error code: -26\nerror message:\ndust");
    let error = fake.chain.send(&checked, |_| true).unwrap_err();
    assert!(error.contains("dust") && !error.contains("MAY HAVE"), "{error}");
}

#[test]
fn a_wallet_that_does_something_else_is_noticed() {
    let fake = Fake::new("wallet", Network::Signet);
    let (lock, coins, tx) = signed();
    fake.coins(&lock, coins);
    let reply = |command: &str, tx: &Transaction| {
        let mut tx = tx.clone();
        tx.input[0].witness.clear();
        let psbt = Psbt::from_unsigned_tx(tx).unwrap();
        fake.dir.write(&format!("{command}.ok"), &format!("{{\"psbt\":\"{psbt}\"}}"));
    };
    let to = address(&lock, Network::Signet).unwrap();
    let fund = |sats, signer| fake.chain.pay(&to, Amount::from_sat(sats), Some(2.0), &signer).err().unwrap_or_default();
    // It pays somebody else, or another amount.
    reply("walletcreatefundedpsbt", &tx);
    assert!(fund(90_000, Signer::Node).contains("did not create the requested output"));
    let mut right = tx.clone();
    right.output[0].script_pubkey = lock.spk.clone();
    reply("walletcreatefundedpsbt", &right);
    assert!(fund(90_001, Signer::Node).contains("did not create the requested output"));
    // It changes the transaction while signing.
    reply("walletprocesspsbt", &tx);
    assert!(fund(90_000, Signer::Node).contains("changed the transaction"));
    // An unsigned PSBT has the same fee limit, and a summary.
    assert_eq!(fund(90_000, Signer::Others), "");
    let Prepared::Unsigned(_, summary) = fake.chain.pay(&to, Amount::from_sat(90_000), Some(2.0), &Signer::Others).unwrap() else { panic!() };
    assert!(summary.contains("fee      10000 sats") && summary.contains("0.00090000 BTC"), "{summary}");
    fake.coins(&lock, Amount::from_sat(190_000));
    assert!(fund(90_000, Signer::Others).contains("above the limit"));
    assert!(!fake.called("sendrawtransaction"));
}

/// One wallet can sign for two ways. The one that was asked for must be used, on every route.
#[test]
fn a_spend_uses_the_way_it_names() {
    let s = Signet::start("ways");
    let first = s.wallet_key("both");
    let second = {
        let address = s.wallet("both", &["getnewaddress"]);
        let info: serde_json::Value = serde_json::from_str(&s.wallet("both", &["getaddressinfo", &address])).unwrap();
        let desc = info["desc"].as_str().unwrap().to_string();
        desc[desc.find('(').unwrap() + 1..desc.find(')').unwrap()].to_string()
    };
    let to = s.wallet("miner", &["getnewaddress"]);
    let spends = "[[spend]]\nname='hot'\nsign=['hot']\nsequence=2\nexpect='ok'\n[[spend]]\nname='cold'\nsign=['cold']\nexpect='ok'";
    let locks = ["wsh(or_d(pk(@cold),and_v(v:pk(@hot),older(2))))", "tr(@cold,{pk(@cold),and_v(v:pk(@hot),older(2))})"];
    for (i, lock) in locks.iter().enumerate() {
        let file = format!("{i}.kiln.toml");
        s.dir.write(&file, &format!("descriptor='{lock}'\n[keys.signet]\ncold=\"{first}\"\nhot=\"{second}\"\n{spends}"));
        // Taproot makes this wallet look for keys by their x coordinate; both must be found.
        let text = s.ok("miner", &["fund", &file, "--amount", "0.2", "--fee-rate", "2", "--broadcast"]);
        assert!(text.contains("nobody has shown that `hot` can sign"), "the miner has neither key: {text}");
        s.ok("miner", &["fund", &file, "--amount", "0.3", "--fee-rate", "2", "--broadcast"]);
        s.mine(2);

        let record = std::fs::read_dir(s.dir.0.join("deployments/signet")).unwrap().map(|e| e.unwrap().path())
            .map(|p| serde_json::from_slice::<serde_json::Value>(&std::fs::read(p).unwrap()).unwrap())
            .find(|r| r["file"] == file.as_str()).unwrap();
        let coins: Vec<String> = record["outpoints"].as_array().unwrap().iter().map(|o| o.as_str().unwrap().into()).collect();
        let spend = |rest: &[&str]| -> Vec<String> {
            ["spend", &file, "hot", "--to", &to, "--fee-rate", "2"].iter().chain(rest).map(|a| a.to_string()).collect()
        };
        let args = |v: &Vec<String>| v.iter().map(String::as_str).map(|s| s.to_string()).collect::<Vec<_>>();
        let run = |v: Vec<String>| { let v = args(&v); s.ok("both", &v.iter().map(String::as_str).collect::<Vec<_>>()) };
        s.refused("both", &["spend", &file, "hot", "--to", &to, "--broadcast", "--fee-rate", "2"], "several coins");
        let other = s.rpc.json(&["getblock", &s.rpc.call(&["getbestblockhash"]).unwrap()]).unwrap()["tx"][0].as_str().unwrap().to_string();
        s.refused("both", &["spend", &file, "hot", "--to", &to, "--broadcast", "--fee-rate", "2", "--outpoint", &format!("{other}:0")], "not locked by this script");

        let direct = run(spend(&["--outpoint", &coins[0], "--broadcast"]));
        run(spend(&["--outpoint", &coins[1], "--psbt", "x.psbt"]));
        let unsigned = std::fs::read_to_string(s.dir.0.join("x.psbt")).unwrap();
        let answer = s.wallet("both", &["walletprocesspsbt", &unsigned, "true", "DEFAULT", "true", "false"]);
        let answer: serde_json::Value = serde_json::from_str(&answer).unwrap();
        s.dir.write("x.psbt", answer["psbt"].as_str().unwrap());
        let external = s.ok("miner", &["broadcast", "x.psbt"]);
        for text in [direct, external] {
            let txid = text.lines().find_map(|l| l.strip_prefix("sent ")).unwrap();
            let tx = s.rpc.json(&["getrawtransaction", txid, "1"]).unwrap();
            let witness: Vec<&str> = tx["vin"][0]["txinwitness"].as_array().unwrap().iter().map(|w| w.as_str().unwrap()).collect();
            // wsh: signature by hot, no signature by cold, script. tr: signature, leaf with OP_CSV, control block.
            assert_eq!(witness.len(), 3, "{lock}: {witness:?}");
            assert!(if i == 0 { witness[1].is_empty() } else { witness[1].ends_with("b2") }, "{lock}: {witness:?}");
            assert!(text.contains("(2.0 sat/vB)") || text.contains("(1.9") || text.contains("(2.1"), "the fee rate is off: {text}");
        }
        s.mine(1);
        assert_eq!(s.mempool(), 0);

        // A wallet that knows the whole lock may finalize on its own, and choose the cheaper way.
        s.ok("miner", &["fund", &file, "--amount", "0.1", "--fee-rate", "2", "--broadcast"]);
        s.mine(2);
        run(spend(&["--psbt", "y.psbt"]));
        let unsigned: Psbt = std::fs::read_to_string(s.dir.0.join("y.psbt")).unwrap().parse().unwrap();
        let mut all = unsigned.clone();
        let descriptor: miniscript::Descriptor<miniscript::DefiniteDescriptorKey> = record["descriptor"].as_str().unwrap().parse().unwrap();
        miniscript::psbt::PsbtExt::update_input_with_descriptor(&mut all, 0, &descriptor).unwrap();
        let sign = |psbt: &Psbt| {
            let answer = s.wallet("both", &["walletprocesspsbt", &psbt.to_string()]);
            let answer: serde_json::Value = serde_json::from_str(&answer).unwrap();
            assert_eq!(answer["complete"], true);
            answer["psbt"].as_str().unwrap().to_string()
        };
        s.refused("miner", &["broadcast", &sign(&all)], "in another way than the one that was asked for");
        // Finalizing the PSBT as it was made is fine.
        s.ok("miner", &["broadcast", &sign(&unsigned)]);
        s.mine(1);
    }
    // The wallet with the keys is recognized as able to sign, except for a key it does not have.
    s.dir.write("y.kiln.toml", &format!("descriptor='{}'\n[keys.signet]\ncold=\"{first}\"\nhot=\"{}\"\n{spends}", locks[1], s.wallet_key("elsewhere")));
    let (_, text) = s.kiln("both", &["fund", "y.kiln.toml", "--amount", "0.2", "--fee-rate", "2"]);
    assert!(text.contains("shown that `hot`") && !text.contains("shown that `cold`"), "{text}");
}

#[test]
fn regtest_uses_the_node_of_this_directory() {
    let dir = Dir::new("regtest");
    dir.write("vault.kiln.toml", VAULT);
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port().to_string();
    let mut node = Kill(bin().args(["node", "--port", &port]).current_dir(&dir.0).stdout(Stdio::piped()).spawn().unwrap());
    let mut line = String::new();
    BufReader::new(node.0.stdout.as_mut().unwrap()).read_line(&mut line).unwrap();
    let rpc = Rpc { cli: "bitcoin-cli".into(), args: vec![format!("-datadir={}", dir.0.join(".satkiln/regtest").display())] };
    let to = rpc.call(&["getnewaddress"]).unwrap();
    let ok = |args: &[&str]| {
        let (code, text) = dir.kiln(&[args, &["--network", "regtest"]].concat());
        assert_eq!(code, 0, "{args:?}\n{text}");
        text
    };
    for name in ["cold can spend at any time", "hot can spend after 144 blocks"] {
        ok(&["fund", "vault.kiln.toml", "--amount", "1", "--broadcast"]);
        rpc.call(&["generatetoaddress", "144", &to]).unwrap();
        assert!(ok(&["spend", "vault.kiln.toml", name, "--to", &to, "--broadcast"]).contains("sent"));
        rpc.call(&["generatetoaddress", "1", &to]).unwrap();
        assert_eq!(rpc.json(&["getrawmempool"]).unwrap().as_array().unwrap().len(), 0);
    }
    assert!(Path::new(&dir.0.join(".satkiln/deployments/regtest")).is_dir());
    ok(&["fund", "vault.kiln.toml", "--amount", "1", "--broadcast"]);
    ok(&["spend", "vault.kiln.toml", "cold can spend at any time", "--to", &to, "--psbt", "x.psbt"]);
    let psbt: Psbt = std::fs::read_to_string(dir.0.join("x.psbt")).unwrap().parse().unwrap();
    assert_eq!(psbt.unsigned_tx.output[0].script_pubkey, to.parse::<bitcoin::Address<_>>().unwrap().assume_checked().script_pubkey());
}

/// `satkiln node` in a directory, for as long as this lives.
struct Regtest { dir: Dir, _node: Kill }

impl Regtest {
    /// Blocks only when a test asks for them.
    fn start(name: &str) -> Regtest { Regtest::start_with(name, &["--no-mining"]) }
    fn start_with(name: &str, options: &[&str]) -> Regtest {
        let dir = Dir::new(name);
        dir.write("pw", "correct horse\n");
        // Something else may take the port before the node does.
        for _ in 0..5 {
            let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port().to_string();
            let mut node = Kill(bin().args(["node", "--port", &port]).args(options).current_dir(&dir.0).stdout(Stdio::piped()).spawn().unwrap());
            if BufReader::new(node.0.stdout.as_mut().unwrap()).read_line(&mut String::new()).unwrap() > 0 {
                return Regtest { dir, _node: node };
            }
        }
        panic!("the node does not start");
    }
    fn ok(&self, args: &[&str]) -> String {
        let (code, text) = self.dir.kiln(args);
        assert_eq!(code, 0, "{args:?}\n{text}");
        text
    }
    fn refused(&self, args: &[&str], reason: &str) {
        let (code, text) = self.dir.kiln(args);
        assert!(code == 2 && text.contains(reason), "wanted `{reason}`, exit {code}: {args:?}\n{text}");
    }
    fn address(&self, name: &str) -> String { self.ok(&["wallet", "address", name]).trim().into() }
}

/// From no keys at all to coins that went through a lock and back, without any other wallet.
#[test]
fn accounts_from_a_new_key_to_a_spend() {
    let r = Regtest::start("accounts");
    let pw = ["--password-file", "pw"];
    for name in ["payer", "cold", "hot"] {
        let text = r.ok(&[&["wallet", "new", name][..], &pw].concat());
        assert!(text.contains("tb1q") && text.contains("bcrt1q") && !text.contains("private key"), "{text}");
    }
    r.refused(&[&["wallet", "new", "cold"][..], &pw].concat(), "already an account");
    r.refused(&[&["wallet", "new", "../cold"][..], &pw].concat(), "an account name has");
    assert_eq!(r.ok(&["wallet", "ls"]).lines().count(), 3);
    let file = r.dir.0.join(".satkiln/keystores/cold.json");
    assert_eq!(std::fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);

    // Its own keys for the lock, on regtest too.
    r.dir.write("vault.kiln.toml", &VAULT.replace("144", "3").replace("143", "2"));
    r.refused(&["spend", "vault.kiln.toml", "cold can spend at any time", "--to", "payer", "--outpoint",
        &format!("{}:0", "00".repeat(32))], "does not exist");
    let table = r.ok(&["wallet", "keys", "vault.kiln.toml"]);
    r.dir.write("vault.kiln.toml", &(std::fs::read_to_string(r.dir.0.join("vault.kiln.toml")).unwrap() + &table));
    r.refused(&["wallet", "keys", "vault.kiln.toml"], "already has [keys.regtest]");
    r.ok(&["test", "vault.kiln.toml"]);

    // The node's wallet pays the account, which pays the lock.
    let by = |args: &[&'static str], name: &'static str| [args, &["--account", name], &pw, &["--broadcast"]].concat();
    let fund = ["fund", "vault.kiln.toml", "--amount", "0.4", "--fee-rate", "3"];
    r.ok(&["send", "payer", "--amount", "0.3", "--broadcast"]);
    r.ok(&["send", &r.address("payer"), "--amount", "0.7", "--broadcast"]);
    r.refused(&by(&fund, "payer"), "has 0 BTC to spend");
    r.ok(&["mine"]);
    assert!(r.ok(&["utxo", "payer"]).contains("total 1 BTC"));
    let text = r.ok(&by(&fund, "payer"));
    assert!(text.contains("(3.0 sat/vB)") && text.matches("\nfrom ").count() == 1, "{text}");
    r.refused(&by(&["send", "cold", "--amount", "0.31"], "payer"), "has 0.30000000 BTC to spend");
    r.ok(&["mine"]);
    // Two coins at once, and change that is too small to keep.
    let left = 100_000_000 - 40_000_000 - fee(&text);
    let most = Amount::from_sat(left - 208 * 2 - 200).to_string_in(bitcoin::Denomination::Bitcoin);
    let all = ["send", "hot", "--amount", &most, "--account", "payer", "--password-file", "pw", "--fee-rate", "2"];
    let text = r.ok(&all);
    assert!(text.matches("\nfrom ").count() == 2 && text.matches("\nto ").count() == 1 && fee(&text) <= 208 * 2 + 200 + 10, "{text}");

    // Only the key that the spend names can take the coins out.
    let cold = ["spend", "vault.kiln.toml", "cold can spend at any time", "--to", "payer", "--fee-rate", "2"];
    r.refused(&[&cold[..], &["--broadcast"]].concat(), "Sign with --account");
    r.refused(&by(&cold, "hot"), "`cold` has to sign too");
    r.refused(&by(&cold, "nobody"), "there is no account `nobody`");
    r.dir.write("wrong", "incorrect horse");
    r.refused(&[&cold[..], &["--account", "cold", "--password-file", "wrong"]].concat(), "wrong password");
    r.ok(&by(&cold, "cold"));
    r.ok(&["mine"]);
    r.ok(&by(&fund, "payer"));
    r.ok(&["mine", "2"]);
    let hot = ["spend", "vault.kiln.toml", "hot can spend after 3 blocks", "--to", "payer", "--fee-rate", "2"];
    r.refused(&by(&hot, "hot"), "non-BIP68-final");
    r.ok(&["mine"]);
    // A private key works like an account.
    let wif = r.ok(&["wallet", "decrypt-keystore", "hot", "--password-file", "pw"]);
    r.ok(&[&hot[..], &["--private-key", wif.trim(), "--broadcast"]].concat());
    r.ok(&["mine"]);
    assert!(r.ok(&["utxo", "vault.kiln.toml"]).contains("total 0 BTC"));

    // Without a name, nothing is saved, and what is printed can be imported.
    let text = r.ok(&["wallet", "new"]);
    let wif = text.lines().find_map(|l| l.strip_prefix("private key ")).unwrap();
    assert_eq!(r.ok(&["wallet", "ls"]).lines().count(), 3);
    r.ok(&[&["wallet", "import", "again", "--private-key", wif][..], &pw].concat());
    assert!(text.contains(&r.address("again")));
    let (code, text) = r.dir.kiln(&[&["wallet", "import", "x", "--private-key", "5e5e"][..], &pw].concat());
    assert!(code == 2 && text.contains("not a private key") && !text.contains("5e5e"), "{text}");
    r.refused(&["send", "nobody", "--amount", "1"], "neither an address nor an account");
}

/// The steps in the README files, as a reader would paste them. Only the password is not typed.
#[test]
fn the_steps_in_the_readme_work() {
    let readme = include_str!("../README.md");
    let block = |kind: &str, with: &str| {
        let start = format!("```{kind}\n");
        let mut blocks = readme.split(&start).skip(1).map(|b| b.split("```").next().unwrap());
        blocks.find(|b| b.contains(with)).unwrap().to_string()
    };
    let r = Regtest::start_with("readme", &[]);
    r.dir.write("vault.kiln.toml", &block("toml", "[[spend]]"));
    let steps: Vec<_> = block("sh", "wallet new").lines().filter(|l| !l.is_empty()).map(|line| {
        let command = line.split(" #").next().unwrap().trim();
        let secret = command.contains("wallet new") || command.contains("--account");
        command.replacen("satkiln", BIN, 1) + if secret { " --password-file pw" } else { "" }
    }).collect();
    assert!(steps.len() >= 8);
    let out = Command::new("sh").env_remove("SATKILN_NETWORK").args(["-ec", &steps.join("\n")]).current_dir(&r.dir.0).env("HOME", &r.dir.0).output().unwrap();
    let text = String::from_utf8_lossy(&[out.stdout, out.stderr].concat()).into_owned();
    assert!(out.status.success() && text.matches("\nsent ").count() == 2, "{text}");
    r.ok(&["mine"]);
    assert!(r.ok(&["utxo", "cold"]).contains("total 0.499"));
}

/// The fee in a summary, in sats.
fn fee(summary: &str) -> u64 {
    summary.split("fee      ").nth(1).unwrap().split(' ').next().unwrap().parse().unwrap()
}

/// On signet the only mature coins are those of the first block, whatever the others are worth.
#[test]
fn a_private_key_pays_on_signet() {
    let s = Signet::start("own");
    let (hot, cold) = (s.wallet_key("hot"), s.wallet_key("cold"));
    s.dir.write("vault.kiln.toml", &with_keys(VAULT, &format!("hot = \"{hot}\"\ncold = \"{cold}\"")));
    let wif = PrivateKey::new(test_key("signet-miner").secret_key(), Network::Signet).to_wif();
    let data = format!("--cli-arg={}", s.rpc.args[0]);
    let fund = ["fund", "vault.kiln.toml", "--amount", "0.5", "--fee-rate", "2", "--network", "signet", &data, "--private-key", &wif, "--broadcast"];
    let (code, text) = s.dir.kiln(&fund);
    assert_eq!(code, 0, "{text}");
    assert_eq!(s.mempool(), 1);

    // Without anyone's key: a raw script, as an argument and in a file.
    let puzzle = "script = 'ADD 5 NUMEQUAL'\nwrap = 'wsh'\n[[spend]]\nname = 'x'\nwitness = '2 3'\nexpect = 'ok'";
    let at = address(&puzzle.parse::<Spec>().unwrap().lock().unwrap(), Network::Signet).unwrap().to_string();
    let to = s.wallet("cold", &["getnewaddress"]);
    s.dir.write("puzzle.kiln.toml", puzzle);
    let script = ["--script", "ADD 5 NUMEQUAL", "--fee-rate", "2", "--witness", "2 3"];
    for (fund, spend) in [
        ([&["fund", "--amount", "0.1"][..], &script].concat(), [&["spend", &at, "--to", &to][..], &script].concat()),
        (vec!["fund", "puzzle.kiln.toml", "--amount", "0.1", "--fee-rate", "2"], vec!["spend", "puzzle.kiln.toml", "x", "--to", &to, "--fee-rate", "2"]),
    ] {
        s.mine(1);
        assert_eq!(s.mempool(), 0);
        for (wallet, command) in [("miner", fund), ("cold", spend)] {
            let text = s.ok(wallet, &sent(&command));
            assert!(text.contains("warning: whoever sees a witness"), "{text}");
        }
        assert_eq!(s.mempool(), 2);
    }
    // This node has no index: it finds what its wallet knows, and what is not in a block yet.
    let id = |text: &str| text.split("\nsent ").nth(1).unwrap().trim().to_string();
    let ours = id(&s.ok("miner", &sent(&["send", &to, "--amount", "0.01", "--fee-rate", "2"])));
    assert!(s.ok("miner", &["tx", &ours]).contains("waiting for a block\nfee         282 sats (2.0 sat/vB)"));
    let stranger = [&["spend", "puzzle.kiln.toml", "x", "--to", "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx", "--fee-rate", "2"][..]].concat();
    s.mine(1);
    assert!(s.ok("miner", &["tx", &ours]).contains("1 confirmation, "));
    s.ok("miner", &sent(&["fund", "puzzle.kiln.toml", "--amount", "0.1", "--fee-rate", "2"]));
    let theirs = id(&s.ok("cold", &sent(&stranger)));
    let text = s.ok("cold", &["tx", &theirs]); // its parent is not in a block either
    assert!(text.contains("script    ADD 5 NUMEQUAL") && text.contains("fee         170 sats (2.0 sat/vB)"), "{text}");
    s.mine(1);
    s.refused("cold", &["tx", &theirs], "Without -txindex");

    // A descriptor as an argument, with keys of the node's wallets.
    let vault = "tr(@nums,{pk(@cold),and_v(v:pk(@hot),older(145))})"; // not the address from above
    let keys = [format!("cold={cold}"), format!("hot={hot}")];
    let with = ["--descriptor", vault, "--fee-rate", "2", "--key", &keys[0], "--key", &keys[1]];
    s.mine(1);
    let text = s.ok("miner", &sent(&[&["fund", "--amount", "0.2"][..], &with].concat()));
    let vault_at = text.split("locking coins at ").nth(1).unwrap().lines().next().unwrap();
    s.mine(1);
    let spend = sent(&[&["spend", vault_at, "--to", &to][..], &with].concat()).to_vec();
    s.refused("hot", &spend, "non-BIP68-final");
    s.refused("miner", &spend, "there is no signature to unlock");
    assert!(s.ok("cold", &spend).contains("unlocking with cold\n"));
    let public = format!("hot={}", test_key("hot").public_key());
    s.refused("miner", &sent(&["fund", "--amount", "0.2", "--descriptor", vault, "--key", &keys[0], "--key", &public]), "public test key");
    s.refused("miner", &sent(&["fund", "--amount", "0.2", "--descriptor", vault, "--key", &keys[0]]), "`@hot` is not an account");

    // Coins of a script are lost with the script.
    let record = std::fs::read_to_string(s.dir.0.join(format!("deployments/signet/{at}.json"))).unwrap();
    assert!(record.contains("raw(93559c)"), "{record}");
}

/// Accounts work on mainnet, with a warning and behind the same two gates as everything else.
#[test]
fn accounts_on_mainnet() {
    let mut fake = Fake::new("own-mainnet", Network::Bitcoin);
    let [cold, hot] = [satkiln::wallet::generate().unwrap(), satkiln::wallet::generate().unwrap()];
    let public = |k: &PrivateKey| k.public_key(satkiln::spec::secp());
    let table = format!("cold = \"{}\"\nhot = \"{}\"", public(&cold), public(&hot));
    let spec: Spec = with_keys(VAULT, &table).replace("[keys.signet]", "[keys.mainnet]").parse().unwrap();
    let lock = spec.lock_for(Network::Bitcoin).unwrap();
    let to = address(&lock, Network::Bitcoin).unwrap();
    fake.coins(&lock, Amount::from_sat(100_000));
    let coins = (OutPoint::new(Txid::all_zeros(), 0), bitcoin::TxOut { value: Amount::from_sat(100_000), script_pubkey: lock.spk.clone() });
    let spend = |key| fake.chain.spend(&spec, &spec.spend[0], coins.clone(), &to, Some(2.0), &[], &Signer::Keys(vec![key]));
    assert!(spend(hot).err().unwrap().contains("`cold` has to sign too"));
    let Prepared::Ready(checked) = spend(cold).unwrap() else { panic!() };
    assert!(fake.chain.send(&checked, |_| true).unwrap_err().contains("--allow-mainnet"));
    fake.chain.allow_mainnet = true;
    assert!(fake.chain.send(&checked, |_| false).unwrap_err().contains("not confirmed"));
    assert!(!fake.called("sendrawtransaction"));

    fake.dir.write("pw", "x");
    let wif = PrivateKey::new(cold.inner, Network::Bitcoin).to_wif();
    let (code, text) = fake.dir.kiln(&["wallet", "import", "real", "--private-key", &wif, "--password-file", "pw"]);
    assert_eq!(code, 0, "{text}");
    for (args, part) in [
        (&["wallet", "address", "real", "--network", "mainnet"][..], "\nbc1q"),
        (&["wallet", "address", "real", "--network", "signet"], "\ntb1q"),
    ] {
        let (_, text) = fake.dir.kiln(args);
        assert_eq!(text.contains("WARNING"), args.contains(&"mainnet"), "{text}");
        assert!(format!("\n{text}").contains(part), "{text}");
    }

    // A raw script, through the command itself. The node says that the account has one coin.
    let own = satkiln::wallet::address(&public(&cold), Network::Bitcoin);
    fake.dir.write("scantxoutset.ok", &format!(
        "{{\"height\":900,\"unspents\":[{{\"txid\":\"{}\",\"vout\":0,\"amount\":0.00100000,\"height\":5,\"coinbase\":false}}]}}", Txid::all_zeros()));
    fake.dir.write("gettxout.ok", &format!(
        "{{\"value\":0.00100000,\"scriptPubKey\":{{\"hex\":\"{}\"}}}}", own.script_pubkey().to_hex_string()));
    let from_node = |lock: [&str; 2], more: &[&str]| {
        let args = [&["fund", lock[0], lock[1], "--amount", "0.0005", "--fee-rate", "2", "--network", "mainnet"][..], more].concat();
        let path = format!("{}:{}", fake.dir.0.display(), std::env::var("PATH").unwrap());
        let out = bin().args(args).current_dir(&fake.dir.0).env("HOME", &fake.dir.0).env("PATH", path).stdin(Stdio::null()).output().unwrap();
        (out.status.success(), String::from_utf8_lossy(&[out.stdout, out.stderr].concat()).into_owned())
    };
    let fund = |lock, more: &[&str]| from_node(lock, &[&["--account", "real", "--password-file", "pw"], more].concat());
    for (more, done, part) in [
        (&["--broadcast", "--allow-mainnet"][..], false, "nothing shows that this script can be unlocked"),
        (&["--witness", "2 3"], true, "Nothing was sent"),
        (&["--allow-unsafe"], true, "Nothing was sent"),
        (&["--witness", "2 3", "--broadcast"], false, "Add --allow-mainnet"),
        (&["--witness", "2 3", "--broadcast", "--allow-mainnet"], false, "not confirmed; nothing was sent"),
    ] {
        let (ok, text) = fund(["--script", "ADD 5 NUMEQUAL"], more);
        assert!(ok == done && text.contains(part), "{more:?}: {text}");
        assert!(!part.contains("othing was sent") || text.contains("warning: whoever sees"), "{text}");
    }
    let (ok, text) = fund(["--descriptor", "wsh(and_v(v:pk(@real),older(9)))"], &[]);
    assert!(ok && text.matches("WARNING").count() == 1 && text.contains("--network mainnet"), "{text}");
    // Also if the account only receives. This stops before it needs coins, as the node has no wallet.
    let (_, text) = from_node(["--descriptor", "wsh(pk(@real))"], &[]);
    assert!(text.contains("WARNING"), "{text}");
    assert!(!fake.called("sendrawtransaction"));

    let (_, text) = fake.dir.kiln(&["wallet", "decrypt-keystore", "real", "--network", "mainnet", "--password-file", "pw"]);
    assert_eq!(text.trim(), wif);
}

/// An Esplora server for a node: only what satkiln asks for. `mode` makes it misbehave.
struct Server { url: String, mode: std::sync::Arc<std::sync::Mutex<&'static str>> }

impl Server {
    fn start(rpc: Rpc) -> Server {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let mode = std::sync::Arc::new(std::sync::Mutex::new(""));
        let shared = mode.clone();
        let mut blocks: u64 = rpc.call(&["getblockcount"]).unwrap().parse().unwrap();
        let mut mined = std::collections::BTreeMap::new();
        std::thread::spawn(move || for stream in listener.incoming() {
            let mut stream = BufReader::new(stream.unwrap());
            let (mut first, mut line, mut length) = (String::new(), String::new(), 0);
            stream.read_line(&mut first).unwrap();
            while { line.clear(); stream.read_line(&mut line).unwrap(); line != "\r\n" } {
                if let Some(n) = line.to_lowercase().strip_prefix("content-length:") { length = n.trim().parse().unwrap(); }
            }
            let mut body = vec![0; length];
            stream.read_exact(&mut body).unwrap();
            // The transactions of new blocks, because a node without an index cannot find them.
            while blocks < rpc.call(&["getblockcount"]).unwrap().parse().unwrap() {
                blocks += 1;
                let hash = rpc.call(&["getblockhash", &blocks.to_string()]).unwrap();
                for tx in rpc.json(&["getblock", &hash, "2"]).unwrap()["tx"].as_array().unwrap() {
                    mined.insert(tx["txid"].as_str().unwrap().to_string(), tx["hex"].as_str().unwrap().to_string());
                }
            }
            let path = first.split(' ').nth(1).unwrap().to_string();
            let answer = Server::answer(&rpc, &mined, *shared.lock().unwrap(), &path, String::from_utf8(body).unwrap());
            let (code, text) = answer.unwrap_or_else(|| (404, "not found".into()));
            write!(stream.get_mut(), "HTTP/1.1 {code} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}", text.len()).unwrap();
        });
        Server { url, mode }
    }

    fn answer(rpc: &Rpc, mined: &std::collections::BTreeMap<String, String>, mode: &str, path: &str, body: String) -> Option<(u16, String)> {
        let ok = |text: Result<String, String>| Some((200, text.ok()?));
        let hex = |txid: &str| mined.get(txid).cloned().or_else(|| rpc.call(&["getrawtransaction", txid]).ok());
        match path.split('/').skip(1).collect::<Vec<_>>()[..] {
            ["block-height", _] if mode == "web page" => Some((200, "<!doctype html>".into())),
            ["block-height", height] => ok(rpc.call(&["getblockhash", height])),
            ["blocks", "tip", "hash"] => ok(rpc.call(&["getbestblockhash"])),
            ["block", hash] => {
                let mut block = rpc.json(&["getblockheader", hash]).ok()?;
                (block["timestamp"], block["tx_count"]) = (block["time"].take(), block["nTx"].take());
                Some((200, block.to_string()))
            }
            ["fee-estimates"] if mode == "low fees" => Some((200, "{\"6\":0.1}".into())),
            ["fee-estimates"] => Some((200, "{\"1\":9.5,\"6\":3.0004}".into())),
            ["address", address, "utxo"] => {
                let unit = if mode == "wrong value" { 2e8 } else { 1e8 };
                let found = rpc.json(&["scantxoutset", "start", &format!("[\"addr({address})\"]")]).unwrap();
                let coin = |u: &serde_json::Value, value: &serde_json::Value, vout: &serde_json::Value, status| serde_json::json!({
                    "txid": u["txid"], "vout": vout, "value": (value.as_f64().unwrap() * unit).round() as u64, "status": status });
                let mut list: Vec<_> = found["unspents"].as_array().unwrap().iter()
                    .map(|u| coin(u, &u["amount"], &u["vout"], serde_json::json!({"confirmed": true, "block_height": u["height"]}))).collect();
                for txid in rpc.json(&["getrawmempool"]).unwrap().as_array().unwrap() {
                    let tx = rpc.json(&["getrawtransaction", txid.as_str().unwrap(), "1"]).unwrap();
                    let ours = tx["vout"].as_array().unwrap().iter().filter(|o| o["scriptPubKey"]["address"] == address);
                    list.extend(ours.map(|o| coin(&tx, &o["value"], &o["n"], serde_json::json!({"confirmed": false}))));
                }
                Some((200, serde_json::Value::from(list).to_string()))
            }
            ["tx", txid, "hex"] if mode == "another transaction" => Some((200, mined.iter().find(|(id, _)| *id != txid)?.1.clone())),
            ["tx", txid, "hex"] => Some((200, hex(txid)?)),
            ["tx", txid] => {
                let tx = rpc.json(&["getrawtransaction", txid, "2"]).ok()?;
                let more = u64::from(mode == "wrong coins");
                let coins = |o: &serde_json::Value| serde_json::json!({
                    "scriptpubkey": o["scriptPubKey"]["hex"], "value": (o["value"].as_f64().unwrap() * 1e8).round() as u64 + more });
                let parent = |i: &serde_json::Value| {
                    let parent = rpc.json(&["getrawtransaction", i["txid"].as_str()?, "1"]).ok()?;
                    Some(coins(&parent["vout"][i["vout"].as_u64()? as usize]))
                };
                let vin: Vec<_> = tx["vin"].as_array()?.iter().map(|i| serde_json::json!({"prevout": parent(i)})).collect();
                let header = tx["blockhash"].as_str().map(|hash| rpc.json(&["getblockheader", hash]).unwrap());
                let status = header.map_or(serde_json::json!({"confirmed": false}), |h| serde_json::json!({
                    "confirmed": true, "block_height": h["height"], "block_time": h["time"] }));
                Some((200, serde_json::json!({"vin": vin, "status": status}).to_string()))
            }
            ["tx", txid, "outspend", vout] => {
                let there = |mempool| rpc.call(&["gettxout", txid, vout, mempool]).is_ok_and(|t| !t.is_empty());
                let (free, in_a_block) = (there("true"), !there("false"));
                Some((200, serde_json::json!({"spent": !free, "status": {"confirmed": !free && in_a_block}}).to_string()))
            }
            ["txs", "test"] if mode == "no test" => None,
            ["txs", "test"] => ok(rpc.call(&["testmempoolaccept", &body])),
            ["tx"] if mode == "down" => Some((502, "bad gateway".into())),
            ["tx"] => {
                let sent = rpc.call(&["sendrawtransaction", &body]);
                Some(match (mode, sent) {
                    ("lost answer", _) => (504, "timeout".into()),
                    (_, Ok(txid)) => (200, txid),
                    (_, Err(e)) => (400, e),
                })
            }
            _ => None,
        }
    }
    fn mode(&self, mode: &'static str) { *self.mode.lock().unwrap() = mode; }
}

/// The same as with a node, but only the server knows the chain.
#[test]
fn a_public_server_instead_of_a_node() {
    let r = Regtest::start("api");
    let rpc = Rpc { cli: "bitcoin-cli".into(), args: vec![format!("-datadir={}", r.dir.0.join(".satkiln/regtest").display())] };
    let server = Server::start(rpc.clone());
    let api = format!("--api={}", server.url);
    let pw = ["--password-file", "pw"];
    for name in ["payer", "cold", "hot"] {
        r.ok(&[&["wallet", "new", name][..], &pw].concat());
    }
    r.dir.write("vault.kiln.toml", &VAULT.replace("144", "2").replace("143", "1"));
    let table = r.ok(&["wallet", "keys", "vault.kiln.toml"]);
    r.dir.write("vault.kiln.toml", &(std::fs::read_to_string(r.dir.0.join("vault.kiln.toml")).unwrap() + &table));
    let mempool = || rpc.json(&["getrawmempool"]).unwrap().as_array().unwrap().len();

    r.ok(&["send", "payer", "--amount", "1", "--broadcast"]);
    let text = r.ok(&["utxo", "payer", &api]);
    assert!(text.contains("1 BTC  unconfirmed") && text.contains("total 0 BTC"), "{text}");
    let fund = ["fund", "vault.kiln.toml", "--amount", "0.4", "--account", "payer", "--password-file", "pw", &api];
    r.refused(&fund, "has 0 BTC to spend");
    r.ok(&["mine"]);
    assert!(r.ok(&["utxo", "payer", &api]).contains("total 1 BTC"));

    // Servers that lie, or that leave things open.
    server.mode("another transaction");
    r.refused(&sent(&fund), "gave another transaction");
    server.mode("web page");
    r.refused(&["utxo", "payer", &api], "is `/api` missing");
    server.mode("wrong value");
    r.refused(&sent(&fund), "contradictory answers");
    server.mode("no test");
    r.refused(&sent(&fund), "cannot test a transaction");
    server.mode("down");
    r.refused(&sent(&fund), "MAY HAVE BEEN SENT");
    r.refused(&["utxo", "payer", &api, "--network", "signet"], "is not a server for signet");
    r.refused(&["utxo", "payer", &format!("{api}/oops")], "is this an Esplora server?");
    r.refused(&["utxo", "payer", "--api"], "add --network signet");
    r.refused(&["utxo", "payer", "--api=file:///etc/passwd"], "is not a URL");
    r.refused(&["fund", "vault.kiln.toml", "--amount", "0.4", &api], "no wallet; use --account");
    assert_eq!(mempool(), 0);
    server.mode("lost answer");
    assert!(r.ok(&sent(&fund)).contains("sent "));
    assert_eq!(mempool(), 1);
    server.mode("");
    r.ok(&["mine"]);

    let hot = ["spend", "vault.kiln.toml", "hot can spend after 2 blocks", "--to", "payer", "--account", "hot", "--password-file", "pw", &api];
    r.refused(&sent(&hot), "would not accept it now: non-BIP68-final");
    r.ok(&["mine"]);
    r.ok(&["spend", "vault.kiln.toml", "hot can spend after 2 blocks", "--to", "payer", "--psbt", "out.psbt", &api]);
    let psbt: Psbt = std::fs::read_to_string(r.dir.0.join("out.psbt")).unwrap().trim().parse().unwrap();
    assert!(psbt.inputs[0].non_witness_utxo.is_some());
    let text = r.ok(&[&sent(&hot)[..], &["--fee-rate", "2"]].concat());
    assert!(!text.contains("replaces"));
    let text = r.ok(&[&sent(&hot)[..], &["--fee-rate", "5"]].concat());
    assert!(text.contains("replaces an unconfirmed transaction"), "{text}");
    assert_eq!(mempool(), 1);
    r.ok(&["mine"]);
    r.refused(&sent(&hot), "no unspent coins at");

    let [node, api] = [Backend::Node(rpc), Backend::Esplora(Esplora::new(&server.url).unwrap())];
    assert_eq!(node.tip().unwrap(), api.tip().unwrap());
    assert_eq!(api.fee_rate().unwrap(), 3.001);
    server.mode("low fees");
    assert_eq!(api.fee_rate().unwrap(), 1.0);
}

/// Like anvil: a transaction is in a block as soon as the command returns, whoever sent it.
#[test]
fn every_transaction_gets_a_block() {
    let r = Regtest::start_with("automine", &[]);
    let rpc = Rpc { cli: "bitcoin-cli".into(), args: vec![format!("-datadir={}", r.dir.0.join(".satkiln/regtest").display())] };
    let height = || rpc.call(&["getblockcount"]).unwrap().parse::<u32>().unwrap();
    // It gets there, and stays there.
    let settles_at = |wanted: u32| {
        let start = Instant::now();
        while height() < wanted && start.elapsed() < Duration::from_secs(20) { std::thread::sleep(Duration::from_millis(20)); }
        std::thread::sleep(Duration::from_millis(500));
        assert_eq!(height(), wanted);
    };
    r.ok(&["wallet", "new", "alice", "--password-file", "pw"]);
    settles_at(101);
    r.ok(&["send", "alice", "--amount", "1", "--broadcast"]);
    assert!(r.ok(&["utxo", "alice"]).contains("total 1 BTC"));
    settles_at(102);

    // `send` does not return before the block, however long that takes.
    let signal = |name: &str| assert!(Command::new("kill").args([name, &r._node.0.id().to_string()]).status().unwrap().success());
    signal("-STOP");
    let mut send = bin().args(["send", "alice", "--amount", "1", "--broadcast"])
        .current_dir(&r.dir.0).env("HOME", &r.dir.0).stdout(Stdio::null()).spawn().unwrap();
    while rpc.json(&["getrawmempool"]).unwrap().as_array().unwrap().is_empty() { std::thread::sleep(Duration::from_millis(20)); }
    std::thread::sleep(Duration::from_millis(500));
    assert!(send.try_wait().unwrap().is_none());
    signal("-CONT");
    assert!(send.wait().unwrap().success());
    assert!(r.ok(&["utxo", "alice"]).contains("total 2 BTC"));
    settles_at(103);
    rpc.call(&["sendtoaddress", &r.address("alice"), "1"]).unwrap();
    settles_at(104);
    assert!(r.ok(&["utxo", "alice"]).contains("total 3 BTC"));

    // A transaction that no block takes gets one try, and does not hold up the next one.
    signal("-STOP");
    let stuck = rpc.call(&["sendtoaddress", &r.address("alice"), "1"]).unwrap();
    rpc.call(&["prioritisetransaction", &stuck, "0", "-100000000"]).unwrap();
    signal("-CONT");
    settles_at(105);
    r.ok(&["send", "alice", "--amount", "2", "--broadcast"]);
    assert!(r.ok(&["utxo", "alice"]).contains("total 5 BTC"));
    settles_at(106);
    assert!(rpc.call(&["getmempoolentry", &stuck]).is_ok());
}

#[test]
fn a_block_every_second() {
    let r = Regtest::start_with("block-time", &["-b", "1"]);
    let rpc = Rpc { cli: "bitcoin-cli".into(), args: vec![format!("-datadir={}", r.dir.0.join(".satkiln/regtest").display())] };
    std::thread::sleep(Duration::from_millis(3500));
    let height: u32 = rpc.call(&["getblockcount"]).unwrap().parse().unwrap();
    assert!((102..=106).contains(&height), "{height}");
}

/// Anyone who knows the script and an answer can take the coins: no file, no record.
#[test]
fn a_script_and_a_witness_are_enough() {
    let r = Regtest::start_with("puzzle", &[]);
    let rpc = Rpc { cli: "bitcoin-cli".into(), args: vec![format!("-datadir={}", r.dir.0.join(".satkiln/regtest").display())] };
    let server = Server::start(rpc.clone());
    let (api, script) = (format!("--api={}", server.url), "ADD 5 NUMEQUAL");
    let puzzle = |wrap: &str| {
        let spec: Spec = format!("script = '{script}'\nwrap = '{wrap}'\n[[spend]]\nname = 'x'\nwitness = '2 3'\nexpect = 'ok'").parse().unwrap();
        address(&spec.lock().unwrap(), Network::Regtest).unwrap().to_string()
    };
    r.ok(&["wallet", "new", "alice", "--password-file", "pw"]);
    let wsh = puzzle("wsh");
    let solve = |at: &str, script: &str, witness: &str, more: &[&str]| -> Vec<String> {
        let args = [&["spend", at, "--script", script, "--witness", witness, "--to", "alice", "--broadcast"][..], more].concat();
        args.into_iter().map(String::from).collect()
    };
    let refused = |args: Vec<String>, why: &str| r.refused(&args.iter().map(|a| &a[..]).collect::<Vec<_>>(), why);
    let ok = |args: Vec<String>| r.ok(&args.iter().map(|a| &a[..]).collect::<Vec<_>>());

    refused(solve(&wsh, script, "2 3", &[]), "no unspent coins at");
    r.ok(&["send", &wsh, "--amount", "1", "--broadcast"]);
    refused(solve(&wsh, script, "2 2", &[]), "EVAL_FALSE");
    refused(solve(&wsh, "ADD 6 NUMEQUAL", "2 4", &[]), "does not belong to");
    refused(solve(&wsh, "0x9355c", "2 3", &[]), "is not hex");
    refused(solve(&wsh, script, "two 3", &[]), "`two`");
    refused(solve(&wsh, script, "2 3", &["--account", "alice"]), "cannot be used with");
    refused(solve("puzzle.kiln.toml", script, "2 3", &[]), "--script goes with an address");
    r.refused(&["spend", &wsh, "--witness", "2 3", "--to", "alice"], "does not show its script");
    r.refused(&["spend", &wsh, "name", "--to", "alice"], "does not show its script");
    ok(solve(&wsh, script, "2 3", &[]));
    refused(solve(&wsh, script, "2 3", &[]), "no unspent coins at");

    // Locked with the script alone. What it prints is enough to unlock it.
    let fund = |script: &str, more: &[&str]| -> Vec<String> {
        [&["fund", "--script", script, "--amount", "1", "--broadcast"][..], more].concat().into_iter().map(String::from).collect()
    };
    refused(fund("ADD 5 NUMEQUALS", &[]), "unknown opcode `NUMEQUALS`");
    refused(fund(script, &["--witness", "2 2"]), "does not unlock the script");
    refused(fund(script, &["puzzle.kiln.toml"]), "cannot be used with");
    r.refused(&["fund", "--amount", "1"], "required");
    for (script, witness) in [(script, "2 3"), ("0x93559c", "1 4"), ("@hot CHECKSIG", "<sig:hot>")] {
        let text = ok(fund(script, &[]));
        let command = text.lines().find_map(|l| l.split_once("to unlock: satkiln ")).unwrap().1;
        let command = command.replace("...", witness).replace("ADDRESS_OR_ACCOUNT", "alice --broadcast");
        let out = Command::new("sh").env_remove("SATKILN_NETWORK").args(["-c", &format!("{BIN} {command}")]).current_dir(&r.dir.0).env("HOME", &r.dir.0).output().unwrap();
        assert!(out.status.success(), "{command}: {}", String::from_utf8_lossy(&out.stderr));
    }

    // The other kinds of address, the script as hex, a negative number, and a public server.
    for (wrap, script, witness, more) in [
        ("sh", "0x93559c", "-5 10", &[][..]),
        ("sh-wsh", script, "<01> 4", &[]),
        ("tr", script, "5 <>", &[&api[..]]),
    ] {
        let at = puzzle(wrap);
        r.ok(&["send", &at, "--amount", "1", "--broadcast"]);
        ok(solve(&at, script, witness, more));
    }
    assert!(r.ok(&["utxo", "alice"]).contains("total 6.9999"));

    // With a file, the witness can still be another one than those in it.
    r.dir.write("puzzle.kiln.toml", &format!("script = '{script}'\nwrap = 'wsh'\n[[spend]]\nname = 'x'\nwitness = '2 3'\nexpect = 'ok'"));
    r.ok(&["fund", "puzzle.kiln.toml", "--amount", "1", "--broadcast"]);
    rpc.call(&["sendtoaddress", &wsh, "1"]).unwrap();
    // The recorded coins come first; the others are found once those are gone.
    for _ in 0..2 {
        r.ok(&["spend", "puzzle.kiln.toml", "--witness", "0 5", "--to", "alice", "--broadcast"]);
    }
    r.refused(&["spend", "puzzle.kiln.toml", "x", "--to", "alice", "--broadcast"], "no unspent coins at");
}

/// Only if there is no node, and none was asked for. A false `curl` shows what would be sent.
#[test]
fn a_public_server_if_there_is_no_node() {
    let dir = Dir::new("no-node");
    let at = dir.0.display().to_string();
    let script = |name: &str, text: &str| {
        dir.write(name, &format!("#!/bin/sh\n{text}\n"));
        std::fs::set_permissions(dir.0.join(name), std::fs::Permissions::from_mode(0o755)).unwrap();
    };
    let genesis = bitcoin::constants::genesis_block(Network::Signet).block_hash();
    script("curl", &format!("echo \"$@\" >> {at}/log\ncase \"$*\" in */block-height/0*) echo {genesis};; *) echo '[]';; esac\nprintf 200"));
    let address = "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx";
    let utxo = |path: &str, more: &[&str]| {
        let _ = std::fs::remove_file(dir.0.join("log"));
        let out = bin().args([&["utxo", address, "--network", "signet"][..], more].concat())
            .current_dir(&dir.0).env("HOME", &dir.0).env("PATH", path).stdin(Stdio::null()).output().unwrap();
        let asked = std::fs::read_to_string(dir.0.join("log")).unwrap_or_default();
        (out.status.success(), String::from_utf8_lossy(&[out.stdout, out.stderr].concat()).into_owned(), asked)
    };
    // The real bitcoin-cli without a node, and none at all.
    for path in [format!("{at}:{}", std::env::var("PATH").unwrap()), at.clone()] {
        let (ok, text, asked) = utxo(&path, &[]);
        assert!(ok && text.contains("there is no node here for this network, so https://mempool.space/signet/api sees"), "{text}");
        assert!(asked.contains(&format!("https://mempool.space/signet/api/address/{address}/utxo")), "{asked}");
        for more in [&["--cli-arg=-rpcport=1"][..], &["--wallet", "x"]] {
            let (ok, text, asked) = utxo(&path, more);
            assert!(!ok && asked.is_empty() && text.contains("without --wallet and --cli-arg"), "{text}");
        }
    }
    // A node that is there but cannot be used is a problem to be told about.
    for (answer, problem) in [
        ("echo '{\"chain\":\"main\"}'", "the node is on `main`"),
        ("echo 'error code: -28 Loading block index' >&2; exit 28", "Loading block index"),
    ] {
        script("bitcoin-cli", answer);
        let (ok, text, asked) = utxo(&at, &[]);
        assert!(!ok && asked.is_empty() && text.contains(problem), "{text}");
    }
}

/// `fund --descriptor` and `spend --descriptor`: the names are accounts, and the way is found.
#[test]
fn a_descriptor_is_enough() {
    let r = Regtest::start_with("descriptor", &[]);
    let vault = "tr(@nums,{pk(@cold),and_v(v:pk(@hot),older(3))})";
    let args = |parts: &[&[&str]]| -> Vec<String> { parts.concat().into_iter().map(String::from).collect() };
    let run = |args: Vec<String>| r.dir.kiln(&args.iter().map(|a| &a[..]).collect::<Vec<_>>());
    let ok = |args: Vec<String>| { let (code, text) = run(args.clone()); assert_eq!(code, 0, "{args:?}\n{text}"); text };
    let refused = |args: Vec<String>, why: &str| { let (code, text) = run(args.clone()); assert!(code == 2 && text.contains(why), "wanted `{why}`: {args:?}\n{text}"); };
    let fund = |descriptor: &str, more: &[&str]| args(&[&["fund", "--descriptor", descriptor, "--amount", "1", "--broadcast"], more]);
    let at = |text: String| text.split("locking coins at ").nth(1).unwrap().lines().next().unwrap().to_string();
    let spend = |at: &str, descriptor: &str, more: &[&str]| args(&[&["spend", at, "--descriptor", descriptor, "--to", "cold", "--password-file", "pw", "--broadcast"], more]);

    // Test keys, as long as none of the names is an account.
    let text = ok(fund(vault, &[]));
    assert!(text.contains("they stand for test keys"), "{text}");
    let test = at(text);
    r.ok(&["wallet", "new", "elsewhere", "--password-file", "pw"]);
    let to = |mut args: Vec<String>| { let i = args.iter().position(|a| a == "cold").unwrap(); args[i] = "elsewhere".into(); args };
    refused(to(spend(&test, vault, &["--sign", "hot"])), "non-BIP68-final");
    refused(to(spend(&test, vault, &["--sign", "bob"])), "`bob` cannot unlock this descriptor");
    assert!(ok(to(spend(&test, vault, &[]))).contains("unlocking with cold, hot\n"));

    r.ok(&["wallet", "new", "cold", "--password-file", "pw"]);
    refused(fund(vault, &[]), "`@hot` is not an account");
    r.ok(&["wallet", "new", "hot", "--password-file", "pw"]);
    refused(to(spend(&test, vault, &[])), "the address of this descriptor is");
    refused(fund(vault, &["--key", "bob=02"]), "there is no `@bob`");
    refused(fund("tr(@nums,{pk(@cold)", &[]), "error: ");
    // The least that a node relays, said before it asks for a password.
    let tiny = |sats: &str| r.dir.kiln(&["fund", "--script", "ADD 5 NUMEQUAL", "--amount", sats, "--broadcast"]);
    assert!(tiny("0.00000329").1.contains("nodes do not relay less than 0.00000330 BTC"));
    assert_eq!(tiny("0.0000033").0, 0);
    let (_, text) = r.dir.kiln(&["send", "cold", "--amount", "0.00000293", "--account", "cold"]);
    assert!(text.contains("less than 0.00000294 BTC") && !text.contains("Password"), "{text}");
    refused(fund(&format!("wsh(pk({}))", test_key("x").public_key()), &[]), "write @NAME in the descriptor");
    refused(fund(vault, &["vault.kiln.toml"]), "cannot be used with");
    refused(fund("wsh(and_v(v:pk(@hot),older(0)))", &[]), "error: ");
    refused(fund("wsh(or_d(pk(@hot),older(9)))", &[]), "--allow-unsafe");

    // What `fund` prints is enough, and waits for the shortest time that the signer can use.
    let text = ok(fund(vault, &[]));
    let command = text.lines().find_map(|l| l.split_once("to unlock: satkiln ")).unwrap().1;
    let command = command.replace("NAME", "hot").replace("ADDRESS_OR_ACCOUNT", "cold --broadcast --password-file pw");
    let sh = || {
        let out = Command::new("sh").env_remove("SATKILN_NETWORK").args(["-c", &format!("{BIN} {command}")]).current_dir(&r.dir.0).env("HOME", &r.dir.0).output().unwrap();
        (out.status.success(), String::from_utf8_lossy(&[out.stdout, out.stderr].concat()).into_owned())
    };
    let (done, text) = sh();
    assert!(!done && text.contains("unlocking with hot, older(3)") && text.contains("non-BIP68-final"), "{text}");
    r.ok(&["mine", "2"]);
    let (done, text) = sh();
    assert!(done, "{text}");

    // The record is a file like any other.
    let place = at(ok(fund(vault, &[])));
    let record: serde_json::Value = serde_json::from_slice(&std::fs::read(r.dir.0.join(format!(".satkiln/deployments/regtest/{place}.json"))).unwrap()).unwrap();
    r.dir.write("saved.kiln.toml", record["spec"].as_str().unwrap());
    r.ok(&["test", "saved.kiln.toml"]);
    assert!(r.ok(&["utxo", "saved.kiln.toml"]).starts_with(&place));
    assert!(ok(spend(&place, vault, &["--account", "cold"])).contains("unlocking with cold\n"));

    // For another signer, somebody has to say who that is.
    let place = at(ok(fund(vault, &[])));
    let psbt = |more: &[&str]| args(&[&["spend", &place, "--descriptor", vault, "--to", "cold", "--psbt", "out.psbt"], more]);
    refused(psbt(&[]), "with --sign NAME");
    ok(psbt(&["--sign", "cold"]));
    assert!(r.dir.0.join("out.psbt").exists());

    // A secret, and a height.
    let height: u32 = r.ok(&["mine"]).trim().rsplit(' ').next().unwrap().parse().unwrap();
    let swap = format!("wsh(andor(pk(@cold),after({}),and_v(v:pk(@hot),sha256(@secret))))", height + 5);
    refused(fund(&swap, &[]), "`@secret` needs a value");
    let secret = "77".repeat(32);
    let hash = format!("secret={}", sha256::Hash::hash(&[0x77; 32]));
    let key = ["--key", &hash];
    let text = ok(fund(&swap, &key));
    assert!(text.contains(&format!("{swap}\" --key \"{hash}\" --account NAME")), "{text}");
    let place = at(text);
    refused(spend(&place, &swap, &[&key[..], &["--account", "hot"]].concat()), "`hot` cannot unlock this descriptor");
    refused(spend(&place, &swap, &[&key[..], &["--account", "cold"]].concat()), "non-final");
    let text = ok(spend(&place, &swap, &[&key[..], &["--account", "hot", "--preimage", &secret]].concat()));
    assert!(text.contains("unlocking with hot, secret\n"), "{text}");
    let place = at(ok(fund(&swap, &key)));
    r.ok(&["mine", "5"]);
    let text = ok(spend(&place, &swap, &[&key[..], &["--account", "cold"]].concat()));
    assert!(text.contains(&format!("unlocking with cold, after({})", height + 5)), "{text}");
}

/// `tx` says the same with a node and with a server.
#[test]
fn a_transaction_in_words() {
    let r = Regtest::start("tx");
    let rpc = Rpc { cli: "bitcoin-cli".into(), args: vec![format!("-datadir={}", r.dir.0.join(".satkiln/regtest").display())] };
    let server = Server::start(rpc.clone());
    let api = format!("--api={}", server.url);
    let tx = |id: &str| {
        let texts = [r.ok(&["tx", id]), r.ok(&["tx", id, &api])].map(|t| t[t.find("transaction ").unwrap()..].replace("1 min", "0 min"));
        assert!(texts[1].starts_with(&texts[0]), "{texts:#?}"); // then the note about the server
        texts[0].clone()
    };
    let id = |text: String| text.split("\nsent ").nth(1).unwrap().lines().next().unwrap().to_string();
    let has = |text: &str, parts: &[&str]| parts.iter().for_each(|p| assert!(text.contains(p), "no `{p}` in:\n{text}"));
    r.ok(&["wallet", "new", "alice", "--password-file", "pw"]);
    let alice = r.address("alice");
    let lock = "bcrt1qxundhmldujfpancdmygztv9ekhukffjx9nzad4xxm4huth3jzhlsqqs3gs";

    let fund = id(r.ok(&["fund", "--script", "ADD 5 NUMEQUAL", "--amount", "0.001", "--broadcast"]));
    has(&tx(&fund), &["status      waiting for a block\n", "sats (2", &format!("out  0.00100000 BTC  {lock}")]);
    r.ok(&["mine", "2"]);
    has(&tx(&fund), &["in block 102, 2 confirmations, 0 min ago"]);
    let spend = id(r.ok(&["spend", lock, "--script", "ADD 5 NUMEQUAL", "--witness", "2 3", "--to", "alice", "--fee-rate", "2", "--broadcast"]));
    r.ok(&["mine"]);
    let text = tx(&spend);
    has(&text, &["in block 104, 1 confirmation, ", "fee         170 sats (2.0 sat/vB)", &format!("sequence 0xfffffffd  0.00100000 BTC  {lock}"),
        "witness   <02>\n     witness   <03>\n     script    ADD 5 NUMEQUAL\n", &format!("out  0.00099830 BTC  {alice}")]);

    // Taproot: the script is before the control block. A key alone has none.
    let vault = "tr(@cold,and_v(v:pk(@hot),older(1)))";
    for (sign, script) in [("hot", true), ("cold", false)] {
        let text = r.ok(&["fund", "--descriptor", vault, "--amount", "1", "--broadcast"]);
        let at = text.split("locking coins at ").nth(1).unwrap().lines().next().unwrap();
        r.ok(&["mine"]);
        let text = tx(&id(r.ok(&["spend", at, "--descriptor", vault, "--sign", sign, "--to", "alice", "--broadcast"])));
        r.ok(&["mine"]);
        assert_eq!(text.contains("CHECKSIGVERIFY 1 CHECKSEQUENCEVERIFY\n     witness   <c"), script, "{text}");
        assert_eq!(text.matches("script    ").count(), usize::from(script), "{text}");
        let id = text.lines().next().unwrap().strip_prefix("transaction ").unwrap();
        let run = r.ok(&["run", id]);
        assert!(run.starts_with("input 0  [ok]") && run.contains("CHECKSEQUENCEVERIFY") == script, "{run}");
        assert_eq!(run.contains("without running a script"), !script, "{run}");
        // The signature covers the amount. Nothing hides that a server gave another one.
        server.mode("wrong coins");
        let (code, run) = r.dir.kiln(&["run", id, &api]);
        assert!(code == 1 && run.contains("[SCHNORR_SIG") && run.contains("not the real ones"), "{run}");
        server.mode("");
    }
    let run = r.ok(&["run", &spend, "--input", "0", &api]);
    has(&run, &["0  ADD                      [02 03]", "1  5                        [05]", "2  NUMEQUAL                 [05 05]", "ok"]);
    r.refused(&["run", &spend, "--input", "1"], "the inputs are 0 to 0");
    r.refused(&["run", &spend, "--debug"], "needs a terminal");
    let first = rpc.json(&["getblock", &rpc.call(&["getblockhash", "1"]).unwrap()]).unwrap();
    has(&tx(first["tx"][0].as_str().unwrap()), &["fee         none, this pays the miner"]);
    r.refused(&["run", first["tx"][0].as_str().unwrap()], "unlocks nothing");

    let nobody = "ab".repeat(32);
    r.refused(&["tx", &nobody], "the node does not find");
    r.refused(&["tx", &nobody, &api], "does not know");
    server.mode("another transaction");
    r.refused(&["tx", &spend, &api], "gave another transaction");
}

/// `address`, `hash`, `block` and `--raw`: what is needed around a lock, without sending anything.
#[test]
fn before_anything_is_sent() {
    let r = Regtest::start("before");
    let rpc = Rpc { cli: "bitcoin-cli".into(), args: vec![format!("-datadir={}", r.dir.0.join(".satkiln/regtest").display())] };
    let server = Server::start(rpc.clone());
    let api = format!("--api={}", server.url);
    let after = |text: &str, word: &str| text.split(word).nth(1).unwrap().split_whitespace().next().unwrap().to_string();
    for name in ["alice", "bob"] {
        r.ok(&["wallet", "new", name, "--password-file", "pw"]);
    }

    // The address is the one that `fund` pays to.
    r.dir.write("vault.kiln.toml", VAULT);
    for lock in [&["vault.kiln.toml"][..], &["--script", "ADD 5 NUMEQUAL"], &["--descriptor", "tr(@alice,and_v(v:pk(@bob),older(9)))"]] {
        let funded = r.ok(&[&["fund", "--amount", "0.1"][..], lock].concat());
        assert_eq!(r.ok(&[&["address"][..], lock].concat()).lines().next().unwrap(), after(&funded, "locking coins at "));
    }
    assert!(r.ok(&["address", "--script", "ADD 5 NUMEQUAL", "--network", "signet"]).starts_with("tb1qxundhml"));
    r.refused(&["address", "--script", "@alice CHECKSIG", "--network", "signet"], "public test key");
    r.refused(&["address", "vault.kiln.toml", "--network", "signet"], "`@cold` has no value for signet");

    // Every kind of hash goes into a descriptor as it is printed.
    assert!(r.ok(&["hash", "sha256", "hello", "--text"]).starts_with("2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"));
    assert!(r.ok(&["hash", "sha256", "0x68656c6c6f"]).contains("only accept secrets of 32 bytes, and this one has 5"));
    r.refused(&["hash", "sha256", "hello"], "add --text");
    for kind in ["sha256", "hash256", "ripemd160", "hash160"] {
        let made = r.ok(&["hash", kind]);
        let (secret, hash) = (after(&made, "secret  "), after(&made, "hash    "));
        assert_eq!(r.ok(&["hash", kind, &secret]).trim(), hash);
        let lock = ["--descriptor", &format!("wsh(and_v(v:pk(@alice),{kind}(@s)))"), "--key", &format!("s={hash}")];
        let at = after(&r.ok(&[&["fund", "--amount", "0.1", "--broadcast"][..], &lock].concat()), "locking coins at ");
        r.ok(&["mine"]);
        let spend = ["spend", &at, "--account", "alice", "--password-file", "pw", "--to", "bob", "--preimage", &secret, "--broadcast"];
        r.ok(&[&spend[..], &lock].concat());
        r.ok(&["mine"]);
    }

    // What `block` calls open is open, and one more is not.
    let block = r.ok(&["block"]);
    assert_eq!(block, r.ok(&["block", &api]).split("note:").next().unwrap().replace("fee          3.001 sat/vB, within about 6 blocks", "fee          no estimate"));
    let height: u32 = after(&block, "height").parse().unwrap();
    assert!(r.ok(&["block", "1"]).contains("height       1\n") && !r.ok(&["block", "1"]).contains("open now"));
    r.refused(&["block", "9999", &api], "there is no block at height 9999");
    let lock = format!("wsh(and_v(v:pk(@alice),after({})))", height + 2);
    let at = after(&r.ok(&["fund", "--descriptor", &lock, "--amount", "0.1", "--broadcast"]), "locking coins at ");
    let spend = ["spend", &at, "--descriptor", &lock, "--account", "alice", "--password-file", "pw", "--to", "bob"];
    r.ok(&["mine"]);
    assert!(r.ok(&["block"]).contains(&format!("after({}) and after(", height + 1)));
    r.refused(&spend, "non-final");
    r.ok(&["mine"]);
    assert!(r.ok(&["block"]).contains(&format!("after({}) and after(", height + 2)));
    r.ok(&spend);
    let median: u64 = after(&r.ok(&["block"]), "and after(").trim_end_matches("),").parse().unwrap();
    for (time, open) in [(median, true), (median + 1, false)] {
        // As the time of the transaction itself, because `fund` refuses a lock whose time has passed.
        let mut tx: Transaction = bitcoin::consensus::encode::deserialize_hex(
            r.ok(&["send", "bob", "--amount", "0.1", "--raw"]).lines().find(|l| l.starts_with("0200000")).unwrap()).unwrap();
        tx.lock_time = bitcoin::absolute::LockTime::from_consensus(time as u32);
        let answer = rpc.mempool_accept(&tx).unwrap();
        assert_eq!(answer.contains("non-final"), !open, "{time}: {answer}");
    }

    // --raw sends nothing, but keeps the way to unlock the coins, since somebody may send it. Only the
    // transaction is on stdout.
    let mempool = || rpc.json(&["getrawmempool"]).unwrap().as_array().unwrap().len();
    let raw = |args: &[&str]| {
        let out = bin().args(args).arg("--raw").current_dir(&r.dir.0).env("HOME", &r.dir.0).stdin(Stdio::null()).output().unwrap();
        let [tx, text] = [out.stdout, out.stderr].map(|b| String::from_utf8(b).unwrap());
        assert!(out.status.success() && tx.starts_with("02000000") && tx.trim().bytes().all(|b| b.is_ascii_hexdigit()), "{tx}\n{text}");
        assert!(mempool() == 0 && text.contains("nothing was sent"), "{text}");
        (tx.trim().to_string(), text)
    };
    // `spend` takes what `fund` took; the address follows from it.
    let mine = ["--account", "alice", "--password-file", "pw"];
    for (lock, witness, key) in [
        (["--script", "ADD 6 NUMEQUAL"], &["--witness", "2 4"][..], &[][..]),
        (["--descriptor", "wsh(pk(@alice))"], &[], &mine),
    ] {
        let (tx, text) = raw(&[&["fund", "--amount", "0.1"][..], &lock, witness].concat());
        let at = after(&text, "locking coins at ");
        assert!(r.dir.0.join(format!(".satkiln/deployments/regtest/{at}.json")).exists());
        r.ok(&["broadcast", &tx]);
        r.ok(&["mine"]);
        assert!(r.ok(&["balance", &at]).contains("total 0.10000000 BTC"));
        let spend = [&["spend", "--to", "bob"][..], &lock, witness, key].concat();
        raw(&spend);
        r.ok(&[&spend[..], &["--broadcast"]].concat());
        r.ok(&["mine"]);
        r.refused(&spend, "no unspent coins");
    }
    r.refused(&["send", "bob", "--amount", "0.1", "--raw", "--broadcast"], "cannot be used with");
    r.refused(&["spend", "--script", "ADD 6 NUMEQUAL", "--to", "bob"], "add the --witness that unlocks it");
    r.refused(&["spend", "--to", "bob"], "<FILE_OR_ADDRESS>");

    // The network can come from the environment, and an option wins over it.
    let on = |args: &[&str]| {
        let out = bin().args(args).current_dir(&r.dir.0).env("HOME", &r.dir.0).env("SATKILN_NETWORK", "signet").output().unwrap();
        String::from_utf8(out.stdout).unwrap()
    };
    assert!(on(&["wallet", "address", "alice"]).starts_with("tb1q") && on(&["address", "--script", "1"]).starts_with("tb1q"));
    assert!(on(&["wallet", "address", "alice", "--network", "regtest"]).starts_with("bcrt1q"));
}

/// Accounts that can be restored from words, changed and deleted.
#[test]
fn words_and_passwords() {
    let dir = Dir::new("words");
    let ok = |args: &[&str]| { let (code, text) = dir.kiln(args); assert_eq!(code, 0, "{args:?}\n{text}"); text };
    let refused = |args: &[&str], why: &str| { let (code, text) = dir.kiln(args); assert!(code == 2 && text.contains(why), "wanted `{why}`: {args:?}\n{text}"); };
    dir.write("pw", "one\n");
    dir.write("new", "two\n");
    let pw = ["--password-file", "pw"];

    for count in ["12", "24"] {
        let text = ok(&[&["wallet", "new-mnemonic", &format!("a{count}"), "--words", count, "--accounts", "2"][..], &pw].concat());
        let words = text.lines().find(|l| l.split(' ').count() == count.parse::<usize>().unwrap() && !l.contains(',')).unwrap();
        let derived = ok(&["wallet", "derive", words, "--accounts", "2"]);
        assert!(text.contains(&derived) && derived.starts_with("m/84'/1'/0'/0/0  bcrt1q") && derived.contains("\nm/84'/1'/0'/0/1  bcrt1q"), "{text}");
        let address = ok(&["wallet", "address", &format!("a{count}")]);
        assert!(derived.lines().next().unwrap().contains(address.trim()));
        // The second key of the words, as an account, and that of mainnet.
        let name = format!("b{count}");
        ok(&[&["wallet", "import", &name, "--mnemonic", words, "--mnemonic-index", "1"][..], &pw].concat());
        assert!(derived.lines().nth(1).unwrap().contains(ok(&["wallet", "address", &name]).trim()));
        let main = ok(&["wallet", "derive", words, "--network", "mainnet"]);
        assert!(main.starts_with("m/84'/0'/0'/0/0  bc1q") && main.contains("WARNING"), "{main}");
        let name = format!("c{count}");
        let text = ok(&[&["wallet", "import", &name, "--mnemonic", words, "--network", "mainnet"][..], &pw].concat());
        assert!(text.contains("path        m/84'/0'/0'/0/0") && text.contains("WARNING"), "{text}");
        assert!(main.contains(ok(&["wallet", "address", &name, "--network", "mainnet"]).lines().next().unwrap()));
    }
    refused(&[&["wallet", "new-mnemonic", "a12"][..], &pw].concat(), "already an account");
    refused(&[&["wallet", "import", "x", "--mnemonic", "abandon abandon"][..], &pw].concat(), "the words are not right");
    refused(&[&["wallet", "import", "x", "--mnemonic"][..], &pw].concat(), "without a terminal");
    refused(&["wallet", "derive"], "without a terminal");
    refused(&["wallet", "new-mnemonic", "--words", "13"], "possible values: 12, 24");

    let key = ok(&[&["wallet", "decrypt-keystore", "a12"][..], &pw].concat());
    refused(&["wallet", "change-password", "a12", "--password-file", "new", "--new-password-file", "new"], "wrong password");
    ok(&["wallet", "change-password", "a12", "--password-file", "pw", "--new-password-file", "new"]);
    refused(&[&["wallet", "decrypt-keystore", "a12"][..], &pw].concat(), "wrong password");
    assert_eq!(ok(&["wallet", "decrypt-keystore", "a12", "--password-file", "new"]), key);
    refused(&[&["wallet", "remove", "a12"][..], &pw].concat(), "wrong password");
    assert_eq!(ok(&["wallet", "ls"]).lines().count(), 6);
    assert!(ok(&["wallet", "rm", "a12", "--password-file", "new"]).contains("for good"));
    refused(&["wallet", "address", "a12"], "there is no account");
    assert_eq!(ok(&["wallet", "ls"]).lines().count(), 5);
}
