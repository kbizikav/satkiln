//! Commands about the chain, and the node or server that knows it.

use super::{args::{Net, Sending}, check::in_terminal, keys::destination};
use bitcoin::{Amount, Network, Txid};
use satkiln::{
    backend::{Backend, Esplora},
    debug::App,
    decode::{age, explain_found},
    node::{Node, Rpc},
    send::{self, Chain},
    spec::{self, Built, Spec},
};
use std::{collections::BTreeMap, path::Path, time::Duration};

/// Where `satkiln node` keeps its data, relative to the current directory.
pub const NODE_DIR: &str = ".satkiln/regtest";

/// Exists in there while the node mines every transaction at once.
pub const AUTOMINE: &str = "automine";

pub fn node(bitcoind: &Path, port: u16, block_time: Option<u64>, no_mining: bool) -> Result<bool, String> {
    let node = Node::start(bitcoind, Path::new(NODE_DIR), port)?;
    let automine = block_time.is_none() && !no_mining;
    if automine {
        std::fs::write(Path::new(NODE_DIR).join(AUTOMINE), "").map_err(|e| format!("{NODE_DIR}: {e}"))?;
    }
    println!("regtest node on 127.0.0.1:{port}, wallet funded with 50 BTC. Ctrl-C stops it and deletes its data.");
    println!("  {} -datadir={NODE_DIR} getbalance", node.rpc.cli.display());
    println!("In another terminal, in this directory:");
    println!("  satkiln send ADDRESS_OR_ACCOUNT --amount 1 --broadcast");
    println!("  satkiln mine 10");
    let pause = if automine { Duration::from_millis(100) } else { Duration::from_secs(block_time.unwrap_or(3600)) };
    let mut tried = vec![];
    loop {
        if let Some(why) = node.wait_exit(pause) {
            return Err(format!("bitcoind stopped: {why}"));
        }
        if block_time.is_some() {
            node.mine(1)?;
        } else if automine {
            // ponytail: asks ten times a second, about 3 ms each; ZMQ would tell us, but needs a library.
            let Ok(serde_json::Value::Array(pending)) = node.rpc.json(&["getrawmempool"]) else { continue };
            // One try each: something that no block can hold must not make blocks forever.
            if pending.iter().any(|tx| !tried.contains(tx)) {
                node.mine(1)?;
                println!("block {} for {} transaction(s)", node.height()?, pending.len());
                tried = pending;
            }
        }
    }
}

/// Wait until our own node has put a transaction in a block, if it does that by itself.
pub fn wait_for_block(chain: &Chain, txid: Txid) {
    let Backend::Node(rpc) = &chain.backend else { return };
    if rpc.args.first() != Some(&format!("-datadir={NODE_DIR}")) || !Path::new(NODE_DIR).join(AUTOMINE).exists() {
        return;
    }
    for _ in 0..250 {
        if rpc.call(&["getmempoolentry", &txid.to_string()]).is_err() {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    eprintln!("note: it is not in a block yet");
}

pub fn mine(blocks: u32) -> Result<bool, String> {
    if !Path::new(NODE_DIR).is_dir() {
        return Err(NO_NODE.into());
    }
    let rpc = Rpc { cli: "bitcoin-cli".into(), args: vec![format!("-datadir={NODE_DIR}"), "-rpcclienttimeout=0".into()] };
    // To nobody: coins for the node's wallet would only be spendable 100 blocks later.
    rpc.call(&["generatetodescriptor", &blocks.to_string(), "raw(51)"])?;
    println!("mined {blocks}, height {}", rpc.call(&["getblockcount"])?);
    Ok(true)
}

// ---- real transactions --------------------------------------------------------------------------

pub const NO_NODE: &str = "there is no regtest node here; start one with `satkiln node` in this directory";

impl Net {
    /// The options that another command for the same coins needs.
    pub fn again(&self) -> String {
        let network = self.network();
        let name = if network == Network::Regtest { String::new() } else { format!(" --network {}", spec::network_name(network)) };
        name + &self.api.iter().filter(|u| !u.is_empty()).map(|u| format!(" --api={u}")).collect::<String>()
    }

    /// For reading only; `Sending` allows more.
    pub fn chain(&self) -> Result<Chain, String> {
        let network = self.network();
        let base = if network == Network::Regtest { ".satkiln/deployments" } else { "deployments" };
        let chain = |backend| Chain {
            network,
            backend,
            max_fee: Amount::ZERO,
            allow_mainnet: false,
            records: Path::new(base).join(spec::network_name(network)),
        };
        let public = |url: &str, why: &str| {
            eprintln!("note: {why}{url} sees the addresses and transactions of this command");
            let chain = chain(Backend::Esplora(Esplora::new(url)?));
            chain.verify_network().map(|()| chain)
        };
        match self.api.as_deref() {
            Some("") => return public(public_server(network)?, ""),
            Some(url) => return public(url, ""),
            None => {}
        }

        // Without arguments, regtest means the node of `satkiln node` in this directory.
        let own = network == Network::Regtest && self.cli_args.is_empty() && Path::new(NODE_DIR).is_dir();
        let select = if own { format!("-datadir={NODE_DIR}") } else { format!("-chain={}", network.to_core_arg()) };
        let mut args = self.cli_args.clone();
        args.extend(self.wallet.iter().map(|w| format!("-rpcwallet={w}")));
        let node = |args: Vec<String>| {
            let chain = chain(Backend::Node(Rpc { cli: "bitcoin-cli".into(), args }));
            chain.verify_network().map(|()| chain)
        };
        let found = node([&[select], &args[..]].concat()).or_else(|e| {
            // bitcoin.conf may already select a network. Whether it is the right one is checked again.
            if e.contains("Invalid combination") { node(args) } else { Err(e) }
        });
        let Err(e) = found else { return found };
        let nobody = ["Could not connect", "Could not locate RPC credentials", "cannot run"].iter().any(|t| e.contains(t));
        let any_node = self.cli_args.is_empty() && self.wallet.is_none();
        match network {
            Network::Regtest if self.cli_args.is_empty() => Err(format!("{e}\n({NO_NODE})")),
            Network::Regtest => Err(e),
            // Not if a node was asked for, nor if there is one with a problem: a server sees our addresses.
            _ if nobody && any_node => public(public_server(network)?, "there is no node here for this network, so "),
            _ if nobody => Err(format!("{e}\n(without --wallet and --cli-arg, a public server is used)")),
            _ => Err(e),
        }
    }
}

impl Sending {
    pub fn chain(&self) -> Result<Chain, String> {
        Ok(Chain { max_fee: Amount::from_sat(self.max_fee), allow_mainnet: self.allow_mainnet, ..self.net.chain()? })
    }
}

pub fn public_server(network: Network) -> Result<&'static str, String> {
    match network {
        Network::Bitcoin => Ok("https://mempool.space/api"),
        Network::Signet => Ok("https://mempool.space/signet/api"),
        Network::Testnet4 => Ok("https://mempool.space/testnet4/api"),
        _ => Err("regtest only exists on your computer; add --network signet, or give a server with --api=URL".into()),
    }
}

pub fn tx(txid: Txid, net: &Net) -> Result<bool, String> {
    let chain = net.chain()?;
    println!("{}", explain_found(&chain.backend.find(txid)?, chain.network));
    Ok(true)
}

pub fn block(height: Option<u64>, net: &Net) -> Result<bool, String> {
    let chain = net.chain()?;
    let b = chain.backend.header(height)?;
    println!("height       {}\nhash         {}\ntime         {}, {}", b.height, b.hash, b.time, age(b.time));
    println!("median time  {}\ntransactions {}", b.median, b.transactions);
    if height.is_none() {
        // A lock is open in the blocks after its height, and once the median time is later than its time.
        println!("open now     after({}) and after({}), and all before", b.height, b.median.saturating_sub(1));
        println!("fee          {}", chain.backend.fee_rate().map_or("no estimate".into(), |rate| format!("{rate} sat/vB, within about 6 blocks")));
    }
    Ok(true)
}

pub fn replay(txid: Txid, input: Option<usize>, interactive: bool, net: &Net) -> Result<bool, String> {
    let found = net.chain()?.backend.find(txid)?;
    if found.tx.is_coinbase() {
        return Err("this transaction pays the miner, so it unlocks nothing".into());
    }
    let prevouts: Vec<_> = found.prevouts.into_iter().collect::<Option<_>>()
        .ok_or("the coins behind an input are not known here, and signatures can depend on all of them")?;
    let inputs = match input {
        Some(i) if i >= prevouts.len() => return Err(format!("the inputs are 0 to {}", prevouts.len() - 1)),
        Some(i) => i..i + 1,
        None => 0..prevouts.len(),
    };
    if interactive && inputs.len() > 1 {
        return Err(format!("pick one of the {} inputs with --input", inputs.len()));
    }
    let mut good = true;
    for index in inputs {
        let (tx, prevouts, coins) = (found.tx.clone(), prevouts.clone(), &prevouts[index]);
        let outcome = Built { tx, index, prevouts, path: String::new(), labels: BTreeMap::new() }.check();
        let name = format!("input {index}");
        if interactive {
            in_terminal(App::of_input(&name, &outcome))?;
            continue;
        }
        let inferred = if outcome.verdict.inferred { " (inferred)" } else { "" };
        println!("{name}  [{}{inferred}]  {}  {}", outcome.result(), found.tx.input[index].previous_output, coins.value);
        outcome.trace().iter().for_each(|line| println!("  {line}"));
        good &= outcome.verdict.is_ok();
    }
    if !good && found.block.is_some() {
        println!("\nthis is in a block, so it was valid. Either the rules were others then, or the coins shown here are not the real ones");
    }
    Ok(good)
}

pub fn utxo(target: &str, net: &Net) -> Result<bool, String> {
    let chain = net.chain()?;
    let address = if target.ends_with(".kiln.toml") {
        let lock = Spec::load(Path::new(target)).and_then(|spec| spec.lock_for(chain.network));
        send::address(&lock.map_err(|e| format!("{target}: {e}"))?, chain.network)?
    } else {
        destination(target, chain.network)?
    };
    println!("{address}");
    let coins = chain.backend.coins(&address)?;
    for c in &coins {
        println!("  {}  {}  {}", c.outpoint, c.output.value, c.height.map_or("unconfirmed".into(), |h| format!("height {h}")));
    }
    println!("total {}, confirmed coins only", coins.iter().filter(|c| c.height.is_some()).map(|c| c.output.value).sum::<Amount>());
    Ok(true)
}
