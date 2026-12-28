//! What tells us about the chain: our own node, or a public server that speaks the HTTP interface of
//! Esplora, such as mempool.space.
//!
//! A server sees our addresses and transactions, and it could lie. Previous transactions are compared
//! with their id, so it cannot lie about the coins that we spend or the fee that we pay. It could hide
//! coins, give a wrong height or time, or claim that a transaction was sent. What `satkiln tx` shows
//! about the coins behind an input, and so the fee, is also only what the server says.

use crate::{asm::from_hex, node::Rpc, spec::network_name};
use bitcoin::{
    constants::genesis_block,
    consensus::encode::{deserialize_hex, serialize_hex},
    Address, Amount, BlockHash, Network, OutPoint, Transaction, TxOut, Txid,
};
use serde_json::Value;
use std::{
    io::Write,
    process::{Command, Stdio},
};

pub enum Backend {
    Node(Rpc),
    Esplora(Esplora),
}

/// An unspent output found by its address.
pub struct Coin {
    pub outpoint: OutPoint,
    pub output: TxOut,
    /// None while it waits for a block. Only a server tells us about those.
    pub height: Option<u64>,
    /// Newly mined coins cannot be spent for 100 blocks. A server does not say which ones are new.
    pub mature: bool,
}

/// A transaction and where it is.
pub struct Found {
    pub tx: Transaction,
    /// The coins behind each input, as far as they are known.
    pub prevouts: Vec<Option<TxOut>>,
    pub block: Option<Block>,
}

pub struct Block {
    pub height: u64,
    pub confirmations: u64,
    pub time: u64,
}

/// A block by itself.
pub struct Header {
    pub height: u64,
    pub hash: String,
    pub time: u64,
    /// The median of the last blocks, which `after(TIME)` is compared with.
    pub median: u64,
    pub transactions: u64,
}

/// What became of a transaction.
pub enum Sent {
    Yes,
    Refused(String),
    /// No answer, or one that settles nothing.
    Unknown(String),
}

impl Backend {
    /// Fails unless this is the chain of `network`.
    pub fn verify_network(&self, network: Network) -> Result<(), String> {
        match self {
            Backend::Node(rpc) => {
                let info = rpc.json(&["getblockchaininfo"])?;
                let (want, have) = (network.to_core_arg(), info["chain"].as_str().unwrap_or("?"));
                if want == have { Ok(()) } else { Err(format!("the node is on `{have}`, not on `{want}`")) }
            }
            Backend::Esplora(api) => {
                let first = api.want("/block-height/0")?;
                if first.parse::<BlockHash>().is_err() {
                    return Err(format!("{} does not answer like an Esplora server; is `/api` missing at the end?", api.url));
                }
                if first == genesis_block(network).block_hash().to_string() {
                    Ok(())
                } else {
                    Err(format!("{} is not a server for {}", api.url, network_name(network)))
                }
            }
        }
    }

    /// Height and median time of the chain, which timelocks are compared with.
    pub fn tip(&self) -> Result<(u64, u64), String> {
        let (block, height) = match self {
            Backend::Node(rpc) => (rpc.json(&["getblockchaininfo"])?, "blocks"),
            Backend::Esplora(api) => (api.json(&format!("/block/{}", api.want("/blocks/tip/hash")?))?, "height"),
        };
        block[height].as_u64().zip(block["mediantime"].as_u64()).ok_or_else(|| "no height or time of the chain".into())
    }

    /// The block at `height`, or the last one.
    pub fn header(&self, height: Option<u64>) -> Result<Header, String> {
        let (hash, block, [time, transactions]) = match self {
            Backend::Node(rpc) => {
                let hash = height.map_or_else(|| rpc.call(&["getbestblockhash"]), |h| rpc.call(&["getblockhash", &h.to_string()]))?;
                let block = rpc.json(&["getblockheader", &hash])?;
                (hash, block, ["time", "nTx"])
            }
            Backend::Esplora(api) => {
                let hash = match height {
                    None => api.want("/blocks/tip/hash")?,
                    Some(h) => api.get(&format!("/block-height/{h}"))?.ok_or_else(|| format!("there is no block at height {h}"))?,
                };
                let block = api.json(&format!("/block/{hash}"))?;
                (hash, block, ["timestamp", "tx_count"])
            }
        };
        let number = |key: &str| block[key].as_u64().ok_or_else(|| format!("no {key} of the block"));
        Ok(Header { height: number("height")?, hash, time: number(time)?, median: number("mediantime")?, transactions: number(transactions)? })
    }

    /// The output at `outpoint`, unless a block spends it, and whether an unconfirmed transaction does.
    pub fn unspent(&self, outpoint: OutPoint) -> Result<Option<(TxOut, bool)>, String> {
        let (txid, vout) = (outpoint.txid.to_string(), outpoint.vout.to_string());
        match self {
            Backend::Node(rpc) => {
                let ask = |mempool| {
                    let text = rpc.call(&["gettxout", &txid, &vout, mempool])?;
                    Ok::<_, String>(Some(text).filter(|t| !t.is_empty() && t != "null"))
                };
                let (text, spent) = match ask("true")? {
                    Some(text) => (text, false),
                    None => match ask("false")? {
                        Some(text) => (text, true),
                        None => return Ok(None),
                    },
                };
                let v: Value = serde_json::from_str(&text).map_err(|e| format!("gettxout: {e}"))?;
                let value = btc(&v["value"]).ok_or("gettxout: no value")?;
                let script = v["scriptPubKey"]["hex"].as_str().ok_or("gettxout: no script")?;
                Ok(Some((TxOut { value, script_pubkey: from_hex(script)?.into() }, spent)))
            }
            Backend::Esplora(api) => {
                let Some(tx) = api.transaction(outpoint.txid)? else { return Ok(None) };
                let Some(output) = tx.output.get(outpoint.vout as usize) else { return Ok(None) };
                let spend = api.json(&format!("/tx/{txid}/outspend/{vout}"))?;
                let spent = spend["spent"].as_bool().ok_or("the server does not say whether the coins are spent")?;
                let in_a_block = spend["status"]["confirmed"].as_bool().unwrap_or(false);
                Ok((!(spent && in_a_block)).then(|| (output.clone(), spent)))
            }
        }
    }

    /// The fee rate, in sat/vB, that should confirm within about 6 blocks.
    pub fn fee_rate(&self) -> Result<f64, String> {
        let rate = match self {
            // From BTC/kvB.
            Backend::Node(rpc) => rpc.json(&["estimatesmartfee", "6"])?["feerate"].as_f64().map(|r| r * 1e5),
            // Servers also give rates that many nodes would not relay.
            Backend::Esplora(api) => api.json("/fee-estimates")?["6"].as_f64().map(|r| r.max(1.0)),
        };
        // Rounded up to the three decimals that Core accepts.
        rate.map(|r| (r * 1e3).ceil() / 1e3).ok_or_else(|| "there is no fee estimate; give --fee-rate".into())
    }

    /// `ok`, or why the node (of the server) would not relay the transaction now.
    pub fn mempool_accept(&self, tx: &Transaction) -> Result<String, String> {
        match self {
            Backend::Node(rpc) => rpc.mempool_accept(tx),
            Backend::Esplora(api) => match api.request("/txs/test", Some(&format!("[\"{}\"]", serialize_hex(tx))))? {
                (200, text) => {
                    let answer: Value = serde_json::from_str(&text).map_err(|e| format!("/txs/test: {e}"))?;
                    match answer[0]["allowed"].as_bool() {
                        Some(true) => Ok("ok".into()),
                        Some(false) => Ok(answer[0]["reject-reason"].as_str().unwrap_or("rejected").into()),
                        None => Err(format!("/txs/test: unexpected answer {answer}")),
                    }
                }
                (404, _) => Err(format!("{} cannot test a transaction before it is sent; mempool.space can", api.url)),
                (code, text) => Err(format!("{}/txs/test: {code} {text}", api.url)),
            },
        }
    }

    pub fn submit(&self, tx: &Transaction) -> Sent {
        let (hex, txid) = (serialize_hex(tx), tx.compute_txid());
        let (error, refused, known) = match self {
            Backend::Node(rpc) => match rpc.call(&["sendrawtransaction", &hex]) {
                Ok(_) => return Sent::Yes,
                // Only the node itself answers with a code.
                Err(e) => (e.clone(), e.contains("error code:"), rpc.call(&["getmempoolentry", &txid.to_string()]).is_ok()),
            },
            Backend::Esplora(api) => {
                let (error, refused) = match api.request("/tx", Some(&hex)) {
                    Ok((200, _)) => return Sent::Yes,
                    // 400 is the answer of the server's node. Others may come from something in between.
                    Ok((code, text)) => (format!("{}/tx: {code} {text}", api.url), code == 400),
                    Err(e) => (e, false),
                };
                (error, refused, api.transaction(txid).is_ok_and(|t| t.is_some()))
            }
        };
        match (known, refused) {
            // The answer was lost, not the transaction.
            (true, _) => Sent::Yes,
            (false, true) => Sent::Refused(error),
            (false, false) => Sent::Unknown(error),
        }
    }

    /// The coins at `address`. A node reads its whole UTXO set for this: instant on regtest, about a
    /// minute on mainnet.
    pub fn coins(&self, address: &Address) -> Result<Vec<Coin>, String> {
        let output = |value| TxOut { value, script_pubkey: address.script_pubkey() };
        let outpoint = |u: &Value| Some(OutPoint::new(u["txid"].as_str()?.parse().ok()?, u["vout"].as_u64()?.try_into().ok()?));
        let read = |list: &Value, coin: &dyn Fn(&Value) -> Option<Coin>| {
            let list = list.as_array().ok_or("no list of coins")?;
            list.iter().map(|u| coin(u).ok_or_else(|| format!("unexpected answer about coins: {u}"))).collect()
        };
        match self {
            Backend::Node(rpc) => {
                let found = rpc.json(&["-rpcclienttimeout=0", "scantxoutset", "start", &format!("[\"addr({address})\"]")])?;
                let tip = found["height"].as_u64().ok_or("scantxoutset: no height")?;
                read(&found["unspents"], &|u| {
                    let height = u["height"].as_u64()?;
                    let mature = u["coinbase"] != true || tip + 1 >= height + 100;
                    Some(Coin { outpoint: outpoint(u)?, output: output(btc(&u["amount"])?), height: Some(height), mature })
                })
            }
            Backend::Esplora(api) => read(&api.json(&format!("/address/{address}/utxo"))?, &|u| {
                let value = Amount::from_sat(u["value"].as_u64()?);
                Some(Coin { outpoint: outpoint(u)?, output: output(value), height: u["status"]["block_height"].as_u64(), mature: true })
            }),
        }
    }

    /// A transaction, if it can be found. Without an index, nodes only know the ones of their wallet and mempool.
    pub fn transaction(&self, txid: Txid) -> Option<Transaction> {
        let rpc = match self {
            Backend::Node(rpc) => rpc,
            Backend::Esplora(api) => return api.transaction(txid).ok()?,
        };
        let id = txid.to_string();
        let from_wallet = || rpc.json(&["gettransaction", &id]).ok()?["hex"].as_str().map(String::from);
        let hex = from_wallet().or_else(|| rpc.call(&["getrawtransaction", &id]).ok())?;
        deserialize_hex::<Transaction>(&hex).ok().filter(|tx| tx.compute_txid() == txid)
    }

    /// A transaction with all that is known about it.
    pub fn find(&self, txid: Txid) -> Result<Found, String> {
        let id = txid.to_string();
        let missing = |v: &Value, what: &str| v[what].as_u64().ok_or_else(|| format!("no {what} of the block"));
        match self {
            Backend::Node(rpc) => {
                let ask = |more: &[&str]| rpc.json(&[&["getrawtransaction", &id, "2"], more].concat());
                let found = ask(&[]).or_else(|e| {
                    if !e.contains("error code: -5") {
                        return Err(e);
                    }
                    // Without an index, a node has to be told the block. Its wallet may know that.
                    let wallet = rpc.json(&["gettransaction", &id]).unwrap_or_default();
                    let block = wallet["blockhash"].as_str().ok_or_else(|| format!(
                        "the node does not find {id}. Without -txindex, it only knows the transactions of its mempool and its wallet"))?;
                    ask(&[block])
                })?;
                let tx: Transaction = deserialize_hex(found["hex"].as_str().unwrap_or_default()).map_err(|e| format!("getrawtransaction: {e}"))?;
                let prevouts = tx.input.iter().enumerate().map(|(i, input)| {
                    let (known, at) = (&found["vin"][i]["prevout"], input.previous_output);
                    if let Some((value, script)) = btc(&known["value"]).zip(known["scriptPubKey"]["hex"].as_str()) {
                        return Some(TxOut { value, script_pubkey: from_hex(script).ok()?.into() });
                    }
                    // In the mempool, the node does not say.
                    let parent = || self.transaction(at.txid)?.output.get(at.vout as usize).cloned();
                    (!at.is_null()).then(|| self.unspent(at).ok().flatten().map(|(output, _)| output).or_else(parent)).flatten()
                });
                let prevouts = prevouts.collect();
                let block = match found["blockhash"].as_str() {
                    Some(hash) => {
                        let header = rpc.json(&["getblockheader", hash])?;
                        // -1 if the chain went on without this block.
                        header["confirmations"].as_u64().map(|confirmations| {
                            Ok::<_, String>(Block { height: missing(&header, "height")?, confirmations, time: missing(&header, "time")? })
                        }).transpose()?
                    }
                    None => None,
                };
                Ok(Found { tx, prevouts, block })
            }
            Backend::Esplora(api) => {
                let tx = api.transaction(txid)?.ok_or_else(|| format!("{} does not know {id}", api.url))?;
                let found = api.json(&format!("/tx/{id}"))?;
                let prevouts = (0..tx.input.len()).map(|i| {
                    let known = &found["vin"][i]["prevout"];
                    let script_pubkey = from_hex(known["scriptpubkey"].as_str()?).ok()?.into();
                    Some(TxOut { value: Amount::from_sat(known["value"].as_u64()?), script_pubkey })
                });
                let prevouts = prevouts.collect();
                let status = &found["status"];
                let block = if status["confirmed"] == true {
                    let height = missing(status, "block_height")?;
                    let confirmations = (self.tip()?.0 + 1).saturating_sub(height).max(1);
                    Some(Block { height, confirmations, time: missing(status, "block_time")? })
                } else {
                    None
                };
                Ok(Found { tx, prevouts, block })
            }
        }
    }

    /// The node, for what only its wallet can do.
    pub fn wallet(&self) -> Result<&Rpc, String> {
        match self {
            Backend::Node(rpc) => Ok(rpc),
            Backend::Esplora(_) => Err("a public server has no wallet; use --account".into()),
        }
    }
}

fn btc(value: &Value) -> Option<Amount> { Amount::from_btc(value.as_f64()?).ok() }

/// Called through `curl`, like a node through `bitcoin-cli`.
#[derive(Debug, Clone)]
pub struct Esplora {
    pub url: String,
}

impl Esplora {
    pub fn new(url: &str) -> Result<Esplora, String> {
        if !url.starts_with("https://") && !url.starts_with("http://") {
            return Err(format!("`{url}` is not a URL that starts with https://"));
        }
        Ok(Esplora { url: url.trim_end_matches('/').into() })
    }

    /// The status code and the text of an answer. Without `body` this is a GET.
    fn request(&self, path: &str, body: Option<&str>) -> Result<(u16, String), String> {
        let url = format!("{}{path}", self.url);
        let mut curl = Command::new("curl");
        // -q: do not read ~/.curlrc.
        curl.args(["-q", "-sS", "--max-time", "60", "-w", "\n%{http_code}", "--url", &url]);
        if body.is_some() {
            curl.args(["-H", "Content-Type: text/plain", "--data-binary", "@-"]);
        }
        let run = |curl: &mut Command| {
            let mut child = curl.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
            child.stdin.take().expect("piped").write_all(body.unwrap_or_default().as_bytes())?;
            child.wait_with_output()
        };
        let out = run(&mut curl).map_err(|e| format!("cannot run curl: {e}"))?;
        if !out.status.success() {
            return Err(format!("{url}: {}", String::from_utf8_lossy(&out.stderr).trim()));
        }
        let text = String::from_utf8_lossy(&out.stdout);
        let (text, code) = text.rsplit_once('\n').ok_or("curl gave no status code")?;
        Ok((code.parse().map_err(|_| "curl gave no status code")?, text.trim().into()))
    }

    /// The text at `path`, or None if there is nothing.
    fn get(&self, path: &str) -> Result<Option<String>, String> {
        match self.request(path, None)? {
            (200..=299, text) => Ok(Some(text)),
            (404, _) => Ok(None),
            (429, _) => Err(format!("{}: too many requests; wait a minute, or give another server with --api=URL", self.url)),
            (code, text) => Err(format!("{}{path}: {code} {}", self.url, text.chars().take(200).collect::<String>())),
        }
    }

    fn want(&self, path: &str) -> Result<String, String> {
        self.get(path)?.ok_or_else(|| format!("{}{path}: not found; is this an Esplora server?", self.url))
    }

    fn json(&self, path: &str) -> Result<Value, String> {
        serde_json::from_str(&self.want(path)?).map_err(|e| format!("{}{path}: unexpected answer ({e})", self.url))
    }

    /// Checked against its id, so that everything in it but the witness is certain.
    fn transaction(&self, txid: Txid) -> Result<Option<Transaction>, String> {
        let Some(hex) = self.get(&format!("/tx/{txid}/hex"))? else { return Ok(None) };
        let tx: Transaction = deserialize_hex(&hex).map_err(|e| format!("{}: transaction {txid}: {e}", self.url))?;
        if tx.compute_txid() != txid {
            return Err(format!("{} gave another transaction than {txid}", self.url));
        }
        Ok(Some(tx))
    }
}
