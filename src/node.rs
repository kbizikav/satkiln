//! Policy and chain rules, answered by a real `bitcoind` driven through `bitcoin-cli`.

use crate::spec::{self, Lock, Spend};
use bitcoin::{
    consensus::encode::{deserialize_hex, serialize_hex},
    Amount, OutPoint, Sequence, Transaction, TxOut, Txid,
};
use serde_json::Value;
use std::{
    cell::Cell,
    io::Read,
    os::unix::process::CommandExt,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        atomic::{AtomicU32, Ordering},
        mpsc::{channel, Receiver, RecvTimeoutError},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

/// A way to call a node: `bitcoin-cli` with the arguments that select it.
#[derive(Debug, Clone)]
pub struct Rpc {
    pub cli: PathBuf,
    pub args: Vec<String>,
}

impl Rpc {
    pub fn call(&self, args: &[&str]) -> Result<String, String> {
        let out = Command::new(&self.cli)
            .args(&self.args)
            .args(args)
            .output()
            .map_err(|e| format!("cannot run {}: {e}", self.cli.display()))?;
        let text = |b: &[u8]| String::from_utf8_lossy(b).trim().to_string();
        if out.status.success() {
            Ok(text(&out.stdout))
        } else {
            Err(format!("{}: {}", args[0], text(&out.stderr)))
        }
    }

    /// Does a node answer? Gives up quickly: whatever holds the port may never reply.
    fn alive(&self) -> Result<(), String> {
        let mut quick = self.clone();
        quick.args.push("-rpcclienttimeout=2".into());
        quick.call(&["getblockcount"]).map(drop)
    }

    pub fn json(&self, args: &[&str]) -> Result<Value, String> {
        let text = self.call(args)?;
        serde_json::from_str(&text).map_err(|e| format!("{}: unexpected answer ({e})", args[0]))
    }

    /// `ok`, or why this node would not relay the transaction now.
    pub fn mempool_accept(&self, tx: &Transaction) -> Result<String, String> {
        let answer = self.json(&["testmempoolaccept", &format!("[\"{}\"]", serialize_hex(tx))])?;
        match answer[0]["allowed"].as_bool() {
            Some(true) => Ok("ok".into()),
            Some(false) => Ok(answer[0]["reject-reason"].as_str().unwrap_or("rejected").into()),
            None => Err(format!("testmempoolaccept: unexpected answer {answer}")),
        }
    }
}

/// A private regtest node with a funded wallet. Its data is deleted when it stops.
pub struct Node {
    pub rpc: Rpc,
    pub dir: PathBuf,
    /// Yields bitcoind's error output when it exits.
    exited: Receiver<String>,
    guard: Child,
    miner: String,
    clock: Cell<u64>,
}

/// Marks a data directory as ours, so that a stale one may be deleted.
const MARKER: &str = "created-by-satkiln";

impl Node {
    /// Start in a new temporary directory on a free port.
    pub fn temporary(bitcoind: &Path) -> Result<Node, String> {
        static COUNT: AtomicU32 = AtomicU32::new(0);
        let n = COUNT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("satkiln-{}-{n}", std::process::id()));
        let start = || {
            let port = std::net::TcpListener::bind("127.0.0.1:0").and_then(|l| l.local_addr()).map_err(|e| e.to_string())?;
            Node::start(bitcoind, &dir, port.port())
        };
        match start() {
            // Something else took the port before bitcoind did.
            Err(e) if e.contains("Unable to start HTTP server") => start(),
            result => result,
        }
    }

    pub fn start(bitcoind: &Path, dir: &Path, port: u16) -> Result<Node, String> {
        let show = |e: std::io::Error| format!("{}: {e}", dir.display());
        let sibling = bitcoind.with_file_name("bitcoin-cli");
        let cli = if sibling.is_file() { sibling } else { "bitcoin-cli".into() };
        if dir.exists() {
            let rpc = Rpc { cli: cli.clone(), args: vec![format!("-datadir={}", dir.display())] };
            if !dir.join(MARKER).exists() {
                return Err(format!("{} exists and was not created by satkiln", dir.display()));
            }
            if rpc.alive().is_ok() {
                return Err(format!("a node is already running in {}", dir.display()));
            }
            std::fs::remove_dir_all(dir).map_err(show)?;
        }
        std::fs::create_dir_all(dir).map_err(show)?;
        let dir = dir.canonicalize().map_err(show)?;
        std::fs::write(dir.join(MARKER), "").map_err(show)?;
        // In a file rather than on the command line, so that `bitcoin-cli -datadir=...` just works.
        let conf = format!(
            "regtest=1\ntxindex=1\nprinttoconsole=0\nlisten=0\nfallbackfee=0.0001\n[regtest]\nrpcport={port}\nrpcbind=127.0.0.1\nrpcallowip=127.0.0.1\n"
        );
        std::fs::write(dir.join("bitcoin.conf"), conf).map_err(show)?;

        // The shell outlives us if we are killed: its stdin closes, and it stops bitcoind and deletes
        // the directory. Its own process group keeps Ctrl-C from reaching it first.
        let script = r#""$@" & p=$!; exec 2>&-; read _; kill -9 "$p"; wait "$p"; rm -rf "$KILN_DIR""#;
        let mut guard = Command::new("sh")
            .args(["-c", script, "satkiln-node-guard"])
            .arg(bitcoind)
            .arg(format!("-datadir={}", dir.display()))
            .env("KILN_DIR", &dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .process_group(0)
            .spawn()
            .map_err(|e| format!("sh: {e}"))?;
        let mut stderr = guard.stderr.take().expect("piped");
        let (tx, exited) = channel();
        std::thread::spawn(move || {
            let mut text = String::new();
            let _ = stderr.read_to_string(&mut text);
            let _ = tx.send(text.trim().to_string());
        });

        let rpc = Rpc { cli, args: vec![format!("-datadir={}", dir.display())] };
        let mut node = Node { rpc, dir, exited, guard, miner: String::new(), clock: Cell::new(0) };
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            if let Some(why) = node.wait_exit(Duration::from_millis(50)) {
                return Err(format!("bitcoind stopped: {why}"));
            }
            let Err(e) = node.rpc.alive() else { break };
            if Instant::now() > deadline {
                return Err(format!("bitcoind does not answer: {e}"));
            }
        }
        node.rpc.call(&["createwallet", "satkiln"])?;
        node.miner = node.rpc.call(&["getnewaddress"])?;
        node.mine(101)?;
        Ok(node)
    }

    /// Wait until bitcoind exits, at most `limit`. Returns its error output.
    pub fn wait_exit(&self, limit: Duration) -> Option<String> {
        match self.exited.recv_timeout(limit) {
            Ok(text) => Some(text),
            Err(RecvTimeoutError::Timeout) => None,
            Err(RecvTimeoutError::Disconnected) => Some("no longer running".into()),
        }
    }

    pub fn mine(&self, blocks: u32) -> Result<(), String> {
        if blocks > 0 {
            self.rpc.call(&["generatetoaddress", &blocks.to_string(), &self.miner])?;
        }
        Ok(())
    }

    pub fn height(&self) -> Result<u32, String> {
        self.rpc.call(&["getblockcount"])?.parse().map_err(|_| "getblockcount: not a number".into())
    }

    fn median_time(&self) -> Result<u64, String> {
        self.rpc.json(&["getblockchaininfo"])?["mediantime"].as_u64().ok_or("no mediantime".into())
    }

    /// Move the clock so that the median time past is at least `time`. Never goes back.
    pub fn set_time(&self, time: u64) -> Result<(), String> {
        if self.median_time()? >= time {
            return Ok(());
        }
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
        self.clock.set(self.clock.get().max(now).max(time));
        self.rpc.call(&["setmocktime", &self.clock.get().to_string()])?;
        self.mine(11) // the median of the last 11 blocks
    }

    /// Mine a transaction directly, skipping mempool policy.
    pub fn mine_tx(&self, tx: &Transaction) -> Result<(), String> {
        self.rpc.call(&["generateblock", &self.miner, &format!("[\"{}\"]", serialize_hex(tx))]).map(drop)
    }

    /// Send a transaction to the mempool. A conflicting one with a high enough fee replaces the old
    /// one (RBF). Fails with the node's reason if policy or consensus rejects it.
    pub fn send(&self, tx: &Transaction) -> Result<Txid, String> {
        self.rpc.call(&["sendrawtransaction", &serialize_hex(tx), "0"])?;
        Ok(tx.compute_txid())
    }

    /// Send parents and the child that pays for them (CPFP) as one package. The child comes last.
    pub fn send_package(&self, txs: &[Transaction]) -> Result<(), String> {
        let list = serde_json::json!(txs.iter().map(serialize_hex).collect::<Vec<_>>()).to_string();
        let answer = self.rpc.json(&["submitpackage", &list, "0"])?;
        match answer["package_msg"].as_str() {
            Some("success") => Ok(()),
            _ => Err(format!("submitpackage: {answer}")),
        }
    }

    /// Confirmations of `outpoint`: `None` if it is spent or unknown, 0 if it is only in the mempool.
    pub fn confirmations(&self, outpoint: OutPoint) -> Result<Option<u32>, String> {
        let text = self.rpc.call(&["gettxout", &outpoint.txid.to_string(), &outpoint.vout.to_string(), "true"])?;
        if text.is_empty() || text == "null" {
            return Ok(None);
        }
        let v: Value = serde_json::from_str(&text).map_err(|e| format!("gettxout: {e}"))?;
        Ok(v["confirmations"].as_u64().map(|n| n as u32))
    }

    /// Replace the last `depth` blocks by `depth + 1` empty ones. Their transactions go back to the
    /// mempool, except those that are no longer valid there.
    pub fn reorg(&self, depth: u32) -> Result<(), String> {
        let first = self.height()?.checked_sub(depth).ok_or("the chain is not that long")? + 1;
        let block = self.rpc.call(&["getblockhash", &first.to_string()])?;
        // Another address, so that the new blocks differ from the ones just declared invalid.
        let address = self.rpc.call(&["getnewaddress"])?;
        self.rpc.call(&["invalidateblock", &block])?;
        for _ in 0..=depth {
            self.rpc.call(&["generateblock", &address, "[]"])?;
        }
        Ok(())
    }

    /// Create a confirmed output from the wallet. Works for any script, standard or not.
    pub fn fund(&self, output: &TxOut) -> Result<OutPoint, String> {
        // By hand: rust-bitcoin writes a transaction without inputs in a form Core does not read.
        let tx = format!("0200000000{}00000000", serialize_hex(&vec![output.clone()]));
        let funded = self.rpc.json(&["fundrawtransaction", &tx, "{}", "false"])?;
        let hex = funded["hex"].as_str().ok_or("fundrawtransaction: no hex")?;
        let signed = self.rpc.json(&["signrawtransactionwithwallet", hex])?;
        let tx: Transaction = deserialize_hex(signed["hex"].as_str().ok_or("signrawtransactionwithwallet: no hex")?)
            .map_err(|e| e.to_string())?;
        self.mine_tx(&tx)?;
        let vout = tx.output.iter().position(|o| o == output).ok_or("the wallet changed the output")?;
        Ok(OutPoint::new(tx.compute_txid(), vout as u32))
    }

    /// Would this node relay `spend` once its timelocks have passed? `Ok(Err(why))` if that cannot
    /// be tried here.
    pub fn policy(&self, lock: &Lock, spend: &Spend, amount: Amount) -> Result<Result<String, String>, String> {
        /// Mining 10k regtest blocks takes seconds; a mainnet height would take many minutes.
        const MAX_BLOCKS: u32 = 10_000;
        let sequence = Sequence(spend.sequence);
        let locktime = bitcoin::absolute::LockTime::from_consensus(spend.locktime);
        if sequence.enables_absolute_lock_time() {
            match locktime {
                bitcoin::absolute::LockTime::Blocks(h) => {
                    let missing = h.to_consensus_u32().saturating_sub(self.height()?);
                    if missing > MAX_BLOCKS {
                        return Ok(Err(format!("height {h} is too far away for a regtest node")));
                    }
                    self.mine(missing)?;
                }
                bitcoin::absolute::LockTime::Seconds(t) => self.set_time(u64::from(t.to_consensus_u32()) + 1)?,
            }
        }
        let outpoint = self.fund(&TxOut { value: amount, script_pubkey: lock.spk.clone() })?;
        let mut confirmations = 1;
        match sequence.to_relative_lock_time() {
            Some(bitcoin::relative::LockTime::Blocks(n)) => confirmations = u32::from(n.value()).max(1),
            Some(bitcoin::relative::LockTime::Time(t)) if spend.confirmations.is_none() => {
                self.set_time(self.median_time()? + u64::from(t.value()) * 512 + 512)?;
            }
            _ => {}
        }
        self.mine(spend.confirmations.unwrap_or(confirmations).saturating_sub(1))?;
        let built = spec::build(lock, spend, outpoint, amount, spec::test_output(amount))?;
        self.rpc.mempool_accept(&built.tx).map(Ok)
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        drop(self.guard.stdin.take()); // tells the guard to clean up
        let _ = self.guard.wait();
    }
}
