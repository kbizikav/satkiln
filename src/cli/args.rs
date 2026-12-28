//! The command line.

use bitcoin::{Amount, Denomination, Network, OutPoint, Txid};
use clap::{Args, Parser, Subcommand, ValueEnum};
use satkiln::{asm::from_hex, send::SEARCH_LIMIT};
use std::path::PathBuf;

#[derive(Parser)]
#[command(version, about, arg_required_else_help = true)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

const FUND_EXAMPLES: &str = r#"Examples:
  satkiln fund vault.kiln.toml --amount 0.5 --broadcast
  satkiln fund --descriptor "wsh(and_v(v:pk(@alice),older(144)))" --amount 0.5 --broadcast
  satkiln fund --script "ADD 5 NUMEQUAL" --witness "2 3" --amount 0.5 --broadcast"#;

const SPEND_EXAMPLES: &str = r#"Examples:
  satkiln spend vault.kiln.toml "hot can spend after 144 blocks" --account hot --to cold --broadcast
  satkiln spend --descriptor "wsh(and_v(v:pk(@alice),older(144)))" --account alice --to bob --broadcast
  satkiln spend --script "ADD 5 NUMEQUAL" --witness "2 3" --to bob --broadcast"#;

#[derive(Subcommand)]
pub enum Command {
    /// Run [[spend]] and [[never]] tests in *.kiln.toml files using Bitcoin Core consensus
    Test {
        #[command(flatten)]
        select: Select,
        /// Also check with a regtest node whether it would relay each valid spend
        #[arg(long)]
        policy: bool,
        #[command(flatten)]
        bitcoind: Bitcoind,
        /// Print the trace for every spend, not only failures
        #[arg(short, long)]
        verbose: bool,
        /// Print one JSON object instead of text
        #[arg(long)]
        json: bool,
    },
    /// Remove signatures, preimages and timelocks from valid spends; check that none still works
    Fuzz {
        #[command(flatten)]
        select: Select,
        /// Maximum witnesses to try for each removed item
        #[arg(long, default_value_t = SEARCH_LIMIT)]
        limit: usize,
    },
    /// Step through a [[spend]] opcode by opcode in the interactive debugger
    Debug {
        /// *.kiln.toml file containing the [[spend]]
        file: PathBuf,
        /// Name of the [[spend]] to debug
        name: String,
    },
    /// Record the weight of each valid spend, or check it against the saved file
    Snapshot {
        #[command(flatten)]
        select: Select,
        /// Compare weights against the file instead of writing it
        #[arg(long)]
        check: bool,
        /// File to write or compare weights against
        #[arg(long, default_value = "kiln.snapshot")]
        file: PathBuf,
    },
    /// Run a regtest node with a funded wallet until Ctrl-C. Mines new transactions at once
    Node {
        #[command(flatten)]
        bitcoind: Bitcoind,
        /// Port for the regtest node
        #[arg(long, default_value_t = 18443)]
        port: u16,
        /// Seconds between mined blocks, instead of mining after each transaction
        #[arg(short, long, value_name = "SECONDS", value_parser = clap::value_parser!(u64).range(1..))]
        block_time: Option<u64>,
        /// Only mine on `satkiln mine`, to test unconfirmed transactions
        #[arg(long, conflicts_with = "block_time")]
        no_mining: bool,
    },
    /// Mine blocks on the regtest node started by `satkiln node`
    Mine {
        /// Number of blocks to mine
        #[arg(default_value_t = 1)]
        blocks: u32,
    },
    /// Create, import and manage encrypted accounts and BIP39 mnemonics
    #[command(subcommand)]
    Wallet(WalletCommand),
    /// Send coins to an address or account. Sends nothing without --broadcast
    Send(SendArgs),
    /// Pay coins to the address of a lock, given as a file, --descriptor or --script
    #[command(after_help = FUND_EXAMPLES)]
    Fund(FundArgs),
    /// Unlock the coins of a lock, given as a file and a [[spend]] name, --descriptor or --script
    #[command(after_help = SPEND_EXAMPLES)]
    Spend(SpendArgs),
    /// Check a signed transaction or PSBT, then send it
    Broadcast {
        /// Signed transaction hex, base64 PSBT, or a file containing either
        transaction: String,
        #[command(flatten)]
        sending: Sending,
    },
    /// List the unspent coins (UTXOs) of an address, an account or a *.kiln.toml file
    #[command(visible_alias = "balance")]
    Utxo {
        /// Address, account or *.kiln.toml file
        target: String,
        #[command(flatten)]
        net: Net,
    },
    /// Show a transaction: block, fee, inputs, outputs and scripts
    Tx {
        /// Transaction ID to show
        txid: Txid,
        #[command(flatten)]
        net: Net,
    },
    /// Re-run a transaction's scripts and print every opcode, using today's consensus rules
    Run {
        /// Transaction ID to re-run
        txid: Txid,
        /// Run only this input, counted from 0
        #[arg(long)]
        input: Option<usize>,
        /// Open the interactive debugger to step through opcode by opcode
        #[arg(long)]
        debug: bool,
        #[command(flatten)]
        net: Net,
    },
    /// Show a block: height, hash and times. The last one also shows open after(...) timelocks and the fee
    /// rate
    Block {
        /// Block height to show; omit for the last block
        height: Option<u64>,
        #[command(flatten)]
        net: Net,
    },
    /// Print the address of a lock. Needs no node and sends nothing
    Address {
        #[command(flatten)]
        lock: LockArgs,
        #[command(flatten)]
        network: NetworkOption,
    },
    /// Hash a secret for a lock, or create a random 32-byte secret and print both
    Hash {
        /// Hash algorithm to use
        kind: HashArg,
        /// Secret in hex (or plain text with --text). Omit to create a random 32-byte secret
        value: Option<String>,
        /// Treat the value as plain text instead of hex
        #[arg(long, requires = "value")]
        text: bool,
    },
    /// Decode and explain a descriptor, address, script, transaction or PSBT
    Decode {
        /// Descriptor, address, script, transaction or PSBT to decode
        text: String,
    },
}

#[derive(Subcommand)]
pub enum WalletCommand {
    /// Create a key. With a name, save it encrypted; without, only print it
    New {
        /// Account name to save the key under. Omit to only print the key
        name: Option<String>,
        /// Read the account password from this file instead of asking
        #[arg(long, value_name = "FILE")]
        password_file: Option<PathBuf>,
    },
    /// Create 12 or 24 BIP39 words you must write down. They give the same keys in other wallets
    #[command(visible_alias = "nm")]
    NewMnemonic {
        /// Keep the first key as an account with this name. Without it, nothing is saved
        name: Option<String>,
        /// Word count for the BIP39 mnemonic
        #[arg(short, long, default_value = "12", value_parser = ["12", "24"])]
        words: String,
        #[command(flatten)]
        derived: Derived,
        /// Read the account password from this file instead of asking
        #[arg(long, value_name = "FILE")]
        password_file: Option<PathBuf>,
    },
    /// Print BIP84 addresses from a BIP39 mnemonic; mainnet differs from test networks
    #[command(visible_alias = "d")]
    Derive {
        /// BIP39 mnemonic. Omit to be asked, keeping it out of shell history
        mnemonic: Option<String>,
        #[command(flatten)]
        derived: Derived,
    },
    /// Re-encrypt an account with a new password
    #[command(visible_alias = "cp")]
    ChangePassword {
        /// Account name to re-encrypt
        name: String,
        /// Read the current password from this file instead of asking
        #[arg(long, value_name = "FILE")]
        password_file: Option<PathBuf>,
        /// Read the new password from this file instead of asking
        #[arg(long, value_name = "FILE")]
        new_password_file: Option<PathBuf>,
    },
    /// Delete an account permanently after asking for its password. Back up the key first
    #[command(visible_alias = "rm")]
    Remove {
        /// Account name to delete permanently
        name: String,
        /// Read the account password from this file instead of asking
        #[arg(long, value_name = "FILE")]
        password_file: Option<PathBuf>,
    },
    /// Save an existing private key or BIP39 mnemonic as an encrypted account
    Import {
        /// Account name to save the key under
        name: String,
        /// Private key in WIF format. Omit to be asked, keeping it out of shell history
        #[arg(long, value_name = "WIF")]
        private_key: Option<String>,
        /// Import from a BIP39 mnemonic instead. Omit value to be asked, keeping it out of shell history
        #[arg(long, value_name = "WORDS", num_args = 0..=1, default_missing_value = "", conflicts_with = "private_key")]
        mnemonic: Option<String>,
        /// Key index in the BIP39 mnemonic, counted from 0. --network mainnet gives different keys
        #[arg(long, value_name = "INDEX", default_value_t = 0, requires = "mnemonic")]
        mnemonic_index: u32,
        #[command(flatten)]
        network: NetworkOption,
        /// Read the account password from this file instead of asking
        #[arg(long, value_name = "FILE")]
        password_file: Option<PathBuf>,
    },
    /// List all saved accounts
    #[command(visible_alias = "ls")]
    List,
    /// Print the address of an account
    Address {
        /// Account name to print the address for
        name: String,
        #[command(flatten)]
        network: NetworkOption,
    },
    /// Print a [keys] table for a *.kiln.toml file using matching saved accounts
    Keys {
        /// *.kiln.toml file to build the [keys] table for
        file: PathBuf,
        #[command(flatten)]
        network: NetworkOption,
    },
    /// Print the private key of an account. Keep it secret
    #[command(visible_alias = "dk")]
    DecryptKeystore {
        /// Account name to decrypt
        name: String,
        #[command(flatten)]
        network: NetworkOption,
        /// Read the account password from this file instead of asking
        #[arg(long, value_name = "FILE")]
        password_file: Option<PathBuf>,
    },
}

#[derive(Args)]
pub struct Derived {
    /// Number of addresses to print
    #[arg(short, long, default_value_t = 1)]
    pub accounts: u32,
    #[command(flatten)]
    pub network: NetworkOption,
}

#[derive(Args)]
#[command(next_help_heading = "Signing and sending")]
pub struct Signing {
    /// Sign with this account (repeatable; default: the node wallet)
    #[arg(long = "account", value_name = "NAME", conflicts_with_all = ["psbt", "wallet"])]
    pub accounts: Vec<String>,
    /// Sign with this private key in WIF format; saved in shell history (repeatable)
    #[arg(long = "private-key", value_name = "WIF", conflicts_with_all = ["psbt", "wallet"])]
    pub private_keys: Vec<String>,
    /// Read the password for the accounts from this file instead of asking
    #[arg(long, value_name = "FILE")]
    pub password_file: Option<PathBuf>,
    /// Fee rate in sat/vB (default: node estimate)
    #[arg(long, value_parser = parse_rate)]
    pub fee_rate: Option<f64>,
    /// Send the transaction. Without this, check everything and send nothing
    #[arg(long, conflicts_with = "psbt")]
    pub broadcast: bool,
    /// Write an unsigned PSBT to this file for another wallet to sign
    #[arg(long, value_name = "FILE")]
    pub psbt: Option<PathBuf>,
    /// Print only the signed transaction in hex on stdout instead of sending it
    #[arg(long, conflicts_with_all = ["broadcast", "psbt"])]
    pub raw: bool,
}

/// A lock: a file, or what stands for one.
#[derive(Args)]
pub struct LockArgs {
    /// *.kiln.toml file defining the lock
    #[arg(required_unless_present_any = ["script", "descriptor"], conflicts_with_all = ["script", "descriptor"])]
    pub file: Option<PathBuf>,
    #[command(flatten)]
    pub inline: Inline,
}

/// A lock without a file.
#[derive(Args)]
pub struct Inline {
    /// A descriptor instead of a file. Each @name is the account of that name
    #[arg(long)]
    pub descriptor: Option<String>,
    /// Public key or hash for a @name that is not an account, as NAME=VALUE (repeatable)
    #[arg(long = "key", value_name = "NAME=VALUE", requires = "descriptor", value_parser = parse_pair)]
    pub keys: Vec<(String, String)>,
    /// A raw script instead of a file, as assembly or hex with a 0x prefix. Its address is P2WSH
    #[arg(long, conflicts_with = "descriptor")]
    pub script: Option<String>,
}

#[derive(Args)]
pub struct SendArgs {
    /// Address or account name that receives the coins
    pub to: String,
    /// Amount to send, in BTC
    #[arg(long, value_parser = parse_btc)]
    pub amount: Amount,
    #[command(flatten)]
    pub signing: Signing,
    #[command(flatten)]
    pub sending: Sending,
}

#[derive(Args)]
pub struct FundArgs {
    #[command(flatten)]
    pub lock: LockArgs,
    /// Witness that must unlock the script, or nothing is sent. Same format as `spend`
    #[arg(long, value_name = "ITEMS", allow_hyphen_values = true, requires = "script")]
    pub witness: Option<String>,
    /// Amount to lock, in BTC
    #[arg(long, value_parser = parse_btc)]
    pub amount: Amount,
    /// Continue despite safety warnings about the lock
    #[arg(long)]
    pub allow_unsafe: bool,
    #[command(flatten)]
    pub signing: Signing,
    #[command(flatten)]
    pub sending: Sending,
}

pub fn parse_pair(text: &str) -> Result<(String, String), String> {
    let (name, value) = text.split_once('=').ok_or("write it as NAME=VALUE")?;
    Ok((name.trim_start_matches('@').into(), value.into()))
}

#[derive(Args)]
pub struct SpendArgs {
    /// The *.kiln.toml file. With --descriptor or --script, the address, which is only needed if it is not
    /// P2WSH
    #[arg(value_name = "FILE_OR_ADDRESS", required_unless_present_any = ["descriptor", "script"])]
    pub target: Option<String>,
    /// Name of the [[spend]] in the *.kiln.toml file
    #[arg(required_unless_present_any = ["witness", "descriptor", "script"], conflicts_with_all = ["descriptor", "script"])]
    pub name: Option<String>,
    #[command(flatten)]
    pub inline: Inline,
    /// Witness to use instead of a [[spend]] name, first item first: numbers, <hex>, <preimage:name>, or <>
    /// for empty
    #[arg(long, value_name = "ITEMS", allow_hyphen_values = true,
          conflicts_with_all = ["name", "descriptor", "preimages", "accounts", "private_keys", "psbt"])]
    pub witness: Option<String>,
    /// Address or account name that receives the coins
    #[arg(long)]
    pub to: String,
    /// Coins to spend as TXID:VOUT (default: recorded by `fund`)
    #[arg(long)]
    pub outpoint: Option<OutPoint>,
    /// Hash preimage in hex, if the lock needs one (repeatable)
    #[arg(long = "preimage", value_name = "HEX", value_parser = parse_hex)]
    pub preimages: Vec<Hex>,
    /// Descriptor name that signs (repeatable; default: matching accounts, or all test keys)
    #[arg(long, value_name = "NAME", requires = "descriptor")]
    pub sign: Vec<String>,
    #[command(flatten)]
    pub signing: Signing,
    #[command(flatten)]
    pub sending: Sending,
}

#[derive(Args)]
pub struct NetworkOption {
    /// Bitcoin network to use
    #[arg(long, env = "SATKILN_NETWORK", value_enum, default_value_t = NetworkArg::Regtest)]
    network: NetworkArg,
}

impl NetworkOption {
    pub fn get(&self) -> Network {
        match self.network {
            NetworkArg::Regtest => Network::Regtest,
            NetworkArg::Signet => Network::Signet,
            NetworkArg::Testnet4 => Network::Testnet4,
            NetworkArg::Mainnet => Network::Bitcoin,
        }
    }
}

/// What tells us about the chain.
#[derive(Args)]
#[command(next_help_heading = "Network")]
pub struct Net {
    #[command(flatten)]
    network: NetworkOption,
    /// Wallet of your node to use; when set, no public server is used
    #[arg(long)]
    pub wallet: Option<String>,
    /// Extra bitcoin-cli argument, e.g. -rpcconnect=HOST. Uses only your own node (repeatable)
    #[arg(long = "cli-arg", value_name = "ARG", allow_hyphen_values = true)]
    pub cli_args: Vec<String>,
    /// Use a public server even if there is a node; it sees your addresses and transactions. The default is
    /// mempool.space. Other URLs need the Esplora interface and `/txs/test`
    #[arg(long, value_name = "URL", num_args = 0..=1, require_equals = true, default_missing_value = "",
          conflicts_with_all = ["wallet", "cli_args"])]
    pub api: Option<String>,
}

impl Net {
    pub fn network(&self) -> Network { self.network.get() }
}

/// The same for commands that send.
#[derive(Args)]
pub struct Sending {
    #[command(flatten)]
    pub net: Net,
    /// Maximum fee to pay, in sats
    #[arg(long, default_value_t = 50_000)]
    pub max_fee: u64,
    /// Allow sending on mainnet; you must also type `send` at a terminal. Sending has never been tested on
    /// mainnet
    #[arg(long)]
    pub allow_mainnet: bool,
}

#[derive(Clone, Copy, ValueEnum)]
pub enum NetworkArg { Regtest, Signet, Testnet4, Mainnet }

#[derive(Clone, Copy, ValueEnum)]
pub enum HashArg { Sha256, Hash256, Ripemd160, Hash160 }

#[derive(Clone)]
pub struct Hex(pub Vec<u8>);

pub fn parse_hex(text: &str) -> Result<Hex, String> { from_hex(text).map(Hex) }

pub fn parse_btc(text: &str) -> Result<Amount, String> {
    let amount = Amount::from_str_in(text, Denomination::Bitcoin).map_err(|e| e.to_string())?;
    match amount {
        Amount::ZERO => Err("must be more than zero".into()),
        _ if amount > Amount::MAX_MONEY => Err("there are not that many coins".into()),
        _ => Ok(amount),
    }
}

pub fn parse_rate(text: &str) -> Result<f64, String> {
    text.parse().ok().filter(|r: &f64| r.is_finite() && *r > 0.0).ok_or_else(|| "must be a positive number".into())
}

#[derive(Args)]
pub struct Select {
    /// Files or directories (default: current directory)
    pub paths: Vec<PathBuf>,
    /// Run only spends whose name contains this text
    #[arg(short, long)]
    pub filter: Option<String>,
}

#[derive(Args)]
pub struct Bitcoind {
    /// Path to the node binary, e.g. a Bitcoin Inquisition build
    #[arg(long = "bitcoind", value_name = "PATH", default_value = "bitcoind")]
    pub path: PathBuf,
}
