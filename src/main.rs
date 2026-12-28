//! The command line of Satkiln. The commands are in `cli`, and the work is done by the library.

mod cli {
    pub mod args;
    pub mod chain;
    pub mod check;
    pub mod coins;
    pub mod keys;
}

use clap::Parser;
use cli::{args::{Cli, Command}, chain, check, coins, keys};
use std::process::ExitCode;

fn main() -> ExitCode {
    let result = match Cli::parse().command {
        Command::Test { select, policy, bitcoind, verbose, json } => {
            check::test(&select, policy.then_some(bitcoind.path.as_path()), verbose, json)
        }
        Command::Fuzz { select, limit } => check::fuzz(&select, limit),
        Command::Debug { file, name } => check::debug(&file, &name),
        Command::Snapshot { select, check, file } => check::snapshot(&select, check, &file),
        Command::Node { bitcoind, port, block_time, no_mining } => chain::node(&bitcoind.path, port, block_time, no_mining),
        Command::Mine { blocks } => chain::mine(blocks),
        Command::Wallet(command) => keys::wallet(command),
        Command::Send(args) => coins::send(&args),
        Command::Fund(args) => coins::fund(&args),
        Command::Spend(args) => coins::spend(&args),
        Command::Broadcast { transaction, sending } => coins::broadcast(&transaction, &sending),
        Command::Utxo { target, net } => chain::utxo(&target, &net),
        Command::Tx { txid, net } => chain::tx(txid, &net),
        Command::Run { txid, input, debug, net } => chain::replay(txid, input, debug, &net),
        Command::Block { height, net } => chain::block(height, &net),
        Command::Address { lock, network } => coins::address(&lock, network.get()),
        Command::Hash { kind, value, text } => keys::hash(kind, value, text),
        Command::Decode { text } => satkiln::decode::decode(&text).map(|t| {
            println!("{t}");
            true
        }),
    };
    match result {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(2)
        }
    }
}
