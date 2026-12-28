//! Explain a descriptor, address, script, transaction or PSBT in plain text.

use crate::{
    asm::{disassemble, from_hex, to_hex},
    backend::Found,
    send::{parse_transaction, Parsed},
    spec::{network_name, parse_descriptor, warnings, Spec},
};
use bitcoin::{address::NetworkUnchecked, Address, Amount, Network, PublicKey, Script, Transaction, TxIn, TxOut};
use miniscript::{Descriptor, DescriptorPublicKey, Miniscript, Segwitv0, Tap};

const NETWORKS: [Network; 4] = [Network::Bitcoin, Network::Signet, Network::Testnet4, Network::Regtest];

fn asm(script: &Script) -> String { disassemble(script, |_| None).join(" ") }

pub fn decode(text: &str) -> Result<String, String> {
    let text = text.trim();
    if let Ok(address) = text.parse::<Address<NetworkUnchecked>>() {
        return Ok(explain_address(&address));
    }
    if text.contains('(') {
        return explain_descriptor(text, &NETWORKS);
    }
    match parse_transaction(text) {
        Ok(Parsed::Tx(tx)) => return Ok(explain_tx(&tx, &[], None)),
        Ok(Parsed::Psbt(psbt)) => {
            let prevouts: Vec<_> = psbt.iter_funding_utxos().map(|u| u.ok().cloned()).collect();
            let mut out = format!("PSBT\n{}", explain_tx(&psbt.unsigned_tx, &prevouts, None));
            for (i, input) in psbt.inputs.iter().enumerate() {
                let signatures = input.partial_sigs.len()
                    + input.tap_script_sigs.len()
                    + usize::from(input.tap_key_sig.is_some());
                let done = input.final_script_witness.is_some() || input.final_script_sig.is_some();
                out += &format!("\ninput {i}: {signatures} signatures{}", if done { ", finalized" } else { "" });
            }
            return Ok(out);
        }
        Err(_) => {}
    }
    let bytes = from_hex(text).map_err(|_| "not a descriptor, address, PSBT, transaction or script".to_string())?;
    let hint = if bytes.len() == 32 { "\n(if this is the id of a transaction: satkiln tx ID)" } else { "" };
    Ok(explain_script(Script::from_bytes(&bytes)) + hint)
}

fn explain_address(address: &Address<NetworkUnchecked>) -> String {
    let networks: Vec<_> =
        NETWORKS.into_iter().filter(|n| address.is_valid_for_network(*n)).map(network_name).collect();
    let address = address.assume_checked_ref();
    let kind = address.address_type().map_or("unknown type".into(), |t| t.to_string());
    format!("address  {kind}, {}\nscript   {}", networks.join(" or "), asm(&address.script_pubkey()))
}

fn explain_descriptor(text: &str, networks: &[Network]) -> Result<String, String> {
    if text.contains('@') {
        let spec = Spec { descriptor: Some(text.into()), ..Default::default() };
        let lock = spec.lock()?;
        let desc = lock.descriptor.expect("from a descriptor").to_string();
        // No other addresses: anyone can derive these keys and take coins sent there.
        return Ok(format!("with test keys (regtest only)\n{}", explain_descriptor(&desc, &[Network::Regtest])?));
    }
    let desc: Descriptor<DescriptorPublicKey> = parse_descriptor(text)?;
    let mut out = format!("descriptor  {:?}\n{desc}", desc.desc_type());
    for warning in warnings(&desc) {
        out += &format!("\nwarning     Miniscript does not consider this safe: {warning}");
    }
    let Ok(one) = desc.at_derivation_index(0) else { return Ok(out + "\nstands for several descriptors") };
    if desc.has_wildcard() {
        out += "\nat index 0:";
    }
    for &network in networks {
        if let Ok(address) = one.address(network) {
            out += &format!("\n{:<11} {address}", network_name(network));
        }
    }
    if let Ok(script) = one.explicit_script() {
        out += &format!("\nscript      {}", asm(&script));
    }
    for leaf in one.tap_tree_iter() {
        out += &format!("\nleaf        {}", asm(&leaf.compute_script()));
    }
    if let Ok(weight) = one.max_weight_to_satisfy() {
        out += &format!("\nto spend    up to {} WU of witness", weight.to_wu());
    }
    Ok(out)
}

fn explain_script(script: &Script) -> String {
    let mut out = format!("script      {}", asm(script));
    if let Ok(ms) = Miniscript::<PublicKey, Segwitv0>::decode_consensus(script) {
        out += &format!("\nminiscript  {ms}");
    } else if let Ok(ms) = Miniscript::<bitcoin::XOnlyPublicKey, Tap>::decode_consensus(script) {
        out += &format!("\nminiscript  {ms}  (tapscript)");
    }
    out
}

/// How long ago a block was made.
pub fn age(time: u64) -> String {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
    match now.saturating_sub(time) / 60 {
        minutes @ 0..=119 => format!("{minutes} min ago"),
        minutes @ 120..=2879 => format!("{} hours ago", minutes / 60),
        minutes => format!("{} days ago", minutes / 1440),
    }
}

pub fn explain_found(found: &Found, network: Network) -> String {
    let Found { tx, prevouts, block } = found;
    let status = block.as_ref().map_or("waiting for a block".into(), |b| {
        let s = if b.confirmations == 1 { "" } else { "s" };
        format!("in block {}, {} confirmation{s}, {}", b.height, b.confirmations, age(b.time))
    });
    let paid: Amount = tx.output.iter().map(|o| o.value).sum();
    let spent = prevouts.iter().map(|p| p.as_ref().map(|p| p.value)).sum::<Option<Amount>>();
    let fee = match spent.and_then(|spent| spent.checked_sub(paid)) {
        _ if tx.is_coinbase() => "none, this pays the miner".into(),
        Some(fee) => format!("{} sats ({:.1} sat/vB)", fee.to_sat(), fee.to_sat() as f64 / tx.vsize() as f64),
        None => "unknown".into(),
    };
    explain_tx(tx, prevouts, Some(network)).replacen('\n', &format!("\nstatus      {status}\nfee         {fee}\n"), 1)
}

/// Which item of the witness is a script. That depends on the coins that it unlocks.
fn script_item(input: &TxIn, prevout: Option<&TxOut>) -> Option<usize> {
    let (spk, items) = (&prevout?.script_pubkey, input.witness.len());
    let nested = || input.script_sig.instructions().last()?.ok()?.push_bytes().map(|b| Script::from_bytes(b.as_bytes()).is_p2wsh());
    if spk.is_p2wsh() || spk.is_p2sh() && nested() == Some(true) {
        items.checked_sub(1)
    } else if spk.is_p2tr() {
        // Before the control block, and an annex that starts with 0x50.
        let annex = items >= 2 && input.witness.last().is_some_and(|i| i.first() == Some(&0x50));
        items.checked_sub(2 + usize::from(annex))
    } else {
        None
    }
}

/// With addresses if the network is known.
fn explain_tx(tx: &Transaction, prevouts: &[Option<TxOut>], network: Option<Network>) -> String {
    let place = |script: &Script| {
        network.and_then(|n| Address::from_script(script, n).ok()).map_or_else(|| asm(script), |a| a.to_string())
    };
    let mut out = format!(
        "transaction {}\nversion {}, locktime {}, {} vB, {} WU",
        tx.compute_txid(), tx.version.0, tx.lock_time, tx.vsize(), tx.weight().to_wu()
    );
    for (i, input) in tx.input.iter().enumerate() {
        let prevout = prevouts.get(i).and_then(|p| p.as_ref());
        let from = match prevout {
            Some(p) if network.is_some() => format!("  {}  {}", p.value, place(&p.script_pubkey)),
            Some(p) => format!("  {}", p.value),
            None => String::new(),
        };
        out += &format!("\nin   {}  sequence {:#x}{from}", input.previous_output, input.sequence.0);
        if !input.script_sig.is_empty() {
            out += &format!("\n     scriptSig {}", asm(&input.script_sig));
        }
        let script = script_item(input, prevout);
        for (i, item) in input.witness.iter().enumerate() {
            out += &if script == Some(i) {
                format!("\n     script    {}", asm(Script::from_bytes(item)))
            } else {
                format!("\n     witness   <{}>", to_hex(item))
            };
        }
    }
    for output in &tx.output {
        out += &format!("\nout  {}  {}", output.value, place(&output.script_pubkey));
    }
    out
}
