//! Look for ways to spend that should not exist.
//!
//! Two searches run, and Bitcoin Core's code judges every witness they come up with:
//! - Miniscript's own analysis, which is complete for descriptors;
//! - an enumeration of witnesses built from what an attacker has. It adds an item only when the
//!   script asked for one more, so it covers everything up to a depth, not a random sample. It also
//!   works for raw scripts, but there it can only show that attacks exist, not that none do.

use crate::{
    asm::to_hex,
    engine::{self, flags, Verdict},
    spec::{self, bare, Leaf, Lock, Never, Outcome, Spec, Spend, Wrap},
};
use bitcoin::{hashes::Hash, opcodes::all::OP_PUSHNUM_NEG1, script::Instruction, Amount, OutPoint, Script, Sequence, TxOut, Txid, Witness};
use std::collections::{BTreeSet, VecDeque};

/// A key and preimage that are not in the script: everyone can make some.
const OWN: &str = "attackers-own";
const TIME_BASED: u32 = 1 << 22;
/// Locktimes from here on are times, below are heights.
const FIRST_TIME: u32 = 500_000_000;

/// The highest timelock values an attacker can use: (blocks, time) of each kind.
#[derive(Debug, Clone, Copy)]
pub struct Limits { older: (u32, u32), after: (u32, u32) }

impl Limits {
    pub fn parse(before: &[String]) -> Result<Limits, String> {
        let mut limits = Limits { older: (0xffff, TIME_BASED | 0xffff), after: (FIRST_TIME - 1, u32::MAX) };
        for text in before {
            let bad = || format!("before: `{text}` is neither older(n) nor after(n)");
            let (kind, n) = text.trim().strip_suffix(')').and_then(|t| t.split_once('(')).ok_or_else(bad)?;
            let n: u32 = n.trim().parse().map_err(|_| bad())?;
            let slot = match kind.trim() {
                "older" if n & 0xffff == 0 || n & !(TIME_BASED | 0xffff) != 0 => return Err(bad()),
                "older" if n & TIME_BASED == 0 => &mut limits.older.0,
                "older" => &mut limits.older.1,
                "after" if n == 0 => return Err(bad()),
                "after" if n < FIRST_TIME => &mut limits.after.0,
                "after" => &mut limits.after.1,
                _ => return Err(bad()),
            };
            *slot = (*slot).min(n - 1);
        }
        Ok(limits)
    }
}

/// What someone who tries to spend has.
struct Attacker {
    keys: Vec<String>,
    preimages: Vec<String>,
    /// Other witness items to try, written as in `witness`.
    extra: Vec<String>,
    /// Values for nSequence and nLockTime.
    times: Vec<(u32, u32)>,
}

pub struct Search {
    /// How many witnesses Core judged.
    pub tried: usize,
    /// A spend that works although it should not.
    pub attack: Option<(Spend, Outcome)>,
    /// False if the enumeration stopped at the limit.
    pub finished: bool,
}

impl Search {
    /// No attack exists as far as this can tell. An unfinished enumeration only counts for
    /// descriptors, where Miniscript's analysis has already covered every path.
    pub fn is_safe(&self, lock: &Lock) -> bool {
        self.attack.is_none() && (self.finished || lock.descriptor.is_some())
    }
}

/// Try to break a `[[never]]`, with at most `limit` witnesses.
pub fn never(spec: &Spec, lock: &Lock, never: &Never, limit: usize) -> Result<Search, String> {
    let limits = Limits::parse(&never.before)?;
    let scripts = || lock.leaves.iter().map(|l| &l.script).chain([&lock.script]);
    let uses = |op: u8| scripts().any(|s| has_op(s, op));
    // One value of each kind is enough: a lock that a value satisfies is satisfied by higher ones.
    let older = if uses(0xb2) { vec![limits.older.0, limits.older.1] } else { vec![Sequence::ENABLE_RBF_NO_LOCKTIME.0] };
    let after = if uses(0xb1) { vec![limits.after.0, limits.after.1] } else { vec![0] };
    let times = older.iter().flat_map(|o| after.iter().map(move |a| (*o, *a))).collect();
    let attacker = Attacker { keys: never.keys.clone(), preimages: never.preimages.clone(), extra: vec![], times };
    search(spec, lock, &never.name, &attacker, limit)
}

/// Take one thing away from a valid spend at a time: a signature, a preimage, the last block of a
/// timelock. Returns what was taken away and whether the coins can still be spent.
pub fn ingredients(spec: &Spec, lock: &Lock, spend: &Spend, limit: usize) -> Result<Vec<(String, Search)>, String> {
    // `sign` and `preimages`, or the same from an explicit witness.
    let tagged = |tag: &str| -> Vec<String> {
        let items = spend.witness.iter().flatten();
        items.filter_map(|i| Some(bare(i.strip_prefix(tag)?.strip_suffix('>')?).to_string())).collect()
    };
    let unique = |names: Vec<String>| names.iter().map(|n| bare(n).to_string()).collect::<BTreeSet<_>>();
    let keys = unique([spend.sign.clone(), tagged("<sig:")].concat());
    let preimages = unique([spend.preimages.clone(), tagged("<preimage:")].concat());
    let extra: Vec<_> = spend.witness.iter().flatten().filter(|i| !i.starts_with("<sig:") && !i.starts_with("<preimage:")).cloned().collect();
    let without = |all: &BTreeSet<String>, gone: &str| all.iter().filter(|n| *n != gone).cloned().collect::<Vec<_>>();

    let mut cases = vec![];
    let now = (spend.sequence, spend.locktime);
    for key in &keys {
        cases.push((format!("the signature of `{key}`"), without(&keys, key), without(&preimages, ""), now));
    }
    for name in &preimages {
        cases.push((format!("the preimage `{name}`"), without(&keys, ""), without(&preimages, name), now));
    }
    let everything = || (without(&keys, ""), without(&preimages, ""));
    if Sequence(spend.sequence).is_relative_lock_time() && spend.sequence & 0xffff != 0 {
        let (k, p) = everything();
        cases.push((format!("sequence {}", spend.sequence), k, p, (spend.sequence - 1, spend.locktime)));
    }
    if spend.locktime != 0 {
        let (k, p) = everything();
        cases.push((format!("locktime {}", spend.locktime), k, p, (spend.sequence, spend.locktime - 1)));
    }
    let mut out = vec![];
    for (what, keys, preimages, time) in cases {
        let attacker = Attacker { keys, preimages, extra: extra.clone(), times: vec![time] };
        let found = search(spec, lock, &format!("{} without {what}", spend.name), &attacker, limit)?;
        out.push((what, found));
    }
    Ok(out)
}

fn search(spec: &Spec, lock: &Lock, name: &str, attacker: &Attacker, limit: usize) -> Result<Search, String> {
    let amount = Amount::from_sat(spec.amount);
    let mut result = Search { tried: 0, attack: None, finished: true };
    for &(sequence, locktime) in &attacker.times {
        let mut spend = Spend {
            name: format!("attack: {name}"),
            sign: attacker.keys.clone(),
            forge: vec![],
            preimages: attacker.preimages.clone(),
            witness: None,
            leaf: None,
            sequence,
            locktime,
            expect: "ok".into(),
            policy: None,
            confirmations: None,
        };
        if lock.descriptor.is_some() {
            result.tried += 1;
            // An error means that no witness exists.
            if let Ok(outcome) = spec::run(lock, &spend, amount) {
                if outcome.verdict.is_ok() {
                    result.attack = Some((spend, outcome));
                    return Ok(result);
                }
            }
        }
        (spend.sign, spend.preimages) = (vec![], vec![]);
        let places: Vec<Option<&Leaf>> = match lock.wrap {
            Wrap::Tr => lock.leaves.iter().map(Some).collect(),
            Wrap::Wpkh | Wrap::ShWpkh => vec![], // always a signature and its key, nothing to enumerate
            _ => vec![None],
        };
        for leaf in places {
            spend.leaf = leaf.filter(|_| lock.descriptor.is_some()).map(|l| l.name.clone());
            if let Some(witness) = enumerate(lock, &spend, leaf, attacker, amount, limit, &mut result)? {
                spend.witness = Some(witness);
                let outcome = spec::run(lock, &spend, amount)?;
                assert!(outcome.verdict.is_ok(), "the same witness was just accepted");
                result.attack = Some((spend, outcome));
                return Ok(result);
            }
        }
    }
    Ok(result)
}

/// Shortest witness that opens `leaf` (or the only script), if one is found.
fn enumerate(
    lock: &Lock,
    spend: &Spend,
    leaf: Option<&Leaf>,
    attacker: &Attacker,
    amount: Amount,
    limit: usize,
    result: &mut Search,
) -> Result<Option<Vec<String>>, String> {
    let script = leaf.map_or(&lock.script, |l| &l.script);
    let texts = candidates(lock, script, attacker);
    let mut tx = spec::unsigned(spend, OutPoint::new(Txid::hash(b"satkiln"), 0), spec::test_output(amount));
    let prevout = TxOut { value: amount, script_pubkey: lock.spk.clone() };
    let mut bytes = spec::items(lock, spend, &tx, &prevout, leaf, &texts)?;
    // The same bytes under two names would only double the work.
    let mut seen = BTreeSet::new();
    let texts: Vec<_> = texts.into_iter().zip(&bytes).filter(|(_, b)| seen.insert((*b).clone())).map(|(t, _)| t).collect();
    let mut seen = BTreeSet::new();
    bytes.retain(|b| seen.insert(b.clone()));

    // With OP_DEPTH a script can fail for lack of items without ever touching the empty stack.
    let counts_items = has_op(script, 0x74);
    // Stacks as indices into the candidates, bottom first; short ones are tried first.
    let mut queue = VecDeque::from([vec![]]);
    while let Some(stack) = queue.pop_front() {
        if result.tried >= limit {
            result.finished = false;
            return Ok(None);
        }
        result.tried += 1;
        let (witness, script_sig) = lock.wrap_items(stack.iter().map(|i: &usize| bytes[*i].clone()).collect(), leaf);
        tx.input[0].witness = Witness::from_slice(&witness);
        tx.input[0].script_sig = script_sig;
        let verdict = engine::verify(&tx, 0, std::slice::from_ref(&prevout), flags::ALL);
        if verdict.is_ok() {
            return Ok(Some(stack.iter().map(|i| texts[*i].clone()).collect()));
        }
        // No need to queue more than can still be tried.
        if (wants_more(&verdict) || counts_items) && result.tried + queue.len() < limit {
            // The script consumed the whole stack from the top, so the missing item is at the bottom.
            queue.extend((0..bytes.len()).map(|i| [&[i], &stack[..]].concat()));
        } else if wants_more(&verdict) || counts_items {
            result.finished = false;
        }
    }
    Ok(None)
}

/// Did the script fail because the stack ran out of items?
fn wants_more(verdict: &Verdict) -> bool {
    let Some(eval) = verdict.main_eval() else { return false };
    match verdict.error {
        Some("INVALID_STACK_OPERATION") => true,
        // Core's name for IF without an argument.
        Some("UNBALANCED_CONDITIONAL") => eval.steps.last().is_some_and(|s| s.stack.is_empty()),
        Some("EVAL_FALSE" | "CLEANSTACK") => eval.error == 0 && eval.final_stack.is_empty(),
        _ => false,
    }
}

/// Everything worth pushing.
// ponytail: known values and constants of the script, no computed ones (such as the hash of another
// candidate); add those when a real script needs them.
fn candidates(lock: &Lock, script: &Script, attacker: &Attacker) -> Vec<String> {
    let mut out: Vec<String> = attacker.keys.iter().map(|k| format!("<sig:{}>", bare(k))).collect();
    out.extend(attacker.preimages.iter().map(|p| format!("<preimage:{}>", bare(p))));
    out.extend(attacker.extra.iter().cloned());
    out.extend(["01".into(), "<>".into(), format!("<sig:{OWN}>"), format!("<pk:{OWN}>"), format!("<preimage:{OWN}>")]);
    // Public keys are public, whoever holds the private ones.
    out.extend(lock.key_names().chain(&attacker.keys).map(|k| format!("<pk:{}>", bare(k))));
    for instruction in script.instructions().flatten() {
        let number = match instruction {
            Instruction::Op(op) if (0x52..=0x60).contains(&op.to_u8()) => i64::from(op.to_u8() - 0x50),
            Instruction::Op(OP_PUSHNUM_NEG1) => -1,
            Instruction::Op(_) => continue,
            Instruction::PushBytes(b) => match bitcoin::script::read_scriptint(b.as_bytes()) {
                Ok(n) => n,
                Err(_) => {
                    out.push(format!("<{}>", to_hex(b.as_bytes())));
                    continue;
                }
            },
        };
        for n in [number - 1, number, number + 1] {
            let mut buf = [0; 8];
            let len = bitcoin::script::write_scriptint(&mut buf, n);
            out.push(format!("<{}>", to_hex(&buf[..len])));
        }
    }
    out
}

fn has_op(script: &Script, code: u8) -> bool {
    script.instructions().flatten().any(|i| matches!(i, Instruction::Op(op) if op.to_u8() == code))
}

/// `spend` as a `[[spend]]` that reproduces it.
pub fn to_toml(spend: &Spend) -> String {
    let text = |s: &str| toml::Value::from(s).to_string();
    let list = |l: &[String]| toml::Value::from(l.to_vec()).to_string();
    let mut out = format!("[[spend]]\nname = {}\n", text(&spend.name));
    if let Some(leaf) = &spend.leaf {
        out += &format!("leaf = {}\n", text(leaf));
    }
    if let Some(witness) = &spend.witness {
        out += &format!("witness = {}\n", list(witness));
    }
    for (key, names) in [("sign", &spend.sign), ("preimages", &spend.preimages)] {
        if !names.is_empty() {
            out += &format!("{key} = {}\n", list(names));
        }
    }
    if spend.sequence != Sequence::ENABLE_RBF_NO_LOCKTIME.0 {
        out += &format!("sequence = {}\n", spend.sequence);
    }
    if spend.locktime != 0 {
        out += &format!("locktime = {}\n", spend.locktime);
    }
    out + &format!("expect = {}\n", text(&spend.expect))
}
