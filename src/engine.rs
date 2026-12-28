//! Consensus verification by Bitcoin Core's own code (libbitcoinkernel), with a trace.
//!
//! This is the only file that may use `bitcoinkernel`: the tracer API is not merged upstream yet.
//! Whether a spend is valid is always Core's answer. Only the *reason* of a failure is sometimes
//! inferred here, because the tracer reports nothing for checks made outside script execution.

use bitcoin::{
    consensus::encode::serialize,
    hashes::{sha256, Hash},
    secp256k1::Secp256k1,
    taproot::ControlBlock,
    Script, ScriptBuf, Transaction, TxOut, XOnlyPublicKey,
};
use bitcoinkernel as kernel;
use std::sync::{Arc, Mutex};

/// Script verification flags. Only consensus flags exist here; policy is checked by a node.
pub mod flags {
    pub use bitcoinkernel::{
        VERIFY_ALL as ALL, VERIFY_CHECKLOCKTIMEVERIFY as CLTV, VERIFY_CHECKSEQUENCEVERIFY as CSV,
        VERIFY_DERSIG as DERSIG, VERIFY_NONE as NONE, VERIFY_NULLDUMMY as NULLDUMMY, VERIFY_P2SH as P2SH,
        VERIFY_TAPROOT as TAPROOT, VERIFY_WITNESS as WITNESS,
    };
}

/// `ScriptError_t` of Bitcoin Core (src/script/script_error.h), in order.
pub const ERRORS: [&str; 55] = [
    "OK", "UNKNOWN_ERROR", "EVAL_FALSE", "OP_RETURN", "SCRIPTNUM", "SCRIPT_SIZE", "PUSH_SIZE", "OP_COUNT",
    "STACK_SIZE", "SIG_COUNT", "PUBKEY_COUNT", "VERIFY", "EQUALVERIFY", "CHECKMULTISIGVERIFY", "CHECKSIGVERIFY",
    "NUMEQUALVERIFY", "BAD_OPCODE", "DISABLED_OPCODE", "INVALID_STACK_OPERATION", "INVALID_ALTSTACK_OPERATION",
    "UNBALANCED_CONDITIONAL", "NEGATIVE_LOCKTIME", "UNSATISFIED_LOCKTIME", "SIG_HASHTYPE", "SIG_DER", "MINIMALDATA",
    "SIG_PUSHONLY", "SIG_HIGH_S", "SIG_NULLDUMMY", "PUBKEYTYPE", "CLEANSTACK", "MINIMALIF", "SIG_NULLFAIL",
    "DISCOURAGE_UPGRADABLE_NOPS", "DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM", "DISCOURAGE_UPGRADABLE_TAPROOT_VERSION",
    "DISCOURAGE_OP_SUCCESS", "DISCOURAGE_UPGRADABLE_PUBKEYTYPE", "WITNESS_PROGRAM_WRONG_LENGTH",
    "WITNESS_PROGRAM_WITNESS_EMPTY", "WITNESS_PROGRAM_MISMATCH", "WITNESS_MALLEATED", "WITNESS_MALLEATED_P2SH",
    "WITNESS_UNEXPECTED", "WITNESS_PUBKEYTYPE", "SCHNORR_SIG_SIZE", "SCHNORR_SIG_HASHTYPE", "SCHNORR_SIG",
    "TAPROOT_WRONG_CONTROL_SIZE", "TAPSCRIPT_VALIDATION_WEIGHT", "TAPSCRIPT_CHECKMULTISIG", "TAPSCRIPT_MINIMALIF",
    "TAPSCRIPT_EMPTY_PUBKEY", "OP_CODESEPARATOR", "SIG_FINDANDDELETE",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigVersion { Base, WitnessV0, Tapscript }

/// State right before an opcode runs.
#[derive(Debug, Clone)]
pub struct Step {
    /// Index of the opcode in the script, counting opcodes (not bytes).
    pub pos: usize,
    /// False if skipped by a conditional branch.
    pub exec: bool,
    pub stack: Vec<Vec<u8>>,
    pub altstack: Vec<Vec<u8>>,
}

/// One script evaluation. A spend has several: scriptSig, scriptPubKey, then the redeem/witness script.
#[derive(Debug, Clone)]
pub struct Eval {
    pub script: ScriptBuf,
    pub version: SigVersion,
    pub steps: Vec<Step>,
    pub final_stack: Vec<Vec<u8>>,
    /// Index into [`ERRORS`].
    pub error: usize,
}

#[derive(Debug, Clone)]
pub struct Verdict {
    /// `None` if the spend is valid, else a name from [`ERRORS`].
    pub error: Option<&'static str>,
    /// The reason was worked out by Satkiln because the tracer could not report it.
    pub inferred: bool,
    pub evals: Vec<Eval>,
}

impl Verdict {
    pub fn is_ok(&self) -> bool { self.error.is_none() }

    /// The evaluation worth showing: the redeem, witness or leaf script if one ran.
    pub fn main_eval(&self) -> Option<&Eval> { self.evals.last() }
}

// The kernel has one global trace callback, so traced verification is serialized.
// ponytail: global lock; ~30us per spend, use processes if that ever matters.
static TRACER: Mutex<()> = Mutex::new(());

/// Verify input `index` of `tx`. `prevouts` are the spent outputs of all inputs, in order.
///
/// Panics if `prevouts` does not have one entry per input.
pub fn verify(tx: &Transaction, index: usize, prevouts: &[TxOut], flags: u32) -> Verdict {
    assert_eq!(tx.input.len(), prevouts.len(), "one prevout per input");
    let _guard = TRACER.lock().unwrap_or_else(|e| e.into_inner());

    let kspk = |o: &TxOut| kernel::ScriptPubkey::try_from(o.script_pubkey.as_bytes()).expect("any bytes are a script");
    let sats = |o: &TxOut| o.value.to_sat() as i64;
    let ktx = kernel::Transaction::new(&serialize(tx)).expect("serialized by rust-bitcoin");
    let outs: Vec<_> = prevouts.iter().map(|o| kernel::TxOut::new(&kspk(o), sats(o))).collect();
    let data = kernel::PrecomputedTransactionData::new(&ktx, &outs).expect("one prevout per input");

    let evals: Arc<Mutex<Vec<Eval>>> = Default::default();
    let sink = evals.clone();
    let tracer = kernel::ScriptTracer::new(move |f: kernel::ScriptTraceFrameRef<'_>| {
        let mut evals = sink.lock().unwrap();
        match f.kind() {
            kernel::ScriptTraceFrameKind::Begin => evals.push(Eval {
                script: f.script().unwrap_or_default().into(),
                version: match f.sig_version() {
                    kernel::SigVersion::Base => SigVersion::Base,
                    kernel::SigVersion::WitnessV0 => SigVersion::WitnessV0,
                    kernel::SigVersion::Taproot | kernel::SigVersion::Tapscript => SigVersion::Tapscript,
                },
                steps: vec![],
                final_stack: vec![],
                error: 0,
            }),
            kernel::ScriptTraceFrameKind::Step => {
                let step = Step {
                    pos: f.opcode_pos() as usize,
                    exec: f.exec(),
                    stack: f.stack().to_vec().unwrap_or_default(),
                    altstack: f.altstack().to_vec().unwrap_or_default(),
                };
                evals.last_mut().expect("step after begin").steps.push(step);
            }
            kernel::ScriptTraceFrameKind::End => {
                let eval = evals.last_mut().expect("end after begin");
                eval.final_stack = f.stack().to_vec().unwrap_or_default();
                eval.error = f.script_error().max(0) as usize;
            }
        }
    })
    .expect("the lock guarantees a single tracer");
    let valid = kernel::verify(&kspk(&prevouts[index]), Some(sats(&prevouts[index])), &ktx, index, Some(flags), &data);
    drop(tracer);

    let evals = std::mem::take(&mut *evals.lock().unwrap());
    if valid.is_ok() {
        return Verdict { error: None, inferred: false, evals };
    }
    let traced = evals.last().map_or(0, |e| e.error);
    if traced != 0 {
        return Verdict { error: Some(ERRORS.get(traced).unwrap_or(&"UNKNOWN_ERROR")), inferred: false, evals };
    }
    let error = infer(tx, index, &prevouts[index].script_pubkey, flags, &evals);
    Verdict { error: Some(error), inferred: true, evals }
}

/// Name the check that failed outside script execution, following the order of `VerifyScript` in
/// src/script/interpreter.cpp. Core already said the spend is invalid; this never decides validity.
fn infer(tx: &Transaction, index: usize, spk: &Script, flags: u32, evals: &[Eval]) -> &'static str {
    let truthy = |stack: &[Vec<u8>]| stack.last().is_some_and(|v| cast_to_bool(v));
    let input = &tx.input[index];
    let last = evals.last();

    if let Some(e) = last.filter(|e| e.version != SigVersion::Base) {
        return if e.final_stack.len() != 1 { "CLEANSTACK" } else { "EVAL_FALSE" };
    }
    // evals: [0] scriptSig, [1] scriptPubKey, [2] P2SH redeem script
    if evals.len() < 2 || !truthy(&evals[1].final_stack) {
        return "EVAL_FALSE";
    }
    let witness_on = flags & flags::WITNESS != 0;
    if witness_on && spk.is_witness_program() {
        if !input.script_sig.is_empty() {
            return "WITNESS_MALLEATED";
        }
        return infer_program(tx, index, spk, flags, false);
    }
    if flags & flags::P2SH != 0 && spk.is_p2sh() {
        if !input.script_sig.is_push_only() {
            return "SIG_PUSHONLY";
        }
        let Some(redeem) = evals.get(2) else { return "EVAL_FALSE" };
        if !truthy(&redeem.final_stack) {
            return "EVAL_FALSE";
        }
        if witness_on && redeem.script.is_witness_program() {
            let mut push = vec![redeem.script.len() as u8]; // a witness program is at most 42 bytes
            push.extend_from_slice(redeem.script.as_bytes());
            if input.script_sig.as_bytes() != push {
                return "WITNESS_MALLEATED_P2SH";
            }
            return infer_program(tx, index, &redeem.script, flags, true);
        }
    }
    if witness_on && !input.witness.is_empty() {
        return "WITNESS_UNEXPECTED";
    }
    "UNKNOWN_ERROR"
}

/// Same for `VerifyWitnessProgram` and the checks before a witness script starts.
fn infer_program(tx: &Transaction, index: usize, program: &Script, flags: u32, p2sh: bool) -> &'static str {
    let mut stack: Vec<&[u8]> = tx.input[index].witness.iter().collect();
    let (version, program) = (program.as_bytes()[0], &program.as_bytes()[2..]);
    let oversized = |stack: &[&[u8]]| stack.iter().any(|i| i.len() > 520);
    match (version, program.len()) {
        (0, 32) => match stack.pop() {
            None => "WITNESS_PROGRAM_WITNESS_EMPTY",
            Some(script) if sha256::Hash::hash(script).as_byte_array() != program => "WITNESS_PROGRAM_MISMATCH",
            _ if oversized(&stack) => "PUSH_SIZE",
            _ => "UNKNOWN_ERROR",
        },
        (0, 20) if stack.len() != 2 => "WITNESS_PROGRAM_MISMATCH",
        (0, 20) => "PUSH_SIZE",
        (0, _) => "WITNESS_PROGRAM_WRONG_LENGTH",
        (0x51, 32) if !p2sh && flags & flags::TAPROOT != 0 => {
            if stack.is_empty() {
                return "WITNESS_PROGRAM_WITNESS_EMPTY";
            }
            if stack.len() >= 2 && stack.last().is_some_and(|a| a.first() == Some(&0x50)) {
                stack.pop(); // annex
            }
            if stack.len() == 1 {
                return match (stack[0].len(), stack[0].last()) {
                    (64, _) => "SCHNORR_SIG",
                    (65, Some(0x01 | 0x02 | 0x81 | 0x82)) => "SCHNORR_SIG",
                    (65, Some(0x03 | 0x83)) if index < tx.output.len() => "SCHNORR_SIG",
                    (65, _) => "SCHNORR_SIG_HASHTYPE",
                    _ => "SCHNORR_SIG_SIZE",
                };
            }
            let (control, script) = (stack.pop().unwrap_or_default(), stack.pop().unwrap_or_default());
            let Ok(cb) = ControlBlock::decode(control) else {
                let len = control.len();
                let size_ok = (33..=33 + 32 * 128).contains(&len) && (len - 33) % 32 == 0;
                return if size_ok { "WITNESS_PROGRAM_MISMATCH" } else { "TAPROOT_WRONG_CONTROL_SIZE" };
            };
            let script = Script::from_bytes(script);
            let committed = XOnlyPublicKey::from_slice(program)
                .is_ok_and(|key| cb.verify_taproot_commitment(&Secp256k1::verification_only(), key, script));
            if !committed {
                "WITNESS_PROGRAM_MISMATCH"
            } else if script.instructions().any(|i| i.is_err()) {
                "BAD_OPCODE"
            } else if stack.len() > 1000 {
                "STACK_SIZE"
            } else {
                "PUSH_SIZE"
            }
        }
        _ => "UNKNOWN_ERROR",
    }
}

/// `CastToBool`: false is empty, all zeros, or negative zero.
fn cast_to_bool(v: &[u8]) -> bool {
    match v.split_last() {
        None => false,
        Some((last, rest)) => rest.iter().any(|b| *b != 0) || (*last != 0 && *last != 0x80),
    }
}
