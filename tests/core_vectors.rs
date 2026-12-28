//! Satkiln's verdicts and failure reasons against Bitcoin Core's own test vectors.
use bitcoin::{
    absolute, consensus::encode::deserialize_hex, script::Builder, taproot::{LeafVersion, TaprootBuilder}, transaction,
    Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness,
};
use satkiln::{asm::{from_hex, op_code}, engine::{flags, verify}, spec::{secp, NUMS}};
use serde_json::Value;

/// `ParseScript` of Core's test framework: unlike Satkiln's assembly, `0x..` is raw script bytes.
fn core_asm(text: &str) -> ScriptBuf {
    let mut out = vec![];
    for token in text.split_whitespace() {
        if let Some(hex) = token.strip_prefix("0x") {
            out.extend(from_hex(hex).unwrap());
        } else if let Some(s) = token.strip_prefix('\'').and_then(|t| t.strip_suffix('\'')) {
            let push = bitcoin::script::PushBytesBuf::try_from(s.as_bytes().to_vec()).unwrap();
            out.extend(Builder::new().push_slice(push).into_script().to_bytes());
        } else if let Ok(n) = token.parse::<i64>() {
            out.extend(Builder::new().push_int(n).into_script().to_bytes());
        } else {
            out.push(op_code(token).unwrap_or_else(|| panic!("opcode {token}")));
        }
    }
    out.into()
}

fn flag(name: &str) -> Option<u32> {
    Some(match name {
        "" | "NONE" => flags::NONE,
        "P2SH" => flags::P2SH,
        "DERSIG" => flags::DERSIG,
        "NULLDUMMY" => flags::NULLDUMMY,
        "CHECKLOCKTIMEVERIFY" => flags::CLTV,
        "CHECKSEQUENCEVERIFY" => flags::CSV,
        "WITNESS" => flags::WITNESS,
        "TAPROOT" => flags::TAPROOT,
        _ => return None, // policy flag
    })
}

#[test]
fn script_tests_json() {
    let all: Vec<Vec<Value>> = serde_json::from_str(include_str!("data/script_tests.json")).unwrap();
    let (mut ran, mut inferred, mut wrong) = (0, 0, vec![]);
    for row in all.iter().filter(|r| r.len() > 1) {
        let (wit, row) = match &row[0] {
            Value::Array(w) => (w.as_slice(), &row[1..]),
            _ => (&[][..], &row[..]),
        };
        let text = |i: usize| row[i].as_str().unwrap();
        let Some(flags) = text(2).split(',').map(flag).collect::<Option<Vec<_>>>() else { continue };
        let flags = flags.into_iter().fold(0, |a, b| a | b);

        let (items, value) = match wit.split_last() {
            Some((v, items)) => (items, Amount::from_btc(v.as_f64().unwrap()).unwrap()),
            None => (wit, Amount::ZERO),
        };
        let leaf = items.iter().find_map(|i| i.as_str().unwrap().strip_prefix("#SCRIPT#")).map(core_asm);
        let tree = leaf.clone().map(|s| {
            TaprootBuilder::new().add_leaf(0, s).unwrap().finalize(secp(), NUMS.parse().unwrap()).unwrap()
        });
        let witness: Vec<Vec<u8>> = items.iter().map(|i| match i.as_str().unwrap() {
            "#CONTROLBLOCK#" => {
                let key = (leaf.clone().unwrap(), LeafVersion::TapScript);
                tree.as_ref().unwrap().control_block(&key).unwrap().serialize()
            }
            s if s.starts_with("#SCRIPT#") => leaf.clone().unwrap().to_bytes(),
            s => from_hex(s).unwrap(),
        }).collect();
        let spk = match &tree {
            Some(t) => ScriptBuf::new_p2tr_tweaked(t.output_key()),
            None => core_asm(text(1)),
        };

        let credit = Transaction {
            version: transaction::Version::ONE, lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::null(), script_sig: Builder::new().push_int(0).push_int(0).into_script(),
                sequence: Sequence::MAX, witness: Witness::new(),
            }],
            output: vec![TxOut { value, script_pubkey: spk }],
        };
        let tx = Transaction {
            version: transaction::Version::ONE, lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(credit.compute_txid(), 0), script_sig: core_asm(text(0)),
                sequence: Sequence::MAX, witness: Witness::from_slice(&witness),
            }],
            output: vec![TxOut { value, script_pubkey: ScriptBuf::new() }],
        };
        let verdict = verify(&tx, 0, &credit.output, flags);
        ran += 1;
        inferred += verdict.inferred as u32;
        if verdict.error.unwrap_or("OK") != text(3) {
            wrong.push(format!("got {:?}: {}", verdict.error, serde_json::to_string(row).unwrap()));
        }
    }
    println!("{ran} vectors, {inferred} with an inferred reason");
    assert!(wrong.is_empty(), "{} wrong:\n{}", wrong.len(), wrong.join("\n"));
    assert_eq!(ran, 248, "vectors that only use consensus flags");
}

#[test]
fn bip341_key_path_vectors() {
    let all: Value = serde_json::from_str(include_str!("data/bip341_wallet_vectors.json")).unwrap();
    let case = &all["keyPathSpending"][0];
    let tx: Transaction = deserialize_hex(case["auxiliary"]["fullySignedTx"].as_str().unwrap()).unwrap();
    let prevouts: Vec<TxOut> = case["given"]["utxosSpent"].as_array().unwrap().iter().map(|u| TxOut {
        value: Amount::from_sat(u["amountSats"].as_u64().unwrap()),
        script_pubkey: from_hex(u["scriptPubKey"].as_str().unwrap()).unwrap().into(),
    }).collect();
    assert_eq!(tx.input.len(), 9);
    for i in 0..tx.input.len() {
        assert_eq!(verify(&tx, i, &prevouts, flags::ALL).error, None, "input {i}");
        // Any other amount for a spent output must break every Taproot signature that commits to it.
        let mut other = prevouts.clone();
        other[i].value += Amount::ONE_SAT;
        if prevouts[i].script_pubkey.is_p2tr() {
            let v = verify(&tx, i, &other, flags::ALL);
            assert_eq!((v.error, v.inferred), (Some("SCHNORR_SIG"), true), "input {i}");
        }
    }
}
