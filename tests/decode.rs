use satkiln::decode::decode;

fn shows(text: &str, parts: &[&str]) {
    let out = decode(text).unwrap();
    for part in parts {
        assert!(out.contains(part), "no `{part}` in:\n{out}");
    }
}

#[test]
fn explains_every_kind_of_input() {
    shows("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", &["p2wpkh, mainnet", "0 <751e76e8199196d454941c45d1b3a323f1433bd6>"]);
    shows("tr(@nums,{pk(@cold),and_v(v:pk(@hot),older(144))})", &["test keys", "bcrt1p", "144 CHECKSEQUENCEVERIFY", "leaf"]);
    let test_keys = decode("wpkh(@cold)").unwrap();
    assert!(!test_keys.contains("bc1q") && !test_keys.contains("tb1q"), "anyone can take coins sent there: {test_keys}");
    shows("wsh(older(144))", &["does not consider this safe", "to spend"]);
    shows("tr(@nums,older(144))", &["does not consider this safe", "144 CHECKSEQUENCEVERIFY"]);
    let key = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    shows(&format!("21{key}ad029000b2"), &["CHECKSIGVERIFY 144 CHECKSEQUENCEVERIFY", "miniscript  and_v(v:pk("]);
    let vectors: serde_json::Value = serde_json::from_str(include_str!("data/bip341_wallet_vectors.json")).unwrap();
    let tx = vectors["keyPathSpending"][0]["auxiliary"]["fullySignedTx"].as_str().unwrap();
    shows(tx, &["transaction ", "witness   <", "locktime"]);
    assert!(decode("hello").is_err());
    shows(&"ab".repeat(32), &["satkiln tx"]);
}

#[test]
fn finds_the_script_in_a_witness() {
    use bitcoin::{script::PushBytesBuf, Amount, Network, ScriptBuf, Transaction, TxIn, TxOut, Witness};
    let script = ScriptBuf::from_hex("93559c").unwrap(); // ADD 5 NUMEQUAL
    let inner = script.to_p2wsh();
    let nested = ScriptBuf::builder().push_slice(PushBytesBuf::try_from(inner.to_bytes()).unwrap()).into_script();
    let taproot = ScriptBuf::from_hex(&format!("5120{}", "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")).unwrap();
    let (s, control, annex) = (script.as_bytes(), &[0xc0; 33][..], &[0x50, 1][..]);
    for (spk, script_sig, items, found) in [
        (inner.clone(), ScriptBuf::new(), vec![&[2][..], s], true),
        (inner.to_p2sh(), nested, vec![&[2], s], true),
        (script.to_p2sh(), ScriptBuf::new(), vec![&[2], s], false),
        (taproot.clone(), ScriptBuf::new(), vec![&[2], s, control], true),
        (taproot.clone(), ScriptBuf::new(), vec![&[2], s, control, annex], true),
        (taproot.clone(), ScriptBuf::new(), vec![s], false),
        (taproot, ScriptBuf::new(), vec![s, annex], false),
        (ScriptBuf::from_hex(&format!("0014{}", "11".repeat(20))).unwrap(), ScriptBuf::new(), vec![&[2], s], false),
    ] {
        let tx = Transaction {
            version: bitcoin::transaction::Version::TWO, lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![TxIn { previous_output: format!("{}:0", "ab".repeat(32)).parse().unwrap(), script_sig, witness: Witness::from_slice(&items), ..Default::default() }],
            output: vec![TxOut { value: Amount::from_sat(700), script_pubkey: spk.clone() }],
        };
        let prevouts = vec![Some(TxOut { value: Amount::from_sat(1000), script_pubkey: spk })];
        let mut all = satkiln::backend::Found { tx, prevouts, block: None };
        let text = satkiln::decode::explain_found(&all, Network::Regtest);
        assert_eq!(text.contains("script    ADD 5 NUMEQUAL"), found, "{text}");
        assert_eq!(text.matches("script    ").count(), usize::from(found), "{text}");
        all.prevouts = vec![None];
        assert!(satkiln::decode::explain_found(&all, Network::Regtest).contains("fee         unknown"));
    }
}
