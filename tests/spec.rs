//! The test runner must notice when a lock is broken: a test tool that passes everything is worse than none.
use bitcoin::Amount;
use satkiln::spec::{run, Spec};

const VAULT: &str = include_str!("../examples/vault.kiln.toml");
const MULTISIG: &str = include_str!("../examples/multisig.kiln.toml");
const HTLC: &str = include_str!("../examples/htlc.kiln.toml");
const RAW: &str = include_str!("../examples/raw-script.kiln.toml");

/// Names of the spends that do not give the expected result.
fn failures(text: &str) -> Vec<String> {
    let spec: Spec = text.parse().unwrap_or_else(|e| panic!("{e}\n{text}"));
    let lock = spec.lock().unwrap();
    let bad = |s: &&satkiln::spec::Spend| {
        run(&lock, s, Amount::from_sat(spec.amount)).map_or(true, |o| o.result() != s.expect)
    };
    spec.spend.iter().filter(bad).map(|s| s.name.clone()).collect()
}

/// Break only the lock line, not the spends.
fn break_lock(text: &str, from: &str, to: &str) -> String {
    let (lock, spends) = text.split_once("[[spend]]").unwrap();
    assert!(lock.contains(from), "{from}");
    format!("{}[[spend]]{}", lock.replace(from, to), spends.replace(from, to))
}

#[test]
fn examples_pass() {
    for text in [VAULT, MULTISIG, HTLC, RAW] {
        assert_eq!(failures(text), [""; 0]);
    }
}

#[test]
fn broken_locks_are_noticed() {
    for (text, from, to) in [
        (VAULT, "older(144)", "older(143)"),
        (VAULT, "older(144)", "older(145)"),
        (VAULT, "tr(@nums", "tr(@cold"),
        (MULTISIG, "multi(2", "multi(1"),
        (MULTISIG, "multi(2", "multi(3"),
        (HTLC, "after(1200000)", "after(1199999)"),
        (HTLC, "after(1200000)", "after(800001)"),
        (RAW, "EQUAL", "DROP"),
        (RAW, "@sha256:secret EQUAL", "DROP 1"),
    ] {
        assert!(!failures(&break_lock(text, from, to)).is_empty(), "{from} -> {to} went unnoticed");
    }
}

#[test]
fn every_expectation_matters() {
    for text in [VAULT, MULTISIG, HTLC, RAW] {
        let count = text.matches("expect = ").count();
        for i in 0..count {
            let mut seen = 0;
            let flipped: Vec<String> = text.lines().map(|l| {
                let Some(v) = l.strip_prefix("expect = ") else { return l.to_string() };
                seen += 1;
                if seen - 1 != i { return l.to_string() }
                format!("expect = {}", if v == "\"ok\"" { "\"EVAL_FALSE\"" } else { "\"ok\"" })
            }).collect();
            assert_eq!(failures(&flipped.join("\n")).len(), 1, "expectation {i}");
        }
    }
}

#[test]
fn output_types() {
    let spend = "[[spend]]\nname='x'\nsign=['a','b']\nexpect='ok'\n[[spend]]\nname='y'\nsign=['a']\nforge=['b']\nexpect='REASON'";
    for (desc, reason) in [
        ("sh(multi(2,@a,@b))", "EVAL_FALSE"),
        ("sh(wsh(multi(2,@a,@b)))", "EVAL_FALSE"),
        ("wsh(sortedmulti(2,@a,@b))", "EVAL_FALSE"),
        ("wsh(and_v(v:pk(@a),pk(@b)))", "EVAL_FALSE"),
        ("wsh(and_v(v:pk(@b),pk(@a)))", "CHECKSIGVERIFY"),
        ("tr(@nums,multi_a(2,@a,@b))", "SCHNORR_SIG"),
        ("tr(@nums,{pk(@c),{pk(@d),and_v(v:pk(@a),pk(@b))}})", "SCHNORR_SIG"),
    ] {
        // `@c` and `@d` are in the script but nobody signs for them.
        let text = format!("descriptor='{desc}'\n{}", spend.replace("REASON", reason));
        assert_eq!(failures(&text), [""; 0], "{desc}");
    }
    for desc in ["pkh(@a)", "wpkh(@a)", "sh(wpkh(@a))", "tr(@a)"] {
        let reason = if desc == "tr(@a)" { "SCHNORR_SIG" } else { "EVAL_FALSE" };
        let text = format!(
            "descriptor='{desc}'\n[[spend]]\nname='x'\nsign=['a']\nexpect='ok'\n[[spend]]\nname='y'\nforge=['a']\nexpect='{reason}'"
        );
        assert_eq!(failures(&text), [""; 0], "{desc}");
    }
    for wrap in ["bare", "sh", "wsh", "sh-wsh", "tr"] {
        let text = format!(
            "script='2DUP EQUAL NOT VERIFY DROP @a CHECKSIG'\nwrap='{wrap}'\n\
             [[spend]]\nname='x'\nwitness=['<sig:a>','<02>']\nexpect='ok'\n\
             [[spend]]\nname='y'\nwitness=['<sig:a>','<sig:a>']\nexpect='VERIFY'\n\
             [[spend]]\nname='z'\nwitness=['<sig:a>']\nexpect='INVALID_STACK_OPERATION'"
        );
        assert_eq!(failures(&text), [""; 0], "{wrap}");
    }
}

#[test]
fn mistakes_are_errors_not_passes() {
    let case = |head: &str, body: &str| format!("{head}\n[[spend]]\nname='x'\n{body}").parse::<Spec>().unwrap_err();
    let d = "descriptor='wsh(pk(@a))'";
    assert!(case(d, "sign=['b']\nexpect='ok'").contains("key `b` is not in the script"));
    assert!(case(d, "sign=['a']\nexpect='fail'").contains("must name its reason"));
    assert!(case(d, "sign=['a']\nexpect='ok'\nsequnce=1").contains("unknown field"));
    assert!(case(d, "witness=['<sig:a>']\nsign=['a']\nexpect='ok'").contains("exact"));
    assert!(case(d, "preimages=['s']\nexpect='ok'").contains("no hash of `s`"));
    assert!(case("descriptor='wsh(pk(a))'", "expect='ok'").contains("write @a"));
    assert!(case("script='1'", "witness=[]\nexpect='ok'").contains("needs `wrap`"));
    assert!(case("descriptor='tr(@nums,pk(@a))'", "leaf='pk(@b)'\nexpect='ok'").contains("no leaf"));
    assert!("descriptor='wsh(pk(@a))'".parse::<Spec>().unwrap_err().contains("nothing would be tested"));
    // Without the key there is no witness: that must not count as "Bitcoin rejects it".
    let spec: Spec = "descriptor='wsh(pk(@a))'\n[[spend]]\nname='x'\nexpect='EVAL_FALSE'".parse().unwrap();
    let e = run(&spec.lock().unwrap(), &spec.spend[0], Amount::ONE_BTC).err().unwrap();
    assert!(e.contains("add it to `forge`"), "{e}");
}

#[test]
fn unsafe_locks_can_still_be_tested() {
    let text = "descriptor='wsh(or_i(pk(@a),sha256(@s)))'\n[[spend]]\nname='x'\nsign=['a']\nexpect='ok'\n\
                [[spend]]\nname='anyone with the preimage'\npreimages=['s']\nexpect='ok'";
    assert_eq!(failures(text), [""; 0]);
    assert!(text.parse::<Spec>().unwrap().lock().unwrap().warnings[0].contains("signature"));
    let tr = "descriptor='tr(@a,sha256(@s))'\n[[spend]]\nname='anyone with the preimage'\npreimages=['s']\nexpect='ok'";
    assert_eq!(failures(tr), [""; 0]);
    assert!(tr.parse::<Spec>().unwrap().lock().unwrap().warnings[0].contains("signature"));
    // Every problem is listed: here a branch without a signature hides one that can never be spent.
    let two = "descriptor='wsh(or_i(sha256(@s),and_v(v:pk(@a),and_v(v:older(9),older(4194305)))))'\n\
               [[spend]]\nname='x'\npreimages=['s']\nexpect='ok'";
    let warnings = two.parse::<Spec>().unwrap().lock().unwrap().warnings;
    assert!(warnings.len() >= 2 && warnings.iter().any(|w| w.contains("lock")), "{warnings:?}");
}

/// A test for a failure must not pass because the tool took a worse way than the honest one.
#[test]
fn what_works_honestly_is_tried_first() {
    let result = |text: &str| -> String {
        let spec: Spec = text.parse().unwrap();
        run(&spec.lock().unwrap(), &spec.spend[0], Amount::ONE_BTC).unwrap().result().into()
    };
    let spend = |lock: &str, rest: &str| format!("descriptor='{lock}'\n[[spend]]\nname='x'\nexpect='ok'\n{rest}");
    assert_eq!(result(&spend("tr(@cold,pk(@hot))", "sign=['hot']\nforge=['cold']")), "ok");
    assert_eq!(result(&spend("tr(@cold,pk(@hot))", "forge=['cold']")), "SCHNORR_SIG");
    let two = "tr(@nums,{and_v(v:pk(@a),after(100)),and_v(v:pk(@a),pk(@b))})";
    // A final sequence turns nLockTime off, so only the second leaf works.
    assert_eq!(result(&spend(two, "sign=['a','b']\nlocktime=100\nsequence=0xffffffff")), "ok");
    assert_eq!(result(&spend(two, "sign=['a']\nlocktime=100\nsequence=0xffffffff")), "UNSATISFIED_LOCKTIME");
    assert_eq!(result(&spend(two, "sign=['a']\nlocktime=100")), "ok");
}

#[test]
fn names_and_real_hashes_correspond() {
    let key = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    let real = |hashes: &str, table: &str| -> String {
        let text = format!("descriptor='wsh(and_v(v:pk(@a),{hashes}))'\n[keys.signet]\na='{key}'\n{table}\n[[spend]]\nname='x'\n\
                            sign=['a']\npreimages=['s','t']\nexpect='ok'");
        let text = if hashes.contains("@t") { text } else { text.replace(",'t'", "") };
        text.parse::<Spec>().unwrap().lock_for(bitcoin::Network::Signet).err().unwrap_or_default()
    };
    let (x, y) = ("11".repeat(32), "22".repeat(32));
    assert!(real("and_v(v:sha256(@s),hash256(@s))", &format!("s='{x}'")).contains("two kinds of hashes"));
    assert!(real("and_v(v:ripemd160(@s),hash160(@s))", &format!("s='{}'", "11".repeat(20))).contains("two kinds of hashes"));
    assert!(real("and_v(v:sha256(@s),sha256(@t))", &format!("s='{x}'\nt='{x}'")).contains("the same hash"));
    assert_eq!(real("and_v(v:sha256(@s),sha256(@t))", &format!("s='{x}'\nt='{y}'")), "");
}

/// Whatever is in a file, the answer is a result or an error, never a crash.
#[test]
fn odd_files_do_not_crash() {
    for (text, reason) in [
        ("script='-9223372036854775808 DROP 1'", "too large"), ("script='CODESEPARATOR @a CHECKSIG'", "CODESEPARATOR"),
    ] {
        let e = format!("{text}\nwrap='wsh'\n[[spend]]\nname='x'\nwitness=[]\nexpect='ok'").parse::<Spec>().unwrap_err();
        assert!(e.contains(reason), "{e}");
    }
    let examples = [VAULT, HTLC, include_str!("../examples/multisig.kiln.toml"), include_str!("../examples/raw-script.kiln.toml")];
    let pieces = ["@", "(", ")", ",", "'", "\"", "0", "-1", "4294967295", "99999999999", "<>", "<sig:", "1", "IF", "older(", "[", "]", "=", "\n", "é", "v:", "@nums"];
    let mut state = 1u64;
    let mut random = |n: usize| {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (state >> 33) as usize % n
    };
    let rounds = std::env::var("KILN_ROUNDS").ok().and_then(|n| n.parse().ok()).unwrap_or(300);
    let mut parsed = 0;
    for _ in 0..rounds {
        let mut text: Vec<char> = examples[random(4)].chars().collect();
        for _ in 0..1 + random(3) {
            let (at, len) = (random(text.len()), random(6));
            let end = (at + len).min(text.len());
            text.splice(at..end, pieces[random(pieces.len())].chars());
        }
        let text: String = text.into_iter().collect();
        let Ok(spec) = text.parse::<Spec>() else { continue };
        parsed += 1;
        let lock = spec.lock().unwrap();
        for spend in &spec.spend {
            if let Ok(outcome) = run(&lock, spend, Amount::from_sat(spec.amount)) {
                outcome.trace();
            }
        }
        for never in &spec.never {
            let _ = satkiln::search::never(&spec, &lock, never, 50);
        }
        let _ = satkiln::send::self_test(&spec, bitcoin::Network::Signet);
    }
    assert!(parsed > rounds / 50, "only {parsed} files got past the parser");
}
