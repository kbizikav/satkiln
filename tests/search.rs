use bitcoin::Amount;
use miniscript::{policy::{semantic::Policy, Liftable}, DefiniteDescriptorKey, ToPublicKey};
use satkiln::{search::{ingredients, never, to_toml}, spec::{run, test_key, Never, Spec, Wrap}};

const LIMIT: usize = 100_000;

/// (what is wrong, broken lock, fixed lock, property that must hold)
const BUGS: [(&str, &str, &str, &str); 13] = [
    ("signature check forgotten",
     "script = '@sha256:s EQUALVERIFY'\nwrap = 'wsh'", "script = 'SHA256 @sha256:s EQUALVERIFY @a CHECKSIG'\nwrap = 'wsh'",
     "preimages = ['s']"),
    ("result of the signature check dropped",
     "script = '@a CHECKSIG DROP 1'\nwrap = 'tr'", "script = '@a CHECKSIG'\nwrap = 'tr'", ""),
    ("key taken from the witness", "script = 'CHECKSIG'\nwrap = 'wsh'", "script = '@a CHECKSIG'\nwrap = 'wsh'", ""),
    ("preimage not compared",
     "script = 'SIZE 32 EQUALVERIFY SHA256 DROP @a CHECKSIG'\nwrap = 'wsh'",
     "script = 'SIZE 32 EQUALVERIFY SHA256 @sha256:s EQUALVERIFY @a CHECKSIG'\nwrap = 'wsh'", "keys = ['a']"),
    ("threshold satisfied by zero",
     "script = '@a CHECKSIG @b CHECKSIGADD 2 LESSTHANOREQUAL'\nwrap = 'tr'",
     "script = '@a CHECKSIG @b CHECKSIGADD 2 EQUAL'\nwrap = 'tr'", ""),
    ("only the number of items matters",
     "script = 'DEPTH 2 EQUALVERIFY 2DROP 1'\nwrap = 'bare'", "script = '@a CHECKSIG'\nwrap = 'bare'", ""),
    ("timelock only on the other branch",
     "script = 'IF 144 CSV DROP @a CHECKSIG ELSE @a CHECKSIG ENDIF'\nwrap = 'sh'",
     "script = 'IF 144 CSV DROP @a CHECKSIG ELSE @b CHECKSIG ENDIF'\nwrap = 'sh'", "keys = ['a']\nbefore = ['older(144)']"),
    ("timelock forgotten", "descriptor = 'tr(@nums,{pk(@b),pk(@a)})'",
     "descriptor = 'tr(@nums,{pk(@b),and_v(v:pk(@a),older(144))})'", "keys = ['a']\nbefore = ['older(144)']"),
    ("timelock too short", "descriptor = 'wsh(and_v(v:pk(@a),older(14)))'",
     "descriptor = 'wsh(and_v(v:pk(@a),older(144)))'", "keys = ['a']\nbefore = ['older(144)']"),
    ("height where a time was meant", "descriptor = 'wsh(and_v(v:pk(@a),after(499999999)))'",
     "descriptor = 'wsh(and_v(v:pk(@a),after(1900000000)))'", "keys = ['a']\nbefore = ['after(1900000000)']"),
    ("key path left open", "descriptor = 'tr(@a,and_v(v:pk(@a),pk(@b)))'",
     "descriptor = 'tr(@nums,and_v(v:pk(@a),pk(@b)))'", "keys = ['a']"),
    ("magic number", "script = 'DUP -1 EQUAL IF DROP 1 ELSE @a CHECKSIG ENDIF'\nwrap = 'wsh'", "script = '@a CHECKSIG'\nwrap = 'wsh'", ""),
    ("threshold too low", "descriptor = 'wsh(multi(1,@a,@b,@c))'", "descriptor = 'wsh(multi(2,@a,@b,@c))'", "keys = ['b']"),
];

fn spec_only(text: &str) -> Spec { toml::from_str(text).unwrap() }

#[test]
fn planted_bugs_are_found() {
    for (bug, broken, fixed, property) in BUGS {
        let find = |lock: &str| {
            let spec = spec_only(&format!("{lock}\n[[never]]\nname = 'x'\n{property}"));
            let found = never(&spec, &spec.lock().unwrap(), &spec.never[0], LIMIT).unwrap();
            (found.is_safe(&spec.lock().unwrap()), found.finished, found.attack.map(|(s, _)| s))
        };
        let (safe, finished, attack) = find(fixed);
        assert!(safe && finished, "{bug}: attack on the fixed lock:\n{}", to_toml(&attack.unwrap()));
        let (safe, _, attack) = find(broken);
        assert!(!safe, "{bug}: not found");
        // The printed attack must reproduce when it is pasted into the file.
        let pasted: Spec = format!("{broken}\n{}", to_toml(&attack.unwrap())).parse().unwrap();
        let outcome = run(&pasted.lock().unwrap(), &pasted.spend[0], Amount::from_sat(pasted.amount)).unwrap();
        assert_eq!(outcome.result(), "ok", "{bug}: the attack does not reproduce");
    }
}

#[test]
fn unneeded_parts_of_a_spend_are_found() {
    let not_needed = |text: &str| -> Vec<String> {
        let spec: Spec = text.parse().unwrap();
        let lock = spec.lock().unwrap();
        assert_eq!(run(&lock, &spec.spend[0], Amount::from_sat(spec.amount)).unwrap().result(), "ok", "{text}");
        let parts = ingredients(&spec, &lock, &spec.spend[0], LIMIT).unwrap();
        parts.into_iter().filter(|(_, found)| !found.is_safe(&lock)).map(|(what, _)| what).collect()
    };
    let spend = |lock: &str, rest: &str| format!("{lock}\n[[spend]]\nname='x'\nexpect='ok'\n{rest}");
    let raw = |script: &str, rest: &str| spend(&format!("script='{script}'\nwrap='tr'"), rest);
    let none: [&str; 0] = [];

    let two = "witness=['<sig:b>','<sig:a>']";
    assert_eq!(not_needed(&raw("@a CHECKSIGVERIFY @b CHECKSIG", two)), none);
    assert_eq!(not_needed(&raw("@a CHECKSIGVERIFY @b CHECKSIG DROP 1", two)), ["the signature of `b`"]);
    assert_eq!(not_needed(&raw("SHA256 DROP @a CHECKSIG @sha256:s DROP", "witness=['<sig:a>','<preimage:s>']")), ["the preimage `s`"]);
    // Items that are neither a signature nor a preimage stay available to the attacker.
    let branch = "IF @a CHECKSIG ELSE 77777 EQUAL ENDIF";
    assert_eq!(not_needed(&raw(branch, "witness=['<sig:a>','01']")), ["the signature of `a`"]);
    let timed = |older: u32| spend(&format!("descriptor='wsh(and_v(v:pk(@a),older({older})))'"), "sign=['a']\nsequence=144");
    assert_eq!(not_needed(&timed(144)), none);
    assert_eq!(not_needed(&timed(14)), ["sequence 144"]);
    let dated = |after: u32| spend(&format!("descriptor='wsh(and_v(v:pk(@a),after({after})))'"), "sign=['a']\nlocktime=900");
    assert_eq!(not_needed(&dated(900)), none);
    assert_eq!(not_needed(&dated(90)), ["locktime 900"]);
}

/// The enumeration alone, given only the raw script, must agree with the meaning of the Miniscript.
#[test]
fn enumeration_agrees_with_miniscript() {
    let bodies = [
        "and_v(v:pk(@a),older(144))", "andor(pk(@a),older(9),pk(@b))", "or_d(pk(@a),and_v(v:pkh(@b),after(500)))",
        "and_v(or_c(pk(@a),v:older(9)),pk(@b))", "or_i(and_v(v:pk(@a),hash160(@h)),and_v(v:pk(@b),older(5)))",
        "and_b(pk(@a),s:pk(@b))", "or_b(pk(@a),a:and_n(pk(@b),older(4194310)))", "thresh(2,pk(@a),s:pk(@b),sln:older(7))",
        "and_v(v:hash256(@h),pk(@a))", "and_v(or_c(pk(@b),v:ripemd160(@h)),pk(@a))", "andor(pk(@b),sha256(@h),and_v(v:pkh(@a),after(1200000)))",
    ];
    let (mut possible, mut impossible) = (0, 0);
    for (body, tap) in bodies.iter().flat_map(|b| [(b, false), (b, true)]) {
        let spec = spec_only(&format!("descriptor='{}'", if tap { format!("tr(@nums,{body})") } else { format!("wsh({body})") }));
        let lock = spec.lock().unwrap();
        let script = if tap { &lock.leaves[0].script } else { &lock.script };
        let mut raw = spec.clone();
        raw.descriptor = None;
        raw.script = Some(satkiln::asm::disassemble(script, |b| Some(format!("<{}>", satkiln::asm::to_hex(b)))).join(" "));
        // A bare number would be pushed as a number, which is how the opcodes 1 to 16 look.
        raw.wrap = Some(if tap { Wrap::Tr } else { Wrap::Wsh });
        let raw_lock = raw.lock().unwrap();
        assert_eq!(raw_lock.leaves.first().map(|l| &l.script), lock.leaves.first().map(|l| &l.script));
        assert_eq!(raw_lock.spk, lock.spk, "{body}");
        let policy = lock.descriptor.as_ref().unwrap().lift().unwrap();

        for bits in 0..16 {
            let pick = |names: &[&str], from: u32| -> Vec<String> {
                names.iter().enumerate().filter(|(i, _)| bits >> (from + *i as u32) & 1 == 1).map(|(_, n)| n.to_string()).collect()
            };
            let (keys, preimages) = (pick(&["a", "b"], 0), pick(&["h"], 2));
            let early = bits & 8 != 0;
            let before = if early { vec!["older(5)".into(), "after(500)".into()] } else { vec![] };
            let expected = holds(&policy, &keys, !preimages.is_empty(), early);
            let property = Never { name: "x".into(), keys, preimages, before };
            let found = never(&raw, &raw_lock, &property, LIMIT).unwrap();
            assert!(found.finished || found.attack.is_some());
            assert_eq!(found.attack.is_some(), expected, "{body} tap={tap} {property:?}");
            *(if expected { &mut possible } else { &mut impossible }) += 1;
        }
    }
    assert!(possible > 50 && impossible > 50, "{possible} {impossible}");
}

/// Can `policy` be met with these keys? `early` means before older(5) blocks and after(500).
fn holds(policy: &Policy<DefiniteDescriptorKey>, keys: &[String], preimage: bool, early: bool) -> bool {
    match policy {
        Policy::Unsatisfiable => false,
        Policy::Trivial => true,
        Policy::Key(k) => keys.iter().any(|n| test_key(n).public_key() == k.to_public_key().inner),
        Policy::After(t) => !early || t.to_consensus_u32() < 500,
        Policy::Older(t) => !early || !t.is_height_locked() || t.to_consensus_u32() < 5,
        Policy::Thresh(t) => t.iter().filter(|p| holds(p, keys, preimage, early)).count() >= t.k(),
        _ => preimage,
    }
}

#[test]
fn an_unfinished_search_does_not_pass() {
    let spec = spec_only("script='@a CHECKSIGVERIFY @b CHECKSIGVERIFY @c CHECKSIG'\nwrap='tr'\n[[never]]\nname='x'\nkeys=['a','b']");
    let lock = spec.lock().unwrap();
    let search = |limit| never(&spec, &lock, &spec.never[0], limit).unwrap();
    assert!(!search(20).is_safe(&lock) && search(20).attack.is_none());
    assert!(search(LIMIT).is_safe(&lock));
}

#[test]
fn mistakes_in_never_are_errors() {
    let parse = |never: &str| format!("descriptor='wsh(pk(@a))'\n[[spend]]\nname='s'\nsign=['a']\nexpect='ok'\n[[never]]\nname='n'\n{never}").parse::<Spec>();
    parse("").unwrap();
    for (never, reason) in [
        ("keys=['b']", "`b` is not in the script"), ("preimages=['h']", "no hash of `h`"), ("before=['144']", "neither older(n)"),
        ("before=['older(0)']", "neither older(n)"), ("before=['older(70000)']", "neither older(n)"), ("before=['after(0)']", "neither older(n)"),
        ("key=['a']", "unknown field"),
    ] {
        let error = parse(never).unwrap_err();
        assert!(error.contains(reason), "{never}: {error}");
    }
}

#[test]
fn command_line_results() {
    let dir = std::env::temp_dir().join(format!("satkiln-search-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("x.kiln.toml");
    let kiln = |command: &str, rest: &str| {
        let good = "descriptor='wsh(and_v(v:pk(@a),older(14)))'\n[[spend]]\nname='s'\nsign=['a']\nexpect='ok'\n";
        std::fs::write(&file, format!("{good}{rest}")).unwrap();
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_satkiln")).args([command, file.to_str().unwrap()]).output().unwrap();
        (out.status.code().unwrap(), String::from_utf8_lossy(&[out.stdout, out.stderr].concat()).into_owned())
    };
    let never = |n: u32| format!("sequence=14\n[[never]]\nname='too early'\nkeys=['a']\nbefore=['older({n})']");
    let (code, text) = kiln("test", &never(14));
    assert!(code == 0 && text.contains("2 passed, 0 failed"), "{text}");
    let (code, text) = kiln("test", &never(144));
    assert!(code == 1 && text.contains("1 passed, 1 failed") && text.contains("sequence = 143"), "{text}");
    let (code, text) = kiln("fuzz", "sequence=14");
    assert!(code == 0 && text.contains("2 needed, 0 not needed"), "{text}");
    let (code, text) = kiln("fuzz", "sequence=144");
    assert!(code == 1 && text.contains("NOT NEEDED  sequence 144"), "{text}");
    let (code, text) = kiln("fuzz", "sequence=1");
    assert!(code == 2 && text.contains("fix the tests first"), "{text}");
    std::fs::remove_dir_all(dir).unwrap();
}
