//! Needs `bitcoind` and `bitcoin-cli` in PATH.
use bitcoin::Amount;
use satkiln::{node::Node, spec::{run, Spec}};
use std::{io::{BufRead, BufReader}, path::{Path, PathBuf}, process::{Command, Stdio}, time::{Duration, Instant}};

const BIN: &str = env!("CARGO_BIN_EXE_satkiln");

/// The network of whoever runs the tests must not matter.
fn bin() -> Command { let mut c = Command::new(BIN); c.env_remove("SATKILN_NETWORK"); c }

fn temp(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("satkiln-test-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn eventually(what: &str, check: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !check() {
        assert!(Instant::now() < deadline, "timed out: {what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn separates_consensus_policy_and_chain() {
    let node = Node::temporary(Path::new("bitcoind")).unwrap();
    for (lock, spend, expected) in [
        // MINIMALIF is only policy in P2WSH.
        ("script='IF 1 ELSE 0 ENDIF'\nwrap='wsh'", "witness=['02']", "OP_IF/NOTIF argument must be minimal"),
        ("script='IF 1 ELSE 0 ENDIF'\nwrap='wsh'", "witness=['01']", "ok"),
        // OP_SUCCESS: anyone can spend it in a block, no node relays it.
        ("script='<01> DROP 1 RESERVED'\nwrap='tr'", "witness=[]", "OP_SUCCESSx reserved for soft-fork upgrades"),
        ("descriptor='wsh(and_v(v:pk(@a),older(20)))'", "sign=['a']\nsequence=20", "ok"),
        ("descriptor='wsh(and_v(v:pk(@a),older(20)))'", "sign=['a']\nsequence=20\nconfirmations=19", "non-BIP68-final"),
        ("descriptor='wsh(and_v(v:pk(@a),older(4194307)))'", "sign=['a']\nsequence=4194307", "ok"),
        ("descriptor='wsh(and_v(v:pk(@a),older(4194307)))'", "sign=['a']\nsequence=4194307\nconfirmations=1", "non-BIP68-final"),
        ("descriptor='wsh(and_v(v:pk(@a),after(300)))'", "sign=['a']\nlocktime=300", "ok"),
        ("descriptor='wsh(and_v(v:pk(@a),after(2000000000)))'", "sign=['a']\nlocktime=2000000000", "ok"),
        ("descriptor='tr(@nums,{pk(@b),multi_a(2,@a,@b)})'", "sign=['a','b']\nleaf='multi_a(2,@a,@b)'", "ok"),
        ("descriptor='sh(wsh(multi(1,@a,@b)))'", "sign=['b']", "ok"),
        ("descriptor='pkh(@a)'", "sign=['a']", "ok"),
    ] {
        let spec: Spec = format!("{lock}\n[[spend]]\nname='x'\n{spend}\nexpect='ok'").parse().unwrap();
        let (lock, amount) = (spec.lock().unwrap(), Amount::from_sat(spec.amount));
        assert_eq!(run(&lock, &spec.spend[0], amount).unwrap().result(), "ok", "{spec:?}");
        let answer = node.policy(&lock, &spec.spend[0], amount).unwrap().unwrap();
        assert!(answer == expected || expected != "ok" && answer.contains(expected), "{answer}\n{spec:?}");
    }
    let dir = node.dir.clone();
    drop(node);
    assert!(!dir.exists(), "data left behind");
}

#[test]
fn far_heights_are_reported_not_passed() {
    let node = Node::temporary(Path::new("bitcoind")).unwrap();
    let spec: Spec = "descriptor='wsh(and_v(v:pk(@a),after(1200000)))'\n[[spend]]\nname='x'\nsign=['a']\nlocktime=1200000\nexpect='ok'"
        .parse().unwrap();
    assert!(node.policy(&spec.lock().unwrap(), &spec.spend[0], Amount::ONE_BTC).unwrap().is_err());
}

#[test]
fn a_killed_satkiln_leaves_no_bitcoind() {
    let dir = temp("kill");
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port().to_string();
    let start = || bin().args(["node", "--port", &port]).current_dir(&dir)
        .stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let mut first = start();
    let mut line = String::new();
    BufReader::new(first.stdout.as_mut().unwrap()).read_line(&mut line).unwrap();
    assert!(line.contains("regtest node"), "{line}");

    let second = start().wait_with_output().unwrap();
    let error = String::from_utf8_lossy(&second.stderr).into_owned();
    assert!(!second.status.success() && error.contains("already running"), "{error}");
    let data = dir.join(".satkiln/regtest");
    assert!(data.exists(), "the second start must not delete the first one's data");

    first.kill().unwrap(); // SIGKILL: no destructor runs
    first.wait().unwrap();
    eventually("data deleted", || !data.exists());
    eventually("port free", || std::net::TcpStream::connect(format!("127.0.0.1:{port}")).is_err());
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn start_failures_are_explained() {
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let dir = temp("fail");
    let error = Node::start(Path::new("bitcoind"), &dir.join("a"), taken.local_addr().unwrap().port()).err().unwrap();
    assert!(error.contains("bitcoind stopped"), "{error}");
    let error = Node::start(Path::new("/no/such/bitcoind"), &dir.join("b"), 1).err().unwrap();
    assert!(error.contains("bitcoind stopped"), "{error}");
    std::fs::create_dir(dir.join("precious")).unwrap();
    let error = Node::start(Path::new("bitcoind"), &dir.join("precious"), 1).err().unwrap();
    assert!(error.contains("not created by satkiln") && dir.join("precious").exists(), "{error}");
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn command_line_results() {
    let dir = temp("cli");
    let kiln = |args: &[&str]| {
        let out = bin().args(args).current_dir(&dir).output().unwrap();
        (out.status.code().unwrap(), String::from_utf8_lossy(&[out.stdout, out.stderr].concat()).into_owned())
    };
    let write = |text: &str| std::fs::write(dir.join("a.kiln.toml"), text).unwrap();
    assert_eq!(kiln(&["test"]).0, 2, "no files");
    let good = "descriptor='wsh(pk(@a))'\n[[spend]]\nname='x'\nsign=['a']\nexpect='ok'\n";
    write(good);
    assert_eq!(kiln(&["test"]).0, 0);
    assert_eq!(kiln(&["test", "--filter", "zzz"]).0, 2);
    assert_eq!(kiln(&["snapshot", "--check"]).0, 2, "nothing recorded yet");
    assert_eq!(kiln(&["snapshot"]).0, 0);
    assert_eq!(kiln(&["snapshot", "--check"]).0, 0);
    write(&good.replace("pk(@a)", "and_v(v:pk(@a),older(1))").replace("sign=", "sequence=1\nsign="));
    let (code, text) = kiln(&["snapshot", "--check"]);
    assert!(code == 1 && text.contains("(+"), "{text}");
    write(&good.replace("expect='ok'", "expect='EVAL_FALSE'"));
    assert_eq!(kiln(&["test"]).0, 1);
    write("script='IF 1 ELSE 0 ENDIF'\nwrap='wsh'\n[[spend]]\nname='x'\nwitness=['02']\nexpect='ok'");
    assert_eq!(kiln(&["test"]).0, 0);
    let (code, text) = kiln(&["test", "--policy"]);
    assert!(code == 1 && text.contains("valid by consensus, but"), "{text}");
    write("script='IF 1 ELSE 0 ENDIF'\nwrap='wsh'\n[[spend]]\nname='x'\nwitness=['02']\nexpect='ok'\npolicy='must be minimal'");
    assert_eq!(kiln(&["test", "--policy"]).0, 0);
    std::fs::remove_dir_all(dir).unwrap();
}
