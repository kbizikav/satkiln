//! Contracts that take several transactions, written with the Rust API. Needs `bitcoind`.
use bitcoin::{Amount, OutPoint, Transaction, TxIn, TxOut};
use satkiln::{node::Node, spec::{build, sign, test_output, unsigned, Lock, Spec, Spend}};
use std::path::Path;

/// Coins sit in cold storage. Hot starts a withdrawal, which cold can cancel for 10 blocks.
const STORAGE: &str = "
descriptor = 'wsh(multi(2,@hot,@watcher))'
[[spend]]
name = 'start withdrawal'
sign = ['hot', 'watcher']
expect = 'ok'";
const WITHDRAWAL: &str = "
descriptor = 'tr(@nums,{pk(@cold),and_v(v:pk(@hot),older(10))})'
[[spend]]
name = 'cancel'
sign = ['cold']
expect = 'ok'
[[spend]]
name = 'finish'
sign = ['hot']
sequence = 10
expect = 'ok'
[[never]]
name = 'hot cannot skip the delay'
keys = ['hot']
before = ['older(10)']";

fn load(text: &str) -> (Spec, Lock) {
    let spec: Spec = text.parse().unwrap();
    let lock = spec.lock().unwrap();
    (spec, lock)
}

fn spend<'a>(spec: &'a Spec, name: &str) -> &'a Spend { spec.spend.iter().find(|s| s.name == name).unwrap() }

fn paying(lock: &Lock, sats: u64) -> TxOut { TxOut { value: Amount::from_sat(sats), script_pubkey: lock.spk.clone() } }

fn first(tx: &Transaction) -> OutPoint { OutPoint::new(tx.compute_txid(), 0) }

#[test]
fn two_step_vault() {
    let node = Node::temporary(Path::new("bitcoind")).unwrap();
    let ((storage, storage_lock), (withdrawal, withdrawal_lock)) = (load(STORAGE), load(WITHDRAWAL));
    let coins = paying(&storage_lock, 1_000_000);
    let start = |outpoint, fee: u64| {
        let to = paying(&withdrawal_lock, 1_000_000 - fee);
        build(&storage_lock, spend(&storage, "start withdrawal"), outpoint, coins.value, to).unwrap().tx
    };
    let next = |from: &Transaction, name: &str| {
        let amount = from.output[0].value;
        build(&withdrawal_lock, spend(&withdrawal, name), first(from), amount, test_output(amount)).unwrap().tx
    };

    // Finish after the delay, not before.
    let started = start(node.fund(&coins).unwrap(), 1_000);
    node.send(&started).unwrap();
    assert_eq!(node.confirmations(first(&started)).unwrap(), Some(0));
    let finish = next(&started, "finish");
    node.mine(9).unwrap();
    assert!(node.send(&finish).unwrap_err().contains("non-BIP68-final"));
    node.mine(1).unwrap();
    assert_eq!(node.confirmations(first(&started)).unwrap(), Some(10));
    node.send(&finish).unwrap();
    // Cold cancels while the finish is unconfirmed: same coins, higher fee.
    let mut to = test_output(started.output[0].value);
    to.value -= Amount::from_sat(20_000);
    let cancel = build(&withdrawal_lock, spend(&withdrawal, "cancel"), first(&started), started.output[0].value, to).unwrap().tx;
    node.send(&cancel).unwrap();
    assert!(node.confirmations(first(&finish)).unwrap().is_none(), "replaced");
    node.mine(1).unwrap();
    assert_eq!(node.confirmations(first(&cancel)).unwrap(), Some(1));

    // A reorg takes the confirmations away, and with them the right to finish.
    let started = start(node.fund(&coins).unwrap(), 1_000);
    node.send(&started).unwrap();
    node.mine(10).unwrap();
    assert_eq!(node.rpc.mempool_accept(&next(&started, "finish")).unwrap(), "ok");
    node.reorg(10).unwrap();
    assert_eq!(node.confirmations(first(&started)).unwrap(), Some(0), "back in the mempool");
    assert!(node.send(&next(&started, "finish")).is_err());
    node.mine(10).unwrap();
    node.send(&next(&started, "finish")).unwrap();
}

#[test]
fn fee_bumping() {
    let node = Node::temporary(Path::new("bitcoind")).unwrap();
    let ((storage, storage_lock), (withdrawal, withdrawal_lock)) = (load(STORAGE), load(WITHDRAWAL));
    let coins = paying(&storage_lock, 1_000_000);
    let start = |outpoint, fee: u64, version| {
        let mut tx = unsigned(spend(&storage, "start withdrawal"), outpoint, paying(&withdrawal_lock, 1_000_000 - fee));
        tx.version.0 = version;
        sign(&storage_lock, spend(&storage, "start withdrawal"), tx, 0, vec![coins.clone()]).unwrap().tx
    };

    // RBF: the replacement has to pay more.
    let outpoint = node.fund(&coins).unwrap();
    let (cheap, better) = (start(outpoint, 1_000, 2), start(outpoint, 5_000, 2));
    node.send(&cheap).unwrap();
    assert!(node.send(&start(outpoint, 1_001, 2)).unwrap_err().contains("insufficient fee"));
    node.send(&better).unwrap();
    assert_eq!(node.confirmations(first(&cheap)).unwrap(), None);

    // CPFP: a version 3 parent without any fee gets in only together with a child that pays.
    let parent = start(node.fund(&coins).unwrap(), 0, 3);
    assert!(node.send(&parent).is_err());
    let amount = parent.output[0].value;
    let child = |fee: u64| {
        let to = TxOut { value: amount - Amount::from_sat(fee), ..test_output(amount) };
        let mut tx = unsigned(spend(&withdrawal, "cancel"), first(&parent), to);
        tx.version.0 = 3;
        sign(&withdrawal_lock, spend(&withdrawal, "cancel"), tx, 0, vec![parent.output[0].clone()]).unwrap().tx
    };
    assert!(node.send_package(&[parent.clone(), child(1)]).is_err(), "1 sat does not pay for two transactions");
    let child = child(2_000);
    node.send_package(&[parent.clone(), child.clone()]).unwrap();
    node.mine(1).unwrap();
    assert_eq!(node.confirmations(first(&child)).unwrap(), Some(1));
}

/// Two different locks spent by one transaction. Each signature covers all inputs.
#[test]
fn several_inputs() {
    let ((storage, storage_lock), (withdrawal, withdrawal_lock)) = (load(STORAGE), load(WITHDRAWAL));
    let node = Node::temporary(Path::new("bitcoind")).unwrap();
    let prevouts = vec![paying(&storage_lock, 1_000_000), paying(&withdrawal_lock, 500_000)];
    let outpoints: Vec<_> = prevouts.iter().map(|o| node.fund(o).unwrap()).collect();
    let mut tx = unsigned(spend(&storage, "start withdrawal"), outpoints[0], test_output(Amount::from_sat(1_490_000)));
    tx.input.push(TxIn { previous_output: outpoints[1], ..tx.input[0].clone() });

    let tx = sign(&storage_lock, spend(&storage, "start withdrawal"), tx, 0, prevouts.clone()).unwrap().tx;
    assert!(sign(&storage_lock, spend(&storage, "start withdrawal"), tx.clone(), 1, prevouts.clone()).is_err(), "wrong lock");
    let built = sign(&withdrawal_lock, spend(&withdrawal, "cancel"), tx, 1, prevouts.clone()).unwrap();
    let tx = built.tx.clone();
    assert_eq!(built.check().result(), "ok");
    assert!(satkiln::engine::verify(&tx, 0, &prevouts, satkiln::engine::flags::ALL).is_ok());
    // Changing the amount of one input invalidates the Taproot signature of the other.
    let mut lied = prevouts.clone();
    lied[0].value = Amount::from_sat(999_999);
    assert!(!satkiln::engine::verify(&tx, 1, &lied, satkiln::engine::flags::ALL).is_ok());
    node.send(&tx).unwrap();
}
