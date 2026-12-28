# Satkiln

Satkiln is a command-line tool for Bitcoin spending conditions: Script, Miniscript and Taproot. It is modelled on [Foundry](https://github.com/foundry-rs/foundry), which has `forge`, `cast` and `anvil`.

A **lock** is a spending condition, either a descriptor or a raw script. A `*.kiln.toml` file describes a lock and its tests. Each `[[spend]]` is one attempt to unlock it with the expected result. Each `[[never]]` is something that must be impossible.

- Bitcoin Core's consensus code judges every spend. There is no second interpreter.
- A test for something that must fail names the reason of the failure, so it cannot pass because of a typo.
- Satkiln searches for witnesses that break `[[never]]`.
- The same file works with real coins, using your node or a public server.

[File format](docs/format.md) · [Examples](examples)

## Status

Satkiln is young software. The tracer comes from an unmerged Bitcoin Core pull request, pinned to one commit. Satkiln has been used to send on regtest and signet, never on mainnet. Sending on mainnet is off unless you ask for it.

## Install

You need Rust 1.88, CMake, a C++20 compiler and Boost headers. Run `brew install cmake boost` or `apt install cmake libclang-dev libboost-dev`. The first build compiles Bitcoin Core's validation code and takes a few minutes.

```sh
cargo install --locked --git https://github.com/kbizikav/satkiln
```

`satkiln test`, `fuzz`, `debug`, `snapshot` and `decode` need nothing else. Node commands call `bitcoind` and `bitcoin-cli` from `PATH`, tested with v30.2.

## Quick start: test a lock

Save this vault as `vault.kiln.toml`. The cold key can always spend. The hot key must wait 144 blocks. `@hot` and `@cold` are test keys. `@nums` is a key nobody has.

```toml
descriptor = "tr(@nums,{pk(@cold),and_v(v:pk(@hot),older(144))})"

[[spend]]
name = "hot can spend after 144 blocks"
sign = ["hot"]
sequence = 144
expect = "ok"

[[spend]]
name = "hot cannot spend after 143 blocks"
sign = ["hot"]
sequence = 143
expect = "UNSATISFIED_LOCKTIME"

[[never]]
name = "hot alone cannot take the coins in the first 143 blocks"
keys = ["hot"]
before = ["older(144)"]
```

```console
$ satkiln test
vault.kiln.toml
  PASS  hot can spend after 144 blocks  [ok, 138 vB]  via and_v(v:pk(@hot),older(144))
  PASS  hot cannot spend after 143 blocks  [UNSATISFIED_LOCKTIME, 138 vB]  via and_v(v:pk(@hot),older(144))
  PASS  hot alone cannot take the coins in the first 143 blocks  [never, Miniscript analysis and 44 witnesses]

3 passed, 0 failed
checked: consensus. Not checked: relay policy (use --policy)
```

- `satkiln test --policy` also asks a throwaway regtest node whether it would relay each valid spend, once its timelocks have passed.
- `satkiln debug vault.kiln.toml "hot cannot spend after 143 blocks"` steps through the script. It shows the stack, the branches and the Miniscript fragment behind each opcode.
- If an attack on a `[[never]]` works, Satkiln prints a `[[spend]]` that does it. Paste it into the file and debug it. For descriptors, Miniscript's analysis covers every path. For raw scripts, Satkiln tries witnesses made of values the attacker knows and constants of the script, as far as the result says. That finds mistakes, but it is not a proof.
- `satkiln fuzz` takes every valid spend and removes one signature, one preimage or one block of a timelock at a time. If the spend still works, that part protects nothing.
- `satkiln snapshot` records the weight of every valid spend. `satkiln snapshot --check` fails when one changes.
- `--json` prints output for other programs. Exit codes are 0 passed, 1 failed and 2 could not run.
- `satkiln run TXID` runs a transaction's scripts again and prints every opcode under today's consensus rules. `--debug` opens the interactive debugger. `--input N` picks one input.

## Use with coins on regtest

`satkiln node` starts a regtest node with coins and stores its data in the current directory. Other commands find it when they run in the same directory. Every transaction gets a block at once. `--block-time 10` mines every 10 seconds. `--no-mining` mines no blocks by itself, so you can see or replace unconfirmed transactions. In another terminal:

```sh
satkiln wallet new cold                                       # asks for a password, like `cast wallet new`
satkiln wallet new hot
satkiln wallet keys vault.kiln.toml >> vault.kiln.toml        # their public keys, as [keys.regtest]

satkiln fund vault.kiln.toml --amount 0.5                     # checks everything, sends nothing
satkiln fund vault.kiln.toml --amount 0.5 --broadcast         # from the node's wallet
satkiln mine 144
satkiln utxo vault.kiln.toml
satkiln spend vault.kiln.toml "hot can spend after 144 blocks" --to cold --account hot --broadcast
```

- You only need `satkiln mine` to wait for a timelock.
- An **account** is a password-encrypted key kept by `satkiln wallet`. Without `[keys.regtest]`, regtest uses public test keys.
- `satkiln wallet new` without a name only prints the key.
- `satkiln wallet new-mnemonic NAME` prints 12 BIP39 words, or 24 with `--words 24`, and keeps their first key as the account `NAME`. `satkiln wallet import NAME --mnemonic` restores it. Other wallets show the same address for those words, as the first address of a native SegWit account under BIP84.
- `satkiln spend FILE NAME` uses the `[[spend]]` called `NAME`.
- `satkiln send` pays an address or account. `--account NAME` pays from an account instead of the node's wallet.
- `--raw` prints only the signed transaction in hex on stdout and does not send it.
- `--psbt FILE` writes an unsigned PSBT for another wallet. `satkiln broadcast` sends the signed one.
- `satkiln utxo` has the alias `balance`.
- `satkiln block` prints height, hash and times. For the last block, it also lists open `after(...)` timelocks and the fee rate.
- `satkiln decode` explains a descriptor, address, script, transaction or PSBT.

## Without a file

`satkiln fund` and `satkiln spend` accept a file, `--descriptor` or `--script`. Only a file has tests. Without one, Satkiln checks that coins can be unlocked, not that nobody else can.

### Descriptor

Each `@name` is the account of that name. `--key NAME=VALUE` gives another public key or a hash. If no name is an account, regtest uses public test keys.

```sh
satkiln fund --descriptor "tr(@nums,{pk(@cold),and_v(v:pk(@hot),older(144))})" --amount 0.5 --broadcast
satkiln mine 144
satkiln spend --descriptor "tr(@nums,{pk(@cold),and_v(v:pk(@hot),older(144))})" \
  --account hot --to cold --broadcast
```

`satkiln fund` prints the `spend` command. `satkiln spend` finds the address, finds out how the account can unlock the coins, and picks the way that waits least.

`satkiln hash KIND` without a value makes a new random secret of 32 bytes and prints the secret and its hash. Values are hex unless `--text` is given. Pass the hash with `--key` and the secret with `--preimage`.

### Raw script

Satkiln cannot sign for raw scripts, so `satkiln spend --script` needs `--witness`.

```sh
satkiln fund --script "ADD 5 NUMEQUAL" --witness "2 3" --amount 1 --broadcast
satkiln spend --script "ADD 5 NUMEQUAL" --witness "2 3" --to alice --broadcast
```

Write numbers in decimal and other data as `<hex>`. `--script 0x93559c` also works. `satkiln spend` looks for the coins at the P2WSH address of the script. For another kind of address, put it after `spend`. With a file, `--witness` tries a witness that is not in the file. All of this works on every network.

## Public networks

Networks are `regtest`, `signet`, `testnet4` and `mainnet`. The default is `regtest`. `SATKILN_NETWORK` sets the default for `--network`.

On `signet`, `testnet4` and `mainnet`, mempool.space is used through `curl` if no local node answers. A note says so.

```sh
satkiln utxo cold --network signet
satkiln send cold --amount 0.001 --account hot --network signet --broadcast
```

- `--api` forces a public server even if there is a node.
- `--api=URL` uses another Esplora server, which needs `/txs/test`.
- `--wallet` or `--cli-arg` asks only your node, even if it does not answer.
- Networks other than `regtest` refuse public test keys. Put real keys in `[keys.signet]` or your network's table.

```toml
[keys.signet]
hot = "[d34db33f/86h/1h/0h]tpub.../0/5"
cold = "02..."
```

On public networks, sign with `--account NAME`, `--wallet NAME` or `--psbt FILE`. Send a signed PSBT with `satkiln broadcast`.

## Safety

### What can lose coins

- **Without the descriptor or script, the coins are lost.** `satkiln fund` saves it in `deployments/`. Back it up.
- **Coins at a script that nothing unlocks are lost.**
- **A witness without a signature can be copied.** Anyone who sees it before it is in a block can take the coins.

Try a new lock with a small amount first, and spend it back. Only that shows that the owner of every key can sign.

### Sending

`send`, `fund` and `spend` send nothing without `--broadcast`. `satkiln broadcast` always sends. Mainnet also needs `--allow-mainnet` and typing `send` at a terminal.

### Accounts

Accounts are experimental. Keys are in `~/.satkiln/keystores`, encrypted as BIP38 describes. Each account has one native SegWit P2WPKH address, such as `bc1q...`, change included. There are no Taproot accounts yet, though accounts can pay Taproot addresses and sign `tr()` locks. The code is unaudited and does not wipe keys from memory. On mainnet, use only amounts you can afford to lose. `--private-key` works too, but your shell remembers it.

BIP39 words give different keys on mainnet than on the test networks, as BIP84 says. Add `--network mainnet` when you make or import an account for mainnet.

### Before coins are locked

- File tests must pass. At least one valid spend must work as a PSBT built like real ones.
- Warnings need `--allow-unsafe`, such as a branch without a signature or a passed timelock.
- Test keys, private keys and keys no wallet would sign for are refused, as far as recognizable.
- A descriptor for real coins must be `wsh()`, `wpkh()` or `tr()`, or one of the first two inside `sh()`.

### Before anything is sent

- The node or server must match your network and accept the transaction.
- The fee, computed from the spent coins, must be at most `--max-fee`, also with `--psbt`.

If a spend is stuck, run it again with a higher `--fee-rate`. It replaces the first one. The locked coins themselves must be confirmed.

### Raw scripts

On `fund`, `--witness` is a test. If it fails, nothing is sent. Without it, networks other than `regtest` need `--allow-unsafe`.

### PSBTs

The PSBT stores the chosen spend path in the `satkiln` proprietary field. Signatures for another path are refused, even if the wallet could make them. A signer that removes this field removes the protection.

### Public servers

A public server sees your addresses, transactions and IP address. It cannot lie about the coins you spend or the fee, because Satkiln compares the previous transactions with their ids. It can hide coins, give a wrong height or time, or claim a send succeeded. With your own node, none of this applies.

## Foundry equivalents

| Foundry | Satkiln |
|---|---|
| `anvil`, `--block-time`, `--no-mining`, `cast rpc anvil_mine` | `satkiln node`, `--block-time`, `--no-mining`, `satkiln mine` |
| `cast wallet new`, `new-mnemonic`, `derive`, `import`, `list`, `address`, `change-password`, `remove`, `decrypt-keystore` | `satkiln wallet` with the same names |
| `cast send TO --value 1ether --account NAME` | `satkiln send TO --amount 1 --account NAME --broadcast` |
| `forge script --broadcast --account NAME` | `satkiln fund`, `satkiln spend`, `--broadcast`, `--account NAME` |
| `cast send` to a contract without a script | `satkiln fund --descriptor`, `satkiln spend --descriptor` |
| `cast send CONTRACT "solve(uint,uint)" 2 3` | `satkiln spend --script ... --witness "2 3"` |
| `cast balance` | `satkiln utxo`, `satkiln balance` |
| `cast tx`, `cast receipt` | `satkiln tx TXID` |
| `cast run TXID`, `--debug` | `satkiln run TXID`, `--debug` |
| `cast block`, `cast gas-price` | `satkiln block` |
| `cast compute-address` | `satkiln address FILE`, `--descriptor`, `--script` |
| `cast keccak` | `satkiln hash KIND` |
| `cast mktx`, `cast publish` | `--raw`, `satkiln broadcast` |
| `cast decode-transaction`, `cast disassemble` | `satkiln decode` |
| `--rpc-url URL` | `--api=URL`, or `--cli-arg` for your node |
| `ETH_RPC_URL` | `SATKILN_NETWORK=signet` |

## Library

Use the library from `cargo test` for contracts with several transactions. It has the same locks, plus a node that can mine, move the clock, replace transactions, send packages and reorganize the chain. See [tests/flows.rs](tests/flows.rs).

```rust,no_run
use satkiln::{node::Node, spec::{build, test_output, Spec}};

let spec = Spec::load("vault.kiln.toml".as_ref())?;
let lock = spec.lock()?;
let hot = &spec.spend[0];

let node = Node::temporary("bitcoind".as_ref())?;
let coins = bitcoin::TxOut { value: bitcoin::Amount::ONE_BTC, script_pubkey: lock.spk.clone() };
let outpoint = node.fund(&coins)?;
let tx = build(&lock, hot, outpoint, coins.value, test_output(coins.value))?.tx;
assert!(node.send(&tx).is_err()); // too early
node.mine(143)?;
node.send(&tx)?;
node.reorg(1)?;
# Ok::<(), String>(())
```

## License

MIT or Apache-2.0, at your option.
