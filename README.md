# Satkiln

Satkiln is a CLI and Rust library for working with Bitcoin spending conditions across Script, Miniscript, and Taproot. It follows the same mental model as [Foundry](https://github.com/foundry-rs/foundry) (`forge`, `cast`, and `anvil`).

You can start a local regtest node and fund or spend scripts right away, move a lock into a `*.kiln.toml` file for repeatable tests and safety checks, or drive multi-transaction flows directly from Rust.

- Bitcoin Core's own consensus code checks every spend. There is no separate script interpreter.
- Negative tests name the exact consensus failure reason, so a typo cannot make a test pass by accident.
- `[[never]]` rules actively search for witnesses that break your invariants.
- The same lock file runs against real coins on regtest, signet, testnet4, or mainnet.

[File format](docs/format.md) · [Examples](examples)

## Status

Satkiln is early software. Script tracing relies on an unmerged Bitcoin Core pull request pinned to a single commit. Sending coins has been used on regtest and signet, never on mainnet. Mainnet broadcasting is disabled unless you explicitly opt in.

## Install

You need Rust 1.88, CMake, a C++20 compiler, and Boost headers (`brew install cmake boost` on macOS, or `apt install cmake libclang-dev libboost-dev` on Debian/Ubuntu). The first build compiles Bitcoin Core's validation code and takes a few minutes.

```sh
cargo install --locked --git https://github.com/kbizikav/satkiln
```

Offline commands (`test`, `fuzz`, `debug`, `snapshot`, and `decode`) need nothing else. Node commands call `bitcoind` and `bitcoin-cli` from `PATH`, tested with v30.2.

## Fund and spend on localnet

Start a private regtest node in one terminal. It comes with a wallet funded with 50 BTC, stores its state under `.satkiln/regtest`, deletes that directory on Ctrl-C, and mines a block automatically whenever a transaction arrives.

```sh
satkiln node
```

If you want finer control over block timing, pass `--block-time 10` to mine on a 10-second interval, or `--no-mining` to mine only when you call `satkiln mine` (handy for inspecting or replacing unconfirmed transactions).

Open a second terminal in the same directory so other commands pick up the running node automatically.

### Raw script

Create a destination account so you have somewhere to send the unlocked coins, then fund and spend a P2WSH script directly from the command line.

```sh
satkiln wallet new alice                                                      # prompts for a password
satkiln fund --script "ADD 5 NUMEQUAL" --witness "2 3" --amount 1             # dry run, sends nothing
satkiln fund --script "ADD 5 NUMEQUAL" --witness "2 3" --amount 1 --broadcast
satkiln spend --script "ADD 5 NUMEQUAL" --witness "2 3" --to alice --broadcast
```

A few details worth knowing while trying scripts locally.

- Write numbers in decimal, raw data as `<hex>`, or pass the whole script as `0x93559c`.
- On `fund`, `--witness` is executed as a sanity check before anything is locked. If it fails, nothing is sent.
- `fund` prints the matching `spend` command and records the script under `.satkiln/deployments/regtest/`.
- Raw scripts cannot be signed by Satkiln, so `satkiln spend --script` always needs `--witness`.
- `spend` looks for coins at the script's P2WSH address by default. Pass another address after `spend` if the coins sit somewhere else.

### Descriptor with accounts and a timelock

For key-based locks, create local encrypted accounts and reference them as `@name` inside a descriptor. In this vault, `cold` can spend anytime, `hot` has to wait 144 blocks, and `@nums` is the unspendable BIP341 key path point.

```sh
satkiln wallet new cold
satkiln wallet new hot

satkiln fund --descriptor "tr(@nums,{pk(@cold),and_v(v:pk(@hot),older(144))})" --amount 0.5 --broadcast
satkiln mine 144
satkiln spend --descriptor "tr(@nums,{pk(@cold),and_v(v:pk(@hot),older(144))})" \
  --account hot --to cold --broadcast
```

- Each `@name` resolves to `--key NAME=VALUE` first, then to a matching local account. On regtest, if no name matches an account, Satkiln falls back to deterministic public test keys.
- You only need `satkiln mine` when advancing a timelock. Regular spends confirm immediately with `satkiln node`.
- `satkiln spend --descriptor` locates the coins, figures out which path your `--account` can unlock, and picks the branch with the shortest wait.
- For hashlocks, `satkiln hash sha256` (without a value) generates a random 32-byte secret and prints both the secret and its hash. Add `--text` to hash plain text instead of hex, pass the hash with `--key`, and supply the secret with `--preimage` when spending.

### Handy localnet commands

- `satkiln utxo TARGET` (alias `balance`) lists unspent outputs for an address, account, or `*.kiln.toml` file.
- `satkiln send TO --amount BTC --account NAME --broadcast` pays an address or account. Leave off `--account` to pay from the node wallet.
- `satkiln tx TXID` shows a transaction's block, fee, inputs, outputs, and scripts.
- `satkiln block` prints height, hash, timestamps, and (for the tip) open `after(...)` timelocks and fee estimate.
- `satkiln decode TEXT` explains a descriptor, address, script, transaction, or PSBT.
- `--raw` prints only the signed transaction hex on stdout without broadcasting. `--psbt FILE` writes an unsigned PSBT for another wallet, and `satkiln broadcast` sends the signed result.
- `satkiln wallet new` without a name only prints a fresh key without saving it. `satkiln wallet new-mnemonic NAME` (add `--words 24` for 24 words) and `satkiln wallet import NAME --mnemonic` manage BIP39 seeds whose first key matches other wallets under BIP84 native SegWit.

## Using `*.kiln.toml` files

Once you move past quick experiments, put the lock and its test cases into a `*.kiln.toml` file. A **lock** is either a descriptor or a raw script. Each `[[spend]]` is a spend attempt with its expected outcome, and each `[[never]]` asserts something that must remain impossible.

Save the same vault as `vault.kiln.toml`. Inside test files, `@hot` and `@cold` are deterministic test keys and `@nums` is a key nobody controls.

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

Run the suite without starting a node.

```console
$ satkiln test
vault.kiln.toml
  PASS  hot can spend after 144 blocks  [ok, 138 vB]  via and_v(v:pk(@hot),older(144))
  PASS  hot cannot spend after 143 blocks  [UNSATISFIED_LOCKTIME, 138 vB]  via and_v(v:pk(@hot),older(144))
  PASS  hot alone cannot take the coins in the first 143 blocks  [never, Miniscript analysis and 44 witnesses]

3 passed, 0 failed
checked: consensus. Not checked: relay policy (use --policy)
```

### Testing and debugging tools

- `satkiln test --policy` also spins up a throwaway regtest node and checks whether each valid spend would be relayed once its timelocks pass.
- `satkiln debug vault.kiln.toml "hot cannot spend after 143 blocks"` opens an interactive debugger that steps opcode by opcode, showing the stack, branches, and Miniscript fragment.
- If a `[[never]]` check breaks, Satkiln prints a ready-to-paste `[[spend]]` block that violates it. For descriptors, Miniscript analysis covers every path. For raw scripts, Satkiln searches witnesses built from known values and script constants, which catches mistakes but is not a proof.
- `satkiln fuzz` strips one signature, one preimage, or one block of timelock at a time from every valid spend. If the spend still succeeds, that check protects nothing.
- `satkiln snapshot` records the weight of each valid spend, and `satkiln snapshot --check` fails if any weight drifts.
- `--json` outputs machine-readable results. Exit codes are `0` for pass, `1` for test failure, and `2` if Satkiln could not run.
- `satkiln run TXID` replays an existing transaction under today's consensus rules and prints every opcode. Add `--debug` for the interactive debugger or `--input N` to pick a single input.

See [docs/format.md](docs/format.md) for every field and [examples](examples) for HTLC, multisig, vault, and raw-script specs.

### Spending a file on localnet

With `satkiln node` running, map the lock's names to your local accounts in `[keys.regtest]` and run the same `[[spend]]` by name.

```sh
satkiln wallet keys vault.kiln.toml >> vault.kiln.toml
satkiln fund vault.kiln.toml --amount 0.5
satkiln fund vault.kiln.toml --amount 0.5 --broadcast
satkiln mine 144
satkiln utxo vault.kiln.toml
satkiln spend vault.kiln.toml "hot can spend after 144 blocks" --to cold --account hot --broadcast
```

Without `[keys.regtest]`, regtest uses the public test keys. You can also pass `--witness` with a file to test a witness that is not written in the TOML.

### Public networks

Supported networks are `regtest` (the default), `signet`, `testnet4`, and `mainnet`. Set `SATKILN_NETWORK` if you do not want to pass `--network` on every command.

Networks other than `regtest` refuse public test keys. Add real public keys (or extended keys ending in a single-key path like `/0/5`) under the matching table.

```toml
[keys.signet]
hot = "[d34db33f/86h/1h/0h]tpub.../0/5"
cold = "02..."
```

On `signet`, `testnet4`, and `mainnet`, Satkiln falls back to mempool.space through `curl` whenever no local node responds, and prints a note when it does.

```sh
satkiln utxo cold --network signet
satkiln send cold --amount 0.001 --account hot --network signet --broadcast
```

- `--api` forces the public server even when a local node is running. `--api=URL` points to another Esplora server (it must expose `/txs/test`).
- `--wallet NAME` or `--cli-arg ARG` talks strictly to your own node and never falls back to a public server.
- Sign on public networks with `--account NAME`, `--wallet NAME`, or `--psbt FILE` followed by `satkiln broadcast`.

## Using Satkiln as a library

When a contract spans multiple transactions (vault unvaulting, RBF replacements, CPFP packages, mock-time jumps, or chain reorgs), drive Satkiln from Rust inside `cargo test`.

```rust,no_run
use satkiln::{node::Node, spec::{build, test_output, Spec}};

let spec = Spec::load("vault.kiln.toml".as_ref())?;
let lock = spec.lock()?;
let hot = &spec.spend[0];

let node = Node::temporary("bitcoind".as_ref())?;
let coins = bitcoin::TxOut { value: bitcoin::Amount::ONE_BTC, script_pubkey: lock.spk.clone() };
let outpoint = node.fund(&coins)?; // mined immediately, so it starts with 1 confirmation
let tx = build(&lock, hot, outpoint, coins.value, test_output(coins.value))?.tx;

assert!(node.send(&tx).is_err()); // too early for older(144)
node.mine(143)?;
node.send(&tx)?;
node.reorg(1)?;
# Ok::<(), String>(())
```

- `Spec::load` and `spec.lock()` parse a `*.kiln.toml` file into a runnable lock.
- `spec::build` builds and signs a single-input spend with test keys, while `spec::unsigned` and `spec::sign` let you customize versions, add inputs, and sign individual inputs with full prevout context.
- `Node::temporary` spins up an isolated regtest `bitcoind` that cleans itself up on drop, exposing `fund`, `mine`, `set_time`, `send`, `send_package`, `confirmations`, and `reorg`.
- `engine::verify` checks any input directly against Bitcoin Core consensus flags.

See [tests/flows.rs](tests/flows.rs) for complete examples covering a two-step vault, RBF and v3 CPFP fee bumping, and multi-input Taproot/P2WSH transactions.

## Safety

### Avoiding lost coins

- Without the descriptor or script, locked coins cannot be recovered. `satkiln fund` saves the record in `.satkiln/deployments/regtest/` on regtest and `deployments/<network>/` on public networks. Back it up.
- Coins sent to a script that nothing can satisfy are permanently stuck.
- Witnesses without a signature can be copied. Anyone who sees one before confirmation can steal the coins.

Always test a new lock with a small amount first and spend it back to confirm every key holder can actually sign.

### Broadcasting and mainnet

`send`, `fund`, and `spend` never broadcast without `--broadcast`. `satkiln broadcast` always sends. Mainnet additionally requires `--allow-mainnet` and typing `send` in an interactive terminal.

### Accounts

Accounts are experimental and unaudited. Keys live in `~/.satkiln/keystores`, encrypted as BIP38 describes, and are not wiped from memory. Each account uses a single native SegWit P2WPKH address (including change). There are no Taproot accounts yet, though accounts can pay Taproot addresses and sign `tr()` locks. `--private-key` is supported but ends up in shell history.

BIP39 words derive different keys on mainnet than on test networks under BIP84, so pass `--network mainnet` when creating or importing a mainnet account. On mainnet, stick to amounts you can afford to lose.

### Checks before locking and sending

- Locking from a file requires all tests to pass and at least one valid spend to work as a PSBT built like a real one.
- Warnings (such as a signatureless branch or an already-passed timelock) block locking unless you pass `--allow-unsafe`.
- Test keys, private keys, and keys wallets cannot sign for are rejected wherever Satkiln can recognize them.
- Descriptors for real coins must be `wsh()`, `wpkh()`, or `tr()`, or one of the first two wrapped in `sh()`.
- For raw scripts on non-regtest networks, omitting `--witness` requires `--allow-unsafe`.
- Before sending, Satkiln confirms the backend matches your network, checks node/server acceptance, and enforces `--max-fee` (including when writing a `--psbt`). If a spend gets stuck, re-run it with a higher `--fee-rate` to replace it. Locked coins must already be confirmed.

### PSBTs and public servers

- PSBTs store the selected spend path in a `satkiln` proprietary field, rejecting signatures for any other path. A signer that strips that field removes this safeguard.
- Public servers see your addresses, transactions, and IP address. They cannot spoof spent coin values or fees because Satkiln verifies previous transactions against their txids, but they can omit coins, lie about chain height or time, or falsely report a broadcast as succeeded. Running your own node avoids these risks.

## Foundry equivalents

| Foundry | Satkiln |
|---|---|
| `anvil`, `--block-time`, `--no-mining`, `cast rpc anvil_mine` | `satkiln node`, `--block-time`, `--no-mining`, `satkiln mine` |
| `cast wallet new`, `new-mnemonic`, `derive`, `import`, `list`, `address`, `change-password`, `remove`, `decrypt-keystore` | `satkiln wallet` with the same subcommands |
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

## License

MIT or Apache-2.0, at your option.
